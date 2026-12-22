# SPDX-FileCopyrightText: 2026 Julian Kemmerer
# SPDX-FileCopyrightText: 2026 Chili.CHIPS
#
# SPDX-License-Identifier: BSD-3-Clause

# pyright: reportInvalidTypeForm=none
"""128-bit Poly1305: one hand-pipelined A*B + c mod p does the whole MAC.

The body pipeline takes one operation per clock. The packet's blocks, the
powers of r (Start) and the sum of the lanes (Finish) are all operations on
it, with their operands and results in one small memory. The Starts and
Finishes of up to PACKET_CONTEXTS packets interleave on it. See
poly1305_design.md#128-bit-controller-and-feedback for the schedule.

The controller serves MAC_PORTS directions: one, a MAC per direction, or two,
one MAC that encrypt and decrypt share (SHARE poly1305; poly1305_mac_shared.py).
"""
import wireguard_env

from enum import auto
from pypeline import (
    NamedTuple, Reg, NO_RESET, Feedback, struct, enum, hw_func, make_uint_t,
    uint1_t, uint4_t, uint5_t, uint8_t, uint_to_array_le, array_to_uint_le, sim_assert,
)
from ram import make_ram
from aead_types import (
    axis128_if_t, poly1305_key_stream_if_t, poly1305_auth_tag_stream_if_t,
)
from poly1305_math import (
    u8_16_t, uint3_t, uint128_t, uint130_t, uint133_t, clamp, uint133_mod_prime,
    csa133_t, tile_products, tile_words, tile_fold,
)
from stream import stream_perf_probe as perf_taps


@struct
class block_t(NamedTuple):
    bytes: uint8_t[16]


@hw_func
def block_coefficient(block: uint8_t[16]) -> uint130_t:
    c: uint130_t = array_to_uint_le(block)
    c = c | (1 << 128)  # Complete, AEAD-padded 16-byte authentication block.
    return c


# Registers between the body's input (tile A, B) and output registers: three
# in the DSPs (the tile products and their sums, cascaded along each diagonal),
# the carry-save fold, the 133-bit add (#67). Each one is a plain
# single-cycle register and adds a lane, not a stall: the LANES lanes share the
# stages in turn (C-slow).
BODY_CORE_REGISTERS = 5
LANES = BODY_CORE_REGISTERS + 2
# c joins the tile products in the DSPs' post-adders, two clocks after a and b.
C_DELAY = 2


@hw_func
def body_pipeline(a: uint130_t, b: uint130_t, c: uint130_t) -> uint130_t:
    """a*b + c mod p, canonical, LANES clocks after a and b; c comes C_DELAY clocks after them.

    Registers are assigned last stage first, each from its predecessor's old
    value. tile_products holds the first four stages in its DSPs (input, M
    and P registers, chained) and adds c there. Datapath registers take no reset.
    """
    c_p: Reg[uint130_t, NO_RESET]
    fold_reg: Reg[csa133_t, NO_RESET]
    folded_reg: Reg[uint133_t, NO_RESET]
    output_reg: Reg[uint130_t, NO_RESET]
    result: uint130_t = output_reg
    output_reg = uint133_mod_prime(folded_reg)
    folded_reg = fold_reg.sum + fold_reg.carry
    fold_reg = tile_fold(tile_words(tile_products(a, b, c, c_p)))
    c_p = c
    return result


# Packets of a direction in the MAC at once, each in a context of its own:
# from its key until its tag is in the tag queue. Their Starts and Finishes
# interleave on the one pipeline (#119). A power of two: the context indices wrap.
CONTEXT_BITS = 2
PACKET_CONTEXTS = 1 << CONTEXT_BITS
context_index_t = make_uint_t(CONTEXT_BITS)
# Directions the MAC serves: 1, a MAC per direction; 2, one MAC both share
# (SHARE poly1305 at 128 bits), each with its own PACKET_CONTEXTS contexts and
# tag queue. The ports take the pipeline in turn, decrypt first after reset.
MAC_PORTS = 2 if (wireguard_env.SHARING["poly1305"]
                  and wireguard_env.POLY1305_BLOCKS_PER_CYCLE == 1) else 1
PORT_BITS = MAC_PORTS - 1
PORT_MASK = MAC_PORTS - 1
DECRYPT_PORT, ENCRYPT_PORT = 0, PORT_MASK
CONTEXTS = MAC_PORTS * PACKET_CONTEXTS
slot_t = make_uint_t(CONTEXT_BITS + PORT_BITS)  # a context of any port
address_t = make_uint_t(CONTEXT_BITS + PORT_BITS + 4)
# Tags computed and not yet taken, counting those still in the pipeline.
TAG_SLOT_BITS = 1
TAG_SLOTS = 1 << TAG_SLOT_BITS
tag_slot_t = make_uint_t(TAG_SLOT_BITS)
tag_slot_count_t = make_uint_t(TAG_SLOT_BITS + 1)
tag_index_t = make_uint_t(TAG_SLOT_BITS + PORT_BITS)  # a tag slot of any port
# Probe names; the shared MAC's name each port's.
TAP = ("poly1305.",) if MAC_PORTS == 1 else ("poly1305.decrypt.", "poly1305.encrypt.")

# The operand memory: 16 words per packet context.
#   0..6    accumulator of each lane
#   8..11   r^2, r^3 (Start's own), r^4, r^7
#   12..15  Finish's partial sums
R2, R3, R4, R7 = 8, 9, 10, 11
X0, X1, X2, X3 = 12, 13, 14, 15
operands_ram = make_ram(uint130_t, 16 * CONTEXTS, ports=("w", "r", "r", "r"),
                        read_latency=0)

# Both schedules give the earliest clock of each operation, counted while the
# sequence runs. An operation that does not get the pipeline holds its count,
# so all later ones of its sequence move with it: waiting is always right.
# A result can be operand a of an operation requested LANES clocks later, c of
# one LANES - 1 later, and b (read from the memory only) of one LANES + 2 later.
#
# Start, from the clock after the key: r^2 = r*r, r^3 = r^2*r, r^4 = r^2*r^2,
# r^7 = r^4*r^3. START_LAST is the last count without r^7.
START_R2, START_R3, START_R4, START_R7, START_LAST = 0, 7, 9, 16, 24
# Finish, from the clock after the last block (and after r^4 is requested),
# for the lanes a0 (oldest) .. a6:
#   x0 = a0*r + a1   x1 = a2*r + a3   x2 = a4*r + a5   x3 = a6*r
#   y0 = x0*r^2 + x1   y1 = x2*r^2 + x3   z = y0*r^4 + y1
# A packet of at most SHORT_BLOCKS blocks has a0..a3 zero, so x0, x1 and y0
# are zero and z = y1: its Finish is x2, x3 and y1, and y1 is the tag.
FINISH_X, FINISH_Y0, FINISH_Y1, FINISH_Z = (0, 2, 4, 6), 8, 12, 18
SHORT_BLOCKS = LANES - 4

# Clocks for FIFO sizing and reports.
START_CYCLES = 1 + START_LAST + 1       # key taken -> block LANES+1 can be taken
KEY_REGISTER_CYCLES = 1                 # of those, the key's own register
OPERAND_CYCLES = 2                      # block taken -> request and operand registers
DONE = OPERAND_CYCLES + LANES - 1       # the request register -> the output register
WRITE_BACK_CYCLES = 1                   # result -> operand memory
FINISH_CYCLES = FINISH_Z + 1            # last block's result -> z
SHORT_FINISH_CYCLES = FINISH_Y1 + 1     # the same, at most SHORT_BLOCKS blocks
TAG_REGISTER_CYCLES = 1                 # z + s

# Histogram labels remain compatible with saved probe records.
START_STATE_NAMES = ("IDLE", "PROLOGUE_WAIT")
CONTEXT_STATE_NAMES = ("EMPTY", "STREAM_BODY", "DRAIN")
FINISH_STATE_NAMES = ("IDLE", "EPILOGUE_WAIT")


@enum
class context_state_t:
    EMPTY = auto()
    STREAM_BODY = auto()
    DRAIN = auto()


@struct
class context_t(NamedTuple):
    """One packet's state. Its r and s are registers of their own, its other
    values words of the operand memory."""
    state: context_state_t
    next_lane: uint3_t  # the next block's; after the last block, the oldest
    full: uint1_t       # LANES blocks seen: every lane is written
    start_active: uint1_t
    start_count: uint5_t   # Start's; stays past START_LAST once Start is done
    finish_count: uint5_t  # Finish's; stops past FINISH_Z


# Where operands a and c come from.
@enum
class a_source_t:
    A_ZERO = auto()
    A_MEMORY = auto()
    A_R = auto()


@enum
class c_source_t:
    C_ZERO = auto()
    C_MEMORY = auto()
    C_BLOCK = auto()


@struct
class op_t(NamedTuple):
    """One body operation: memory[dest] = a*b + c mod p."""
    valid: uint1_t
    is_tag: uint1_t  # z: the result also goes to the tag queue
    dest: address_t
    a_source: a_source_t
    a_addr: address_t
    b_is_r: uint1_t
    b_addr: address_t
    c_source: c_source_t
    c_addr: address_t


@struct
class done_t(NamedTuple):
    op: op_t
    data: uint130_t


@hw_func
def operation_stage(request: op_t, block: uint8_t[16], r: uint130_t[CONTEXTS]) -> done_t:
    """Read the operands, run the body, write the result back: the only
    reader and writer of the operand memory. A request's result comes back
    OPERAND_CYCLES + LANES clocks later."""
    # ops[0] reads a and b, ops[1] is at the body's input, ops[2] reads c and
    # ops[DONE] is at the body's output register. The line shifts every clock,
    # so it starts empty and stays right. The block goes along to ops[2].
    ops: Reg[op_t[DONE + 1]]
    blocks: Reg[block_t[3], NO_RESET]
    a_reg: Reg[uint130_t, NO_RESET]
    b_reg: Reg[uint130_t, NO_RESET]
    a_forward: Reg[uint1_t]
    c_reg: Reg[uint130_t, NO_RESET]
    output: Feedback[uint130_t]
    done: done_t
    done.op = ops[DONE]
    done.data = output

    op: op_t = ops[0]
    c_op: op_t = ops[2]
    read = operands_ram(
        w=operands_ram.w.in_t(addr=done.op.dest, wr_data=output, wr_en=1, valid=done.op.valid),
        r=[
            operands_ram.r.in_t(addr=op.a_addr, valid=1),
            operands_ram.r.in_t(addr=op.b_addr, valid=1),
            operands_ram.r.in_t(addr=c_op.c_addr, valid=1),
        ],
    )
    for k in range(1, DONE + 1):
        # A result still to come must not be an operand. Operand a may be in
        # the output register now or next clock, c now; b comes from the memory.
        uses_memory: uint1_t = ops[k].valid & op.valid & (op.a_source != a_source_t.A_ZERO)
        if k < DONE - 1:
            sim_assert(~(uses_memory & (op.a_source == a_source_t.A_MEMORY)
                         & (ops[k].dest == op.a_addr)), "Poly1305 operand a is not ready")
        sim_assert(~(uses_memory & ~op.b_is_r & (ops[k].dest == op.b_addr)),
                   "Poly1305 operand b is not ready")
        if (k > 2) & (k < DONE):
            sim_assert(~(ops[k].valid & c_op.valid & (c_op.c_source == c_source_t.C_MEMORY)
                         & (ops[k].dest == c_op.c_addr)), "Poly1305 operand c is not ready")

    # Last stage first. The lane loop: a result goes straight from the output
    # register to the next operation's tile inputs, LANES clocks after its own.
    a: uint130_t = a_reg
    if a_forward:
        a = output
    b: uint130_t = b_reg
    c: uint130_t = c_reg
    c_reg = 0
    if c_op.c_source == c_source_t.C_BLOCK:
        c_reg = block_coefficient(blocks[2].bytes)
    elif c_op.c_source == c_source_t.C_MEMORY:
        c_reg = read.r[2].rd_data
        if done.op.valid & (done.op.dest == c_op.c_addr):
            c_reg = output
    op_r: uint130_t = r[op.dest >> 4]
    b_reg = read.r[1].rd_data
    if op.b_is_r:
        b_reg = op_r
    a_reg = 0
    if op.a_source == a_source_t.A_R:
        a_reg = op_r
    elif op.a_source == a_source_t.A_MEMORY:
        a_reg = read.r[0].rd_data
        if done.op.valid & (done.op.dest == op.a_addr):
            a_reg = output
    a_forward = ((op.a_source == a_source_t.A_MEMORY) & ops[DONE - 1].valid
                 & (ops[DONE - 1].dest == op.a_addr))
    for k in range(DONE, 0, -1):
        ops[k] = ops[k - 1]
    ops[0] = request
    for k in range(2, 0, -1):
        blocks[k] = blocks[k - 1]
    blocks[0].bytes = block
    output = body_pipeline(a, b, c)
    return done


@struct
class mac_result_t(NamedTuple):
    key_if: poly1305_key_stream_if_t.fb_t
    data_in_if: axis128_if_t.fb_t
    auth_tag_if: poly1305_auth_tag_stream_if_t.fwd_t


@hw_func
def address(context: slot_t, word: uint4_t) -> address_t:
    high: address_t = context
    result: address_t = (high << 4) | word
    return result


@hw_func
def slot(port: uint1_t, context: context_index_t) -> slot_t:
    """A port's context, numbered among all ports' contexts."""
    high: slot_t = port & PORT_MASK
    result: slot_t = (high << CONTEXT_BITS) | context
    return result


@hw_func
def tag_index(port: uint1_t, tag: tag_slot_t) -> tag_index_t:
    """A port's tag slot, numbered among all ports' slots."""
    high: tag_index_t = port & PORT_MASK
    result: tag_index_t = (high << TAG_SLOT_BITS) | tag
    return result


@hw_func
def add_lanes(lane: uint3_t, offset: uint3_t) -> uint4_t:
    """(lane + offset) mod LANES, offset <= LANES."""
    total: uint4_t = lane + offset
    if total >= LANES:
        total = total - LANES
    return total


@hw_func
def start_op(context: slot_t, count: uint5_t) -> op_t:
    """Start's operation at this count; valid only at its four counts."""
    op: op_t
    op.valid = 1
    op.is_tag = 0
    op.c_source = c_source_t.C_ZERO
    op.c_addr = 0
    op.a_source = a_source_t.A_MEMORY
    op.a_addr = address(context, R2)
    op.b_is_r = 0
    op.b_addr = address(context, R2)
    op.dest = address(context, R4)
    if count == START_R2:
        op.a_source = a_source_t.A_R
        op.b_is_r = 1
        op.dest = address(context, R2)
    elif count == START_R3:
        op.b_is_r = 1
        op.dest = address(context, R3)
    elif count == START_R7:
        op.a_addr = address(context, R4)
        op.b_addr = address(context, R3)
        op.dest = address(context, R7)
    elif count != START_R4:
        op.valid = 0
    return op


@hw_func
def finish_op(context: slot_t, count: uint5_t, next_lane: uint3_t, full: uint1_t) -> op_t:
    """Finish's operation at this count; valid only at its seven counts.

    next_lane is the oldest lane a0; a_j is j lanes on. A packet of fewer than
    LANES blocks (not full) has written lanes 0..next_lane-1 only: the others
    are its oldest, with the highest weights, and count as zero. With at most
    SHORT_BLOCKS blocks, a0..a3 are all zero: only x2, x3 and y1 go, and y1
    is the tag.
    """
    short: uint1_t = ~full & (next_lane <= SHORT_BLOCKS)
    op: op_t
    op.valid = 1
    op.is_tag = 0
    op.a_source = a_source_t.A_MEMORY
    op.c_source = c_source_t.C_MEMORY
    op.b_is_r = 0
    op.b_addr = address(context, R2)
    op.a_addr = address(context, X0)
    op.c_addr = address(context, X1)
    op.dest = address(context, X0)
    if count == FINISH_Y0:
        op.valid = ~short
    elif count == FINISH_Y1:
        op.a_addr = address(context, X2)
        op.c_addr = address(context, X3)
        op.dest = address(context, X1)
        op.is_tag = short
    elif count == FINISH_Z:
        op.valid = ~short
        op.b_addr = address(context, R4)
        op.is_tag = 1
    else:
        pair: uint3_t = 0
        op.valid = (count == FINISH_X[0]) & ~short
        for k in range(1, 4):
            if count == FINISH_X[k]:
                op.valid = (k >= 2) | ~short
                pair = k
        a_lane: uint4_t = add_lanes(next_lane, 2 * pair)
        c_lane: uint4_t = add_lanes(next_lane, 2 * pair + 1)
        op.a_addr = address(context, a_lane)
        op.c_addr = address(context, c_lane)
        op.dest = address(context, X0 + pair)
        op.b_is_r = 1
        if ~full & (a_lane >= next_lane):
            op.a_source = a_source_t.A_ZERO
        if (~full & (c_lane >= next_lane)) | (pair == 3):
            op.c_source = c_source_t.C_ZERO
    return op


@struct
class pick_t(NamedTuple):
    """The oldest context that wants the pipeline, if any."""
    any: uint1_t
    context: context_index_t


@hw_func
def pick_oldest(wants: uint1_t[PACKET_CONTEXTS], oldest: context_index_t) -> pick_t:
    """Contexts are taken in turn, so age order starts at the oldest packet's."""
    pick: pick_t
    pick.any = 0
    pick.context = 0
    for j in range(PACKET_CONTEXTS - 1, -1, -1):
        k: context_index_t = oldest + j
        if wants[k]:
            pick.any = 1
            pick.context = k
    return pick


@hw_func
def pick_port(wants: uint1_t[MAC_PORTS], turn: uint1_t) -> uint1_t:
    """Two ports at most: the one whose turn it is if it wants the pipeline, else the other."""
    port: uint1_t = 0
    for q in range(1, MAC_PORTS):
        if wants[q] & (turn | ~wants[0]):
            port = q
    return port


@struct
class mac_ports_t(NamedTuple):
    """The MAC's side of each port's key, block and tag streams."""
    key_ready: uint1_t[MAC_PORTS]
    data_in_ready: uint1_t[MAC_PORTS]
    auth_tag: poly1305_auth_tag_stream_if_t.stream_t[MAC_PORTS]


@hw_func
def poly1305_mac_ports(
    key: poly1305_key_stream_if_t.stream_t[MAC_PORTS],
    data_in: axis128_if_t.stream_t[MAC_PORTS],
    auth_tag_ready: uint1_t[MAC_PORTS],
) -> mac_ports_t:
    """The MAC of MAC_PORTS directions, each with its own contexts and tag queue.

    Port p's context k is context p * PACKET_CONTEXTS + k of the arrays below
    (slot()); its tag slots are tag_index()'s.
    """
    contexts: Reg[context_t[CONTEXTS]]
    r: Reg[uint130_t[CONTEXTS], NO_RESET]
    s: Reg[uint128_t[CONTEXTS], NO_RESET]
    # A port's packets take its contexts in turn, and leave them in the same order.
    key_context: Reg[context_index_t[MAC_PORTS]]    # the next key's
    issue_context: Reg[context_index_t[MAC_PORTS]]  # the next block's
    z_context: Reg[context_index_t[MAC_PORTS]]      # the next tag operation's
    tag_context: Reg[context_index_t[MAC_PORTS]]    # the next tag's: the oldest packet
    # Each port's tag queue. tag_slots counts its tags and its tag operations
    # in the pipeline: a tag operation goes only when it has a slot.
    tags: Reg[uint128_t[MAC_PORTS * TAG_SLOTS], NO_RESET]
    tag_read: Reg[tag_slot_t[MAC_PORTS]]
    tag_write: Reg[tag_slot_t[MAC_PORTS]]
    tag_count: Reg[tag_slot_count_t[MAC_PORTS]]
    tag_slots: Reg[tag_slot_count_t[MAC_PORTS]]
    # Two ports: the port that goes first when both want the same kind of
    # operation; the other one after each operation, decrypt's after reset.
    turn: Reg[uint1_t]

    # One operation per clock: a Start's first, then a Finish's, then a
    # block; among a port's Starts or Finishes, the oldest packet's; between
    # the ports, turn's. An operation that does not go holds its sequence's count.
    start_ops: op_t[CONTEXTS]
    start_wants: uint1_t[CONTEXTS]
    finish_ops: op_t[CONTEXTS]
    finish_on: uint1_t[CONTEXTS]
    finish_due: uint1_t[CONTEXTS]
    finish_wants: uint1_t[CONTEXTS]
    start_picks: pick_t[MAC_PORTS]
    finish_picks: pick_t[MAC_PORTS]
    port_starts: uint1_t[MAC_PORTS]
    port_finishes: uint1_t[MAC_PORTS]
    issue_slot: slot_t[MAC_PORTS]
    key_slot: slot_t[MAC_PORTS]
    block_ops: op_t[MAC_PORTS]
    stream_on: uint1_t[MAC_PORTS]  # its next block may go
    block_wants: uint1_t[MAC_PORTS]
    o: mac_ports_t
    for p in range(MAC_PORTS):
        tag_slot_free: uint1_t = tag_slots[p] < TAG_SLOTS
        port_start_wants: uint1_t[PACKET_CONTEXTS]
        port_finish_wants: uint1_t[PACKET_CONTEXTS]
        for k in range(PACKET_CONTEXTS):
            start_ops[p * PACKET_CONTEXTS + k] = start_op(
                p * PACKET_CONTEXTS + k, contexts[p * PACKET_CONTEXTS + k].start_count)
            start_wants[p * PACKET_CONTEXTS + k] = (
                contexts[p * PACKET_CONTEXTS + k].start_active
                & start_ops[p * PACKET_CONTEXTS + k].valid)
            finish_ops[p * PACKET_CONTEXTS + k] = finish_op(
                p * PACKET_CONTEXTS + k, contexts[p * PACKET_CONTEXTS + k].finish_count,
                contexts[p * PACKET_CONTEXTS + k].next_lane, contexts[p * PACKET_CONTEXTS + k].full)
            # Finish reads r^2 and r^4: it begins once r^4 is requested.
            finish_on[p * PACKET_CONTEXTS + k] = (
                (contexts[p * PACKET_CONTEXTS + k].state == context_state_t.DRAIN)
                & (contexts[p * PACKET_CONTEXTS + k].start_count > START_R4)
                & (contexts[p * PACKET_CONTEXTS + k].finish_count <= FINISH_Z))
            finish_due[p * PACKET_CONTEXTS + k] = (finish_on[p * PACKET_CONTEXTS + k]
                                                   & finish_ops[p * PACKET_CONTEXTS + k].valid)
            # Tags leave in packet order, each into a slot of its port's queue.
            finish_wants[p * PACKET_CONTEXTS + k] = finish_due[p * PACKET_CONTEXTS + k] & ~(
                finish_ops[p * PACKET_CONTEXTS + k].is_tag
                & ((z_context[p] != k) | ~tag_slot_free))
            port_start_wants[k] = start_wants[p * PACKET_CONTEXTS + k]
            port_finish_wants[k] = finish_wants[p * PACKET_CONTEXTS + k]
        start_picks[p] = pick_oldest(port_start_wants, tag_context[p])
        finish_picks[p] = pick_oldest(port_finish_wants, tag_context[p])
        port_starts[p] = start_picks[p].any
        port_finishes[p] = finish_picks[p].any
        issue_slot[p] = slot(p, issue_context[p])
        # The first LANES blocks start their lanes (accumulator 0) and need no r^7.
        stride_missing: uint1_t = (contexts[issue_slot[p]].start_active
                                   & contexts[issue_slot[p]].full)
        stream_on[p] = ((contexts[issue_slot[p]].state == context_state_t.STREAM_BODY)
                        & ~stride_missing)
        block_wants[p] = stream_on[p] & data_in[p].valid
        block_ops[p].valid = 1
        block_ops[p].is_tag = 0
        block_ops[p].dest = address(issue_slot[p], contexts[issue_slot[p]].next_lane)
        block_ops[p].a_source = a_source_t.A_ZERO
        if contexts[issue_slot[p]].full:
            block_ops[p].a_source = a_source_t.A_MEMORY
        block_ops[p].a_addr = block_ops[p].dest
        block_ops[p].b_is_r = 0
        block_ops[p].b_addr = address(issue_slot[p], R7)
        block_ops[p].c_source = c_source_t.C_BLOCK
        block_ops[p].c_addr = 0
        key_slot[p] = slot(p, key_context[p])
        o.key_ready[p] = ((contexts[key_slot[p]].state == context_state_t.EMPTY)
                          & ~contexts[key_slot[p]].start_active)
        o.auth_tag[p].data = tags[tag_index(p, tag_read[p])]
        o.auth_tag[p].valid = tag_count[p] != 0
    starting: uint1_t = 0
    finishing: uint1_t = 0
    for p in range(MAC_PORTS):
        starting = starting | port_starts[p]
        finishing = finishing | port_finishes[p]
    finishing = finishing & ~starting
    start_port: uint1_t = pick_port(port_starts, turn)
    finish_port: uint1_t = pick_port(port_finishes, turn)

    # A block goes when no Start or Finish does, and not while the other
    # port's goes by turn.
    block_taken: uint1_t[MAC_PORTS]
    last_block: uint1_t[MAC_PORTS]
    block_port: uint1_t = 0
    for p in range(MAC_PORTS):
        other_goes: uint1_t = 0
        for q in range(MAC_PORTS):
            if q != p:
                other_goes = other_goes | (block_wants[q] & (turn == q))
        o.data_in_ready[p] = stream_on[p] & ~starting & ~finishing & ~other_goes
        block_taken[p] = data_in[p].valid & o.data_in_ready[p]
        last_block[p] = block_taken[p] & data_in[p].data.eod[0]
        if block_taken[p]:
            block_port = p

    start_slot: slot_t = 0
    finish_slot: slot_t = 0
    op: op_t = block_ops[0]
    block: uint8_t[16] = data_in[0].data.frag.data
    for p in range(MAC_PORTS):
        if start_port == p:
            start_slot = slot(p, start_picks[p].context)
        if finish_port == p:
            finish_slot = slot(p, finish_picks[p].context)
        if block_port == p:
            op = block_ops[p]
            block = data_in[p].data.frag.data
    op.valid = 0
    for p in range(MAC_PORTS):
        op.valid = op.valid | block_taken[p]
    port: uint1_t = block_port
    finish: op_t = finish_ops[finish_slot]
    if finishing:
        op = finish
        port = finish_port
    if starting:
        op = start_ops[start_slot]
        port = start_port
    done = operation_stage(op, block, r)
    if op.valid:
        turn = ~port

    for p in range(MAC_PORTS):
        start_any: uint1_t = 0
        finish_any: uint1_t = 0
        draining: uint1_t = 0
        for k in range(PACKET_CONTEXTS):
            start_any = start_any | contexts[p * PACKET_CONTEXTS + k].start_active
            finish_any = finish_any | finish_on[p * PACKET_CONTEXTS + k]
            draining = draining | (contexts[p * PACKET_CONTEXTS + k].state
                                   == context_state_t.DRAIN)
        perf_taps.state(TAP[p] + "prologue.fsm", start_any, START_STATE_NAMES)
        perf_taps.state(TAP[p] + "epilogue.fsm", finish_any, FINISH_STATE_NAMES)
        for k in range(PACKET_CONTEXTS):
            perf_taps.state(TAP[p] + "body.bank" + str(k),
                            contexts[p * PACKET_CONTEXTS + k].state, CONTEXT_STATE_NAMES)
        body_state: uint1_t = contexts[issue_slot[p]].state == context_state_t.STREAM_BODY
        perf_taps.state(TAP[p] + "body.fsm", body_state, ("WAIT_CONTEXT", "STREAM_BODY"))
        perf_taps.state(TAP[p] + "fsm", body_state, ("WAIT_CONTEXT", "STREAM_BODY"))
        perf_taps.hs(TAP[p] + "drain", draining, 1)
        perf_taps.hs(TAP[p] + "body_drain_overlap", block_taken[p] & draining, 1)
        perf_taps.hs(TAP[p] + "setup_body_overlap", start_any & block_taken[p], 1)
        perf_taps.hs(TAP[p] + "epilogue_body_overlap", finish_any & block_taken[p], 1)

    # The counts: each sequence moves on unless its operation waits.
    for p in range(MAC_PORTS):
        for k in range(PACKET_CONTEXTS):
            start_held: uint1_t = start_wants[p * PACKET_CONTEXTS + k] & ~(
                starting & (start_port == p) & (start_picks[p].context == k))
            if contexts[p * PACKET_CONTEXTS + k].start_active & ~start_held:
                if contexts[p * PACKET_CONTEXTS + k].start_count == START_LAST:
                    contexts[p * PACKET_CONTEXTS + k].start_active = 0
                contexts[p * PACKET_CONTEXTS + k].start_count += 1
            finish_held: uint1_t = finish_due[p * PACKET_CONTEXTS + k] & ~(
                finishing & (finish_port == p) & (finish_picks[p].context == k))
            if finish_on[p * PACKET_CONTEXTS + k] & ~finish_held:
                contexts[p * PACKET_CONTEXTS + k].finish_count += 1

    tag_op: uint1_t = finishing & finish.is_tag
    tag_done: uint1_t = done.op.valid & done.op.is_tag
    done_slot: slot_t = done.op.dest >> 4
    done_port: uint1_t = (done_slot >> CONTEXT_BITS) & PORT_MASK
    done_context: context_index_t = done_slot & (PACKET_CONTEXTS - 1)
    low: uint128_t = done.data
    tag: uint128_t = low + s[done_slot]
    for p in range(MAC_PORTS):
        tag_taken: uint1_t = o.auth_tag[p].valid & auth_tag_ready[p]
        port_tag_op: uint1_t = tag_op & (finish_port == p)
        port_tag_done: uint1_t = tag_done & (done_port == p)
        tag_slots[p] = tag_slots[p] + port_tag_op - tag_taken
        tag_count[p] = tag_count[p] + port_tag_done - tag_taken
        if tag_taken:
            tag_read[p] += 1
        if port_tag_op:
            z_context[p] += 1
        if port_tag_done:
            sim_assert(done_context == tag_context[p], "Poly1305 tags out of packet order")
            tags[tag_index(p, tag_write[p])] = tag
            tag_write[p] += 1
            tag_context[p] += 1
    if tag_done:
        sim_assert(~contexts[done_slot].start_active, "Poly1305 Start still running")
        contexts[done_slot].state = context_state_t.EMPTY

    for p in range(MAC_PORTS):
        if block_taken[p]:
            if contexts[issue_slot[p]].next_lane == LANES - 1:
                contexts[issue_slot[p]].next_lane = 0
                contexts[issue_slot[p]].full = 1
            else:
                contexts[issue_slot[p]].next_lane += 1
        if last_block[p]:
            contexts[issue_slot[p]].state = context_state_t.DRAIN
            issue_context[p] += 1

    for p in range(MAC_PORTS):
        if key[p].valid & o.key_ready[p]:
            key_bytes: uint8_t[32] = uint_to_array_le(key[p].data, 8)
            r_bytes: u8_16_t
            s_bytes: uint8_t[16]
            for j in range(16):
                r_bytes.bytes[j] = key_bytes[j]
                s_bytes[j] = key_bytes[j + 16]
            r_bytes = clamp(r_bytes)
            r[key_slot[p]] = array_to_uint_le(r_bytes.bytes)
            s[key_slot[p]] = array_to_uint_le(s_bytes)
            contexts[key_slot[p]].next_lane = 0
            contexts[key_slot[p]].full = 0
            contexts[key_slot[p]].state = context_state_t.STREAM_BODY
            contexts[key_slot[p]].start_active = 1
            contexts[key_slot[p]].start_count = 0
            contexts[key_slot[p]].finish_count = 0
            key_context[p] += 1

    # Probe names are part of the saved measurement format.
    for p in range(MAC_PORTS):
        perf_taps.hs(TAP[p] + "key_in", key[p].valid, o.key_ready[p])
        perf_taps.hs(TAP[p] + "data_in", data_in[p].valid, o.data_in_ready[p],
                     data_in[p].data.frag.keep)
        perf_taps.hs(TAP[p] + "tag_out", o.auth_tag[p].valid, auth_tag_ready[p])
        perf_taps.hs(TAP[p] + "to_compute", op.valid & (port == p), 1)
        perf_taps.hs(TAP[p] + "from_compute", done.op.valid & (done_port == p), 1)
    return o


def set_mac_metadata(mac):
    """Plain Python metadata of one direction's MAC for FIFO sizing and
    reports; no hardware. Latencies exclude one response clock, as the 256-bit
    MAC's units do. In a shared MAC an operation can also wait for the other
    direction's: these are the latencies of a direction alone."""
    mac.body_core_latency = BODY_CORE_REGISTERS
    mac.total_body_latency = OPERAND_CYCLES + LANES
    mac.accumulator_count = LANES
    mac.init_handoff_cycles = KEY_REGISTER_CYCLES
    mac.init_latency = START_CYCLES - KEY_REGISTER_CYCLES - 1
    mac.body_commit_cycles = WRITE_BACK_CYCLES
    mac.finish_latency = FINISH_CYCLES - WRITE_BACK_CYCLES - 1
    mac.finish_handoff_cycles = TAG_REGISTER_CYCLES
    mac.shared_compute = False
    mac.shared_mac = MAC_PORTS == 2
    mac.packet_architecture = "one_pipeline"
    mac.packet_buffers = {"poly1305.contexts": PACKET_CONTEXTS}


def make_poly1305_mac_pipelined(direction, share_compute=False):
    """One direction's MAC. It has no compute unit to share; a build that
    shares the MAC takes each direction's from poly1305_mac_shared."""
    if share_compute:
        raise ValueError("The 128-bit MAC has no initialization/finalization units to share")
    if MAC_PORTS != 1:
        raise ValueError("This build shares the 128-bit MAC: use poly1305_mac_shared")

    @hw_func
    def poly1305_mac_pipelined(
        key_if: poly1305_key_stream_if_t.fwd_t,
        data_in_if: axis128_if_t.fwd_t,
        auth_tag_if: poly1305_auth_tag_stream_if_t.fb_t,
    ) -> mac_result_t:
        key: poly1305_key_stream_if_t.stream_t[MAC_PORTS]
        data_in: axis128_if_t.stream_t[MAC_PORTS]
        auth_tag_ready: uint1_t[MAC_PORTS]
        key[0] = key_if.stream
        data_in[0] = data_in_if.stream
        auth_tag_ready[0] = auth_tag_if.ready
        mac = poly1305_mac_ports(key, data_in, auth_tag_ready)
        o: mac_result_t
        o.key_if.ready = mac.key_ready[0]
        o.data_in_if.ready = mac.data_in_ready[0]
        o.auth_tag_if.stream = mac.auth_tag[0]
        return o

    set_mac_metadata(poly1305_mac_pipelined)
    return poly1305_mac_pipelined
