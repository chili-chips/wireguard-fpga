# SPDX-FileCopyrightText: 2026 Julian Kemmerer
# SPDX-FileCopyrightText: 2026 Chili.CHIPS
#
# SPDX-License-Identifier: BSD-3-Clause

# pyright: reportInvalidTypeForm=none
"""ChaCha20 core (RFC 8439): block arithmetic and input/output FSMs.

chacha20_if_func combines the FSMs with a private block pipeline. The shared
design reuses chacha20_fsm with an arbitrated pipeline instead.

Pypeline port of ../pipelinec_build/src/chacha20/chacha20.h and chacha20.c.
"""
import wireguard_env

from enum import auto

from pypeline import (
    NamedTuple,
    struct,
    enum,
    hw_func,
    Reg,
    NO_RESET,
    Feedback,
    uint1_t,
    uint8_t,
    uint32_t,
    rotl,
    array_to_uint_le,
    make_type_to_bytes,
    make_type_from_bytes,
    make_uint_t,
    sim_assert,
)
from fifo import make_fifo
from interface import interface
from interface_func import make_hw_func_from_interface_func
from ram import make_ram
from stream import make_stream_interface
from stream.stream_auto_pipeline import make_stream_auto_pipeline
from axi.axis import make_dwidth_widen, make_dwidth_narrow

from stream import stream_perf_probe as perf_taps

from aead_types import (
    CHACHA20_STATE_NWORDS,
    CHACHA20_KEY_SIZE,
    CHACHA20_NONCE_SIZE,
    CHACHA20_BLOCK_SIZE,
    AEAD_BEAT_BYTES,
    POLY1305_KEY_SIZE,
    aead_axis_if_t,
    axis512_frag_t,
    axis512_if_t,
    chacha20_params_if_t,
    poly1305_key_stream_if_t,
    aead_stream_null,
    axis512_stream_null,
    axis512_frag_null,
    poly1305_key_stream_null,
)


# ChaCha20 state structure
@struct
class chacha20_state(NamedTuple):
    state: uint32_t[CHACHA20_STATE_NWORDS]


# Little-endian byte/word conversions.
chacha20_state_to_bytes = make_type_to_bytes(chacha20_state)
_key_words_from_bytes = make_type_from_bytes(uint32_t[CHACHA20_KEY_SIZE // 4])
_nonce_words_from_bytes = make_type_from_bytes(uint32_t[CHACHA20_NONCE_SIZE // 4])


def make_quarter_round(a, b, c, d):
    """Define a quarter round with compile-time state-word indices."""

    @hw_func
    def quarter_round(s: chacha20_state) -> chacha20_state:
        o: chacha20_state = s

        # decompose ops
        a1: uint32_t = o.state[a] + o.state[b]
        d1: uint32_t = rotl(o.state[d] ^ a1, 16)
        c1: uint32_t = o.state[c] + d1
        b1: uint32_t = rotl(o.state[b] ^ c1, 12)
        a2: uint32_t = a1 + b1
        d2: uint32_t = rotl(d1 ^ a2, 8)
        c2: uint32_t = c1 + d2
        b2: uint32_t = rotl(b1 ^ c2, 7)

        # join output
        o.state[a] = a2
        o.state[b] = b2
        o.state[c] = c2
        o.state[d] = d2

        return o

    return quarter_round


quarter_round_0_4_8_12 = make_quarter_round(0, 4, 8, 12)
quarter_round_1_5_9_13 = make_quarter_round(1, 5, 9, 13)
quarter_round_2_6_10_14 = make_quarter_round(2, 6, 10, 14)
quarter_round_3_7_11_15 = make_quarter_round(3, 7, 11, 15)
quarter_round_0_5_10_15 = make_quarter_round(0, 5, 10, 15)
quarter_round_1_6_11_12 = make_quarter_round(1, 6, 11, 12)
quarter_round_2_7_8_13 = make_quarter_round(2, 7, 8, 13)
quarter_round_3_4_9_14 = make_quarter_round(3, 4, 9, 14)


# A round is four independent quarter rounds.
@hw_func
def column_round(state0: chacha20_state) -> chacha20_state:
    state1 = quarter_round_0_4_8_12(state0)
    state2 = quarter_round_1_5_9_13(state1)
    state3 = quarter_round_2_6_10_14(state2)
    state4 = quarter_round_3_7_11_15(state3)
    return state4


@hw_func
def diagonal_round(state0: chacha20_state) -> chacha20_state:
    state1 = quarter_round_0_5_10_15(state0)
    state2 = quarter_round_1_6_11_12(state1)
    state3 = quarter_round_2_7_8_13(state2)
    state4 = quarter_round_3_4_9_14(state3)
    return state4


@hw_func
def chacha20_block_step(state0: chacha20_state) -> chacha20_state:
    return diagonal_round(column_round(state0))


@hw_func
def add_initial_state(state: chacha20_state, initial: chacha20_state) -> chacha20_state:
    output: chacha20_state
    for i in range(CHACHA20_STATE_NWORDS):
        output.state[i] = state.state[i] + initial.state[i]
    return output


# ChaCha20 block function pipeline
@hw_func
def chacha20_block(state: chacha20_state) -> chacha20_state:
    # 20 rounds, two rounds per step.
    step1 = chacha20_block_step(state)
    step2 = chacha20_block_step(step1)
    step3 = chacha20_block_step(step2)
    step4 = chacha20_block_step(step3)
    step5 = chacha20_block_step(step4)
    step6 = chacha20_block_step(step5)
    step7 = chacha20_block_step(step6)
    step8 = chacha20_block_step(step7)
    step9 = chacha20_block_step(step8)
    step10 = chacha20_block_step(step9)

    # 2. final parallel add
    return add_initial_state(step10, state)


# ChaCha20 initialization function
@hw_func
def chacha20_init(
    key: uint8_t[CHACHA20_KEY_SIZE],
    nonce: uint8_t[CHACHA20_NONCE_SIZE],
    counter: uint32_t,
) -> chacha20_state:
    state: chacha20_state
    # Set the initial state (constants + key + nonce)
    # "expand 32-byte k"
    state.state[0] = 0x61707865
    state.state[1] = 0x3320646E
    state.state[2] = 0x79622D32
    state.state[3] = 0x6B206574

    # Key (bytes packed little-endian into words)
    key_words = _key_words_from_bytes(key)
    for i in range(CHACHA20_KEY_SIZE // 4):
        state.state[4 + i] = key_words[i]

    # Counter
    state.state[12] = counter

    # Nonce
    nonce_words = _nonce_words_from_bytes(nonce)
    for i in range(CHACHA20_NONCE_SIZE // 4):
        state.state[13 + i] = nonce_words[i]

    return state


# Each block carries its key, nonce, and counter through the pipeline.
@struct
class chacha20_loop_body_in_t(NamedTuple):
    axis_in: axis512_frag_t  # one 64 byte block
    key: uint8_t[CHACHA20_KEY_SIZE]
    nonce: uint8_t[CHACHA20_NONCE_SIZE]
    counter: uint32_t


chacha20_loop_body_stream_if_t = make_stream_interface(chacha20_loop_body_in_t)


def chacha20_loop_body_in_null():
    return chacha20_loop_body_in_t(
        axis_in=axis512_frag_null(),
        key=[0] * CHACHA20_KEY_SIZE,
        nonce=[0] * CHACHA20_NONCE_SIZE,
        counter=0,
    )


def chacha20_loop_body_stream_null():
    return chacha20_loop_body_stream_if_t.stream_t(
        data=chacha20_loop_body_in_null(),
        valid=0,
    )


@hw_func
def chacha20_start(inputs: chacha20_loop_body_in_t) -> chacha20_state:
    return chacha20_init(inputs.key, inputs.nonce, inputs.counter)


@hw_func
def apply_keystream(axis_in: axis512_frag_t, block: chacha20_state) -> axis512_frag_t:
    # Output passes through tkeep/tlast; kept data bytes are input XOR
    # keystream, non-kept (padding) lanes are forced to zero so partial final
    # blocks never leak raw keystream bytes downstream.
    # Keystream block state words serialize to bytes little-endian per word.
    keystream: uint8_t[CHACHA20_BLOCK_SIZE] = chacha20_state_to_bytes(block)
    axis_out: axis512_frag_t = axis_in
    for i in range(CHACHA20_BLOCK_SIZE):
        axis_out.frag.data[i] = 0
        if axis_in.frag.keep[i]:
            axis_out.frag.data[i] = axis_in.frag.data[i] ^ keystream[i]
    return axis_out


# One pass: all 20 rounds unrolled in one AUTO_PIPELINE, one block per clock.
@hw_func
def chacha20_loop_body(inputs: chacha20_loop_body_in_t) -> axis512_frag_t:
    block = chacha20_block(chacha20_start(inputs))
    return apply_keystream(inputs.axis_in, block)


# The end of a block's second pass: inputs is the block as it was accepted.
@hw_func
def chacha20_finish(inputs: chacha20_loop_body_in_t, rounds: chacha20_state) -> axis512_frag_t:
    return apply_keystream(inputs.axis_in, add_initial_state(rounds, chacha20_start(inputs)))


# Two passes: ROUND_STAGES rounds, a register after each one. A block goes
# through them twice.
ROUND_STAGES = 10
# Clocks from an accepted block to its result at the FIFO.
TWO_PASS_LATENCY = 1 + 2 * ROUND_STAGES
# Blocks in flight. A block per two clocks needs half the clocks a block is
# out for (the latency, the FIFO's 2 and the registered ready), 12, and
# bursts of ROUND_STAGES a little more. All fit into the 16 words of the
# result FIFO and its output register.
TWO_PASS_MAX_IN_FLIGHT = 17
# Words of the delay line: a power of two above TWO_PASS_LATENCY, so its
# counters wrap by themselves, and what one LUT holds.
DELAY_WORDS = 32
assert ROUND_STAGES % 2 == 0, "a pass ends with a diagonal round"


# The rounds of the two passes, with adds in DSP48E1s.
#
# A round is four quarter rounds side by side, each four 32-bit adds in a row,
# with an XOR and a rotation after each add. All four fit one 12.5 ns clock in
# the fabric, so a stage is one round. A DSP48E1 add can keep a register only
# at the ends of the clock, and a DSP between two other adds is too slow
# (whole rounds in DSPs miss 80 MHz by 2.6 ns). So the last add of each
# quarter round, c + d, ends in a DSP's P register (dsp_add_p), the register
# between two rounds. The other three adds stay in the fabric, and so does
# b's last XOR, which now comes after the register: b ^= c, b <<<= 7 needs
# the new c.
#
# So a round stage hands on its round open: c holds c + d before the last add,
# b the value before its last XOR and rotation. round_stage closes it behind
# the register. The first stage takes the start state or the last stage's
# state from the mux, the last one closes its round in the fabric.
#
# Vivado puts an add into a DSP48E1 only when told so: USE_DSP on the add in
# each dsp_add_p call, in the SoC's 1.hw/constraints/top.synth.xdc.

# Words (a, b, c, d) of the four quarter rounds, of a column round [0] and a
# diagonal round [1].
QR_WORDS = (
    ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15)),
    ((0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)),
)
QR_A = [[w[0] for w in r] for r in QR_WORDS]
QR_B = [[w[1] for w in r] for r in QR_WORDS]
QR_C = [[w[2] for w in r] for r in QR_WORDS]
QR_D = [[w[3] for w in r] for r in QR_WORDS]
QR_COUNT = 4


@hw_func
def dsp_add_p(x: uint32_t, y: uint32_t) -> uint32_t:
    """One DSP48E1: x + y one clock later (P register)."""
    p_r: Reg[uint32_t, NO_RESET]
    total: uint32_t = p_r
    p_r = x + y
    return total


def make_open_round(diagonal):
    """A round from a full state, left open (see above)."""

    @hw_func
    def open_round(s: chacha20_state) -> chacha20_state:
        o: chacha20_state
        for j in range(QR_COUNT):
            a1: uint32_t = s.state[QR_A[diagonal][j]] + s.state[QR_B[diagonal][j]]
            d1: uint32_t = rotl(s.state[QR_D[diagonal][j]] ^ a1, 16)
            c1: uint32_t = s.state[QR_C[diagonal][j]] + d1
            b1: uint32_t = rotl(s.state[QR_B[diagonal][j]] ^ c1, 12)
            a2: uint32_t = a1 + b1
            o.state[QR_A[diagonal][j]] = a2
            o.state[QR_B[diagonal][j]] = b1
            o.state[QR_C[diagonal][j]] = c1
            o.state[QR_D[diagonal][j]] = rotl(d1 ^ a2, 8)
        return o

    return open_round


open_column_round = make_open_round(0)
open_diagonal_round = make_open_round(1)


def make_round_stage(diagonal, open_round):
    """The register after an open round of the other kind, then this round."""
    previous = 1 - diagonal

    @hw_func
    def round_stage(s: chacha20_state) -> chacha20_state:
        """s, the previous round, open: its c + d into the DSPs' P registers,
        a, b and d into flops. Then b's last XOR, and this round, left open."""
        a_r: Reg[uint32_t[QR_COUNT], NO_RESET]
        b_r: Reg[uint32_t[QR_COUNT], NO_RESET]
        d_r: Reg[uint32_t[QR_COUNT], NO_RESET]
        closed: chacha20_state
        for j in range(QR_COUNT):
            c2: uint32_t = dsp_add_p(s.state[QR_C[previous][j]], s.state[QR_D[previous][j]])
            closed.state[QR_A[previous][j]] = a_r[j]
            closed.state[QR_B[previous][j]] = rotl(b_r[j] ^ c2, 7)
            closed.state[QR_C[previous][j]] = c2
            closed.state[QR_D[previous][j]] = d_r[j]
            a_r[j] = s.state[QR_A[previous][j]]
            b_r[j] = s.state[QR_B[previous][j]]
            d_r[j] = s.state[QR_D[previous][j]]
        return open_round(closed)

    return round_stage


column_round_stage = make_round_stage(0, open_column_round)
diagonal_round_stage = make_round_stage(1, open_diagonal_round)


@hw_func
def close_diagonal_round(s: chacha20_state) -> chacha20_state:
    """An open diagonal round's last adds and XORs, in the fabric."""
    o: chacha20_state = s
    for j in range(QR_COUNT):
        c2: uint32_t = s.state[QR_C[1][j]] + s.state[QR_D[1][j]]
        o.state[QR_B[1][j]] = rotl(s.state[QR_B[1][j]] ^ c2, 7)
        o.state[QR_C[1][j]] = c2
    return o


def make_two_pass_pipeline(in_t, out_t, start_func, finish_func):
    """ChaCha20's block pipeline with half the rounds, as a valid/ready stream.

    Same ports and metadata as make_stream_auto_pipeline(): stream_in_if,
    stream_out_if, .max_in_flight. start_func(in_t) gives a block's initial
    state, finish_func(in_t, state after 20 rounds) its out_t.

    The stages never stall, so a block's place follows from its time: it
    starts its second pass ROUND_STAGES clocks after its first, and its result
    comes TWO_PASS_LATENCY clocks after it was accepted. Results keep the
    order of the blocks. A second pass always goes first; ready is low in the
    one clock before it, so a new block never meets it. The block itself waits
    in a small RAM, used as a delay line: it is written every clock and read
    TWO_PASS_LATENCY words behind.
    """
    in_if_t = make_stream_interface(in_t)
    out_if_t = make_stream_interface(out_t)
    result_fifo = make_fifo(out_t, TWO_PASS_MAX_IN_FLIGHT - 1)
    delay_ram = make_ram(in_t, DELAY_WORDS, ports=("w", "r"), read_latency=0)
    delay_address_t = make_uint_t((DELAY_WORDS - 1).bit_length())
    in_flight_t = make_uint_t(TWO_PASS_MAX_IN_FLIGHT.bit_length())

    @struct
    class two_pass_pipeline_t(NamedTuple):
        stream_in_if: in_if_t.fb_t
        stream_out_if: out_if_t.fwd_t

    @hw_func
    def two_pass_pipeline(
        stream_in_if: in_if_t.fwd_t, stream_out_if: out_if_t.fb_t
    ) -> two_pass_pipeline_t:
        o: two_pass_pipeline_t
        in_flight: Reg[in_flight_t]  # accepted and not yet read out of the FIFO
        ready: Reg[uint1_t]
        write_address: Reg[delay_address_t]
        read_address: Reg[delay_address_t] = DELAY_WORDS - TWO_PASS_LATENCY
        new_valid: Reg[uint1_t]
        new_state: Reg[chacha20_state, NO_RESET]
        # The state after the last round of a pass. The registers between the
        # rounds are in the round stages.
        last_state: Reg[chacha20_state, NO_RESET]
        first_pass: Reg[uint1_t[ROUND_STAGES]]
        second_pass: Reg[uint1_t[ROUND_STAGES]]
        LAST = ROUND_STAGES - 1

        o.stream_in_if.ready = ready
        accepted: uint1_t = stream_in_if.stream.valid & ready

        waited = delay_ram(
            delay_ram.p0_in_t(
                addr=write_address, wr_data=stream_in_if.stream.data, wr_en=1, valid=1
            ),
            delay_ram.p1_in_t(addr=read_address, valid=1),
        )
        write_address += 1
        read_address += 1
        f = result_fifo(
            stream_out_if.ready, finish_func(waited.p1.rd_data, last_state), second_pass[LAST]
        )
        sim_assert(~second_pass[LAST] | f.data_in_ready, "ChaCha20 result FIFO overflow")
        o.stream_out_if.stream.data = f.data_out
        o.stream_out_if.stream.valid = f.data_out_valid
        retired: uint1_t = f.data_out_valid & stream_out_if.ready

        # The clock after next belongs to a second pass, or may take a new block.
        second_pass_next: uint1_t = first_pass[LAST - 2]
        ready = (in_flight < TWO_PASS_MAX_IN_FLIGHT) & ~second_pass_next
        if accepted & ~retired:
            ready = (in_flight < (TWO_PASS_MAX_IN_FLIGHT - 1)) & ~second_pass_next
            in_flight += 1
        elif retired & ~accepted:
            ready = ~second_pass_next
            in_flight -= 1

        again: uint1_t = first_pass[LAST]
        sim_assert(~(new_valid & again), "a new block meets a second pass")
        state: chacha20_state = new_state
        if again:
            state = last_state
        # Stage k computes round k of the pass; from stage 1 on, a stage
        # starts with the register after the round before.
        rounds: chacha20_state = open_column_round(state)
        for k in range(1, ROUND_STAGES):
            if k % 2:
                rounds = diagonal_round_stage(rounds)
            else:
                rounds = column_round_stage(rounds)
        last_state = close_diagonal_round(rounds)
        # Last stage first: each one takes its predecessor's old value.
        for k in range(LAST, 0, -1):
            first_pass[k] = first_pass[k - 1]
            second_pass[k] = second_pass[k - 1]
        first_pass[0] = new_valid
        second_pass[0] = again
        new_state = start_func(stream_in_if.stream.data)
        new_valid = accepted
        return o

    # Plain elaboration metadata for buffer sizing and reports.
    two_pass_pipeline.in_if_t = in_if_t
    two_pass_pipeline.out_if_t = out_if_t
    two_pass_pipeline.passes = 2
    two_pass_pipeline.core_latency = TWO_PASS_LATENCY - 2  # without the input and output clocks
    two_pass_pipeline.max_in_flight = TWO_PASS_MAX_IN_FLIGHT
    return two_pass_pipeline


def make_block_pipeline(in_t, out_t, body_func, start_func, finish_func, *, name):
    """The selected profile's block pipeline: CHACHA20_PASSES of wireguard_env."""
    if wireguard_env.CHACHA20_PASSES == 2:
        return make_two_pass_pipeline(in_t, out_t, start_func, finish_func)
    pipeline = make_stream_auto_pipeline(body_func, name=name)
    pipeline.passes = 1
    pipeline.core_latency = pipeline.auto_pipeline.latency
    return pipeline


# The independent input/output FSMs process the key block before payload blocks.
@enum
class chacha20_state_t:
    POLY_KEY = auto()
    PLAINTEXT = auto()


# State histogram labels in enum declaration order.
CHACHA20_STATE_NAMES = tuple(chacha20_state_t.__members__)


# Convert between 512-bit blocks and the selected AEAD bus width.
_block_beats = CHACHA20_BLOCK_SIZE // AEAD_BEAT_BYTES
aead_to_axis512 = make_dwidth_widen(uint8_t, AEAD_BEAT_BYTES, _block_beats)
axis512_to_aead = make_dwidth_narrow(uint8_t, AEAD_BEAT_BYTES, _block_beats)


@struct
class chacha20_fsm_t(NamedTuple):
    # Input ports return ready; output ports return their streams.
    params_if: chacha20_params_if_t.fb_t
    axis_in_if: aead_axis_if_t.fb_t
    key_if: poly1305_key_stream_if_t.fwd_t
    axis_out_if: aead_axis_if_t.fwd_t
    to_pipeline_if: chacha20_loop_body_stream_if_t.fwd_t
    from_pipeline_if: axis512_if_t.fb_t


@hw_func
def chacha20_fsm(
    # Inputs: the packets' key and nonce in packet order (#32), one entry per
    # packet, taken when its last block is in the pipeline
    params_if: chacha20_params_if_t.fwd_t,
    axis_in_if: aead_axis_if_t.fwd_t,
    key_if: poly1305_key_stream_if_t.fb_t,
    axis_out_if: aead_axis_if_t.fb_t,
    to_pipeline_if: chacha20_loop_body_stream_if_t.fb_t,
    from_pipeline_if: axis512_if_t.fwd_t,
) -> chacha20_fsm_t:
    o: chacha20_fsm_t
    o.params_if.ready = 0

    # INPUT SIDE FSM
    # Puts poly1305_key_gen blocks=0,count=0 followed by plaintext into pipeline

    # Pipeline input muxing FSM
    input_side_state: Reg[chacha20_state_t]
    block_count: Reg[uint32_t]
    # Sample state before this cycle's transitions.
    perf_taps.state("chacha20.in_state", input_side_state, CHACHA20_STATE_NAMES)
    # Default no input into width conversion
    dwidth_conv_data_in: aead_axis_if_t.stream_t = aead_stream_null()
    o.axis_in_if.ready = 0
    # Default no input into pipeline
    o.to_pipeline_if.stream = chacha20_loop_body_stream_null()
    # Attach this packet's parameters and the current block counter.
    o.to_pipeline_if.stream.data.key = params_if.stream.data.key
    o.to_pipeline_if.stream.data.nonce = params_if.stream.data.nonce
    o.to_pipeline_if.stream.data.counter = block_count
    # Default not outputting poly key
    o.key_if.stream = poly1305_key_stream_null()

    # Convert input axis to 512b
    # Input axis into dwidth conv default gated until in plaintext state
    dwidth_conv_data_in.data = axis_in_if.stream.data
    if input_side_state == chacha20_state_t.PLAINTEXT:
        dwidth_conv_data_in.valid = axis_in_if.stream.valid
    block_in_ready: Feedback[uint1_t]
    in_to_block = aead_to_axis512(
        narrow_in_if=aead_axis_if_t.fwd_t(dwidth_conv_data_in),
        wide_out_if=axis512_if_t.fb_t(block_in_ready),
    )
    block_in_stream: axis512_if_t.stream_t = in_to_block.wide_out_if.stream
    # Default not ready for incoming blocks
    block_in_ready = 0
    # Input axis into dwidth conv default gated until in plaintext state
    if input_side_state == chacha20_state_t.PLAINTEXT:
        o.axis_in_if = in_to_block.narrow_in_if

    match input_side_state:
        case chacha20_state_t.POLY_KEY:
            # Wait for incoming plaintext
            # (the packet's key and nonce are queued with its first beat)
            if (axis_in_if.stream.valid | block_in_stream.valid) & params_if.stream.valid:
                # Do poly1305_key_gen, use counter 0 and generate a block
                # Start by putting zero data and block_count=0 into chacha pipeline
                for i in range(CHACHA20_BLOCK_SIZE):
                    o.to_pipeline_if.stream.data.axis_in.frag.data[i] = 0
                    o.to_pipeline_if.stream.data.axis_in.frag.keep[i] = 1
                o.to_pipeline_if.stream.valid = 1
                # Wait until data accepted into pipeline
                if to_pipeline_if.ready:
                    block_count = block_count + 1
                    # then allow a packet of plaintext to flow into the pipeline
                    input_side_state = chacha20_state_t.PLAINTEXT
        case chacha20_state_t.PLAINTEXT:
            o.to_pipeline_if.stream.data.axis_in = block_in_stream.data
            o.to_pipeline_if.stream.valid = block_in_stream.valid
            block_in_ready = to_pipeline_if.ready  # FEEDBACK
            if o.to_pipeline_if.stream.valid & to_pipeline_if.ready:
                block_count = block_count + 1
                # if this was last block into pipeline then reset counter and poly key next
                if o.to_pipeline_if.stream.data.axis_in.eod[0]:
                    block_count = 0
                    input_side_state = chacha20_state_t.POLY_KEY
                    # the packet is in: its key and nonce are done with
                    o.params_if.ready = 1

    # Output side FSM
    # Get poly1305_key_gen data or ciphertext out of pipeline

    # Pipeline output demuxing FSM
    output_side_state: Reg[chacha20_state_t]
    perf_taps.state("chacha20.out_state", output_side_state, CHACHA20_STATE_NAMES)
    # Default not ready for pipeline output
    o.from_pipeline_if.ready = 0
    # Default no block and no key going out: the state gates their valids only
    block_to_out_axis_in: axis512_if_t.stream_t = axis512_stream_null()
    block_to_out_axis_in.data = from_pipeline_if.stream.data
    # First 32 bytes of the key block become the Poly1305 key
    poly_key_bytes: uint8_t[POLY1305_KEY_SIZE]
    for i in range(POLY1305_KEY_SIZE):
        poly_key_bytes[i] = from_pipeline_if.stream.data.frag.data[i]
    o.key_if.stream.data = array_to_uint_le(poly_key_bytes)
    block_to_out_axis_in_ready: Feedback[uint1_t]
    match output_side_state:
        case chacha20_state_t.POLY_KEY:
            # Wait for the poly key cycle of data to come out of the pipeline
            # it goes out the poly1305_key output stream
            o.key_if.stream.valid = from_pipeline_if.stream.valid
            o.from_pipeline_if.ready = key_if.ready
            # When output of key happens move on to plaintext
            if o.key_if.stream.valid & key_if.ready:
                output_side_state = chacha20_state_t.PLAINTEXT
        case chacha20_state_t.PLAINTEXT:
            # Wait for the last cycle of ciphertext data to come out of the pipeline
            block_to_out_axis_in.valid = from_pipeline_if.stream.valid
            o.from_pipeline_if.ready = block_to_out_axis_in_ready
            if from_pipeline_if.stream.valid & o.from_pipeline_if.ready:
                # If this was last block then reset state
                if from_pipeline_if.stream.data.eod[0]:
                    output_side_state = chacha20_state_t.POLY_KEY

    # Convert pipeline output back to the selected AEAD bus width.
    block_to_out = axis512_to_aead(
        wide_in_if=axis512_if_t.fwd_t(block_to_out_axis_in),
        narrow_out_if=axis_out_if,
    )
    o.axis_out_if = block_to_out.narrow_out_if
    block_to_out_axis_in_ready = block_to_out.wide_in_if.ready  # FEEDBACK

    # Sample handshakes after all output assignments.
    perf_taps.hs(
        "chacha20.axis_in",
        axis_in_if.stream.valid,
        o.axis_in_if.ready,
        axis_in_if.stream.data.frag.keep,
    )
    perf_taps.hs(
        "chacha20.axis_out",
        o.axis_out_if.stream.valid,
        axis_out_if.ready,
        o.axis_out_if.stream.data.frag.keep,
    )
    # Payload output waits until Poly1305 accepts the packet's key.
    perf_taps.hs("chacha20.key_out", o.key_if.stream.valid, key_if.ready)
    # Launch/retire against the (possibly shared) compute pipeline.
    perf_taps.hs(
        "chacha20.to_pipeline", o.to_pipeline_if.stream.valid, to_pipeline_if.ready
    )
    # One cover event per packet: its last block enters the pipeline, either
    # full (length a multiple of 64) or partial. Only a payload block carries eod.
    perf_taps.hs(
        "cover.chacha.last_aligned",
        o.to_pipeline_if.stream.valid
        & o.to_pipeline_if.stream.data.axis_in.eod[0]
        & o.to_pipeline_if.stream.data.axis_in.frag.keep[CHACHA20_BLOCK_SIZE - 1],
        to_pipeline_if.ready,
    )
    perf_taps.hs(
        "cover.chacha.last_partial",
        o.to_pipeline_if.stream.valid
        & o.to_pipeline_if.stream.data.axis_in.eod[0]
        & ~o.to_pipeline_if.stream.data.axis_in.frag.keep[CHACHA20_BLOCK_SIZE - 1],
        to_pipeline_if.ready,
    )
    perf_taps.hs(
        "chacha20.from_pipeline",
        from_pipeline_if.stream.valid,
        o.from_pipeline_if.ready,
    )
    return o


# Each call site gets a private pipeline and FSM state.
pipeline_func = make_block_pipeline(
    chacha20_loop_body_in_t, axis512_frag_t,
    chacha20_loop_body, chacha20_start, chacha20_finish, name="chacha20",
)


@interface
class chacha20_ports(NamedTuple):
    """Output ports of the ChaCha20 interface function."""

    key_if: poly1305_key_stream_if_t
    axis_out_if: aead_axis_if_t


# The interface function generates feedback wiring for the pipeline result
# and reverse ready signals.
def chacha20_if_wiring(
    params_if: chacha20_params_if_t,
    axis_in_if: aead_axis_if_t,
) -> chacha20_ports:
    fsm_out = chacha20_fsm(
        params_if=params_if, axis_in_if=axis_in_if, from_pipeline_if=pipe.stream_out_if
    )
    pipe = pipeline_func(stream_in_if=fsm_out.to_pipeline_if)
    return chacha20_ports(key_if=fsm_out.key_if, axis_out_if=fsm_out.axis_out_if)


# Shared-pipeline adapters use the same return_t contract as this definition.
chacha20_if_func = make_hw_func_from_interface_func(chacha20_if_wiring)
chacha20_if_func.pipeline_func = pipeline_func
