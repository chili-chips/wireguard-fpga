# SPDX-FileCopyrightText: 2026 Julian Kemmerer
# SPDX-FileCopyrightText: 2026 Chili.CHIPS
#
# SPDX-License-Identifier: BSD-3-Clause

# pyright: reportInvalidTypeForm=none
"""Frame 128- and 256-bit ciphertext streams for Poly1305:
AAD || padding || ciphertext || padding || AAD length || ciphertext length

Pypeline port of ../pipelinec_build/src/prep_auth_data/prep_auth_data.h and
prep_auth_data.c.
"""
import wireguard_env  # noqa: F401

from enum import auto

from pypeline import (
    NamedTuple,
    struct,
    enum,
    hw_func,
    Reg,
    NO_RESET,
    uint1_t,
    uint8_t,
    uint16_t,
    make_uint_t,
    sim_assert,
)

from stream import stream_perf_probe as perf_taps

import aead_types
from aead_types import (
    AAD_MAX_LEN,
    aad_params_if_t,
    axis128_if_t,
    axis128_stream_null,
    aead_axis_if_t,
    aead_stream_null,
    aead_keep_count,
)


@enum
class prep_auth_data_state_t:
    IDLE = auto()
    AAD_STATE = auto()
    CIPHERTEXT = auto()
    LENGTHS = auto()


# State histogram labels in declaration order.
PREP_AUTH_DATA_STATE_NAMES = tuple(prep_auth_data_state_t.__members__)


@struct
class prep_auth_data_fsm_t(NamedTuple):
    aad_if: aad_params_if_t.fb_t  # taken with the packet
    axis_in_if: axis128_if_t.fb_t  # input port's reverse half
    axis_if: axis128_if_t.fwd_t  # output port's feedforward half


@hw_func
def prep_auth_data_fsm(
    aad_if: aad_params_if_t.fwd_t,  # the packets' AAD in packet order (#32)
    axis_in_if: axis128_if_t.fwd_t,
    axis_if: axis128_if_t.fb_t,
) -> prep_auth_data_fsm_t:
    o: prep_auth_data_fsm_t
    state: Reg[prep_auth_data_state_t]
    aad_reg: Reg[uint8_t[AAD_MAX_LEN], NO_RESET]
    aad_length: Reg[uint8_t]
    counter: Reg[uint16_t]
    # Sample the occupied state before transitions (simulation only).
    perf_taps.state("prep.fsm", state, PREP_AUTH_DATA_STATE_NAMES)

    # No input transfer or output by default.
    o.aad_if.ready = 0
    o.axis_in_if.ready = 0
    o.axis_if.stream = axis128_stream_null()

    match state:
        case prep_auth_data_state_t.IDLE:
            # Wait for ciphertext, holding it until any AAD has been emitted.
            # The packet's AAD is queued with its first beat: take it.
            if axis_in_if.stream.valid & aad_if.stream.valid:
                o.aad_if.ready = 1
                aad_length = aad_if.stream.data.aad_len
                if aad_if.stream.data.aad_len > 0:
                    aad_reg = aad_if.stream.data.aad
                    counter = aad_if.stream.data.aad_len
                    state = prep_auth_data_state_t.AAD_STATE
                else:
                    state = prep_auth_data_state_t.CIPHERTEXT
                    counter = 0
        case prep_auth_data_state_t.AAD_STATE:
            # Emit up to 16 AAD bytes, zero-padded to a full block.
            for i in range(16):
                if counter > i:
                    o.axis_if.stream.data.frag.data[i] = aad_reg[i]
                o.axis_if.stream.data.frag.keep[i] = 1
            o.axis_if.stream.valid = 1

            if o.axis_if.stream.valid & axis_if.ready:
                if counter > 16:
                    # Shift the next AAD bytes to the bottom of the array.
                    for i in range(AAD_MAX_LEN - 16):
                        aad_reg[i] = aad_reg[i + 16]
                    counter = counter - 16
                else:
                    state = prep_auth_data_state_t.CIPHERTEXT
                    counter = 0
        case prep_auth_data_state_t.CIPHERTEXT:
            # Forward ciphertext, zero-padding unused bytes to a full block.
            o.axis_if = axis_in_if
            o.axis_in_if.ready = axis_if.ready
            # The lengths block, not ciphertext, ends the authentication stream.
            o.axis_if.stream.data.eod[0] = 0
            for i in range(16):
                o.axis_if.stream.data.frag.keep[i] = 1
                if ~axis_in_if.stream.data.frag.keep[i]:
                    o.axis_if.stream.data.frag.data[i] = 0

            # Count transferred ciphertext bytes, excluding padding.
            if axis_in_if.stream.valid & o.axis_in_if.ready:
                counter = counter + aead_types.axis128_keep_count(axis_in_if.stream.data.frag)
                if axis_in_if.stream.data.eod[0]:
                    state = prep_auth_data_state_t.LENGTHS
        case prep_auth_data_state_t.LENGTHS:
            # Two little-endian 64-bit byte lengths fill the final block.
            pos = 0
            # AAD length
            for i in range(8):
                o.axis_if.stream.data.frag.data[pos] = aad_length >> (i * 8)
                o.axis_if.stream.data.frag.keep[pos] = 1
                pos += 1
            # Ciphertext length
            for i in range(8):
                o.axis_if.stream.data.frag.data[pos] = counter >> (i * 8)
                o.axis_if.stream.data.frag.keep[pos] = 1
                pos += 1
            o.axis_if.stream.data.eod[0] = 1
            o.axis_if.stream.valid = 1

            if o.axis_if.stream.valid & axis_if.ready:
                state = prep_auth_data_state_t.IDLE

    # Simulation-only handshake probes at the formatter boundaries.
    perf_taps.hs(
        "prep.axis_in",
        axis_in_if.stream.valid,
        o.axis_in_if.ready,
        axis_in_if.stream.data.frag.keep,
    )
    perf_taps.hs(
        "prep.axis_out",
        o.axis_if.stream.valid,
        axis_if.ready,
        o.axis_if.stream.data.frag.keep,
    )
    return o


count_t = make_uint_t(3)


@enum
class state_t:
    IDLE = auto()
    AAD_STATE = auto()
    CIPHERTEXT = auto()
    LENGTHS = auto()
    DRAIN = auto()


@struct
class block_t(NamedTuple):
    data: uint8_t[16]
    last: uint1_t


@struct
class result_t(NamedTuple):
    aad_if: aad_params_if_t.fb_t
    axis_in_if: aead_axis_if_t.fb_t
    axis_if: aead_axis_if_t.fwd_t


@hw_func
def prep_auth_data_wide(
    aad_if: aad_params_if_t.fwd_t,  # the packets' AAD in packet order (#32)
    axis_in_if: aead_axis_if_t.fwd_t,
    axis_if: aead_axis_if_t.fb_t,
) -> result_t:
    state: Reg[state_t]
    aad_reg: Reg[uint8_t[AAD_MAX_LEN], NO_RESET]
    aad_length: Reg[uint8_t]
    ct_length: Reg[uint16_t]
    # Queue complete authentication blocks across AAD/ciphertext/length phases.
    blocks: Reg[block_t[4], NO_RESET]
    count: Reg[count_t]
    o: result_t
    o.axis_if.stream = aead_stream_null()
    o.aad_if.ready = 0
    o.axis_in_if.ready = 0
    # Probes sample the registers before this cycle's transitions (simulation
    # only, no hardware). A packet with an odd block count ends in a single
    # block; a full queue is a timing corner.
    perf_taps.state("prep.fsm", state, tuple(state_t.__members__))
    perf_taps.hs("cover.prep.final_single", (count == 1) & blocks[0].last, axis_if.ready)
    perf_taps.hs("cover.prep.queue_full", count == 4, 1)

    # Emit a pair, or a single final block when the packet has an odd count.
    pop: count_t = 0
    if count >= 2:
        o.axis_if.stream.valid = 1
        o.axis_if.stream.data.eod[0] = blocks[1].last
        for j in range(16):
            o.axis_if.stream.data.frag.data[j] = blocks[0].data[j]
            o.axis_if.stream.data.frag.data[j + 16] = blocks[1].data[j]
            o.axis_if.stream.data.frag.keep[j] = 1
            o.axis_if.stream.data.frag.keep[j + 16] = 1
        if axis_if.ready:
            pop = 2
    elif (count == 1) & blocks[0].last:
        o.axis_if.stream.valid = 1
        o.axis_if.stream.data.eod[0] = 1
        for j in range(16):
            o.axis_if.stream.data.frag.data[j] = blocks[0].data[j]
            o.axis_if.stream.data.frag.keep[j] = 1
        if axis_if.ready:
            pop = 1

    # Reuse slots freed by an output transfer in this cycle.
    remaining: count_t = count - pop
    incoming: block_t[2]
    push: count_t = 0
    nbytes = aead_keep_count(axis_in_if.stream.data.frag)
    match state:
        case state_t.IDLE:
            # The packet's AAD is queued with its first beat: take it.
            if axis_in_if.stream.valid & aad_if.stream.valid:
                o.aad_if.ready = 1
                sim_assert(
                    aad_if.stream.data.aad_len <= AAD_MAX_LEN, "AAD exceeds supported size"
                )
                aad_reg = aad_if.stream.data.aad
                aad_length = aad_if.stream.data.aad_len
                ct_length = 0
                if aad_if.stream.data.aad_len > 0:
                    state = state_t.AAD_STATE
                else:
                    state = state_t.CIPHERTEXT
        case state_t.AAD_STATE:
            if remaining <= 2:
                push = 1
                if aad_length > 16:
                    push = 2
                for j in range(16):
                    incoming[0].data[j] = 0
                    incoming[1].data[j] = 0
                    if aad_length > j:
                        incoming[0].data[j] = aad_reg[j]
                    if aad_length > j + 16:
                        incoming[1].data[j] = aad_reg[j + 16]
                state = state_t.CIPHERTEXT
        case state_t.CIPHERTEXT:
            # Reserve room for both halves without depending on source valid.
            o.axis_in_if.ready = remaining <= 2
            if axis_in_if.stream.valid & o.axis_in_if.ready:
                sim_assert(nbytes > 0, "Empty ciphertext frame")
                sim_assert(
                    (nbytes == 32) | axis_in_if.stream.data.eod[0],
                    "Partial nonfinal ciphertext beat",
                )
                push = 1
                if nbytes > 16:
                    push = 2
                for j in range(16):
                    incoming[0].data[j] = 0
                    incoming[1].data[j] = 0
                    if axis_in_if.stream.data.frag.keep[j]:
                        incoming[0].data[j] = axis_in_if.stream.data.frag.data[j]
                    if axis_in_if.stream.data.frag.keep[j + 16]:
                        incoming[1].data[j] = axis_in_if.stream.data.frag.data[j + 16]
                ct_length += nbytes
                if axis_in_if.stream.data.eod[0]:
                    state = state_t.LENGTHS
        case state_t.LENGTHS:
            if remaining < 4:
                push = 1
                # Two little-endian 64-bit byte lengths form the final block.
                for j in range(8):
                    incoming[0].data[j] = aad_length >> (8 * j)
                    incoming[0].data[j + 8] = ct_length >> (8 * j)
                incoming[0].last = 1
                state = state_t.DRAIN
        case state_t.DRAIN:
            # Finish this packet before accepting the next packet's AAD.
            if remaining == 0:
                state = state_t.IDLE

    # Shift out transferred blocks, then append new blocks at constant indices.
    shifted: block_t[4]
    for k in range(4):
        shifted[k] = blocks[k]
        if pop == 2:
            if k < 2:
                shifted[k] = blocks[k + 2]
        elif pop == 1:
            if k < 3:
                shifted[k] = blocks[k + 1]
    for k in range(4):
        if (push > 0) & (remaining == k):
            shifted[k] = incoming[0]
        if (push == 2) & (remaining + 1 == k):
            shifted[k] = incoming[1]
        blocks[k] = shifted[k]
    count = remaining + push
    sim_assert(count <= 4, "Authentication formatter queue overflow")

    # Simulation-only handshake probes.
    perf_taps.hs(
        "prep.axis_in",
        axis_in_if.stream.valid,
        o.axis_in_if.ready,
        axis_in_if.stream.data.frag.keep,
    )
    perf_taps.hs(
        "prep.axis_out",
        o.axis_if.stream.valid,
        axis_if.ready,
        o.axis_if.stream.data.frag.keep,
    )
    return o
