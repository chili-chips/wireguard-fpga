# SPDX-FileCopyrightText: 2026 Julian Kemmerer
# SPDX-FileCopyrightText: 2026 Chili.CHIPS
#
# SPDX-License-Identifier: BSD-3-Clause

# pyright: reportInvalidTypeForm=none
"""Compare Poly1305 tags and hold plaintext until its verdict arrives.

The comparator and plaintext release state machines stay independently
decoupled by their ready/valid verdict stream.
"""
import wireguard_env  # noqa: F401

from enum import auto

from pypeline import (
    NamedTuple,
    struct,
    hw_func,
    Reg,
    NO_RESET,
    Feedback,
    enum,
    uint1_t,
    initial,
    sim_output,
)

from stream import stream_perf_probe as perf_taps

from aead_types import (
    aead_axis_if_t,
    aead_axis_frag_t,
    poly1305_auth_tag_uint_t,
    poly1305_auth_tag_stream_if_t,
    uint1_stream_if_t,
    uint1_stream_null,
    make_aead_fifo,
)


@enum
class wait_to_verify_state_t:
    WAIT_TO_VERIFY_BIT = auto()
    OUTPUT_PLAINTEXT = auto()


# Declaration order matches the state histogram values.
WAIT_TO_VERIFY_STATE_NAMES = tuple(wait_to_verify_state_t.__members__)


@struct
class wait_to_verify_out_t(NamedTuple):
    axis_in_if: aead_axis_if_t.fb_t
    verify_bit_if: uint1_stream_if_t.fb_t
    axis_out_if: aead_axis_if_t.fwd_t
    is_verified_out: uint1_t  # plain sideband, no reverse companion


def make_wait_to_verify(depth=128, *, sizing=None, stream=False):
    """Define a plaintext buffer with the caller's FIFO depth and sizing metadata.

    stream=False: a packet's plaintext leaves only after its verdict, the
    verdict on every beat. stream=True (DECRYPT_STREAM): every beat but the
    packet's last leaves at once, with is_verified_out 0; the last waits for
    the verdict and carries it. The FIFO keeps its depth either way.
    """
    if type(depth) is not int or depth < 2:
        raise ValueError("Verification FIFO memory depth must be an integer >= 2")
    verify_fifo_func = make_aead_fifo(
        aead_axis_frag_t, depth, "verify_fifo", "decrypt", sizing=sizing
    )
    if stream:
        return _make_stream_to_verify(verify_fifo_func)
    # Simulation check: each output packet must have an accepted verdict.
    checked = {"verdicts": 0, "packets": 0}

    @initial(sim=True)
    def reset_verdict_check():
        checked.update(verdicts=0, packets=0)

    @sim_output
    def check_verdict_order(
        verdict_valid, verdict_ready, output_valid, output_ready, output_last
    ):
        if verdict_valid and verdict_ready:
            checked["verdicts"] += 1
        if output_valid:
            assert checked["verdicts"] > checked["packets"], (
                "Plaintext exposed before its verdict"
            )
            if output_ready and output_last:
                checked["packets"] += 1

    @hw_func
    def wait_to_verify(
        axis_in_if: aead_axis_if_t.fwd_t,
        verify_bit_if: uint1_stream_if_t.fwd_t,
        axis_out_if: aead_axis_if_t.fb_t,
    ) -> wait_to_verify_out_t:
        o: wait_to_verify_out_t
        state: Reg[wait_to_verify_state_t]
        # Sample before transitions; WAIT_TO_VERIFY_BIT also includes idle time.
        perf_taps.state("wtv.fsm", state, WAIT_TO_VERIFY_STATE_NAMES)
        tags_match_reg: Reg[uint1_t]

        # Close the FIFO data/ready feedback through the FSM.
        verify_fifo_in_ready: Feedback[uint1_t]
        verify_fifo_out: Feedback[aead_axis_if_t.stream_t]

        # Accept plaintext whenever the FIFO has room, in either state.
        verify_fifo_in_s: aead_axis_if_t.stream_t = axis_in_if.stream
        o.axis_in_if.ready = verify_fifo_in_ready

        # The FSM gates FIFO consumption and output validity.
        o.axis_out_if.stream = verify_fifo_out

        o.verify_bit_if.ready = 0
        verify_fifo_out_ready_s: uint1_t = 0
        o.axis_out_if.stream.valid = 0
        o.is_verified_out = 0

        # Timing corners, sampled before the transitions (simulation only): the
        # verdict arrives before or after the packet's plaintext is buffered, and
        # the next verdict waits while the current packet drains.
        perf_taps.hs(
            "cover.wtv.verdict_first",
            (state == wait_to_verify_state_t.WAIT_TO_VERIFY_BIT)
            & verify_bit_if.stream.valid
            & ~verify_fifo_out.valid,
            1,
        )
        perf_taps.hs(
            "cover.wtv.verdict_last",
            (state == wait_to_verify_state_t.WAIT_TO_VERIFY_BIT)
            & verify_bit_if.stream.valid
            & verify_fifo_out.valid,
            1,
        )
        perf_taps.hs(
            "cover.wtv.verdict_wait",
            (state == wait_to_verify_state_t.OUTPUT_PLAINTEXT) & verify_bit_if.stream.valid,
            1,
        )

        match state:
            case wait_to_verify_state_t.WAIT_TO_VERIFY_BIT:
                # Hold plaintext until this packet's verdict is accepted.
                verify_fifo_out_ready_s = 0
                o.axis_out_if.stream.valid = 0
                o.verify_bit_if.ready = 1

                if verify_bit_if.stream.valid:
                    tags_match_reg = verify_bit_if.stream.data
                    state = wait_to_verify_state_t.OUTPUT_PLAINTEXT
            case wait_to_verify_state_t.OUTPUT_PLAINTEXT:
                # Forward the packet with a constant verdict on every valid beat.
                verify_fifo_out_ready_s = axis_out_if.ready
                o.axis_out_if.stream.valid = verify_fifo_out.valid
                o.is_verified_out = tags_match_reg

                if o.axis_out_if.stream.valid & axis_out_if.ready:
                    if o.axis_out_if.stream.data.eod[0]:
                        state = wait_to_verify_state_t.WAIT_TO_VERIFY_BIT

                # Accept the next verdict only after this packet has drained.
                o.verify_bit_if.ready = 0

        fifo_result = verify_fifo_func(
            in_stream_if=aead_axis_if_t.fwd_t(verify_fifo_in_s),
            out_stream_if=aead_axis_if_t.fb_t(verify_fifo_out_ready_s),
        )
        verify_fifo_out = fifo_result.out_stream_if.stream
        verify_fifo_in_ready = fifo_result.in_stream_if.ready

        # Sample handshakes after all output assignments.
        perf_taps.hs(
            "wtv.axis_in",
            axis_in_if.stream.valid,
            o.axis_in_if.ready,
            axis_in_if.stream.data.frag.keep,
        )
        perf_taps.hs(
            "wtv.axis_out",
            o.axis_out_if.stream.valid,
            axis_out_if.ready,
            o.axis_out_if.stream.data.frag.keep,
        )
        perf_taps.hs("wtv.verify_bit", verify_bit_if.stream.valid, o.verify_bit_if.ready)
        check_verdict_order(
            verify_bit_if.stream.valid,
            o.verify_bit_if.ready,
            o.axis_out_if.stream.valid,
            axis_out_if.ready,
            o.axis_out_if.stream.data.eod[0],
        )
        return o

    return wait_to_verify


def _make_stream_to_verify(verify_fifo_func):
    """Release plaintext before its verdict, holding each packet's last beat.

    The verdict stream stays in packet order: the last beat of a packet takes
    the oldest verdict, and the verdict is accepted with that beat. No state
    of its own beyond the FIFO.
    """
    # Simulation check: a packet's last beat leaves only with its verdict.
    @sim_output
    def check_last_has_verdict(verdict_valid, output_valid, output_last):
        if output_valid and output_last:
            assert verdict_valid, "Last plaintext beat released before its verdict"

    @hw_func
    def stream_to_verify(
        axis_in_if: aead_axis_if_t.fwd_t,
        verify_bit_if: uint1_stream_if_t.fwd_t,
        axis_out_if: aead_axis_if_t.fb_t,
    ) -> wait_to_verify_out_t:
        o: wait_to_verify_out_t

        # Close the FIFO data/ready feedback through the release logic.
        verify_fifo_in_ready: Feedback[uint1_t]
        verify_fifo_out: Feedback[aead_axis_if_t.stream_t]

        # Accept plaintext whenever the FIFO has room.
        verify_fifo_in_s: aead_axis_if_t.stream_t = axis_in_if.stream
        o.axis_in_if.ready = verify_fifo_in_ready

        # A packet's last beat goes only with its verdict; the others at once.
        last: uint1_t = verify_fifo_out.data.eod[0]
        go: uint1_t = ~last | verify_bit_if.stream.valid
        o.axis_out_if.stream = verify_fifo_out
        o.axis_out_if.stream.valid = verify_fifo_out.valid & go
        verify_fifo_out_ready_s: uint1_t = axis_out_if.ready & go
        o.verify_bit_if.ready = verify_fifo_out.valid & last & axis_out_if.ready
        o.is_verified_out = last & verify_bit_if.stream.data

        fifo_result = verify_fifo_func(
            in_stream_if=aead_axis_if_t.fwd_t(verify_fifo_in_s),
            out_stream_if=aead_axis_if_t.fb_t(verify_fifo_out_ready_s),
        )
        verify_fifo_out = fifo_result.out_stream_if.stream
        verify_fifo_in_ready = fifo_result.in_stream_if.ready

        # Sample handshakes after all output assignments.
        perf_taps.hs(
            "wtv.axis_in",
            axis_in_if.stream.valid,
            o.axis_in_if.ready,
            axis_in_if.stream.data.frag.keep,
        )
        perf_taps.hs(
            "wtv.axis_out",
            o.axis_out_if.stream.valid,
            axis_out_if.ready,
            o.axis_out_if.stream.data.frag.keep,
        )
        perf_taps.hs("wtv.verify_bit", verify_bit_if.stream.valid, o.verify_bit_if.ready)
        check_last_has_verdict(
            verify_bit_if.stream.valid,
            o.axis_out_if.stream.valid,
            o.axis_out_if.stream.data.eod[0],
        )
        return o

    return stream_to_verify


@enum
class poly1305_verify_state_t:
    TAKE_AUTH_TAG = auto()
    TAKE_CALC_TAG = auto()
    COMPARE_TAGS = auto()
    OUTPUT_COMPARE_RESULT = auto()


# Declaration order matches the state histogram values.
POLY1305_VERIFY_STATE_NAMES = tuple(poly1305_verify_state_t.__members__)

# One cycle per state without stalls; used by plaintext FIFO sizing.
VERIFY_HANDOFF_CYCLES = len(POLY1305_VERIFY_STATE_NAMES)


@struct
class poly1305_verify_decrypt_out_t(NamedTuple):
    auth_tag_if: poly1305_auth_tag_stream_if_t.fb_t
    calc_tag_if: poly1305_auth_tag_stream_if_t.fb_t
    tags_match_if: uint1_stream_if_t.fwd_t


@hw_func
def poly1305_verify_decrypt(
    auth_tag_if: poly1305_auth_tag_stream_if_t.fwd_t,
    calc_tag_if: poly1305_auth_tag_stream_if_t.fwd_t,
    tags_match_if: uint1_stream_if_t.fb_t,
) -> poly1305_verify_decrypt_out_t:
    o: poly1305_verify_decrypt_out_t
    state: Reg[poly1305_verify_state_t]
    # Sample state before transitions.
    perf_taps.state("verify.fsm", state, POLY1305_VERIFY_STATE_NAMES)

    auth_tag_reg: Reg[poly1305_auth_tag_uint_t, NO_RESET]
    calc_tag_reg: Reg[poly1305_auth_tag_uint_t, NO_RESET]
    tags_match_reg: Reg[uint1_t]

    o.auth_tag_if.ready = 0
    o.calc_tag_if.ready = 0
    o.tags_match_if.stream = uint1_stream_null()

    match state:
        case poly1305_verify_state_t.TAKE_AUTH_TAG:
            o.auth_tag_if.ready = 1

            if auth_tag_if.stream.valid & o.auth_tag_if.ready:
                auth_tag_reg = auth_tag_if.stream.data
                state = poly1305_verify_state_t.TAKE_CALC_TAG
        case poly1305_verify_state_t.TAKE_CALC_TAG:
            o.calc_tag_if.ready = 1

            if calc_tag_if.stream.valid & o.calc_tag_if.ready:
                calc_tag_reg = calc_tag_if.stream.data
                state = poly1305_verify_state_t.COMPARE_TAGS
        case poly1305_verify_state_t.COMPARE_TAGS:
            tags_match_reg = auth_tag_reg == calc_tag_reg
            state = poly1305_verify_state_t.OUTPUT_COMPARE_RESULT
        case poly1305_verify_state_t.OUTPUT_COMPARE_RESULT:
            # Hold the registered result until it is accepted.
            o.tags_match_if.stream.data = tags_match_reg
            o.tags_match_if.stream.valid = 1

            if tags_match_if.ready & o.tags_match_if.stream.valid:
                state = poly1305_verify_state_t.TAKE_AUTH_TAG

    # Sample handshakes after all output assignments.
    perf_taps.hs("verify.auth_tag", auth_tag_if.stream.valid, o.auth_tag_if.ready)
    perf_taps.hs("verify.calc_tag", calc_tag_if.stream.valid, o.calc_tag_if.ready)
    perf_taps.hs(
        "verify.tags_match", o.tags_match_if.stream.valid, tags_match_if.ready
    )
    return o
