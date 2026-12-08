# SPDX-FileCopyrightText: 2026 Julian Kemmerer
# SPDX-FileCopyrightText: 2026 Chili.CHIPS
#
# SPDX-License-Identifier: BSD-3-Clause

# pyright: reportInvalidTypeForm=none
"""Hardware-style checks for the 128-bit MAC and Poly1305 components.

POLY1305_TB_MODE selects mac (the 128-bit MAC: one direction's, or with
-D SHARE=poly1305 -D DATA_BITWIDTH=128 the one both directions share, both
ports at once), body (its arithmetic pipeline), arithmetic, or sharing (the
256-bit MAC's shared compute units). MAC tags come from
cryptography; component expectations use independent Python integer arithmetic. Stimulus and
assertions run in native or GHDL simulation. See poly1305_design.md#verification and
paired_path_tb.py for the native paired-MAC/framing/tag checks.
"""
import os
import sys

# Direct PypelineC entrypoint: find the bootstrap in the parent source directory.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import wireguard_env  # noqa: F401

import random
from types import SimpleNamespace

from cryptography.hazmat.primitives.poly1305 import Poly1305
from pypeline import (
    MAIN,
    PART,
    DesignParamError,
    Feedback,
    NamedTuple,
    Reg,
    hw_func,
    struct,
    param,
    uint1_t,
    uint8_t,
    uint32_t,
    array_to_uint_le,
    make_uint_t,
    sim_assert,
    sim_finish,
)
from aead_types import (
    axis128_if_t,
    poly1305_key_stream_if_t,
    poly1305_auth_tag_stream_if_t,
)
import poly1305_math as arithmetic
import poly1305_mac_pipelined as design

PART("xc7a200tffg1156-2")
MODE = param(
    "POLY1305_TB_MODE",
    "mac",
    choices=("mac", "body", "arithmetic", "sharing"),
    help="which standalone Poly1305 check to build",
)
DIRECTION = param(
    "POLY1305_TB_DIRECTION",
    "encrypt",
    choices=("encrypt", "decrypt"),
    help="the direction whose MAC is built (both are the same)",
)
if MODE == "sharing" and wireguard_env.POLY1305_BLOCKS_PER_CYCLE != 2:
    raise DesignParamError("The sharing mode requires -D DATA_BITWIDTH=256")
P = (1 << 130) - 5
MASK128 = (1 << 128) - 1
MASK320 = (1 << 320) - 1
uint128_t = make_uint_t(128)
uint256_t = make_uint_t(256)
uint260_t = arithmetic.uint260_t
uint320_t = arithmetic.uint320_t
uint130_t = arithmetic.uint130_t

LANES = design.LANES

if MODE == "sharing":
    import poly1305_compute_shared as shared

    RATE = 2  # blocks per clock: lanes advance in r^2
    CAPACITY = shared.CAPACITY
    REQUESTS = 12
    rng = random.Random(130513)
    CLAMP_MASK = 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    R = [0, 1, CLAMP_MASK] + [rng.getrandbits(128) & CLAMP_MASK for _ in range(7)]
    R += [R[-1], R[-1]]  # Repeated keys must still run the initialization.
    # Flattened tables contain encrypt requests first, then decrypt requests.
    INIT_R = R + list(reversed(R))
    INIT_EXPECTED = [pow(r, RATE * (j + 1), P) for r in INIT_R for j in range(CAPACITY)]
    COUNTS = [(i % CAPACITY) + 1 for i in range(2 * REQUESTS)]
    NEXT = [i % COUNTS[i] for i in range(2 * REQUESTS)]
    SALTS = [rng.getrandbits(128) for _ in range(2 * REQUESTS)]
    ACCUM = [rng.randrange(P) for _ in range(2 * REQUESTS * CAPACITY)]
    FINISH_POWERS = [
        pow(INIT_R[i], RATE * (j + 1), P) for i in range(2 * REQUESTS) for j in range(CAPACITY)
    ]
    INIT_ARRAY_SIZE = 2 * REQUESTS * CAPACITY

    # A pure five-slot kernel checks the important unequal-lane case without
    # inserting guessed/fixed stages into either production body pipeline.
    compute5 = shared.make_paired_compute(5)
    PURE_CASES = [
        (lanes, q, r)
        for lanes in (2, 3, 5)
        for q in range(lanes)
        for r in (0, 1, CLAMP_MASK, P - 1)
    ]
    PURE_N = len(PURE_CASES)
    PURE_LANES = [x[0] for x in PURE_CASES]
    PURE_NEXT = [x[1] for x in PURE_CASES]
    PURE_R = [x[2] for x in PURE_CASES]
    PURE_S = [rng.getrandbits(128) for _ in PURE_CASES]
    PURE_A = [rng.randrange(P) for _ in range(5 * PURE_N)]
    PURE_POW = [pow(r, RATE * (j + 1), P) for r in PURE_R for j in range(5)]
    # Fold with the final r factor; odd cases then append one unpaired block before adding s.
    FINISH_EXPECTED = []
    for i in range(2 * REQUESTS):
        h = (
            sum(
                ACCUM[i * CAPACITY + j] * pow(INIT_R[i], 2 * ((NEXT[i] - 1 - j) % COUNTS[i]), P)
                for j in range(COUNTS[i])
            )
            * INIT_R[i]
            % P
        )
        if i % 2:
            h = (h + (1 << 128) + i) * INIT_R[i] % P
        FINISH_EXPECTED.append((h + SALTS[i]) & MASK128)
    PURE_TAG = []
    for i in range(PURE_N):
        h = (
            sum(
                PURE_A[i * 5 + j] * pow(PURE_R[i], 2 * ((PURE_NEXT[i] - 1 - j) % PURE_LANES[i]), P)
                for j in range(PURE_LANES[i])
            )
            * PURE_R[i]
            % P
        )
        if i % 2:
            h = (h + (1 << 129) - 1) * PURE_R[i] % P
        PURE_TAG.append((h + PURE_S[i]) & MASK128)
    PURE_ARRAY_SIZE = 5 * PURE_N

    @hw_func
    def run_testbench() -> uint128_t:
        cycle: Reg[uint32_t]
        # Four independent streams: initialization encrypt/decrypt, finalization encrypt/decrypt.
        sent: Reg[uint32_t[4]]
        received: Reg[uint32_t[4]]
        held: Reg[uint1_t[4]]
        relaunch_seen: Reg[uint1_t]
        independent_seen: Reg[uint1_t]
        stall_seen: Reg[uint1_t]
        init_launches: Reg[uint32_t]
        last_init_encrypt: Reg[uint1_t]

        r: uint130_t[2 * REQUESTS] = INIT_R
        expected_powers: uint130_t[INIT_ARRAY_SIZE] = INIT_EXPECTED
        counts: uint32_t[2 * REQUESTS] = COUNTS
        next_lane: uint32_t[2 * REQUESTS] = NEXT
        salts: uint128_t[2 * REQUESTS] = SALTS
        accum: uint130_t[INIT_ARRAY_SIZE] = ACCUM
        finish_powers: uint130_t[INIT_ARRAY_SIZE] = FINISH_POWERS
        expected_tags: uint128_t[2 * REQUESTS] = FINISH_EXPECTED

        init_enc: shared.init_in_if_t.stream_t
        init_dec: shared.init_in_if_t.stream_t
        finish_enc: shared.finish_in_if_t.stream_t
        finish_dec: shared.finish_in_if_t.stream_t

        # Early requests stay continuously asserted to check alternating ties;
        # later absolute start times add lone requesters without withdrawing a
        # valid that is stalled. Payload changes only after an input handshake.
        running: uint1_t = cycle > 0  # cycle 0 is the native simulation's reset pulse
        init_enc.valid = running & (sent[0] < REQUESTS) & ((sent[0] < 6) | (cycle >= sent[0] * 9))
        init_dec.valid = running & (sent[1] < REQUESTS) & ((sent[1] < 6) | (cycle >= sent[1] * 13))
        finish_enc.valid = running & (sent[2] < REQUESTS) & ((sent[2] < 6) | (cycle >= sent[2] * 11))
        finish_dec.valid = running & (sent[3] < REQUESTS) & ((sent[3] < 6) | (cycle >= sent[3] * 7))
        init_enc.data = r[sent[0] % REQUESTS]
        init_dec.data = r[REQUESTS + sent[1] % REQUESTS]
        enc_index: uint32_t = sent[2] % REQUESTS
        dec_index: uint32_t = REQUESTS + sent[3] % REQUESTS
        finish_enc.data.lane_count = counts[enc_index]
        finish_dec.data.lane_count = counts[dec_index]
        finish_enc.data.next_lane = next_lane[enc_index]
        finish_dec.data.next_lane = next_lane[dec_index]
        finish_enc.data.s = salts[enc_index]
        finish_dec.data.s = salts[dec_index]
        finish_enc.data.r = r[enc_index]
        finish_dec.data.r = r[dec_index]
        finish_enc.data.tail = (1 << 128) + enc_index
        finish_dec.data.tail = (1 << 128) + dec_index
        finish_enc.data.has_tail = enc_index % 2
        finish_dec.data.has_tail = dec_index % 2
        for j in range(CAPACITY):
            # Inactive slots deliberately contain nonzero values. They must
            # contribute zero even when local lane count is less than capacity.
            finish_enc.data.accumulators[j] = accum[enc_index * CAPACITY + j]
            finish_dec.data.accumulators[j] = accum[dec_index * CAPACITY + j]
            finish_enc.data.powers.values[j] = finish_powers[enc_index * CAPACITY + j]
            finish_dec.data.powers.values[j] = finish_powers[dec_index * CAPACITY + j]

        # Check the actual production-capacity request arithmetic separately
        # from arbitration/capture, including nonzero inactive slots.
        enc_direct = shared.compute.finish(finish_enc.data)
        dec_direct = shared.compute.finish(finish_dec.data)
        sim_assert(enc_direct == expected_tags[enc_index], "direct encrypt finalization mismatch")
        sim_assert(
            dec_direct == expected_tags[dec_index],
            f"direct decrypt finalization mismatch: cycle={cycle}, got={dec_direct}, "
            f"expected={expected_tags[dec_index]}",
        )

        # Different output stalls exercise independence between the two compute units.
        ready: uint1_t[4]
        ready[0] = (cycle >= 30) & (cycle % 11 >= 4)
        ready[1] = (cycle >= 16) & (cycle % 13 >= 3)
        ready[2] = (cycle >= 12) & (cycle % 7 >= 2)
        ready[3] = (cycle >= 7) & (cycle % 9 >= 2)
        p_enc = shared.encrypt_init_shared_adapter(
            shared.init_in_if_t.fwd_t(init_enc), shared.init_out_if_t.fb_t(ready[0])
        )
        p_dec = shared.decrypt_init_shared_adapter(
            shared.init_in_if_t.fwd_t(init_dec), shared.init_out_if_t.fb_t(ready[1])
        )
        e_enc = shared.encrypt_finish_shared_adapter(
            shared.finish_in_if_t.fwd_t(finish_enc), shared.finish_out_if_t.fb_t(ready[2])
        )
        e_dec = shared.decrypt_finish_shared_adapter(
            shared.finish_in_if_t.fwd_t(finish_dec), shared.finish_out_if_t.fb_t(ready[3])
        )

        launches: uint1_t[4]
        launches[0] = init_enc.valid & p_enc.stream_in_if.ready
        launches[1] = init_dec.valid & p_dec.stream_in_if.ready
        launches[2] = finish_enc.valid & e_enc.stream_in_if.ready
        launches[3] = finish_dec.valid & e_dec.stream_in_if.ready
        valid: uint1_t[4]
        valid[0] = p_enc.stream_out_if.stream.valid
        valid[1] = p_dec.stream_out_if.stream.valid
        valid[2] = e_enc.stream_out_if.stream.valid
        valid[3] = e_dec.stream_out_if.stream.valid

        # Each compute unit grants one owner and returns only that owner's response.
        sim_assert(~(launches[0] & launches[1]), "initialization accepted both clients")
        sim_assert(~(launches[2] & launches[3]), "finalization accepted both clients")
        sim_assert(~(valid[0] & valid[1]), "initialization response delivered twice")
        sim_assert(~(valid[2] & valid[3]), "finalization response delivered twice")
        if launches[0] | launches[1]:
            if init_launches == 0:
                sim_assert(launches[1], "initial tied grant did not go to decrypt")
            elif (sent[0] < 6) & (sent[1] < 6):
                sim_assert(launches[0] != last_init_encrypt, "continuous ties did not alternate")
            last_init_encrypt = launches[0]
            init_launches += 1

        # Compare on valid, including stalled cycles, against the next response.
        for j in range(CAPACITY):
            if valid[0]:
                sim_assert(
                    p_enc.stream_out_if.stream.data.values[j]
                    == expected_powers[(received[0] % REQUESTS) * CAPACITY + j],
                    "encrypt initialization ordering/data/stability mismatch",
                )
            if valid[1]:
                sim_assert(
                    p_dec.stream_out_if.stream.data.values[j]
                    == expected_powers[(REQUESTS + received[1] % REQUESTS) * CAPACITY + j],
                    "decrypt initialization ordering/data/stability mismatch",
                )
        if valid[2]:
            sim_assert(
                e_enc.stream_out_if.stream.data == expected_tags[received[2] % REQUESTS],
                "encrypt finalization ownership/rotation/stability mismatch",
            )
        if valid[3]:
            sim_assert(
                e_dec.stream_out_if.stream.data == expected_tags[REQUESTS + received[3] % REQUESTS],
                f"decrypt finalization ownership/rotation/stability mismatch: cycle={cycle}, "
                f"response={received[3]}, got={e_dec.stream_out_if.stream.data}, "
                f"expected={expected_tags[REQUESTS + received[3] % REQUESTS]}",
            )

        # Require finalization progress before any initialization response, and a compute unit
        # accepting its next request while the previous response is consumed.
        if ((valid[2] & ready[2]) | (valid[3] & ready[3])) & (received[0] + received[1] == 0):
            independent_seen = 1
        if ((launches[0] | launches[1]) & ((valid[0] & ready[0]) | (valid[1] & ready[1]))) | (
            (launches[2] | launches[3]) & ((valid[2] & ready[2]) | (valid[3] & ready[3]))
        ):
            relaunch_seen = 1

        for i in range(4):
            if held[i]:
                sim_assert(valid[i], "shared MCP withdrew a stalled response")
            held[i] = valid[i] & ~ready[i]
            if held[i]:
                stall_seen = 1
            if valid[i]:
                sim_assert(received[i] < sent[i], "response without a matching accepted request")
            if launches[i]:
                sent[i] += 1
            if valid[i] & ready[i]:
                received[i] += 1

        # Separately check the five-slot kernels with 2, 3, or 5 active lanes.
        pure_counts: uint32_t[PURE_N] = PURE_LANES
        pure_next: uint32_t[PURE_N] = PURE_NEXT
        pure_r: uint130_t[PURE_N] = PURE_R
        pure_s: uint128_t[PURE_N] = PURE_S
        pure_a: uint130_t[PURE_ARRAY_SIZE] = PURE_A
        pure_pow: uint130_t[PURE_ARRAY_SIZE] = PURE_POW
        pure_tag: uint128_t[PURE_N] = PURE_TAG
        idx: uint32_t = cycle % PURE_N
        x: compute5.finish_in_t
        x.lane_count = pure_counts[idx]
        x.next_lane = pure_next[idx]
        x.s = pure_s[idx]
        x.r = pure_r[idx]
        x.tail = (1 << 129) - 1
        x.has_tail = idx % 2
        for j in range(5):
            x.accumulators[j] = pure_a[idx * 5 + j]
            x.powers.values[j] = pure_pow[idx * 5 + j]
        tag = compute5.finish(x)
        power = compute5.init(pure_r[idx])
        sim_assert(tag == pure_tag[idx], "unequal-lane shared finalization mismatch")
        for j in range(5):
            sim_assert(power.values[j] == pure_pow[idx * 5 + j], "shared power graph mismatch")

        if (
            (received[0] == REQUESTS)
            & (received[1] == REQUESTS)
            & (received[2] == REQUESTS)
            & (received[3] == REQUESTS)
            & (cycle >= PURE_N)
        ):
            sim_assert(
                relaunch_seen & independent_seen & stall_seen,
                "directed sharing scenarios were not all exercised",
            )
            sim_finish()
        sim_assert(cycle < 1000, "shared MCP testbench timed out/starved")
        cycle += 1
        return tag

elif MODE == "mac":
    # The MAC of this build: a private one per direction (one port), or the
    # one both directions share (two ports, SHARE poly1305), each port then
    # with its own packets, all at once.
    PORTS = design.MAC_PORTS
    edge_keys = [
        bytes(32),
        (1).to_bytes(16, "little") + bytes([255] * 16),
        bytes([255] * 32),
        bytes(range(32)),
    ]
    from rfc8439_mac_vectors import VECTORS as RFC_VECTORS

    def mac_cases(port):
        """One port's packets and their reference tags, as hardware tables."""
        rng = random.Random(8439 + port)
        # (blocks, key, alone, key gap, data gaps, tag stall). A packet that is
        # not alone gets its key and blocks as soon as the MAC takes them, while
        # the previous packets are still in it, so all contexts are in use.
        lengths = range(1, 21)  # every lane takes the last block, with and without a full wrap
        cases = [(n, key, 1, 0, 0, 0) for n in lengths for key in edge_keys]
        cases += [(n, rng.randbytes(32), 1, 0, 1, n) for n in lengths]
        cases += [(n, rng.randbytes(32), 0, 0, 0, 0) for n in lengths]
        cases += [(n, rng.randbytes(32), 0, 0, 0, 0) for n in reversed(lengths)]
        cases += [(n, rng.randbytes(32), 0, 0, 0, 0) for n in (1, 1, 1, 1, 40, 1, 40, 2, 1, 40, 40)]
        cases += [(n, rng.randbytes(32), 0, 0, 0, 60) for n in (3, 1, 2, 30, 1, 1)]
        cases += [
            (rng.choice((1, 2, 3, 6, 7, 8, 13, 14, 15, 20, 33)), rng.randbytes(32), 0,
             rng.choice((0, 0, 3, 19)), rng.randrange(2), rng.choice((0, 0, 5, 33)))
            for _ in range(80)
        ]
        cases += [(5, edge_keys[3], 0, 0, 0, 0)] * 3  # a repeated key
        if port:
            # The other port meets them in another order, with other gaps.
            cases = cases[len(cases) // 2:] + cases[:len(cases) // 2]
        expected = []
        for index, case in enumerate(cases):
            message = bytes(
                (block * 17 + byte + index) & 255 for block in range(case[0]) for byte in range(16)
            )
            expected.append(int.from_bytes(Poly1305.generate_tag(case[1], message), "little"))
        # RFC 8439 vectors carry their own messages and tags (rfc8439_mac_vectors.py).
        explicit = [0] * len(cases)
        offsets = [0] * len(cases)
        message_table = []
        for _, key, message, tag in RFC_VECTORS:
            explicit.append(1)
            offsets.append(len(message_table))
            message_table += list(message)
            cases.append((len(message) // 16, key, 0, 0, 0, 0))
            expected.append(int.from_bytes(tag, "little"))
        # A power-of-two table lets every case index it with a mask.
        message_bytes = 1 << (len(message_table) - 1).bit_length()
        counts, keys, alone, key_gaps, gaps, stalls = (list(x) for x in zip(*cases))
        return SimpleNamespace(
            num_cases=len(cases), counts=counts, alone=alone, key_gaps=key_gaps, gaps=gaps,
            stalls=stalls, keys=[int.from_bytes(key, "little") for key in keys],
            expected=expected, explicit=explicit, offsets=offsets, message_bytes=message_bytes,
            messages=message_table + [0] * (message_bytes - len(message_table)),
            max_cycles=sum(3 * n + stall + key_gap + 100 for n, _, _, key_gap, _, stall in cases),
        )

    TABLES = [mac_cases(port) for port in range(PORTS)]
    # Both ports' packets can take turns on the one pipeline.
    MAX_CYCLES = sum(t.max_cycles for t in TABLES)
    # A packet alone: its Finish begins the clock after its last block, but not
    # before r^4 is requested (FINISH_AFTER_KEY clocks after the key). Its tag
    # follows TAG_LATENCY clocks after that (SHORT_TAG_LATENCY for a packet of
    # at most SHORT_BLOCKS blocks). A Finish operation that meets one of
    # Start's waits a clock: three at most. With two ports, the other port's
    # operations can make it wait longer: then only the earliest clock is checked.
    FINISH_AFTER_KEY = design.START_R4 + 2
    TOTAL_BODY_LATENCY = design.OPERAND_CYCLES + LANES
    TAG_LATENCY = TOTAL_BODY_LATENCY + design.FINISH_CYCLES + design.TAG_REGISTER_CYCLES - 1
    SHORT_TAG_LATENCY = (TOTAL_BODY_LATENCY + design.SHORT_FINISH_CYCLES
                         + design.TAG_REGISTER_CYCLES - 1)
    # Packets between key and tag: one per context and one per tag slot.
    IN_FLIGHT = design.PACKET_CONTEXTS + design.TAG_SLOTS
    print(f"Poly1305 mac TB: {DIRECTION if PORTS == 1 else 'shared'} MAC, L={LANES}, "
          f"{' + '.join(str(t.num_cases) for t in TABLES)} packets, "
          f"tag {TAG_LATENCY + 1} clocks after the last block ({SHORT_TAG_LATENCY + 1} "
          f"up to {design.SHORT_BLOCKS} blocks), {design.PACKET_CONTEXTS} contexts per port")

    @struct
    class drive_t(NamedTuple):
        key: poly1305_key_stream_if_t.stream_t
        data: axis128_if_t.stream_t
        tag_ready: uint1_t
        done: uint1_t  # every tag checked, every overlap exercised

    def make_driver(t):
        """One port's stimulus and checker. The MAC's readies and tag come in
        the same clock (Feedback in the caller); valids do not depend on them."""
        NUM_CASES = t.num_cases
        MESSAGE_BYTES = t.message_bytes

        @hw_func
        def mac_port_driver(
            key_ready: uint1_t,
            data_ready: uint1_t,
            tag: poly1305_auth_tag_stream_if_t.stream_t,
        ) -> drive_t:
            keys: uint256_t[NUM_CASES] = t.keys
            counts: uint32_t[NUM_CASES] = t.counts
            tags: uint128_t[NUM_CASES] = t.expected
            alone: uint1_t[NUM_CASES] = t.alone
            key_gaps: uint32_t[NUM_CASES] = t.key_gaps
            gaps: uint1_t[NUM_CASES] = t.gaps
            stalls: uint32_t[NUM_CASES] = t.stalls
            explicit: uint1_t[NUM_CASES] = t.explicit
            offsets: uint32_t[NUM_CASES] = t.offsets
            messages: uint8_t[MESSAGE_BYTES] = t.messages
            cycle: Reg[uint32_t]
            # Three independent streams, each at its own packet.
            key_packet: Reg[uint32_t]
            key_wait: Reg[uint32_t]
            packet: Reg[uint32_t]
            block_index: Reg[uint32_t]
            tag_packet: Reg[uint32_t]
            tag_stalls: Reg[uint32_t]
            held_tag: Reg[uint128_t]
            held_valid: Reg[uint1_t]
            key_cycle: Reg[uint32_t]
            first_block: Reg[uint32_t]
            last_block: Reg[uint32_t]
            done: Reg[uint1_t]
            # The overlaps this bench must reach.
            two_finishing: Reg[uint1_t]
            key_while_stalled: Reg[uint1_t]
            blocks_while_finishing: Reg[uint1_t]
            blocks_before_stride: Reg[uint1_t]
            three_finishing: Reg[uint1_t]  # a last block while two packets finish
            contexts_full: Reg[uint1_t]    # a key while three packets wait for their tags

            o: drive_t
            o.done = done
            key_index: uint32_t = key_packet % NUM_CASES
            index: uint32_t = packet % NUM_CASES
            o.key.data = keys[key_index]
            o.key.valid = ((key_packet < NUM_CASES) & (key_wait >= key_gaps[key_index])
                           & (~alone[key_index] | (tag_packet == key_packet)))
            gap: uint1_t = gaps[index] & ((cycle % 5 == 1) | (cycle % 7 < 3))
            # Data does not wait for the key: the MAC holds it off.
            o.data.valid = ((packet < NUM_CASES) & ~gap
                            & (~alone[index] | (tag_packet == packet)))
            o.data.data.eod[0] = block_index == counts[index] - 1
            for j in range(16):
                value: uint8_t = block_index * 17 + j + index
                if explicit[index]:
                    at: uint32_t = (offsets[index] + block_index * 16 + j) & (MESSAGE_BYTES - 1)
                    value = messages[at]
                o.data.data.frag.data[j] = value
                o.data.data.frag.keep[j] = 1

            # Hold each completed tag for its configured number of valid cycles.
            tag_index: uint32_t = tag_packet % NUM_CASES
            o.tag_ready = tag_stalls >= stalls[tag_index]

            tag_valid: uint1_t = tag.valid
            if tag_valid:
                sim_assert(packet > tag_packet, "tag arrived before all input blocks")
                sim_assert(tag.data == tags[tag_index], "Poly1305 reference tag mismatch")
                if held_valid:
                    sim_assert(tag.data == held_tag, "tag changed while stalled")
                elif alone[tag_index]:
                    begin: uint32_t = last_block + 1
                    if begin < key_cycle + FINISH_AFTER_KEY:
                        begin = key_cycle + FINISH_AFTER_KEY
                    latency: uint32_t = TAG_LATENCY
                    if counts[tag_index] <= design.SHORT_BLOCKS:
                        latency = SHORT_TAG_LATENCY
                    sim_assert(cycle >= begin + latency,
                               f"tag {cycle - begin} clocks after its Finish began")
                    if PORTS == 1:
                        sim_assert(cycle <= begin + latency + 3,
                                   f"tag {cycle - begin} clocks after its Finish began")
            sim_assert(tag_valid | ~held_valid, "tag withdrawn while stalled")

            if o.key.valid & key_ready:
                sim_assert(key_packet < tag_packet + IN_FLIGHT,
                           "more packets than contexts and tag slots")
                if tag_valid & ~o.tag_ready:
                    key_while_stalled = 1
                if key_packet >= tag_packet + design.PACKET_CONTEXTS - 1:
                    contexts_full = 1
                key_cycle = cycle
                key_packet += 1
                key_wait = 0
            elif key_packet < NUM_CASES:
                key_wait += 1
            if o.data.valid & data_ready:
                sim_assert(packet < key_packet, "a block was taken before its key")
                if packet > tag_packet:
                    blocks_while_finishing = 1
                    if o.data.data.eod[0] & ~tag_valid:
                        two_finishing = 1
                        if packet >= tag_packet + 2:
                            three_finishing = 1
                if cycle < key_cycle + design.START_CYCLES:
                    blocks_before_stride = 1
                    if packet == key_packet - 1:
                        sim_assert(block_index < LANES, "a block needs r^7 before Start has it")
                if block_index == 0:
                    first_block = cycle
                if PORTS == 1:
                    if alone[index] & ~gaps[index] & (block_index == LANES - 1):
                        # Start's two operations in this window cost a clock each.
                        sim_assert(cycle <= first_block + LANES + 1, "the first lanes were held up")
                if alone[index]:
                    last_block = cycle
                block_index += 1
                if o.data.data.eod[0]:
                    packet += 1
                    block_index = 0
            held_valid = tag_valid & ~o.tag_ready
            held_tag = tag.data
            if tag_valid:
                tag_stalls += 1
                if o.tag_ready:
                    tag_stalls = 0
                    tag_packet += 1
                    if tag_index == NUM_CASES - 1:
                        sim_assert(two_finishing & key_while_stalled & blocks_while_finishing
                                   & blocks_before_stride & three_finishing & contexts_full,
                                   "an overlap was not exercised")
                        done = 1
            cycle += 1
            return o

        return mac_port_driver

    DRIVERS = [make_driver(t) for t in TABLES]

    if PORTS == 1:
        mac = design.make_poly1305_mac_pipelined(DIRECTION)
        driver = DRIVERS[0]

        @hw_func
        def run_testbench() -> uint128_t:
            cycle: Reg[uint32_t]
            o: Feedback[design.mac_result_t]
            d = driver(o.key_if.ready, o.data_in_if.ready, o.auth_tag_if.stream)
            o = mac(
                poly1305_key_stream_if_t.fwd_t(stream=d.key),
                axis128_if_t.fwd_t(stream=d.data),
                poly1305_auth_tag_stream_if_t.fb_t(ready=d.tag_ready),
            )
            if d.done:
                sim_finish()
            sim_assert(cycle < MAX_CYCLES, "standalone MAC timed out")
            cycle += 1
            return o.auth_tag_if.stream.data

    else:
        driver0, driver1 = DRIVERS

        @hw_func
        def run_testbench() -> uint128_t:
            cycle: Reg[uint32_t]
            # What only sharing adds, and must be reached: both ports offering
            # blocks in consecutive clocks, the pipeline taking them by turns
            # (one port's, then the other's), and tags of both at once.
            blocks_alternate: Reg[uint1_t]
            contended_last: Reg[uint1_t]  # last clock: both offered, one went
            contended_port: Reg[uint1_t]  # the port that went then
            tags_together: Reg[uint1_t]
            o: Feedback[design.mac_ports_t]
            d0 = driver0(o.key_ready[0], o.data_in_ready[0], o.auth_tag[0])
            d1 = driver1(o.key_ready[1], o.data_in_ready[1], o.auth_tag[1])
            keys: poly1305_key_stream_if_t.stream_t[PORTS]
            data: axis128_if_t.stream_t[PORTS]
            tag_ready: uint1_t[PORTS]
            keys[0] = d0.key
            keys[1] = d1.key
            data[0] = d0.data
            data[1] = d1.data
            tag_ready[0] = d0.tag_ready
            tag_ready[1] = d1.tag_ready
            o = design.poly1305_mac_ports(keys, data, tag_ready)
            sim_assert(~(d0.data.valid & o.data_in_ready[0] & d1.data.valid & o.data_in_ready[1]),
                       "both ports' blocks taken in one clock")
            contended: uint1_t = (d0.data.valid & d1.data.valid
                                  & (o.data_in_ready[0] | o.data_in_ready[1]))
            if contended:
                if contended_last & (contended_port != o.data_in_ready[1]):
                    blocks_alternate = 1
                contended_port = o.data_in_ready[1]
            contended_last = contended
            if o.auth_tag[0].valid & o.auth_tag[1].valid:
                tags_together = 1
            if d0.done & d1.done:
                sim_assert(blocks_alternate & tags_together, "the ports never met")
                sim_finish()
            sim_assert(cycle < MAX_CYCLES, "shared MAC timed out")
            cycle += 1
            return o.auth_tag[0].data

elif MODE == "body":
    # One new a*b + c every clock; c comes C_DELAY clocks after its a and b.
    NUM_CASES = 64
    rng = random.Random(26)
    # Extremes first: the largest product and c, zeros, and the
    # all-ones limbs that fill every carry-save word.
    EDGES = [
        (P - 1, P - 1, P - 1), (0, 0, 0), (P - 1, 1, 0), (1, P - 1, (1 << 129) - 1),
        ((1 << 129) - 1, P - 1, (1 << 129) - 1), (P - 1, (1 << 119) - 1, 1 << 127), (0, P - 1, P - 1),
    ]
    CASES = EDGES + [tuple(rng.randrange(P) for _ in range(3)) for _ in range(NUM_CASES - len(EDGES))]
    A, B, C = (list(x) for x in zip(*CASES))
    EXPECTED = [(a * b + c) % P for a, b, c in CASES]

    @hw_func
    def run_testbench() -> uint128_t:
        a: uint130_t[NUM_CASES] = A
        b: uint130_t[NUM_CASES] = B
        c: uint130_t[NUM_CASES] = C
        expected: uint130_t[NUM_CASES] = EXPECTED
        cycle: Reg[uint32_t]
        o = design.body_pipeline(
            a[cycle % NUM_CASES], b[cycle % NUM_CASES],
            c[(cycle + NUM_CASES - design.C_DELAY) % NUM_CASES])
        if cycle >= LANES:
            sim_assert(o == expected[(cycle - LANES) % NUM_CASES], "body arithmetic/ordering mismatch")
        if cycle == NUM_CASES + LANES:
            sim_finish()
        cycle += 1
        return o

else:  # arithmetic
    # Exercise limb carries, reduction boundaries, and full-width residues.
    rng = random.Random(84391305)
    boundaries = [
        0,
        1,
        P - 1,
        P,
        P + 1,
        2 * P - 1,
        2 * P,
        2 * P + 1,
        (1 << 130) - 1,
        1 << 130,
        (1 << 260) - 1,
        MASK320,
    ]
    reductions = boundaries + [rng.getrandbits(320) for _ in range(100)]
    narrow = boundaries[:-1] + [rng.getrandbits(260) for _ in range(200)]
    # Reduction edges: the first fold gives f = low + 5*high = q*2^130 + l,
    # the second x = l + 5*q. Hit x = p-1, p, p+1, 2^130-1, 2^130 and the
    # maximum 2^130+24 for every q = 0..5, with small, middle and large lows.
    for quotient in range(6):
        for x in (P - 1, P, P + 1, (1 << 130) - 1, 1 << 130, (1 << 130) + 24):
            rest = x - 5 * quotient
            if not 0 <= rest < (1 << 130):
                continue
            folded = (quotient << 130) + rest
            for base in (0, 1 << 129, (1 << 130) - 8):
                low = base + (folded - base) % 5
                high = (folded - low) // 5
                if 0 <= low < (1 << 130) and 0 <= high < (1 << 130):
                    narrow.append((high << 130) | low)
    mul = [((1 << 64) - 1, (1 << 64) - 1), (P - 1, P - 1), (1 << 128, 1 << 129), (MASK320, MASK320)]
    mul += [(rng.getrandbits(130), rng.getrandbits(130)) for _ in range(60)]
    add = [((1 << 64) - 1, 1), (P - 1, P - 1), (MASK320, 1)]
    add += [(rng.getrandbits(320), rng.getrandbits(320)) for _ in range(60)]
    edges = [0, 1, P - 1, P, P + 1, (1 << 130) - 1]
    triples = [(a, b, c) for a in edges for b in edges for c in (0, edges[-1])]
    triples += [tuple(rng.getrandbits(130) for _ in range(3)) for _ in range(100)]
    # Repeat shorter input tables so every operation runs on every test cycle.
    NUM_CASES = max(map(len, (reductions, narrow, mul, add, triples)))
    RED = [reductions[i % len(reductions)] for i in range(NUM_CASES)]
    NARROW = [narrow[i % len(narrow)] for i in range(NUM_CASES)]
    MA = [mul[i % len(mul)][0] for i in range(NUM_CASES)]
    MB = [mul[i % len(mul)][1] for i in range(NUM_CASES)]
    AA = [add[i % len(add)][0] for i in range(NUM_CASES)]
    AB = [add[i % len(add)][1] for i in range(NUM_CASES)]
    A = [triples[i % len(triples)][0] for i in range(NUM_CASES)]
    B = [triples[i % len(triples)][1] for i in range(NUM_CASES)]
    C = [triples[i % len(triples)][2] for i in range(NUM_CASES)]
    # Keep the oracle independent of the hardware arithmetic helpers.
    ER = [x % P for x in RED]
    EN = [x % P for x in NARROW]
    EM = [(a * b) & MASK320 for a, b in zip(MA, MB)]
    EA = [(a + b) & MASK320 for a, b in zip(AA, AB)]
    ERM = [(a * b) % P for a, b in zip(A, B)]
    ERMA = [(a * b + c) % P for a, b, c in zip(A, B, C)]
    ERA = [(a + b) % P for a, b in zip(A, B)]

    @hw_func
    def limbs(x: uint320_t) -> arithmetic.u320_t:
        o: arithmetic.u320_t
        for j in range(5):
            o.limbs[j] = x >> (64 * j)
        return o

    @hw_func
    def run_testbench() -> uint128_t:
        red: uint320_t[NUM_CASES] = RED
        narrow: uint260_t[NUM_CASES] = NARROW
        ma: uint320_t[NUM_CASES] = MA
        mb: uint320_t[NUM_CASES] = MB
        aa: uint320_t[NUM_CASES] = AA
        ab: uint320_t[NUM_CASES] = AB
        a: uint130_t[NUM_CASES] = A
        b: uint130_t[NUM_CASES] = B
        c: uint130_t[NUM_CASES] = C
        er: uint130_t[NUM_CASES] = ER
        en: uint130_t[NUM_CASES] = EN
        em: uint320_t[NUM_CASES] = EM
        ea: uint320_t[NUM_CASES] = EA
        erm: uint130_t[NUM_CASES] = ERM
        erma: uint130_t[NUM_CASES] = ERMA
        era: uint130_t[NUM_CASES] = ERA
        i: Reg[uint32_t]

        reduced = arithmetic.uint320_mod_prime(limbs(red[i]))
        multiplied = arithmetic.uint320_mul(limbs(ma[i]), limbs(mb[i]))
        added = arithmetic.uint320_add(limbs(aa[i]), limbs(ab[i]))
        sim_assert(array_to_uint_le(reduced.limbs) == er[i], "320-bit reduction mismatch")
        sim_assert(
            array_to_uint_le(multiplied.limbs) == em[i], "limb multiplication/carry mismatch"
        )
        sim_assert(array_to_uint_le(added.limbs) == ea[i], "limb addition/carry mismatch")
        sim_assert(arithmetic.uint260_mod_prime(narrow[i]) == en[i], "260-bit reduction mismatch")
        sim_assert(arithmetic.residue_mul_mod(a[i], b[i]) == erm[i], "residue multiply mismatch")
        sim_assert(
            arithmetic.residue_mul_add_mod(a[i], b[i], c[i]) == erma[i],
            "residue multiply-add mismatch",
        )
        sim_assert(arithmetic.residue_add_mod(a[i], b[i]) == era[i], "residue add mismatch")
        if i == NUM_CASES - 1:
            sim_finish()
        i += 1
        return reduced.limbs[0]


@MAIN(wireguard_env.TARGET_MHZ)
def mac_components_tb() -> uint128_t:
    return run_testbench()
