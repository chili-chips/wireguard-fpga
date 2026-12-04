# SPDX-FileCopyrightText: 2026 Julian Kemmerer
# SPDX-FileCopyrightText: 2026 Chili.CHIPS
#
# SPDX-License-Identifier: BSD-3-Clause

# pyright: reportInvalidTypeForm=none
"""Native check of the shared ChaCha20 block pipeline, one or two passes.

Both directions send blocks at once. Every block has its own key, nonce,
counter, data and byte enables, and starts with the vectors of RFC 8439
sections 2.3.2 and 2.4.2. The expected results come from cryptography. Phases
cover single blocks, full rate, gaps, stalls of either direction, and resets
with blocks in both passes. See chacha20_design.md#verification.
"""
import os
import sys

# Direct PypelineC entrypoint: find the bootstrap in the parent source directory.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import wireguard_env

import random
from collections import deque

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from pypeline import MAIN, PART, final, param, sim_finish, sim_input, sim_output, sim_print

import core_clock
import chacha20_pipeline_shared as dut
from aead_types import axis512_bus_t, axis512_frag_t
from chacha20 import chacha20_loop_body_in_t, chacha20_loop_body_stream_if_t

PART("xc7a200tffg1156-2")
SEED = param("TB_SEED", 8439, help="seed of the blocks, gaps, stalls and resets")
PASSES = wireguard_env.CHACHA20_PASSES
CREDITS = dut.pipeline_func.max_in_flight

# Phases: name, clocks, chance to offer a block (encrypt, decrypt), chance to
# take a result (encrypt, decrypt), resets. Each phase then runs empty.
PHASES = [
    ("rfc8439", 40, (1.0, 0.0), (1.0, 1.0), 0),
    ("single", 120, (0.02, 0.02), (1.0, 1.0), 0),
    ("full rate", 200, (1.0, 1.0), (1.0, 1.0), 0),
    ("one direction", 100, (0.0, 1.0), (1.0, 1.0), 0),
    ("quarter rate each", 240, (0.25, 0.25), (1.0, 1.0), 0),
    ("random", 300, (0.5, 0.4), (0.6, 0.7), 0),
    ("encrypt stalls", 120, (0.7, 0.7), (0.05, 1.0), 0),
    ("decrypt stalls", 120, (0.7, 0.7), (1.0, 0.05), 0),
    ("resets, full rate", 300, (1.0, 1.0), (1.0, 1.0), 12),
    ("resets, random", 400, (0.4, 0.5), (0.5, 0.5), 12),
]

NAMES = ("encrypt", "decrypt")


def keystream(key, nonce, counter):
    cipher = Cipher(algorithms.ChaCha20(key, counter.to_bytes(4, "little") + nonce), mode=None)
    return cipher.encryptor().update(bytes(64))


def make_block(key, nonce, counter, data, length, last):
    """(the request, the expected (data, keep, eod))"""
    keep = [int(i < length) for i in range(64)]
    stream = keystream(key, nonce, counter)
    result = [data[i] ^ stream[i] if keep[i] else 0 for i in range(64)]
    request = chacha20_loop_body_in_t(
        axis_in=axis512_frag_t(frag=axis512_bus_t(data=list(data), keep=keep), eod=[last]),
        key=list(key), nonce=list(nonce), counter=counter,
    )
    return request, (result, keep, last)


def rfc_blocks():
    key = bytes(range(32))
    # 2.3.2: the block function, its keystream on zero data.
    block = make_block(key, bytes.fromhex("000000090000004a00000000"), 1, bytes(64), 64, 1)
    assert bytes(block[1][0]).hex().startswith("10f1e7e4d13b5915500fdd1fa32071c4")
    # 2.4.2: the cipher, 114 bytes in two blocks.
    text = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for "
            b"the future, sunscreen would be it.")
    nonce = bytes.fromhex("000000000000004a00000000")
    blocks = [make_block(key, nonce, 1, text[:64], 64, 0),
              make_block(key, nonce, 2, text[64:].ljust(64, b"\xa5"), 50, 1)]
    assert bytes(blocks[0][1][0]).hex().startswith("6e2e359a2568f98041ba0728dd0d6981")
    return [block] + blocks


class Direction:
    def __init__(self, index):
        self.rng = random.Random(SEED * 2 + index)
        self.vectors = deque(rfc_blocks()) if index == 0 else deque()
        self.offered = None  # (request, expected), held until it is taken
        self.ready = 0
        self.expected = deque()  # (result, cycle accepted)
        self.held = None  # a result offered but not taken
        self.checked = 0
        self.wait = 0

    def new_block(self):
        if self.vectors:
            return self.vectors.popleft()
        rng = self.rng
        return make_block(rng.randbytes(32), rng.randbytes(12), rng.getrandbits(32),
                          rng.randbytes(64), rng.choice((64, 64, rng.randint(1, 64))),
                          rng.getrandbits(1))


# Callbacks use detached copies of module globals: mutate in place.
state = {"cycle": 0, "phase": 0, "start": 0, "reset": 0, "resets": 0, "lost": 0,
         "draining": 0, "accepted": 0, "latencies": set(), "max_wait": 0, "full": 0}
directions = (Direction(0), Direction(1))
rng = random.Random(SEED)


@MAIN
@sim_input
def block_pipeline_tb_drive():
    name, clocks, offer, take, resets = PHASES[state["phase"]]
    at = state["cycle"] - state["start"]
    state["draining"] = int(at >= clocks)
    # Cycle 0 resets, then at random clocks, one to three clocks long.
    if state["cycle"] == 0:
        state["reset"] = 1
    elif state["reset"] and rng.random() < 0.6:
        state["reset"] = 1
    else:
        state["reset"] = int(not state["draining"] and rng.random() < resets / clocks)
    for i, d in enumerate(directions):
        if d.offered is None and not state["draining"] and not state["reset"]:
            if d.rng.random() < offer[i]:
                d.offered = d.new_block()
        d.ready = int(state["draining"] or d.rng.random() < take[i])
    core_clock.rst = state["reset"]
    null = chacha20_loop_body_stream_if_t.stream_t(data=dut.chacha20_loop_body_in_null(), valid=0)
    streams = [null if d.offered is None or state["reset"]
               else chacha20_loop_body_stream_if_t.stream_t(data=d.offered[0], valid=1)
               for d in directions]
    dut.encrypt_pipeline_in_if.stream = streams[0]
    dut.decrypt_pipeline_in_if.stream = streams[1]
    dut.encrypt_pipeline_out_if.ready = directions[0].ready
    dut.decrypt_pipeline_out_if.ready = directions[1].ready


def check_direction(d, name, in_valid, in_ready, out):
    cycle = state["cycle"]
    valid = int(out.valid)
    assert valid or d.held is None or state["reset"], f"{name}: result withdrawn while stalled"
    if valid:
        got = ([int(x) for x in out.data.frag.data], [int(x) for x in out.data.frag.keep],
               int(out.data.eod[0]))
        assert d.held is None or got == d.held, f"{name}: result changed while stalled"
        assert d.expected, f"{name}: a result nobody asked for"
        want, accepted = d.expected[0]
        assert got == want, f"{name}: block {d.checked} of cycle {accepted} is wrong"
        state["latencies"].add(cycle - accepted)
        d.held = got
        if d.ready:
            d.expected.popleft()
            d.checked += 1
            d.held = None
    if in_valid and in_ready and not state["reset"]:
        d.expected.append((d.offered[1], cycle))
        d.offered = None
        d.wait = 0
        state["accepted"] += 1
    elif in_valid:
        d.wait += 1
        state["max_wait"] = max(state["max_wait"], d.wait)


@MAIN
@sim_output
def block_pipeline_tb_check():
    name, clocks, *_ = PHASES[state["phase"]]
    enc, dec = dut.encrypt_pipeline_in_if, dut.decrypt_pipeline_in_if
    check_direction(directions[0], "encrypt", int(enc.stream.valid), int(enc.ready),
                    dut.encrypt_pipeline_out_if.stream)
    check_direction(directions[1], "decrypt", int(dec.stream.valid), int(dec.ready),
                    dut.decrypt_pipeline_out_if.stream)
    in_flight = sum(len(d.expected) for d in directions)
    assert in_flight <= CREDITS, "more blocks than credits"
    state["full"] |= int(in_flight == CREDITS)
    if state["reset"]:
        state["resets"] += 1
        state["lost"] += in_flight
        for d in directions:
            d.expected.clear()
            d.held = None
    at = state["cycle"] - state["start"]
    if at == clocks - 1:
        state["rate"] = state["accepted"] / clocks
    state["cycle"] += 1
    assert at < clocks + 100, f"{name}: blocks are stuck"
    if not state["draining"] or in_flight or any(d.offered for d in directions):
        return
    latency = sorted(state["latencies"])
    sim_print(f"{name}: {state['rate']:.3f} blocks per clock, latency {latency[0]}..{latency[-1]}, "
              f"longest wait {state['max_wait']}, {state['resets']} reset clocks, "
              f"{state['lost']} blocks lost in them")
    if name == "full rate":
        assert state["rate"] >= 0.97 / PASSES, "the pipeline does not reach its rate"
    if name == "single" and PASSES == 2:
        assert latency == [dut.pipeline_func.core_latency + 4], "latency of a block alone"
    if name.endswith("stalls"):
        assert state["full"], "the stalls did not use up the credits"
    if name.startswith("resets"):
        assert state["lost"], "no reset hit a block"
    state.update(phase=state["phase"] + 1, start=state["cycle"], accepted=0, latencies=set(),
                 max_wait=0, resets=0, lost=0, full=0)
    if state["phase"] == len(PHASES):
        state["phase"] = 0
        state["done"] = 1
        sim_finish()


@final(sim=True)
def finish_checks():
    assert state.get("done"), "the run ended early"
    sim_print(f"ChaCha20 block pipeline, {PASSES} pass(es): "
              f"{sum(d.checked for d in directions)} blocks PASSED")
