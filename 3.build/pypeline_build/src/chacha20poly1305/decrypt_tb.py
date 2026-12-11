# pyright: reportInvalidTypeForm=none
# SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba
# SPDX-License-Identifier: BSD-3-Clause

"""Native decrypt driver for correctness and performance simulation.

Send reference ciphertext and tags; check the returned plaintext and verdict.
Decrypt draws its own packets, not encrypt's, so a direction mix-up fails.
Tampered packets (one bit of the tag, ciphertext or AAD flipped) must still
return plaintext with a false verdict. Shared AXI
helpers check transfers and stalled-beat stability; final assertions reject
mismatches and incomplete runs. tb_common_sim.py selects packet lengths and
stress patterns; PERF selects valid packets in perf_tb_common.py's phases.
See ../../README.md#simulation for run instructions and
decrypt_syn_tb.py for the fixed-vector testbench.
"""
import wireguard_env  # noqa: F401

import random

from pypeline import (
    MAIN,
    final,
    initial,
    sim_input,
    sim_output,
    sim_print,
    uint1_t,
)

import decrypt_dataflow

from aead_types import (
    aead_axis_if_t,
    AEAD_BEAT_BYTES,
)
from axi.axis_sim import AxisSimSink, Scoreboard
import tb_common_sim as common

NUM_TOTAL_PACKETS = common.NUM_RANDOM_PACKETS + 1  # final packet has a tampered tag

# Callbacks use detached copies of module globals: mutate this dictionary in
# place so they and chacha20poly1305_tb.py's completion checker share updates.
dec_state = {
    "rng": None,  # created by start()
    "errors": 0,
    "in_packet_idx": 0,
    "gen_log": [],  # (plaintext length, expected verdict) entries for reporting
    "printed_gen_count": 0,
    "out_packet_idx": 0,  # packets checked; also used by the completion checker
    "cycle": 0,
    "last_move": 0,  # cycle of the last accepted input or output beat
    "verdict_beats": 0,  # accepted output beats whose verdict was checked
}

_scoreboard = Scoreboard()
_params = common.PacketParams("decrypt")
# Per-packet coverage facts; chacha20poly1305_tb.py writes them out.
packet_log = common.PacketLog("decrypt")
_src = common.ConvergedAxisSource(aead_axis_if_t, AEAD_BEAT_BYTES)
if common.PERF:
    import perf_tb_common as perf

    _snk = AxisSimSink(aead_axis_if_t, AEAD_BEAT_BYTES, scoreboard=_scoreboard)
    _runner = perf.make_runner("decrypt", _src, _snk, _scoreboard, perf.decrypt_frame_builder)
else:
    _snk = common.ConvergedAxisSink(aead_axis_if_t, AEAD_BEAT_BYTES, scoreboard=_scoreboard)


def _generate_packet(rng: random.Random, packet_idx: int) -> dict:
    """Generate a reference packet, corrupting its tag for negative cases."""
    if packet_idx < common.NUM_RANDOM_PACKETS:
        length = common.next_packet_length(rng, packet_idx)
    else:
        length = rng.randint(common.PACKET_LEN_MIN, common.PACKET_LEN_MAX)

    _params.next_packet()
    plaintext, ciphertext, tag = common.generate_packet(rng, length, _params)

    # Always end with a bad packet. Stress also rejects a middle packet to check
    # tag/verdict alignment when valid packets follow it.
    tamper = packet_idx >= common.NUM_RANDOM_PACKETS or (
        common.STRESS and packet_idx == common.NUM_RANDOM_PACKETS // 2
    )
    note = ""
    if tamper:
        # Flip one random bit of the tag, the ciphertext or the AAD on the ports.
        # A ciphertext bit flips the same plaintext bit: the core still returns it.
        where = rng.choice(("tag", "ciphertext", "aad")[: 3 if _params.aad_len else 2])
        bit = 1 << rng.randrange(8)
        if where == "tag":
            i = rng.randrange(len(tag))
            tag = tag[:i] + bytes([tag[i] ^ bit]) + tag[i + 1:]
        elif where == "ciphertext":
            i = rng.randrange(length)
            ciphertext = ciphertext[:i] + bytes([ciphertext[i] ^ bit]) + ciphertext[i + 1:]
            plaintext = plaintext[:i] + bytes([plaintext[i] ^ bit]) + plaintext[i + 1:]
        else:
            i = rng.randrange(_params.aad_len)
            _params.aad = _params.aad[:i] + [_params.aad[i] ^ bit] + _params.aad[i + 1:]
        note = f" [tampered {where} byte {i}, expect reject]"

    return {
        "plaintext": plaintext,
        "ciphertext": ciphertext,
        "tag": tag,
        "expected_verified": int(not tamper),
        "note": note,
    }


@sim_input
def drive_in_word() -> aead_axis_if_t.stream_t:
    if common.PERF:
        _runner.prepare_input()
        return _src.drive(_runner.meter.cycle == 0).stream  # cycle 0 resets the core

    if dec_state["in_packet_idx"] < NUM_TOTAL_PACKETS and _src.idle():
        idx = dec_state["in_packet_idx"]
        pkt = _generate_packet(dec_state["rng"], idx)
        dec_state["gen_log"].append(
            (len(pkt["plaintext"]), pkt["expected_verified"], pkt["note"])
        )
        _scoreboard.expect(
            pkt["plaintext"],
            idx=idx,
            length=len(pkt["plaintext"]),
            aad_len=_params.aad_len,
            expected_verified=pkt["expected_verified"],
        )
        # The tag follows ciphertext without padding; the source derives keep.
        _src.send(pkt["ciphertext"] + pkt["tag"])
        dec_state["in_packet_idx"] += 1

    return _src.drive(common.input_paused("decrypt", dec_state["cycle"])).stream


@sim_input
def drive_out_ready() -> uint1_t:
    return common.output_ready("decrypt", dec_state["cycle"])


@initial(sim=True)
def start():
    if common.PERF:
        sim_print("=== ChaCha20-Poly1305 PERFORMANCE measurement (decrypt side) ===")
        sim_print(f"Decrypt: phases = {[p['name'] for p in perf.PHASES]}")
        sim_print(f"Decrypt: seed = {perf.SEED}, json = {perf.JSON_PATH or '(none)'}")
        return
    dec_state["rng"] = common.direction_rng("decrypt")
    sim_print(
        "=== ChaCha20-Poly1305 Decryption Test (non-synthesizable, on-the-fly random vectors) ==="
    )
    sim_print(f"Decrypt: RNG seed = {common.SEED} (its own stream, not encrypt's)")
    sim_print("Decrypt: a random key, nonce and AAD per packet")


@sim_output
def report_new_packets():
    # Report from @sim_output, after this cycle's input generation.
    while dec_state["printed_gen_count"] < len(dec_state["gen_log"]):
        idx = dec_state["printed_gen_count"]
        length, _, tamper_note = dec_state["gen_log"][idx]
        sim_print(f"Decrypt: Generated packet {idx} ({length} bytes){tamper_note}")
        dec_state["printed_gen_count"] += 1


@sim_output
def check_out():
    # Commit input acceptance and sample output after ready/valid have settled.
    ready = int(decrypt_dataflow.port_axis_in_if.ready)
    incoming = decrypt_dataflow.port_axis_in_if.stream
    if common.PERF:
        valid = int(incoming.valid)
        _runner.note_in(
            valid=valid,
            ready=ready,
            keep_count=perf.keep_count(incoming) if valid else 0,
            eod=int(incoming.data.eod[0]),
        )
    else:
        dec_state["cycle"] += 1
        packet_log.note_input(
            dec_state["cycle"], int(incoming.valid), ready, int(incoming.data.eod[0])
        )
    accepted_in = _src.commit(ready)
    out = decrypt_dataflow.port_axis_out_if.stream
    # Include the verdict in stalled-beat checks. PERF compares its expected
    # value when the packet completes; otherwise every accepted beat must carry it
    # (DECRYPT_STREAM: the last beat; the others carry 0).
    got_verified = decrypt_dataflow.port_is_verified_out
    accepted_out = int(out.valid) and int(decrypt_dataflow.port_axis_out_if.ready)
    if not common.PERF and accepted_out:
        idx = dec_state["out_packet_idx"]
        # An output beat with no packet in flight is reported by the scoreboard
        # once its frame ends; here it has no verdict to compare.
        if idx < len(dec_state["gen_log"]):
            dec_state["verdict_beats"] += 1
            expected_verified = dec_state["gen_log"][idx][1]
            if wireguard_env.DECRYPT_STREAM and not int(out.data.eod[0]):
                expected_verified = 0
            if int(got_verified) != expected_verified:
                dec_state["errors"] += 1
                sim_print(
                    f"ERROR: Decrypt: is_verified mismatch packet {idx} on accepted "
                    f"output beat {dec_state['verdict_beats']}. "
                    f"expected {expected_verified} got {got_verified}"
                )
    if common.PERF:
        _runner.note_out(
            valid=int(out.valid),
            keep_count=perf.keep_count(out) if out.valid else 0,
            eod=int(out.data.eod[0]),
        )
        _snk.step(aead_axis_if_t.fwd_t(out))
    else:
        _snk.step(
            aead_axis_if_t.fwd_t(out),
            ready=decrypt_dataflow.port_axis_out_if.ready,
            sideband=got_verified,
        )
        if accepted_in or accepted_out:
            dec_state["last_move"] = dec_state["cycle"]
    result = _snk.check_nowait()
    if result is not None:
        idx = result.get("idx", "?")
        if common.PERF:
            expected_verified = result.get("expected_verified")
            verdict_mismatch = expected_verified is not None and got_verified != expected_verified
            message = perf.packet_mismatch_message(result, "Plaintext")
            if verdict_mismatch:
                message = (
                    f"is_verified mismatch packet {idx}: expected "
                    f"{expected_verified} got {got_verified}"
                )
            _runner.note_checked(result["passed"] and not verdict_mismatch, message)
        else:
            common.check_packet_result("Decrypt", "Plaintext", dec_state, result)
            packet_log.note_output(dec_state["cycle"], result, _snk.stalled_cycles, got_verified)
            sim_print(f"Decrypt: Test {idx} DONE!")
            dec_state["out_packet_idx"] += 1
    if common.PERF:
        for line in _runner.drain_log():
            sim_print(line)
        _runner.tick()


@final(sim=True)
def finish_checks():
    if not common.PERF:
        common.check_completion("Decrypt", dec_state, NUM_TOTAL_PACKETS, _scoreboard)


# Simulation-only MAINs: this testbench has no hardware. The driver runs once per cycle,
# before the cycle converges; the checker after it, on the converged wires.
@MAIN
@sim_input
def decrypt_tb_drive():
    decrypt_dataflow.port_axis_in_if.stream = drive_in_word()
    # After drive_in_word(): a new packet brings its own.
    decrypt_dataflow.port_key = _params.key
    decrypt_dataflow.port_nonce = _params.nonce
    decrypt_dataflow.port_aad = _params.aad
    decrypt_dataflow.port_aad_len = _params.aad_len

    decrypt_dataflow.port_axis_out_if.ready = 1
    if not common.PERF and common.STRESS:
        decrypt_dataflow.port_axis_out_if.ready = drive_out_ready()


@MAIN
@sim_output
def decrypt_tb_check():
    if not common.PERF:
        report_new_packets()
    check_out()
