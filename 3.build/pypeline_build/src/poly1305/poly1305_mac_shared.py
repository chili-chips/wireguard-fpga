# SPDX-FileCopyrightText: 2026 Chili.CHIPS
#
# SPDX-License-Identifier: BSD-3-Clause

# pyright: reportInvalidTypeForm=none
"""One 128-bit Poly1305 MAC for both directions (SHARE poly1305 at 128 bits).

One MAIN holds poly1305_mac_pipelined's two-port MAC: one body pipeline, each
direction with its own packet contexts and tag queue. Each direction's adapter
has the interface of a private MAC and connects to it over global wires, as
chacha20_pipeline_shared.py does for ChaCha20. See
poly1305_design.md#one-mac-for-both-directions.
"""
import wireguard_env  # noqa: F401

import core_clock

from pypeline import MAIN, Wire, hw_func, uint1_t
from stream import stream_perf_probe as perf_taps
from aead_types import (
    axis128_if_t, poly1305_key_stream_if_t, poly1305_auth_tag_stream_if_t,
)
from poly1305_mac_pipelined import (
    MAC_PORTS, DECRYPT_PORT, ENCRYPT_PORT, mac_result_t, poly1305_mac_ports,
    set_mac_metadata,
)

if MAC_PORTS != 2:
    raise ValueError("poly1305_mac_shared needs a build that shares the 128-bit MAC "
                     "(SHARE poly1305 or both, DATA_BITWIDTH 128)")

# Each compound Wire has exactly one forward and one reverse writer.
encrypt_key_if: Wire[poly1305_key_stream_if_t]
decrypt_key_if: Wire[poly1305_key_stream_if_t]
encrypt_data_in_if: Wire[axis128_if_t]
decrypt_data_in_if: Wire[axis128_if_t]
encrypt_auth_tag_if: Wire[poly1305_auth_tag_stream_if_t]
decrypt_auth_tag_if: Wire[poly1305_auth_tag_stream_if_t]


@MAIN(core_clock.CORE_CLOCK, reset_registers="all")
def poly1305_mac_shared():
    key: poly1305_key_stream_if_t.stream_t[MAC_PORTS]
    data_in: axis128_if_t.stream_t[MAC_PORTS]
    auth_tag_ready: uint1_t[MAC_PORTS]
    key[DECRYPT_PORT] = decrypt_key_if.stream
    key[ENCRYPT_PORT] = encrypt_key_if.stream
    data_in[DECRYPT_PORT] = decrypt_data_in_if.stream
    data_in[ENCRYPT_PORT] = encrypt_data_in_if.stream
    auth_tag_ready[DECRYPT_PORT] = decrypt_auth_tag_if.ready
    auth_tag_ready[ENCRYPT_PORT] = encrypt_auth_tag_if.ready
    mac = poly1305_mac_ports(key, data_in, auth_tag_ready)
    decrypt_key_if.ready = mac.key_ready[DECRYPT_PORT]
    encrypt_key_if.ready = mac.key_ready[ENCRYPT_PORT]
    decrypt_data_in_if.ready = mac.data_in_ready[DECRYPT_PORT]
    encrypt_data_in_if.ready = mac.data_in_ready[ENCRYPT_PORT]
    decrypt_auth_tag_if.stream = mac.auth_tag[DECRYPT_PORT]
    encrypt_auth_tag_if.stream = mac.auth_tag[ENCRYPT_PORT]


# Per-direction adapters keep a private MAC's interface. The handshake probes
# take each direction's label here; the MAIN's own name each port's.
@hw_func
def poly1305_encrypt_mac_shared_adapter(
    key_if: poly1305_key_stream_if_t.fwd_t,
    data_in_if: axis128_if_t.fwd_t,
    auth_tag_if: poly1305_auth_tag_stream_if_t.fb_t,
) -> mac_result_t:
    encrypt_key_if.stream = key_if.stream
    encrypt_data_in_if.stream = data_in_if.stream
    encrypt_auth_tag_if.ready = auth_tag_if.ready
    o: mac_result_t
    o.key_if.ready = encrypt_key_if.ready
    o.data_in_if.ready = encrypt_data_in_if.ready
    o.auth_tag_if.stream = encrypt_auth_tag_if.stream
    perf_taps.hs("poly1305.key_in", key_if.stream.valid, o.key_if.ready)
    perf_taps.hs("poly1305.data_in", data_in_if.stream.valid, o.data_in_if.ready,
                 data_in_if.stream.data.frag.keep)
    perf_taps.hs("poly1305.tag_out", o.auth_tag_if.stream.valid, auth_tag_if.ready)
    return o


@hw_func
def poly1305_decrypt_mac_shared_adapter(
    key_if: poly1305_key_stream_if_t.fwd_t,
    data_in_if: axis128_if_t.fwd_t,
    auth_tag_if: poly1305_auth_tag_stream_if_t.fb_t,
) -> mac_result_t:
    decrypt_key_if.stream = key_if.stream
    decrypt_data_in_if.stream = data_in_if.stream
    decrypt_auth_tag_if.ready = auth_tag_if.ready
    o: mac_result_t
    o.key_if.ready = decrypt_key_if.ready
    o.data_in_if.ready = decrypt_data_in_if.ready
    o.auth_tag_if.stream = decrypt_auth_tag_if.stream
    perf_taps.hs("poly1305.key_in", key_if.stream.valid, o.key_if.ready)
    perf_taps.hs("poly1305.data_in", data_in_if.stream.valid, o.data_in_if.ready,
                 data_in_if.stream.data.frag.keep)
    perf_taps.hs("poly1305.tag_out", o.auth_tag_if.stream.valid, auth_tag_if.ready)
    return o


set_mac_metadata(poly1305_encrypt_mac_shared_adapter)
set_mac_metadata(poly1305_decrypt_mac_shared_adapter)
ADAPTERS = {
    "encrypt": poly1305_encrypt_mac_shared_adapter,
    "decrypt": poly1305_decrypt_mac_shared_adapter,
}

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
