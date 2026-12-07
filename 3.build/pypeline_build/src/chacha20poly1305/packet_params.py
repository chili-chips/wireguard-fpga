# SPDX-FileCopyrightText: 2026 Chili.CHIPS
#
# SPDX-License-Identifier: BSD-3-Clause

# pyright: reportInvalidTypeForm=none
"""Per-packet key, nonce, AAD and AAD length (#32).

The core takes them with each packet's first input beat and carries them
with the packet: they may change on the clock after that beat's handshake,
so the next packet can follow at once while this one is still in the core.
Like the beat's data, they are valid with the first beat's valid and stay
put until its handshake (AXI4-Stream's rule for a beat's payload).

Two FIFOs keep them in packet order, one per reader: ChaCha20 holds the
head (key, nonce) until the packet's last block is in its pipeline; the
authentication framing takes the head (AAD, AAD length) when the packet's
ciphertext reaches it. A full FIFO holds the next packet's first beat
until a packet has left; the beats inside a packet are never held.
"""
import wireguard_env  # noqa: F401

from pypeline import NamedTuple, struct, hw_func, Reg, uint1_t, uint8_t

from interface import interface
from interface_func import make_hw_func_from_interface_func

from aead_types import (
    CHACHA20_KEY_SIZE,
    CHACHA20_NONCE_SIZE,
    AAD_MAX_LEN,
    aead_axis_if_t,
    chacha20_params_t,
    chacha20_params_if_t,
    aad_params_t,
    aad_params_if_t,
    make_aead_lutram_fifo,
)

# Packets whose parameters can wait in each FIFO: the packets between the
# core's input and ChaCha20 (its input conversion holds one block), or
# between the input and the authentication framing (the ChaCha20 pipeline and
# the authentication FIFO). More of them only hold the input sooner; any
# depth is correct.
PARAMS_FIFO_DEPTH = 4


@struct
class packet_params_split_t(NamedTuple):
    axis_in_if: aead_axis_if_t.fb_t
    axis_out_if: aead_axis_if_t.fwd_t
    chacha_params_if: chacha20_params_if_t.fwd_t
    aad_params_if: aad_params_if_t.fwd_t


@hw_func
def packet_params_split(
    key: uint8_t[CHACHA20_KEY_SIZE],
    nonce: uint8_t[CHACHA20_NONCE_SIZE],
    aad: uint8_t[AAD_MAX_LEN],
    aad_len: uint8_t,
    axis_in_if: aead_axis_if_t.fwd_t,
    axis_out_if: aead_axis_if_t.fb_t,
    chacha_params_if: chacha20_params_if_t.fb_t,
    aad_params_if: aad_params_if_t.fb_t,
) -> packet_params_split_t:
    """Queue the parameters of each packet as its first beat comes; pass the beats."""
    o: packet_params_split_t
    in_packet: Reg[uint1_t]  # a beat of this packet is in, not its last
    queued: Reg[uint1_t]  # this packet's parameters are queued; its first beat waits

    # Queue them once per packet, into both FIFOs at once, while the first
    # beat is valid.
    push: uint1_t = (
        ~in_packet & ~queued & axis_in_if.stream.valid
        & chacha_params_if.ready & aad_params_if.ready
    )
    o.chacha_params_if.stream.valid = push
    o.chacha_params_if.stream.data = chacha20_params_t(key=key, nonce=nonce)
    o.aad_params_if.stream.valid = push
    o.aad_params_if.stream.data = aad_params_t(aad=aad, aad_len=aad_len)

    # A first beat passes only with its parameters queued (or queued now).
    go: uint1_t = in_packet | queued | push
    o.axis_out_if.stream = axis_in_if.stream
    o.axis_out_if.stream.valid = axis_in_if.stream.valid & go
    o.axis_in_if.ready = axis_out_if.ready & go

    if push:
        queued = 1
    if axis_in_if.stream.valid & o.axis_in_if.ready:
        queued = 0
        in_packet = ~axis_in_if.stream.data.eod[0]
    return o


def make_packet_params(direction):
    """The interface function of one direction, with its own two FIFOs."""
    chacha_fifo = make_aead_lutram_fifo(
        chacha20_params_t, PARAMS_FIFO_DEPTH, "params_chacha_fifo", direction,
        sizing={"method": "packet-params-v1", "entry_unit": "packet"},
    )
    aad_fifo = make_aead_lutram_fifo(
        aad_params_t, PARAMS_FIFO_DEPTH, "params_aad_fifo", direction,
        sizing={"method": "packet-params-v1", "entry_unit": "packet"},
    )

    @interface
    class packet_params_ports(NamedTuple):
        axis_out_if: aead_axis_if_t
        chacha_params_if: chacha20_params_if_t
        aad_params_if: aad_params_if_t

    def packet_params(
        key: uint8_t[CHACHA20_KEY_SIZE],
        nonce: uint8_t[CHACHA20_NONCE_SIZE],
        aad: uint8_t[AAD_MAX_LEN],
        aad_len: uint8_t,
        axis_in_if: aead_axis_if_t,
    ) -> packet_params_ports:
        split = packet_params_split(
            key=key, nonce=nonce, aad=aad, aad_len=aad_len, axis_in_if=axis_in_if
        )
        chacha_q = chacha_fifo(in_stream_if=split.chacha_params_if)
        aad_q = aad_fifo(in_stream_if=split.aad_params_if)
        return packet_params_ports(
            axis_out_if=split.axis_out_if,
            chacha_params_if=chacha_q.out_stream_if,
            aad_params_if=aad_q.out_stream_if,
        )

    return make_hw_func_from_interface_func(packet_params)
