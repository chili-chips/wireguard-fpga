#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chili.CHIPS
#
# SPDX-License-Identifier: BSD-3-Clause

"""A second writer of the configuration record (#4), to check config.c:
written from the format (2.sw/README.md, "Configuration in flash"), on
Python's zlib.crc32 and pyca/cryptography (X25519, our public key).

Prints the lines "config_host ref" prints: CRC-32s of fixed data, then the
records of the scenarios config_host.c builds (empty, key, max), as hex.
"""
import struct, zlib
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives import serialization

MAGIC = b"WGCF"
T_IDENTITY, T_NETWORK, T_PEER, T_ROUTE = 1, 2, 3, 4


def ip(a, b, c, d):
    return bytes([a, b, c, d])


def pub_of(priv):
    return X25519PrivateKey.from_private_bytes(priv).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def item(tag, value):
    return struct.pack("<BBH", tag, 0, len(value)) + value


def network(ports, mac, wg_ifc, wg_port):
    v = b""
    for k in range(4):
        a, m = ports.get(k, (ip(0, 0, 0, 0), ip(0, 0, 0, 0)))
        v += a + m
    return v + mac + bytes([wg_ifc]) + struct.pack("<H", wg_port)


def route(r, dst_ip, mask, gw, dst, enc, peer):
    return bytes([r]) + dst_ip + mask + gw + bytes([dst, enc, peer, 1])


def record(items, has_key, seq=1):
    payload = b"".join(items)
    hdr = MAGIC + struct.pack("<HHIIIII", 1, 0, seq, len(payload), zlib.crc32(payload),
                              1 if has_key else 0, 0)
    return hdr + struct.pack("<I", zlib.crc32(hdr)) + payload


DEFAULT_NET = network({0: (ip(192, 168, 1, 98), ip(255, 255, 255, 0))},
                      bytes([0xCC, 0xBA, 0xCA, 0xCA, 0x00, 0x01]), 1, 51820)


def scenario(name):
    if name == "empty":
        return record([item(T_NETWORK, DEFAULT_NET)], False)
    priv = bytes(0x20 + i for i in range(32))
    items = [item(T_IDENTITY, priv + pub_of(priv))]
    if name == "key":
        return record(items + [item(T_NETWORK, DEFAULT_NET)], True)
    items.append(item(T_NETWORK, network(
        {0: (ip(192, 168, 1, 98), ip(255, 255, 255, 0)),
         1: (ip(192, 168, 152, 254), ip(255, 255, 255, 0)),
         2: (ip(10, 3, 0, 1), ip(255, 255, 0, 0))},
        bytes([0x02, 0x11, 0x22, 0x33, 0x44, 0x50]), 3, 51999)))
    for n in range(1, 64):
        pub = bytes((n * 7 + i) & 0xFF for i in range(32))
        has_psk, has_ep = n % 2 == 1, n % 3 == 0
        psk = bytes((n + i * 3) & 0xFF for i in range(32)) if has_psk else bytes(32)
        ka = n * 5 if n % 4 == 0 else 0
        ep = (bytes([2, 0, 0, 0, 0, n]) + ip(10, 0, n, 1) + struct.pack("<H", 50000 + n) +
              bytes([1 + n % 4])) if has_ep else bytes(13)
        flags = (1 if has_psk else 0) | (2 if has_ep else 0)
        items.append(item(T_PEER, bytes([n, flags]) + struct.pack("<H", ka) + pub + psk + ep))
    for r in range(64):
        if r < 32:
            items.append(item(T_ROUTE, route(r, ip(10, r, 0, 0), ip(255, 255, 0, 0), ip(0, 0, 0, 0),
                                             1 + r % 4, 1, r % 63 + 1)))
        else:
            gw = ip(192, 168, 1, r) if r % 2 else ip(0, 0, 0, 0)
            items.append(item(T_ROUTE, route(r, ip(172, 16, r, 0), ip(255, 255, 255, 0), gw,
                                             r % 8, 0, r % 64)))
    return record(items, True)


for k in range(0, 301, 7):
    print("crc %d %08x" % (k, zlib.crc32(bytes((i * 37 + k) & 0xFF for i in range(k)))))
for name in ("empty", "key", "max"):
    print("record %s %s" % (name, scenario(name).hex()))
