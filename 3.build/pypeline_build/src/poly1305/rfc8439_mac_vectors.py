# SPDX-FileCopyrightText: 2026 Chili.CHIPS
#
# SPDX-License-Identifier: BSD-3-Clause

"""RFC 8439 vectors for the MAC testbench (mac_components_tb.py, mode `mac`),
as (name, key, message, tag).

The MAC takes only whole 16-byte blocks with bit 128 set, the AEAD's padded
form, so these are the vectors whose Poly1305 input is whole blocks: the
AEAD vectors of 2.8.2 (10 blocks) and A.5 (19 blocks, a partial ciphertext
block zero-padded), an empty plaintext and AAD (the lengths block alone),
and the A.3 Poly1305 vectors #1 and #5-#11, which hit the reduction edges.
Every tag is the RFC's own, except the empty AEAD's, which `cryptography`
computes; each is also checked against `cryptography`.
"""
import struct

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.poly1305 import Poly1305


def _hex(text):
    return bytes.fromhex(text.replace(" ", "").replace(":", ""))


def _pad16(data):
    return data + bytes(-len(data) % 16)


def _aead_mac_input(key, nonce, aad, plaintext):
    """One-time key and Poly1305 input of RFC 8439 2.8 for one AEAD packet."""
    def chacha(counter, data):
        cipher = Cipher(algorithms.ChaCha20(key, struct.pack("<I", counter) + nonce), mode=None)
        return cipher.encryptor().update(data)

    one_time_key = chacha(0, bytes(64))[:32]
    ciphertext = chacha(1, plaintext)
    mac_data = (_pad16(aad) + _pad16(ciphertext)
                + struct.pack("<QQ", len(aad), len(ciphertext)))
    return one_time_key, mac_data, ciphertext


def _aead_case(name, key, nonce, aad, plaintext, tag):
    one_time_key, mac_data, ciphertext = _aead_mac_input(key, nonce, aad, plaintext)
    sealed = ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
    assert sealed == ciphertext + tag, name + ": AEAD reference disagrees"
    return name, one_time_key, mac_data, tag


def _poly_case(name, key, message, tag):
    return name, key, message, tag


_KEY_282 = bytes(range(0x80, 0xA0))
_PT_282 = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one"
           b" tip for the future, sunscreen would be it.")
_PT_A5 = ("Internet-Drafts are draft documents valid for a maximum of six months"
          " and may be updated, replaced, or obsoleted by other documents at any"
          " time. It is inappropriate to use Internet-Drafts as reference material"
          " or to cite them other than as /“work in progress./”").encode()
_R1_S0 = _hex("01" + "00" * 31)
_R2_S0 = _hex("02" + "00" * 31)
_R10 = _hex("01 00 00 00 00 00 00 00 04 00 00 00 00 00 00 00" + "00" * 16)
_DATA10 = _hex("E3 35 94 D7 50 5E 43 B9 00 00 00 00 00 00 00 00"
               "33 94 D7 50 5E 43 79 CD 01 00 00 00 00 00 00 00"
               "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"
               "01 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00")

VECTORS = [
    _aead_case("2.8.2 AEAD", _KEY_282, _hex("07 00 00 00 40 41 42 43 44 45 46 47"),
               _hex("50 51 52 53 c0 c1 c2 c3 c4 c5 c6 c7"), _PT_282,
               _hex("1a e1 0b 59 4f 09 e2 6a 7e 90 2e cb d0 60 06 91")),
    _aead_case("A.5 AEAD",
               _hex("1c 92 40 a5 eb 55 d3 8a f3 33 88 86 04 f6 b5 f0"
                    "47 39 17 c1 40 2b 80 09 9d ca 5c bc 20 70 75 c0"),
               _hex("00 00 00 00 01 02 03 04 05 06 07 08"),
               _hex("f3 33 88 86 00 00 00 00 00 00 4e 91"), _PT_A5,
               _hex("ee ad 9d 67 89 0c bb 22 39 23 36 fe a1 85 1f 38")),
    _aead_case("empty AEAD", _KEY_282, _hex("07 00 00 00 40 41 42 43 44 45 46 47"),
               b"", b"", ChaCha20Poly1305(_KEY_282).encrypt(
                   _hex("07 00 00 00 40 41 42 43 44 45 46 47"), b"", b"")),
    _poly_case("A.3 #1", bytes(32), bytes(64), bytes(16)),
    _poly_case("A.3 #5", _R2_S0, _hex("FF" * 16), _hex("03" + "00" * 15)),
    _poly_case("A.3 #6", _hex("02" + "00" * 15 + "FF" * 16), _hex("02" + "00" * 15),
               _hex("03" + "00" * 15)),
    _poly_case("A.3 #7", _R1_S0,
               _hex("FF" * 16 + "F0" + "FF" * 15 + "11" + "00" * 15),
               _hex("05" + "00" * 15)),
    _poly_case("A.3 #8", _R1_S0, _hex("FF" * 16 + "FB" + "FE" * 15 + "01" * 16),
               bytes(16)),
    _poly_case("A.3 #9", _R2_S0, _hex("FD" + "FF" * 15), _hex("FA" + "FF" * 15)),
    _poly_case("A.3 #10", _R10, _DATA10,
               _hex("14 00 00 00 00 00 00 00 55 00 00 00 00 00 00 00")),
    _poly_case("A.3 #11", _R10, _DATA10[:48], _hex("13" + "00" * 15)),
]

for _name, _key, _message, _tag in VECTORS:
    assert len(_message) % 16 == 0 and _message, _name + ": not whole blocks"
    assert Poly1305.generate_tag(_key, _message) == _tag, _name + ": RFC tag disagrees"
