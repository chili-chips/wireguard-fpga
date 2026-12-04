# SPDX-FileCopyrightText: 2026 Julian Kemmerer
# SPDX-FileCopyrightText: 2026 Chili.CHIPS
#
# SPDX-License-Identifier: BSD-3-Clause

# pyright: reportInvalidTypeForm=none
"""Shared Poly1305 arithmetic, independent of either MAC controller.

Canonical residues use 130 bits and full products use 260 bits. The legacy
limb multiplier retains the low 320 bits, enough for every MAC product.
See poly1305_design.md for multiplier choices and arithmetic bounds.
"""
import wireguard_env  # noqa: F401

from pypeline import (
    NamedTuple, Reg, NO_RESET, struct, hw_func, uint8_t, uint64_t, make_uint_t,
    array_to_uint_le, make_type_from_bytes, register_operator,
)
from stream import make_stream_interface

U320_NLIMBS = 5
U320_NBYTES = 40
uint320_t = make_uint_t(320)
uint128_t = make_uint_t(128)

# The low two bits of limb 2 lie below 2^130.
_MASK = 0x3


@struct
class u320_t(NamedTuple):
    limbs: uint64_t[U320_NLIMBS]


u320_stream_if_t = make_stream_interface(u320_t)


def u320_null():
    return u320_t(limbs=[0] * U320_NLIMBS)


# 16-byte array wrapper for the r/s key halves
@struct
class u8_16_t(NamedTuple):
    bytes: uint8_t[16]


# Apply clamping to the 'r' part of the key
@hw_func
def clamp(r: u8_16_t) -> u8_16_t:
    o: u8_16_t = r
    o.bytes[3] = o.bytes[3] & 15
    o.bytes[7] = o.bytes[7] & 15
    o.bytes[11] = o.bytes[11] & 15
    o.bytes[15] = o.bytes[15] & 15
    o.bytes[4] = o.bytes[4] & 252
    o.bytes[8] = o.bytes[8] & 252
    o.bytes[12] = o.bytes[12] & 252
    return o


# Bytes to u320_t, little-endian per 64b limb.
bytes_to_uint320 = make_type_from_bytes(u320_t)


# Zero-extend the 16-byte r/s key halves.
@hw_func
def bytes16_to_uint320(src: uint8_t[16]) -> u320_t:
    padded: uint8_t[U320_NBYTES] = [0] * U320_NBYTES
    for i in range(16):
        padded[i] = src[i]
    rv: u320_t = bytes_to_uint320(padded)
    return rv


# Add modulo 2^320.
@hw_func
def uint320_add(a: u320_t, b: u320_t) -> u320_t:
    a_uint: uint320_t = array_to_uint_le(a.limbs)
    b_uint: uint320_t = array_to_uint_le(b.limbs)
    rv_uint: uint320_t = a_uint + b_uint
    rv: u320_t
    for i in range(U320_NLIMBS):
        rv.limbs[i] = rv_uint >> (i * 64)
    return rv


# Multiply two u320_t values (schoolbook, result truncated to 320 bits)
@hw_func
def uint320_mul(a: u320_t, b: u320_t) -> u320_t:
    temp: u320_t = u320_null()

    # Each 64x64 product accumulates into limb i+j, carrying into the next
    # limb. The three terms sum to at most 2^128 - 1 and fit in uint128_t.
    for i in range(U320_NLIMBS):
        carry: uint64_t = 0
        for j in range(U320_NLIMBS - i):
            acc: uint128_t = (a.limbs[i] * b.limbs[j]) + temp.limbs[i + j] + carry
            temp.limbs[i + j] = acc  # low 64 bits
            carry = acc >> 64  # high 64 bits

    res: u320_t = temp
    return res


# One partial-reduction pass folding the bits at/above 2^130 back into the
# low bits: x = q*2^130 + rem  =>  x == rem + 5*q (mod 2^130 - 5)
@hw_func
def uint320_fold(v: u320_t) -> u320_t:
    # rem = v mod 2^130
    rem: u320_t = v
    rem.limbs[2] = v.limbs[2] & _MASK
    rem.limbs[3] = 0
    rem.limbs[4] = 0
    # q = v >> 130 (fits in 3 limbs)
    q0: uint64_t = (v.limbs[2] >> 2) | (v.limbs[3] << 62)
    q1: uint64_t = (v.limbs[3] >> 2) | (v.limbs[4] << 62)
    q2: uint64_t = v.limbs[4] >> 2
    # mul5 = 5*q, carrying between limbs (each q_i*5 is up to 67 bits)
    mul5: u320_t = u320_null()
    p: uint128_t = q0 * 5
    mul5.limbs[0] = p
    p = (q1 * 5) + (p >> 64)
    mul5.limbs[1] = p
    p = (q2 * 5) + (p >> 64)
    mul5.limbs[2] = p
    mul5.limbs[3] = p >> 64
    rv: u320_t = uint320_add(rem, mul5)
    return rv


# Reduce a u320_t modulo 2^130 - 5 (full reduction, any 320-bit input)
@hw_func
def uint320_mod_prime(a: u320_t) -> u320_t:
    # Three folds bring any 320-bit value strictly below 2^130:
    #   320 bits -> < 2^193 -> < 2^130 + 2^66 -> < 2^130
    v: u320_t = uint320_fold(a)
    v = uint320_fold(v)
    v = uint320_fold(v)

    # Check if result is still >= 2^130 - 5
    if (
        ((v.limbs[2] & _MASK) == _MASK)
        and (v.limbs[1] == 0xFFFFFFFFFFFFFFFF)
        and (v.limbs[0] >= 0xFFFFFFFFFFFFFFFB)
    ):
        # Subtract 2^130 - 5
        diff: uint64_t = v.limbs[0] - 0xFFFFFFFFFFFFFFFB
        borrow: uint64_t = diff > v.limbs[0]
        v.limbs[0] = diff

        diff = v.limbs[1] - 0xFFFFFFFFFFFFFFFF - borrow
        borrow = (diff > v.limbs[1]) | ((diff == v.limbs[1]) & borrow)
        v.limbs[1] = diff

        v.limbs[2] = v.limbs[2] - 3 - borrow
        v.limbs[2] = v.limbs[2] & _MASK  # Ensure top bits are zero
    return v


# Exact widths keep the interleaved MAC's multipliers and compute registers
# bounded to residues and full products. Legacy uses the limb helpers above.
uint130_t = make_uint_t(130)
uint131_t = make_uint_t(131)
uint132_t = make_uint_t(132)
uint133_t = make_uint_t(133)
uint260_t = make_uint_t(260)
uint3_t = make_uint_t(3)
uint5_t = make_uint_t(5)
uint6_t = make_uint_t(6)
POLY1305_P = (1 << 130) - 5

# Register only 130x130 products; leave legacy limbs and constant products
# unchanged. Pinned inferred leaves prevent recursive operator dispatch.
# Thanks to FPGA-House-AG for the Karatsuba reference linked in poly1305_design.md.
if wireguard_env.POLY1305_MULT_IMPL in ("hybrid", "hybrid_square", "inferred_body"):
    from operators.soft_mult import make_mult_karatsuba_inferred_leaves

    register_operator(
        "INFERRED_MULT", uint130_t, uint130_t,
        make_mult_karatsuba_inferred_leaves(uint130_t, uint130_t, threshold=34),
    )


@hw_func
def uint260_fold_add(value: uint260_t, c: uint130_t) -> uint133_t:
    """First fold, 2^130 = 5 (mod p), plus c: low + c + 5*high < 7*2^130.

    5*high is high + 4*high. low + c and high + 4*high run side by side, so
    the stage is about one carry chain deep. c = 0 gives the plain fold.
    """
    low: uint130_t = value
    high: uint130_t = value >> 130
    high4: uint132_t = high
    high4 = high4 << 2
    low_c: uint131_t = low + c
    high5: uint133_t = high + high4
    folded: uint133_t = low_c + high5
    return folded


@hw_func
def uint133_mod_prime(folded: uint133_t) -> uint130_t:
    """Canonical residue of a first fold (< 7*2^130), no compare tree.

    x = low + 5*high <= 2^130 + 29 < 2p, and x >= p exactly when
    y = x + 5 >= 2^130, where y - 2^130 = x - p. The two adds are parallel,
    and bit 130 of y selects the result.
    """
    low: uint130_t = folded
    high: uint3_t = folded >> 130
    high4: uint5_t = high
    high4 = high4 << 2
    fold5: uint5_t = high4 + high
    fold5_p: uint6_t = fold5 + 5
    x: uint131_t = low + fold5
    y: uint131_t = low + fold5_p
    result: uint130_t = x
    if y >> 130:
        result = y
    return result


@hw_func
def uint260_mod_prime(value: uint260_t) -> uint130_t:
    """Exact reduction for every 260-bit input: one fold, then a selected subtract."""
    return uint133_mod_prime(uint260_fold_add(value, 0))


@hw_func
def residue_mul_mod(a: uint130_t, b: uint130_t) -> uint130_t:
    product: uint260_t = a * b
    return uint260_mod_prime(product)


def make_hybrid_square(width):
    """Full square: Karatsuba above 34 bits, three products at 18-34 bits,
    and one inferred product at 1-17 bits.

    Recombination shifts use the full result width to preserve carries.
    """
    from operators.soft_mult import make_inferred_mult
    if not isinstance(width, int) or width < 1:
        raise ValueError("square width must be a positive integer")
    input_t = make_uint_t(width)
    result_t = make_uint_t(2 * width)
    if width <= 17:
        multiply = make_inferred_mult(input_t, input_t)

        @hw_func
        def inferred_square(x: input_t) -> result_t:
            return multiply(x, x)
        return inferred_square

    half = width // 2
    lo_t = make_uint_t(half)
    hi_t = make_uint_t(width - half)
    if width <= 34:
        multiply_lo = make_inferred_mult(lo_t, lo_t)
        multiply_hi = make_inferred_mult(hi_t, hi_t)
        multiply_cross = make_inferred_mult(lo_t, hi_t)

        @hw_func
        def three_product_square(x: input_t) -> result_t:
            lo: lo_t = x
            hi: hi_t = x >> half
            z0: result_t = multiply_lo(lo, lo)
            z2: result_t = multiply_hi(hi, hi)
            cross: result_t = multiply_cross(lo, hi)
            result: result_t = z0 + (cross << (half + 1)) + (z2 << (2 * half))
            return result
        return three_product_square

    sum_t = make_uint_t(width - half + 1)
    square_lo = make_hybrid_square(half)
    square_hi = make_hybrid_square(width - half)
    square_sum = make_hybrid_square(width - half + 1)

    @hw_func
    def karatsuba_square(x: input_t) -> result_t:
        lo: lo_t = x
        hi: hi_t = x >> half
        total: sum_t = lo + hi
        z0: result_t = square_lo(lo)
        z2: result_t = square_hi(hi)
        zs: result_t = square_sum(total)
        cross: result_t = zs - z0 - z2
        result: result_t = z0 + (cross << half) + (z2 << (2 * half))
        return result
    return karatsuba_square


square130 = make_hybrid_square(130)


@hw_func
def residue_square_mod(a: uint130_t) -> uint130_t:
    product: uint260_t = square130(a)
    return uint260_mod_prime(product)


@hw_func
def residue_mul_add_mod(a: uint130_t, b: uint130_t, c: uint130_t) -> uint130_t:
    product: uint260_t = a * b
    # Even for all-ones 130-bit operands, a*b+c is strictly below 2^260.
    value: uint260_t = product + c
    return uint260_mod_prime(value)


# Pin a wide inferred feedback product to reduce pipeline depth, lane count,
# and initialization/finalization work, bypassing the Karatsuba registration above.
if wireguard_env.POLY1305_MULT_IMPL == "inferred_body":
    from operators.soft_mult import make_inferred_mult
    _feedback_mult = make_inferred_mult(uint130_t, uint130_t)

    @hw_func
    def residue_mul_add_mod_inferred(a: uint130_t, b: uint130_t, c: uint130_t) -> uint130_t:
        product: uint260_t = _feedback_mult(a, b)
        value: uint260_t = product + c
        return uint260_mod_prime(value)

    feedback_mul_add_mod = residue_mul_add_mod_inferred
else:
    feedback_mul_add_mod = residue_mul_add_mod

# Even initialization exponents use the explicit modular square.
SQUARE_POWERS = wireguard_env.POLY1305_MULT_IMPL in ("hybrid_square", "inferred_body")


@hw_func
def residue_add_mod(a: uint130_t, b: uint130_t) -> uint130_t:
    value: uint131_t = a + b
    low: uint130_t = value
    high: uint3_t = value >> 130
    folded: uint131_t = low + high * 5
    if folded >= POLY1305_P:
        folded -= POLY1305_P
    result: uint130_t = folded
    return result


# Tiled carry-save product for the 128-bit feedback body (#67).
#
# A*B + c is 64 DSP-sized 17x17 tiles and an adder tree with no wide carry
# chain. Each tile is one DSP48E1 with its registers (tile_dsp). Tiles on one
# diagonal i+j sit 17*(i+j) bits up, 34 bits wide, so tiles of every second
# diagonal never overlap: 15 words take all 64 tiles by concatenation alone.
# Carry-save 3:2 adders (LUTs only) take the 15 words and c down to two, fold
# 2^130 = 5 (mod p) in carry-save form, and a single 133-bit add finishes:
# fold < 7*2^130, which uint133_mod_prime takes. Every word of a carry-save
# tree is at most the true total (< 2^260), so 260 bits never drop a carry.
# See poly1305_design.md#feedback-stages.
TILE_BITS = 17
TILE_LIMBS = 8  # 8*17 = 136 >= 130
TILE_COUNT = TILE_LIMBS * TILE_LIMBS
# Diagonal d = i+j holds min(d, 14-d)+1 tiles: 7 words for even d, 8 for odd.
EVEN_WORDS = 7
TILE_WORDS = 15
uint17_t = make_uint_t(TILE_BITS)
uint34_t = make_uint_t(2 * TILE_BITS)

from operators.soft_mult import make_inferred_mult as _make_inferred_mult  # noqa: E402

# Pinned plain `*`: a 17x17 product maps to one DSP48E1 in every multiplier mode.
_tile_mult = _make_inferred_mult(uint17_t, uint17_t)


@struct
class tiles_t(NamedTuple):
    values: uint34_t[TILE_COUNT]


@struct
class tile_words_t(NamedTuple):
    values: uint260_t[TILE_WORDS + 1]


@struct
class csa260_t(NamedTuple):
    sum: uint260_t
    carry: uint260_t


@struct
class csa133_t(NamedTuple):
    sum: uint133_t
    carry: uint133_t


@struct
class partial6_t(NamedTuple):
    values: uint260_t[6]


@hw_func
def tile_dsp(a: uint17_t, b: uint17_t) -> uint34_t:
    """One DSP48E1: a*b three clocks later (AREG/BREG, MREG, PREG).

    The registers belong to the tile, one set per DSP. As one register for
    all 64 tiles they become a single 2176-bit vector in the exported
    Verilog, and Vivado then leaves MREG unused (#67).
    """
    a_r: Reg[uint17_t, NO_RESET]
    b_r: Reg[uint17_t, NO_RESET]
    m_r: Reg[uint34_t, NO_RESET]
    p_r: Reg[uint34_t, NO_RESET]
    product: uint34_t = p_r
    p_r = m_r
    m_r = _tile_mult(a_r, b_r)
    a_r = a
    b_r = b
    return product


TILE_DSP_REGISTERS = 3


@hw_func
def tile_products(a: uint130_t, b: uint130_t) -> tiles_t:
    """The 64 tile products a_i*b_j, tile 8i+j, TILE_DSP_REGISTERS clocks later."""
    o: tiles_t
    for i in range(TILE_LIMBS):
        a_limb: uint17_t = a >> (TILE_BITS * i)
        for j in range(TILE_LIMBS):
            b_limb: uint17_t = b >> (TILE_BITS * j)
            o.values[TILE_LIMBS * i + j] = tile_dsp(a_limb, b_limb)
    return o


@hw_func
def tile_words(p: tiles_t, c: uint130_t) -> tile_words_t:
    """Concatenate the tiles into 15 words (even diagonals first) plus c."""
    o: tile_words_t
    for w in range(TILE_WORDS):
        o.values[w] = 0
    o.values[TILE_WORDS] = c
    for i in range(TILE_LIMBS):
        for j in range(TILE_LIMBS):
            tile: uint260_t = p.values[TILE_LIMBS * i + j]
            # Word: the tile's place on its diagonal, counted from the
            # diagonal's smallest i; odd diagonals follow the even words.
            if i + j > TILE_LIMBS - 1:
                o.values[((i + j) % 2) * EVEN_WORDS + i - (i + j - TILE_LIMBS + 1)] = (
                    o.values[((i + j) % 2) * EVEN_WORDS + i - (i + j - TILE_LIMBS + 1)]
                    | (tile << (TILE_BITS * (i + j))))
            else:
                o.values[((i + j) % 2) * EVEN_WORDS + i] = (
                    o.values[((i + j) % 2) * EVEN_WORDS + i] | (tile << (TILE_BITS * (i + j))))
    return o


@hw_func
def csa260(x: uint260_t, y: uint260_t, z: uint260_t) -> csa260_t:
    """3:2 carry-save adder: sum + carry = x + y + z."""
    o: csa260_t
    o.sum = x ^ y ^ z
    o.carry = ((x & y) | (x & z) | (y & z)) << 1
    return o


@hw_func
def csa133(x: uint133_t, y: uint133_t, z: uint133_t) -> csa133_t:
    o: csa133_t
    o.sum = x ^ y ^ z
    o.carry = ((x & y) | (x & z) | (y & z)) << 1
    return o


@hw_func
def tile_reduce16(w: tile_words_t) -> partial6_t:
    """16 words to 6 in three 3:2 levels (16 -> 11 -> 8 -> 6), LUTs only."""
    # Level 1: 5 adders, word 15 (c) passes.
    a0 = csa260(w.values[0], w.values[1], w.values[2])
    a1 = csa260(w.values[3], w.values[4], w.values[5])
    a2 = csa260(w.values[6], w.values[7], w.values[8])
    a3 = csa260(w.values[9], w.values[10], w.values[11])
    a4 = csa260(w.values[12], w.values[13], w.values[14])
    # Level 2: 11 -> 8.
    b0 = csa260(a0.sum, a0.carry, a1.sum)
    b1 = csa260(a1.carry, a2.sum, a2.carry)
    b2 = csa260(a3.sum, a3.carry, a4.sum)
    # Level 3: 8 -> 6.
    c0 = csa260(b0.sum, b0.carry, b1.sum)
    c1 = csa260(b1.carry, b2.sum, b2.carry)
    o: partial6_t
    o.values[0] = c0.sum
    o.values[1] = c0.carry
    o.values[2] = c1.sum
    o.values[3] = c1.carry
    o.values[4] = a4.carry
    o.values[5] = w.values[TILE_WORDS]
    return o


@hw_func
def tile_fold(x: partial6_t) -> csa133_t:
    """6 words to S + C, then the fold low + 5*high in carry-save form, to two
    133-bit words whose sum is < 7*2^130 and congruent to A*B + c (mod p)."""
    d0 = csa260(x.values[0], x.values[1], x.values[2])
    d1 = csa260(x.values[3], x.values[4], x.values[5])
    e0 = csa260(d0.sum, d0.carry, d1.sum)
    f0 = csa260(e0.sum, e0.carry, d1.carry)
    s_lo130: uint130_t = f0.sum
    c_lo130: uint130_t = f0.carry
    s_lo: uint133_t = s_lo130
    c_lo: uint133_t = c_lo130
    s_hi: uint130_t = f0.sum >> 130
    c_hi: uint130_t = f0.carry >> 130
    s_hi1: uint133_t = s_hi
    c_hi1: uint133_t = c_hi
    s_hi4: uint133_t = s_hi1 << 2
    c_hi4: uint133_t = c_hi1 << 2
    g0 = csa133(s_lo, c_lo, s_hi1)
    g1 = csa133(s_hi4, c_hi1, c_hi4)
    h0 = csa133(g0.sum, g0.carry, g1.sum)
    return csa133(h0.sum, h0.carry, g1.carry)
