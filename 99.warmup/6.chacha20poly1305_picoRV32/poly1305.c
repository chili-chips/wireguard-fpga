/**
 * @file poly1305.c
 * @brief Simple implementation of Poly1305 MAC algorithm (RFC 8439)
 *
 * The 130-bit numbers are kept in five 26-bit limbs (the "donna-32" layout).
 * A 26-bit limb times a 26-bit limb (times 5 at most) fits in 64 bits, and a
 * sum of five such products still fits, so a 32-bit CPU needs only
 * 32x32->64-bit multiplies (MUL + MULHU on RV32IM).
 *
 * Reduction uses 2^130 = 5 (mod 2^130 - 5): whatever spills over bit 130
 * comes back in at the bottom times 5.
 */

#include "poly1305.h"
#include "string_bare.h"

#define BLOCK_SIZE 16
#define MASK26 0x3ffffffu

/**
 * @brief Read a 32-bit little-endian value (byte by byte: no alignment needed)
 */
static uint32_t load_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/**
 * @brief Write a 32-bit value little-endian
 */
static void store_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

/**
 * @brief Apply clamping to the 'r' part of the key
 *
 * @param r 16-byte array to clamp
 */
static void clamp(uint8_t r[16])
{
    r[3] &= 15;
    r[7] &= 15;
    r[11] &= 15;
    r[15] &= 15;
    r[4] &= 252;
    r[8] &= 252;
    r[12] &= 252;
}

/**
 * @brief Split a 16-byte little-endian number into five 26-bit limbs
 *
 * Limb i holds bits 26*i .. 26*i+25; it starts in byte 3*i at bit 2*i.
 */
static void bytes_to_limbs(uint32_t limbs[5], const uint8_t b[16])
{
    limbs[0] = (load_le32(b + 0)) & MASK26;
    limbs[1] = (load_le32(b + 3) >> 2) & MASK26;
    limbs[2] = (load_le32(b + 6) >> 4) & MASK26;
    limbs[3] = (load_le32(b + 9) >> 6) & MASK26;
    limbs[4] = (load_le32(b + 12) >> 8);
}

/**
 * @brief Hash one 16-byte block: h = (h + block + hibit * 2^128) * r mod p
 *
 * @param hibit 1 for a full block; 0 for the padded last block, which
 *              already carries its 0x01 byte
 */
static void poly1305_block(poly1305_ctx *ctx, const uint8_t m[16], uint32_t hibit)
{
    const uint32_t r0 = ctx->r[0], r1 = ctx->r[1], r2 = ctx->r[2], r3 = ctx->r[3], r4 = ctx->r[4];

    // r * 5 for the limbs that wrap past 2^130 (2^130 = 5 mod p)
    const uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;

    // h += m
    uint32_t m_limbs[5];
    bytes_to_limbs(m_limbs, m);
    uint32_t h0 = ctx->h[0] + m_limbs[0];
    uint32_t h1 = ctx->h[1] + m_limbs[1];
    uint32_t h2 = ctx->h[2] + m_limbs[2];
    uint32_t h3 = ctx->h[3] + m_limbs[3];
    uint32_t h4 = ctx->h[4] + m_limbs[4] + (hibit << 24); // bit 128 = bit 24 of limb 4

    // h * r, schoolbook, with the wrapped products folded back times 5
    uint64_t d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
    uint64_t d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
    uint64_t d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
    uint64_t d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
    uint64_t d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

    // Carry each limb into the next; the carry out of limb 4 comes back times 5
    uint32_t c;
    c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & MASK26;
    d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & MASK26;
    d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & MASK26;
    d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & MASK26;
    d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & MASK26;
    h0 += c * 5; c = h0 >> 26; h0 &= MASK26;
    h1 += c;

    ctx->h[0] = h0;
    ctx->h[1] = h1;
    ctx->h[2] = h2;
    ctx->h[3] = h3;
    ctx->h[4] = h4;
}

void poly1305_init(poly1305_ctx *ctx, const uint8_t *key)
{
    uint8_t r_bytes[16];

    // r = first half of the key, clamped as the spec says
    memcpy(r_bytes, key, 16);
    clamp(r_bytes);
    bytes_to_limbs(ctx->r, r_bytes);

    // s = second half of the key, added at the end
    for (int i = 0; i < 4; i++)
        ctx->s[i] = load_le32(key + 16 + 4 * i);

    // Accumulator starts at 0
    memset(ctx->h, 0, sizeof(ctx->h));
    ctx->leftover = 0;
}

void poly1305_update(poly1305_ctx *ctx, const uint8_t *message, size_t message_length)
{
    // Top up a partly filled block first
    if (ctx->leftover > 0)
    {
        size_t want = BLOCK_SIZE - ctx->leftover;
        if (want > message_length)
            want = message_length;
        memcpy(ctx->buffer + ctx->leftover, message, want);
        ctx->leftover += want;
        message += want;
        message_length -= want;
        if (ctx->leftover < BLOCK_SIZE)
            return;
        poly1305_block(ctx, ctx->buffer, 1);
        ctx->leftover = 0;
    }

    // Full blocks straight from the message
    while (message_length >= BLOCK_SIZE)
    {
        poly1305_block(ctx, message, 1);
        message += BLOCK_SIZE;
        message_length -= BLOCK_SIZE;
    }

    // Keep the rest for later
    if (message_length > 0)
    {
        memcpy(ctx->buffer, message, message_length);
        ctx->leftover = message_length;
    }
}

void poly1305_finish(poly1305_ctx *ctx, uint8_t *auth_tag)
{
    // Last partial block: append the 0x01 byte, zero-fill, no 2^128 bit
    if (ctx->leftover > 0)
    {
        ctx->buffer[ctx->leftover] = 1;
        for (size_t i = ctx->leftover + 1; i < BLOCK_SIZE; i++)
            ctx->buffer[i] = 0;
        poly1305_block(ctx, ctx->buffer, 0);
    }

    uint32_t h0 = ctx->h[0], h1 = ctx->h[1], h2 = ctx->h[2], h3 = ctx->h[3], h4 = ctx->h[4];
    uint32_t c;

    // Fully carry h, so every limb is below 2^26
    c = h1 >> 26; h1 &= MASK26;
    h2 += c; c = h2 >> 26; h2 &= MASK26;
    h3 += c; c = h3 >> 26; h3 &= MASK26;
    h4 += c; c = h4 >> 26; h4 &= MASK26;
    h0 += c * 5; c = h0 >> 26; h0 &= MASK26;
    h1 += c;

    // g = h + 5 - 2^130 = h - p; if g is not negative, h >= p and the result is g
    uint32_t g0 = h0 + 5; c = g0 >> 26; g0 &= MASK26;
    uint32_t g1 = h1 + c; c = g1 >> 26; g1 &= MASK26;
    uint32_t g2 = h2 + c; c = g2 >> 26; g2 &= MASK26;
    uint32_t g3 = h3 + c; c = g3 >> 26; g3 &= MASK26;
    uint32_t g4 = h4 + c - (1u << 26);

    // Pick h or g without a branch (constant time): mask = all ones if g >= 0
    uint32_t mask = (g4 >> 31) - 1;
    h0 = (h0 & ~mask) | (g0 & mask);
    h1 = (h1 & ~mask) | (g1 & mask);
    h2 = (h2 & ~mask) | (g2 & mask);
    h3 = (h3 & ~mask) | (g3 & mask);
    h4 = (h4 & ~mask) | (g4 & mask);

    // Repack the 26-bit limbs into four 32-bit words (bits above 128 drop)
    uint32_t w0 = h0 | (h1 << 26);
    uint32_t w1 = (h1 >> 6) | (h2 << 20);
    uint32_t w2 = (h2 >> 12) | (h3 << 14);
    uint32_t w3 = (h3 >> 18) | (h4 << 8);

    // tag = (h + s) mod 2^128
    uint64_t f;
    f = (uint64_t)w0 + ctx->s[0];             store_le32(auth_tag + 0, (uint32_t)f);
    f = (uint64_t)w1 + ctx->s[1] + (f >> 32); store_le32(auth_tag + 4, (uint32_t)f);
    f = (uint64_t)w2 + ctx->s[2] + (f >> 32); store_le32(auth_tag + 8, (uint32_t)f);
    f = (uint64_t)w3 + ctx->s[3] + (f >> 32); store_le32(auth_tag + 12, (uint32_t)f);

    // Wipe the key material
    memset(ctx, 0, sizeof(*ctx));
}

/**
 * @brief Compute Poly1305 MAC for a message
 *
 * @param auth_tag Output buffer for the 16-byte authentication tag
 * @param key 32-byte key (r || s)
 * @param message Input message buffer
 * @param message_length Length of the message in bytes
 */
void poly1305_mac(uint8_t *auth_tag, const uint8_t *key, const uint8_t *message, size_t message_length)
{
    poly1305_ctx ctx;
    poly1305_init(&ctx, key);
    poly1305_update(&ctx, message, message_length);
    poly1305_finish(&ctx, auth_tag);
}

/**
 * @brief Verify if two Poly1305 tags match
 *
 * Constant time: looks at all 16 bytes whatever they hold, so the run time
 * does not tell an attacker how many leading bytes were right.
 *
 * @param tag1 First tag to compare
 * @param tag2 Second tag to compare
 * @return 1 if tags match, 0 otherwise
 */
int poly1305_verify(const uint8_t *tag1, const uint8_t *tag2)
{
    uint32_t diff = 0;

    for (int i = 0; i < POLY1305_TAG_SIZE; i++)
        diff |= (uint32_t)(tag1[i] ^ tag2[i]);

    // diff is 0..255: (diff - 1) >> 31 is 1 only for diff == 0
    return (int)((diff - 1) >> 31);
}
