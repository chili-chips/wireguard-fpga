/**
 * @file chacha20poly1305.c
 * @brief ChaCha20-Poly1305 AEAD implementation (RFC 8439)
 */

#include "chacha20poly1305.h"
#include "chacha20.h"
#include "poly1305.h"
#include "string_bare.h"

// Helper function to encode a 64-bit value in little-endian format
static void encode_le64(uint8_t *dst, uint64_t value)
{
    dst[0] = (uint8_t)(value);
    dst[1] = (uint8_t)(value >> 8);
    dst[2] = (uint8_t)(value >> 16);
    dst[3] = (uint8_t)(value >> 24);
    dst[4] = (uint8_t)(value >> 32);
    dst[5] = (uint8_t)(value >> 40);
    dst[6] = (uint8_t)(value >> 48);
    dst[7] = (uint8_t)(value >> 56);
}

// Generate Poly1305 one-time key using ChaCha20
static void poly1305_key_gen(uint8_t *poly1305_key, const uint8_t *key, const uint8_t *nonce)
{
    // Use counter 0 and generate a block
    uint8_t block[CHACHA20_BLOCK_SIZE] = {0};
    chacha20_encrypt(block, block, CHACHA20_BLOCK_SIZE, key, nonce, 0);

    // First 32 bytes of the block become the Poly1305 key
    memcpy(poly1305_key, block, 32);
}

// Feed zero bytes up to the next multiple of 16
static void poly1305_pad16(poly1305_ctx *ctx, size_t len)
{
    static const uint8_t zeros[16] = {0};
    if (len % 16 != 0)
        poly1305_update(ctx, zeros, 16 - (len % 16));
}

// Tag over AAD || pad || ciphertext || pad || le64(AAD length) || le64(ciphertext length).
// The pieces are fed to Poly1305 one after the other, so no buffer holds the
// whole message and there is no length limit.
static void aead_tag(
    uint8_t *auth_tag,
    const uint8_t *key,
    const uint8_t *nonce,
    const uint8_t *ciphertext,
    size_t ciphertext_len,
    const uint8_t *aad,
    size_t aad_len)
{
    // Poly1305 one-time key = first 32 bytes of ChaCha20 keystream with counter 0
    uint8_t poly1305_key[32];
    poly1305_key_gen(poly1305_key, key, nonce);

    poly1305_ctx ctx;
    poly1305_init(&ctx, poly1305_key);

    if (aad && aad_len > 0)
        poly1305_update(&ctx, aad, aad_len);
    poly1305_pad16(&ctx, aad_len);

    poly1305_update(&ctx, ciphertext, ciphertext_len);
    poly1305_pad16(&ctx, ciphertext_len);

    uint8_t lengths[16];
    encode_le64(lengths, aad_len);
    encode_le64(lengths + 8, ciphertext_len);
    poly1305_update(&ctx, lengths, sizeof(lengths));

    poly1305_finish(&ctx, auth_tag);
    memset(poly1305_key, 0, sizeof(poly1305_key));
}

int chacha20poly1305_encrypt(
    uint8_t *ciphertext,
    uint8_t *auth_tag,
    const uint8_t *key,
    const uint8_t *nonce,
    const uint8_t *plaintext,
    size_t plaintext_len,
    const uint8_t *aad,
    size_t aad_len)
{
    // 1. Encrypt plaintext using ChaCha20 starting with counter 1
    chacha20_encrypt(ciphertext, plaintext, plaintext_len, key, nonce, 1);

    // 2. Compute the Poly1305 tag over AAD and ciphertext
    aead_tag(auth_tag, key, nonce, ciphertext, plaintext_len, aad, aad_len);

    return 0;
}

int chacha20poly1305_decrypt(
    uint8_t *plaintext,
    const uint8_t *key,
    const uint8_t *nonce,
    const uint8_t *ciphertext,
    size_t ciphertext_len,
    const uint8_t *auth_tag,
    const uint8_t *aad,
    size_t aad_len)
{
    // 1. Compute and verify the Poly1305 tag, before decrypting anything
    uint8_t calculated_tag[16];
    aead_tag(calculated_tag, key, nonce, ciphertext, ciphertext_len, aad, aad_len);

    if (!poly1305_verify(auth_tag, calculated_tag))
        return -1; // Authentication failed

    // 2. Decrypt ciphertext using ChaCha20 starting with counter 1
    chacha20_decrypt(plaintext, ciphertext, ciphertext_len, key, nonce, 1);

    return 0;
}
