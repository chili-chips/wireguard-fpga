/**
 * @file poly1305.h
 * @brief Simple implementation of Poly1305 MAC algorithm (RFC 8439)
 */

#ifndef POLY1305_H
#define POLY1305_H

#include <stdint.h>
#include <stddef.h>

#define POLY1305_KEY_SIZE 32
#define POLY1305_TAG_SIZE 16

/**
 * @brief Poly1305 state for incremental use (init, update, finish)
 *
 * Numbers mod 2^130 - 5 are kept in five 26-bit limbs, so every product
 * of two limbs fits in 64 bits on a 32-bit CPU.
 */
typedef struct
{
    uint32_t r[5];       // clamped r, 26-bit limbs
    uint32_t h[5];       // accumulator, 26-bit limbs
    uint32_t s[4];       // s, the second half of the key, 32-bit words
    uint8_t buffer[16];  // bytes not yet hashed (less than one block)
    size_t leftover;     // number of bytes in buffer
} poly1305_ctx;

/**
 * @brief Start a MAC
 *
 * @param ctx State to set up
 * @param key 32-byte one-time key (r || s)
 */
void poly1305_init(poly1305_ctx *ctx, const uint8_t *key);

/**
 * @brief Add message bytes (any length, any number of calls)
 */
void poly1305_update(poly1305_ctx *ctx, const uint8_t *message, size_t message_length);

/**
 * @brief Finish the MAC and write the 16-byte tag
 */
void poly1305_finish(poly1305_ctx *ctx, uint8_t *auth_tag);

/**
 * @brief Compute Poly1305 MAC for a message (init + update + finish)
 *
 * @param auth_tag Output buffer for the 16-byte authentication tag
 * @param key 32-byte key (r || s)
 * @param message Input message buffer
 * @param message_length Length of the message in bytes
 */
void poly1305_mac(uint8_t *auth_tag, const uint8_t *key, const uint8_t *message, size_t message_length);

/**
 * @brief Verify if two Poly1305 tags match, in constant time
 *
 * @param received_auth_tag Received tag to compare
 * @param calculated_auth_tag Calculated tag to compare
 * @return 1 if tags match, 0 otherwise
 */
int poly1305_verify(const uint8_t *received_auth_tag, const uint8_t *calculated_auth_tag);

#endif // POLY1305_H
