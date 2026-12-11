/**
 * @file main.c
 * @brief Test program for ChaCha20-Poly1305 AEAD implementation
 *
 * Known-answer tests from RFC 8439 (2.4.2 ChaCha20, 2.5.2 Poly1305,
 * 2.8.2 AEAD), a decrypt round trip, a 1400-byte round trip, and tamper
 * checks. Exit code 0 = all tests passed.
 */

#include <stdio.h>
#include "string_bare.h"
#include <stdint.h>
#include "chacha20.h"
#include "poly1305.h"
#include "wireguard.h"

// Helper function to print binary data in hex format
static void print_hex(const char *label, const uint8_t *data, size_t len)
{
    printf("%s: ", label);
    for (size_t i = 0; i < len; i++)
        printf("%02x", data[i]);
    printf("\n");
}

static int failures = 0;

// Print one test result and count failures
static void check(const char *name, int ok)
{
    printf("%-52s %s\n", name, ok ? "PASSED" : "FAILED");
    if (!ok)
        failures++;
}

// RFC 8439 2.4.2 and 2.8.2 plaintext (114 bytes)
static const char sunscreen[] =
    "Ladies and Gentlemen of the class of '99: If I could offer you only one tip "
    "for the future, sunscreen would be it.";
#define SUNSCREEN_LEN 114

// RFC 8439 2.4.2: ChaCha20, key 00..1f, counter 1
static const uint8_t chacha_nonce[12] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00};
static const uint8_t chacha_ciphertext[SUNSCREEN_LEN] = {
    0x6e, 0x2e, 0x35, 0x9a, 0x25, 0x68, 0xf9, 0x80, 0x41, 0xba, 0x07, 0x28, 0xdd, 0x0d, 0x69, 0x81,
    0xe9, 0x7e, 0x7a, 0xec, 0x1d, 0x43, 0x60, 0xc2, 0x0a, 0x27, 0xaf, 0xcc, 0xfd, 0x9f, 0xae, 0x0b,
    0xf9, 0x1b, 0x65, 0xc5, 0x52, 0x47, 0x33, 0xab, 0x8f, 0x59, 0x3d, 0xab, 0xcd, 0x62, 0xb3, 0x57,
    0x16, 0x39, 0xd6, 0x24, 0xe6, 0x51, 0x52, 0xab, 0x8f, 0x53, 0x0c, 0x35, 0x9f, 0x08, 0x61, 0xd8,
    0x07, 0xca, 0x0d, 0xbf, 0x50, 0x0d, 0x6a, 0x61, 0x56, 0xa3, 0x8e, 0x08, 0x8a, 0x22, 0xb6, 0x5e,
    0x52, 0xbc, 0x51, 0x4d, 0x16, 0xcc, 0xf8, 0x06, 0x81, 0x8c, 0xe9, 0x1a, 0xb7, 0x79, 0x37, 0x36,
    0x5a, 0xf9, 0x0b, 0xbf, 0x74, 0xa3, 0x5b, 0xe6, 0xb4, 0x0b, 0x8e, 0xed, 0xf2, 0x78, 0x5e, 0x42,
    0x87, 0x4d};

// RFC 8439 2.5.2: Poly1305
static const uint8_t poly_key[32] = {
    0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5, 0x06, 0xa8,
    0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf, 0x41, 0x49, 0xf5, 0x1b};
static const char poly_msg[] = "Cryptographic Forum Research Group";
static const uint8_t poly_tag[16] = {
    0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6, 0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01, 0x27, 0xa9};

// RFC 8439 2.8.2: AEAD, key 80..9f
static const uint8_t aead_nonce[12] = {
    0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47};
static const uint8_t aead_aad[12] = {
    0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7};
static const uint8_t aead_ciphertext[SUNSCREEN_LEN] = {
    0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e, 0xc2,
    0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee, 0x62, 0xd6,
    0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa, 0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b,
    0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29, 0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36,
    0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77, 0x8b, 0x8c, 0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58,
    0xfa, 0xb3, 0x24, 0xe4, 0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc,
    0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b,
    0x61, 0x16};
static const uint8_t aead_tag[16] = {
    0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91};

#define LONG_LEN 1400 // a full-size Ethernet payload

int main(void)
{
    const uint8_t *plaintext = (const uint8_t *)sunscreen;
    uint8_t key[32];
    uint8_t ciphertext[LONG_LEN];
    uint8_t decrypted[LONG_LEN];
    uint8_t tag[16];
    int ret;

    printf("=== ChaCha20-Poly1305 AEAD Test (RFC 8439) ===\n\n");

    // 1. ChaCha20 (RFC 8439 2.4.2)
    for (int i = 0; i < 32; i++)
        key[i] = (uint8_t)i;
    chacha20_encrypt(ciphertext, plaintext, SUNSCREEN_LEN, key, chacha_nonce, 1);
    check("ChaCha20 ciphertext (RFC 8439 2.4.2)",
          memcmp(ciphertext, chacha_ciphertext, SUNSCREEN_LEN) == 0);

    // 2. Poly1305 (RFC 8439 2.5.2)
    poly1305_mac(tag, poly_key, (const uint8_t *)poly_msg, strlen(poly_msg));
    print_hex("Poly1305 tag", tag, 16);
    check("Poly1305 tag (RFC 8439 2.5.2)", memcmp(tag, poly_tag, 16) == 0);

    // 3. AEAD encrypt (RFC 8439 2.8.2): ciphertext and tag
    for (int i = 0; i < 32; i++)
        key[i] = (uint8_t)(0x80 + i);
    ret = chacha20poly1305_encrypt(ciphertext, tag, key, aead_nonce,
                                   plaintext, SUNSCREEN_LEN, aead_aad, sizeof(aead_aad));
    print_hex("AEAD tag", tag, 16);
    check("AEAD encrypt returns 0", ret == 0);
    check("AEAD ciphertext (RFC 8439 2.8.2)",
          memcmp(ciphertext, aead_ciphertext, SUNSCREEN_LEN) == 0);
    check("AEAD tag (RFC 8439 2.8.2)", memcmp(tag, aead_tag, 16) == 0);

    // 4. AEAD decrypt of the RFC ciphertext gives the plaintext back
    ret = chacha20poly1305_decrypt(decrypted, key, aead_nonce, aead_ciphertext, SUNSCREEN_LEN,
                                   aead_tag, aead_aad, sizeof(aead_aad));
    check("AEAD decrypt accepts the RFC tag", ret == 0);
    check("AEAD decrypt gives the plaintext",
          memcmp(decrypted, plaintext, SUNSCREEN_LEN) == 0);

    // 5. Tampering: one flipped bit in ciphertext, AAD or tag must be rejected
    uint8_t bad_aad[sizeof(aead_aad)];
    uint8_t bad_tag[16];

    ciphertext[0] ^= 1;
    ret = chacha20poly1305_decrypt(decrypted, key, aead_nonce, ciphertext, SUNSCREEN_LEN,
                                   aead_tag, aead_aad, sizeof(aead_aad));
    check("Tampered ciphertext rejected", ret != 0);
    ciphertext[0] ^= 1;

    memcpy(bad_aad, aead_aad, sizeof(aead_aad));
    bad_aad[0] ^= 1;
    ret = chacha20poly1305_decrypt(decrypted, key, aead_nonce, ciphertext, SUNSCREEN_LEN,
                                   aead_tag, bad_aad, sizeof(bad_aad));
    check("Tampered AAD rejected", ret != 0);

    memcpy(bad_tag, aead_tag, 16);
    bad_tag[15] ^= 0x80;
    ret = chacha20poly1305_decrypt(decrypted, key, aead_nonce, ciphertext, SUNSCREEN_LEN,
                                   bad_tag, aead_aad, sizeof(aead_aad));
    check("Tampered tag rejected", ret != 0);

    // 6. A 1400-byte message round trip (no length limit)
    static uint8_t long_msg[LONG_LEN];
    for (int i = 0; i < LONG_LEN; i++)
        long_msg[i] = (uint8_t)(i * 7 + 3);
    ret = chacha20poly1305_encrypt(ciphertext, tag, key, aead_nonce,
                                   long_msg, LONG_LEN, aead_aad, sizeof(aead_aad));
    ret |= chacha20poly1305_decrypt(decrypted, key, aead_nonce, ciphertext, LONG_LEN,
                                    tag, aead_aad, sizeof(aead_aad));
    check("1400-byte round trip",
          ret == 0 && memcmp(decrypted, long_msg, LONG_LEN) == 0);

    printf("\n%s\n", failures == 0 ? "ALL TESTS PASSED" : "SOME TESTS FAILED");
    return failures == 0 ? 0 : 1;
}
