// SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba
//
// SPDX-License-Identifier: BSD-3-Clause

//========================================================================== 
// Wireguard-1GE FPGA * NLnet-sponsored open-source implementation   
//--------------------------------------------------------------------------
//                   Copyright (C) 2026 Chili.CHIPS*ba
// 
// Redistribution and use in source and binary forms, with or without 
// modification, are permitted provided that the following conditions 
// are met:
//
// 1. Redistributions of source code must retain the above copyright 
// notice, this list of conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright 
// notice, this list of conditions and the following disclaimer in the 
// documentation and/or other materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its 
// contributors may be used to endorse or promote products derived
// from this software without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS 
// IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED 
// TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A 
// PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT 
// HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, 
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT 
// LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, 
// DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY 
// THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT 
// (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE 
// OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
//
//              https://opensource.org/license/bsd-3-clause
//--------------------------------------------------------------------------
// Description:
//   Main program for WireGuard FPGA
//==========================================================================

#include <stdint.h>
#include "csr_regs.h"
#include "string_bare.h"
#include "uart.h"
#include "ethernet.h"
#include "network.h"
#include "chacha20poly1305.h"
#include "poly1305.h"
#include "blake2s.h"
#include "curve25519.h"
#include "hkdf.h"
#include "random.h"
#include "timer.h"
#include "noise.h"
#include "wg_session.h"
#include "flash.h"
#include "rtc.h"
#include "config.h"

//--------------------------------------------------------------------------
// Stack scrub: crypto code leaves keys and intermediate values in its stack
// frames after it returns (X25519 alone about 1.7 KB), and DMEM is readable
// over the UART debug mode. After each command and each packet, zero the
// stack below the current stack pointer: nothing there is live (eduBOS5
// takes no interrupts). The co-simulation runs on the host stack: no-op.
//--------------------------------------------------------------------------
#ifndef VPROC
extern "C" uint8_t _stack_end[];  // lowest stack address (link_map.lds)

static void __attribute__((noinline)) stack_scrub(void) {
   uintptr_t sp;
   __asm__ volatile ("mv %0, sp" : "=r"(sp));
   for (volatile uint32_t *p = (volatile uint32_t *)_stack_end; (uintptr_t)p < sp; p++) {
      *p = 0;
   }
}
#else
static void stack_scrub(void) {}
#endif

// The co-simulation's end-to-end test (4.sim, WG_E2E=1) only: its bench
// reads the tables back over the co-sim HAL, on this node, between two
// rounds of the main loop (4.sim/usercode/VUserMainWg.cpp)
#if defined(VPROC) && defined(WG_E2E_HOOK)
extern "C" void wg_e2e_hook(void);
#endif

// TEST CODE

// RFC 8439 2.5.2: Poly1305 over "Cryptographic Forum Research Group"
static const uint8_t rfc_poly_key[32] = {
   0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33,
   0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5, 0x06, 0xa8,
   0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd,
   0x4a, 0xbf, 0xf6, 0xaf, 0x41, 0x49, 0xf5, 0x1b};

static const uint8_t rfc_poly_tag[16] = {
   0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6,
   0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01, 0x27, 0xa9};

// RFC 8439 2.8.2: AEAD encryption of the "sunscreen" text
static const uint8_t rfc_aead_key[32] = {
   0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
   0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
   0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
   0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f};

static const uint8_t rfc_aead_nonce[12] = {
   0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43,
   0x44, 0x45, 0x46, 0x47};

static const uint8_t rfc_aead_aad[12] = {
   0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3,
   0xc4, 0xc5, 0xc6, 0xc7};

static const uint8_t rfc_aead_ct[114] = {
   0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e, 0xc2,
   0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee, 0x62, 0xd6,
   0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa, 0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b,
   0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29, 0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36,
   0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77, 0x8b, 0x8c, 0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58,
   0xfa, 0xb3, 0x24, 0xe4, 0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc,
   0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b,
   0x61, 0x16};

static const uint8_t rfc_aead_tag[16] = {
   0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a,
   0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91};

static void test_result(const char *name, int ok, int *pass) {
   uart_send(name);
   uart_send(ok ? ": PASS\r\n" : ": FAIL\r\n");
   if (!ok) {
      *pass = 0;
   }
}

static int test_chacha20poly1305(void) {
   const char *poly_msg = "Cryptographic Forum Research Group";
   const char *aead_pt  = "Ladies and Gentlemen of the class of '99: If I could offer you "
                          "only one tip for the future, sunscreen would be it.";
   const size_t pt_len  = sizeof(rfc_aead_ct);

   uint8_t tag[16];
   uint8_t buf[sizeof(rfc_aead_ct)];
   int pass = 1;

   // Poly1305 alone, RFC 8439 2.5.2
   poly1305_mac(tag, rfc_poly_key, (const uint8_t *)poly_msg, bare_strlen(poly_msg));
   test_result("Poly1305 RFC 8439 2.5.2", memcmp(tag, rfc_poly_tag, 16) == 0, &pass);

   // AEAD encrypt, RFC 8439 2.8.2: exact ciphertext and tag
   int ret = chacha20poly1305_encrypt(
      buf, tag, rfc_aead_key, rfc_aead_nonce,
      (const uint8_t *)aead_pt, pt_len, rfc_aead_aad, sizeof(rfc_aead_aad));
   test_result("AEAD encrypt RFC 8439 2.8.2", ret == 0 && bare_strlen(aead_pt) == pt_len
               && memcmp(buf, rfc_aead_ct, pt_len) == 0
               && memcmp(tag, rfc_aead_tag, 16) == 0, &pass);

   // AEAD decrypt of the RFC ciphertext
   ret = chacha20poly1305_decrypt(
      buf, rfc_aead_key, rfc_aead_nonce, rfc_aead_ct, pt_len,
      rfc_aead_tag, rfc_aead_aad, sizeof(rfc_aead_aad));
   test_result("AEAD decrypt RFC 8439 2.8.2", ret == 0
               && memcmp(buf, aead_pt, pt_len) == 0, &pass);

   // A flipped tag bit must be rejected
   for (int i = 0; i < 16; i++) {
      tag[i] = rfc_aead_tag[i];
   }
   tag[15] ^= 0x80;
   ret = chacha20poly1305_decrypt(
      buf, rfc_aead_key, rfc_aead_nonce, rfc_aead_ct, pt_len,
      tag, rfc_aead_aad, sizeof(rfc_aead_aad));
   test_result("AEAD bad tag rejected", ret != 0, &pass);

   uart_send(pass ? "ChaCha20-Poly1305 test passed!\r\n"
                  : "ChaCha20-Poly1305 test failed!\r\n");
   return pass ? 0 : -1;
}

static int test_blake2s(void) {
   uint8_t out[32];
   int pass = 1;

   struct {
      const char *input;
      const uint8_t expected[32];
   } tests[] = {
      // RFC 7693 official test vectors (BLAKE2s-256)
      {
         "", // empty string
         {0x69, 0x21, 0x7a, 0x30, 0x79, 0x90, 0x80, 0x94,
         0xe1, 0x11, 0x21, 0xd0, 0x42, 0x35, 0x4a, 0x7c,
         0x1f, 0x55, 0xb6, 0x48, 0x2c, 0xa1, 0xa5, 0x1e,
         0x1b, 0x25, 0x0d, 0xfd, 0x1e, 0xd0, 0xee, 0xf9}
      },
      {
         "abc",
         {0x50, 0x8c, 0x5e, 0x8c, 0x32, 0x7c, 0x14, 0xe2,
         0xe1, 0xa7, 0x2b, 0xa3, 0x4e, 0xeb, 0x45, 0x2f,
         0x37, 0x45, 0x8b, 0x20, 0x9e, 0xd6, 0x3a, 0x29,
         0x4d, 0x99, 0x9b, 0x4c, 0x86, 0x67, 0x59, 0x82}
      }
   };

   size_t num_tests = sizeof(tests) / sizeof(tests[0]);

   for (size_t i = 0; i < num_tests; i++) {
      const char *msg = tests[i].input;
      const uint8_t *expected = tests[i].expected;

      // Compute hash
      hash(out, 32, NULL, 0, msg, bare_strlen(msg));

      // Compare
      int ok = 1;
      for (int j = 0; j < 32; j++) {
         if (out[j] != expected[j]) {
               ok = 0;
               break;
         }
      }

      if (!ok) pass = 0;
   }

   if (pass) {
      uart_send("BLAKE2s test passed!\r\n");
   } else {
      uart_send("BLAKE2s test failed!\r\n");
      return -1;
   }

   return 0;
}

static void test_curve25519(void) {
   /* Simulate Alice and Bob doing a complete key exchange */
   uint8_t alice_private[32], bob_private[32];
   uint8_t alice_public[32], bob_public[32];
   uint8_t alice_shared[32], bob_shared[32];

   // Generate private keys
   random_32bytes(alice_private);
   random_32bytes(bob_private);

   // Generate public keys
   int alice_keygen = curve25519_generate_public_key(alice_public, alice_private);
   int bob_keygen = curve25519_generate_public_key(bob_public, bob_private);

   // Exchange public keys and compute shared secrets
   int alice_shared_result = curve25519_compute_shared_secret(alice_shared, alice_private, bob_public);
   int bob_shared_result = curve25519_compute_shared_secret(bob_shared, bob_private, alice_public);

   // Verify shared secrets match
   int secrets_match = memcmp(alice_shared, bob_shared, 32) == 0;

   if (secrets_match) {
      uart_send("Key exchange successful! Alice and Bob have the same shared secret\r\n");
   } else {
      uart_send("Key exchange failed! Shared secrets don't match.\r\n");
   }
}

static int test_rng(void)
{
   uint8_t random_bytes[32];
   uint32_t rand_num;

   for (uint8_t i = 0; i < 10; i++) {
      uart_send("Generating random 32 bytes: ");
      random_32bytes(random_bytes);
      uart_send_hex_bytes(random_bytes, 32);
      uart_send("\r\n");

      uart_send("Generating random number between 10 and 1000: ");
      rand_num = random_range(10, 1000);
      uart_send_dec(rand_num);
      uart_send("\r\n");
   }

   return 0;
}

static int test_timer(void)
{
   for (uint8_t i = 0; i < 10; i++) {
      delay_ms(1000u); // 1 second pause
      uart_send(".");
   }
   uart_send("\r\nTest passed!\r\n");

   return 0;
}

// APP CODE

eth_raw_packet_t  eth_packet_rx;
eth_raw_packet_t  eth_packet_tx;
net_config_t      net_config;
net_arp_cache_t   net_arp_cache = {0};
net_icmp_te_t     net_icmp_te   = {};  // ICMP Time Exceeded (#93): budget, counts

static uint8_t    debug_enabled = 0;

#define DPE_PAUSE_TIMEOUT_MS 100

// Set PAUSE and wait until the DPE holds no packet: true; false after
// DPE_PAUSE_TIMEOUT_MS, PAUSE still set. Quiet: the caller reports
static bool dpe_drain(void) {
   CSR_RMW(dpe.fcr, CSR__DPE__FCR__PAUSE, 1);
   uint32_t start = cycles();
   while (!CSR_GET(dpe.fcr, CSR__DPE__FCR__IDLE)) {
      if (cycles() - start > DPE_PAUSE_TIMEOUT_MS * CYCLES_PER_MS) return false;
   }
   return true;
}

void dpe_resume(void) {
   CSR_RMW(dpe.fcr, CSR__DPE__FCR__PAUSE, 0);
}

// The background's pauses (bg_pause: the sessions, wg_hw_*; the neighbors,
// net_hw_nbr_write) run from the timers and the packets, so a data plane
// that does not drain would print and stall every second. It is said once,
// and once when it drains again (at the next pause that drains); main_work
// prints it (dpe_note), not inside a prompt
static bool dpe_stuck;
static int  dpe_note;  // 1: say it does not drain, 2: say it drains again
static void dpe_drain_told(bool idle) {
   if (idle != dpe_stuck) return;
   dpe_stuck = !idle;
   dpe_note  = dpe_note ? 0 : idle ? 2 : 1;  // a change not yet told undoes the last
}

// Pause the DPE and wait until it holds no packet (pause/drain), before a
// table or wg_ip/wg_port write: for the CLI's own writes. A port never
// holds the DPE (it drops what it cannot send, csr.eth_drops), so it
// should always drain; if not, after DPE_PAUSE_TIMEOUT_MS the pause ends
// and the caller writes nothing (false), said once
bool dpe_pause(void) {
   if (dpe_drain()) {
      dpe_drain_told(true);
      return true;
   }
   dpe_resume();
   uart_send("Error: the data plane did not drain; nothing written.\r\n");
   return false;
}

// while it does not drain, the background tries a drain at most this often
// (each try waits DPE_PAUSE_TIMEOUT_MS); between tries its writes fail at once
#define DPE_STUCK_RETRY_MS 5000
static uint32_t dpe_stuck_t;  // cycles() at the last drain that failed

// dpe_pause for the background: quiet (dpe_note), false (PAUSE cleared,
// nothing to write) when it did not drain or the next try is not due
static bool bg_pause(void) {
   if (dpe_stuck && cycles() - dpe_stuck_t < DPE_STUCK_RETRY_MS * CYCLES_PER_MS) return false;
   bool idle = dpe_drain();
   if (!idle) {
      dpe_resume();
      dpe_stuck_t = cycles();
   }
   dpe_drain_told(idle);
   return idle;
}

// ---- words: IPv4 addresses, MACs and keys as the CSR words hold them ----

// an IPv4 address as one word, the first byte in bits 31:24
static uint32_t ip_word(const uint8_t ip[4]) {
   return ((uint32_t)ip[0] << 24) | ((uint32_t)ip[1] << 16) | ((uint32_t)ip[2] << 8) | ip[3];
}

static void word_ip(uint32_t w, uint8_t ip[4]) {
   for (int k = 0; k < 4; k++) ip[k] = (uint8_t)(w >> (24 - 8 * k));
}

// a MAC as bits 47:32 (hi) and 31:0 (lo), the first byte in bits 47:40
static void mac_words(const uint8_t m[6], uint32_t *hi, uint32_t *lo) {
   *hi = ((uint32_t)m[0] << 8) | m[1];
   *lo = ip_word(m + 2);
}

static void words_mac(uint32_t hi, uint32_t lo, uint8_t m[6]) {
   m[0] = (uint8_t)(hi >> 8);
   m[1] = (uint8_t)hi;
   word_ip(lo, m + 2);
}

// the CSR key words from 32 key bytes: one little-endian 256-bit number,
// word 0 = bits 255:224 (bytes 31 .. 28), as csr.rdl
static void key_words(const uint8_t key[32], uint32_t w[8]) {
   for (int k = 0; k < 8; k++) {
      w[k] = ((uint32_t)key[31 - 4 * k] << 24) | ((uint32_t)key[30 - 4 * k] << 16) |
             ((uint32_t)key[29 - 4 * k] << 8) | (uint32_t)key[28 - 4 * k];
   }
}

// ---- console input ----

// A prompt, then its answer line. The main loop's work (main_work: the
// timers, the clock's flash work, the neighbors, the CPU's frames) runs
// while it waits (#102): the commands stay plain sequential code, and a
// prompt left open stops nothing. A table entry can change meanwhile:
// config cryptokeys writes nothing if its entry changed, config routes
// takes the peer's current entry as it writes
static void main_work(void);
static bool asking;  // an ask() waits: main_work holds back its own notes

static void ask(const char *prompt, char *buf) {
   asking = true;
   uart_ask(prompt, buf, main_work);
   asking = false;
}

static bool is_empty(const char *buf) { return buf[0] == '\n' || buf[0] == '\0'; }
static bool is_yes(const char *buf)   { return buf[0] == 'y' || buf[0] == 'Y'; }

static void send_dec_s(uint32_t v, const char *s) {
   uart_send_dec(v);
   uart_send(s);
}

// a MAC as 12 hex digits: true and hi/lo (as mac_words), else false and
// both kept
static bool parse_mac(char *buf, uint32_t *hi, uint32_t *lo) {
   uint32_t h, l;
   if (bare_strlen(buf) != 13 || !str_parse_hex(buf + 4, &l, 0, 0xFFFFFFFF)) return false;
   buf[4] = '\n';
   if (!str_parse_hex(buf, &h, 0, 0xFFFF)) return false;
   *hi = h;
   *lo = l;
   return true;
}

// A 32-byte key in base64 (44 characters, as WireGuard tools print it),
// followed by <LF> or the end of the string: true and the key bytes, else false
static bool base64_key(const char* s, uint8_t key[32]) {
   uint32_t acc = 0;
   int      bits = 0, n = 0;
   for (int i = 0; i < 43; i++) {
      char c = s[i];
      int  v = (c >= 'A' && c <= 'Z') ? c - 'A' :
               (c >= 'a' && c <= 'z') ? c - 'a' + 26 :
               (c >= '0' && c <= '9') ? c - '0' + 52 :
               (c == '+') ? 62 : (c == '/') ? 63 : -1;
      if (v < 0) return false;
      if (i == 42 && (v & 3)) return false;  // its 2 low bits pad: 0, as WireGuard checks
      acc = (acc << 6) | (uint32_t)v;
      bits += 6;
      if (bits >= 8) {
         bits -= 8;
         if (n < 32) key[n++] = (uint8_t)(acc >> bits);
      }
   }
   return n == 32 && s[43] == '=' && (s[44] == '\n' || s[44] == '\0');
}

// Ask for a key: base64, or Enter for 8 hex words from bits 255:224 (key
// byte 31 first; Enter keeps a word). w: the current words in, the new out.
// The CSR words hold the key as one little-endian 256-bit number (csr.rdl)
static void read_key(const char* name, uint32_t w[8], char* buf) {
   uint8_t key[32];

   uart_send("  ");
   uart_send(name);
   ask(", base64 (Enter: 8 hex words): ", buf);
   if (!is_empty(buf)) {
      if (base64_key(buf, key)) {
         key_words(key, w);
         return;
      }
      uart_send("  Not a base64 key (44 characters); as 8 hex words:\r\n");
   }
   for (int k = 0; k < 8; k++) {
      uart_send("  ");
      uart_send(name);
      uart_send(" (");
      uart_send_dec((uint32_t)k + 1);
      uart_send(k == 0 ? "st" : k == 1 ? "nd" : k == 2 ? "rd" : "th");
      uart_send(" 8 hex digits) [");
      uart_send_hex(w[k], 8);
      ask("]: ", buf);
      str_parse_hex(buf, &w[k], 0, 0xFFFFFFFF);
   }
}

// " [.1...]": the Ethernet ports of interface code v (0: the CPU; 5: 1 and
// 3, 6: 2 and 4, 7: all four)
static void send_ifc(uint32_t v) {
   static const uint8_t ports[8] = {0x01, 0x02, 0x04, 0x08, 0x10, 0x0A, 0x14, 0x1E};
   if (v > 7) return;
   uart_send(" [");
   for (int j = 0; j < 5; j++) uart_send_char((ports[v] >> j) & 1 ? (char)('0' + j) : '.');
   uart_send_char(']');
}

//--------------------------------------------------------------------------
// The tables the CLI shows and edits (network, routes, cryptokeys): one
// field list each. An entry is first copied into words (v[]: the CSR words
// of a table entry, or the network configuration as words); show_fields
// prints them, edit_fields asks for each editable field, its value now as
// the default (Enter, or a bad answer, keeps it); the caller writes back.
//--------------------------------------------------------------------------

enum {
   F_DEC,     // decimal, bits bp up of word w, lo .. hi (its bits: fmask(hi))
   F_IFC,     // as F_DEC, shown with its ports: send_ifc
   F_PEER,    // as F_DEC, a routing table peer index: shows its WireGuard peer
   F_IP,      // IPv4 address, word w (ip_word)
   F_MAC,     // MAC, words w (47:32) and w + 1 (31:0): 12 hex digits
   F_MACGEN,  // as F_MAC, shown xx:xx:..; edited: make a new one or not
   F_HEX,     // bp words from w, in hex: 0x... (bp = 1: an 8 hex digit word)
   F_KEY      // as F_HEX, 8 words: a key (read_key)
};

enum {
   F_NL = 1,  // shown on a new line
   F_RO = 2   // shown only
};

struct cli_field_t {
   const char *name;   // as shown
   const char *ask;    // the prompt: NULL: name; " ...": name and this; else this
   uint8_t     w, fmt, bp, flags;
   uint16_t    lo, hi;
};

// the cryptokey table entry: its CSR words in order (csr.rdl)
static const cli_field_t ck_fields[] = {
   {"Valid",          NULL,               0, F_DEC, 24, F_RO,        0, 1},  // #105
   {"Local MAC",      " address",         0, F_MAC,  0, 0,           0, 0},
   {"Local IP",       " address",         2, F_IP,   0, 0,           0, 0},
   {"Local port",     " (0-65535)",       3, F_DEC,  0, 0,           0, 0xFFFF},
   {"Tag",            NULL,               3, F_DEC, 16, F_RO,        0, 63},
   {"Local ID",       " (8 hex digits)",  4, F_HEX,  1, 0,           0, 0},
   {"Remote MAC",     " address",         5, F_MAC,  0, F_NL,        0, 0},
   {"Remote IP",      " address",         7, F_IP,   0, 0,           0, 0},
   {"Remote port",    " (0-65535)",       8, F_DEC,  0, 0,           0, 0xFFFF},
   {"Remote ID",      " (8 hex digits)",  9, F_HEX,  1, 0,           0, 0},
   {"Encryption key", NULL,              10, F_KEY,  8, F_NL,        0, 0},
   {"Decryption key", NULL,              18, F_KEY,  8, F_NL,        0, 0},
   {"Send counter",   NULL,              26, F_HEX,  2, F_NL | F_RO, 0, 0},
   {"Recv counter",   NULL,              28, F_HEX,  2, F_NL | F_RO, 0, 0},
   {"Recv window",    NULL,              30, F_HEX,  2, F_NL | F_RO, 0, 0},
};

#define CK_WORDS  32  // words of a cryptokey table entry
#define CK_KEYED  26  // the words up to the keys: the counters follow

// the routing table entry: ip, mask, peer_idx, dst (and valid), gateway. A
// free entry (valid 0, as after reset) matches no address
static const cli_field_t rt_fields[] = {
   {"IP",                    "Destination IP address",                     0, F_IP,   0, 0, 0, 0},
   {"Mask",                  "Subnet mask",                                1, F_IP,   0, 0, 0, 0},
   {"Peer index",            " (0-63; a WireGuard peer if Encrypt is 1)",  2, F_PEER, 0, 0, 0, 63},
   {"Encrypt",               " (0/1: through the tunnel to the peer)",     2, F_DEC,  8, 0, 0, 1},
   {"Destination interface", " (0-7)",                                     3, F_IFC,  0, 0, 0, 7},
   {"Gateway",               " (0.0.0.0: directly connected)",             4, F_IP,   0, 0, 0, 0},
   {"Valid",                 " (0/1: 0 frees the entry)",                  3, F_DEC,  8, 0, 0, 1},
};
#define RT_WORDS  5  // the words of a routing table entry

// a field's bits (F_DEC and the like): hi with every bit below its top one
// set, so that hi itself is the largest value taken (lo .. hi)
static uint32_t fmask(uint32_t hi) {
   for (int k = 1; k < 32; k <<= 1) hi |= hi >> k;
   return hi;
}

// a neighbor table entry (a way of a set, #94): ip, mac (2 words), valid
// (1: valid, 2: pending, asked for); then the firmware's port and age (s; of
// a valid one)
static const cli_field_t nb_fields[] = {
   {"IP",      NULL, 0, F_IP,  0, 0, 0, 0},
   {"MAC",     NULL, 1, F_MAC, 0, 0, 0, 0},
   {"Valid",   NULL, 3, F_DEC, 0, 0, 0, 3},
   {"Port",    NULL, 4, F_IFC, 0, 0, 0, 7},
   {"Age (s)", NULL, 5, F_DEC, 0, 0, 0, 0xFFFF},
};

// the network configuration, as net_words: each port's address and subnet
// mask (0.0.0.0: none), the MAC (port 1's; the others count up), the port
// WireGuard listens on and its UDP port
static const cli_field_t net_fields[] = {
   {"eth1 IP address",  NULL,         0, F_IP,     0, 0, 0, 0},
   {"eth1 subnet mask", NULL,         1, F_IP,     0, 0, 0, 0},
   {"eth2 IP address",  NULL,         2, F_IP,     0, 0, 0, 0},
   {"eth2 subnet mask", NULL,         3, F_IP,     0, 0, 0, 0},
   {"eth3 IP address",  NULL,         4, F_IP,     0, 0, 0, 0},
   {"eth3 subnet mask", NULL,         5, F_IP,     0, 0, 0, 0},
   {"eth4 IP address",  NULL,         6, F_IP,     0, 0, 0, 0},
   {"eth4 subnet mask", NULL,         7, F_IP,     0, 0, 0, 0},
   {"MAC address",      NULL,         8, F_MACGEN, 0, 0, 0, 0},
   {"WireGuard on eth", " (1-4)",    10, F_DEC,    0, 0, 1, 4},
   {"WireGuard port",   " (1-65535)",11, F_DEC,    0, 0, 1, 0xFFFF},
};
#define NET_WORDS 12

#define N_FIELDS(t)  ((int)(sizeof(t) / sizeof((t)[0])))

// the words the field lists name, at the offsets they have in the CSR block
static_assert(offsetof(csr__cryptokey_table__entry_t, remote_mac_47_32) == 4 * 5, "csr.rdl");
static_assert(offsetof(csr__cryptokey_table__entry_t, remote_port) == 4 * 8, "csr.rdl");
static_assert(offsetof(csr__cryptokey_table__entry_t, encrypt_key_255_224) == 4 * 10, "csr.rdl");
static_assert(offsetof(csr__cryptokey_table__entry_t, decrypt_key_255_224) == 4 * 18, "csr.rdl");
static_assert(offsetof(csr__cryptokey_table__entry_t, send_cnt_63_32) == 4 * CK_KEYED, "csr.rdl");
static_assert(sizeof(csr__cryptokey_table__entry_t) == 4 * CK_WORDS, "csr.rdl");
static_assert(offsetof(csr__routing_table__entry__stride20_t, gateway) == 4 * 4, "csr.rdl");
static_assert(offsetof(csr__neighbor_table__set__way_t, valid) == 4 * 3, "csr.rdl");
// and the neighbor table's sets and ways as network.h has them (#94)
static_assert(sizeof(((csr__neighbor_table_t *)0)->set) / sizeof(csr__neighbor_table__set_t) ==
              NET_NBR_SETS, "csr.rdl");
static_assert(sizeof(csr__neighbor_table__set_t) == NET_NBR_WAYS * sizeof(csr__neighbor_table__set__way_t),
              "csr.rdl");

// a CSR word by its byte address
#ifdef VPROC
# define CSR_AT(a)  (csr_vp_reg32(a))  // parenthesized: not a declaration
#else
# define CSR_AT(a)  (*(volatile uint32_t *)(uintptr_t)(a))
#endif

static void csr_read_words(uint32_t a, uint32_t *v, int n) {
   for (int k = 0; k < n; k++) v[k] = CSR_AT(a + 4u * (uint32_t)k);
}

// a field's value; prompt: as the default in a prompt (no 0x, no ports, no
// WireGuard peer). entry: the routing table entry (F_PEER)
static void send_field(const cli_field_t *f, const uint32_t *v, int entry, bool prompt) {
   const uint32_t *p = v + f->w;
   uint32_t        x = (*p >> f->bp) & fmask(f->hi);
   uint8_t         b[6];
   switch (f->fmt) {
      case F_IP:
         word_ip(*p, b);
         uart_send_ip(b);
         break;
      case F_MAC:
         uart_send_hex(p[0], 4);
         uart_send_hex(p[1], 8);
         break;
      case F_MACGEN:
         words_mac(p[0], p[1], b);
         uart_send_mac(b);
         break;
      case F_HEX:
      case F_KEY:
         if (!prompt) uart_send("0x");
         for (int k = 0; k < f->bp; k++) uart_send_hex(p[k], 8);
         break;
      default:  // F_DEC, F_IFC, F_PEER
         uart_send_dec(x);
         if (prompt) break;
         if (f->fmt == F_IFC) send_ifc(x);
         if (f->fmt == F_PEER && wg_route_peer(entry)) {  // the entry follows that peer's sessions (#85)
            uart_send(" (WireGuard peer ");
            uart_send_dec((uint32_t)wg_route_peer(entry));
            uart_send_char(')');
         }
   }
}

// entry >= 0: " A: a, B: b" after the entry's label (show_fields), an F_NL
// field on a new line; entry < 0: one "  A:   a" line each, the values
// aligned
static void show_fields_after(const cli_field_t *f, int n, const uint32_t *v, int entry) {
   for (int k = 0; k < n; k++, f++) {
      if (entry < 0) {
         uart_send("  ");
      } else {
         uart_send(k == 0 ? " " : (f->flags & F_NL) ? "\r\n    " : ", ");
      }
      uart_send(f->name);
      uart_send_char(':');
      for (int s = entry < 0 ? 18 - (int)bare_strlen(f->name) : 1; s > 0; s--) uart_send_char(' ');
      send_field(f, v, entry, false);
      if (entry < 0) uart_send("\r\n");
   }
   if (entry >= 0) uart_send("\r\n");
}

// entry >= 0: "  (entry) A: a, B: b"; entry < 0: as show_fields_after
static void show_fields(const cli_field_t *f, int n, const uint32_t *v, int entry) {
   if (entry >= 0) {
      uart_send("  (");
      uart_send_dec((uint32_t)entry);
      uart_send_char(')');
   }
   show_fields_after(f, n, v, entry);
}

static void edit_fields(const cli_field_t *f, int n, uint32_t *v, char *buf) {
   for (; n > 0; n--, f++) {
      uint32_t *p = v + f->w;
      if (f->flags & F_RO) continue;
      if (f->fmt == F_KEY) {
         read_key(f->name, p, buf);
         continue;
      }
      uart_send("  ");
      if (f->fmt == F_MACGEN) {
         uart_send("Generate new ");
         uart_send(f->name);
         ask("? (y/n) [n]: ", buf);
         if (is_yes(buf)) {
            uint8_t rnd[32];  // random_32bytes() writes 32 bytes
            random_32bytes(rnd);
            // the last two bytes made up; a made-up MAC is locally
            // administered (bit 1 of byte 0) and unicast (bit 0)
            p[1] = (p[1] & 0xFFFF0000u) | ((uint32_t)rnd[0] << 8) | rnd[1];
            p[0] = (p[0] | 0x0200u) & ~0x0100u;
         }
         continue;
      }
      if (!f->ask || f->ask[0] == ' ') uart_send(f->name);
      if (f->ask) uart_send(f->ask);
      uart_send(" [");
      send_field(f, v, 0, true);
      ask("]: ", buf);
      switch (f->fmt) {
         case F_IP: {
            ip_t ip;
            word_ip(*p, ip);
            net_str_parse_ip(buf, &ip);
            *p = ip_word(ip);
            break;
         }
         case F_MAC:
            parse_mac(buf, p, p + 1);
            break;
         case F_HEX:
            str_parse_hex(buf, p, 0, 0xFFFFFFFF);
            break;
         default: {  // F_DEC, F_IFC, F_PEER
            uint32_t m = fmask(f->hi), x = (*p >> f->bp) & m;
            str_parse_uint32(buf, &x, f->lo, f->hi);
            *p = (*p & ~(m << f->bp)) | (x << f->bp);
         }
      }
   }
}

// ---- network ----

// The data plane takes IPv4 UDP to wg_ip:wg_port as WireGuard for this device:
// the address of the port WireGuard listens on, and its listen port. Each
// Ethernet port's MAC (csr.ethernet): what the data plane routes (a frame
// to it) and the source of a packet routed to a neighbor out of it
// and each port's address (csr.eth_ip): IPv4 to it goes to the CPU.
// old: the configuration the data plane had (NULL at boot): the sessions
// installed with it (cryptokey entries whose local MAC is a port's old one)
// get the new local MAC, address and port, their peer tag kept, so their
// packets do not leave with addresses the ingress filter no longer takes.
// The DPE pauses while they change: no packet sees half of them. False: the
// DPE did not drain, nothing written
static void ck_write(int e, const uint32_t *v, int n);
static uint32_t ck_addr(int n);
bool set_wg_addr(const net_config_t* config, const net_config_t* old) {
   uint32_t hi[NET_PORTS], lo[NET_PORTS], ohi[NET_PORTS], olo[NET_PORTS];
   for (int k = 0; k < NET_PORTS; k++) {
      uint8_t mac[6];
      net_port_mac(config, (uint8_t)(DPE_ADDR_ETH_1 + k), mac);
      mac_words(mac, &hi[k], &lo[k]);
      if (old) {
         net_port_mac(old, (uint8_t)(DPE_ADDR_ETH_1 + k), mac);
         mac_words(mac, &ohi[k], &olo[k]);
      }
   }
   if (!dpe_pause()) return false;
   CSR_REG32(dpe.wg_ip) = net_wg_ip(config);
   CSR_SET(dpe.wg_port, CSR__DPE__WG_PORT__PORT, config->wg_port);
   for (int k = 0; k < NET_PORTS; k++) {
      CSR_REG32(ethernet[k].mac_47_32) = hi[k];
      CSR_REG32(ethernet[k].mac_31_0)  = lo[k];
      CSR_REG32(eth_ip[k].ip) = net_port_ip(config, (uint8_t)(DPE_ADDR_ETH_1 + k));
   }
   // the installed sessions (local port set: entry 0 is never one)
   for (int e = 1; old && e < WG_ENTRIES; e++) {
      uint32_t v[4];
      csr_read_words(ck_addr(e), v, 4);
      if (v[3] == 0) continue;
      for (int k = 0; k < NET_PORTS; k++) {
         // the MAC's high half: bits 15:0 (the valid bit, 24, is not the MAC's)
         if ((v[0] & CSR__CRYPTOKEY_TABLE__ENTRY__LOCAL_MAC_47_32__MAC_bm) != ohi[k] ||
             v[1] != olo[k]) {
            continue;
         }
         v[0] = hi[k];
         v[1] = lo[k];
         v[2] = net_wg_ip(config);
         v[3] = (v[3] & (uint32_t)CSR__CRYPTOKEY_TABLE__ENTRY__LOCAL_PORT__TAG_bm) |
                CSR_FLD_VAL(CSR__CRYPTOKEY_TABLE__ENTRY__LOCAL_PORT__PORT, config->wg_port);
         ck_write(e, v, 4);
         break;
      }
   }
   dpe_resume();
   return true;
}

// a gratuitous ARP out of each port in ports (bit k: port k + 1) that has
// an address: its neighbors learn its MAC (at boot, after config network)
static void garp_ports(unsigned ports) {
   for (uint8_t k = 0; k < NET_PORTS; k++) {
      if (((ports >> k) & 1) && net_garp(&net_config, &eth_packet_tx, (uint8_t)(DPE_ADDR_ETH_1 + k))) {
         eth_send_packet(&eth_packet_tx);
      }
   }
}

// ---- the neighbor table (#82, network.c: the ARP cache) ----

// the neighbors' clock, ms: rtc.c's monotonic one (no clock jump moves it;
// not scaled, unlike the WireGuard timers in the end-to-end co-simulation)
static uint32_t net_ms(void) { return (uint32_t)rtc_mono_ms(); }

// neighbor table entry e (network.h): set e / NET_NBR_WAYS, way
// e % NET_NBR_WAYS (#94)
#define NB_ENTRY(e)  neighbor_table.set[(e) / NET_NBR_WAYS].way[(e) % NET_NBR_WAYS]

// a CLI command writes the neighbors (neighbor clear, config network's
// recheck): its pause reports (dpe_pause). Else the writes are the
// background's (learnt, asked for, aged; every second): quiet (bg_pause)
static bool nbr_cli;

extern "C" int net_hw_nbr_write(int e, uint32_t ip, const uint8_t mac[6], int valid) {
   uint32_t hi, lo;
   mac_words(mac, &hi, &lo);
   if (!(nbr_cli ? dpe_pause() : bg_pause())) return -1;
   if (valid != NET_NBR_INVALID) {
      CSR_REG32(NB_ENTRY(e).ip)        = ip;
      CSR_REG32(NB_ENTRY(e).mac_47_32) = hi;
      CSR_REG32(NB_ENTRY(e).mac_31_0)  = lo;
   }
   CSR_REG32(NB_ENTRY(e).valid) = (uint32_t)valid;
   dpe_resume();
   return 0;
}

// all entries invalid: after a reboot of the CPU alone the data plane may
// still hold neighbors this firmware does not know (and would not age).
// False: the DPE did not drain (quiet: the boot tries 3 times, then says so)
static bool nbr_reset(void) {
   if (!dpe_drain()) {
      dpe_resume();
      return false;
   }
   for (int e = 0; e < NET_NBR_ENTRIES; e++) CSR_REG32(NB_ENTRY(e).valid) = 0;
   dpe_resume();
   return true;
}

// routing table entry r is taken (valid): free ones match nothing
static bool rt_valid(int r) {
   return CSR_GET(routing_table.entry[r].dst, CSR__ROUTING_TABLE__ENTRY__DST__VALID) != 0;
}

extern "C" int net_hw_gateway(uint32_t ip) {
   for (int r = 0; r < 64; r++) {
      if (rt_valid(r) && CSR_REG32(routing_table.entry[r].gateway) == ip) return 1;
   }
   return 0;
}

// the data plane's route for dst (lkup_route_mem: the first taken entry
// that matches), read on the CPU's port: its entry, -1 for none (to the CPU)
static int rt_lookup(uint32_t dst) {
   for (int r = 0; r < 64; r++) {
      if (!rt_valid(r)) continue;
      uint32_t mask = CSR_REG32(routing_table.entry[r].mask);
      if ((dst & mask) == (CSR_REG32(routing_table.entry[r].ip) & mask)) return r;
   }
   return -1;
}

static bool rt_encrypt(int r) {
   return CSR_GET(routing_table.entry[r].peer_idx, CSR__ROUTING_TABLE__ENTRY__PEER_IDX__ENCRYPT);
}

static uint32_t rt_dst(int r) {
   return CSR_GET(routing_table.entry[r].dst, CSR__ROUTING_TABLE__ENTRY__DST__DST);
}

// out of an Ethernet port, not encrypted
extern "C" int net_hw_route(uint32_t dst, uint32_t *next_hop, uint8_t *port) {
   int r = rt_lookup(dst);
   if (r < 0 || rt_encrypt(r) || rt_dst(r) < DPE_ADDR_ETH_1 || rt_dst(r) > DPE_ADDR_ETH_4) return 0;
   uint32_t gw = CSR_REG32(routing_table.entry[r].gateway);
   *next_hop = gw ? gw : dst;
   *port     = (uint8_t)rt_dst(r);
   return 1;
}

// out of one Ethernet port, or into the tunnel (as lkup_egress: one_port)
extern "C" int net_hw_route_on(uint32_t dst) {
   int r = rt_lookup(dst);
   return r >= 0 && (rt_encrypt(r) || (rt_dst(r) >= DPE_ADDR_ETH_1 && rt_dst(r) <= DPE_ADDR_ETH_4));
}

void init_network(net_config_t* config) {
   net_config_defaults(config);  // not set: the defaults
   for (int k = 0; !set_wg_addr(config, NULL); k++) {
      if (k == 2) {
         uart_send("Network: the DPE did not drain; address and port MACs not set\r\n");
         break;
      }
   }
}

// the network configuration as words, for net_fields
static void net_words(const net_config_t *c, uint32_t v[NET_WORDS]) {
   for (int k = 0; k < NET_PORTS; k++) {
      v[2 * k]     = ip_word(c->ifc[k].ip);
      v[2 * k + 1] = ip_word(c->ifc[k].sub_mask);
   }
   mac_words(c->mac, &v[8], &v[9]);
   v[10] = c->wg_ifc;
   v[11] = c->wg_port;
}

void show_network(net_config_t* config) {
   uint32_t v[NET_WORDS];
   net_words(config, v);
   uart_send("Network configuration:\r\n");
   show_fields(net_fields, N_FIELDS(net_fields), v, -1);
   for (uint8_t k = 0; k < NET_PORTS; k++) {  // the ports' MACs
      uint8_t mac[6];
      net_port_mac(config, (uint8_t)(DPE_ADDR_ETH_1 + k), mac);
      uart_send("  eth");
      uart_send_dec(k + 1u);
      uart_send(" MAC:          ");
      uart_send_mac(mac);
      uart_send("\r\n");
   }
}

void config_network(net_config_t* config) {
   char               buf[UART_RXBUF_SIZE];
   uint32_t           v[NET_WORDS];
   const net_config_t old = *config;  // what the DPE has

   uart_send("Enter new network configuration:\r\n");
   net_words(config, v);
   edit_fields(net_fields, N_FIELDS(net_fields), v, buf);
   // each port's address and mask (net_ifc_check)
   for (int k = 0; k < NET_PORTS; k++) {
      int bad = net_ifc_check(v[2 * k], v[2 * k + 1]);
      if (bad) {
         uart_send("Network configuration not updated: eth");
         uart_send_dec((uint32_t)k + 1u);
         uart_send(bad == 1 ? ": a subnet mask must be contiguous, and not 0.0.0.0 with an address.\r\n"
                            : ": the address is its subnet's network or broadcast address.\r\n");
         return;
      }
   }
   for (int k = 0; k < NET_PORTS; k++) {
      word_ip(v[2 * k], config->ifc[k].ip);
      word_ip(v[2 * k + 1], config->ifc[k].sub_mask);
   }
   words_mac(v[8], v[9], config->mac);
   if (v[10] >= DPE_ADDR_ETH_1 && v[10] <= DPE_ADDR_ETH_4) config->wg_ifc = (uint8_t)v[10];
   config->wg_port = (uint16_t)v[11];
   if (!set_wg_addr(config, &old)) {
      *config = old;  // the firmware keeps what the data plane uses
      uart_send("Network configuration not updated: the DPE did not drain.\r\n");
      return;
   }
   cfg_changed(0);
   uart_send("Network configuration updated.\r\n");
   if (net_wg_ip(config) == 0) uart_send("  (WireGuard's port has no IP address)\r\n");
   // a port whose address, mask or MAC changed: a gratuitous ARP; neighbors
   // no longer on their port's subnet forgotten
   unsigned changed = 0;
   for (int k = 0; k < NET_PORTS; k++) {
      if (memcmp(&old.ifc[k], &config->ifc[k], sizeof(net_ifc_t)) != 0 ||
          memcmp(old.mac, config->mac, 6) != 0) {
         changed |= 1u << k;
      }
   }
   garp_ports(changed);
   nbr_cli = true;
   if (net_nbr_recheck(config, &net_arp_cache) < 0) uart_send("  (neighbors not rechecked)\r\n");
   nbr_cli = false;
   // a route to a gateway out of a port that lost its address (#96): kept
   // running, said: saved, the next boot skips it (config routes refuses a
   // new one)
   for (int r = 0; r < WG_ROUTES; r++) {
      cfg_route_t rt;
      uint8_t     p = cfg_hw_route_get(r, &rt) ? net_route_unnumbered(config, rt.dst, rt.encrypt, rt.gw, 1) : 0;
      if (!p) continue;
      uart_send("  Route ");
      uart_send_dec((uint32_t)r);
      uart_send(": its gateway is out of eth");
      uart_send_dec(p);
      uart_send(", which has no IP address: no ARP for it; kept now, skipped at the next boot "
                "(config routes)\r\n");
   }
   show_network(config);
}

// ---- routing table ----

static void rt_read(int i, uint32_t v[RT_WORDS]) {
   csr_read_words(CSR_ADDR(routing_table.entry[i]), v, RT_WORDS);
}

void show_routes_entry(int i) {
   uint32_t v[RT_WORDS];
   rt_read(i, v);
   show_fields(rt_fields, N_FIELDS(rt_fields), v, i);
}

// The CPU reads the tables on a port of their own: no pause for reading.
// The taken entries (valid; free ones match nothing)
void show_routes(void) {
   uart_send("Routing table:\r\n");
   for (int i = 0; i < 64; i++) {
      if (rt_valid(i)) show_routes_entry(i);
   }
}

// Routing table entry e := v (RT_WORDS, as rt_fields), the caller holding
// the pause. wg: the WireGuard peer of an encrypt route (its peer_idx then
// follows that peer's sessions, #85: its current entry now), 0: none
// (peer_idx as in v). config routes (rt_write) and a saved configuration
// (#4, under its own pause: cfg_hw_routes_begin) write through here
static void rt_words(int e, const uint32_t v[RT_WORDS], int wg) {
   const wg_peer_t *wp = wg ? wg_peer(wg) : NULL;
   uint32_t hw_idx = wp ? wp->cur.entry : RDL_FIELD(v[2], CSR__ROUTING_TABLE__ENTRY__PEER_IDX__PEER_IDX);
   uint32_t encrypt = RDL_FIELD(v[2], CSR__ROUTING_TABLE__ENTRY__PEER_IDX__ENCRYPT);
   CSR_REG32(routing_table.entry[e].ip) = v[0];
   CSR_REG32(routing_table.entry[e].mask) = v[1];
   // peer_idx and encrypt in one word write: both fields with one store
   CSR_REG32(routing_table.entry[e].peer_idx) =
      CSR_FLD_VAL(CSR__ROUTING_TABLE__ENTRY__PEER_IDX__PEER_IDX, hw_idx) |
      CSR_FLD_VAL(CSR__ROUTING_TABLE__ENTRY__PEER_IDX__ENCRYPT, encrypt);
   CSR_REG32(routing_table.entry[e].gateway) = v[4];
   // dst and valid in one word, last: the entry takes part with all its fields
   CSR_REG32(routing_table.entry[e].dst) =
      v[3] & (CSR__ROUTING_TABLE__ENTRY__DST__DST_bm | CSR__ROUTING_TABLE__ENTRY__DST__VALID_bm);
   wg_route_set(e, wp ? wg : 0);
}

// rt_words with the DPE paused for it. False: it did not drain, nothing written
static bool rt_write(int e, const uint32_t v[RT_WORDS], int wg) {
   if (!dpe_pause()) return false;
   rt_words(e, v, wg);
   dpe_resume();
   return true;
}

// a route as IP/prefix length
static void send_prefix(uint32_t ip, uint32_t mask) {
   uint8_t b[4];
   word_ip(ip, b);
   uart_send_ip(b);
   uart_send_char('/');
   uart_send_dec((uint32_t)net_mask_len(mask));
}

// the entries from lo to hi
static void send_range(int lo, int hi) {
   uart_send_dec((uint32_t)lo);
   if (hi > lo) {
      uart_send(" to ");
      uart_send_dec((uint32_t)hi);
   }
}

// entry r and its route, as "entry 5 (10.0.0.0/24)"
static void send_entry(const net_prefix_t *t, int r) {
   uart_send("entry ");
   uart_send_dec((uint32_t)r);
   uart_send(" (");
   send_prefix(t[r].ip, t[r].mask);
   uart_send_char(')');
}

// Route ip/mask at entry e in order with the valid ones (#118:
// net_route_place); e < 0: auto-place, the CPU picks a free entry in order
// (net_route_auto). The entry, else -1 and why. Its own frame, after the
// prompts: the table copy is not on the stack while ask() runs the main loop
static int __attribute__((noinline)) rt_place(int e, uint32_t ip, uint32_t mask) {
   net_prefix_t t[64];
   net_place_t  p;
   uint64_t     valid = 0;
   for (int r = 0; r < 64; r++) {
      t[r].ip   = CSR_REG32(routing_table.entry[r].ip);
      t[r].mask = CSR_REG32(routing_table.entry[r].mask);
      if (rt_valid(r)) valid |= 1ull << r;
   }
   if (!net_mask_ok(mask)) {
      uart_send("Routing table entry not updated: the subnet mask must be contiguous "
                "(as 255.255.255.0).\r\n");
      return -1;
   }
   int o = e < 0 ? net_route_auto(t, valid, 64, ip, mask, &p)
                 : net_route_place(t, valid, 64, e, ip, mask, &p);
   if (o == NET_RT_OK) return e < 0 ? p.at : e;
   uart_send("Routing table entry not updated: ");
   if (o == NET_RT_DUP) {
      uart_send("entry ");
      send_dec_s((uint32_t)p.with, " has the same address and mask (change that entry).\r\n");
      return -1;
   }
   if (o == NET_RT_FULL) {  // auto: what bounds the range, and that it is taken
      uart_send("no free entry is in order for ");
      send_prefix(ip, mask);
      uart_send(".\r\n");
      if (p.lo > 0) {
         uart_send("  It comes after ");
         send_entry(t, p.lo - 1);
         uart_send(", inside it.\r\n");
      }
      if (p.hi < 63) {
         uart_send("  It comes before ");
         send_entry(t, p.hi + 1);
         uart_send(", which holds it.\r\n");
      }
      if (p.lo <= p.hi) {
         uart_send("  Entries ");
         send_range(p.lo, p.hi);
         uart_send(", in between, are all taken: free or move a route there first (show routes).\r\n");
      } else {
         uart_send("  No entry is in order: free or move a route around it first (show routes).\r\n");
      }
      return -1;
   }
   send_entry(t, p.with);
   if (o == NET_RT_AFTER) {
      uart_send(" comes first and holds this route, which would never match.\r\n");
   } else {
      uart_send(" comes after and is inside this route: entry ");
      send_dec_s((uint32_t)p.with, " would never match.\r\n");
   }
   uart_send("  The first matching entry wins: more specific routes first, a default route last.\r\n");
   if (p.lo <= p.hi) {
      uart_send("  In order: entry ");
      send_range(p.lo, p.hi);
      uart_send(" (with the table as it is; or no index: the CPU picks one).\r\n");
   } else {
      uart_send("  No entry is in order: free or move a route around it first (show routes).\r\n");
   }
   return -1;
}

// The prompts run with the DPE running; it pauses only for the writes
void config_routes(void) {
   char     buf[UART_RXBUF_SIZE];
   uint32_t u, v[RT_WORDS];
   int      e = -1;  // -1: auto-place (#118), the CPU picks the entry after the prompts

   uart_send("Enter new routing table entry:\r\n");
   ask("  Entry index (0-63, or auto) [auto]: ", buf);
   if (str_parse_uint32(buf, &u, 0, 63)) {
      e = (int)u;
   } else if (!is_empty(buf) && bare_strcmp(buf, "auto\n") != 0) {
      uart_send("Routing table entry not updated: the entry index is 0 to 63, or auto.\r\n");
      return;
   }
   if (e >= 0) {
      rt_read(e, v);
   } else {
      v[3] = 0;  // auto: a new route, as a free entry
   }
   // a free entry: its defaults are 0, not what the table's memory still holds
   if (!(v[3] & CSR__ROUTING_TABLE__ENTRY__DST__VALID_bm)) {
      for (int k = 0; k < RT_WORDS; k++) v[k] = 0;
   }
   v[3] |= CSR__ROUTING_TABLE__ENTRY__DST__VALID_bm;  // and it is taken, unless 0 is entered

   // a WireGuard peer (wg show) with Encrypt 1: the route follows its
   // sessions (#85), peer_idx = its current entry; else peer_idx as entered
   int rp = e >= 0 ? wg_route_peer(e) : 0;
   if (rp) v[2] = (v[2] & ~(uint32_t)CSR__ROUTING_TABLE__ENTRY__PEER_IDX__PEER_IDX_bm) | (uint32_t)rp;
   edit_fields(rt_fields, N_FIELDS(rt_fields), v, buf);
   uint32_t peer_idx = RDL_FIELD(v[2], CSR__ROUTING_TABLE__ENTRY__PEER_IDX__PEER_IDX);
   uint32_t encrypt  = RDL_FIELD(v[2], CSR__ROUTING_TABLE__ENTRY__PEER_IDX__ENCRYPT);

   // to a gateway out of a port without an address (#96): it sends no ARP,
   // so the gateway's MAC is never found
   uint8_t dst   = (uint8_t)RDL_FIELD(v[3], CSR__ROUTING_TABLE__ENTRY__DST__DST);
   int     valid = (int)RDL_FIELD(v[3], CSR__ROUTING_TABLE__ENTRY__DST__VALID);
   uint8_t bare  = net_route_unnumbered(&net_config, dst, (int)encrypt, v[4], valid);
   if (bare) {
      uart_send("Routing table entry not updated: eth");
      uart_send_dec(bare);
      uart_send(" has no IP address, so it cannot ask for its gateway's MAC (ARP).\r\n"
                "  Give it an address first (config network).\r\n");
      return;
   }
   if (e < 0 && !valid) {  // nothing to free
      uart_send("Routing table entry not updated: to free an entry, give its index.\r\n");
      return;
   }
   // the first match must be the longest prefix (#118); freeing is always allowed
   bool picked = e < 0;
   if (valid) {
      e = rt_place(e, v[0], v[1]);
      if (e < 0) return;
   }

   if (!rt_write(e, v, (encrypt && wg_peer((int)peer_idx)) ? (int)peer_idx : 0)) return;
   cfg_changed(0);
   if (picked) {
      uart_send("Entry ");
      send_dec_s((uint32_t)e, " picked (in order).\r\n");
   }

   uart_send("Routing table entry updated.\r\n");

   show_routes_entry(e);
}

// ---- the saved configuration's routes (config.h) ----

extern "C" int cfg_hw_route_get(int r, cfg_route_t *rt) {
   uint32_t v[RT_WORDS];
   rt_read(r, v);
   rt->ip      = v[0];
   rt->mask    = v[1];
   rt->peer    = (uint8_t)RDL_FIELD(v[2], CSR__ROUTING_TABLE__ENTRY__PEER_IDX__PEER_IDX);
   rt->encrypt = (uint8_t)RDL_FIELD(v[2], CSR__ROUTING_TABLE__ENTRY__PEER_IDX__ENCRYPT);
   rt->dst     = (uint8_t)RDL_FIELD(v[3], CSR__ROUTING_TABLE__ENTRY__DST__DST);
   rt->valid   = (uint8_t)RDL_FIELD(v[3], CSR__ROUTING_TABLE__ENTRY__DST__VALID);
   rt->gw      = v[4];
   return rt->valid;
}

// The saved routes (cfg_boot): PAUSE set and held until cfg_hw_routes_end,
// every route invalid. A DPE that does not drain in 3 tries: all the same,
// PAUSE held, as ck_reset (the routes must be the saved ones); cfg_boot's
// caller says so in one line
extern "C" int cfg_hw_routes_begin(void) {
   bool idle = false;
   for (int k = 0; k < 3 && !idle; k++) idle = dpe_drain();  // PAUSE stays set
   for (int r = 0; r < WG_ROUTES; r++) {
      // dst and valid in one word, as rt_words
      CSR_REG32(routing_table.entry[r].dst) =
         CSR_REG32(routing_table.entry[r].dst) & CSR__ROUTING_TABLE__ENTRY__DST__DST_bm;
      wg_route_set(r, 0);
   }
   return idle ? 0 : -1;
}

// under cfg_hw_routes_begin's pause: no drain of its own. An encrypt route
// to no WireGuard peer (peer 0, or one not there) is a drop route: entry 0,
// whose keys are zero (the encryptor drops), never a route in clear
extern "C" int cfg_hw_route_put(int r, const cfg_route_t *rt) {
   uint32_t v[RT_WORDS];
   bool     missing = rt->encrypt && rt->peer && !wg_peer(rt->peer);
   uint32_t peer    = rt->encrypt && !wg_peer(rt->peer) ? 0 : rt->peer;
   v[0] = rt->ip;
   v[1] = rt->mask;
   v[2] = CSR_FLD_VAL(CSR__ROUTING_TABLE__ENTRY__PEER_IDX__PEER_IDX, peer) |
          CSR_FLD_VAL(CSR__ROUTING_TABLE__ENTRY__PEER_IDX__ENCRYPT, rt->encrypt);
   v[3] = CSR_FLD_VAL(CSR__ROUTING_TABLE__ENTRY__DST__DST, rt->dst) |
          CSR_FLD_VAL(CSR__ROUTING_TABLE__ENTRY__DST__VALID, rt->valid);
   v[4] = rt->gw;
   rt_words(r, v, rt->encrypt ? (int)peer : 0);
   return missing ? -1 : 0;
}

extern "C" void cfg_hw_routes_end(void) { dpe_resume(); }

// ---- neighbor table ----

// The drops (below, csr.dpe_drops and the firmware's counts) as at the last
// "clear drops": each shown as the count since
#define N_DROPS 17
#define D_ETH   9  // eth1 to eth4: not sent (csr.eth_drops: TX FIFO full, or no TX clock)
#define D_HELD  14 // the misses held by neighbors in use, both ways (#98, #94)
static uint32_t drops_base[N_DROPS];

// the valid and pending entries, by set and way (#94): the data plane's
// words, the firmware's port and age; then the misses (since "clear drops")
// whose set other neighbors in use held, both ways, so their frames kept
// coming to the CPU (#98)
void show_neighbors(void) {
   uint32_t v[6], now = net_ms();
   uart_send("Neighbor table:\r\n");
   for (int e = 0; e < NET_NBR_ENTRIES; e++) {
      csr_read_words(CSR_ADDR(NB_ENTRY(e)), v, 4);
      if (!(v[3] & 3u)) continue;  // valid or pending
      v[4] = net_arp_cache.e[e].port;
      v[5] = (v[3] & NET_NBR_VALID) ? (now - net_arp_cache.e[e].seen) / 1000u : 0;
      uart_send("  (set ");
      uart_send_dec((uint32_t)(e / NET_NBR_WAYS));
      uart_send(", way ");
      uart_send_dec((uint32_t)(e % NET_NBR_WAYS));
      uart_send_char(')');
      show_fields_after(nb_fields, N_FIELDS(nb_fields), v, e);
   }
   uart_send("  Misses held by neighbors in use (since clear drops): ");
   send_dec_s(net_arp_cache.held - drops_base[D_HELD], "\r\n");
}

// ---- the data plane's drops (csr.dpe_drops, csr.eth_drops) ----

// the counters are free-running (they wrap at 2^32): shown as the frames
// dropped since the last "clear drops" (or the data plane's reset): by
// reason, then each port's TX drops
// Then the firmware's own counts: the frames it dropped for a next hop off
// its port's subnet (no ARP: nobody to ask) or whose set neighbors in use
// held, both ways (#98, #94), and the ICMP Time Exceeded it sent and did not send
// (over its budget, #93)
static void drops_read(uint32_t d[N_DROPS]) {
   d[0] = CSR_REG32(dpe_drops.l2);
   d[1] = CSR_REG32(dpe_drops.pending);
   d[2] = CSR_REG32(dpe_drops.src);
   d[3] = CSR_REG32(dpe_drops.own);
   d[4] = CSR_REG32(dpe_drops.ttl);
   d[5] = CSR_REG32(dpe_drops.tx_nosession);
   d[6] = CSR_REG32(dpe_drops.rx_nosession);
   d[7] = CSR_REG32(dpe_drops.csum);
   d[8] = CSR_REG32(dpe_drops.opts);
   for (int k = 0; k < NET_PORTS; k++) d[D_ETH + k] = CSR_REG32(eth_drops[k].tx);
   d[13] = net_arp_cache.no_link;
   d[D_HELD] = net_arp_cache.held;
   d[15] = net_icmp_te.sent;
   d[16] = net_icmp_te.limited;
}

static void cmd_show_drops(const char *) {
   static const char *const why[N_DROPS] = {
      "  Not sent to us (ingress):     ", "  To a pending neighbor:        ",
      "  Inner source not the peer's:  ", "  Through the tunnel to us:     ",
      "  TTL expired:                  ", "  To a peer without session:    ",
      "  From a peer without session:  ", "  Bad IPv4 header checksum:     ",
      "  IPv4 options over 12 bytes:   ", "  eth1 TX full or no TX clock:  ",
      "  eth2 TX full or no TX clock:  ", "  eth3 TX full or no TX clock:  ",
      "  eth4 TX full or no TX clock:  ", "  CPU: next hop off its subnet: ",
      "  CPU: next hop's set held:     ",
      "  CPU: Time Exceeded sent:      ", "  CPU: Time Exceeded not sent:  "};
   uint32_t d[N_DROPS];
   drops_read(d);
   uart_send("Frames the data plane dropped:\r\n");
   for (int k = 0; k < N_DROPS; k++) {
      uart_send(why[k]);
      uart_send_dec(d[k] - drops_base[k]);
      uart_send("\r\n");
   }
}

static void cmd_clear_drops(const char *) { drops_read(drops_base); }

// show ports: each port's link speed (csr.ethernet[k].status.speed: the MAC
// detects it from the RX clock, so with no link it reads 10), whether its
// TX clock runs (tx_clk: with no link the PHY may stop it, and the port
// drops what it is sent), and its TX drops since "clear drops"
static void cmd_show_ports(const char *) {
   static const char *const speed[4] = {"10 Mb/s or no link", "100 Mb/s", "1000 Mb/s", "?"};
   uart_send("Ethernet ports:\r\n");
   for (int k = 0; k < NET_PORTS; k++) {
      uint32_t d = CSR_REG32(eth_drops[k].tx) - drops_base[D_ETH + k];
      uart_send("  eth");
      uart_send_dec((uint32_t)(k + 1));
      uart_send(": ");
      uart_send(speed[CSR_GET(ethernet[k].status, CSR__ETHERNET__STATUS__SPEED) & 3u]);
      uart_send(CSR_GET(ethernet[k].status, CSR__ETHERNET__STATUS__TX_CLK) ? ", TX clock runs"
                                                                          : ", TX clock stopped");
      uart_send(", TX drops ");
      send_dec_s(d, "\r\n");
   }
}

// "neighbor clear <ip>": forget neighbor ip, the way of its set that holds
// it in the data plane, valid or pending (#94; also one the firmware did not
// write); the next packet to it asks again
static void neighbor_clear(const char *arg) {
   ip_t ip;
   if (*arg != ' ' || !net_str_parse_ip(arg + 1, &ip)) {
      uart_send("  Usage: neighbor clear <IPv4 address>\r\n");
      return;
   }
   uint32_t a = ip_word(ip);
   int      e = (int)(a % NET_NBR_SETS) * NET_NBR_WAYS, end = e + NET_NBR_WAYS;
   while (e < end && !(CSR_REG32(NB_ENTRY(e).ip) == a && (CSR_REG32(NB_ENTRY(e).valid) & 3u))) e++;
   if (e == end) {
      uart_send("  Not in the table.\r\n");
   } else {
      nbr_cli = true;
      int rc  = net_nbr_clear(&net_arp_cache, e);
      nbr_cli = false;
      uart_send(rc == 0 ? "  Cleared.\r\n" : "  Not cleared.\r\n");
   }
}

// ---- cryptokey table ----

static uint32_t ck_addr(int n) {
   return CSR_ADDR(cryptokey_table.entry[n]);
}

// words 0 .. n - 1 of cryptokey table entry e, in order, the DPE paused: the
// MAC high halves and the remote port (bits 15:0, alone in their word) in
// a half-word store, the rest in word stores. Word 0's half leaves the valid
// bit (24) as it is: ck_valid sets it
static void ck_write(int e, const uint32_t *v, int n) {
   uint32_t a = ck_addr(e);
   for (int w = 0; w < n; w++, a += 4) {
      if (w == 0 || w == 5 || w == 8) {
         csr_wr_lanes(a, 0, 2, v[w]);
      } else {
         CSR_AT(a) = v[w];
      }
   }
}

// entry e's valid bit (#105), a byte store of its own: clear, the data plane
// uses none of the entry. Cleared before a key word is written and set last,
// so no packet meets half a key (lkup_peer_table asserts the order)
static void ck_valid(int e, uint32_t v) {
   CSR_SET(cryptokey_table.entry[e].local_mac_47_32, CSR__CRYPTOKEY_TABLE__ENTRY__LOCAL_MAC_47_32__VALID, v);
}

// Every cryptokey entry cleared, all its words, and every encrypt route
// made a drop route (#86): after a reboot or a reset of the CPU alone the
// data plane still holds the sessions of the firmware before, which this one
// does not know and would never expire. An encrypt route would outlive them:
// once a new session of another peer took its entry, that peer would get the
// route's traffic. So each encrypt route is pointed at entry 0 first, which
// has no keys (the encryptor drops), and stays valid: made invalid, its
// traffic would take a plain or default route in clear when no saved
// configuration loads (#4; one that loads then sets the routes as saved,
// cfg_boot). The plain routes stay. A DPE that does not drain in 3 tries (a
// port that takes no frame): cleared all the same, PAUSE held, as stale keys
// must not stay; one console line. Every entry's valid bit is cleared first
// (#105), so a packet in flight that meets an entry being cleared is
// dropped, never sent under a partly cleared key
static void ck_reset(void) {
   const uint32_t end  = ck_addr(0) + 4u * CK_WORDS * WG_ENTRIES;
   bool           idle = false;
   for (int k = 0; k < 3 && !idle; k++) idle = dpe_drain();  // PAUSE stays set
   for (int e = 0; e < WG_ENTRIES; e++) ck_valid(e, 0);
   for (int r = 0; r < WG_ROUTES; r++) {
      if (CSR_GET(routing_table.entry[r].peer_idx, CSR__ROUTING_TABLE__ENTRY__PEER_IDX__ENCRYPT)) {
         // still valid, encrypt, on entry 0 (no keys: the encryptor drops):
         // invalid, its traffic would take a plain or default route in clear
         // when no saved configuration loads. peer_idx and encrypt in one
         // word write, as rt_words
         CSR_REG32(routing_table.entry[r].peer_idx) =
            CSR_FLD_VAL(CSR__ROUTING_TABLE__ENTRY__PEER_IDX__ENCRYPT, 1);
      }
   }
   // word stores, also to the 16-bit words (ck_write's halves): the table
   // keeps every byte (lkup_peer_table), so their upper halves clear too
   for (uint32_t a = ck_addr(0); a < end; a += 4) CSR_AT(a) = 0;
   dpe_resume();
   if (!idle) uart_send("Boot: the data plane did not drain; cleared under pause all the same\r\n");
}

// R&D: shows the keys too (removed for the final product)
void show_cryptokeys_entry(int i) {
   uint32_t v[CK_WORDS];
   csr_read_words(ck_addr(i), v, CK_WORDS);
   show_fields(ck_fields, N_FIELDS(ck_fields), v, i);
}

void show_cryptokeys(void) {
   uart_send("Cryptokey table:\r\n");
   for (int i = 1; i < 64; i++) {
      show_cryptokeys_entry(i);
   }
}

// As config_routes: the DPE pauses only for the writes
void config_cryptokeys(void) {
   char     buf[UART_RXBUF_SIZE];
   uint32_t e = 1, v[CK_WORDS], shown[CK_KEYED];

   uart_send("Enter new cryptokey table entry:\r\n");
   ask("  Entry index (1-63) [1]: ", buf);
   str_parse_uint32(buf, &e, 1, 63);
   csr_read_words(ck_addr((int)e), v, CK_WORDS);
   for (int w = 0; w < CK_KEYED; w++) shown[w] = v[w];
   edit_fields(ck_fields, N_FIELDS(ck_fields), v, buf);
   ask("  Reset send/recv counters? (y/n) [n]: ", buf);
   bool reset_cnt = is_yes(buf);

   // the sessions ran during the prompts (ask): an entry that changed
   // meanwhile (a session installed in it, its keys rejected) is not written
   // over, nor its counters reset under its new keys
   uint32_t now[CK_KEYED];
   csr_read_words(ck_addr((int)e), now, CK_KEYED);
   for (int w = 0; w < CK_KEYED; w++) {
      if (now[w] != shown[w]) {
         uart_send("  Entry changed during the prompts; not written.\r\n");
         return;
      }
   }

   // the peer tag: the entry itself
   v[3] = CSR_FLD_VAL(CSR__CRYPTOKEY_TABLE__ENTRY__LOCAL_PORT__PORT, v[3]) |
          CSR_FLD_VAL(CSR__CRYPTOKEY_TABLE__ENTRY__LOCAL_PORT__TAG, e);
   for (int w = CK_KEYED; w < CK_WORDS; w++) v[w] = 0;

   // the session pool (#85) must not hand out an entry written here, nor
   // may this write over a session's: the entry leaves the pool first, or
   // is refused when a peer's session holds it (also one with no keys yet:
   // wg peer add takes its current entry at once)
   int claim = wg_entry_claim((int)e);
   if (claim < 0) {
      uart_send("  Entry held by WireGuard peer ");
      send_dec_s((uint32_t)-claim, "'s session (wg show); not written.\r\n");
      return;
   }

   // Update cryptokeys table entry: valid (#105) cleared for the writes,
   // set again when it has a key. Written with no key, it goes back to the
   // pool
   uint32_t keyed = 0;
   for (int w = 10; w < CK_KEYED; w++) keyed |= v[w];
   if (!dpe_pause()) {
      if (claim == 1) wg_entry_release((int)e);  // as it was: free, nothing written
      return;
   }
   ck_valid((int)e, 0);
   ck_write((int)e, v, reset_cnt ? CK_WORDS : CK_KEYED);
   if (keyed) ck_valid((int)e, 1);
   dpe_resume();
   if (!keyed) wg_entry_release((int)e);

   uart_send("Cryptokey table entry updated.\r\n");

   show_cryptokeys_entry((int)e);
}

//--------------------------------------------------------------------------
// WireGuard handshake (wg_session.c, noise.c): the platform side
//--------------------------------------------------------------------------

extern "C" void wg_hw_random(uint8_t out[32]) { random_32bytes(out); }  // #2

// Cryptokey table entry n for a new session, with the DPE paused: MAC, IP
// and port in natural order, the keys as key_words; its valid bit (#105)
// cleared first, set last
extern "C" int wg_hw_install(int n, const wg_install_t *in) {
   uint32_t v[CK_WORDS] = {0};  // the counters 0
   uint8_t  mac[6];             // the MAC of the port the peer's endpoint is on
   int      rc = -1;
   net_port_mac(&net_config, in->remote.ifc, mac);
   mac_words(mac, &v[0], &v[1]);
   v[2] = net_wg_ip(&net_config);
   v[3] = CSR_FLD_VAL(CSR__CRYPTOKEY_TABLE__ENTRY__LOCAL_PORT__PORT, net_config.wg_port) |
          CSR_FLD_VAL(CSR__CRYPTOKEY_TABLE__ENTRY__LOCAL_PORT__TAG, in->tag);
   v[4] = in->local_id;
   mac_words(in->remote.mac, &v[5], &v[6]);
   v[7] = ip_word(in->remote.ip);
   v[8] = in->remote.port;
   v[9] = in->remote_id;
   key_words(in->send_key, v + 10);
   key_words(in->recv_key, v + 18);
   if (bg_pause()) {
      ck_valid(n, 0);
      ck_write(n, v, CK_WORDS);
      ck_valid(n, 1);
      dpe_resume();
      rc = 0;
   }
   bare_wipe(v, sizeof(v));
   return rc;
}

// Keys out of the data plane, never refused (wg_hw_clear: REJECT_AFTER_TIME,
// a removed peer, wg key), as ck_reset: PAUSE set and the drain waited for;
// when it does not come, written all the same with PAUSE held. The entries'
// valid bits first (a packet in flight that meets one is dropped, never sent
// in clear), then the routes to entry 0 (no keys: the encryptor drops;
// peer_idx and encrypt in one word write, as wg_hw_routes), then every word
// of the entries. A write-back of a packet in flight may still land in a
// counter after; the entry has no keys then, and a new session's install
// drains first and writes every word
extern "C" int wg_hw_clear(uint64_t routes, uint64_t entries) {
   static const uint32_t zero[CK_WORDS] = {0};
   bool idle = dpe_drain();  // PAUSE stays set either way
   for (int x = 1; x < 64; x++) {
      if ((entries >> x) & 1) ck_valid(x, 0);
   }
   for (int r = 0; r < 64; r++) {
      if (!((routes >> r) & 1)) continue;
      uint32_t enc = CSR_GET(routing_table.entry[r].peer_idx, CSR__ROUTING_TABLE__ENTRY__PEER_IDX__ENCRYPT);
      CSR_REG32(routing_table.entry[r].peer_idx) =
         (enc << CSR__ROUTING_TABLE__ENTRY__PEER_IDX__ENCRYPT_bp) & CSR__ROUTING_TABLE__ENTRY__PEER_IDX__ENCRYPT_bm;
   }
   for (int x = 1; x < 64; x++) {
      if ((entries >> x) & 1) ck_write(x, zero, CK_WORDS);
   }
   dpe_resume();
   dpe_drain_told(idle);
   return idle ? 0 : 1;
}

// A UDP datagram to dst from our WireGuard port, in eth_packet_tx, out
// through dst->ifc past the data plane (bypass_all)
static void udp_send(const wg_endpoint_t *dst, const uint8_t *data, uint32_t len) {
   uint8_t *f = eth_packet_tx.payload;
   uint32_t ip_len = 20 + 8 + len;
   memcpy(f, dst->mac, 6);
   net_port_mac(&net_config, dst->ifc, f + 6);  // out of the endpoint's port
   f[12] = 0x08; f[13] = 0x00;
   uint8_t *ip = f + 14;
   memset(ip, 0, 20);
   ip[0] = 0x45;
   ip[2] = (uint8_t)(ip_len >> 8); ip[3] = (uint8_t)ip_len;
   ip[6] = 0x40;                       // DF
   ip[8] = 64;                         // TTL
   ip[9] = 17;                         // UDP
   word_ip(net_wg_ip(&net_config), ip + 12);  // from the address WireGuard listens on
   memcpy(ip + 16, dst->ip, 4);
   uint16_t c = net_calculate_checksum(ip, 20);
   ip[10] = (uint8_t)(c >> 8); ip[11] = (uint8_t)c;
   uint8_t *udp = ip + 20;
   udp[0] = (uint8_t)(net_config.wg_port >> 8); udp[1] = (uint8_t)net_config.wg_port;
   udp[2] = (uint8_t)(dst->port >> 8);          udp[3] = (uint8_t)dst->port;
   udp[4] = (uint8_t)((8 + len) >> 8);          udp[5] = (uint8_t)(8 + len);
   udp[6] = 0; udp[7] = 0;             // no UDP checksum (IPv4 allows it)
   memcpy(udp + 8, data, len);
   eth_packet_tx.dst          = dst->ifc;
   eth_packet_tx.bypass_all   = 1;
   eth_packet_tx.bypass_stage = 0;
   eth_packet_tx.tid          = 0;
   eth_packet_tx.len          = 14 + ip_len < 60 ? 60 : 14 + ip_len;
   if (eth_packet_tx.len > 14 + ip_len) memset(f + 14 + ip_len, 0, eth_packet_tx.len - 14 - ip_len);
   eth_send_packet(&eth_packet_tx);
}

// ---- the timers (#80, wg_session_timers) ----

// the counters the data plane writes back; read on the CPU's own port, no
// pause (a torn 64-bit read only looks like one more event)
extern "C" void wg_hw_counters(int n, uint64_t *send_cnt, uint64_t *recv_cnt, uint64_t *recv_win) {
   *send_cnt = ((uint64_t)CSR_REG32(cryptokey_table.entry[n].send_cnt_63_32) << 32) |
               CSR_REG32(cryptokey_table.entry[n].send_cnt_31_0);
   *recv_cnt = ((uint64_t)CSR_REG32(cryptokey_table.entry[n].recv_cnt_63_32) << 32) |
               CSR_REG32(cryptokey_table.entry[n].recv_cnt_31_0);
   *recv_win = ((uint64_t)CSR_REG32(cryptokey_table.entry[n].recv_win_63_32) << 32) |
               CSR_REG32(cryptokey_table.entry[n].recv_win_31_0);
}

// a send counter for a keepalive: with the DPE drained no packet of the
// encryptor's is in flight, so send_cnt is the next free one; + 1 back
extern "C" int wg_hw_take_send_cnt(int n, uint64_t *cnt) {
   if (!bg_pause()) return -1;
   uint64_t c = ((uint64_t)CSR_REG32(cryptokey_table.entry[n].send_cnt_63_32) << 32) |
                CSR_REG32(cryptokey_table.entry[n].send_cnt_31_0);
   CSR_REG32(cryptokey_table.entry[n].send_cnt_63_32) = (uint32_t)((c + 1) >> 32);
   CSR_REG32(cryptokey_table.entry[n].send_cnt_31_0)  = (uint32_t)(c + 1);
   dpe_resume();
   *cnt = c;
   return 0;
}

// a keepalive's counter into entry n's replay window (#92): with the DPE
// drained, no frame of the decryptor's is in flight, so the window is the
// one it left; written back only when the counter is new
extern "C" int wg_hw_recv_update(int n, uint64_t c, uint64_t *cnt, uint64_t *win) {
   if (!bg_pause()) return -1;
   uint64_t h = ((uint64_t)CSR_REG32(cryptokey_table.entry[n].recv_cnt_63_32) << 32) |
                CSR_REG32(cryptokey_table.entry[n].recv_cnt_31_0);
   uint64_t w = ((uint64_t)CSR_REG32(cryptokey_table.entry[n].recv_win_63_32) << 32) |
                CSR_REG32(cryptokey_table.entry[n].recv_win_31_0);
   *cnt = h;
   *win = w;
   int ok = wg_replay_update(&h, &w, c);
   if (ok) {
      CSR_REG32(cryptokey_table.entry[n].recv_cnt_63_32) = (uint32_t)(h >> 32);
      CSR_REG32(cryptokey_table.entry[n].recv_cnt_31_0)  = (uint32_t)h;
      CSR_REG32(cryptokey_table.entry[n].recv_win_63_32) = (uint32_t)(w >> 32);
      CSR_REG32(cryptokey_table.entry[n].recv_win_31_0)  = (uint32_t)w;
   }
   dpe_resume();
   return ok;
}

extern "C" void wg_hw_send(const wg_endpoint_t *dst, const uint8_t *msg, size_t len) {
   udp_send(dst, msg, (uint32_t)len);
}

// the session pool (#85): a peer's routes to its new entry, and the peer tag
// of its entries, under one pause; peer_idx and encrypt in one word write,
// as config_routes; the tag in a byte store of its own, the port kept
extern "C" int wg_hw_routes(uint64_t routes, uint64_t entries, int e) {
   if (!bg_pause()) return -1;
   for (int x = 1; x < 64; x++) {
      if ((entries >> x) & 1) CSR_SET(cryptokey_table.entry[x].local_port, CSR__CRYPTOKEY_TABLE__ENTRY__LOCAL_PORT__TAG, e);
   }
   for (int r = 0; r < 64; r++) {
      if (!((routes >> r) & 1)) continue;
      uint32_t enc = CSR_GET(routing_table.entry[r].peer_idx, CSR__ROUTING_TABLE__ENTRY__PEER_IDX__ENCRYPT);
      CSR_REG32(routing_table.entry[r].peer_idx) =
         (((uint32_t)e << CSR__ROUTING_TABLE__ENTRY__PEER_IDX__PEER_IDX_bp) & CSR__ROUTING_TABLE__ENTRY__PEER_IDX__PEER_IDX_bm) |
         ((enc << CSR__ROUTING_TABLE__ENTRY__PEER_IDX__ENCRYPT_bp) & CSR__ROUTING_TABLE__ENTRY__PEER_IDX__ENCRYPT_bm);
   }
   dpe_resume();
   return 0;
}

// A received UDP frame: a WireGuard handshake message (or a keepalive, which
// the data plane hands over, #92) to our IP and port goes to wg_session_rx,
// and its answer out. True when it was one (consumed)
static bool wg_udp_rx(const eth_raw_packet_t *pkt, uint8_t debug) {
   const uint8_t *f = pkt->payload, *ip = f + 14, *udp = f + 34;
   if (pkt->len < 42 || ip[0] != 0x45) return false;           // no IPv4 options
   uint32_t ip_len = ((uint32_t)ip[2] << 8) | ip[3];
   if (ip_len < 28 || ip_len > pkt->len - 14) return false;
   if (net_calculate_checksum(ip, 20) != 0 || (ip[6] & 0x3F) != 0 || ip[7] != 0) return false;
   if (ip_word(ip + 16) != net_wg_ip(&net_config)) return false;
   uint16_t dport = (uint16_t)((udp[2] << 8) | udp[3]);
   uint32_t ulen  = ((uint32_t)udp[4] << 8) | udp[5];
   if (dport != net_config.wg_port || ulen < 8 || ulen > ip_len - 20) return false;

   wg_endpoint_t src, dst;
   memcpy(src.mac, f + 6, 6);
   memcpy(src.ip, ip + 12, 4);
   src.port = (uint16_t)((udp[0] << 8) | udp[1]);
   src.ifc  = pkt->src;
   static uint8_t reply[WG_MSG_INIT_LEN];
   size_t         reply_len;
   int rc = wg_session_rx(udp + 8, ulen - 8, &src, reply, &reply_len, &dst);
   if (debug) {
      uart_send(rc != 0 ? "<< WireGuard message dropped, from " :
                udp[8] == WG_MSG_DATA ? "<< WireGuard keepalive from " : "<< WireGuard handshake from ");
      uart_send_ip(src.ip);
      uart_send("\r\n");
   }
   if (rc == 0 && reply_len) udp_send(&dst, reply, (uint32_t)reply_len);
   return true;
}

// ---- CLI -----------------------------------------------------------------

static void send_base64(const uint8_t key[32]) {
   static const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
   for (int i = 0; i < 30; i += 3) {
      uint32_t v = ((uint32_t)key[i] << 16) | ((uint32_t)key[i + 1] << 8) | key[i + 2];
      for (int j = 3; j >= 0; j--) uart_send_char(t[(v >> (6 * j)) & 63]);
   }
   uint32_t v = ((uint32_t)key[30] << 16) | ((uint32_t)key[31] << 8);
   uart_send_char(t[(v >> 18) & 63]);
   uart_send_char(t[(v >> 12) & 63]);
   uart_send_char(t[(v >> 6) & 63]);
   uart_send_char('=');
}

// wg key: set our private key (base64), or Enter to make one
static void wg_cli_key(void) {
   char    buf[UART_RXBUF_SIZE];
   uint8_t priv[32];
   ask("  Private key, base64 (Enter: make a new one): ", buf);
   bool ok = true, made = is_empty(buf);
   if (made) {
      random_32bytes(priv);
   } else {
      ok = base64_key(buf, priv);
   }
   bare_wipe(buf, sizeof(buf));
   if (ok) wg_set_private(priv);
   bare_wipe(priv, sizeof(priv));
   if (!ok) {
      uart_send("  Not a base64 key (44 characters).\r\n");
      return;
   }
   cfg_changed(1);
   if (made) {
      uart_send("  Made from the on-chip TRNG (entropy not yet measured on hardware); "
                "for production import a key from `wg genkey`.\r\n");
   }
   uart_send("  Public key: ");
   send_base64(wg_identity()->pub);
   uart_send("\r\n");
}

// wg peer add: public key, preshared key, endpoint (optional)
static void wg_cli_peer_add(void) {
   char          buf[UART_RXBUF_SIZE];
   uint8_t       pub[32], psk[32];
   bool          has_psk = false;
   wg_endpoint_t ep;
   bool          has_ep = false;
   const char   *err = "  Not a base64 key.\r\n";

   ask("  Public key, base64: ", buf);
   if (base64_key(buf, pub)) {
      ask("  Preshared key, base64 (Enter: none): ", buf);
      has_psk = !is_empty(buf);
      if (!has_psk || base64_key(buf, psk)) err = NULL;
      bare_wipe(buf, sizeof(buf));
   }
   if (!err) {
      ask("  Endpoint IP (Enter: learn it from the peer's handshake): ", buf);
      if (!is_empty(buf)) {
         // the port defaults to the one WireGuard listens on
         uint32_t port = 51820, ifc = net_config.wg_ifc, hi, lo;
         if (ifc < 1 || ifc > NET_PORTS) ifc = 1;
         char ask_ifc[] = "  Ethernet port (1-4) [1]: ";
         ask_ifc[sizeof(ask_ifc) - 5] = (char)('0' + ifc);  // the digit in [ ]
         if (!net_str_parse_ip(buf, &ep.ip)) {
            err = "  Not an IP address.\r\n";
         } else {
            ask("  Endpoint port [51820]: ", buf);
            str_parse_uint32(buf, &port, 1, 65535);
            ask("  Endpoint (or gateway) MAC, 12 hex digits: ", buf);  // no ARP lookup yet
            if (!parse_mac(buf, &hi, &lo)) {
               err = "  Not 12 hex digits.\r\n";
            } else {
               ask(ask_ifc, buf);
               str_parse_uint32(buf, &ifc, 1, 4);
               words_mac(hi, lo, ep.mac);
               ep.port = (uint16_t)port;
               ep.ifc  = (uint8_t)ifc;
               has_ep  = true;
            }
         }
      }
   }
   if (!err) {
      int n = wg_peer_add(pub, has_psk ? psk : NULL, has_ep ? &ep : NULL);
      if (n < 0) {
         err = "  Not added: the table is full, or the key is ours or there already.\r\n";
      } else {
         cfg_changed(0);
         uart_send("  Peer ");
         send_dec_s((uint32_t)n, " added.\r\n");
      }
   }
   bare_wipe(psk, sizeof(psk));
   if (err) uart_send(err);
}

static int wg_cli_entry(void) {
   char     buf[UART_RXBUF_SIZE];
   uint32_t n = 0;
   ask("  Peer (1-63): ", buf);
   if (!str_parse_uint32(buf, &n, 1, 63) || !wg_peer((int)n)) {
      uart_send("  No such peer.\r\n");
      return -1;
   }
   return (int)n;
}

// the load mode and whether we are under load now (#81)
static void wg_send_load(void) {
   int m = wg_load_mode();
   uart_send(m == WG_LOAD_ON ? "forced on" : m == WG_LOAD_OFF ? "forced off" : "auto");
   uart_send(wg_under_load() ? ", under load (mac2 required)" : ", not under load");
}

// wg load [on|off|auto]: arg is the rest of the line after "wg load"
static void wg_cli_load(const char *arg) {
   if (bare_strcmp(arg, " on\n") == 0) {
      wg_set_load_mode(WG_LOAD_ON);
   } else if (bare_strcmp(arg, " off\n") == 0) {
      wg_set_load_mode(WG_LOAD_OFF);
   } else if (bare_strcmp(arg, " auto\n") == 0) {
      wg_set_load_mode(WG_LOAD_AUTO);
   } else if (bare_strcmp(arg, "\n") != 0) {
      uart_send("  Usage: wg load [on|off|auto]\r\n");
      return;
   }
   uart_send("  Load: ");
   wg_send_load();
   uart_send(".\r\n");
}

// " <what> N s ago", or never (valid 0)
static void wg_send_ago(const char *what, uint32_t now, uint32_t t, int valid) {
   uart_send(what);
   if (valid) {
      send_dec_s((now - t) / 1000u, " s ago");
   } else {
      uart_send("never");
   }
}

// a peer's timers (#80): its session, the traffic the counters showed, the state
static void wg_send_timers(const wg_peer_t *p) {
   uint32_t now = wg_timer_ms();
   uart_send("      ");
   if (p->live) {
      uart_send("session ");
      send_dec_s((now - p->cur.t_start) / 1000u, " s old (");
      uart_send(p->tm & WG_TM_INITIATOR ? "we initiated)," : "it initiated),");
   } else {
      uart_send("no session,");
   }
   wg_send_ago(" last handshake ", now, p->t_hs, p->tm & WG_TM_HS);
   wg_send_ago(", send ", now, p->t_sent, p->tm & WG_TM_SENT);
   wg_send_ago(", receive ", now, p->t_recv, p->tm & WG_TM_RECV);
   uart_send("\r\n      timers: ");
   if (p->tm & WG_TM_ATTEMPT) {
      uart_send(p->live ? "rekey pending, " : "handshake pending, ");
      uart_send("retransmit ");
      uart_send_dec(p->retries);
   } else if (p->tm & WG_TM_GAVE_UP) {
      uart_send("gave up (no answer in 90 s)");
   } else if (!p->live && (p->tm & WG_TM_REJECTED)) {
      uart_send("keys rejected (expired)");
   } else {
      uart_send("idle");
   }
   if (p->tm & WG_TM_KA) uart_send(", keepalive due");
   uart_send(", persistent keepalive ");
   if (p->keepalive) {
      send_dec_s(p->keepalive, " s\r\n");
   } else {
      uart_send("off\r\n");
   }
}

// wg keepalive: a peer's persistent keepalive interval (0 = off)
static void wg_cli_keepalive(void) {
   char     buf[UART_RXBUF_SIZE];
   uint32_t s = 0;
   int      n = wg_cli_entry();
   if (n < 0) return;
   ask("  Persistent keepalive, s (0 = off, up to 65535): ", buf);
   bool ok = str_parse_uint32(buf, &s, 0, 0xFFFF) && wg_peer_set_keepalive(n, (uint16_t)s) == 0;
   if (ok) cfg_changed(0);
   uart_send(ok ? "  Set.\r\n" : "  Not set.\r\n");
}

// wg show's counters: a wg_stats_t word (its offset / 4), or one of these
enum { ST_POOL = 0xF0, ST_HS, ST_SLOTS, ST_LOAD };
#define ST(f)  ((uint8_t)(offsetof(wg_stats_t, f) / 4))
static_assert(sizeof(wg_stats_t) % 4 == 0, "wg_stats_t: uint32_t counters only");

static void wg_send_stats(void) {
   static const struct { uint8_t i; const char *s; } st[] = {
      {ST(rx_init), " answered, "}, {ST(tx_init), " sent, "}, {ST(rx_resp), " answered to us, "},
      {ST(sessions), " sessions\r\n  Timers: "},
      {ST(rekeys), " rekeys, "}, {ST(retransmits), " retransmits, "}, {ST(gave_up), " gave up, "},
      {ST(rejected), " keys rejected, "}, {ST(keepalive_tx), " keepalives sent, "},
      {ST(keepalive_rx), " received\r\n  Session pool: "},
      {ST_POOL, " / 63 entries free, "}, {ST(switches), " switches, "}, {ST(retired), " retired, "},
      {ST(in_place), " in place (pool full)\r\n  Handshake slots: "},
      {ST_HS, " / "}, {ST_SLOTS, " free, "},
      {ST(hs_busy), " initiations deferred (all busy)\r\n  Cookie replies: "},
      {ST(cookie_tx), " sent, "}, {ST(cookie_rx), " taken\r\n  Load: "},
      {ST_LOAD, ", rate exceeded "}, {ST(load_hits), " times\r\n  Dropped: "},
      {ST(drop_bad), " invalid, "}, {ST(drop_unknown), " unknown peer or index, "},
      {ST(drop_replay), " replayed, "}, {ST(drop_hw), " data plane busy\r\n  Keys removed without a drain: "},
      {ST(hw_forced), "\r\n"}};
   const uint32_t *w = (const uint32_t *)wg_stats();
   uart_send("  Handshakes: ");
   for (unsigned k = 0; k < sizeof(st) / sizeof(st[0]); k++) {
      uint8_t i = st[k].i;
      if (i == ST_LOAD) {
         wg_send_load();
      } else {
         uart_send_dec(i == ST_POOL ? (uint32_t)wg_pool_free() : i == ST_HS ? (uint32_t)wg_hs_free() :
                       i == ST_SLOTS ? (uint32_t)WG_HS_SLOTS : w[i]);
      }
      uart_send(st[k].s);
   }
}

static void wg_cli_show(void) {
   uart_send("WireGuard:\r\n  Public key: ");
   if (wg_has_private()) {
      send_base64(wg_identity()->pub);
      uart_send(cfg_state()->key_saved ? " (saved)" : " (not saved)");
   } else {
      uart_send("none (wg key)");
   }
   uart_send("\r\n");
   for (int n = 1; n < WG_PEERS; n++) {
      const wg_peer_t *p = wg_peer(n);
      if (!p) continue;
      uart_send("  (");
      send_dec_s((uint32_t)n, ") ");
      send_base64(p->pub);
      // its entries (the session pool, #85): current, next, old
      uart_send(p->live ? ", live, entry " : ", no session, entry ");
      send_dec_s(p->cur.entry, " (local ID 0x");
      uart_send_hex(p->cur.local_id, 8);
      uart_send("), next ");
      if (p->next.entry) {
         uart_send_dec(p->next.entry);
         uart_send(p->next.state == WG_KP_RESERVED ? " (our initiation)" : " (to confirm)");
      } else {
         uart_send("none");
      }
      if (p->prev.entry) {
         uart_send(", old ");
         send_dec_s(p->prev.entry, " (retiring)");
      }
      uart_send(", endpoint ");
      if (p->has_ep) {
         uart_send_ip(p->ep.ip);
         uart_send_char(':');
         uart_send_dec(p->ep.port);
      } else {
         uart_send("unknown");
      }
      uart_send("\r\n");
      wg_send_timers(p);
   }
   wg_send_stats();
}

static void wg_cli_initiate(void) {
   int n = wg_cli_entry();
   if (n < 0) return;
   uint8_t       msg[WG_MSG_INIT_LEN];
   wg_endpoint_t dst;
   if (wg_session_initiate(n, msg, &dst) != 0) {
      uart_send("  Needs our key (wg key) and the peer's endpoint; or its new session awaits confirmation.\r\n");
      return;
   }
   udp_send(&dst, msg, sizeof(msg));
   uart_send("  Handshake initiation sent.\r\n");
}

// clock: the real-time clock (rtc.c, #30) and its high-water mark in the flash
static void clock_show(void) {
   const rtc_state_t *s = rtc_state();
   uint64_t sec;
   uint32_t nsec;
   rtc_get(&sec, &nsec);
   uart_send("  Time: ");
   uart_send_dec((uint32_t)sec);  // Unix seconds: 32 bits until 2106
   uart_send_char('.');
   uart_send_dec(nsec);
   uart_send(" (Unix)\r\n  Mark: ");
   uart_send_dec((uint32_t)s->mark);
   uart_send(", boots ");
   uart_send_dec(s->boots);
   uart_send(", flash ID 0x");
   uart_send_hex(s->flash_id, 6);
   uart_send(s->busy          ? " (busy: the mark not read, timestamps held; tried every 10 s)\r\n"
             : s->flash_id == 0 ? " (none: the clock restarts at 2026-01-01)\r\n"
             : s->flash_ok    ? ", last record written\r\n"
                              : ", last record FAILED\r\n");
   if (s->flash_id != 0 && !s->flash_ok) {  // #89: the timestamps stay below the stored mark
      uart_send("  Stored mark: ");
      uart_send_dec((uint32_t)s->stored);
      uart_send(s->held ? " (timestamps held below it)\r\n" : "\r\n");
   }
}

// clock set <unix>: only forward (a peer keeps our newest timestamp), and
// only with its mark in the flash (#89). arg: the rest of the line after
// "clock set"
static void clock_set(const char *arg) {
   uint32_t t = 0;
   int      rc;
   if (*arg != ' ' || !str_parse_uint32(arg + 1, &t, 1, 0xFFFFFFFF)) {
      uart_send("  Usage: clock set <Unix seconds>\r\n");
   } else if ((rc = wg_set_time(t)) == -2) {
      uart_send(rtc_state()->busy ? "  Refused: flash busy at boot, mark not read; the clock stays.\r\n"
                                  : "  Refused: the flash did not take the new mark in time; the clock stays.\r\n");
   } else if (rc != 0) {
      uart_send("  Refused: not ahead of the clock (it only goes forward).\r\n");
   } else {
      clock_show();
   }
}

static void flash_cli_id(void) {
   // not while a record is being written; a busy flash reads ID FF FF FF,
   // and the driver would then refuse every write
   if (!rtc_flash_wait() || flash_busy()) {
      uart_send("  Busy: the flash is still at an erase or program.\r\n");
      return;
   }
   if (flash_init() != 0) {
      uart_send("  No flash answers.\r\n");
      return;
   }
   uart_send("  JEDEC ID 0x");
   uart_send_hex(flash_id(), 6);
   uart_send("\r\n");
}

// ---- the configuration in the flash (#4, config.h) ----

static const char *cfg_err(int r) {
   return r == CFG_E_NOFLASH ? "no flash answers"
        : r == CFG_E_BUSY    ? "the flash is busy"
        : r == CFG_E_ERASE   ? "an erase did not take (write-protected?)"
        : r == CFG_E_TIMEOUT ? "the flash did not finish an erase or program in time"
        : r == CFG_E_PROGRAM ? "a page did not read back as written (write-protected?)"
                             : "the configuration changed while it was written";
}

// " copy B, sequence 7, 940 bytes"
static void cfg_send_copy(int k, uint32_t seq, uint32_t len) {
   uart_send(k ? " copy B, sequence " : " copy A, sequence ");
   send_dec_s(seq, ", ");
   send_dec_s(len, " bytes");
}

// save: the running configuration to the flash (blocks the main loop,
// 0.5 s, 1.8 s at most, as clock set)
static void cmd_save(const char *) {
   cfg_saved_t s;
   // a valid copy this boot did not load (the flash was busy, a newer
   // format): asked first, it is the copy kept so far
   if (cfg_unloaded()) {
      char buf[UART_RXBUF_SIZE];
      ask("  A saved configuration exists that was not loaded (show config); overwrite? (y/n) [n]: ", buf);
      if (!is_yes(buf)) return;
   }
   int r = cfg_save(&net_config, &s);
   if (r != CFG_OK) {
      uart_send("Save failed: ");
      uart_send(cfg_err(r));
      uart_send(" (the previous copy stays).\r\n");
      return;
   }
   uart_send("Saved:");
   cfg_send_copy(s.copy, s.seq, s.len);
   uart_send(".\r\n");
   if (s.dropped) {
      uart_send("  Saved as drop routes (entry 0): ");
      send_dec_s((uint32_t)s.dropped, " hand-made encrypt route(s): no WireGuard peer (a "
                 "config cryptokeys entry is not saved).\r\n");
   }
}

// show config: where the running configuration came from, unsaved changes,
// and both copies as they are now
// why the defaults run (cfg_state()->source)
static const char *cfg_why(int source) {
   return source == CFG_SRC_EMPTY   ? "no saved configuration"
        : source == CFG_SRC_DAMAGED ? "both copies damaged"
        : source == CFG_SRC_NEWER   ? "saved by a newer firmware (its format not read)"
        : source == CFG_SRC_NOFLASH ? "no flash answers"
        : source == CFG_SRC_BUSY    ? "the flash was busy at boot"
                                    : "not read";
}

// the saved routes the boot skipped: to a gateway out of a port without an
// address (#96); out of order (#118); a line each
static void cfg_send_skipped(const cfg_state_t *s) {
   for (int r = 0; r < WG_ROUTES; r++) {
      bool bare = (s->unnumbered >> r) & 1, order = (s->misordered >> r) & 1;
      if (!bare && !order) continue;
      uart_send("  Route ");
      uart_send_dec((uint32_t)r);
      uart_send(bare ? " skipped: to a gateway out of a port without an IP address (no ARP)\r\n"
                     : " skipped: out of order, an earlier route holds it or has its prefix "
                       "(it never matched)\r\n");
   }
}

static void cmd_show_config(const char *) {
   const cfg_state_t *s = cfg_state();
   cfg_copy_t         c[2];
   uart_send("Configuration: ");
   if (s->source == CFG_SRC_FLASH) {
      uart_send("from the flash,");
      cfg_send_copy(s->copy, s->seq, s->len);
      if (s->net_bad) uart_send(" (its network not valid: the defaults)");
      if (s->skipped) {
         uart_send(", ");
         send_dec_s((uint32_t)s->skipped, " items not applied");
      }
   } else {
      uart_send("the defaults, ");
      uart_send(cfg_why(s->source));
   }
   uart_send(s->unsaved ? "\r\n  Unsaved changes: yes\r\n" : "\r\n  Unsaved changes: no\r\n");
   cfg_send_skipped(s);
   if (!rtc_flash_wait() || flash_busy() || flash_init() != 0) {
      uart_send("  Copies: not read (no flash, or busy).\r\n");
      return;
   }
   cfg_copies(c);
   for (int k = 0; k < 2; k++) {
      static const char *const st[] = {"empty", "valid", "damaged (header)", "damaged (payload)",
                                       "a newer format"};
      uart_send(k ? "  Copy B: " : "  Copy A: ");
      uart_send(st[c[k].state]);
      if (c[k].state != CFG_COPY_EMPTY && c[k].state != CFG_COPY_BADHDR) {
         uart_send(", sequence ");
         send_dec_s(c[k].seq, ", ");
         send_dec_s(c[k].len, " bytes");
      }
      uart_send("\r\n");
   }
}

// erase config: both copies; the running configuration stays until reboot
static void cmd_erase_config(const char *) {
   char buf[UART_RXBUF_SIZE];
   ask("  Erase the saved configuration, both copies? (y/n) [n]: ", buf);
   if (!is_yes(buf)) return;
   int r = cfg_erase();
   if (r != CFG_OK) {
      uart_send("Erase failed: ");
      uart_send(cfg_err(r));
      uart_send(".\r\n");
   } else {
      uart_send("Erased: no saved configuration; the running configuration stays until reboot.\r\n");
   }
}

void reboot() {
   if (cfg_state()->unsaved) uart_send("Unsaved configuration changes are lost (save first).\r\n");
   rtc_flash_wait();  // a restart of the CPU alone does not stop the flash
#ifdef VPROC
   // Co-simulation: no restart, park the VProc node
   while (1) VTick(10000, SOC_CPU_VPNODE);
#else
   asm volatile ("jr zero" ::: "memory");
#endif
}

// ---- the commands: each takes the rest of its line ----

static void cmd_test_aead(const char *)       { test_chacha20poly1305(); }
static void cmd_test_blake2s(const char *)    { test_blake2s(); }
static void cmd_test_curve25519(const char *) { test_curve25519(); }
static void cmd_test_rng(const char *)        { test_rng(); }
static void cmd_test_timer(const char *)      { test_timer(); }
static void cmd_show_network(const char *)    { show_network(&net_config); }
static void cmd_config_network(const char *)  { config_network(&net_config); }
static void cmd_show_routes(const char *)     { show_routes(); }
static void cmd_config_routes(const char *)   { config_routes(); }
static void cmd_show_nb(const char *)         { show_neighbors(); }
static void cmd_show_ck(const char *)         { show_cryptokeys(); }
static void cmd_config_ck(const char *)       { config_cryptokeys(); }
static void cmd_wg_key(const char *)          { wg_cli_key(); }
static void cmd_wg_peer_add(const char *)     { wg_cli_peer_add(); }
static void cmd_wg_initiate(const char *)     { wg_cli_initiate(); }
static void cmd_wg_keepalive(const char *)    { wg_cli_keepalive(); }
static void cmd_wg_show(const char *)         { wg_cli_show(); }
static void cmd_clock(const char *)           { clock_show(); }
static void cmd_flash_id(const char *)        { flash_cli_id(); }
static void cmd_reboot(const char *)          { reboot(); }

static void cmd_wg_peer_remove(const char *) {
   int n = wg_cli_entry();
   if (n <= 0) return;
   if (wg_peer_remove(n) != 0) {
      uart_send("  Not removed.\r\n");
      return;
   }
   cfg_changed(0);
   uart_send("  Removed.\r\n");
}

// the hardware's version and build options (csr.hw_version, csr.hw_cfg:
// 1.hw/top_pkg.sv), one line
static void show_version(void) {
   uart_send("Hardware v");
   uart_send_dec(CSR_GET(hw_version, CSR__HW_VERSION__MAJOR));
   uart_send_char('.');
   uart_send_dec(CSR_GET(hw_version, CSR__HW_VERSION__MIDDLE));
   uart_send_char('.');
   uart_send_dec(CSR_GET(hw_version, CSR__HW_VERSION__MINOR));
   uart_send(CSR_GET(hw_cfg, CSR__HW_CFG__STREAM_DECRYPT) ? ", streaming decrypt on\r\n"
                                                          : ", streaming decrypt off\r\n");
}

static void cmd_version(const char *) {
   show_version();
}

static void cmd_debug(const char *) {
   debug_enabled = !debug_enabled;
   uart_send("Debug mode ");
   uart_send(debug_enabled ? "enabled.\r\n" : "disabled.\r\n");
}

static void cmd_help(const char *);

// name: the command, then " <...>" or " [...]" for its arguments (in help)
static const struct {
   const char *name, *help;
   void      (*fn)(const char *arg);
} cli_cmds[] = {
   {"test chacha20poly1305", "Test ChaCha20-Poly1305 AEAD",                     cmd_test_aead},
   {"test blake2s",          "Test BLAKE2s hash function",                      cmd_test_blake2s},
   {"test curve25519",       "Test Curve25519 key exchange",                    cmd_test_curve25519},
   {"test rng",              "Test random number generator",                    cmd_test_rng},
   {"test timer",            "Test timer functionality",                        cmd_test_timer},
   {"show network",          "Show network configuration",                      cmd_show_network},
   {"config network",        "Configure network settings",                      cmd_config_network},
   {"show ports",            "Link speed, TX clock and TX drops of each port",  cmd_show_ports},
   {"show routes",           "Show routing table",                              cmd_show_routes},
   {"config routes",         "Configure routing table entry",                   cmd_config_routes},
   {"show neighbors",        "Show neighbor table (ARP cache)",                 cmd_show_nb},
   {"neighbor clear <ip>",   "Forget a neighbor (its next packet: an ARP)",     neighbor_clear},
   {"show drops",            "Frames the data plane dropped, by reason",        cmd_show_drops},
   {"clear drops",           "Count the drops from 0 again",                    cmd_clear_drops},
   {"show cryptokeys",       "Show cryptokey table",                            cmd_show_ck},
   {"config cryptokeys",     "Configure cryptokey table entry",                 cmd_config_ck},
   {"wg key",                "Set or make our WireGuard private key",           cmd_wg_key},
   {"wg peer add",           "Add a peer (public key, psk, endpoint)",          cmd_wg_peer_add},
   {"wg peer remove",        "Remove a peer and its table entry",               cmd_wg_peer_remove},
   {"wg initiate",           "Start a handshake with a peer",                   cmd_wg_initiate},
   {"wg keepalive",          "A peer's persistent keepalive (s, 0 = off)",      cmd_wg_keepalive},
   {"wg show",               "Show our key, the peers and counters",            cmd_wg_show},
   {"wg load [on|off|auto]", "Under load (cookie replies): forced, or auto",    wg_cli_load},
   {"clock",                 "Show the clock, its flash mark, boots",           cmd_clock},
   {"clock set <unix>",      "Set the clock (Unix seconds; only forward)",      clock_set},
   {"flash id",              "Read the configuration flash's JEDEC ID",         cmd_flash_id},
   {"save",                  "Save the configuration to the flash",             cmd_save},
   {"show config",           "Where the configuration came from, the copies",   cmd_show_config},
   {"erase config",          "Erase the saved configuration (both copies)",     cmd_erase_config},
   {"version",               "Hardware version and build options",              cmd_version},
   {"debug",                 "Toggle debug mode",                               cmd_debug},
   {"reboot",                "Reboot the system",                               cmd_reboot},
   {"help",                  "Show this help message",                          cmd_help},
};

static void cmd_help(const char *) {
   uart_send("Available commands:\r\n");
   for (const auto &c : cli_cmds) {
      uart_send("  ");
      uart_send(c.name);
      for (int s = 23 - (int)bare_strlen(c.name); s > 0; s--) uart_send_char(' ');
      uart_send("- ");
      uart_send(c.help);
      uart_send("\r\n");
   }
}

// line is command name: the rest of the line (its "\n", or for a command
// with arguments " ..." too), else NULL
static const char *cli_match(const char *line, const char *name) {
   for (; *name; name++, line++) {
      if (name[0] == ' ' && (name[1] == '<' || name[1] == '[')) {
         return (*line == ' ' || *line == '\n') ? line : NULL;
      }
      if (*name != *line) return NULL;
   }
   return *line == '\n' ? line : NULL;
}

// a line of the debug mode: "<< NET_PROTO_ARP: 60"
static void debug_packet(const char *dir, net_protocol_t protocol, uint32_t len) {
   static const char *const name[] = {"UNKNOWN", "ARP", "ICMP", "UDP"};
   if (!debug_enabled) return;
   uart_send(dir);
   uart_send(" NET_PROTO_");
   uart_send(name[protocol]);
   uart_send(": ");
   send_dec_s(len, "\r\n");
}

static const char PROMPT[] = "(wireguard-fpga)# ";

// The main loop's work but the console: the main loop runs it, and so does
// ask() while it waits (#102)
static void main_work(void) {
   static bool clock_told = false;  // the no-flash note, once
   static bool busy_told  = false;  // the busy-flash note (rtc.h), once
#if defined(VPROC) && defined(WG_E2E_HOOK)
   wg_e2e_hook();
#endif
   // the boot's flash work, a step at a time; then a new high-water mark
   // in the flash before the clock reaches it
   rtc_poll();
   // a note of the clock's: only at the idle prompt (not inside a line)
   if (!clock_told && !asking && uart_idle() && rtc_ready()) {
      const rtc_state_t *s = rtc_state();
      const char        *m = NULL;
      clock_told           = !s->busy;  // busy: told again once the mark is read
      if (s->busy) {
         if (!busy_told) m = "the flash stays busy; the mark not read, timestamps held, tried every 10 s";
      } else if (s->flash_id == 0) {
         m = "no flash, starts at 2026-01-01 (clock set)";
      } else if (!s->flash_ok) {  // #89
         m = "the flash did not take the boot record; after a reboot the timestamps may repeat";
      } else if (busy_told) {
         m = "boot record written";
      }
      if (m) {
         uart_send("\r\nClock: ");
         if (busy_told && !s->busy && s->flash_id) uart_send("the flash answers, mark read; ");
         uart_send(m);
         uart_send(s->busy || s->flash_id ? " (clock)\r\n" : "\r\n");  // the console shows its prompt again
      }
      busy_told = busy_told || s->busy;
   }
   // WireGuard timers (#80): every 200 ms, the peers' counters polled;
   // rekeys, retransmits, keepalives, keys rejected (a handshake
   // initiation: 2 X25519). From boot on: they run on rtc_mono, not on
   // the clock's flash work; only an initiation's timestamp waits for
   // that (rtc_ensure). The stack scrubbed after every poll: one may do
   // crypto (a keepalive, the RNG, an X25519) also when it sends nothing
   if (wg_session_timers()) stack_scrub();
   // the background's stuck-drain note (dpe_drain_told), once, not in a prompt
   if (dpe_note && !asking && uart_idle()) {
      uart_send(dpe_note == 1 ? "\r\nThe data plane does not drain: keys are removed all the same "
                                "(under pause); other table writes wait, tried every 5 s\r\n"
                              : "\r\nThe data plane drains again\r\n");
      dpe_note = 0;
   }
   // the neighbors' ages (#82), once a second: a few asked again, others
   // forgotten
   static uint32_t nbr_tick;
   if (cycles() - nbr_tick >= CPU_FREQ_HZ) {
      nbr_tick = cycles();
      for (int k = 0; k < NET_NBR_AGE_ASKS &&
                      net_nbr_age(&net_config, &net_arp_cache, &eth_packet_tx, net_ms());
           k++) {
         eth_send_packet(&eth_packet_tx);
         debug_packet(">>", NET_PROTO_ARP, eth_packet_tx.len);
      }
   }
   // Receive Ethernet packet for CPU FIFO
   if (eth_receive_packet(&eth_packet_rx)) {
      bool consumed = false;  // a WireGuard handshake: not forwarded below
      bool reply    = false;  // an ARP or ICMP answer in eth_packet_tx
      CSR_RMW(gpio, CSR__GPIO__LED2, 1);
      // Parse packet header
      net_protocol_t protocol = net_parse_packet_header(&eth_packet_rx);
      debug_packet("<<", protocol, eth_packet_rx.len);
      // decrypted (tid set, #97): an ICMP echo request to us, answered back
      // into the tunnel to the same peer; or a frame whose next hop has no
      // MAC yet: dropped, an ARP request for the next hop. Never answered in
      // the clear: the ARP, ICMP, Time Exceeded and WireGuard paths below
      // never see it (nor anything with a tid that is not bypass_all)
      if (eth_packet_rx.tid != 0 && !eth_packet_rx.bypass_all) {
         consumed = true;
         if (eth_packet_rx.bypass_stage) {  // decrypted (not the encryptor's)
            reply = net_tunnel_echo(&net_config, &eth_packet_rx, &eth_packet_tx);
            if (!reply) {
               reply = net_nbr_miss(&net_config, &net_arp_cache, &eth_packet_rx, &eth_packet_tx,
                                    net_ms()) == 2;
               if (reply) protocol = NET_PROTO_ARP;
            }
         }
      }
      if (!consumed) switch (protocol) {
         case NET_PROTO_UNKNOWN:
            break;
         case NET_PROTO_ARP:
            reply = net_process_arp(&net_config, &net_arp_cache, &eth_packet_rx, &eth_packet_tx,
                                    net_ms());
            break;
         case NET_PROTO_ICMP:
            reply = net_process_icmp(&net_config, &eth_packet_rx, &eth_packet_tx);
            break;
         case NET_PROTO_UDP:
            consumed = wg_udp_rx(&eth_packet_rx, debug_enabled);
            break;
      }
      // not for us, routed on with TTL 0 or 1 (#93): dropped; an ICMP Time
      // Exceeded goes back
      if (!consumed && !reply) {
         uint8_t te = net_ttl_exceeded(&net_config, &net_icmp_te, &eth_packet_rx, &eth_packet_tx,
                                       net_ms());
         consumed = te != 0;
         reply    = te == 2;
         if (reply) protocol = NET_PROTO_ICMP;
      }
      // not for us, routed out of a port: the data plane had no MAC for
      // its next hop (#82). Dropped; an ARP request for it goes out
      if (!consumed && !reply) {
         uint8_t miss = net_nbr_miss(&net_config, &net_arp_cache, &eth_packet_rx,
                                     &eth_packet_tx, net_ms());
         consumed = miss != 0;
         reply    = miss == 2;
         if (reply) protocol = NET_PROTO_ARP;
      }
      if (reply) {
         eth_send_packet(&eth_packet_tx);
         debug_packet(">>", protocol, eth_packet_tx.len);
      }

      // the rest ends here: the data plane routes (#82), the CPU does not
      // bridge ports
      (void)consumed;
      stack_scrub();
   } else {
      CSR_RMW(gpio, CSR__GPIO__LED2, 0);
   }
}

int main(void) {
   char uart_rx_data[UART_RXBUF_SIZE];
   uint8_t uart_rx_len;

   // Check hardware ID
   if (CSR_GET(hw_id, CSR__HW_ID__VENDOR) != 0xCCBA ||
       CSR_GET(hw_id, CSR__HW_ID__PRODUCT) != 0xCACA) {
      uart_send("\r\nHardware ID mismatch! Halting...\r\n");
#ifdef VPROC
      while (1) VTick(10000, SOC_CPU_VPNODE);
#else
      asm volatile ("ebreak");
#endif
   }

   // Boot sequence: the network first, the text after. The clock's flash
   // work runs from the main loop (rtc_poll); whatever needs the time
   // before then finishes it first (rtc.h)
   rtc_boot();
   ck_reset();  // first: the data plane must not run on old sessions (#86)
   wg_session_init();
   // the saved configuration (#4): our key pair, the peers, the routes, the
   // network (else the defaults: no key, no peers, the routes as they are)
   cfg_boot(&net_config);
   init_network(&net_config);
   for (int k = 0; !nbr_reset(); k++) {
      if (k == 2) {
         uart_send("Neighbors: the DPE did not drain; old entries may stay (show neighbors)\r\n");
         break;
      }
   }
   CSR_RMW(gpio, CSR__GPIO__LED1, 1);  // booted: LED1 on (the benches wait for it)
   garp_ports(0xF);    // each port's address and MAC, to its neighbors

   // a simulation bench (csr.hw_cfg.sim) skips the banner
   const bool sim = CSR_GET(hw_cfg, CSR__HW_CFG__SIM) != 0;
   if (!sim) {
      uart_send("\r\n==========================================\r\n");
      uart_send("              WireGuard FPGA\r\n");
      uart_send("    Copyright \u00A9 2024-2026 Chili.CHIPS\r\n");
      uart_send("==========================================\r\n");
   }
   show_version();  // also in a simulation bench
   {
      const cfg_state_t *c = cfg_state();
      if (c->source == CFG_SRC_FLASH) {
         uart_send("Configuration: from the flash,");
         cfg_send_copy(c->copy, c->seq, c->len);
         uart_send(c->net_bad || c->skipped ? " (not all of it applied: show config)\r\n" : "\r\n");
         cfg_send_skipped(c);
         if (c->nodrain) uart_send("Configuration: the data plane did not drain; routes written under pause all the same\r\n");
      } else if (c->source == CFG_SRC_EMPTY) {
         uart_send("No saved configuration: defaults (show config, save)\r\n");
      } else {
         uart_send("Configuration not loaded, ");
         uart_send(cfg_why(c->source));
         uart_send(": defaults (show config)\r\n");
      }
   }
   show_network(&net_config);

   // CLI prompt
   if (!sim) uart_send("\r\nType 'help' to display commands.\r\n");
   uart_prompt(PROMPT);

   stack_scrub();  // the boot's key bytes (the saved configuration, cfg_boot)
   while (1) {
      main_work();

      // Receive and process CLI command
      uart_rx_len = uart_recv(uart_rx_data);
      if (uart_rx_len) {
         const char *arg = NULL;
         unsigned    k;
         for (k = 0; k < sizeof(cli_cmds) / sizeof(cli_cmds[0]); k++) {
            arg = cli_match(uart_rx_data, cli_cmds[k].name);
            if (arg) break;
         }
         if (arg) {
            cli_cmds[k].fn(arg);
         } else if (uart_rx_len > 1) {
            uart_send("Unknown command\r\n");
         }
         stack_scrub();
         uart_prompt(PROMPT);
      }
   }

   return 0;
}

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
