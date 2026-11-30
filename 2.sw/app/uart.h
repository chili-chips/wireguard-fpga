// SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba
//
// SPDX-License-Identifier: BSD-3-Clause

#ifndef UART_H
#define UART_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include "csr_regs.h"
#include "string_bare.h"

#define UART_RXBUF_SIZE 48  // a line: a base64 key (44 characters), its LF and NULL
#define UART_RX_VALID   0x80000000
#define UART_RX_OFLOW   0x40000000
#define UART_RX_DATA    0x000000FF
#define UART_SOP        0x12
#define UART_DEL        0x7F
#define UART_ESC        0x1B

void    uart_send_char      (char c);
void    uart_send_hex       (unsigned int val, int digits);
void    uart_send_hex_bytes (const uint8_t *data, int len);
void    uart_send_dec       (uint32_t val);
void    uart_send           (const char *s);
void    uart_send_ip        (const uint8_t *ip);
void    uart_send_mac       (const uint8_t *mac);
void    uart_prompt         (const char *p);
uint8_t uart_idle           (void);
uint8_t uart_recv           (char *s);
uint8_t uart_ask            (const char *prompt, char *s, void (*work)(void));

#ifdef UART_TEST
void    uart_test       (void);
#endif

#ifdef RISCV_TEST
void    uart_tests_info (int cmd);
#endif

#ifdef __cplusplus
}
#endif

#endif // UART_H

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
