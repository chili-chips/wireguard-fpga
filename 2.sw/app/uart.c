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
//   UART library
//==========================================================================

#include "uart.h"
#include "timer.h"

//--------------------------------------------------------------------------
// The console's line editor (#102). uart_recv() never waits: each call
// reads what the RX FIFO holds (at most its depth, csr.hw_cfg), echoes it,
// and returns a line once its end arrives; the main loop's work runs between
// the calls, also while a line is half typed or an ask() waits (uart_ask).
// A line ends with CR, LF or CR LF (one end); BS or DEL takes back a
// character; past UART_RXBUF_SIZE - 2 characters the rest are dropped.
// Other control bytes and ESC sequences (arrow and function keys) are
// dropped, not echoed. A lost byte (csr.uart.rx.oflow): the line dropped,
// "input lost", then all input dropped until none came for UART_QUIET_BYTES
// byte times (the rest of a paste, also one sent in chunks), then the prompt
// again. Another's output (a debug line, a note): the prompt and the line
// again below it. The line is wiped once handed over or dropped, and what
// was sent (a key read back, a key's hex words in a prompt) once its line
// ended or the prompt was answered: no key stays in DMEM
//--------------------------------------------------------------------------

// The prompt's line, kept to show it again. The longest now: 60 characters
// (config routes' "Peer index"); a longer line is shown again cut here
#define UART_PROMPT_MAX  96
#if UART_PROMPT_MAX > 255
#error "UART_PROMPT_MAX: at most 255 (an uint8_t length)"
#endif
// After a loss: quiet this long ends it. About 100 ms at 115200 (104 ms), past
// a terminal's per-line paste delay and USB-serial buffering; in byte times,
// so a bench's fast UART scales it (1.3 ms at UART_TICK_CLKS 0)
#define UART_QUIET_BYTES 1200

static uint32_t tx_count;                  // bytes sent
static char     tx_last;                   // the last one
static char     tx_line[UART_PROMPT_MAX];  // sent since the last line end, not the echo
static uint8_t  tx_line_len;

enum { ESC_NONE, ESC_START, ESC_CSI, ESC_SS3 };  // con.esc: in an ESC sequence

static struct {
   char     prompt[UART_PROMPT_MAX];  // the prompt's whole line (uart_prompt)
   uint8_t  prompt_len;
   char     buf[UART_RXBUF_SIZE];     // the line so far
   uint8_t  len;                      // its characters
   uint8_t  cr;                       // the last byte ended a line with CR: an LF next is its pair
   uint8_t  esc;                      // in an ESC sequence: dropped up to its end
   uint8_t  lost;                     // a byte lost: input dropped until quiet
   uint32_t quiet;                    // cycles() at the last byte dropped
   uint32_t tx_seen;                  // tx_count after our own output
} con;

// one byte to the TX FIFO, counted; the echo goes only here
static void tx_byte(char c) {
   // wait for HW "not busy", then send the byte/character. Co-simulation runs
   // this same code; its UART runs faster (top's UART_TICK_CLKS parameter)
   while (CSR_GET(uart.tx, CSR__UART__TX__BUSY));
   CSR_SET(uart.tx, CSR__UART__TX__DATA, c);
   tx_count++;
   tx_last = c;
}

/**********************************************************************
 * Function:    uart_send_char()
 *
 * Description: Sends a single characters to UART HW Controller
 *
 * Returns:     None
 **********************************************************************/
void uart_send_char(char c) {
   tx_byte(c);
   if (c == '\r' || c == '\n') {
      bare_wipe(tx_line, tx_line_len);  // it may hold a key read back
      tx_line_len = 0;
   } else if (tx_line_len < UART_PROMPT_MAX) {
      tx_line[tx_line_len++] = c;
   }
}

/**********************************************************************
 * Function:    uart_send_hex()
 *
 * Description: Converts decimal to a string of ASCII HEX characters
 *              and sends them to UART
 *
 * Returns:     None
 **********************************************************************/
void uart_send_hex(unsigned int val, int digits) {
   for (int i = (4*digits) - 4; i >= 0; i -= 4)
      uart_send_char("0123456789ABCDEF"[(val >> i) % 16]);
}

/**********************************************************************
 * Function:    uart_send_hex_bytes()
 *
 * Description: Converts a byte array into ASCII hexadecimal
 *              representation and sends it over UART.
 *              Each byte is transmitted as two HEX characters
 *
 * Returns:     None
 **********************************************************************/
void uart_send_hex_bytes(const uint8_t *data, int len) {
   const char hex[] = "0123456789ABCDEF";
   for (int i = 0; i < len; i++)
   {
      uint8_t b = data[i];
      uart_send_char(hex[b >> 4]);    // high nibble
      uart_send_char(hex[b & 0xF]);   // low nibble
   }
}

/**********************************************************************
 * Function:    uart_send_dec()
 *
 * Description: Converts decimal value to a string of
 *              ASCII characters and sends them to UART
 *
 * Returns:     None
 **********************************************************************/
void uart_send_dec(uint32_t val) {
   if (val == 0) {
      uart_send_char('0');
      return;
   }

   uint32_t divisor = 1;

   while (divisor <= val / 10) {
      divisor *= 10;
   }

   while (divisor > 0) {
      uint32_t digit = val / divisor;
      uart_send_char(digit + '0');
      val -= digit * divisor;
      divisor /= 10;
   }
}

/**********************************************************************
 * Function:    uart_send()
 *
 * Description: Sends a string of characters to UART
 *
 * Returns:     None
 **********************************************************************/
void uart_send(const char *s) {
   while (*s) uart_send_char(*(s++));
}

/**********************************************************************
 * Function:    uart_send_ip()
 *
 * Description: Sends IP address (xxx.xxx.xxx.xxx) to UART
 *
 * Returns:     None
 **********************************************************************/
void uart_send_ip(const uint8_t *ip) {
   uart_send_dec(ip[0]);
   uart_send_char('.');
   uart_send_dec(ip[1]);
   uart_send_char('.');
   uart_send_dec(ip[2]);
   uart_send_char('.');
   uart_send_dec(ip[3]);
}

/**********************************************************************
 * Function:    uart_send_ip()
 *
 * Description: Sends MAC address (xx:xx:xx:xx:xx:xx) to UART
 *
 * Returns:     None
 **********************************************************************/
void uart_send_mac(const uint8_t *mac) {
   uart_send_hex(mac[0], 2);
   uart_send_char(':');
   uart_send_hex(mac[1], 2);
   uart_send_char(':');
   uart_send_hex(mac[2], 2);
   uart_send_char(':');
   uart_send_hex(mac[3], 2);
   uart_send_char(':');
   uart_send_hex(mac[4], 2);
   uart_send_char(':');
   uart_send_hex(mac[5], 2);
}

/**********************************************************************
 * Function:    uart_prompt()
 *
 * Description: Sends the prompt the next line follows; its whole line
 *              (with what was sent before it on that line, e.g. a
 *              field's name) is shown again after "input lost" or
 *              another's output
 *
 * Returns:     None
 **********************************************************************/
void uart_prompt(const char *p) {
   uart_send(p);
   for (con.prompt_len = 0; con.prompt_len < tx_line_len; con.prompt_len++) {
      con.prompt[con.prompt_len] = tx_line[con.prompt_len];
   }
   con.tx_seen = tx_count;
}

// no line in progress and no loss being dropped
uint8_t uart_idle(void) { return con.len == 0 && !con.lost; }

// the prompt's line again, on a line of its own
static void con_show_prompt(void) {
   if (tx_last != '\n') uart_send("\r\n");
   for (uint8_t k = 0; k < con.prompt_len; k++) uart_send_char(con.prompt[k]);
}

// the RX FIFO's bytes (csr.hw_cfg.uart_rx_awidth, top UART_RX_AWIDTH)
static uint32_t rx_depth(void) {
   static uint32_t depth;
   if (depth == 0) depth = 1u << CSR_GET(hw_cfg, CSR__HW_CFG__UART_RX_AWIDTH);
   return depth;
}

// UART_QUIET_BYTES byte times in clocks: a byte is 10 bits of 8.68 ticks, a
// tick csr.hw_cfg.uart_tick_clks + 1 clocks (1 us in hardware; a bench's
// fast UART: fewer)
static uint32_t quiet_clks(void) {
   return (CSR_GET(hw_cfg, CSR__HW_CFG__UART_TICK_CLKS) + 1u) * 87u * UART_QUIET_BYTES;
}

// one byte of the line: its length with its '\n' when it ends it, else 0
static uint8_t con_byte(char c) {
   uint8_t u  = (uint8_t)c;
   uint8_t cr = con.cr;
   // control bytes but ESC, BS, CR, LF (also UART_SOP, the start of a UART
   // bus session, uart.sv): not console input, dropped unseen
   if (u < 0x20 && c != UART_ESC && c != '\b' && c != '\r' && c != '\n') return 0;
   con.cr = 0;
   if (con.esc != ESC_NONE && u >= 0x20) {  // an ESC sequence's byte: dropped
      if (con.esc == ESC_START && (c == '[' || c == 'O')) {
         con.esc = (c == '[') ? ESC_CSI : ESC_SS3;  // ESC [ ... final, ESC O x
      } else if (con.esc != ESC_CSI || u >= 0x40) {
         con.esc = ESC_NONE;  // its last byte
      }
      return 0;
   }
   con.esc = ESC_NONE;  // a control byte ends a sequence and counts as itself
   if (c == UART_ESC) {
      con.esc = ESC_START;
      return 0;
   }
   if (c == '\n' && cr) return 0;  // the LF of a CR LF
   if (c == '\r' || c == '\n') {
      uart_send("\r\n");
      con.cr = (c == '\r');
      con.buf[con.len++] = '\n';
      con.buf[con.len] = '\0';
      uint8_t n = con.len;
      con.len = 0;
      return n;
   }
   if (c == '\b' || c == UART_DEL) {
      if (con.len > 0) {
         con.len--;
         tx_byte('\b');
         tx_byte(' ');
         tx_byte('\b');
      }
   } else if (con.len < UART_RXBUF_SIZE - 2) {  // room for '\n' and '\0'
      con.buf[con.len++] = c;
      tx_byte(c);
   }
   return 0;
}

// a byte lost: the line dropped and wiped, "input lost"; then the input
// dropped until quiet (uart_recv)
static void con_lost(void) {
   bare_wipe(con.buf, sizeof(con.buf));
   con.len   = 0;
   con.cr    = 0;
   con.esc   = ESC_NONE;
   con.lost  = 1;
   con.quiet = cycles();
   uart_send("\r\ninput lost\r\n");
}

/**********************************************************************
 * Function:    uart_recv()
 *
 * Description: Reads what the RX FIFO holds, without waiting, echoing
 *              it (the line editor above); a line ended: it in s,
 *              its '\n' kept, then NULL (UART_RXBUF_SIZE bytes)
 *
 * Returns:     the line's length with its '\n', or 0: no line yet
 **********************************************************************/
uint8_t uart_recv(char *s) {
   uint32_t depth = rx_depth();
   uint8_t  n     = 0;
   if (con.lost) {  // after a loss: dropped until none came for a while
      for (uint32_t k = 0; k < depth && (CSR_REG32(uart.rx) & UART_RX_VALID); k++) {
         con.quiet = cycles();
      }
      if (cycles() - con.quiet >= quiet_clks()) {
         con.lost = 0;
         con_show_prompt();
      }
      con.tx_seen = tx_count;
      return 0;
   }
   if (tx_count != con.tx_seen) {  // another's output: the prompt and the line again
      con_show_prompt();
      for (uint8_t k = 0; k < con.len; k++) tx_byte(con.buf[k]);
   }
   for (uint32_t k = 0; k < depth && n == 0; k++) {
      // one read: valid, oflow and the byte together (it pops the byte and
      // clears oflow, uart.sv)
      uint32_t rx = CSR_REG32(uart.rx);
      if (rx & UART_RX_OFLOW) {
         con_lost();
         break;
      }
      if (!(rx & UART_RX_VALID)) break;
      n = con_byte((char)(rx & UART_RX_DATA));
   }
   if (n > 0) {
      for (uint8_t k = 0; k <= n; k++) s[k] = con.buf[k];  // with its NULL
      bare_wipe(con.buf, sizeof(con.buf));
      bare_wipe(con.prompt, sizeof(con.prompt));  // answered: it may show a key's words
      con.prompt_len = 0;
   }
   con.tx_seen = tx_count;
   return n;
}

/**********************************************************************
 * Function:    uart_ask()
 *
 * Description: A prompt, then its answer line in s (as uart_recv);
 *              work(), the caller's main-loop work, runs while it waits
 *
 * Returns:     the line's length with its '\n'
 **********************************************************************/
uint8_t uart_ask(const char *prompt, char *s, void (*work)(void)) {
   uint8_t n;
   uart_prompt(prompt);
   while ((n = uart_recv(s)) == 0) {
      if (work) work();
   }
   return n;
}

#ifdef UART_TEST
/**********************************************************************
 * Function:    uart_test()
 *
 * Description: Simple test of UART input/output, with gaming mindset.
 *              The objectives are to:
 *               - test the RTL implementation of all relevant logic
 *               - illustrate the handshake between SW and HW
 *               - provide a foundation for development of "production"
 *                 code for UART resource
 *
 * Returns:     None
 **********************************************************************/
void uart_test(void) {
   const char *rx_expd = "Mi smo FPGA raja\n";  // uart_recv() keeps the <LF>
   char        rx_data[UART_RXBUF_SIZE];
   char       *rx_data_ptr;
   int         result;

   uart_send((char*)"\r\n\nSelam eduSOC Hackers!\r\n");
   uart_send((char*)"Try guessing 3 times what I'm thinking, then press <ENTER>.\r\n");

   for (int i=3; i>0; i--) {
      //take input from UART and store it into allocated buffer
      rx_data_ptr = &rx_data[0];
      while(!uart_recv(rx_data_ptr));

      uart_send((char*)"\r\n\n\tYou entered: ");
      uart_send(rx_data_ptr);

      // check received data
      if (bare_strcmp(rx_expd, rx_data_ptr) == 0) {
          //CSR -> gpo.fld.led_off = 0b10; // turn on first LED
          uart_send((char*)"\r\n\t| You hit it! :-)\r\n");
          break;

      // mismatch
      } else {
          //CSR -> gpo.fld.led_off = 0b11; // turn off all LEDs
          uart_send((char*)"\r\n\t| Sorry, you missed it.");

          if (i>1) {
            uart_send((char*)"\r\n\t| ...Try again. Credit left: ");
            uart_send_hex(i-1, 1);
            uart_send((char*)"\r\n\n\n");
          }
      }
   }

   uart_send((char*)"\r\nDONE!\r\n");
}
#endif // UART_TEST


#ifdef RISCV_TEST
/**********************************************************************
 * Function:    uart_tests_info(int cmd)
 *
 * Description: Sends RISC-V test info to UART
 *
 * Returns:     None
 **********************************************************************/
void uart_tests_info(int cmd) {

   char *tests_list[] = {
    "OK!\r\n\r\n",
    "ERROR!\r\n\r\n",
    "add", "addi", "and", "andi", "auipc",
    "beq", "bge", "bgeu", "blt", "bltu", "bne", "jal", "jalr",
    "lb", "lbu", "lh", "lhu", "lui", "lw",
    "ma_data", "or", "ori",
    "sb", "sh", "simple",
    "sll", "slli", "slt", "slti", "sltiu", "sltu",
    "sra", "srai", "srl", "srli",
    "sub", "sw",
    "xor", "xori",
    "breakpoint", "csr",
    "illegal", "lh-misaligned",
    "lw-misaligned", "ma_addr",
    "ma_fetch", "mcsr",
    "sbreak", "scall",
    "sh-misaligned", "shamt",
    "sw-misaligned", "zicntr"};

   // UART signalizes test start and result
   if (cmd == 0 || cmd == 1) {
      uart_send(tests_list[cmd]);
   }
   else {
      char message [32];

      char *prefix = "Testing: ";
      char *mes_ptr = message;
      char *tst_ptr = tests_list[cmd];

      while (*prefix)
      {
         *mes_ptr++ = *prefix++;
      }

      while (*tst_ptr)
      {
         *mes_ptr++ = *tst_ptr++;
      }

      *mes_ptr++ =  '\r';
      *mes_ptr++ =  '\n';
      *mes_ptr++ =  '\0';

      uart_send(message);
   }
}
#endif // RISCV_TESTS

//==========================================================================
// End-of-File
//==========================================================================

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
