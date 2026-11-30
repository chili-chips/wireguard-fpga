// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// Host stand-in for 3.build/csr_build/csr_regs.h: uart.c's csr.uart.rx and
// csr.uart.tx and csr.hw_cfg, faked by console_host.c (the RX FIFO as
// uart.sv has it)
//==========================================================================

#ifndef CSR_REGS_H
#define CSR_REGS_H
#include <stdint.h>

uint32_t fake_rx_read(void);  // csr.uart.rx: valid, oflow, the byte; pops it, clears oflow
void     fake_tx(char c);     // csr.uart.tx.data
uint32_t fake_get(int f);     // csr.hw_cfg's fields; csr.uart.tx.busy: never

#define CSR__UART__TX__BUSY         0
#define CSR__UART__TX__DATA         1
#define CSR__HW_CFG__UART_RX_AWIDTH 2
#define CSR__HW_CFG__UART_TICK_CLKS 3

#define CSR_REG32(member)        fake_rx_read()  // uart.c reads only csr.uart.rx
#define CSR_GET(member, f)       fake_get(f)
#define CSR_SET(member, f, v)    fake_tx((char)(v))

#endif

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
