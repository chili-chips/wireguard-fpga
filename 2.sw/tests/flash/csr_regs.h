// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// Host stand-in for 3.build/csr_build/csr_regs.h, csr.flash only. Every
// access goes through fake_access() (flash_host.c), which first commits the
// access before it: a write of tx (a byte sent) or ctrl (chip select) to
// the flash model, as the controller (1.hw/ip.infra/flash_spi.sv) would
//==========================================================================

#ifndef CSR_REGS_H
#define CSR_REGS_H
#include <stdint.h>

typedef struct {
    uint32_t ctrl, tx, status, tx4, rx4;
} fake_flash_t;
typedef struct {
    fake_flash_t flash;
} fake_csr_t;
extern fake_csr_t fake_csr;
uint32_t         *fake_access(uint32_t *p);

#define CSR_REG32(member)            (*fake_access(&fake_csr.member))
#define RDL_FIELD(v, F)              (((v) & F##_bm) >> F##_bp)
#define CSR__FLASH__CTRL__CS_bm      0x1u
#define CSR__FLASH__STATUS__READY_bm 0x80000000u
#define CSR__FLASH__STATUS__BUSY_bm  0x40000000u
#define CSR__FLASH__STATUS__DATA_bm  0xFFu
#define CSR__FLASH__STATUS__DATA_bp  0

#endif

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
