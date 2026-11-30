// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// The configuration flash (#30): N25Q128 on the AX7201's core board,
// 16 MiB, x1 SPI through csr.flash (1.hw/ip.infra/flash_spi.sv), 3-byte
// addresses, so the first 16 MiB of a larger part too. The bitstream sits
// at 0; see 2.sw/README.md for the sectors the firmware keeps for itself.
//==========================================================================

#ifndef FLASH_H
#define FLASH_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>

#define FLASH_SIZE   0x1000000u  // 16 MiB
#define FLASH_SECTOR 4096u       // the smallest erase
#define FLASH_PAGE   256u        // the most one program takes

// Wait for the controller (its start-up clocks), read the JEDEC ID: 0, or
// -1 when no flash answers (ID 00 00 00 or FF FF FF). A busy flash also
// reads FF FF FF: flash_busy first
int      flash_init(void);
uint32_t flash_id(void);  // the JEDEC ID flash_init read, e.g. 0x20BA18

void flash_read(uint32_t addr, uint8_t *buf, uint32_t n);
// Erase the 4 KiB sector addr is in / program n bytes (one page at most,
// not across a page boundary; bits only go 1 -> 0). 0, or -1 on a timeout
// or a bad argument
int  flash_erase_sector(uint32_t addr);
int  flash_program(uint32_t addr, const uint8_t *buf, uint32_t n);
// The same, not waiting: start it (0, or -1 on a bad argument), then poll
// until done. flash_poll: 1 still busy, 0 done, -1 timed out. Nothing else
// may use the flash meanwhile (it answers only the status read)
int  flash_erase_start(uint32_t addr);
int  flash_program_start(uint32_t addr, const uint8_t *buf, uint32_t n);
int  flash_poll(void);
// One status read, after the controller's start-up clocks: 1 while an erase
// or program runs (WIP), else 0. No timeout: also for one started before a
// reboot. Status 0xFF is no answer (MISO high, no flash), not busy: a flash
// that reads 0xFF has every block protected, so no erase or program of ours
// runs to keep it busy. flash_poll reads the status the same way
int  flash_busy(void);

#ifdef __cplusplus
}
#endif

#endif  // FLASH_H

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
