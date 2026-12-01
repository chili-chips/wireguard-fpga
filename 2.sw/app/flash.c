// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// Configuration flash driver (flash.h): the SPI commands over csr.flash,
// one byte per transfer. 03 READ, 06 WRITE ENABLE, 05 READ STATUS,
// 02 PAGE PROGRAM, 20 4 KiB ERASE, 9F READ ID: common to the N25Q128 and
// the W25Q parts.
//==========================================================================

#include "flash.h"
#include "timer.h"
#include "csr_regs.h"

#define CMD_READ   0x03
#define CMD_WREN   0x06
#define CMD_RDSR   0x05
#define CMD_PP     0x02
#define CMD_SE4K   0x20
#define CMD_RDID   0x9F
#define SR_WIP     0x01

#define READY_MS   10    // the start-up clocks take 2 us
#define PROG_MS    10    // page program: 5 ms at most
#define ERASE_MS   2000  // 4 KiB erase: 0.8 s at most

static uint32_t id;

static uint8_t xfer(uint8_t b) {
    CSR_REG32(flash.tx) = b;
    uint32_t s;
    do {
        s = CSR_REG32(flash.status);
    } while (s & CSR__FLASH__STATUS__BUSY_bm);
    return (uint8_t)RDL_FIELD(s, CSR__FLASH__STATUS__DATA);
}

// four bytes back to back (csr.flash.tx4, #4): w's 7:0 first; the four read,
// the first in 7:0. SCK runs on between them: a read streams at the SPI
// clock, one CPU access per four bytes, not per byte
static uint32_t xfer4(uint32_t w) {
    CSR_REG32(flash.tx4) = w;
    while (CSR_REG32(flash.status) & CSR__FLASH__STATUS__BUSY_bm) {
    }
    return CSR_REG32(flash.rx4);
}

static int fresh;  // deselected since this firmware started

// chip select: every command starts here. The first time after a reset,
// chip select off first: a CPU reset (CLI reboot, the button, an IMEM
// reload) leaves csr.flash as it was (sys_rst_n), maybe in the middle of a
// command (02 FF E1 ...), and our first byte would go on with it (address,
// data). Its last byte done, deselected for 1 us (tSHSL: 50 ns): a program
// cut there writes only the old firmware's data, as a power cut would, and
// the next command starts anew, whichever call comes first
static void sel(int on) {
    if (on && !fresh) {
        while (CSR_REG32(flash.status) & CSR__FLASH__STATUS__BUSY_bm) {
        }
        CSR_REG32(flash.ctrl) = 0;
        delay_us(1);
        fresh = 1;
    }
    CSR_REG32(flash.ctrl) = on ? CSR__FLASH__CTRL__CS_bm : 0;
}

static void cmd_addr(uint8_t cmd, uint32_t addr) {
    xfer(cmd);
    xfer((uint8_t)(addr >> 16));
    xfer((uint8_t)(addr >> 8));
    xfer((uint8_t)addr);
}

static void wren(void) {
    sel(1);
    xfer(CMD_WREN);
    sel(0);
}

static uint32_t busy_t0, busy_cycles;  // the erase or program flash_poll waits for

// the controller ready (its start-up clocks): 1, or 0 after READY_MS
static int ctrl_ready(void) {
    uint32_t t0 = cycles();
    while (!(CSR_REG32(flash.status) & CSR__FLASH__STATUS__READY_bm)) {
        if (cycles() - t0 > READY_MS * CYCLES_PER_MS) return 0;
    }
    return 1;
}

// one status read: WIP set; 0xFF is no answer, not busy (flash.h)
static int wip(void) {
    sel(1);
    xfer(CMD_RDSR);
    uint8_t sr = xfer(0);
    sel(0);
    return (sr & SR_WIP) && sr != 0xFF;
}

int flash_busy(void) { return ctrl_ready() && wip(); }

int flash_poll(void) {
    if (!wip()) return 0;
    return (cycles() - busy_t0 > busy_cycles) ? -1 : 1;
}

static void busy_for(uint32_t ms) {
    busy_t0     = cycles();
    busy_cycles = ms * CYCLES_PER_MS;
}

static int wait_idle(void) {
    int r;
    do {
        r = flash_poll();
    } while (r == 1);
    return r;
}

int flash_init(void) {
    id = 0;
    if (!ctrl_ready()) return -1;
    sel(1);
    xfer(CMD_RDID);
    for (int i = 0; i < 3; i++) id = (id << 8) | xfer(0);
    sel(0);
    if (id == 0 || id == 0xFFFFFFu) {
        id = 0;
        return -1;
    }
    return 0;
}

uint32_t flash_id(void) { return id; }

void flash_read(uint32_t addr, uint8_t *buf, uint32_t n) {
    sel(1);
    cmd_addr(CMD_READ, addr);
    uint32_t i = 0;
    for (; i + 4 <= n; i += 4) {  // four at a time, the rest a byte at a time
        uint32_t w = xfer4(0);
        buf[i]     = (uint8_t)w;
        buf[i + 1] = (uint8_t)(w >> 8);
        buf[i + 2] = (uint8_t)(w >> 16);
        buf[i + 3] = (uint8_t)(w >> 24);
    }
    for (; i < n; i++) buf[i] = xfer(0);
    sel(0);
}

int flash_erase_start(uint32_t addr) {
    if (!id || addr >= FLASH_SIZE) return -1;
    wren();
    sel(1);
    cmd_addr(CMD_SE4K, addr);
    sel(0);
    busy_for(ERASE_MS);
    return 0;
}

int flash_program_start(uint32_t addr, const uint8_t *buf, uint32_t n) {
    if (!id || n == 0 || n > FLASH_PAGE || addr >= FLASH_SIZE) return -1;
    if ((addr % FLASH_PAGE) + n > FLASH_PAGE) return -1;  // it would wrap in the page
    wren();
    sel(1);
    cmd_addr(CMD_PP, addr);
    for (uint32_t i = 0; i < n; i++) xfer(buf[i]);
    sel(0);
    busy_for(PROG_MS);
    return 0;
}

int flash_erase_sector(uint32_t addr) {
    return (flash_erase_start(addr) == 0) ? wait_idle() : -1;
}

int flash_program(uint32_t addr, const uint8_t *buf, uint32_t n) {
    return (flash_program_start(addr, buf, n) == 0) ? wait_idle() : -1;
}

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
