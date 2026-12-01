// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// Host test of 2.sw/app/flash.c: the SPI flash driver over csr.flash,
// against a model of the controller (flash_spi.sv: one byte per tx write,
// four per tx4 write, busy for a while, chip select from ctrl) and of an N25Q128 (03, 05, 06,
// 02, 20, 9F; while busy it takes only 05). The case it is for: a CPU reset
// (CLI reboot, the button, an IMEM reload) does not reset csr.flash, so the
// new firmware may find chip select on in the middle of a command, e.g. a
// page program after 02 FF E1. Each case runs in a child process: flash.c
// starts fresh, as after a reset. csr.cycle is a counter, 8 cycles (100 ns
// at 80 MHz) a CSR access; delay_us adds its time
//==========================================================================

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#include "flash.h"
#include "timer.h"
#include "csr_regs.h"

static int *counts;  // checks, fails: shared with the child processes
static void check(const char *what, int ok) {
    counts[0]++;
    if (!ok) {
        counts[1]++;
        printf("FAIL %s\n", what);
    }
}

// ---- csr.cycle and the delays ---------------------------------------------------
static uint32_t now;  // cycles
uint32_t        cycles(void) {
    now += 8;
    return now;
}
void delay_us(uint32_t us) { now += us * CYCLES_PER_US; }
void delay_ms(uint32_t ms) { delay_us(ms * 1000u); }

// ---- the flash ----------------------------------------------------------------
static uint8_t *mem;            // FLASH_SIZE bytes
static uint8_t  cmd[FLASH_PAGE + 8];
static uint32_t n;              // bytes of the command so far
static int      wel, wip;       // write enabled; status reads it stays busy
static int      progs, erases;  // done
static uint32_t prog_addr, prog_n;
static uint8_t  prog_data[FLASH_PAGE];
static int      last_cmd = -1;  // the last command ended (its first byte)
static uint32_t last_n;

static uint32_t addr24(void) { return ((uint32_t)cmd[1] << 16) | ((uint32_t)cmd[2] << 8) | cmd[3]; }

// a byte while selected: the byte it answers
static uint8_t spi(uint8_t b) {
    static const uint8_t id[3] = {0x20, 0xBA, 0x18};
    uint32_t             i     = n;
    if (n < sizeof(cmd)) cmd[n] = b;
    n++;
    if (i == 0) return 0xFF;
    if (cmd[0] == 0x05) {
        uint8_t sr = (uint8_t)((wip ? 1 : 0) | (wel ? 2 : 0));
        if (wip) wip--;
        return sr;
    }
    if (wip) return 0xFF;  // busy: nothing but the status read
    if (cmd[0] == 0x9F) return i <= 3 ? id[i - 1] : 0x00;
    if (cmd[0] == 0x03 && i >= 4) return mem[(addr24() + i - 4) % FLASH_SIZE];
    return 0xFF;
}

// chip select off: the command ends, and runs (program, erase, write enable)
static void cmd_end(void) {
    if (n == 0) return;
    last_cmd = cmd[0];
    last_n   = n;
    if (wip && cmd[0] != 0x05) {
        n = 0;
        return;
    }
    if (cmd[0] == 0x06 && n == 1) wel = 1;
    if (cmd[0] == 0x02 && n >= 5 && wel) {
        uint32_t a = addr24(), k = n - 4 > FLASH_PAGE ? FLASH_PAGE : n - 4;
        for (uint32_t j = 0; j < k; j++) {  // wraps in the page
            mem[(a & ~(FLASH_PAGE - 1u)) | ((a + j) & (FLASH_PAGE - 1u))] &= cmd[4 + j];
        }
        progs++;
        prog_addr = a;
        prog_n    = k;
        memcpy(prog_data, &cmd[4], k);
        wel = 0;
        wip = 3;
    }
    if (cmd[0] == 0x20 && n == 4 && wel) {
        memset(&mem[addr24() & ~(FLASH_SECTOR - 1u)], 0xFF, FLASH_SECTOR);
        erases++;
        wel = 0;
        wip = 5;
    }
    n = 0;
}

// ---- the controller (flash_spi.sv) ------------------------------------------------
fake_csr_t      fake_csr;
static int      ready = 1;
static int      cs;         // chip select at the pin
static int      xfer_left;  // status reads the byte in flight stays busy
static uint8_t  rx;         // the byte it read
static uint32_t rx4;        // the four a tx4 read, the first in 7:0
static int      words;      // tx4 transfers
static int      mid_byte;   // chip select changed, or a byte written, while one was in flight
static uint32_t t_off;      // when chip select went off
static uint32_t first_off = ~0u;  // the first command's time deselected before it (cycles)
static int      starts;           // commands started

static void set_cs(int on, uint32_t t) {
    if (on && !cs) {
        starts++;
        if (starts == 1) first_off = t - t_off;
        n = 0;
    }
    if (!on && cs) {
        cmd_end();
        t_off = t;
    }
    cs = on;
}

#define SENT 0xDEADBEEFu  // tx and ctrl before a write
static uint32_t *pend;    // the access before (at pend_t): committed at the next one
static uint32_t  pend_t;
static void      commit(void) {
    uint32_t *p = pend;
    pend        = NULL;
    if (p == &fake_csr.flash.tx && *p != SENT) {
        if (xfer_left) mid_byte++;
        rx        = cs ? spi((uint8_t)*p) : 0xFF;
        xfer_left = 2;
    }
    if (p == &fake_csr.flash.tx4 && *p != SENT) {
        if (xfer_left) mid_byte++;
        rx4 = 0;
        for (int k = 0; k < 4; k++) rx4 |= (uint32_t)(cs ? spi((uint8_t)(*p >> (8 * k))) : 0xFF) << (8 * k);
        rx        = (uint8_t)(rx4 >> 24);
        xfer_left = 4;
        words++;
    }
    if (p == &fake_csr.flash.ctrl && *p != SENT) {
        if (xfer_left) mid_byte++;
        set_cs((*p & CSR__FLASH__CTRL__CS_bm) && ready, pend_t);
    }
}
uint32_t *fake_access(uint32_t *p) {
    commit();
    now += 8;
    if (p == &fake_csr.flash.rx4) {
        *p = rx4;
    } else if (p == &fake_csr.flash.status) {
        *p = (ready ? CSR__FLASH__STATUS__READY_bm : 0) | (xfer_left ? CSR__FLASH__STATUS__BUSY_bm : 0) | rx;
        if (xfer_left) xfer_left--;
    } else {
        *p = SENT;
    }
    pend   = p;
    pend_t = now;
    return p;
}

// the state the old firmware left: chip select on, these bytes of a
// command sent (write enable before it), maybe one still in flight
static void left_at(const uint8_t *b, uint32_t k, int in_flight) {
    cs = 1;
    n  = 0;
    for (uint32_t i = 0; i < k; i++) spi(b[i]);
    wel       = 1;
    xfer_left = in_flight;
    t_off     = 0;
}

// ---- the cases ----------------------------------------------------------------------
// 1. a clean start: the ID, a program read back, an erase read back
static void c_clean(void) {
    uint8_t w[32], r[32];
    for (int i = 0; i < 32; i++) w[i] = (uint8_t)(0x40 + i);
    check("clean: idle, the ID", flash_busy() == 0 && flash_init() == 0 && flash_id() == 0x20BA18u);
    check("clean: a program", flash_program(0xFFE000u, w, 32) == 0 && progs == 1);
    int w0 = words;
    flash_read(0xFFE000u, r, 32);
    check("clean: read back, 4 bytes a transfer (tx4)", memcmp(r, w, 32) == 0 && words == w0 + 8);
    memset(r, 0, sizeof(r));
    flash_read(0xFFE001u, r, 7);  // not a multiple of 4: one tx4, three bytes
    check("clean: 7 bytes from an odd address, in order", memcmp(r, w + 1, 7) == 0 && r[7] == 0 &&
                                                            words == w0 + 9);
    check("clean: an erase", flash_erase_sector(0xFFE000u) == 0 && erases == 1);
    flash_read(0xFFE000u, r, 32);
    check("clean: read back erased", r[0] == 0xFF && r[31] == 0xFF);
    commit();
    check("clean: no chip select change, no byte, in a byte's transfer", mid_byte == 0);
}

// 2. reset after 02 FF E1 (the address unfinished): the first status read
// is a command of its own, nothing programmed; deselected 1 us before it
static void c_addr(int init_first) {
    static const uint8_t b[3] = {0x02, 0xFF, 0xE1};
    left_at(b, 3, 0);
    int r = init_first ? flash_init() : flash_busy();
    commit();
    check(init_first ? "02 FF E1, then flash_init: the ID read" : "02 FF E1, then flash_busy: idle",
          init_first ? (r == 0 && flash_id() == 0x20BA18u) : r == 0);
    check("02 FF E1: nothing programmed", progs == 0 && mem[0xFFE105] == 0xFF && mem[0xFFE100] == 0xFF);
    check("02 FF E1: the first command a new one",
          last_cmd == (init_first ? 0x9F : 0x05) && last_n == (init_first ? 4u : 2u));
    check("02 FF E1: deselected >= 1 us first (tSHSL 50 ns)", first_off >= CYCLES_PER_US && first_off != ~0u);
}
static void c_addr_busy(void) { c_addr(0); }
static void c_addr_init(void) { c_addr(1); }

// 3. reset in a program's data (02 FF E0 20, then 57 47): what the old
// firmware sent lands, as after a power cut; none of ours
static void c_data(void) {
    static const uint8_t b[6] = {0x02, 0xFF, 0xE0, 0x20, 0x57, 0x47};
    left_at(b, 6, 0);
    int r = flash_busy();
    commit();
    check("in the data: only the old bytes programmed, then busy", r == 1 && progs == 1 &&
          prog_addr == 0xFFE020u && prog_n == 2 && prog_data[0] == 0x57 && prog_data[1] == 0x47);
}

// 4. reset with a byte still in flight: chip select waits for its end
static void c_flight(void) {
    static const uint8_t b[3] = {0x02, 0xFF, 0xE1};
    left_at(b, 3, 3);
    flash_busy();
    commit();
    check("a byte in flight: chip select not cut in it", mid_byte == 0 && progs == 0);
}

// 5. reset after 02 FF E1, then flash_read or flash_poll first (no flash_busy,
// flash_init): the same guard, in sel; nothing programmed, the data read
static void c_first(int poll) {
    static const uint8_t b[3] = {0x02, 0xFF, 0xE1};
    uint8_t              r[4];
    memcpy(&mem[0x001000], "WGTS", 4);
    left_at(b, 3, 0);
    int p = 0;
    if (poll) {
        p = flash_poll();
    } else {
        flash_read(0x001000u, r, 4);
    }
    commit();
    check(poll ? "02 FF E1, then flash_poll: idle" : "02 FF E1, then flash_read: the data",
          poll ? p == 0 : memcmp(r, "WGTS", 4) == 0);
    check("02 FF E1, read or poll first: nothing programmed", progs == 0 && mem[0xFFE100] == 0xFF);
    check("02 FF E1, read or poll first: the first command a new one",
          last_cmd == (poll ? 0x05 : 0x03) && last_n == (poll ? 2u : 8u));
    check("02 FF E1, read or poll first: deselected >= 1 us first",
          first_off >= CYCLES_PER_US && first_off != ~0u);
}
static void c_read_first(void) { c_first(0); }
static void c_poll_first(void) { c_first(1); }

static void run(void (*f)(void)) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        mem = malloc(FLASH_SIZE);
        memset(mem, 0xFF, FLASH_SIZE);
        f();
        free(mem);
        fflush(stdout);
        _exit(0);
    }
    int s = 0;
    waitpid(pid, &s, 0);
    if (!WIFEXITED(s) || WEXITSTATUS(s) != 0) check("a case crashed", 0);
}

int main(void) {
    counts = mmap(NULL, 2 * sizeof(int), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    run(c_clean);
    run(c_addr_busy);
    run(c_addr_init);
    run(c_data);
    run(c_flight);
    run(c_read_first);
    run(c_poll_first);
    printf("%s %d checks (%d failed)\n", counts[1] ? "FAIL" : "PASS", counts[0], counts[1]);
    return counts[1] ? 1 : 0;
}

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
