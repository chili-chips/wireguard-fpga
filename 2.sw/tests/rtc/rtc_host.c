// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// Host test of 2.sw/app/rtc.c: the clock's high-water mark in the flash.
// The flash is an in-memory NOR array (erase sets 0xFF, program only clears
// bits), busy for a set number of status polls and then ignoring every
// command but the status read, with a torn, a failing, a stuck, a
// late-landing, an ignored (write-protected) and a garbage-leaving erase or
// program, a bad status read and a torn erase (power lost), on request;
// while busy it reads ID FF FF FF and slots FF. csr.rtc is plain variables
// (csr_regs.h here), advanced tick_ns per status read when a test needs
// time to pass. A "reboot" is rtc_boot() again, then rtc_poll() until the
// clock runs: it forgets everything but the flash; a cold one finds the
// flash done, a warm one (warm) still busy. The binary search
// for the newest record is checked against the full scan it replaced
// (ref_scan), on random flash states, also with an older firmware's holes.
//==========================================================================

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "rtc.h"
#include "flash.h"
#include "csr_regs.h"

static int fails, checks;
static void check(const char *what, int ok) {
    checks++;
    if (!ok) {
        fails++;
        printf("FAIL %s\n", what);
    }
}

// ---- the flash ---------------------------------------------------------------
static uint8_t  mem[2][FLASH_SECTOR];  // sectors A and B: all rtc.c uses
static int      present  = 1;
static int      torn     = 0;  // the next program writes only half
static int      prog_err = 0;  // the next program times out, writing nothing
static int      prog_bad = 0;  // every program refused (an error), writing nothing
static int      stuck_erase = 0;  // every erase busy past the driver's timeout, erasing nothing
static int      stuck_prog  = 0;  // every program the same, writing nothing
static int      late_land = 0;  // the next program times out, then lands late_n polls later
static int      late_n    = 0;  // polls a timed-out erase or program stays busy after it
static int      glitch    = 0;  // the next status read after a timeout says done (a bad read)
static int      wp        = 0;  // write-protected: every erase and program ignored, no error
static int      garbage   = 0;  // every program leaves garbage: neither erased nor the record
static int      busy_n    = 0;  // status polls an erase or program stays busy (stuck: to the timeout)
// the operation in flight: busy (WIP) for op_left more status reads, timed
// out by the driver after op_tmo of them; its effect lands when it is done
static int      op_left, op_age, op_tmo, op_kind, timed_out;  // op_kind: 0 none, 1 erase, 2 program
static uint32_t op_addr, op_n;
static uint8_t  op_buf[FLASH_PAGE];
static int      erases, progs, reads, inits, busy_use, polls, late_reads;
static int      boot_r0, scan_reads;  // reads in a boot before its first erase or program
static void     scan_end(void) {
    if (scan_reads < 0) scan_reads = reads - boot_r0;
}
static uint8_t *at(uint32_t a) {
    if (a >= RTC_FLASH_A && a < RTC_FLASH_A + FLASH_SECTOR) return &mem[0][a - RTC_FLASH_A];
    if (a >= RTC_FLASH_B && a < RTC_FLASH_B + FLASH_SECTOR) return &mem[1][a - RTC_FLASH_B];
    printf("FAIL access outside the record sectors: 0x%06x\n", a);
    fails++;
    return NULL;
}
static void land(void) {
    if (op_kind == 1) memset(at(op_addr), 0xFF, FLASH_SECTOR);
    for (uint32_t i = 0; op_kind == 2 && i < op_n; i++) *at(op_addr + i) &= op_buf[i];
    op_kind = 0;
}
// busy: the flash ignores every command but the status read
static int busy_cmd(void) {
    if (op_left == 0) return 0;
    busy_use++;
    op_age = 0;  // the driver's timeout from this start; the old one finishes within it
    op_tmo = 1 << 30;
    return 1;
}
// an erase or program: lands (else nothing written), stuck (busy past the timeout)
static void op_start(int kind, uint32_t a, const uint8_t *buf, uint32_t n, int lands, int stuck) {
    op_kind = lands ? kind : 0;
    op_addr = a;
    op_n    = n;
    if (buf) memcpy(op_buf, buf, n);
    op_age  = 0;
    op_tmo  = stuck ? busy_n : 1 << 30;
    op_left = stuck ? busy_n + 1 + late_n : busy_n;
    if (op_left == 0) land();
}
// time per status read (ns): 0, the clock stands still
static uint32_t tick_ns;
static void     tick(void) {
    if (!tick_ns) return;
    uint64_t s = ((uint64_t)fake_csr.rtc.sec_hi << 32) | fake_csr.rtc.sec_lo;
    uint64_t n = (uint64_t)fake_csr.rtc.nsec + tick_ns;
    s += n / 1000000000u;
    fake_csr.rtc.nsec   = (uint32_t)(n % 1000000000u);
    fake_csr.rtc.sec_lo = (uint32_t)s;
    fake_csr.rtc.sec_hi = (uint32_t)(s >> 32);
}
// busy, the ID reads FF FF FF: flash.c's "no flash"
static uint32_t id;
int             flash_init(void) {
    inits++;
    id = 0;
    if (op_left) {
        busy_use++;
        return -1;
    }
    if (present) id = 0x20BA18u;
    return present ? 0 : -1;
}
uint32_t flash_id(void) { return id; }
// the driver's flash_busy: one status read, no timeout
int flash_busy(void) {
    polls++;
    tick();
    if (op_left == 0) {
        timed_out = 0;
        return 0;
    }
    if (glitch && timed_out) {
        glitch = 0;
        return 0;
    }
    if (--op_left == 0) land();
    return 1;
}
// power lost during an erase: the first half of the sector erased, the
// rest with bits set at random (neither erased nor the old records)
static void power_cut(void) {
    if (op_left && op_kind == 1) {
        uint8_t *p = at(op_addr);
        for (uint32_t i = 0; i < FLASH_SECTOR; i++) {
            p[i] |= (i < FLASH_SECTOR / 2) ? 0xFF : (uint8_t)(1u << (rand() % 8));
        }
    }
    op_left   = 0;
    op_kind   = 0;
    timed_out = 0;
}
void     flash_read(uint32_t a, uint8_t *buf, uint32_t n) {
    reads++;
    if (op_left) {  // the flash answers only the status read
        busy_use++;
        memset(buf, 0xFF, n);
        return;
    }
    if (timed_out) late_reads++;  // after a timeout, before a status read said done
    for (uint32_t i = 0; i < n; i++) buf[i] = *at(a + i);
}
int flash_erase_start(uint32_t a) {
    erases++;
    scan_end();
    if (busy_cmd()) return 0;
    op_start(1, a, NULL, 0, !stuck_erase && !wp, stuck_erase);
    return 0;
}
int flash_program_start(uint32_t a, const uint8_t *buf, uint32_t n) {
    uint8_t b[FLASH_PAGE];
    progs++;
    scan_end();
    if (prog_bad) return -1;
    if (busy_cmd()) return 0;
    memcpy(b, buf, n);
    if (garbage) b[9] ^= 0x5A;
    if (torn) {  // power lost halfway
        torn = 0;
        n /= 2;
    }
    int stuck = stuck_prog || prog_err || late_land;
    op_start(2, a, b, n, !wp && !stuck_prog && !prog_err, stuck);
    prog_err  = 0;
    late_land = 0;
    return 0;
}
// the driver's flash_poll: 1 busy, -1 busy past its timeout, 0 done
int flash_poll(void) {
    polls++;
    tick();
    if (op_left == 0) {
        timed_out = 0;
        return 0;
    }
    if (glitch && timed_out) {
        glitch = 0;
        return 0;
    }
    int r = (++op_age > op_tmo) ? -1 : 1;
    if (--op_left == 0) land();
    if (r < 0) timed_out = 1;
    return r;
}
// a cold reboot: the flash long done
static void flash_reboot(void) {
    if (op_left && op_kind) land();
    op_left   = 0;
    timed_out = 0;
}

// ---- noise.c's wg_tai64n: the seconds it was given ------------------------------
static uint64_t ts_sec;
static uint32_t ts_nsec;
void wg_tai64n(uint8_t out[12], uint64_t sec, uint32_t nsec) {
    memset(out, 0, 12);
    ts_sec  = sec;
    ts_nsec = nsec;
}

// ---- csr.rtc ---------------------------------------------------------------------
fake_csr_t fake_csr;
// a scripted sequence of reads: {nsec, latched seconds}, else the clock as set
static struct { uint32_t ns; uint64_t sec; } script[8];
static int script_n, script_i;
static void clock_at(uint64_t sec);
uint32_t fake_nsec_read(void) {
    if (fake_csr.rtc.ctrl & CSR__RTC__CTRL__LOAD_bm) {  // a load takes effect at once
        clock_at(((uint64_t)fake_csr.rtc.set_sec_hi << 32) | fake_csr.rtc.set_sec_lo);
    }
    if (script_i < script_n) {
        fake_csr.rtc.sec_lo = (uint32_t)script[script_i].sec;
        fake_csr.rtc.sec_hi = (uint32_t)(script[script_i].sec >> 32);
        return script[script_i++].ns;
    }
    return fake_csr.rtc.nsec;
}
static void clock_at(uint64_t sec) {
    fake_csr.rtc.sec_lo = (uint32_t)sec;
    fake_csr.rtc.sec_hi = (uint32_t)(sec >> 32);
    fake_csr.rtc.nsec   = 0;
}
// the hardware's load: the clock takes the set_* registers
static uint64_t loaded(void) {
    uint64_t s = ((uint64_t)fake_csr.rtc.set_sec_hi << 32) | fake_csr.rtc.set_sec_lo;
    if (fake_csr.rtc.ctrl & CSR__RTC__CTRL__LOAD_bm) clock_at(s);
    fake_csr.rtc.ctrl = 0;
    return s;
}

// ---- records, as rtc.c writes them ------------------------------------------------
static uint32_t get32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void put32(uint8_t *p, uint32_t v) {
    for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i));
}
static uint32_t fnv1a(const uint8_t *p, uint32_t n) {
    uint32_t h = 2166136261u;
    for (uint32_t i = 0; i < n; i++) h = (h ^ p[i]) * 16777619u;
    return h;
}
// ver 1: rtc.c's own; 0: an older firmware's (it left holes)
static void make_rec(int s, int slot, uint32_t seq, uint64_t mark, uint32_t ver) {
    uint8_t *r = &mem[s][slot * 32];
    memset(r, 0, 32);
    put32(r, 0x53544757u);
    put32(r + 4, seq);
    put32(r + 8, 1);
    put32(r + 12, ver);
    put32(r + 16, (uint32_t)mark);
    put32(r + 20, (uint32_t)(mark >> 32));
    put32(r + 28, fnv1a(r, 28));
}
static int rec_valid(int s, int slot) {
    const uint8_t *r = &mem[s][slot * 32];
    return get32(r) == 0x53544757u && get32(r + 28) == fnv1a(r, 28);
}
static uint64_t rec_mark(int s, int slot) {
    const uint8_t *r = &mem[s][slot * 32];
    return ((uint64_t)get32(r + 20) << 32) | get32(r + 16);
}
static uint32_t rec_seq(int s, int slot) { return get32(&mem[s][slot * 32 + 4]); }
static int slot_erased(int s, int slot) {
    for (int i = 0; i < 32; i++)
        if (mem[s][slot * 32 + i] != 0xFF) return 0;
    return 1;
}

// the scan rtc.c had before the binary search: every slot of both sectors
// read; the valid record with the highest seq, and the slots up to the last
// one not erased in its sector
typedef struct {
    int      found, sector;
    uint32_t seq, slot;
    uint64_t mark;
} ref_t;
static ref_t ref_scan(void) {
    ref_t r = {0, 1, 0, 128, 0};
    for (int s = 0; s < 2; s++) {
        uint32_t used = 0;
        int      best = 0;
        for (int i = 0; i < 128; i++) {
            if (!slot_erased(s, i)) used = (uint32_t)i + 1;
            if (rec_valid(s, i) && (!r.found || (int32_t)(get32(&mem[s][i * 32 + 4]) - r.seq) > 0)) {
                r.found = 1;
                best    = 1;
                r.seq   = get32(&mem[s][i * 32 + 4]);
                r.mark  = rec_mark(s, i);
            }
        }
        if (best) {
            r.sector = s;
            r.slot   = used;
        }
    }
    return r;
}

// a boot: rtc_boot (no flash access, no clock), then rtc_poll until the
// clock runs; steps: the polls it took, early: the clock loaded before,
// boot_reads: the scan's reads (before the first erase or program)
static int steps, early, boot_reads, warm;  // warm: the flash not done (a CPU restart)
static uint64_t boot(void) {
    int r0 = reads, p0 = progs, e0 = erases, i0 = inits;
    boot_r0    = reads;
    scan_reads = -1;
    if (!warm) flash_reboot();
    warm = 0;
    fake_csr.rtc.ctrl = 0;
    rtc_boot();
    early = (reads != r0 || progs != p0 || erases != e0 || inits != i0 || rtc_ready());
    for (steps = 0; !rtc_ready() && steps < 100000; steps++) {
        if (fake_csr.rtc.ctrl) early = 1;
        rtc_poll();
    }
    scan_end();
    boot_reads = scan_reads;
    return loaded();
}

// a new mark from the main loop: rtc_poll until its write is done (the
// first call starts it); mark_polls: the calls, mark_flash: the most
// status reads in one call (1: none waits for the flash); step_reads: the
// most flash reads in one call, over the whole run (an erase's read-back)
static const rtc_state_t *st;
static int mark_polls, mark_flash, step_reads;
static void mark(void) {
    mark_flash = 0;
    for (mark_polls = 0; (mark_polls == 0 || st->writing) && mark_polls < 100000; mark_polls++) {
        int p0 = polls, r0 = reads;
        rtc_poll();
        if (polls - p0 > mark_flash) mark_flash = polls - p0;
        if (reads - r0 > step_reads) step_reads = reads - r0;
    }
}

// a boot, checked against ref_scan (last_ref): the newest record, its slot
static ref_t last_ref;
static int   boot_like_ref(void) {
    ref_t r  = ref_scan();
    last_ref = r;
    uint64_t t  = boot();
    int      es = r.found ? r.sector : 1, eslot = (int)r.slot;
    if (eslot >= 128) {
        es    = 1 - es;
        eslot = 0;
    }
    uint64_t start = r.found ? r.mark : RTC_EPOCH_DEFAULT;
    return t == start && st->seq == (r.found ? r.seq + 1 : 1) && rec_valid(es, eslot) &&
           rec_mark(es, eslot) == start + RTC_AHEAD_S;
}

// A with 127 records (marks about 1.8e9, the newest), B full of older ones;
// a cold boot puts its record in A slot 127, so the next mark switches to
// B. The stored mark
static uint64_t full_a(void) {
    memset(mem, 0xFF, sizeof(mem));
    for (int i = 0; i < 128; i++) make_rec(1, i, 4000u + (uint32_t)i, 1790000000ull + (uint32_t)i, 1);
    for (int i = 0; i < 127; i++) make_rec(0, i, 5000u + (uint32_t)i, 1800000000ull + (uint32_t)i, 1);
    boot();
    return st->stored;
}

int main(void) {
    memset(mem, 0xFF, sizeof(mem));

    // 1. first boot, an empty flash: A erased, the first record there
    uint64_t t = boot();
    st         = rtc_state();
    check("first boot: the default epoch", t == RTC_EPOCH_DEFAULT);
    check("first boot: one erase, of A", erases == 1 && rec_valid(0, 0) && slot_erased(1, 0));
    check("first boot: seq 1, boot 1, the mark an hour ahead",
          st->seq == 1 && st->boots == 1 && st->mark == RTC_EPOCH_DEFAULT + RTC_AHEAD_S && st->flash_ok);
    check("first boot: no flash access in rtc_boot, the clock after the record", !early);
    check("first boot: version 1", get32(&mem[0][12]) == 1);

    // 2. a reboot starts at the mark, its record in the next slot
    uint64_t m = st->mark;
    t = boot();
    check("reboot: starts at the mark", t == m);
    check("reboot: boot 2, slot 1", st->boots == 2 && rec_valid(0, 1) && rec_mark(0, 1) == m + RTC_AHEAD_S);

    // 3. an hour of uptime per record, until both sectors have filled once
    //    (records 1 to 128 in A, 129 to 256 in B, 257 on in A again)
    int ok = 1, a_kept = 1;
    for (int n = 3; n <= 300; n++) {
        clock_at(st->mark - RTC_GUARD_S);  // just inside the guard
        mark();
        if (st->seq != (uint32_t)n || !st->flash_ok) ok = 0;
        // when B takes its first record, A still holds all 128 of its own
        if (n == 129) {
            for (int i = 0; i < 128; i++) a_kept &= rec_valid(0, i);
            a_kept &= rec_valid(1, 0);
        }
    }
    check("300 records written", ok);
    check("A kept until B had its first record", a_kept);
    check("erases: A, B, A again", erases == 3);
    check("record 300 in A slot 43", rec_valid(0, 43) && slot_erased(0, 44) && rec_valid(1, 127));
    check("C: an erase's read-back, 8 slots per rtc_poll: no call reads more (128 in one before)",
          step_reads == 8);
    m = st->mark;
    uint32_t boots = st->boots;
    t = boot();
    check("reboot after 300: the newest mark, the next slot",
          t == m && st->boots == boots + 1 && rec_valid(0, 44));
    check("reboot after 300: at most 24 flash reads (256 before the binary search)",
          boot_reads <= 24);

    // 4. a torn record (power lost while programming): skipped at boot
    m = st->mark;
    torn = 1;
    clock_at(st->mark - RTC_GUARD_S);
    mark();
    check("torn record: refused", !st->flash_ok && !rec_valid(0, 45) && !slot_erased(0, 45));
    t = boot();
    check("torn record: boot from the one before, the slot after it", t == m && rec_valid(0, 46));

    // 5. a program that fails: reported, the boot after uses the last good one
    m      = st->mark;
    int p5 = progs;
    prog_err = 1;
    clock_at(st->mark - RTC_GUARD_S);
    mark();
    check("failed program: refused, the mark kept", !st->flash_ok && slot_erased(0, 47) && st->mark == m &&
          st->stored == m);
    check("failed program: timed out, nothing read back", late_reads == 0);
    clock_at(st->mark - RTC_GUARD_S + 1);
    rtc_poll();
    check("failed program: not tried again before RTC_RETRY_S", progs == p5 + 1);
    clock_at(st->mark - RTC_GUARD_S + RTC_RETRY_S);
    mark();
    check("failed program: its slot, still erased, takes the next record (no hole)",
          st->flash_ok && rec_valid(0, 47) && slot_erased(0, 48));
    m = st->mark;
    prog_err = 1;
    clock_at(st->mark - RTC_GUARD_S);
    mark();
    t = boot();
    check("failed program: boot from the last good mark, into the failed slot",
          t == m && rec_valid(0, 48));

    // 6. the seq wraps: 0 and 1 in B are newer than 0xFFFFFFFE, 0xFFFFFFFF in A
    memset(mem, 0xFF, sizeof(mem));
    make_rec(0, 0, 0xFFFFFFFEu, 1000, 1);
    make_rec(0, 1, 0xFFFFFFFFu, 2000, 1);
    make_rec(1, 0, 0u, 3000, 1);
    make_rec(1, 1, 1u, 4000, 1);
    t = boot();
    check("seq wrap: the newest is seq 1", t == 4000 && st->seq == 2 && rec_valid(1, 2));

    // 7. no flash: the default epoch on every boot, no flash access
    present   = 0;
    int p0    = progs, e0 = erases;
    t         = boot();
    check("no flash: the default epoch", t == RTC_EPOCH_DEFAULT && !st->flash_ok && st->flash_id == 0);
    check("no flash: no program, no erase", progs == p0 && erases == e0);
    check("no flash: the status idle, the ID none: no wait, one step", steps == 1);
    present = 1;

    // 8. setting the time: only forward, the mark written first
    boot();
    clock_at(5000);
    check("set back: refused", rtc_set_time(4999) == -1);
    check("set forward", rtc_set_time(1800000000ull) == 0 && st->mark == 1800000000ull + RTC_AHEAD_S &&
          loaded() == 1800000000ull);

    // 9. a torn read: another reader's nsec read between ours and the seconds
    //    latched them past the carry; the second read shows it, the third agrees
    uint64_t sec;
    uint32_t ns;
    script[0].ns = 999999990u, script[0].sec = 7;  // torn: 7.999999990 for 6.999999990
    script[1].ns = 5u, script[1].sec = 7;
    script[2].ns = 10u, script[2].sec = 7;
    script_n = 3, script_i = 0;
    rtc_get(&sec, &ns);
    check("torn read: not taken", sec == 7 && ns == 5);
    script_n = 0;

    // 10. the boot's flash work in the background, the flash busy for a while
    //     (polled from rtc_poll): an empty flash, so the erase, then the program
    memset(mem, 0xFF, sizeof(mem));
    busy_n   = 5;
    busy_use = 0;
    e0       = erases;
    t        = boot();
    check("background, empty flash: erase and program polled, the clock after both",
          t == RTC_EPOCH_DEFAULT && erases == e0 + 1 && rec_valid(0, 0) && !early && steps >= 12);
    check("background: no flash access while it is busy", busy_use == 0);
    m = st->mark;
    t = boot();
    check("background reboot: the program polled, then the clock at the mark",
          t == m && rec_valid(0, 1) && !early && steps >= 6 && steps < 12);

    // 11. the time needed before the background is done: the reader finishes
    //     it first (rtc_ensure), and gets the clock at the mark
    uint8_t ts[12];
    m = st->mark;
    fake_csr.rtc.ctrl = 0;
    rtc_boot();
    ok = !rtc_ready() && fake_csr.rtc.ctrl == 0;
    rtc_poll();  // the scan; the program started, busy
    ok = ok && !rtc_ready() && fake_csr.rtc.ctrl == 0;
    rtc_now_tai64n(ts);
    check("a timestamp before the background is done: waits for it, then the mark",
          ok && rtc_ready() && rec_valid(0, 2) && ts_sec == m && loaded() == m);
    m = st->mark;
    rtc_boot();
    clock_at(5);  // the clock as the hardware left it: not read
    int r11 = reads;
    rtc_mono_ms();
    ok = !rtc_ready() && reads == r11;
    rtc_ensure();
    check("rtc_mono before the background is done: no flash work (it needs no mark)",
          ok && rtc_ready() && loaded() == m);
    m = st->mark;
    rtc_boot();
    check("rtc_set_time before the background is done: forward of the mark only",
          rtc_set_time(m) == -1 && rtc_ready() && loaded() == m);
    m      = st->mark;
    boots  = st->boots;
    rtc_boot();
    check("rtc_state before the background is done: the boot counted",
          rtc_state()->boots == boots + 1 && rtc_ready() && loaded() == m);
    m = st->mark;
    rtc_boot();
    rtc_get(&sec, &ns);
    check("rtc_get before the background is done: the mark", rtc_ready() && loaded() == m);

    // 14. the main loop's marks never wait for the flash: the write started,
    //     then one status read per rtc_poll, the stored mark moving only when
    //     it is done; meanwhile a clock past it holds the timestamps
    busy_use = 0;
    uint64_t old = st->stored;
    clock_at(st->mark - RTC_GUARD_S);
    rtc_poll();
    ok = st->writing && st->stored == old && st->flash_ok;
    rtc_now_tai64n(ts);  // one more status read
    ok = ok && st->writing && !st->held && ts_sec == old - RTC_GUARD_S;
    mark();
    check("mark in the background: started, then polled, the stored mark when done",
          ok && !st->writing && st->flash_ok && st->stored == st->mark && st->stored != old &&
          busy_use == 0);
    check("mark in the background: one status read per call, about busy_n calls",
          mark_flash == 1 && mark_polls >= 4 && mark_polls <= 6);
    old = st->stored;
    clock_at(old + 5);  // the clock past the mark while its write is in flight
    rtc_poll();
    rtc_now_tai64n(ts);
    ok = st->writing && st->held && ts_sec == old - 1;
    mark();
    rtc_now_tai64n(ts);
    check("a clock past the mark while its write is in flight: held until written, then the clock",
          ok && !st->writing && !st->held && st->stored == old + 5 + RTC_AHEAD_S && ts_sec == old + 5);

    // 15. a stuck flash (busy until the driver's timeout): each rtc_poll one
    //     status read; failed, the mark kept, nothing read back, the slot kept
    //     (erased), tried again after RTC_RETRY_S; the flash back: written there.
    //     15b: the old program lands after all: the next write skips its slot
    old = st->stored;
    uint32_t seq15 = st->seq;
    int      nx    = 0;  // the next free slot in A
    while (!slot_erased(0, nx)) nx++;
    stuck_prog = 1;
    p0         = progs;
    clock_at(old - RTC_GUARD_S);
    mark();
    check("stuck program: polled to the timeout, one status read a call",
          mark_flash == 1 && mark_polls > busy_n && progs == p0 + 1);
    check("stuck program: failed, the mark and stored kept, nothing read back",
          !st->flash_ok && st->mark == old && st->stored == old && late_reads == 0);
    clock_at(old - RTC_GUARD_S + RTC_RETRY_S - 1);
    rtc_poll();
    check("stuck program: not tried again before RTC_RETRY_S", progs == p0 + 1 && !st->writing);
    clock_at(old - RTC_GUARD_S + RTC_RETRY_S);
    mark();
    check("stuck program: tried again after RTC_RETRY_S", progs == p0 + 2 && !st->flash_ok);
    stuck_prog = 0;
    clock_at(old - RTC_GUARD_S + 2 * RTC_RETRY_S);
    mark();
    check("stuck program: the flash back, the mark in the kept slot",
          st->flash_ok && rec_valid(0, nx) && rec_seq(0, nx) == seq15 + 3 && slot_erased(0, nx + 1) &&
          st->stored == old - RTC_GUARD_S + 2 * RTC_RETRY_S + RTC_AHEAD_S);

    // 15b. the old program lands after its timeout (busy late_n polls more,
    //      ignoring all but the status read), and a clock set comes right
    //      after it: it waits for the flash, finds the slot taken, writes the
    //      next one
    old      = st->stored;
    seq15    = st->seq;
    nx++;
    late_land = 1;
    late_n    = 30;
    busy_use  = 0;
    late_reads = 0;
    clock_at(old - RTC_GUARD_S);
    mark();
    ok = !st->flash_ok && st->stored == old && op_left > 0 && slot_erased(0, nx);
    int rs = rtc_set_time(old + 1000);
    check("late landing, then clock set: no command while the flash is busy, nothing read before done",
          ok && busy_use == 0 && late_reads == 0);
    check("late landing, then clock set: the old record in its slot, the new one in the next",
          rs == 0 && rec_valid(0, nx) && rec_seq(0, nx) == seq15 + 1 && rec_valid(0, nx + 1) &&
          rec_seq(0, nx + 1) == seq15 + 2 && st->stored == old + 1000 + RTC_AHEAD_S);
    m = st->stored;
    t = boot();
    check("late landing, then clock set: the reboot at that mark", t == m && rec_valid(0, nx + 2));
    //  c. the boot record lands late: the boot's retry at once waits for the
    //     flash, one status read a call
    m         = st->stored;
    seq15     = st->seq;
    nx       += 3;
    late_land = 1;
    busy_use  = 0;
    t         = boot();
    ok        = t == m && !st->flash_ok && op_left > 0;
    clock_at(m + 1);
    int most_reads = 0, calls = 0;
    for (; !st->flash_ok && calls < 1000; calls++) {
        int p1 = polls;
        rtc_poll();
        if (polls - p1 > most_reads) most_reads = polls - p1;
    }
    check("late boot record: the retry waits for the flash, one status read a call, no command meanwhile",
          ok && st->flash_ok && busy_use == 0 && most_reads == 1 && calls > late_n);
    check("late boot record: the late one in its slot, the retry's in the next",
          rec_valid(0, nx) && rec_seq(0, nx) == seq15 + 1 && rec_valid(0, nx + 1) &&
          rec_seq(0, nx + 1) == seq15 + 2 && st->stored == m + 1 + RTC_AHEAD_S);
    late_n = 0;

    // 16. a stuck erase on a sector switch: A full, B holding older records.
    //     B is not programmed unerased, A stays, the next try erases again,
    //     ever later (F: 10, 20, 40 s ... up to RTC_ERASE_MAX_S: wear)
    memset(mem, 0xFF, sizeof(mem));
    for (int i = 0; i < 128; i++) make_rec(1, i, 1000u + (uint32_t)i, 5000000ull + (uint32_t)i, 1);
    for (int i = 0; i < 127; i++) make_rec(0, i, 2000u + (uint32_t)i, 6000000ull + (uint32_t)i, 1);
    t = boot();  // the boot record in A slot 127: A full
    check("stuck erase: set up, A full", t == 6000126ull && rec_valid(0, 127));
    old          = st->stored;
    stuck_erase  = 1;
    e0           = erases;
    p0           = progs;
    uint8_t b_before[FLASH_SECTOR];
    memcpy(b_before, mem[1], FLASH_SECTOR);
    uint64_t t16 = old - RTC_GUARD_S;
    clock_at(t16);
    mark();
    check("stuck erase: polled to the timeout, failed, no program",
          erases == e0 + 1 && progs == p0 && mark_flash == 1 && mark_polls > busy_n &&
          !st->flash_ok && st->stored == old && st->mark == old);
    clock_at(t16 + RTC_RETRY_S);
    mark();  // the second try: next after 20 s
    clock_at(t16 + 3 * RTC_RETRY_S - 1);
    mark();
    ok = erases == e0 + 2;
    clock_at(t16 + 3 * RTC_RETRY_S);
    mark();  // the third: next after 40 s
    clock_at(t16 + 7 * RTC_RETRY_S - 1);
    mark();
    check("stuck erase: tried again after 10, then 20 s, not before; 40 s next",
          ok && erases == e0 + 3);
    ok = 1;
    for (int i = 0; i < 128; i++) ok &= rec_valid(0, i);
    check("stuck erase: every try erases again, never programs B, A kept",
          erases == e0 + 3 && progs == p0 && !memcmp(b_before, mem[1], FLASH_SECTOR) && ok);
    //  b. a day of it, a call a second: the tries at most every RTC_ERASE_MAX_S
    int      e16 = erases;
    uint64_t day = t16 + 7 * RTC_RETRY_S;
    for (uint64_t s = 0; s < 86400; s++) {
        clock_at(day + s);
        mark();
    }
    int tries = erases - e16;
    check("stuck erase, a day: about one try per RTC_ERASE_MAX_S (8640 at RTC_RETRY_S)",
          tries >= (int)(86400 / RTC_ERASE_MAX_S) && tries <= (int)(86400 / RTC_ERASE_MAX_S) + 8);
    printf("  stuck erase: %d tries in a day\n", tries);
    stuck_erase = 0;
    clock_at(day + 86400 + RTC_ERASE_MAX_S);
    mark();
    check("stuck erase: the flash back, B erased and its slot 0 written",
          st->flash_ok && rec_valid(1, 0) && slot_erased(1, 1) && ok);
    //  c. a good erase ends the back-off: B filled, its switch erase stuck
    //     again, tried again after RTC_RETRY_S
    uint64_t t16c = day + 86400 + RTC_ERASE_MAX_S;
    for (int i = 1; i < 128; i++) {
        t16c = st->mark - RTC_GUARD_S;
        clock_at(t16c);
        mark();
    }
    ok          = st->flash_ok && rec_valid(1, 127);
    stuck_erase = 1;
    e16         = erases;
    clock_at(st->mark - RTC_GUARD_S);
    t16c = st->mark - RTC_GUARD_S;
    mark();
    stuck_erase = 0;
    clock_at(t16c + RTC_RETRY_S);
    mark();
    check("stuck erase: after a good erase, the next failed one tried again after RTC_RETRY_S",
          ok && erases == e16 + 2 && st->flash_ok && rec_valid(0, 0));
    m = st->mark;
    t = boot();
    check("stuck erase: the reboot from A slot 0", t == m && rec_valid(0, 1));
    busy_n = 0;

    // 13. #89: a mark write that fails (the flash refuses every program):
    //     the timestamps never pass the last mark written
    //   a. clock set: refused, the clock and the mark stay
    boot();
    uint64_t good = st->stored;
    clock_at(good - RTC_AHEAD_S + 5);
    prog_bad = 1;
    int p13  = progs;
    check("#89 clock set, the write failing: refused (-2), the clock and the mark stay",
          rtc_set_time(good + 100000) == -2 && fake_csr.rtc.ctrl == 0 && st->mark == good &&
          st->stored == good && !st->flash_ok && progs == p13 + 1);
    //   b. rtc_poll: the clock passes the stored mark, the timestamps stay below it
    clock_at(good - RTC_GUARD_S);
    mark();  // fails; again only after RTC_RETRY_S
    clock_at(good + 500);
    rtc_now_tai64n(ts);
    uint64_t s1 = ts_sec;
    uint32_t n1 = ts_nsec;
    rtc_now_tai64n(ts);
    check("#89 rtc_poll failing, the clock past the stored mark: timestamps held below it, rising",
          s1 == good - 1 && ts_sec == good - 1 && ts_nsec > n1 && st->held && st->mark == good);
    check("#89 rtc_poll failing: tried again every RTC_RETRY_S", progs - p13 >= 3 && progs - p13 <= 4);
    t = boot();  // the reboot starts at the stored mark: above every timestamp sent
    check("#89 reboot, the boot record failing: starts at the stored mark, reported",
          t == good && !st->flash_ok && st->mark == good && st->stored == good);
    //   c. boot: the record failed, so the next one is tried at once, then every RTC_RETRY_S
    p13 = progs;
    clock_at(good + 1);
    rtc_poll();
    rtc_poll();
    clock_at(good + 1 + RTC_RETRY_S);
    rtc_poll();
    check("#89 boot failing: a new mark tried at once, then every RTC_RETRY_S", progs == p13 + 2);
    prog_bad = 0;
    clock_at(good + 2 + 2 * RTC_RETRY_S);
    mark();
    rtc_now_tai64n(ts);
    check("#89 the flash back: the mark written, the timestamps follow the clock",
          st->flash_ok && st->stored == good + 2 + 2 * RTC_RETRY_S + RTC_AHEAD_S && !st->held &&
          ts_sec == good + 2 + 2 * RTC_RETRY_S);
    clock_at(st->stored + 10);  // the clock past the new mark, the flash fine: held while written
    rtc_now_tai64n(ts);
    ok = st->writing && st->held;
    mark();
    rtc_now_tai64n(ts);
    check("#89 a working flash: held only while the new mark is written",
          ok && !st->held && ts_sec == st->stored - RTC_AHEAD_S);
    //   d. no flash: as before, the clock set moves it (no mark to keep)
    present = 0;
    boot();
    check("#89 no flash: clock set moves the clock", rtc_set_time(1900000000ull) == 0 &&
          loaded() == 1900000000ull);
    present = 1;

    // 17. an older firmware's run of holes (a slot per failed program) can
    //     hide records from the binary search (holes 4..5, records 0..3 and
    //     6..7: it ends at 4). Its records (version 0) are newest, so every
    //     slot is read. Every run of 2 and 3 holes, every fill after it
    ok       = 1;
    int hid  = 0;  // fills the binary search alone gets wrong
    for (int len = 2; len <= 3; len++) {
        for (int h = 0; h + len < 128; h++) {
            for (int k = h + len; k < 128; k++) {
                memset(mem, 0xFF, sizeof(mem));
                for (int i = 0; i <= k; i++) make_rec(0, i, 100u + (uint32_t)i, 7000000ull + (uint32_t)i, 0);
                memset(&mem[0][h * 32], 0xFF, (size_t)len * 32);
                int lo = 0, hi = 128;  // what the binary search alone finds
                while (lo < hi) {
                    int mid = (lo + hi) / 2;
                    if (slot_erased(0, mid)) hi = mid; else lo = mid + 1;
                }
                if (lo != k + 1) hid++;
                if (!boot_like_ref()) {
                    if (ok) printf("  holes %d..%d, records to %d: not the full scan's\n", h, h + len - 1, k);
                    ok = 0;
                }
            }
        }
    }
    check("runs of holes: the newest record behind them, for every place and fill", ok && hid > 0);
    printf("  runs of holes: %d of the fills hide records from the binary search\n", hid);
    //     the next boot finds this firmware's record (version 1) at the end
    memset(mem, 0xFF, sizeof(mem));
    for (int i = 0; i <= 7; i++) make_rec(0, i, 100u + (uint32_t)i, 7000000ull + (uint32_t)i, 0);
    memset(&mem[0][4 * 32], 0xFF, 2 * 32);
    t = boot();
    m = st->mark;
    check("holes 4..5: the update's first boot writes after the last record", t == 7000007ull && rec_valid(0, 8));
    t = boot();
    check("holes 4..5: the boot after it starts at that one, by the search", t == m && rec_valid(0, 9) &&
          boot_reads <= 24);

    // 18. a write-protected flash: every erase and program ignored, no error.
    //     A full (newer), B full (older): the switch's erase not taken, so B
    //     is never programmed; nothing written: no flash_ok, the timestamps
    //     held below the last mark written, the reboot there
    memset(mem, 0xFF, sizeof(mem));
    for (int i = 0; i < 128; i++) make_rec(1, i, 1000u + (uint32_t)i, 5000000ull + (uint32_t)i, 1);
    for (int i = 0; i < 127; i++) make_rec(0, i, 2000u + (uint32_t)i, 6000000ull + (uint32_t)i, 1);
    boot();  // the boot record in A slot 127: A full
    good = st->stored;
    wp   = 1;
    e0   = erases;
    p0   = progs;
    uint8_t a_before[FLASH_SECTOR];
    memcpy(a_before, mem[0], FLASH_SECTOR);
    memcpy(b_before, mem[1], FLASH_SECTOR);
    clock_at(good - RTC_GUARD_S);
    mark();
    check("write-protected: the erase not taken, B not programmed, nothing written",
          erases == e0 + 1 && progs == p0 && !st->flash_ok && st->stored == good && st->mark == good);
    // the erase not taken: tried again after 10, 20, 40 s (F)
    for (int i = 1; i <= 3; i++) {
        clock_at(good - RTC_GUARD_S + (uint64_t)((1u << i) - 1) * RTC_RETRY_S);
        mark();
    }
    ok = erases == e0 + 4 && progs == p0;
    clock_at(good + 100);
    rtc_now_tai64n(ts);
    check("write-protected: tried again, never written, the timestamps held below the stored mark",
          ok && !st->flash_ok && st->stored == good && st->held && ts_sec == good - 1);
    check("write-protected: clock set refused", rtc_set_time(good + 100000) == -2 && st->stored == good);
    t = boot();
    check("write-protected: the reboot at the last mark written, the flash unchanged",
          t == good && !st->flash_ok && !memcmp(a_before, mem[0], FLASH_SECTOR) &&
          !memcmp(b_before, mem[1], FLASH_SECTOR));
    //  b. A with free slots: the boot record and the retries not taken, the
    //     slot kept erased; writable again, the mark there
    memset(mem, 0xFF, sizeof(mem));
    for (int i = 0; i < 10; i++) make_rec(0, i, 3000u + (uint32_t)i, 7000000ull + (uint32_t)i, 1);
    p0 = progs;
    t  = boot();
    clock_at(t + 1);
    mark();
    check("write-protected, free slots: the boot record and its retry not taken, the slot kept",
          t == 7000009ull && progs == p0 + 2 && !st->flash_ok && st->stored == t && slot_erased(0, 10));
    wp = 0;
    clock_at(t + 1 + RTC_RETRY_S);
    mark();
    check("write-protected, then writable: the mark in the kept slot",
          st->flash_ok && rec_valid(0, 10) && slot_erased(0, 11) && st->stored == t + 1 + RTC_RETRY_S + RTC_AHEAD_S);

    // 19. every program leaves garbage, for over 2 x 128 tries: A full of
    //     records, the switch erases B, every slot in B fails; B full of
    //     garbage is erased again, never A. A valid record with the last mark
    //     written stays, the reboot starts there
    memset(mem, 0xFF, sizeof(mem));
    for (int i = 0; i < 127; i++) make_rec(0, i, 4000u + (uint32_t)i, 8000000ull + (uint32_t)i, 1);
    boot();
    good    = st->stored;
    garbage = 1;
    e0      = erases;
    p0      = progs;
    memcpy(a_before, mem[0], FLASH_SECTOR);
    ok = 1;
    for (int i = 0; i < 300; i++) {
        clock_at(good - RTC_GUARD_S + (uint64_t)i * RTC_RETRY_S);
        mark();
        ref_t r = ref_scan();
        ok &= !st->flash_ok && st->stored == good && r.found && r.mark == good;
    }
    check("garbage programs, 300 tries: never written, the last mark written always in the flash",
          ok && progs == p0 + 300 && !memcmp(a_before, mem[0], FLASH_SECTOR));
    check("garbage programs: B erased again each time it fills (3 times), A never",
          erases == e0 + 3);
    garbage = 0;
    t       = boot();
    check("garbage programs: the reboot at the last mark written", t == good && st->flash_ok);

    // 20. a status read that says done while a timed-out program still runs
    //     (a bad read): the next program is ignored and the old record lands
    //     in its slot. It reads back valid, but not as the record written:
    //     not taken, and the reboot is not below the stored mark
    busy_n    = 5;
    late_n    = 30;
    late_land = 1;
    glitch    = 1;
    good      = st->stored;
    clock_at(good - RTC_GUARD_S);
    mark();  // times out
    clock_at(good - RTC_GUARD_S + RTC_RETRY_S);
    mark();  // the bad status read, the program ignored, the old one lands
    check("bad status read: the old record read back is not taken",
          !st->flash_ok && st->stored == good && !glitch);
    uint64_t s20 = st->stored;
    t = boot();
    check("bad status read: the reboot not below the stored mark", t >= s20);
    busy_n = 0;
    late_n = 0;

    // 21. A: a warm reboot (a CPU restart: CLI reboot, the button, an IMEM
    //     reload) while the flash still works: it answers only the status
    //     read (ID FF FF FF, slots FF). The boot waits, one status read a
    //     step, nothing else; the sector with the newest written record
    //     stays, the boot starts at its mark (about 1.8e9: a fall back to
    //     the default epoch shows). a. during a sector switch's erase
    uint8_t a_ref[FLASH_SECTOR];
    good = full_a();
    memcpy(a_ref, mem[0], FLASH_SECTOR);
    busy_n = 40;
    clock_at(good - RTC_GUARD_S);
    rtc_poll();  // A full: B's erase started
    rtc_poll();
    ok       = op_left > 0 && op_kind == 1;
    busy_use = 0;
    warm     = 1;
    t        = boot();
    check("warm reboot during a switch erase: waits for it, starts at the newest mark",
          ok && t == good && st->flash_id && st->flash_ok && !st->busy && busy_use == 0);
    check("warm reboot during a switch erase: A intact, B erased again, its slot 0 the boot record",
          !memcmp(a_ref, mem[0], FLASH_SECTOR) && rec_valid(1, 0) &&
          rec_mark(1, 0) == good + RTC_AHEAD_S && slot_erased(1, 1));
    //  b. during a program: it lands while the boot waits, and is the newest
    memset(mem, 0xFF, sizeof(mem));
    for (int i = 0; i < 10; i++) make_rec(0, i, 6000u + (uint32_t)i, 1800000000ull + 3600ull * (uint32_t)i, 1);
    busy_n = 0;
    boot();  // the boot record in A slot 10
    good = st->stored;
    memcpy(a_ref, mem[0], 11 * 32);
    busy_n = 20;
    clock_at(good - RTC_GUARD_S);
    rtc_poll();  // the program to slot 11 started
    rtc_poll();
    ok       = op_left > 0 && op_kind == 2;
    busy_use = 0;
    warm     = 1;
    t        = boot();
    check("warm reboot during a program: waits for it, starts at the mark it wrote (>= the last verified)",
          ok && t >= good && t == good - RTC_GUARD_S + RTC_AHEAD_S && busy_use == 0 && st->flash_ok);
    check("warm reboot during a program: slots 0..10 intact, 11 the landed record, 12 the boot record",
          !memcmp(a_ref, mem[0], 11 * 32) && rec_valid(0, 11) && rec_valid(0, 12) &&
          rec_mark(0, 12) == t + RTC_AHEAD_S);
    //  c. during the erase's read-back (the flash idle, B erased): read again
    busy_n = 0;
    good   = full_a();
    memcpy(a_ref, mem[0], FLASH_SECTOR);
    busy_n = 5;
    clock_at(good - RTC_GUARD_S);
    int k21 = 0, r21;
    do {
        r21 = reads;
        rtc_poll();
    } while (reads == r21 && ++k21 < 1000);  // up to the first read-back step
    ok   = st->writing && op_left == 0 && slot_erased(1, 0) && slot_erased(1, 127);
    warm = 1;
    t    = boot();
    check("warm reboot during the erase read-back: starts at the newest mark, A intact, B0 the boot record",
          ok && t == good && st->flash_ok && !memcmp(a_ref, mem[0], FLASH_SECTOR) && rec_valid(1, 0) &&
          slot_erased(1, 1));
    //  d. busy past the boot's 2 s (a broken flash; 1 ms per status read):
    //     the mark not read, nothing read, programmed or erased; the clock
    //     at the default epoch, the timestamps held below it, clock set
    //     refused; one status read every RTC_RETRY_S; the flash back: the
    //     boot again, the clock forward to the mark
    busy_n = 0;
    good   = full_a();
    memcpy(a_ref, mem[0], FLASH_SECTOR);
    boots   = st->boots;
    op_kind = 0;  // busy, then nothing
    op_left = 1000000;
    op_age  = 0;
    op_tmo  = 1 << 30;
    tick_ns = 1000000;
    clock_at(good - 100);
    int r24 = reads, p24 = progs, e24 = erases, i24 = inits;
    warm = 1;
    t    = boot();
    check("busy past 2 s: the boot ends, the clock at the default epoch, only status reads",
          t == RTC_EPOCH_DEFAULT && st->busy && !st->flash_id && !st->flash_ok && reads == r24 &&
          progs == p24 && erases == e24 && inits == i24 && steps >= 1999 && steps <= 2002);
    rtc_now_tai64n(ts);
    s1 = ts_sec;
    rtc_now_tai64n(ts);
    check("busy past 2 s: timestamps held below the default epoch (every boot starts at or above it)",
          s1 == RTC_EPOCH_DEFAULT - 1 && ts_sec == RTC_EPOCH_DEFAULT - 1 && st->held);
    int pl = polls;
    check("busy past 2 s: clock set refused, nothing written", rtc_set_time(good + 1000) == -2 &&
          fake_csr.rtc.ctrl == 0 && progs == p24 && erases == e24);
    check("B: rtc_flash_wait gives up after 2 s: busy (flash id leaves it alone)",
          rtc_flash_wait() == 0 && polls - pl >= 1999 && polls - pl <= 2002 && inits == i24);
    tick_ns = 0;
    clock_at(RTC_EPOCH_DEFAULT + RTC_RETRY_S - 1);
    pl = polls;
    for (int i = 0; i < 100; i++) rtc_poll();
    ok = polls == pl;
    clock_at(RTC_EPOCH_DEFAULT + RTC_RETRY_S);
    for (int i = 0; i < 100; i++) rtc_poll();
    check("busy past 2 s: one status read every RTC_RETRY_S, nothing else",
          ok && polls == pl + 1 && st->busy && reads == r24 && inits == i24);
    op_left = 0;  // the flash done
    clock_at(RTC_EPOCH_DEFAULT + 2 * RTC_RETRY_S);
    for (int i = 0; (!rtc_ready() || st->busy) && i < 1000; i++) rtc_poll();
    rtc_now_tai64n(ts);
    check("busy past 2 s, then done: the boot again, the clock forward to the newest mark",
          !st->busy && st->flash_ok && loaded() == good && st->boots == boots + 1 && ts_sec == good &&
          !memcmp(a_ref, mem[0], FLASH_SECTOR) && rec_valid(1, 0) && rec_mark(1, 0) == good + RTC_AHEAD_S);
    t = boot();
    check("busy past 2 s, then done: the next boot at that record", t == good + RTC_AHEAD_S);
    //  e. B: a program timed out, the flash still at it: rtc_flash_wait says
    //     busy after 2 s, idle once it is done; no ID read
    busy_n     = 5;
    late_n     = 100000;
    stuck_prog = 1;
    clock_at(st->mark - RTC_GUARD_S);
    mark();  // times out
    stuck_prog = 0;
    tick_ns    = 1000000;
    int i25    = inits;
    ok         = rtc_flash_wait() == 0;
    op_left    = 0;
    tick_ns    = 0;
    check("B: rtc_flash_wait: busy while a timed-out program runs, idle when done, no ID read",
          ok && rtc_flash_wait() == 1 && inits == i25);
    late_n = 0;
    busy_n = 0;

    // 22. D: a clock set waits 2 s at most in all (1 ms per status read): its
    //     own switch erase takes 3 s, so refused (-2), the clock not set, its
    //     mark still in flight; that lands later, moving only the mark
    good    = full_a();
    busy_n  = 3000;
    tick_ns = 1000000;
    clock_at(good - 1000);
    pl     = polls;
    rs     = rtc_set_time(good + 5000);
    int sp = polls - pl;
    check("D: clock set, the flash too slow: refused after 2 s, the clock stays, its mark in flight",
          rs == -2 && fake_csr.rtc.ctrl == 0 && st->writing && sp >= 1999 && sp <= 2002);
    mark();
    check("D: the refused set's mark lands later: the mark forward, the clock not set",
          st->flash_ok && st->stored == good + 5000 + RTC_AHEAD_S && fake_csr.rtc.ctrl == 0 &&
          rec_valid(1, 0));
    tick_ns = 0;
    busy_n  = 0;
    m       = st->stored;
    t       = boot();
    check("D: the reboot after it at that mark", t == m);
    //  b. a main-loop mark in flight (its switch erase, 3 s): the set waits
    //     2 s for it in all, then refused; the mark goes on
    good    = full_a();
    busy_n  = 3000;
    tick_ns = 1000000;
    clock_at(good - RTC_GUARD_S);
    rtc_poll();  // the mark: B's erase started
    pl = polls;
    rs = rtc_set_time(good + 5000);
    sp = polls - pl;
    check("D: clock set behind a slow mark in flight: refused after 2 s, the clock stays",
          rs == -2 && fake_csr.rtc.ctrl == 0 && st->writing && sp >= 1999 && sp <= 2002);
    mark();
    tick_ns = 0;
    busy_n  = 0;
    check("D: that mark written after all", st->flash_ok && rec_valid(1, 0) &&
          st->stored == good - RTC_GUARD_S + RTC_AHEAD_S);

    // 23. G: a torn erase (power lost during a switch's erase of B): half
    //     erased, the rest garbage. The boot starts at the newest mark, A
    //     intact, B erased again and read back
    good = full_a();
    memcpy(a_ref, mem[0], FLASH_SECTOR);
    busy_n = 20;
    clock_at(good - RTC_GUARD_S);
    rtc_poll();  // B's erase started
    rtc_poll();
    power_cut();
    ok     = slot_erased(1, 0) && !slot_erased(1, 127);
    busy_n = 0;
    t      = boot();
    int b_clean = 1;
    for (int i = 1; i < 128; i++) b_clean &= slot_erased(1, i);
    check("G: a torn erase: the boot at the newest mark, A intact",
          ok && t == good && st->flash_ok && !memcmp(a_ref, mem[0], FLASH_SECTOR));
    check("G: a torn erase: B erased again, the boot record in slot 0, the rest erased",
          rec_valid(1, 0) && b_clean);

    // 24. the monotonic clock (rtc_mono, the WireGuard timers'): the clock
    //     less its jumps. A busy boot sets it back to the default epoch, its
    //     retry forward to the mark (months), then a clock set further on
    //     (at nsec 0.7 s: the offset's borrow): rtc_mono moves only with time
    good    = full_a();
    op_kind = 0;  // busy, then nothing
    op_left = 1000000;
    op_age  = 0;
    op_tmo  = 1 << 30;
    tick_ns = 1000000;
    clock_at(good - 100);
    uint64_t mo0 = rtc_mono_ms();
    warm         = 1;
    t            = boot();
    uint64_t mo1 = rtc_mono_ms();
    check("mono: the busy boot's jump back not seen, its 2 s wait is",
          t == RTC_EPOCH_DEFAULT && st->busy && mo1 - mo0 >= 1995 && mo1 - mo0 <= 2005);
    tick_ns = 0;
    op_left = 0;  // the flash done
    clock_at(RTC_EPOCH_DEFAULT + 2 * RTC_RETRY_S);
    uint64_t mo2 = rtc_mono_ms();
    for (int i = 0; (!rtc_ready() || st->busy) && i < 1000; i++) rtc_poll();
    uint64_t mo3 = rtc_mono_ms();
    check("mono: the retry's jump to the mark (months on) not seen",
          !st->busy && loaded() == good && mo2 - mo1 == 2 * RTC_RETRY_S * 1000u && mo3 == mo2);
    clock_at(good + 7);
    fake_csr.rtc.nsec = 700000000u;
    uint64_t mo4      = rtc_mono_ms(), msec0, msec;
    uint32_t mnsec0, mnsec;
    rtc_mono(&msec0, &mnsec0);
    rs = rtc_set_time(good + 10000000ull);
    rtc_mono(&msec, &mnsec);
    check("mono: a clock set (months on, at nsec 0.7 s) not seen",
          rs == 0 && loaded() == good + 10000000ull && rtc_mono_ms() == mo4 && msec == msec0 &&
          mnsec == mnsec0 && mnsec < 1000000000u);
    clock_at(good + 10000000ull + 5);  // 5 s later: the clock set took it from 7.7 s to 0
    check("mono: time passing is", rtc_mono_ms() - mo4 == 5000);
    //  b. the retry reads no ID while idle (a bad read): it was busy, so
    //     there is a flash: still busy, held, tried again every RTC_RETRY_S
    good    = full_a();
    op_kind = 0;
    op_left = 1000000;
    op_age  = 0;
    op_tmo  = 1 << 30;
    tick_ns = 1000000;
    clock_at(good - 100);
    warm    = 1;
    t       = boot();
    tick_ns = 0;
    op_left = 0;
    present = 0;
    int i24b = inits;
    clock_at(RTC_EPOCH_DEFAULT + RTC_RETRY_S);
    for (int i = 0; i < 100; i++) rtc_poll();
    rtc_now_tai64n(ts);
    ok = st->busy && st->held && ts_sec == RTC_EPOCH_DEFAULT - 1 && inits == i24b + 1;
    clock_at(RTC_EPOCH_DEFAULT + 2 * RTC_RETRY_S - 1);
    for (int i = 0; i < 100; i++) rtc_poll();
    ok = ok && inits == i24b + 1;
    clock_at(RTC_EPOCH_DEFAULT + 2 * RTC_RETRY_S);
    for (int i = 0; i < 100; i++) rtc_poll();
    check("busy boot, the retry reads no ID: still busy and held, not 'no flash'; again 10 s later",
          t == RTC_EPOCH_DEFAULT && ok && st->busy && inits == i24b + 2 && rtc_set_time(good + 1000) == -2);
    present = 1;
    clock_at(RTC_EPOCH_DEFAULT + 3 * RTC_RETRY_S);
    for (int i = 0; (!rtc_ready() || st->busy) && i < 1000; i++) rtc_poll();
    check("... the ID back: the mark read, the clock forward to it",
          !st->busy && st->flash_ok && loaded() == good && rec_valid(1, 0));
    //  c. a boot whose switch erase fails (write-protected: not erased): the
    //     next erase after its back-off (RTC_RETRY_S), not at once
    memset(mem, 0xFF, sizeof(mem));
    for (int i = 0; i < 128; i++) make_rec(1, i, 4000u + (uint32_t)i, 1790000000ull + (uint32_t)i, 1);
    for (int i = 0; i < 128; i++) make_rec(0, i, 5000u + (uint32_t)i, 1800000000ull + (uint32_t)i, 1);
    wp      = 1;
    int e24b = erases;
    t       = boot();
    ok      = t == 1800000127ull && !st->flash_ok && erases == e24b + 1;
    for (int i = 0; i < 100; i++) rtc_poll();
    ok = ok && erases == e24b + 1;
    clock_at(t + RTC_RETRY_S);
    for (int i = 0; i < 100; i++) rtc_poll();
    check("a boot's erase failing: tried again after RTC_RETRY_S, not at once", ok && erases == e24b + 2);
    wp = 0;
    //  d. a busy boot on an empty flash, its retry over an hour late (the
    //     clock past the default epoch + RTC_AHEAD_S): the boot record's
    //     mark from the clock, not the old start, so not below it; the
    //     timestamps run on, not held
    memset(mem, 0xFF, sizeof(mem));
    op_kind = 0;
    op_left = 1000000;
    op_age  = 0;
    op_tmo  = 1 << 30;
    tick_ns = 1000000;
    warm    = 1;
    t       = boot();
    tick_ns = 0;
    op_left = 0;  // the flash done
    uint64_t late = RTC_EPOCH_DEFAULT + 2 * RTC_AHEAD_S;
    clock_at(late);
    for (int i = 0; (!rtc_ready() || st->busy) && i < 1000; i++) rtc_poll();
    ok = t == RTC_EPOCH_DEFAULT && !st->busy && st->flash_ok && st->mark == late + RTC_AHEAD_S &&
         st->stored == late + RTC_AHEAD_S && rec_valid(0, 0) && rec_mark(0, 0) == late + RTC_AHEAD_S &&
         fake_csr.rtc.ctrl == 0;
    rtc_now_tai64n(ts);
    s1 = ts_sec;
    clock_at(late + 5);
    rtc_now_tai64n(ts);
    check("busy boot, the retry an hour late: the mark from the clock, the timestamps not held",
          ok && s1 == late && ts_sec == late + 5 && !st->held);

    // 12. the binary search finds what the full scan found, on random flash
    //     states: either sector older, any fill (empty to full), a torn last
    //     record, garbage after the last, seq near the wrap; this firmware's
    //     records (version 1, no holes) after an older one's (version 0,
    //     holes: one, two, a longer run, several runs; a failed program each)
    srand(12345);
    int same = 1, most = 0, most_v1 = 0, fallbacks = 0;
    for (int trial = 0; trial < 6000; trial++) {
        memset(mem, 0xFF, sizeof(mem));
        uint32_t base  = (rand() & 1) ? 0xFFFFFF00u + (uint32_t)(rand() % 256) : (uint32_t)rand();
        int      n[2]  = {rand() % 129, rand() % 129};
        int      older = rand() & 1;  // the sector written first
        int      total = n[0] + n[1];
        int      pick  = rand() % 4;  // the update: never, before all, at a random record
        int      upd   = pick == 0 ? total : pick == 1 ? 0 : rand() % (total + 1);
        uint32_t seq   = base;
        int      idx   = 0;  // records written, both sectors
        for (int k = 0; k < 2; k++) {
            int s  = k ? 1 - older : older;
            int v0 = 0;  // the old firmware's records in this sector: slots 0..v0-1
            for (int i = 0; i < n[s]; i++, seq++, idx++) {
                make_rec(s, i, seq, 1000000ull + seq, idx >= upd);
                if (idx < upd) v0 = i + 1;
            }
            // holes: an old record's slot left erased, with an old record after it
            int runs = 0, what = rand() % 8;
            if (what == 3) runs = 1;
            if (what == 5 || what == 6) runs = 1 + rand() % 4;
            for (int h = 0; h < runs && v0 >= 2; h++) {
                int len = (what == 3) ? 1 : (what == 5) ? 2 : 1 + rand() % 12;
                int at  = rand() % (v0 - 1);
                if (at + len > v0 - 1) len = v0 - 1 - at;
                memset(&mem[s][at * 32], 0xFF, (size_t)len * 32);
            }
            if (what == 1 && n[s] > 0) mem[s][(n[s] - 1) * 32 + 9] ^= 0x5A;  // torn last
            if (what == 2 && n[s] < 128) mem[s][n[s] * 32 + 3] = 0x00;     // garbage after it
            if (what == 4 && n[s] < 128) mem[s][n[s] * 32] = 0x12;  // torn, the last slot used
        }
        int good = boot_like_ref();
        if (!good && same) printf("  trial %d: n %d %d, older %d, update at %d\n", trial, n[0], n[1], older, upd);
        same &= good;
        if (boot_reads > most) most = boot_reads;
        if (upd == 0 && last_ref.found && boot_reads > most_v1) most_v1 = boot_reads;
        if (boot_reads > 24) fallbacks++;
    }
    check("random flash states: the same record and slot as the full scan", same);
    check("random flash states, this firmware's records only: at most 24 flash reads", most_v1 <= 24);
    printf("  most flash reads in a boot: %d (this firmware's records only: %d); %d of 6000 read every slot\n",
           most, most_v1, fallbacks);

    printf("%s %d checks (%d failed)\n", fails ? "FAIL" : "PASS", checks, fails);
    return fails ? 1 : 0;
}

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
