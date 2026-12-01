// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// The real-time clock and its high-water mark in the flash (rtc.h).
//
// A record (32 bytes, little-endian): magic, seq, boots, version, mark
// (64-bit seconds), 0, FNV-1a of the 28 bytes before it. The records are
// appended to sector A or B, 128 per sector; a full sector continues at the
// start of the other one, erased first. At boot the valid record with the
// highest seq wins; a slot that is neither erased nor valid (power lost
// while programming) is skipped.
//
// A write counts only when the slot reads back as the record written, and
// an erase only when the sector reads back erased: a flash that ignores
// them (write-protected) is not taken as done. The newest written (read
// back) record is never erased before the other sector holds a newer
// written one: a sector with none of ours (every program in it failed) is
// erased again when full, not left. After a timeout the flash may still be
// at it, and takes no command but the status read: nothing starts until
// that says done, and the slot is read again (the old program may have
// landed after all). A failing erase is tried again ever later (wear).
//
// A warm reboot (CLI reboot, the reset button, an IMEM reload) restarts
// the CPU, not the flash: it may still be at an erase or program, reading
// ID FF FF FF and slots FF. So the boot reads the status first and waits
// while it is busy, BUSY_MS at most, one status read a step; only an ID
// read while idle says "no flash". Still busy after that: the mark is not
// read and nothing is written; the clock starts at RTC_EPOCH_DEFAULT with
// the timestamps held below it (every boot starts at or above it), and the
// boot is tried again every RTC_RETRY_S (st.busy).
//
// This firmware's records are version 1, and it leaves no erased hole
// before a used slot: a sector's records from it are in order, its used
// slots a prefix. A binary search finds a sector's end, its newest record
// is the last valid one before it (about 20 reads, not 256). Older firmware
// (version 0) left a hole for each failed program, and a run of them can
// hide newer records from the search. So the search is trusted only when
// the newest record it finds is version 1 (no record of an older firmware
// is newer); else (a new board, the first boot after an update) every slot
// is read once. This assumes no downgrade to version-0 firmware: its holes
// after version-1 records would hide them again.
//
// The boot's flash work runs from the main loop (rtc_poll), after the
// network is up: the scan in one step, the erase and the program polled,
// the erase's read-back VERIFY_SLOTS slots a step. Until the clock is set
// from the mark, nothing reads it: every reader goes through rtc_ensure,
// which finishes that work first. The new marks after it are written the
// same way, polled from rtc_poll; only rtc_set_time waits for its own,
// SET_MS at most. Only this file touches csr.rtc
// (2.sw/tests/rtc: make test checks it).
//
// The clock jumps only in clock_set (the boot, its retry after a busy
// flash, rtc_set_time); rtc_mono subtracts each jump, so the timers that
// run on it never see one.
//==========================================================================

#include <string.h>
#include "rtc.h"
#include "flash.h"
#include "noise.h"
#include "csr_regs.h"

#define REC_MAGIC 0x53544757u  // "WGTS"
#define REC_V1    1u           // the version: this firmware's records
#define REC_LEN   32u
#define REC_SLOTS (FLASH_SECTOR / REC_LEN)
#define BUSY_MS      2000u  // the boot waits this long for a busy flash (an erase: 0.8 s at most)
#define LATE_MS      2000u  // rtc_flash_wait waits this long for a timed-out erase or program
#define SET_MS       2000u  // rtc_set_time waits this long for the flash, in all
#define VERIFY_SLOTS 8u     // an erase's read-back: slots per step (288 SPI bytes, 0.3 ms)

static rtc_state_t st;
static uint32_t    sector;  // where the next record goes
static uint32_t    slot;    // the next free slot in it (REC_SLOTS: full)
static int         ours;    // it holds our newest valid record (written, or the scan's)
static uint64_t    last_sec;
static uint32_t    last_nsec;

// the boot (rtc_boot, then boot_step): not started, the flash scan (the
// wait for a busy flash first), the first record's write, the clock set
enum { P_OFF, P_SCAN, P_WRITE, P_READY };
static int      phase = P_OFF;
static uint64_t start;    // where the clock starts
static int      waiting;  // the boot waits for a busy flash, since wait_t0 (ms)
static uint64_t wait_t0;

// ---- the hardware clock ----------------------------------------------------

static void rtc_read(uint64_t *sec, uint32_t *nsec) {
    uint32_t ns = CSR_GET(rtc.nsec, CSR__RTC__NSEC__NSEC);  // first: latches the seconds
    uint32_t lo = CSR_REG32(rtc.sec_lo);
    uint32_t hi = CSR_REG32(rtc.sec_hi);
    *sec        = ((uint64_t)hi << 32) | lo;
    *nsec       = ns;
}

// Read twice: another reader of csr.rtc.nsec (the UART bus master) between
// our nsec and seconds reads latches the seconds anew, maybe past a carry.
// Two reads in the same second, the second one later, are not torn
static void clock_get(uint64_t *sec, uint32_t *nsec) {
    uint64_t s1, s2;
    uint32_t n1, n2;
    rtc_read(&s1, &n1);
    for (int i = 0; i < 4; i++) {
        rtc_read(&s2, &n2);
        if (s2 == s1 && n2 >= n1) break;
        s1 = s2;
        n1 = n2;
    }
    *sec  = s1;
    *nsec = n1;
}

// the clock in ms, for the waits
static uint64_t clock_ms(void) {
    uint64_t sec;
    uint32_t nsec;
    clock_get(&sec, &nsec);
    return sec * 1000u + nsec / 1000000u;
}

// the monotonic clock (rtc_mono): the clock less the sum of its jumps
// (new - old at each clock_set, nsec below 1e9), so it never jumps
static uint64_t off_sec;
static uint32_t off_nsec;

static void clock_set(uint64_t sec, uint32_t nsec) {
    uint64_t s;
    uint32_t n;
    nsec %= 1000000000u;
    clock_get(&s, &n);
    CSR_REG32(rtc.set_nsec)   = nsec;
    CSR_REG32(rtc.set_sec_lo) = (uint32_t)sec;
    CSR_REG32(rtc.set_sec_hi) = (uint32_t)(sec >> 32);
    CSR_REG32(rtc.ctrl)       = CSR__RTC__CTRL__LOAD_bm;
    uint64_t ds = sec - s;  // the jump, (sec, nsec) - (s, n), into the offset
    if (nsec < n) {
        ds--;
        nsec += 1000000000u;
    }
    off_nsec += nsec - n;
    if (off_nsec >= 1000000000u) {
        off_nsec -= 1000000000u;
        ds++;
    }
    off_sec += ds;
}

void rtc_mono(uint64_t *sec, uint32_t *nsec) {
    uint64_t s;
    uint32_t n;
    clock_get(&s, &n);
    if (n < off_nsec) {
        s--;
        n += 1000000000u;
    }
    *sec  = s - off_sec;
    *nsec = n - off_nsec;
}

uint64_t rtc_mono_ms(void) {
    uint64_t sec;
    uint32_t nsec;
    rtc_mono(&sec, &nsec);
    return sec * 1000u + nsec / 1000000u;
}

void rtc_get(uint64_t *sec, uint32_t *nsec) {
    rtc_ensure();
    clock_get(sec, nsec);
}

// ---- the records -------------------------------------------------------------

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

static int erased(const uint8_t *r) {
    for (uint32_t i = 0; i < REC_LEN; i++) {
        if (r[i] != 0xFF) return 0;
    }
    return 1;
}

static int valid(const uint8_t *r) {
    return get32(r) == REC_MAGIC && get32(r + 28) == fnv1a(r, 28);
}

static void read_slot(uint32_t base, uint32_t i, uint8_t *r) {
    flash_read(base + i * REC_LEN, r, REC_LEN);
}

// a sector's end (its slots up to the last one not erased) and newest record
typedef struct {
    uint32_t used;
    int      found;  // a valid record: r, at slot at
    uint32_t at;
    uint8_t  r[REC_LEN];
} sect_t;

// the binary search: exact when the used slots are a prefix
static void search(uint32_t base, sect_t *s) {
    uint8_t  r[REC_LEN];
    uint32_t lo = 0, hi = REC_SLOTS;  // slot lo - 1 used (or lo 0); hi erased (or REC_SLOTS)
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        read_slot(base, mid, r);
        if (erased(r)) {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    s->used  = lo;
    s->found = 0;
    for (uint32_t i = lo; i-- > 0;) {  // the newest: the last valid record
        read_slot(base, i, s->r);
        if (valid(s->r)) {
            s->found = 1;
            s->at    = i;
            return;
        }
    }
}

// every slot: the first byte of each (a valid record starts with the
// magic's), the newest valid one read whole. The end only when asked (the
// sector of the newest record), from the last slot down
static void linear(uint32_t base, sect_t *s, int want_end) {
    uint32_t cand[REC_SLOTS / 32] = {0};  // the slots that start as a record does
    uint8_t  b;
    for (uint32_t i = 0; i < REC_SLOTS; i++) {
        flash_read(base + i * REC_LEN, &b, 1);
        if (b == (uint8_t)REC_MAGIC) cand[i / 32] |= 1u << (i % 32);
    }
    s->found = 0;
    for (uint32_t i = REC_SLOTS; i-- > 0;) {
        if (!(cand[i / 32] & (1u << (i % 32)))) continue;
        read_slot(base, i, s->r);
        if (valid(s->r)) {
            s->found = 1;
            s->at    = i;
            break;
        }
    }
    if (!want_end) return;
    uint8_t  r[REC_LEN];
    uint32_t low = s->found ? s->at + 1 : 0;  // used up to here at least
    s->used      = low;
    for (uint32_t i = REC_SLOTS; i-- > low;) {
        read_slot(base, i, r);
        if (!erased(r)) {
            s->used = i + 1;
            break;
        }
    }
}

// the newer of the two sectors' records: 0, 1, or -1 (none)
static int newest(const sect_t s[2]) {
    if (!s[0].found) return s[1].found ? 1 : -1;
    if (!s[1].found) return 0;
    return ((int32_t)(get32(s[1].r + 4) - get32(s[0].r + 4)) > 0) ? 1 : 0;
}

// the newest record: 1 and st filled, or 0 (none); sector and slot set
static int scan(void) {
    static const uint32_t sec_addr[2] = {RTC_FLASH_A, RTC_FLASH_B};
    sect_t s[2];
    for (int k = 0; k < 2; k++) search(sec_addr[k], &s[k]);
    int n = newest(s);
    if (n < 0 || get32(s[n].r + 12) != REC_V1) {  // maybe hidden: read every slot
        for (int k = 0; k < 2; k++) linear(sec_addr[k], &s[k], 0);
        n = newest(s);
        if (n >= 0) linear(sec_addr[n], &s[n], 1);
    }
    if (n < 0) {  // the first record goes to A, erased first (full, none of ours)
        sector = RTC_FLASH_A;
        slot   = REC_SLOTS;
        ours   = 0;
        return 0;
    }
    st.seq   = get32(s[n].r + 4);
    st.boots = get32(s[n].r + 8);
    st.mark  = ((uint64_t)get32(s[n].r + 20) << 32) | get32(s[n].r + 16);
    sector   = sec_addr[n];
    slot     = s[n].used;
    ours     = 1;
    return 1;
}

// ---- writing a record: begin, then step while the flash is busy ------------------

static uint8_t  w_rec[REC_LEN];
static uint32_t w_addr;
static int      w_erasing;  // the erase before the program runs
static int      w_verify;   // that erase done: read back, slot w_vslot next
static uint32_t w_vslot;
static int      w_efail;    // the erase failed: tried again after e_wait
static uint32_t e_wait;     // s: RTC_RETRY_S, doubled per failed erase to RTC_ERASE_MAX_S
static int      w_late;     // an erase or program timed out: the flash may still be at it
static int      w_recheck;  // a program timed out in slot: read it again before reuse

// 1 when no timed-out erase or program may still run: one status read
// while one may
static int late_done(void) {
    if (w_late && !flash_busy()) w_late = 0;
    return !w_late;
}

// the program done (r 0), timed out (-1) or refused (-2): 0, or -1. Done
// only when the slot reads back as the record written. A failed slot is
// used again while erased: no hole (scan). After a timeout nothing is read
// (late_done first), and the slot again before it is reused
static int prog_end(int r) {
    uint8_t back[REC_LEN];
    if (r == -1) {
        w_late    = 1;
        w_recheck = 1;
        return -1;
    }
    flash_read(w_addr, back, REC_LEN);
    if (r == 0 && memcmp(back, w_rec, REC_LEN) == 0) {
        slot++;
        ours = 1;
        return 0;
    }
    if (!erased(back)) slot++;
    return -1;
}

// 1: started; else as prog_end
static int prog_begin(void) {
    w_addr = sector + slot * REC_LEN;
    if (flash_program_start(w_addr, w_rec, REC_LEN) != 0) return prog_end(-2);
    return 1;
}

// the erase failed, timed out (r -1) or did not take: the sector stays
// full, none of ours, so the next write erases it again, after e_wait
// (each failure doubles it: a sector that never reads back erased is not
// worn out at one erase every RTC_RETRY_S)
static int erase_failed(int r) {
    w_erasing = 0;
    w_verify  = 0;
    w_efail   = 1;
    slot      = REC_SLOTS;
    e_wait    = (e_wait == 0) ? RTC_RETRY_S : (2 * e_wait < RTC_ERASE_MAX_S) ? 2 * e_wait : RTC_ERASE_MAX_S;
    if (r == -1) w_late = 1;
    return -1;
}

// a record with st's seq, boots and mark: 1 (started: put_step), 0 or -1
// (also while a timed-out erase or program may still run)
static int put_begin(void) {
    put32(w_rec + 0, REC_MAGIC);
    put32(w_rec + 4, st.seq);
    put32(w_rec + 8, st.boots);
    put32(w_rec + 12, REC_V1);
    put32(w_rec + 16, (uint32_t)st.mark);
    put32(w_rec + 20, (uint32_t)(st.mark >> 32));
    put32(w_rec + 24, 0);
    put32(w_rec + 28, fnv1a(w_rec, 28));
    w_erasing = 0;
    w_verify  = 0;
    w_efail   = 0;
    if (!late_done()) return -1;
    if (w_recheck) {  // the timed-out program may have landed after all
        uint8_t r[REC_LEN];
        w_recheck = 0;
        read_slot(sector, slot, r);
        if (!erased(r)) slot++;
    }
    if (slot >= REC_SLOTS) {
        // full: on to the other sector, erased first; but a sector with none
        // of ours is erased again, the other one holds the newest record
        if (ours) sector = (sector == RTC_FLASH_A) ? RTC_FLASH_B : RTC_FLASH_A;
        slot      = 0;
        ours      = 0;
        w_erasing = 1;
        if (flash_erase_start(sector) != 0) return erase_failed(-2);
        return 1;
    }
    return prog_begin();
}

// 1: still busy; 0: written; -1: failed. The erase done, every byte of the
// sector read back erased, VERIFY_SLOTS slots a step, then the program
static int put_step(void) {
    if (w_verify) {
        uint8_t r[REC_LEN];
        for (uint32_t k = 0; k < VERIFY_SLOTS && w_vslot < REC_SLOTS; k++, w_vslot++) {
            read_slot(sector, w_vslot, r);
            if (!erased(r)) return erase_failed(0);
        }
        if (w_vslot < REC_SLOTS) return 1;
        w_verify  = 0;
        w_erasing = 0;
        e_wait    = 0;
        return prog_begin();
    }
    int r = flash_poll();
    if (r == 1) return 1;
    if (w_erasing) {
        if (r != 0) return erase_failed(r);
        w_verify = 1;
        w_vslot  = 0;
        return 1;
    }
    return prog_end(r);
}

// The timestamps stay below the last mark written (#89): stored, read back
// from the flash, so no reboot starts below it. A write that fails leaves
// st.mark at that one, and is tried again every RTC_RETRY_S; meanwhile a
// clock past it holds the timestamps just below. held_ok: stored is above
// every timestamp yet (a write since the clock started at the old mark);
// not so after a boot whose record failed, or without a flash
static uint64_t stored;
static int      held_ok;
static uint64_t retry_sec;
static uint64_t m_keep;  // st.mark before the mark write in flight (st.writing)

// the mark write done: r 0, or -1 (st.mark back as it was, tried again
// RTC_RETRY_S after the clock now, e_wait after a failed erase)
static int mark_end(int r) {
    st.writing  = 0;
    st.flash_ok = (r == 0);
    if (st.flash_ok) {
        stored  = st.mark;
        held_ok = 1;
    } else {
        uint64_t sec;
        uint32_t nsec;
        clock_get(&sec, &nsec);
        st.mark   = m_keep;
        retry_sec = sec + (w_efail ? e_wait : RTC_RETRY_S);
    }
    st.stored = stored;
    return r;
}

// a new mark, now + RTC_AHEAD_S: 1 (started: mark_step), 0, or -1 (as
// mark_end). Without a flash only st.mark moves, as ever
static int mark_begin(uint64_t now) {
    m_keep  = st.mark;
    st.mark = now + RTC_AHEAD_S;
    st.seq++;
    if (!st.flash_id) return 0;
    int r = put_begin();
    if (r != 1) return mark_end(r);
    st.writing = 1;
    return 1;
}

// 1: still busy; else as mark_end
static int mark_step(void) {
    int r = put_step();
    return (r == 1) ? 1 : mark_end(r);
}

// ---- the persistent clock -------------------------------------------------------

void rtc_boot(void) {
    st.flash_ok = 0;
    st.boots    = 0;
    st.seq      = 0;
    st.flash_id = 0;
    st.stored   = 0;
    st.held     = 0;
    st.writing  = 0;
    st.busy     = 0;
    stored      = 0;
    held_ok     = 0;
    retry_sec   = 0;
    waiting     = 0;
    e_wait      = 0;
    w_late      = 0;  // the boot's first step waits for a busy flash
    w_recheck   = 0;
    phase       = P_SCAN;
}

// the clock started at start. again: the boot tried again after the
// flash stayed busy (st.busy), the clock already running: only forward
static void clock_start(int again) {
    uint64_t sec;
    uint32_t nsec;
    clock_get(&sec, &nsec);
    if (!again || start > sec) clock_set(start, 0);
    if (!again) {
        last_sec  = start;
        last_nsec = 0;
    }
    phase = P_READY;
}

// one step of the boot's flash work, none of them waiting for the flash
static void boot_step(void) {
    int again = st.busy;
    if (phase == P_SCAN) {
        // after a warm reboot the flash may still be busy: one status read a
        // step until it is done, BUSY_MS at most; then the mark is not read
        if (flash_busy()) {
            uint64_t now = clock_ms();
            if (!waiting) {
                waiting = 1;
                wait_t0 = now;
            }
            if (now - wait_t0 < BUSY_MS) return;
            waiting     = 0;
            st.busy     = 1;
            st.flash_id = 0;
            st.mark     = 0;
            st.stored   = 0;
            w_late      = 1;  // rtc_flash_wait: idle only when a status read says so
            start       = RTC_EPOCH_DEFAULT;
            stored      = start;  // the timestamps held below it: every boot starts at or above it
            held_ok     = 1;
            clock_start(again);
            if (!again) last_sec = start - 1;  // held: start - 1 onwards
            uint64_t sec;
            uint32_t nsec;
            clock_get(&sec, &nsec);
            retry_sec = sec + RTC_RETRY_S;
            return;
        }
        waiting     = 0;
        st.flash_id = (flash_init() == 0) ? flash_id() : 0;  // idle: no ID is no flash
        if (again && !st.flash_id) {  // it was busy, so it is there: held, tried again
            uint64_t sec;
            uint32_t nsec;
            clock_get(&sec, &nsec);
            retry_sec = sec + RTC_RETRY_S;
            phase     = P_READY;
            return;
        }
        stored    = 0;
        held_ok   = 0;
        retry_sec = 0;
        start     = RTC_EPOCH_DEFAULT;
        if (st.flash_id && scan()) {
            start  = st.mark;  // every older timestamp is below it
            stored = st.mark;
        }
        if (again) {  // the clock runs (only forward): the new mark from it, if past the old one
            uint64_t sec;
            uint32_t nsec;
            clock_get(&sec, &nsec);
            if (sec > start) start = sec;
        }
        st.boots++;
        st.mark = start + RTC_AHEAD_S;  // as a new mark: written before the clock starts
        st.seq++;
        if (st.flash_id) {
            int r = put_begin();
            if (r == 1) {
                phase = P_WRITE;
                return;
            }
            st.flash_ok = (r == 0);
        }
    } else if (phase == P_WRITE) {
        int r = put_step();
        if (r == 1) return;
        st.flash_ok = (r == 0);
    } else {
        return;
    }
    if (st.flash_id && st.flash_ok) {
        stored  = st.mark;
        held_ok = 1;
    } else if (st.flash_id) {
        // the record failed: the clock still starts at the old mark (above
        // every older timestamp), but the next boot starts there again; a
        // new mark is tried at once (after a failed erase: e_wait later)
        // and every RTC_RETRY_S (rtc_poll)
        st.mark = start;
    }
    st.stored = stored;
    st.busy   = 0;
    clock_start(again);
    if (st.flash_id && !st.flash_ok && w_efail) {
        uint64_t sec;
        uint32_t nsec;
        clock_get(&sec, &nsec);
        retry_sec = sec + e_wait;
    }
}

int rtc_ready(void) { return phase == P_READY; }

void rtc_ensure(void) {
    if (phase == P_OFF) rtc_boot();
    while (phase != P_READY) boot_step();
}

void rtc_flash_late(void) { w_late = 1; }

int rtc_flash_wait(void) {
    rtc_ensure();
    while (st.writing) mark_step();
    uint64_t t0 = clock_ms();
    while (!late_done()) {  // a timed-out erase or program, LATE_MS at most
        if (clock_ms() - t0 >= LATE_MS) break;
    }
    return !w_late;
}

void rtc_poll(void) {
    uint64_t sec;
    uint32_t nsec;
    if (phase != P_READY) {
        boot_step();
        return;
    }
    if (st.writing) {  // one status read
        mark_step();
        return;
    }
    clock_get(&sec, &nsec);
    if (st.busy) {  // the mark not read: the boot again once the flash is done
        if (sec >= retry_sec) {
            retry_sec = sec + RTC_RETRY_S;
            if (late_done()) phase = P_SCAN;
        }
        return;
    }
    // due: after a timeout, one status read a call until the flash is done
    if (sec + RTC_GUARD_S >= st.mark && sec >= retry_sec && late_done()) mark_begin(sec);
}

// SET_MS at most for the flash, after the boot's work (rtc_ensure): a mark
// in flight, a timed-out erase or program, then its own mark. Over it: -2,
// a mark of its own still in flight (rtc_poll steps it; it may land)
int rtc_set_time(uint64_t unix_seconds) {
    uint64_t sec;
    uint32_t nsec;
    rtc_ensure();
    if (st.busy) return -2;  // the mark not read: none written
    uint64_t t0 = clock_ms();
    while (st.writing) {
        mark_step();
        if (clock_ms() - t0 >= SET_MS) return -2;
    }
    while (!late_done()) {
        if (clock_ms() - t0 >= SET_MS) return -2;
    }
    clock_get(&sec, &nsec);
    if (unix_seconds <= sec) return -1;  // a peer keeps our newest timestamp
    int r = mark_begin(unix_seconds);
    while (r == 1) {
        if (clock_ms() - t0 >= SET_MS) return -2;
        r = mark_step();
    }
    if (r != 0) return -2;  // the mark not written: the clock stays below it
    clock_set(unix_seconds, 0);
    return 0;
}

const rtc_state_t *rtc_state(void) {
    rtc_ensure();
    return &st;
}

void rtc_now_tai64n(uint8_t ts[12]) {
    uint64_t sec;
    uint32_t nsec;
    rtc_ensure();
    rtc_poll();
    clock_get(&sec, &nsec);
    // below the last mark written, whatever the clock does (#89)
    st.held = held_ok && sec >= stored;
    if (st.held) {
        sec  = stored - 1;
        nsec = 0;
    }
    // strictly increasing, whatever the clock does
    if (sec < last_sec || (sec == last_sec && nsec <= last_nsec)) {
        sec  = last_sec;
        nsec = last_nsec + 1;
        if (nsec >= 1000000000u) {
            sec++;
            nsec = 0;
        }
    }
    if (held_ok && sec >= stored) {  // a billion of them in its last second: repeats
        sec  = last_sec;
        nsec = last_nsec;
    }
    last_sec  = sec;
    last_nsec = nsec;
    wg_tai64n(ts, sec, nsec);
}

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
