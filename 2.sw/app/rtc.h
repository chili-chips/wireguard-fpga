// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// The real-time clock (#30): csr.rtc (1.hw/ip.infra/rtc.sv), and a clock
// that only goes forward, also across a reboot, for the TAI64N timestamps
// of handshake initiations. There is no battery-backed clock: a high-water
// mark in the configuration flash, kept an hour ahead of the clock, is
// where the clock starts after a reboot. The scheme: 2.sw/README.md,
// "Timestamps across a reboot".
//==========================================================================

#ifndef RTC_H
#define RTC_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>

// the two flash sectors of the records: the top 8 KiB of the 16 MiB, far
// above the bitstream (xc7a200t: 9,730,652 bytes at most, to 0x947A5C)
#define RTC_FLASH_A       0xFFE000u
#define RTC_FLASH_B       0xFFF000u
#define RTC_EPOCH_DEFAULT 1767225600ull  // 2026-01-01 00:00:00 UTC: an empty flash
#define RTC_AHEAD_S       3600u          // the mark this far ahead of the clock
#define RTC_GUARD_S       60u            // a new mark when the clock is this close
#define RTC_RETRY_S       10u            // a failed mark write tried again this often
#define RTC_ERASE_MAX_S   600u           // a failing erase: again after 10, 20, 40 s ..., this at most

// the clock: seconds and nanoseconds, one atomic read (after rtc_ensure)
void rtc_get(uint64_t *sec, uint32_t *nsec);

typedef struct {
    uint32_t flash_id;  // 0: no flash, the clock does not survive a reboot
    int      flash_ok;  // the last record write worked
    uint32_t boots;     // boots counted in the flash (1 on the first)
    uint32_t seq;       // records written, ever
    uint64_t mark;      // the high-water mark, seconds (the last written, after a failure)
    uint64_t stored;    // the last mark written, read back (0: none, or no flash)
    int      held;      // the clock is past stored: timestamps held just below it
    int      writing;   // a new mark's write in flight (rtc_poll steps it)
    int      busy;      // the flash busy past the boot's wait: the mark not read
} rtc_state_t;

// At boot: rtc_boot() only arms the boot's flash work; rtc_poll() (the main
// loop) runs it in steps, none waiting for the flash: the scan for the last
// record, the next record written (boots + 1, mark + an hour; the erase and
// the program polled), then the clock started at the old mark
// (RTC_EPOCH_DEFAULT without a flash). Every reader of the clock (rtc_get,
// rtc_now_*, rtc_set_time, rtc_state) first finishes that work
// (rtc_ensure): none sees the clock before it starts at the mark. A flash
// still busy from before a warm reboot is waited for, 2 s at most; busy
// after that (st.busy), it is not read: the clock starts at
// RTC_EPOCH_DEFAULT with the timestamps held below it, no mark is written,
// and the boot is tried again every RTC_RETRY_S. Only an ID read while the
// status says idle means no flash
void rtc_boot(void);
int  rtc_ready(void);   // the boot's flash work done, the clock started
void rtc_ensure(void);  // finish it now, waiting for the flash
// Call often (the main loop): the boot's next step, then a new mark before
// the clock reaches it, also never waiting for the flash: the write started,
// then one status read per call until it is done
void rtc_poll(void);
// Finish the boot's work and a mark's write in flight, then wait up to 2 s
// for a timed-out erase or program: before another use of the flash (CLI
// flash id, reboot). 1: the flash idle; 0: still busy, leave it alone
int  rtc_flash_wait(void);
// Another user of the flash (config.c) timed out on an erase or program
// that may still run: no write of the clock's starts until a status read
// says the flash is done (as after a timeout of its own)
void rtc_flash_late(void);
// The timestamps (rtc_now_tai64n) stay below the last mark written (#89),
// written meaning read back from the flash as written, so a reboot never
// starts below them: a mark write that fails is tried again every
// RTC_RETRY_S, and a clock that passes the stored mark meanwhile holds
// them just below it. The one exception: a boot whose record fails starts
// at the old mark, the last one written, as before (st.flash_ok 0: the
// next boot may repeat its timestamps), and tries again at once.
// Set the time (the operator's): only forward. It waits for the flash (a
// mark in flight, then its own: the answer needs it), 2 s at most in all.
// 0, -1 (behind the clock), or -2 (the new mark not written in time, or
// the flash not read: the clock stays; with a flash only). A refused mark
// still in flight may land later: that only moves the mark forward, where
// the next boot starts
int  rtc_set_time(uint64_t unix_seconds);
const rtc_state_t *rtc_state(void);

// TAI64N of now, strictly increasing, also across a reboot (with a flash)
void rtc_now_tai64n(uint8_t ts[12]);

// The monotonic clock, for the timers: the clock less all its jumps (the
// boot's start at the mark, its retry after a busy flash, rtc_set_time),
// so it never jumps; only its differences mean anything. No rtc_ensure:
// it needs no mark
void     rtc_mono(uint64_t *sec, uint32_t *nsec);
uint64_t rtc_mono_ms(void);

#ifdef __cplusplus
}
#endif

#endif  // RTC_H

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
