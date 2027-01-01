# SPDX-FileCopyrightText: 2026 Chili.CHIPS
#
# SPDX-License-Identifier: BSD-3-Clause

# Host test of the clock's high-water mark in the flash (2.sw/app/rtc.c), on
# Linux/WSL, against an in-memory NOR flash (rtc_host.c):
#   make test      first boot, reboots, both sector switches, a torn slot,
#                  a failed program, seq wrap, no flash, a torn clock read,
#                  the boot's flash work in the background (a busy flash,
#                  the erase path, the time needed before it is done), the
#                  main loop's marks in the background (one status read a
#                  call), a stuck program and a stuck erase (a sector
#                  switch), a program landing after its timeout (then a
#                  clock set, the boot's retry), a write-protected flash,
#                  programs that leave garbage (over 2 x 128 tries), a bad
#                  status read, an older firmware's runs of holes, the binary
#                  search against the full scan on random flash states, a
#                  failing mark write (#89: at boot, rtc_poll, clock set),
#                  a failing erase backing off, the erase read-back in steps,
#                  a warm reboot with the flash busy (an erase, a program,
#                  the read-back, busy past 2 s), rtc_flash_wait's answer,
#                  the clock set's 2 s bound, a torn erase, the monotonic
#                  clock across the clock's jumps (a busy boot, its retry,
#                  a clock set), a retry that reads no ID, a boot's failed
#                  erase backing off, a busy boot's retry over an hour late;
#                  and that only rtc.c touches csr.rtc
APP    = ../../app
OUT    = build
CC     = gcc
SANITIZE ?= -fsanitize=address,undefined  # SANITIZE= builds without
OPT    ?= -O1  # the -O level (run-fw-qa.sh olevels: -O0 to -O2)
CFLAGS = $(OPT) -g -Wall -Wextra $(SANITIZE) -I. -I$(APP)
# a csr.rtc access: CSR_REG32(rtc.sec_lo), CSR_GET (rtc.nsec, ...)
RTC_CSR = CSR_[A-Z0-9_]*[[:space:]]*\([[:space:]]*rtc[.[]

.PHONY: all test clean rtc-csr
all: test

$(OUT)/rtc_host: rtc_host.c csr_regs.h $(APP)/rtc.c $(APP)/rtc.h $(APP)/flash.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) rtc_host.c $(APP)/rtc.c -o $@

# nothing reads or sets the clock but rtc.c: the others go through
# rtc_get & co., which wait for its start at the mark (rtc_ensure)
rtc-csr:
	@if grep -n -E '$(RTC_CSR)' $(APP)/*.c $(APP)/*.cpp $(APP)/*.h | grep -v '^$(APP)/rtc\.c:'; then \
	  echo "FAIL csr.rtc used outside rtc.c"; exit 1; fi
	@echo "csr.rtc: only in rtc.c"

test: rtc-csr $(OUT)/rtc_host
	$(OUT)/rtc_host

clean:
	rm -rf $(OUT)

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
