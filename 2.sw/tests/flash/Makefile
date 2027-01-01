# SPDX-FileCopyrightText: 2026 Chili.CHIPS
#
# SPDX-License-Identifier: BSD-3-Clause

# Host test of the flash driver (2.sw/app/flash.c), on Linux/WSL, against a
# model of csr.flash and the flash (flash_host.c):
#   make test      a clean start (ID, program, erase); a CPU reset in the
#                  middle of a command (chip select still on): in a page
#                  program's address, in its data, with a byte in flight,
#                  flash_busy, flash_init, flash_read or flash_poll first
APP    = ../../app
OUT    = build
CC     = gcc
SANITIZE ?= -fsanitize=address,undefined  # SANITIZE= builds without
OPT    ?= -O1  # the -O level (run-fw-qa.sh olevels: -O0 to -O2)
CFLAGS = $(OPT) -g -Wall -Wextra $(SANITIZE) -I. -I$(APP)

.PHONY: all test clean
all: test

$(OUT)/flash_host: flash_host.c csr_regs.h $(APP)/flash.c $(APP)/flash.h $(APP)/timer.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) flash_host.c $(APP)/flash.c -o $@

test: $(OUT)/flash_host
	$(OUT)/flash_host

clean:
	rm -rf $(OUT)

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
