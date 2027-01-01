# SPDX-FileCopyrightText: 2026 Chili.CHIPS
#
# SPDX-License-Identifier: BSD-3-Clause

# Host test of the console's line editor (2.sw/app/uart.c, #102), on
# Linux/WSL, against a fake RX FIFO as uart.sv has it (console_host.c,
# which includes uart.c to see its state):
#   make test      a line over many calls, backspace, CR / LF / CR LF, the
#                  line limit, SOP, control bytes and ESC sequences dropped,
#                  a lost byte ("input lost", the rest of the paste dropped
#                  until quiet, also in chunks, then the prompt), the line
#                  and what was sent wiped, the prompt line shown again
#                  after other output, uart_ask running the work meanwhile
APP    = ../../app
OUT    = build
CC     = gcc
SANITIZE ?= -fsanitize=address,undefined  # SANITIZE= builds without
OPT    ?= -O1  # the -O level (run-fw-qa.sh olevels: -O0 to -O2)
CFLAGS = $(OPT) -g -Wall -Wextra $(SANITIZE) -I. -I$(APP)
LIB    = $(APP)/string_bare.c

.PHONY: all test clean
all: test

$(OUT)/console_host: console_host.c csr_regs.h $(LIB) $(APP)/uart.c $(APP)/uart.h $(APP)/timer.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) console_host.c $(LIB) -o $@

test: $(OUT)/console_host
	$(OUT)/console_host

clean:
	rm -rf $(OUT)

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
