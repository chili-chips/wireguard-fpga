# SPDX-FileCopyrightText: 2026 Chili.CHIPS
#
# SPDX-License-Identifier: BSD-3-Clause

# Host test of the ARP cache (2.sw/app/network.c: the data plane's neighbor
# table, #82), on Linux/WSL, the platform faked (network_host.c):
#   make test      learning from ARP, misses and their ARP requests (one a
#                  second), pending entries, collisions, the write and request
#                  budgets, ages, a DPE that does not drain
APP    = ../../app
OUT    = build
CC     = gcc
SANITIZE ?= -fsanitize=address,undefined  # SANITIZE= builds without
OPT    ?= -O1  # the -O level (run-fw-qa.sh olevels: -O0 to -O2)
CFLAGS = $(OPT) -g -Wall -Wextra $(SANITIZE) -I. -I$(APP)
LIB    = $(APP)/network.c $(APP)/string_bare.c

.PHONY: all test clean
all: test

$(OUT)/network_host: network_host.c csr_regs.h $(LIB) $(APP)/network.h $(APP)/ethernet.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) network_host.c $(LIB) -o $@

test: $(OUT)/network_host
	$(OUT)/network_host

clean:
	rm -rf $(OUT)

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
