# SPDX-FileCopyrightText: 2026 Chili.CHIPS
#
# SPDX-License-Identifier: BSD-3-Clause

# Host test of the configuration in the flash (2.sw/app/config.c, #4), on
# Linux/WSL, ASan and UBSan, against an in-memory NOR flash (config_host.c):
#   make test      the CRC (KAT), save and boot round trips (empty, a key,
#                  63 peers and 64 routes), which copy loads (none, A, B,
#                  both, a sequence wrap, a newer one damaged, a newer major,
#                  a newer minor's item), items refused, peers with gaps and
#                  their encrypt routes, hand-made encrypt routes, a network
#                  not valid, power lost at every erase and program of a
#                  save, write-protected, a stuck erase, a stuck bit, no
#                  flash, a busy flash at boot, erase config, a save while
#                  the clock writes its mark; then the records byte for byte
#                  against cfg_ref.py (written from the format, on zlib)
#   make preload   the RTL bench's flash images (4.sim, UART_PRELOAD_TEST):
#                  build/flash_preload.hex (typical), build/flash_full.hex
APP    = ../../app
OUT    = build
CC     = gcc
SANITIZE ?= -fsanitize=address,undefined  # SANITIZE= builds without
OPT    ?= -O1  # the -O level (run-fw-qa.sh olevels: -O0 to -O2)
CFLAGS = $(OPT) -g -Wall -Wextra -DVPROC $(SANITIZE) -I. -I$(APP)
LIB    = $(addprefix $(APP)/,config.c rtc.c wg_session.c noise.c cookie.c xchacha20poly1305.c \
           blake2s.c hkdf.c curve25519.c x25519.c chacha20poly1305.c chacha20.c poly1305.c \
           string_bare.c network.c)

.PHONY: all test preload clean
all: test

$(OUT)/config_host: config_host.c csr_regs.h $(LIB) $(wildcard $(APP)/*.h)
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) config_host.c $(LIB) -o $@

test: $(OUT)/config_host
	$(OUT)/config_host
	$(OUT)/config_host ref > $(OUT)/c.txt
	python3 -I -B cfg_ref.py > $(OUT)/py.txt
	diff $(OUT)/c.txt $(OUT)/py.txt && echo "PASS config.c records = cfg_ref.py"

preload: $(OUT)/config_host
	$(OUT)/config_host preload typical $(OUT)/flash_preload.hex
	$(OUT)/config_host preload full $(OUT)/flash_full.hex

clean:
	rm -rf $(OUT)

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
