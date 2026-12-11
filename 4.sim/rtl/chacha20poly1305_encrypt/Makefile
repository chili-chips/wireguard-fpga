# SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba
#
# SPDX-License-Identifier: BSD-3-Clause

# chacha20poly1305_encrypt block-level bench: make [SIM=verilator|icarus|janushdl], see ../sim.mk

VFLAGS = -Wno-PINCONNECTEMPTY -Wno-UNUSEDPARAM -Wno-GENUNNAMED -Wno-DECLFILENAME -Wno-UNOPTFLAT
SRC_F  = tb.filelist
SRC    = tb.sv

# the C core has no reset and stays as it is: it needs its registers at 0
SEED   = off

include ../sim.mk

# the bench prints RESULT: PASS or RESULT: FAIL; a run without PASS fails too
CHECK = @grep -q "RESULT: PASS" $(OUT)/sim.log && ! grep -q "RESULT: FAIL" $(OUT)/sim.log

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
