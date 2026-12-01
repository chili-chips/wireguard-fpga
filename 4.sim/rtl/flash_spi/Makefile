# SPDX-FileCopyrightText: 2026 Chili.CHIPS
#
# SPDX-License-Identifier: BSD-3-Clause

# flash_spi + rtc unit bench (#30): make [SIM=verilator|icarus|janushdl], see ../sim.mk

VFLAGS = -Wno-PINCONNECTEMPTY -Wno-UNUSEDPARAM -Wno-UNUSEDSIGNAL -Wno-GENUNNAMED -Wno-DECLFILENAME \
         -Wno-UNDRIVEN -Wno-WIDTHEXPAND -Wno-WIDTHTRUNC -Wno-MULTIDRIVEN -Wno-BLKSEQ -Wno-CMPCONST
# flash_spi's SCK, clocks per half period (tb HALF_CLKS): 4 the hardware's,
# 2 the co-simulation's (the least flash_spi takes); e.g. make HALF_CLKS=2 OUT=output-h2
HALF_CLKS ?= 4
VFLAGS += -GHALF_CLKS=$(HALF_CLKS)
SRC_F  = tb.filelist
SRC    = tb.sv

include ../sim.mk

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
