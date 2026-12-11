# SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba
#
# SPDX-License-Identifier: BSD-3-Clause

#==========================================================================
# RTL-only simulation: the real soc_cpu RTL that 1.hw/top.filelist selects
# (PicoRV32 or eduBOS5) runs the firmware, built from 2.sw into obj/sw_build
# (SW_MAIN=<main.cpp folder> for another one). VProc only drives the sim
# control and the UDP/IPv4 BFMs (nodes 1-4). This is MakefileVProc.mk with
# CPU=rtl; see README.md, "RTL-Only Simulation".
#
#   make sim                                  build and run
#   make sim SW_MAIN=../2.sw/tests/store_stress TIMEOUTUS=7000 \
#            USRSIMOPTS="-GUART_BUS_STRESS_N=4"
#   make wave                                 build, run, then WaveCrux
#   make clean
#==========================================================================

VPROCMK := $(MAKE) --no-print-directory -f MakefileVProc.mk CPU=rtl

.PHONY: all sim compile wave clean

all: sim

sim:
	@$(VPROCMK) run

compile:
	@$(VPROCMK) all

wave:
	@$(VPROCMK) gui

clean:
	@$(VPROCMK) clean

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
