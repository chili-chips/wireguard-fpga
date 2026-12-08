# SPDX-FileCopyrightText: 2026 Chili.CHIPS
#
# SPDX-License-Identifier: BSD-3-Clause

# dpe_switch system bench: make [SIM=verilator], see ../sim.mk and tb.sv

VFLAGS = -Wno-PINCONNECTEMPTY -Wno-UNUSEDPARAM -Wno-UNUSEDSIGNAL -Wno-GENUNNAMED -Wno-DECLFILENAME -Wno-UNOPTFLAT
# dpe_switch's PASS_AHEAD (1, its default: a bypass frame may pass packets in
# the core; 0: frames leave in arrival order, and the checks demand that)
PASS_AHEAD ?= 1
VFLAGS += -GPASS_AHEAD=$(PASS_AHEAD)
ORDER   = $(if $(filter 1,$(PASS_AHEAD)),flow,)
SRC_F  = tb.filelist
SRC    = tb.sv
PLAIN  = ../dpe_wg_encryptor/plaintext_mix.pcap

include ../sim.mk

# the input, built from the plaintext before the run (JanusHDL's sim does
# not go through compile)
compile sim: $(OUT)/sys_in.pcap
$(OUT)/sys_in.pcap: sys_check.py ../wg_check.py $(PLAIN)
	@mkdir -p $(OUT)
	python3 sys_check.py gen $(PLAIN) $@

# Throughput: N frames of CASE back to back, no stalls (tb.sv PERF); prints
# the clocks per frame, in and out, and checks the output byte for byte, in
# order (PASS_AHEAD 1: each flow in order, sys_check.py flow; SAME=overtake:
# and some frame passed another flow's). PERF_PCT: the throttles (stalls).
#   make perf CASE=mix100 PERF_PCT=60
#   make perf CASE=dec1420      CASE: enc|dec|mix|ena|dea|alt|rpl|byp|bye, inner IPv4 bytes
#   PASS_AHEAD=0                bypass frames wait: frames out in arrival order
# It leaves a PERF build in $(OUT)/; make sim builds the normal bench again.
CASE ?= enc1420
N    ?= 24
# in order, but where a case has bypass frames that may pass (mix, byp, bye, alt)
SAME ?= $(if $(filter mix% byp% bye% alt%,$(CASE)),$(ORDER),)
PERF_PCT ?= 100
.PHONY: perf
perf: unpack
	@mkdir -p $(OUT)
	python3 sys_check.py perf $(PLAIN) $(CASE) $(N) $(OUT)/perf_in.pcap $(OUT)/perf_want.pcap
	$(MAKE) compile VFLAGS="$(VFLAGS) -GPASS_PCT=$(PERF_PCT) -GPERF=1"
	cp $(OUT)/perf_in.pcap $(OUT)/sys_in.pcap
	cd $(OUT) && $(MAKE) -j$(NPROC) -f V$(TB_NAME).mk V$(TB_NAME) && ./V$(TB_NAME) | tee sim.log
	@rm -f $(OUT)/sys_in.pcap  # make sim makes its own again
	@grep -q "RESULT: FAIL" $(OUT)/sim.log && exit 1; \
	python3 sys_check.py same $(OUT)/sys_out.pcap $(OUT)/perf_want.pcap $(SAME)
	@grep "^PERF" $(OUT)/sim.log

# The core takes key and nonce with each packet's first beat (#32): packets
# of other peers back to back and overlapping in the core, each direction
# (ena, dea), both directions interleaved (alt), and a replay in the core
# together with its original (rpl, #79). Then bypass frames passing packets
# in the core, each flow in order (byp: the decryptor's, bye: the
# encryptor's; PASS_AHEAD), mixed traffic (mix: since the encryptor sends a
# frame only once its tag is in, both directions take about as long, so
# mixed frames leave in order), also with stalls on both sides. Each a perf
# run, checked byte for byte.
.PHONY: overlap
overlap:
	$(MAKE) perf CASE=ena1420
	$(MAKE) perf CASE=dea1420
	$(MAKE) perf CASE=ena100
	$(MAKE) perf CASE=dea100
	$(MAKE) perf CASE=alt300
	$(MAKE) perf CASE=rpl200
	$(MAKE) perf CASE=byp1420 SAME=overtake
	$(MAKE) perf CASE=bye20 SAME=overtake
	$(MAKE) perf CASE=bye1420 SAME=overtake
	$(MAKE) perf CASE=mix20
	$(MAKE) perf CASE=mix1420
	$(MAKE) perf CASE=byp100 PERF_PCT=60
	$(MAKE) perf CASE=mix100 PERF_PCT=60
	$(MAKE) perf CASE=mix20 PASS_AHEAD=0

CHECK = @grep -q "RESULT: FAIL" $(OUT)/sim.log && exit 1; \
	python3 sys_check.py check $(PLAIN) $(OUT)/sys_out.pcap $(OUT)/sys_meta.txt $(OUT)/sys_drops.txt $(ORDER) \
	&& echo "RESULT: PASS (dpe_switch: encrypted, decrypted, routed, dropped)" \
	|| { echo "RESULT: FAIL ($(OUT)/sys_out.pcap, sys_meta.txt, see above)"; exit 1; }

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
