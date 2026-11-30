# SPDX-FileCopyrightText: 2026 Chili.CHIPS
#
# SPDX-License-Identifier: BSD-3-Clause

# dpe_switch system bench: make [SIM=verilator], see ../sim.mk and tb.sv

VFLAGS = -Wno-PINCONNECTEMPTY -Wno-UNUSEDPARAM -Wno-UNUSEDSIGNAL -Wno-GENUNNAMED -Wno-DECLFILENAME -Wno-UNOPTFLAT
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
# the clocks per frame, in and out, and checks the output byte for byte.
#   make perf CASE=dec1420      CASE: enc|dec|mix and the inner IPv4 bytes
# It leaves a PERF build in $(OUT)/; make sim builds the normal bench again.
CASE ?= enc1420
N    ?= 24
.PHONY: perf
perf: unpack
	@mkdir -p $(OUT)
	python3 sys_check.py perf $(PLAIN) $(CASE) $(N) $(OUT)/perf_in.pcap $(OUT)/perf_want.pcap
	$(MAKE) compile VFLAGS="$(VFLAGS) -GPASS_PCT=100 -GPERF=1"
	cp $(OUT)/perf_in.pcap $(OUT)/sys_in.pcap
	cd $(OUT) && $(MAKE) -j$(NPROC) -f V$(TB_NAME).mk V$(TB_NAME) && ./V$(TB_NAME) | tee sim.log
	@rm -f $(OUT)/sys_in.pcap  # make sim makes its own again
	@grep -q "RESULT: FAIL" $(OUT)/sim.log && exit 1; \
	python3 sys_check.py same $(OUT)/sys_out.pcap $(OUT)/perf_want.pcap
	@grep "^PERF" $(OUT)/sim.log

CHECK = @grep -q "RESULT: FAIL" $(OUT)/sim.log && exit 1; \
	python3 sys_check.py check $(PLAIN) $(OUT)/sys_out.pcap $(OUT)/sys_meta.txt $(OUT)/sys_drops.txt \
	&& echo "RESULT: PASS (dpe_switch: encrypted, decrypted, routed, dropped)" \
	|| { echo "RESULT: FAIL ($(OUT)/sys_out.pcap, sys_meta.txt, see above)"; exit 1; }

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
