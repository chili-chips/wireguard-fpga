# SPDX-FileCopyrightText: 2026 Chili.CHIPS
#
# SPDX-License-Identifier: BSD-3-Clause

#==========================================================================
# Shared rules of the block-level benches. A bench Makefile sets
#   VFLAGS  its Verilator warning options
#   SRC_F   its file lists (paths, read with -f)
#   SRC     its other sources, tb.sv last
# then includes this file. SIM picks the simulator:
#   make                  Verilator (default)
#   make SIM=icarus       Icarus Verilog (iverilog -g2012, vvp)
#   make SIM=janushdl     JanusHDL (jhdl 0.31 or later)
# Each simulator builds and runs in OUT (default output/): sim.log, wave.fst.
# With Verilator (2-state) each register without a reset or an initial value
# starts at a random value, so a missing reset shows. The seed is printed at
# the start: SEED=<n> repeats a run, SEED=off starts them at 0. JanusHDL
# (4-state) runs with --xprop merge, so an if or case on X shows too
# (XPROP=standard: as the standard has it), and --strict (JHDL_FLAGS).
# STREAM_DECRYPT=1 (a bench with a crypto core): streaming decrypt (top_pkg
# TOP_STREAM_DECRYPT): tb's STREAM_DECRYPT parameter 1, and every core
# netlist the file lists name taken in its streaming build,
# soc/<core>.stream.v (build.py --decrypt-stream: the decrypt and the shared
# core; the encrypt core has none).
# PLUSARGS reach the simulation (e.g. PLUSARGS=+trng_rings=1); the -G options
# in VFLAGS set tb's parameters on every simulator. TIMESCALE is
# 1ns/1ns unless a bench sets another: no `timescale in our HDL, the command
# line gives it.
#==========================================================================

SHELL   := /bin/bash
.SHELLFLAGS := -o pipefail -c
SIM     ?= verilator
TB_NAME ?= tb
# a bench may need a finer one (trng: 1ns/1ps)
TIMESCALE ?= 1ns/1ns
# the build and run folder, output or output-<name>, in the bench folder (the
# benches read ../<file>): runs of one bench side by side each have their own
# (run-regression.sh). Not from the environment: make clean deletes it
OUT      = output
ifneq ("1:$(filter output output-%,$(OUT))$(findstring /,$(OUT))", "$(words $(OUT)):$(OUT)")
  $(error OUT must be output or output-<name> (got "$(OUT)"))
endif
BLD_DIR ?= $(CURDIR)/../../../3.build
HW_SRC  ?= $(CURDIR)/../../../1.hw
SIM_SRC ?= $(CURDIR)/../../../4.sim
export BLD_DIR HW_SRC SIM_SRC TB_NAME

# STREAM_DECRYPT=1: the file lists as one, the cores' streaming netlists in
STREAM_DECRYPT ?= 0
ifeq ($(STREAM_DECRYPT),1)
  override VFLAGS += -GSTREAM_DECRYPT=1
  STREAM_SRC_F := $(SRC_F)
  SRC_F      := $(OUT)/stream.filelist
endif

# The file lists with their variables expanded, for Icarus and JanusHDL
EXPAND   = sed -e 's|$${HW_SRC}|$(HW_SRC)|g' -e 's|$${BLD_DIR}|$(BLD_DIR)|g' \
               -e 's|$${SIM_SRC}|$(SIM_SRC)|g'
SRC_ABS  = $(abspath $(SRC))
# tb's parameters, NAME=VALUE: the -G options in VFLAGS (Verilator's), also
# given to Icarus (-P) and JanusHDL (-g)
TOP_PARAMS = $(patsubst -G%,%,$(filter -G%,$(VFLAGS)))
TOP_DUMMY_F = $(OUT)/top.DUMMY.filelist  # see its rule below

# A bench with a scoreboard prints RESULT: PASS or RESULT: FAIL; FAIL fails
# the make. A bench without one passes when its simulator ends without error.
CHECK    = @! grep -q "RESULT: FAIL" $(OUT)/sim.log
# 1 to 32768, another one in each run
ifndef SEED
  SEED := $(shell echo $$((RANDOM + 1)))
endif
RANDARGS = $(if $(filter off,$(SEED)),,+verilator+rand+reset+2 +verilator+seed+$(SEED))
# the generated C++ built in parallel
NPROC   ?= $(shell nproc 2>/dev/null || echo 1)

.PHONY: all clean unpack compile sim wave
all: clean sim

clean:
	rm -rf $(OUT)

$(OUT)/files.f: $(SRC_F)
	@mkdir -p $(OUT)
	@for f in $(SRC_F); do $(EXPAND) $$f; done > $@

$(OUT)/stream.filelist: $(STREAM_SRC_F)
	@mkdir -p $(OUT)
	@sed -e 's,\(/pypeline_build/soc/chacha20poly1305_\(decrypt\|encrypt_decrypt_shared\)\)\.v$$,\1.stream.v,' $(STREAM_SRC_F) > $@

# top.filelist with the DUMMY switch (the fixed crossbar) in place of the
# WireGuard data path, for a bench that sets SRC_F = $(TOP_DUMMY_F)
$(TOP_DUMMY_F): $(HW_SRC)/top.filelist
	@mkdir -p $(OUT)
	@sed -e 's|^#\(.*/dpe_switch\.DUMMY\.sv\)$$|\1|' \
	     -e '/pypeline_build\/soc\/\|\/lkup_route_mem\.sv\|\/lkup_egress\.sv\|\/lkup_peer_table\.sv\|\/lkup_if\.sv\|\/dpe_if_pipeline\.sv\|\/dpe_wg_[a-z]*\.sv\|\/dpe_switch\.sv/s|^|#|' \
	     $< > $@

# A generated core is kept gzip'd (3.build/pypeline_build/soc/*.v.gz): unpack each
# .v the file lists name that has a newer .v.gz next to it
unpack: $(SRC_F)
	@for f in $$(for l in $(SRC_F); do $(EXPAND) $$l; done | grep -E '\.v$$'); do \
	  if [ -f "$$f.gz" ] && [ ! "$$f" -nt "$$f.gz" ]; then gunzip -c "$$f.gz" > "$$f"; fi; \
	done

#------------------------
ifeq ($(SIM),verilator)

compile: unpack
	verilator $(VFLAGS) --cc --timing --trace-fst --trace-structs \
		--timescale $(TIMESCALE) --exe versimSV.cpp --Mdir ./$(OUT) \
		../waivers.vlt +define+SIM_ONLY \
		$(addprefix -f ,$(SRC_F)) $(SRC) --top-module $(TB_NAME)

sim: compile
	cd $(OUT) && $(MAKE) -j$(NPROC) -f V$(TB_NAME).mk V$(TB_NAME) && \
		{ echo "SEED=$(SEED)"; ./V$(TB_NAME) $(RANDARGS) $(PLUSARGS); } | tee sim.log
	$(CHECK)

#------------------------
else ifeq ($(SIM),icarus)

compile: unpack $(OUT)/files.f
	echo "+timescale+$(TIMESCALE)" > $(OUT)/icarus.cmd
	iverilog -g2012 -DSIM_ONLY -o $(OUT)/$(TB_NAME).vvp \
		$(addprefix -P$(TB_NAME).,$(TOP_PARAMS)) \
		-s $(TB_NAME) -s sim_dump -c $(OUT)/icarus.cmd -c $(OUT)/files.f \
		$(SRC) ../sim_dump.sv

sim: compile
	cd $(OUT); vvp -n $(TB_NAME).vvp -fst $(PLUSARGS) | tee sim.log
	$(CHECK)

#------------------------
else ifeq ($(SIM),janushdl)

# jhdl stops a run over 4 GiB; the decryptor's, with its waves, takes more
JHDL_MAX_MEMORY ?= 8G
export JHDL_MAX_MEMORY
# an if or case on X takes both ways and merges them (X where they differ), and
# the run ends with a list of those conditions (jhdl 0.23 or later)
XPROP ?= merge
# code IEEE 1800 forbids is an error, also where its meaning is clear (without
# --strict: a warning, simulated as written)
JHDL_FLAGS ?= --strict

compile: unpack $(OUT)/files.f
	jhdl --elaborate-only --top $(TB_NAME) --timescale $(TIMESCALE) +define+SIM_ONLY \
		$(addprefix -g,$(TOP_PARAMS)) --xprop $(XPROP) $(JHDL_FLAGS) -f $(OUT)/files.f $(SRC)

sim: unpack $(OUT)/files.f
	cd $(OUT); jhdl --top $(TB_NAME) --timescale $(TIMESCALE) +define+SIM_ONLY \
		$(addprefix -g,$(TOP_PARAMS)) --xprop $(XPROP) $(JHDL_FLAGS) -f files.f $(SRC_ABS) --fst wave.fst \
		$(PLUSARGS) | tee sim.log
	$(CHECK)

#------------------------
else
  $(error SIM must be verilator, icarus or janushdl (got "$(SIM)"))
endif

#------------------------
# the waveform in WaveCrux (under WSL, its Windows .exe works too:
# WAVECRUX=/mnt/d/1.Tools/WaveCrux/wavecrux_pro.exe)
WAVECRUX ?= wavecrux
wave:
	@case "$(WAVECRUX)" in *.exe) w=$$(wslpath -w $(OUT)/wave.fst);; *) w=$(OUT)/wave.fst;; esac; \
	    "$(WAVECRUX)" "$$w" >/dev/null 2>&1 &

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
