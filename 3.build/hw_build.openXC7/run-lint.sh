#!/bin/bash
# SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba
#
# SPDX-License-Identifier: BSD-3-Clause
#
# Lint of the RTL of top (1.hw/top.filelist, via sources.sh) and of the DPE
# blocks inside dpe_switch (BLOCK_TOPS in sources.sh, each also a top of its
# own, through its wrapper when it has axis_if ports). The phases and their
# rules are qa-kit's (qa-kit/lint/lint-lib.sh, the same in every repo): tags,
# verilator, yosys, reset, init, ram, iob, strobe, checkrtl, slang, verible;
# the kit module vivado adds cdc, check-timing and methodology (one Vivado
# synthesis, about 3 min; not in CI). This file is wireguard-fpga's
# configuration of it, and its own phases:
#   ghdl       GHDL analysis and elaboration (VHDL-2008) of the Pypeline
#              ChaCha20-Poly1305 core, 3.build/pypeline_build, as VHDL that
#              pypelinec --no_synth generates (combinational, no Vivado)
#   ghdl-verilator
#              the same VHDL converted to Verilog by Yosys' GHDL plugin, then
#              Verilator --lint-only with its default warnings
# and its additions to the kit's phases:
#   tags       also the crypto core netlist top.filelist lists against
#              top_pkg's core profile (check-core-profile.py), and every
#              external_lib file, also one no file list names
#   reset      also eduBOS5 alone with RV32M and the counters, and the
#              netlist of the generated crypto core
#   init       also eduBOS5 alone
#   checkrtl   the third-party data registers (-data) and the clock buffers
#              (-clock-buffers) below; top.xdc is the reference of rule sdc
#
# usage:  bash run-lint.sh [phase ...]    default: all phases
#         VIEW=sim bash run-lint.sh        the simulation view (SIM_ONLY)
#         CPU=edubos5 bash run-lint.sh     the other CPU (picorv32 or edubos5;
#                                          default: the one top.filelist lists)
#         LINT_TOPS="top ..." bash run-lint.sh   (default: top and BLOCK_TOPS)
# A phase whose tool is not found is skipped, and a skipped phase fails the
# run (LINT_ALLOW_SKIP=1 accepts it outside CI), so CI names the phases it
# has tools for. Tools: the kit's, and GHDL, GHDL_YOSYS (+ GHDL_YOSYS_ARGS,
# default "-m ghdl"), PYPELINEC (PipelineC's src/pypelinec), VIVADO.
# PYPELINE_TOP selects the Pypeline top (default: the shared encrypt/decrypt
# one). The generated ChaCha20-Poly1305 cores are black boxes (gen_core_bb.py),
# as in run-leq.sh; a clocked shell in the checkrtl phase (checkrtl_models).
#
# external_lib (our fork of Alex Forencich's verilog-ethernet and
# verilog-axis) is linted like our own RTL. PicoRV32 is linted as third party:
# its Verilator and slang warnings are waived, the Yosys check findings stay.
# Waivers: inline .PIN (/*LINT:OK*/), and run-lint-waivers.txt.

set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
. "$HERE/sources.sh"
. "${QA_KIT:-$REPO/qa-kit}/lint/lint-lib.sh"

# own_rtl of sources.sh takes 1.hw and 3.build; the kit calls it with 1.hw
eval "wg_own_rtl() $(declare -f own_rtl | tail -n +2)"
own_rtl() { wg_own_rtl "$1" bld | grep -v /pypeline_build/soc/; }

LINT_TOPS=${LINT_TOPS:-top $BLOCK_TOPS}
LINT_RTL=1.hw
LINT_PATH_RE='1\.hw|bld'
INC_DIRS=bld/sw_build
LINT_DEFINES_chip="SYNTHESIS SYN_YOSYS_BUG"
LINT_DEFINES_sim="SIM_ONLY SYN_YOSYS_BUG"
LINT_THIRD_PARTY='cpu\.PICORV32/|csr_build/'
LINT_VLT='lint_off -file "*/cpu.PICORV32/*"'
LINT_MODULES=vivado
LINT_EXTRA_PHASES="ghdl ghdl-verilator"
CHIP_TOPS=top
RAM_FAMILIES=xilinx
XILINX_PRIMS="PLLE2_BASE BUFG IBUFGDS BUFGCTRL ODDR DSP48E1 STARTUPE2 LUT1 LUT2"
LINT_CHECKRTL_MIN_CLOCKS=1
lint_checkrtl_min_clocks() { [ "$1" = top ] && echo 2 || echo 1; }  # the block tops have one clock
# the data registers of third-party code checkrtl takes for control, as design
# names (the module forms find nothing in the flattened netlist). Each was read
# against its users: looked at only under its valid, or in a state that comes
# after its load, or (PicoRV32) steering only data whose per-operation clear
# opt_dff makes a reset pin. Only BUFG and IBUFGDS pass a clock on (BUFGMUX
# has a model)
LINT_CHECKRTL_ARGS="-clock-buffers BUFG,IBUFGDS"
LINT_CHECKRTL_DATA="*.g_skid.m_axis_tdata_reg *.axis_gmii_rx_inst.gmii_rxd_d?
  *.pcpi_div.dividend *.pcpi_div.divisor *.pcpi_mul.rs1"
top_sdc() { [ "$2" = top ] && echo 1.hw/constraints/top.xdc; return 0; }
top_sdc_cat() { cat "$1/1.hw/constraints/top.xdc"; }

CORES="chacha20poly1305_encrypt_decrypt_shared"
PART=xc7a200tfbg484-2

# the files of one top: the design, and for a block top its own files
top_rtl() {
  design_rtl "$1" bld | grep -v /pypeline_build/soc/
  [ "$2" = top ] || block_rtl "$2" "$1"
}

lint_copy() {
  rm -rf 1.hw bld pypeline pypeline.failed ghdl.work || return 1
  (cd "$REPO" && cp -r --parents 1.hw/top.filelist 1.hw/top.sv 1.hw/top_pkg.sv 1.hw/fpgatech_lib \
     1.hw/external_lib 1.hw/ip.* 1.hw/constraints "$W/") || return 1
  mkdir -p bld/csr_build/generated-files bld/sw_build
  cp "$REPO"/3.build/csr_build/generated-files/{csr_pkg,csr}.sv bld/csr_build/generated-files/ &&
    cp "$REPO/3.build/sw_build/imem.INIT.vh" bld/sw_build/ || return 1
  if [ -n "${CPU:-}" ]; then cpu_select 1.hw/top.filelist "$CPU" || return 1; fi
}

# a generated core's gzip'd netlist: the one top.filelist lists (the default
# one, or the streaming decrypt one, soc/<core>.stream.v.gz)
core_gz() {
  local f
  f=$(design_rtl "$REPO/1.hw" "$REPO/3.build" | grep -E "/pypeline_build/soc/$1\.[a-z.]*v$" | head -1)
  echo "${f:-$REPO/3.build/pypeline_build/soc/$1.v}.gz"
}

# the generated cores as black boxes, after the Xilinx stubs
lint_bb_extra() {
  local c
  for c in $CORES; do "$PYTHON" "$HERE/gen_core_bb.py" "$(core_gz $c)" $c || return 1; done
}

# tags: every external_lib file, and the core netlist against the core profile
lint_tags_files() { ls 1.hw/external_lib/*/*.sv; }
lint_hook_tags() {
  "$PYTHON" "$HERE/check-core-profile.py" 1.hw/top_pkg.sv 1.hw/top.filelist "$REPO/3.build" >> tags.log
}

# eduBOS5 alone with the options no SoC build sets: the counters (RV32M is on
# in the SoC too)
EDUBOS5_ALONE="read_slang --top edubos5 -G PLUS_HW_MUL=1 -G PLUS_COUNTERS=1
  1.hw/ip.cpu/cpu.EDUBOS5/edubos5_pkg.sv 1.hw/ip.cpu/cpu.EDUBOS5/edubos5_rf.sv
  1.hw/ip.cpu/cpu.EDUBOS5/edubos5_alu.sv 1.hw/ip.cpu/cpu.EDUBOS5/edubos5.sv; hierarchy -check -top edubos5; proc"
lint_hook_reset() {
  "$YOSYS" $YOSYS_ARGS -q -l reset.cpu.log -p "$(echo $EDUBOS5_ALONE); write_json init.cpu.json; \
      flatten; opt_expr; opt_clean; opt_dff; opt_clean; write_json reset.cpu.json" >/dev/null 2>&1 &&
    [ -s reset.cpu.json ] || { cat reset.cpu.log >> reset.log; return 1; }
  "$PYTHON" "$KIT_LINT/run-lint-reset.py" reset.cpu.json >> reset.out 2>> reset.log || return 1
  # the generated cores, black boxes everywhere else, from their tracked netlist
  local c
  for c in $CORES; do
    gunzip -c "$(core_gz $c)" > $c.v &&
      "$YOSYS" $YOSYS_ARGS -q -l reset.$c.log -p "read_verilog $c.v; hierarchy -check -top $c; \
          proc; flatten; opt_expr; opt_clean; opt_dff; opt_clean; write_json reset.$c.json" >/dev/null 2>&1 &&
      [ -s reset.$c.json ] || { cat reset.$c.log >> reset.log 2>/dev/null; return 1; }
    "$PYTHON" "$KIT_LINT/run-lint-reset.py" reset.$c.json >> reset.out 2>> reset.log || return 1
    rm -f $c.v
  done
}
lint_hook_init() {
  if [[ " $PHASES " != *" reset "* ]] || [ ! -s init.cpu.json ]; then
    "$YOSYS" $YOSYS_ARGS -q -l init.cpu.log -p "$(echo $EDUBOS5_ALONE); write_json init.cpu.json" \
      >/dev/null 2>&1 && [ -s init.cpu.json ] || return 1
  fi
  "$PYTHON" "$KIT_LINT/run-lint-init.py" init.cpu.json >> init.out 2>> init.log
}

# ---- Vivado (kit module vivado): the generated core a black box ------------------
vivado_synth() {
  local c
  : > core_bb.tmp
  for c in $CORES; do "$PYTHON" "$HERE/gen_core_bb.py" "$(core_gz $c)" $c >> core_bb.tmp || return 1; done
  sed 's/(\* blackbox \*)/(* black_box *)/' core_bb.tmp > core_bb.sv
  echo "read_verilog -sv {core_bb.sv $(top_sv top)}"
  echo "read_xdc 1.hw/constraints/top.xdc"
  echo "synth_design -top top -part $PART -flatten_hierarchy rebuilt -include_dirs $INC_DIRS"
}

# ---- Pypeline VHDL, generated once into $W/pypeline for both ghdl phases ---------
GHDL=${GHDL:-ghdl}
GHDL_YOSYS=${GHDL_YOSYS:-${YOSYS:-yosys}}
GHDL_YOSYS_ARGS=${GHDL_YOSYS_ARGS:--m ghdl}
GHDL_FLAGS="--std=08 -frelaxed"
PYPELINEC=${PYPELINEC:-pypelinec}
PYP_TOP=${PYPELINE_TOP:-chacha20poly1305_encrypt_decrypt_shared}
pypeline_vhdl() {
  [ -s pypeline/vhdl_files.txt ] && return 0
  [ -e pypeline.failed ] && return 1
  # no __pycache__ in the source tree. --comb with --no_synth: with Vivado
  # found, a plain --no_synth build writes no vhdl_files.txt
  (cd "$REPO/3.build/pypeline_build" && PYTHONDONTWRITEBYTECODE=1 \
     "$PYPELINEC" ./src/chacha20poly1305.py --out_dir "$W/pypeline" --top $PYP_TOP --comb --no_synth) \
     > pypeline.log 2>&1 && [ -s pypeline/vhdl_files.txt ] && return 0
  touch pypeline.failed; return 1
}

run_ghdl() {
  have "$GHDL" || { skip ghdl "$GHDL not found"; return; }
  have "$PYPELINEC" || { skip ghdl "$PYPELINEC not found (set PYPELINEC)"; return; }
  pypeline_vhdl || { cp pypeline.log ghdl.log; failed ghdl "pypelinec --no_synth"; return; }
  mkdir -p ghdl.work
  # -Wno-hide: every generated function declares a variable named after its
  # return port (return_output)
  { "$GHDL" -i $GHDL_FLAGS --workdir=ghdl.work $(cat pypeline/vhdl_files.txt) &&
    "$GHDL" -m $GHDL_FLAGS -Wno-hide --workdir=ghdl.work -o ghdl.work/top $PYP_TOP; } > ghdl.log 2>&1
  local rc=$?
  found ghdl < <(sed "s#$W/##" ghdl.log | grep -E ':[0-9]+:[0-9]+:(warning|error)' | sort -u)
  exit_check ghdl $rc
}

run_ghdl_verilator() {
  local ph=ghdl-verilator
  have "$VERILATOR" || { skip $ph "$VERILATOR not found"; return; }
  have "$PYPELINEC" || { skip $ph "$PYPELINEC not found (set PYPELINEC)"; return; }
  "$GHDL_YOSYS" $GHDL_YOSYS_ARGS -q -p "help ghdl" >/dev/null 2>&1 ||
    { skip $ph "no GHDL plugin in $GHDL_YOSYS (set GHDL_YOSYS)"; return; }
  pypeline_vhdl || { cp pypeline.log $ph.log; failed $ph "pypelinec --no_synth"; return; }
  "$GHDL_YOSYS" $GHDL_YOSYS_ARGS -q -l $ph.log -p "ghdl $GHDL_FLAGS --no-formal \
      $(cat pypeline/vhdl_files.txt) -e $PYP_TOP; write_verilog -noattr pypeline_top.v" >/dev/null 2>&1 ||
    { failed $ph "GHDL to Verilog conversion"; return; }
  "$VERILATOR" --lint-only -Wno-fatal --top-module $PYP_TOP pypeline_top.v >> $ph.log 2>&1
  local rc=$?
  found $ph < <(grep -E '^%(Warning|Error)' $ph.log)
  exit_check $ph $rc
}

lint_main "$@"

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# Ported from: openPCIE / openCologne-PCIE (4.build)
# -----------------------------------------------------------------------------
