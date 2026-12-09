# SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba
#
# SPDX-License-Identifier: BSD-3-Clause
#
# The RTL file lists, one place for run-lint.sh, run-format.sh and run-leq.sh.
# The design is 1.hw/top.filelist, the list Vivado and 4.sim use. Source this
# file, then call a function:
#
#   design_rtl <1.hw> <3.build>   every .sv/.v file of top, in filelist order
#   own_rtl <1.hw> <3.build>      our own RTL: the design's, plus both soc_cpu
#                                 wrappers and eduBOS5, whichever CPU is in;
#                                 what run-format.sh formats and the verible
#                                 phase lints, also our forks of third-party
#                                 RTL: external_lib (Alex Forencich's
#                                 verilog-ethernet and verilog-axis) and
#                                 PicoRV32. Not the PeakRDL-generated CSR.
#   cpu_select <top.filelist> <picorv32|edubos5>
#                                 switch the CPU in a copy of top.filelist: the
#                                 PicoRV32 lines or the eduBOS5 lines (commented
#                                 out there) go in
#   block_rtl <top> <1.hw>        what a block top adds to the design's files
#
# BLOCK_TOPS: the DPE blocks inside dpe_switch, each also a top of its
# own, so that run-leq.sh proves them and run-lint.sh lints them. A block with
# interface ports (axis_if, lkup_if) is a top through its wrapper <block>_top
# (<block>_top.sv beside it), which makes the interfaces with the DPE's
# parameters and types: a top's own interface port would get the interface's
# defaults (axis_if: 8 bits, lkup_if: logic)

design_rtl() {
  local hw=$1 bld=$2
  sed -e 's/\r$//' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' "$hw/top.filelist" |
    grep -E '^[^#+].*\.s?v$' | sed -e "s|\${HW_SRC}|$hw|" -e "s|\${BLD_DIR}|$bld|"
}

own_rtl() {
  { design_rtl "$1" "$2" | grep -v -e '/csr_build/' -e '/pypeline_build/'
    ls "$1"/ip.cpu/soc_cpu.*.sv "$1"/ip.cpu/cpu.EDUBOS5/*.sv "$1"/ip.cpu/cpu.PICORV32/*.sv
    ls "$1"/external_lib/*/*.sv
    # the DPE blocks, also with the DUMMY switch (run-leq.sh proves them too)
    ls "$1"/ip.dpe/dpe_wg_encryptor.sv "$1"/ip.dpe/dpe_wg_decryptor.sv "$1"/ip.dpe/dpe_wg_disassembler.sv
    ls "$1"/ip.lkup/lkup_pkg.sv "$1"/ip.lkup/lkup_egress.sv "$1"/ip.lkup/lkup_route_mem.sv
    ls "$1"/ip.lkup/lkup_if.sv "$1"/ip.lkup/lkup_peer_table.sv
    ls "$1"/ip.dpe/dpe_switch.sv "$1"/ip.dpe/dpe_switch.DUMMY.sv
    ls "$1"/ip.dpe/dpe_if_pipeline.sv "$1"/ip.dpe/net_pkg.sv
    # the block tops
    ls "$1"/ip.dpe/dpe_wg_*_top.sv "$1"/ip.lkup/lkup_egress_top.sv "$1"/ip.lkup/lkup_peer_table_top.sv
  } | awk '!seen[$0]++'
}

BLOCK_TOPS="dpe_wg_encryptor_top dpe_wg_decryptor_top lkup_egress_top lkup_peer_table_top
  dpe_wg_disassembler_top"

# where a file is in a 1.hw tree: its path now, or where an older tree has it
# (a LEQ gold from before a move or a rename); $1 = 1.hw, then the candidates
in_tree() {
  local d=$1 p; shift
  for p; do [ -f "$d/$p" ] && { echo "$d/$p"; return; }; done
  echo "$d/$1"
}

# the same, for a file an older tree may not have at all: nothing then
in_tree_opt() {
  local d=$1 p; shift
  for p; do [ -f "$d/$p" ] && { echo "$d/$p"; return; }; done
}

# a block top's files on top of the design's (design_rtl): those the design
# does not list already
block_rtl() {
  local d=$2 pkg lif x
  pkg=$(in_tree "$d" ip.dpe/net_pkg.sv ip.infra/net_pkg.sv)
  lif=$(in_tree_opt "$d" ip.lkup/lkup_if.sv)  # the peer table's lookups (a newer tree)
  dpe() { in_tree "$d" "ip.dpe/$1" "ip.infra/$1"; }
  case $1 in
    dpe_wg_encryptor_top) x="$pkg $lif $(dpe dpe_wg_encryptor.sv) $(dpe dpe_if_pipeline.sv) $(dpe $1.sv)" ;;
    dpe_wg_decryptor_top) x="$pkg $lif $(dpe dpe_wg_decryptor.sv) $(dpe dpe_if_pipeline.sv) $(dpe $1.sv)" ;;
    lkup_egress_top)
      x="$pkg $(in_tree_opt "$d" ip.lkup/lkup_pkg.sv)"
      x="$x $(in_tree "$d" ip.lkup/lkup_egress.sv ip.lkup/egress_ip_lookup.sv \
        ip.lkup/dpe_egress_ip_lookup.sv ip.dpe/dpe_egress_ip_lookup.sv)"
      x="$x $(in_tree "$d" ip.lkup/lkup_route_mem.sv ip.lkup/route_mem.sv \
        ip.lkup/dpe_route_mem.sv ip.dpe/dpe_route_mem.sv ip.infra/dpe_route_mem.sv)"
      x="$x $(in_tree "$d" ip.lkup/$1.sv)" ;;
    lkup_peer_table_top)
      x="$pkg $lif $(in_tree_opt "$d" ip.lkup/lkup_pkg.sv) $(in_tree_opt "$d" ip.lkup/lkup_peer_table.sv)"
      x="$x $(in_tree "$d" ip.lkup/$1.sv)" ;;
    dpe_wg_disassembler_top) x="$pkg $lif $(dpe dpe_wg_disassembler.sv) $(dpe $1.sv)" ;;
    *) echo "block_rtl: no files for top $1" >&2; return 1 ;;
  esac
  # a file the design already lists would be read twice (MODDUP)
  local listed
  listed=$(design_rtl "$d" "${3:-}" 2>/dev/null)
  for f in $x; do grep -qxF "$f" <<< "$listed" || echo -n "$f "; done
}

cpu_select() {
  local p='(ip.cpu/cpu.PICORV32/picorv32(.CHILI|_pcpi_mul|_pcpi_div)|ip.cpu/soc_cpu.PICORV32).sv'
  local e='(ip.cpu/cpu.EDUBOS5/edubos5[a-z_]*|ip.cpu/soc_cpu.EDUBOS5).sv'
  case $2 in
    picorv32) sed -i -E -e "s@^#(.*$p)@\1@" -e "s@^([^#].*$e)@#\1@" "$1" ;;
    edubos5)  sed -i -E -e "s@^#(.*$e)@\1@" -e "s@^([^#].*$p)@#\1@" "$1" ;;
    *) echo "CPU must be picorv32 or edubos5, got \"$2\"" >&2; return 1 ;;
  esac
}

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
