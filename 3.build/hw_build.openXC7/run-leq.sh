#!/bin/bash
# SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba
#
# SPDX-License-Identifier: BSD-3-Clause
#
# Formal equivalence check of the whole design (top: Ethernet MACs and PHY
# interfaces, DPE, SOC, CPU, CSR) between two versions of the RTL, with Yosys
# (read_slang), chip view (SYNTHESIS defined). Use it to prove that a cleanup
# does not change behaviour. The DPE blocks inside dpe_switch are also
# tops of their own (BLOCK_TOPS in sources.sh): dpe_wg_encryptor,
# dpe_wg_decryptor, lkup_egress, dpe_wg_disassembler through their wrappers
# <block>_top, and lkup_peer_table; dpe_switch's shared generated
# ChaCha20-Poly1305 core is a black box (gen_core_bb.py).
# LEQ_TOPS="top dpe_wg_encryptor_top ..." picks the tops (default: all).
#
# usage:  bash run-leq.sh <gold 1.hw> <gate 1.hw> [sed script]
#         LEQ_EXTRA=<file> bash run-leq.sh ... Yosys commands run after equiv_make,
#                                              e.g. equiv_add for registers that
#                                              were regrouped into a struct
#                                              (gold: name_gold, gate: name_gate):
#           cd eq
#           equiv_add -try \u_x.ng_cur_state_gold \u_x.ng_q_gate[12]
#           cd ..
#   <gold 1.hw>, <gate 1.hw>  copies of 1.hw, e.g. before the change:
#                             mkdir -p /tmp/gold && git archive HEAD 1.hw | tar -x -C /tmp/gold
#                             bash run-leq.sh /tmp/gold/1.hw ../../1.hw
#   [sed script]              renames gold objects to their gate names, for a
#                             change that moves logic between modules, e.g.
#                             's|^u_soc\.u_x\.|u_soc.|'
#
# Both versions use the same generated CSR (3.build/csr_build/generated-files)
# and the same imem.INIT.vh (3.build/sw_build) for the IMEM contents.
#
# The Xilinx primitives (PLLE2_BASE, BUFG, IBUFGDS, ODDR, ...) are black boxes.
# equiv_make pairs each with its namesake in the other version: their
# inputs are compared, their outputs are shared free inputs, which
# equiv_induct -ignore-unknown-cells leaves out of its model (yosys#6620).
# hierarchy -check makes any other module with no definition an error: a
# file missing from a list would otherwise pass as an unknown cell, ignored
# on both sides. equiv_induct starts from any state, so logic that is
# only constant after reset shows up as unproven and needs a look by hand.
#
# Memories stay memory cells (memory -nomap): the FIFOs hold over 1M bits,
# too many to prove as flops. A small one (64 words at most, a buffer of a
# few beats) is mapped to flops (memory_map), so it can be compared with the
# same buffer written as registers. equiv_struct merges the memories whose inputs
# match. equiv_induct leaves the memories out of its model: a merged one is
# then a free input shared by gold and gate (sound: an unmerged one gives each
# side its own free input, and the proof fails), so a register that needs
# induction downstream of a FIFO is still proven. Only "Equivalence
# successfully proven" is a pass.
#
# LEQ_MODE (default auto):
#   flat  the whole design flattened, as above: one proof, end to end
#   hier  module by module (read_slang --keep-hierarchy): every submodule
#         instance becomes ports of its parent (its inputs are compared, its
#         outputs are shared free inputs), so each module is proven on its
#         own and an unchanged FIFO never needs SAT. Needs the same modules
#         (the same hierarchy) in gold and gate; a change that moves logic
#         between modules needs flat, with a [sed script]
#   auto  flat; when that fails in a design with memories (the notice
#         "No SAT model ... $mem"), as any change upstream of a FIFO
#         makes it, hier decides
#
# GOLD_SOURCES=<sources.sh> lists the gold tree with an older sources.sh, for a
# change that moves or renames files (default: this one, for both), e.g.
#   git show HEAD:3.build/hw_build.openXC7/sources.sh > /tmp/gold-sources.sh
#
# A gold tree from before axis_if (with dpe_if.sv, no <block>_top.sv) is used as
# a copy with the gate's block-top wrappers, their axis_if made dpe_if: e.g.
#   git archive f02ad85 1.hw | tar -x -C /tmp/gold; bash run-leq.sh /tmp/gold/1.hw ../../1.hw
#
# Needs Yosys with read_slang: built into the openXC7 Yosys, a plugin in the
# OSS CAD Suite. When YOSYS_ARGS is not set, it is "" if the Yosys has
# read_slang, else "-m slang". YOSYS, YOSYS_CONFIG and PYTHON override the
# commands.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/sources.sh"
GOLD=$(cd "$1" && pwd); GATE=$(cd "$2" && pwd); MAP=${3:-}
# the work directory (and the gold copy) go when the run passes; when the run
# fails or is stopped, they stay and their paths are printed
LEQ_PASSED=0; W=""; GOLD_COPY=""
leq_leave() {
  if [ $LEQ_PASSED = 1 ]; then rm -rf ${W:+"$W"} ${GOLD_COPY:+"$GOLD_COPY"}
  elif [ -n "$W$GOLD_COPY" ]; then echo "run-leq: work directory kept: $W${GOLD_COPY:+ (gold copy: $GOLD_COPY)}"; fi
}
trap leq_leave EXIT
trap 'echo; echo "run-leq: stopped"; exit 130' INT TERM
# A gold tree from before axis_if (dpe_if, 2026-12) has no block-top wrappers
# (<block>_top.sv): the gate's are copied into a copy of the gold tree, their
# axis_if instances made dpe_if, so both sides have the same tops and names
if [ ! -f "$GOLD/ip.dpe/dpe_wg_encryptor_top.sv" ] && [ -f "$GOLD/ip.dpe/dpe_if.sv" ]; then
  GOLD_COPY=$(mktemp -d)
  cp -r "$GOLD" "$GOLD_COPY/1.hw"
  GOLD=$GOLD_COPY/1.hw
  for f in ip.dpe/dpe_wg_encryptor_top.sv ip.dpe/dpe_wg_decryptor_top.sv \
           ip.dpe/dpe_wg_disassembler_top.sv ip.lkup/lkup_egress_top.sv; do
    perl -0pe 's/axis_if\s*#\(\s*\.DATA_W\s*\(DPE_DATA_W\),\s*\.ID_W\s*\(DPE_ID_W\),\s*\.user_t\s*\(dpe_tuser_t\)\s*\)/dpe_if/g' \
      "$GATE/$f" > "$GOLD/$f"
  done
  echo "gold: block-top wrappers on dpe_if in $GOLD"
fi
BLD=$(cd "$HERE/.." && pwd)
YOSYS=${YOSYS:-yosys}
YOSYS_CONFIG=${YOSYS_CONFIG:-yosys-config}
if [ -z "${YOSYS_ARGS+set}" ]; then  # as run-lint.sh
  if "$YOSYS" -p 'help read_slang' 2>/dev/null | grep -q 'read_slang \['; then
    YOSYS_ARGS=""
  else
    YOSYS_ARGS="-m slang"
  fi
fi
PYTHON=${PYTHON:-python3}
PRIMS="PLLE2_BASE BUFG IBUFGDS BUFGMUX BUFGMUX_CTRL ODDR DSP48E1 STARTUPE2 LUT1 LUT2"
# The generated ChaCha20-Poly1305 core is a black box too (the same file on
# both sides; its proof against the Python source is PipelineC#398)
GEN=$BLD/pypeline_build/soc  # the core the DPE uses, gzip'd
CORES="chacha20poly1305_encrypt_decrypt_shared"
# The tops: the design, and the DPE blocks inside dpe_switch through their
# wrappers (<block>_top.sv), whose ports are the signals of the
# blocks' interfaces, with one clock and reset for all of them, as in the DPE.
# --allow-toplevel-iface-ports stays for a gold tree whose blocks are tops
# with interface ports themselves
TOPS=${LEQ_TOPS:-top $BLOCK_TOPS}
W=$(mktemp -d); cd "$W"

"$PYTHON" "$HERE/gen_xilinx_bb.py" "$("$YOSYS_CONFIG" --datdir)/xilinx" bb.sv $PRIMS >/dev/null
for c in $CORES; do "$PYTHON" "$HERE/gen_core_bb.py" "$GEN/$c.v.gz" $c >> bb.sv; done
PRIMS="$PRIMS $CORES"

files() {  # $1 = 1.hw dir, $2 = gold|gate; the design, and what $TOP adds to it
  local s=$HERE/sources.sh
  [ "$2" = gold ] && s=${GOLD_SOURCES:-$s}
  ( . "$s"
    x=""
    [ "$TOP" = top ] || x="$(block_rtl "$TOP" "$1")"
    echo bb.sv $(design_rtl "$1" "$BLD" | grep -v /pypeline_build/soc/ | tr '\n' ' ') $x )
}

prove() {  # the LEQ of one top ($TOP), in its own directory
mkdir -p "$W/$TOP"; cd "$W/$TOP"; cp "$W/bb.sv" .
READ="read_slang --allow-toplevel-iface-ports -D SYNTHESIS -D SYN_YOSYS_BUG --top $TOP -I $BLD/sw_build"
PREP="hierarchy -check -top $TOP; proc; flatten; memory -nomap; memory_map t:\$mem_v2 r:SIZE<=64 %i; async2sync"

REN=""
if [ -n "$MAP" ]; then   # rename gold objects to their gate names (skip names the gold already has)
  cat > names.ys <<EOF
$READ $(files $GOLD gold)
$PREP
tee -q -o names.txt select -list $TOP/w:* $TOP/c:*
EOF
  "$YOSYS" $YOSYS_ARGS -q names.ys >/dev/null
  sed "s|^$TOP/||" names.txt | sed -n "h; $MAP; G; s/\n/ /; p" |
    awk 'NR==FNR {have[$1]=1; next} $1!=$2 && substr($2,1,1)!="$" && !($1 in have) {print "rename \\" $2 " \\" $1}' \
        <(sed "s|^$TOP/||" names.txt) - > ren.ys
  echo "renamed: $(wc -l < ren.ys)"
  REN="cd $TOP; script ren.ys; cd .."
fi

EXTRA=""
[ -n "${LEQ_EXTRA:-}" ] && EXTRA="script $(cd "$(dirname "$LEQ_EXTRA")" && pwd)/$(basename "$LEQ_EXTRA")"

flat() {
  cat > eq.ys <<EOF
$READ $(files $GOLD gold)
$PREP
$REN
opt_clean; rename $TOP gold; design -stash gold
$READ $(files $GATE gate)
$PREP
opt_clean; rename $TOP gate; design -stash gate
design -copy-from gold -as gold gold
design -copy-from gate -as gate gate
equiv_make gold gate eq
hierarchy -top eq
$EXTRA
equiv_struct
equiv_simple -seq 3
equiv_induct -ignore-unknown-cells -seq 3
equiv_status
EOF
  rc=0
  "$YOSYS" $YOSYS_ARGS -q -l eq.log eq.ys >/dev/null || rc=$?
  grep -E "Found [0-9]+ .equiv|Of those cells|successfully proven|^ERROR" eq.log | tail -3
  grep "Unproven" eq.log | sed -E 's/.*: .([^ ]*)_gold.*/\1/; s/\[[0-9]+\]//g' | sort | uniq -c
  LOG=$PWD/eq.log
  # Pass only if Yosys got through equiv_status and proved every $equiv cell
  unproven=$(sed -nE 's/.*Of those cells [0-9]+ are proven and ([0-9]+) are unproven.*/\1/p' eq.log | tail -1)
  [ $rc -eq 0 ] && [ -n "$unproven" ] && [ "$unproven" -eq 0 ]
}

hier() {
  local HREAD="${READ/read_slang /read_slang --keep-hierarchy }"
  local HPREP="hierarchy -check -top $TOP; proc; memory -nomap; memory_map t:\$mem_v2 r:SIZE<=64 %i; async2sync; opt_clean"
  local EVERT='expose -evert c:* t:$* %d; opt_clean'
  local m mods
  for v in gold gate; do  # the modules, by their instance path names
    local d=$GOLD; [ $v = gate ] && d=$GATE
    "$YOSYS" $YOSYS_ARGS -q -p "$HREAD $(files $d $v); $HPREP; tee -q -o mods_$v.txt ls" >/dev/null
    sed -n 's/^  //p' mods_$v.txt | sort > mods_$v.lst
  done
  if ! cmp -s mods_gold.lst mods_gate.lst; then
    echo "modules only in gold or only in gate (the hierarchy changed; use LEQ_MODE=flat):"
    comm -3 mods_gold.lst mods_gate.lst | head -20
    return 1
  fi
  mods=$(grep -v -x -F -f <(printf '%s\n' $PRIMS) mods_gold.lst)
  {
    echo "$HREAD $(files $GOLD gold)"; echo "$HPREP"; echo "$EVERT"; echo "design -stash gold"
    echo "$HREAD $(files $GATE gate)"; echo "$HPREP"; echo "$EVERT"; echo "design -stash gate"
    for m in $mods; do
      echo "log LEQ-MODULE $m"
      echo "design -reset"
      echo "design -copy-from gold -as gold \\$m"
      echo "design -copy-from gate -as gate \\$m"
      echo "equiv_make gold gate eq"
      echo "hierarchy -top eq"
      echo "equiv_struct"
      echo "equiv_simple -seq 3"
      echo "equiv_induct -ignore-unknown-cells -seq 3"
      echo "equiv_status"
    done
  } > hier.ys
  rc=0
  "$YOSYS" $YOSYS_ARGS -q -l hier.log hier.ys >/dev/null || rc=$?
  # per module: proven, or its unproven signals
  awk '/LEQ-MODULE/ {m=$NF} /are unproven/ && !/ 0 are unproven/ {print "  " m ": " $0}
       /Unproven \$equiv/ {sub(/.*: /, ""); print "    " $0}' hier.log
  local n proven
  n=$(echo "$mods" | wc -l)
  proven=$(grep -c "Equivalence successfully proven" hier.log)
  echo "modules proven: $proven of $n"
  grep -m3 "^ERROR" hier.log || true
  LOG=$PWD/hier.log
  [ $rc -eq 0 ] && [ "$proven" -eq "$n" ]
}

LOG=""  # the log of the last proof tried, printed when it fails
MODE=${LEQ_MODE:-auto}
case $MODE in
  flat) flat && ok=1 || ok=0 ;;
  hier) hier && ok=1 || ok=0 ;;
  auto)
    if flat; then
      MODE=flat
      ok=1
    elif grep -q "No SAT model available for cell .*\$mem" eq.log; then
      echo "flat: failed, the design has memories: module by module"
      MODE=hier
      hier && ok=1 || ok=0
    else
      ok=0
    fi ;;
  *) echo "LEQ_MODE must be auto, flat or hier (got \"$MODE\")"; exit 2 ;;
esac
[ $ok -eq 1 ] || echo "log: ${LOG:-$PWD}"
RESULT="$RESULT
  $TOP: $([ $ok -eq 1 ] && echo PASS || echo FAILED) ($MODE)"
[ $ok -eq 1 ]
}

RESULT=""; fail=0
for TOP in $TOPS; do
  echo "== $TOP"
  prove || fail=1
done
echo "LEQ:$RESULT"
if [ $fail -ne 0 ]; then
  echo "LEQ: FAILED"
  exit 1
fi
LEQ_PASSED=1
echo "LEQ: PASS"

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# Ported from: openPCIE / openCologne-PCIE (4.build)
# -----------------------------------------------------------------------------
