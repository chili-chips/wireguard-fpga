#!/bin/bash
# SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba
#
# SPDX-License-Identifier: BSD-3-Clause
#
# Tests of the models in this folder (seconds):
#   - tests/BUFGMUX_tb.sv with Icarus Verilog: BUFGMUX.sv switches with no glitch
#   - tests/<case>.sv with the checkrtl plugin, once with the black boxes and once
#     with the models of this folder (the plugin's checkrtl_models pass); the
#     findings must be those of its "without:" and "with:"
#
# usage:  bash run-tests.sh
# Tools, as in run-lint.sh: YOSYS, YOSYS_ARGS, YOSYS_CONFIG, PYTHON, CHECKRTL;
# and IVERILOG, VVP

set -u
HERE=$(cd "$(dirname "$0")" && pwd)
YOSYS=${YOSYS:-yosys}
YOSYS_CONFIG=${YOSYS_CONFIG:-yosys-config}
PYTHON=${PYTHON:-python3}
CHECKRTL=${CHECKRTL:-checkrtl}
if [ -z "${YOSYS_ARGS+set}" ]; then
  if "$YOSYS" -p 'help read_slang' 2>/dev/null | grep -q 'read_slang \['; then YOSYS_ARGS=""; else YOSYS_ARGS="-m slang"; fi
fi
case $CHECKRTL in */*) CHECKRTL=$(realpath -m "$CHECKRTL") ;; esac
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
cd "$W" || exit 1
FAIL=0
result() { echo "$1  $2"; [ "$1" = PASS ] || FAIL=1; }

"${IVERILOG:-iverilog}" -g2012 -s tb -o tb.vvp "$HERE/tests/BUFGMUX_tb.sv" "$HERE/BUFGMUX.sv" &&
  "${VVP:-vvp}" -n tb.vvp > tb.log
if grep -q '^4000 switches, 0 errors$' tb.log 2>/dev/null; then
  result PASS BUFGMUX_tb
else
  result FAIL BUFGMUX_tb; head -5 tb.log 2>/dev/null
fi

CORE=chacha20poly1305_encrypt_decrypt_shared
"$PYTHON" "$HERE/../../../qa-kit/lint/gen_xilinx_bb.py" "$("$YOSYS_CONFIG" --datdir)/xilinx" bb.sv BUFGMUX BUFGMUX_CTRL BUFGCTRL ODDR DSP48E1 STARTUPE2 >/dev/null &&
  "$PYTHON" "$HERE/../gen_core_bb.py" "$HERE/../../pypeline_build/soc/$CORE.v.gz" $CORE >> bb.sv || { echo "no stubs"; exit 1; }
if ! "$YOSYS" -m "$CHECKRTL" -p 'help checkrtl_models' 2>/dev/null | grep -q '^ *checkrtl_models \['; then
  echo "checkrtl plugin too old, need 8ce297e2 or newer (no checkrtl_models pass)"; exit 1
fi

# the run-lint.sh checkrtl phase's script and options (run_checkrtl); with: only
# the models of this folder (-no-builtin), so the plugin's own cannot stand in
declare -A PASS=([without]="" \
  [with]="checkrtl_models -dir $HERE -one-clock-file $HERE/one-clock.txt -no-builtin;")
findings() {  # $1 case, $2 without or with: the kinds of finding, once each, or none
  rm -f r.json
  env -u CHECKRTL_MODELS_PATH \
  "$YOSYS" $YOSYS_ARGS -m "$CHECKRTL" -q -l "$1.$2.log" -p "read_slang --top t bb.sv $HERE/tests/$1.sv; \
      ${PASS[$2]} hierarchy -check -top t; proc; flatten; opt_expr; opt_clean; opt_dff; opt_clean; \
      checkrtl -rule cdc -rule cdcbus -rule cdcdup -rule reconv -rule rdc -rule rstsync -rule rstglitch \
      -rule rstclk -rule clkdata -rule clkgate -rule clkedge -rule looppath -clock-buffers BUFG,IBUFGDS \
      -cdc-attr none -json r.json" >/dev/null 2>&1 && [ -s r.json ] || { echo "yosys failed"; return; }
  "$PYTHON" -c "import json
print(' '.join(sorted({f['rule'] + '/' + f['kind'] for f in json.load(open('r.json'))['findings']})) or 'none')"
}
for f in "$HERE"/tests/*.sv; do
  c=$(basename "$f" .sv)
  [ "$c" = BUFGMUX_tb ] && continue
  for m in without with; do
    want=$(sed -n -E "s#^// $m: +##p" "$f" | tr -d '\r')
    got=$(findings "$c" $m)
    if [ -n "$want" ] && [ "$got" = "$want" ]; then
      result PASS "$c, $m: $got"
    else
      result FAIL "$c, $m: $got, expected $want"; tail -5 "$c.$m.log"
    fi
  done
done
exit $FAIL

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
