#!/bin/bash
# SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba
#
# SPDX-License-Identifier: BSD-3-Clause
#
# Lint of the RTL of top (1.hw/top.filelist, via sources.sh) and of the DPE
# blocks inside dpe_switch (BLOCK_TOPS in sources.sh, each also a top of
# its own, through its wrapper when it has axis_if ports): syntax and
# limited semantic checks with a set of opensource tools, run in this order:
#
#   tags       every /*LINT:OK*/ sits on an output port, every unique and
#              priority case of our RTL has a default, our RTL has no
#              `timescale, timeunit or timeprecision, and the crypto core
#              netlist top.filelist lists matches top_pkg's core profile
#              (check-core-profile.py) (no tool needed)
#   verilator  Verilator --lint-only -Wall: unused/undriven signals, widths,
#              implicit nets, multiple drivers, blocking vs non-blocking, case
#   yosys      Yosys check on the read_slang netlist: combinational loops,
#              conflicting drivers, used-but-undriven wires, latches
#   reset      Yosys netlist and run-lint-reset.py: a control flop or flag with
#              no reset (data and address flops need none: waived by name);
#              the tops, then eduBOS5 alone with RV32M and the counters, then
#              the netlist of the generated crypto core
#   init       the netlists of the tops and eduBOS5 after proc, and
#              run-lint-init.py: an initial value on an output port or a
#              signal (initializer or initial block); start values come from
#              the reset. Memory contents are allowed
#   ram        Yosys memory_libmap (synth_xilinx's) and run-lint-ram.py: a
#              memory mapped to block or LUT RAM with read-first or
#              transparency logic built in fabric; a shallow memory in block
#              RAM or a deep one in LUT RAM (LUT RAM up to 256 words on
#              Xilinx, RAM_LUT_MAX_DEPTH_XILINX); the tops
#   iob        the same netlist and run-lint-iob.py: every data pin of top
#              reaches its flop directly (input: pin to D; output: Q to pin
#              and nothing else), so the flop can sit in the I/O tile
#   strobe     the same netlists as reset (the tops), and run-lint-strobe.py:
#              every tick, strobe and clock enable (by name: tick, *_tick,
#              strobe_*, *_stb, *_ce, clk_en, ...) must be flopped, not logic
#   checkrtl   Yosys plugin checkrtl (chipsalliance/uhdm2rtlil) on the netlist
#              of top: clock and reset domain crossings with no synchronizer,
#              logic before one, a bus synchronized bit by bit that is not Gray
#              coded, reconvergence, async resets computed from logic or with
#              no reset synchronizer, gated clocks, a register with no reset
#              whose X steers a reset one (run-lint-checkrtl.py). A
#              black box that has a model in checkrtl_models (BUFGMUX, the crypto
#              core, ...) is that RTL here, read by the plugin's checkrtl_models
#              pass. Needs no Vivado, so in CI
#   slang      slang -Wextra: strict IEEE parse and elaboration, second
#              opinion; every error is a finding. The chip view through
#              read_slang (the synthesis front end), the simulation view
#              through standalone slang: read_slang rejects simulation-only
#              constructs ($value$plusargs, strings, reals, SVA action blocks)
#   verible    Verible style rules (run-lint.verible) on our own RTL: our case
#              rule -- signals and ports lower case, constants UPPER case --
#              and Verible's defaults
#   ghdl       GHDL analysis and elaboration (VHDL-2008) of the Pypeline
#              ChaCha20-Poly1305 core, 3.build/pypeline_build, as VHDL that
#              pypelinec --no_synth generates (combinational, no Vivado)
#   ghdl-verilator
#              the same VHDL converted to Verilog by Yosys' GHDL plugin, then
#              Verilator --lint-only with its default warnings (widths, drivers,
#              latches); -Wall's style and unused-signal warnings say nothing
#              about a GHDL netlist
#   cdc        Vivado report_cdc on top: clock-domain crossings and their
#              synchronizers on the synthesized netlist, with the clocks of
#              top.xdc. The generated core is a black box
#   check-timing
#              Vivado check_timing on the same synthesis: clocks and
#              constraints (a register with no clock, unconstrained
#              endpoints, ports with no I/O delay, loops); HIGH and MEDIUM
#   methodology
#              Vivado report_methodology on the same synthesis: the XDC and
#              timing rules (TIMING-*, XDC*, ...); Critical Warning and Warning;
#              plus every Vivado CRITICAL WARNING on an XDC line (a constraint
#              that matches nothing)
#
#              cdc, check-timing and methodology share one Vivado run
#              (about 3 min); skipped without Vivado, so not in CI
#
# The phase names and helpers are those of openPCIE and openCologne-PCIE
# (run-lint-ram.py, run-lint-iob.py, run-lint-reset.py: the same files);
# run-lint-strobe.py is eduBOS5's.
#
# usage:  bash run-lint.sh [phase ...]    default: all phases
#         VIEW=sim bash run-lint.sh        lint the simulation view (SIM_ONLY
#                                          defined; default chip: SYNTHESIS)
#         CPU=edubos5 bash run-lint.sh     lint with the other CPU (picorv32 or edubos5;
#                                          default: the one top.filelist lists)
#         LINT_TOPS="top ..." bash run-lint.sh   the tops the verilator, yosys
#                                          and slang phases elaborate (default:
#                                          top and BLOCK_TOPS)
#         LINT_REQUIRE_TOOLS=1 bash run-lint.sh phase ...
#                                          every phase named must run: one whose
#                                          tool, plugin or PYPELINEC is not found
#                                          FAILS instead of being skipped; a
#                                          phase the view leaves out ("chip view
#                                          only") is still skipped. CI sets it
#                                          and names the phases it has tools for
#
# The generated ChaCha20-Poly1305 cores of the encryptor and the decryptor are
# black boxes (gen_core_bb.py), as in run-leq.sh; a clocked shell in the checkrtl
# phase.
#
# A phase whose tool is not found is skipped (FAILED with LINT_REQUIRE_TOOLS=1,
# so a tool gone from a new OSS CAD Suite cannot pass CI). The tool commands can be
# overridden: VERILATOR, YOSYS (+ YOSYS_ARGS), YOSYS_CONFIG, SLANG, PYTHON, VERIBLE,
# VIVADO, GHDL, GHDL_YOSYS (+ GHDL_YOSYS_ARGS, default "-m ghdl"; default YOSYS) and
# PYPELINEC (PipelineC's src/pypelinec, as for pypeline_build/build.py).
# CHECKRTL is the checkrtl plugin: a .so built for this Yosys (a Yosys plugin
# must be rebuilt with every Yosys), or a name in Yosys' plugins directory
# (default checkrtl). Not there: the phase is skipped; there but does not
# load, or CHECKRTL set and not there: it fails.
# PYPELINE_TOP selects the Pypeline top (default: the shared encrypt/decrypt one).
# read_slang is built into the openXC7 Yosys, a plugin in the OSS CAD Suite:
# when YOSYS_ARGS is not set, it is "" if the Yosys has read_slang, else
# "-m slang". Standalone slang (SLANG, default slang) is in the OSS CAD Suite.
# The Xilinx primitives come from the Yosys
# library (yosys-config --datdir), as blackboxes (gen_xilinx_bb.py).
#
# external_lib (our fork of Alex Forencich's verilog-ethernet and
# verilog-axis) is linted like our own RTL. PicoRV32, formatted like ours, is
# linted as third party: its Verilator and slang findings are not shown; the Yosys check findings, which
# can be bugs (latches, undriven wires), stay. The PeakRDL CSR is linted, with
# waivers for its generated constructs.
#
# Sources are copied into a work directory (LINT_WORK, default mktemp -d) and
# every tool gets relative paths. Logs stay there: <phase>.log is the tool
# output, <phase>.findings the findings left after the waivers. A mktemp
# directory is removed when the run passes, and kept, its path printed, when
# the run fails or is stopped; a LINT_WORK one is always kept.
#
# Accepted findings are waived in two ways, each one reviewed:
#   - inline, on an unused output of an instance:  .PIN (/*LINT:OK*/)
#     waives the findings about that pin, from any phase; the tags phase flags
#     a /*LINT:OK*/ on an input, so it cannot hide a floating input
#   - run-lint-waivers.txt (or LINT_WAIVERS=<file>), for findings without a
#     source line of ours (generated code, ...)
# Exit status is non-zero when any phase has findings that are not waived, or
# when its tool fails or stops before the step it reports on (FAILED in the
# summary): "0 finding(s)" always means the phase really ran.

set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$HERE/../..
. "$HERE/sources.sh"
TOPS=${LINT_TOPS:-top $BLOCK_TOPS}
CORES="chacha20poly1305_encrypt_decrypt_shared"
VERILATOR=${VERILATOR:-verilator}
YOSYS=${YOSYS:-yosys}
YOSYS_CONFIG=${YOSYS_CONFIG:-yosys-config}
PYTHON=${PYTHON:-python3}
if [ -z "${YOSYS_ARGS+set}" ]; then
  if "$YOSYS" -p 'help read_slang' 2>/dev/null | grep -q 'read_slang \['; then
    YOSYS_ARGS=""
  else
    YOSYS_ARGS="-m slang"
  fi
fi
# a phase fails on a plugin that was asked for (CHECKRTL set) and is not there
CHECKRTL_SET=${CHECKRTL:+1}
CHECKRTL=${CHECKRTL:-checkrtl}
case $CHECKRTL in */*) CHECKRTL=$(realpath -m "$CHECKRTL") ;; esac
SLANG=${SLANG:-slang}
VERIBLE=${VERIBLE:-verible-verilog-lint}
VIVADO=${VIVADO:-vivado}
PART=xc7a200tfbg484-2
GHDL=${GHDL:-ghdl}
GHDL_YOSYS=${GHDL_YOSYS:-$YOSYS}
GHDL_YOSYS_ARGS=${GHDL_YOSYS_ARGS:--m ghdl}
GHDL_FLAGS="--std=08 -frelaxed"
PYPELINEC=${PYPELINEC:-pypelinec}
PYP_TOP=${PYPELINE_TOP:-chacha20poly1305_encrypt_decrypt_shared}
VIEW=${VIEW:-chip}
case $VIEW in
  chip) VL_DEFS="-DSYNTHESIS -DSYN_YOSYS_BUG"; SL_DEFS="-D SYNTHESIS -D SYN_YOSYS_BUG" ;;
  sim)  VL_DEFS="-DSIM_ONLY -DSYN_YOSYS_BUG"; SL_DEFS="-D SIM_ONLY -D SYN_YOSYS_BUG" ;;
  *) echo "VIEW must be chip or sim, got \"$VIEW\""; exit 1 ;;
esac

WAIVERS=${LINT_WAIVERS:-$HERE/run-lint-waivers.txt}
PHASES=${*:-tags verilator yosys reset init ram iob strobe checkrtl slang verible ghdl ghdl-verilator cdc check-timing methodology}
PHASE_NAMES="tags verilator yosys reset init ram iob strobe checkrtl slang verible ghdl ghdl-verilator cdc check-timing methodology"
for ph in $PHASES; do  # every name first, before minutes of Vivado
  case " $PHASE_NAMES " in *" $ph "*) ;; *) echo "unknown phase: $ph ($PHASE_NAMES)"; exit 2 ;; esac
done
W=${LINT_WORK:-$(mktemp -d)}
# a mktemp work directory goes when the run passes; when it fails or is
# stopped, the work directory stays and its path is printed
LINT_PASSED=0
lint_leave() {
  if [ $LINT_PASSED = 0 ]; then echo "run-lint: work directory kept: $W"
  elif [ -z "${LINT_WORK:-}" ]; then rm -rf "$W"; fi
}
trap lint_leave EXIT
trap 'echo; echo "run-lint: stopped"; exit 130' INT TERM
mkdir -p "$W"
W=$(cd "$W" && pwd)

# ---- work copy ----------------------------------------------------------------
# a reused LINT_WORK keeps no stale sources, stubs, generated VHDL or netlists
# (iob reads reset's netlist when both run)
rm -rf "$W/1.hw" "$W/bld" "$W/bb.sv" "$W/pypeline" "$W/pypeline.failed" "$W/ghdl.work" \
  "$W"/reset*.json "$W"/init*.json "$W"/ram*.json "$W"/ram*.mem
(cd "$REPO" && cp -r --parents 1.hw/top.filelist 1.hw/top.sv 1.hw/top_pkg.sv 1.hw/fpgatech_lib 1.hw/external_lib \
   1.hw/ip.* 1.hw/constraints "$W/")
mkdir -p "$W/bld/csr_build/generated-files" "$W/bld/sw_build"
cp "$REPO"/3.build/csr_build/generated-files/{csr_pkg,csr}.sv "$W/bld/csr_build/generated-files/"
cp "$REPO/3.build/sw_build/imem.INIT.vh" "$W/bld/sw_build/"
[ -n "${CPU:-}" ] && { cpu_select "$W/1.hw/top.filelist" "$CPU" || exit 1; }
cd "$W"
SV=$(design_rtl 1.hw bld | grep -v /pypeline_build/soc/ | tr '\n' ' ')
# the files of one top: the design, and for a block top its own files
top_sv() {
  if [ "$1" = top ]; then echo "$SV"; else echo "$SV $(block_rtl "$1" 1.hw)"; fi
}
# every file one of the tops reads, once
ALL=$(for t in $TOPS; do top_sv $t; done | tr ' ' '\n' | awk 'NF && !seen[$0]++' | tr '\n' ' ')
OWN=$(own_rtl 1.hw bld | grep -v /pypeline_build/soc/ | tr '\n' ' ')
INC="bld/sw_build"
PRIMS="PLLE2_BASE BUFG IBUFGDS BUFGCTRL ODDR DSP48E1 STARTUPE2 LUT1 LUT2"

have() { command -v "$1" >/dev/null 2>&1; }
declare -A RESULT
# a phase not run: its tool (plugin, PYPELINEC, Xilinx stubs) not found; with
# LINT_REQUIRE_TOOLS=1 that fails it. skip_view: a phase the view leaves out
skip() {
  if [ "${LINT_REQUIRE_TOOLS:-0}" = 1 ]; then
    RESULT[$1]="FAILED (not run: $2; LINT_REQUIRE_TOOLS=1)"; echo "-- $1: FAILED, not run: $2"
  else
    RESULT[$1]="skipped ($2)"; echo "-- $1: skipped, $2"
  fi
}
skip_view() { RESULT[$1]="skipped (chip view only)"; echo "-- $1: skipped, chip view only"; }

# waiver regexes of one phase: the lines "<phase> <regex>" of the waivers file;
# a regex that never matches keeps grep -v -f from dropping every line when
# the phase has no waiver
waivers() {
  echo '^$'
  [ -f "$WAIVERS" ] || return 0
  awk -v ph="$1" '{ sub(/\r$/, "") } $1 == ph { sub(/^[ \t]*[^ \t]+[ \t]+/, ""); print }' "$WAIVERS"
}

# inline waivers .PIN (/*LINT:OK*/), as file:line:PIN (the first line keeps
# awk's NR==FNR test working when there is none)
{ echo "#"
  grep -n -o -E '\.[A-Za-z_][A-Za-z0-9_]*[[:space:]]*\([[:space:]]*/\*LINT:OK\*/[[:space:]]*\)' $ALL |
    sed -E 's/^([^:]*:[0-9]+):\.([A-Za-z0-9_]*).*/\1:\2/'
} > lint_ok.txt

found() {  # $1 phase; one finding per line on stdin (not a pipe: RESULT must stay in this shell)
  awk '!seen[$0]++' > $1.all  # a finding in a module that several tops share, once
  # drop findings about a pin waived inline: file:line plus the 'PIN' the tools
  # quote (Windows tools print \ in paths)
  awk 'NR == FNR { ok[$0] = 1; next }
       { l = $0; gsub(/\\/, "/", l)
         if (match(l, /[A-Za-z0-9_.\/-]+\.s?v:[0-9]+/)) {
           k = substr(l, RSTART, RLENGTH)
           if (match(l, /\047[A-Za-z_][A-Za-z0-9_]*\047/) && (k ":" substr(l, RSTART + 1, RLENGTH - 2)) in ok) next
         }
         print }' lint_ok.txt $1.all > $1.inline
  grep -E -v -f <(waivers $1) $1.inline > $1.findings
  local n=$(wc -l < $1.findings) t=$(wc -l < $1.all) i=$(wc -l < $1.inline)
  RESULT[$1]="$n finding(s), $((t - n)) waived ($((t - i)) inline)"
  [ "$n" -eq 0 ] || RESULT[$1]+=", see $W/$1.findings"
  echo "-- $1: $n finding(s), $((t - n)) waived ($((t - i)) inline)"
}

# a generated core's gzip'd netlist: the one top.filelist lists (the default
# one, or the streaming decrypt one, soc/<core>.stream.v.gz)
core_gz() {
  local f
  f=$(design_rtl "$REPO/1.hw" "$REPO/3.build" | grep -E "/pypeline_build/soc/$1\.[a-z.]*v$" | head -1)
  echo "${f:-$REPO/3.build/pypeline_build/soc/$1.v}.gz"
}

# Xilinx primitive stubs and the generated cores as black boxes, for the
# tags, Verilator, Yosys and slang phases
bb() {
  [ -s bb.sv ] && return 0
  have "$YOSYS_CONFIG" || return 1
  "$PYTHON" "$HERE/gen_xilinx_bb.py" "$("$YOSYS_CONFIG" --datdir)/xilinx" bb.tmp $PRIMS >/dev/null &&
    for c in $CORES; do
      "$PYTHON" "$HERE/gen_core_bb.py" "$(core_gz $c)" $c >> bb.tmp ||
        return 1
    done && mv bb.tmp bb.sv
}

# /*LINT:OK*/ on anything but an output port; the port directions come from the
# module headers of the design and the primitive stubs
# A tool that fails, or stops before the step its findings come from, fails its
# phase: "0 finding(s)" must not stand for "not checked"
failed() {  # $1 phase, $2 reason, $3 its log (default $W/<phase>.log)
  RESULT[$1]="FAILED ($2), see ${3:-$W/$1.log}"
  echo "-- $1: FAILED, $2"
}

# after found: a tool that exits non-zero must show why. By default the
# findings left after the waivers must hold an error (Verilator's %Error, a
# "file:line[:col]: error:" or GHDL's ":error:"): a waived warning never stands
# for a failed run. "any" (Verible, which exits 1 on any rule violation, waived
# or not): something must have been reported
exit_check() {  # $1 phase, $2 exit status, $3 "any" (optional)
  [ "$2" -eq 0 ] && return 0
  if [ "${3:-}" = any ]; then
    [ -s "$1.all" ] || failed "$1" "exit $2, nothing reported"
  elif ! grep -q -E '^%Error|^error:|: ?error:' "$1.findings"; then
    failed "$1" "exit $2, no unwaived error reported"
  fi
}

run_tags() {
  bb || { skip tags "no Xilinx stubs (yosys-config)"; return; }
  # every external_lib file too: one a generate branch instantiates is tagged
  # even when no file list names it
  CASE_RTL="$OWN" "$PYTHON" - -- bb.sv $ALL $(ls 1.hw/external_lib/*/*.sv) > tags.log <<'EOF'
import os, re, sys
files = list(dict.fromkeys(sys.argv[sys.argv.index('--') + 1:]))
text = {f: open(f).read() for f in files}
types = {'logic', 'wire', 'reg', 'signed', 'unsigned', 'var', 'bit', 'integer', 'tri'}
dirs = {}
for t in text.values():
    t = re.sub(r'//[^\n]*|/\*.*?\*/', '', t, flags=re.S)
    for m in re.finditer(r'\bmodule\s+(\w+)(.*?)\bendmodule', t, flags=re.S):
        d = dirs.setdefault(m.group(1), {})
        # ranges first: they can hold ( ), e.g. [$clog2(DEPTH):0]
        for p in re.finditer(r'\b(input|output|inout)\b(.*?)(?=\b(?:input|output|inout)\b|[;()]|$)',
                             re.sub(r'\[[^\]]*\]', ' ', m.group(2)), flags=re.S):
            for part in p.group(2).split(','):
                w = [x for x in re.findall(r'[A-Za-z_]\w*', part) if x not in types]
                if w:
                    d.setdefault(w[-1], p.group(1))
tag  = re.compile(r'\.(\w+)\s*\(\s*/\*LINT:OK\*/\s*\)')
inst = re.compile(r'\s*([A-Za-z_]\w*)\s*(#|\s\w+\s*\()')
kw   = {'if', 'else', 'for', 'begin', 'end', 'case', 'assign', 'module', 'always', 'always_ff',
        'always_comb', 'initial', 'function', 'task', 'return', 'generate'}
for f in files:
    lines = text[f].split('\n')
    for n, line in enumerate(lines, 1):
        for m in tag.finditer(line):
            typ = next((t.group(1) for i in range(n - 1, -1, -1)
                        for t in [inst.match(lines[i])] if t and t.group(1) not in kw), None)
            d = dirs.get(typ, {}).get(m.group(1))
            if d != 'output':
                print(f'{f}:{n}: LINT:OK on {d or "unknown"} port {typ}.{m.group(1)}')
# our RTL rule: every unique and priority case has a default, also a full one
# (no tool checks it: Verible's case-missing-default skips unique, Verilator
# and slang only flag values no item covers); unique0 has none
# (CASE_RTL: our own RTL, also the files no top reads)
third_party = re.compile(r'cpu\.PICORV32/|csr_build/')
tok = re.compile(r'\b(?:(unique0|unique|priority)\s+)?(case[zx]?|endcase|default)\b|([{}])')
blank = re.compile(r'"(?:\\.|[^"\\\n])*"|//[^\n]*|/\*.*?\*/', re.S)
for f in dict.fromkeys(files + os.environ.get('CASE_RTL', '').split()):
    if f == 'bb.sv' or third_party.search(f):
        continue
    # strings and comments blanked, newlines kept, so line numbers stay
    t = blank.sub(lambda m: re.sub(r'[^\n]', ' ', m.group(0)), text.get(f) or open(f).read())
    stack, braces = [], 0  # one [qualifier, line, brace depth, has default] per open case
    for m in tok.finditer(t):
        if m.group(3):
            braces += 1 if m.group(3) == '{' else -1
        elif m.group(2).startswith('case'):
            stack.append([m.group(1), t.count('\n', 0, m.start()) + 1, braces, False])
        elif m.group(2) == 'default':
            # a case label, not '{default: ...} in an assignment pattern
            if stack and stack[-1][2] == braces:
                stack[-1][3] = True
        elif stack:
            q, n, _, has = stack.pop()
            if q in ('unique', 'priority') and not has:
                print(f'{f}:{n}: {q} case without default')
    for q, n, _, _ in stack:
        print(f'{f}:{n}: case without endcase (an `ifdef around case or endcase?)')
    # our RTL rule: no `timescale, timeunit or timeprecision, also not under
    # SIM_ONLY: the simulator command line gives the timescale (1.hw/README.md)
    for m in re.finditer(r'`timescale\b|\btime(?:unit|precision)\b', t):
        print(f'{f}:{t.count(chr(10), 0, m.start()) + 1}: {m.group(0)}: no timescale in our RTL')
EOF
  local rc=$?
  [ $rc -eq 0 ] || { failed tags "exit $rc"; return; }
  # the core netlist listed against top_pkg's core profile
  "$PYTHON" "$HERE/check-core-profile.py" 1.hw/top_pkg.sv 1.hw/top.filelist "$REPO/3.build" \
    >> tags.log || { failed tags "check-core-profile.py exit $?"; return; }
  found tags < tags.log
}

run_verilator() {
  have "$VERILATOR" || { skip verilator "$VERILATOR not found"; return; }
  bb || { skip verilator "no Xilinx stubs (yosys-config)"; return; }
  cat > waive.vlt <<'VLT'
`verilator_config
lint_off -file "*bb.sv"
lint_off -file "*/cpu.PICORV32/*"
VLT
  # --timescale: none of the RTL sets one (no delays)
  local t rc=0
  for t in $TOPS; do
    "$VERILATOR" --lint-only -Wall -Wno-fatal --timing --timescale 1ns/1ns --top-module $t $VL_DEFS \
      -I$INC waive.vlt bb.sv $(top_sv $t) > verilator.$t.log 2>&1 || rc=$?
  done
  for t in $TOPS; do echo "-- top $t"; cat verilator.$t.log; done > verilator.log
  # A package is compiled whole by every top that reads it, and each top
  # reports the package parameters it does not use: one is unused only when
  # every top that reads the package reports it
  for t in $TOPS; do top_sv $t | tr ' ' '\n'; done |
    awk 'NF { n[$0]++ } END { for (f in n) print n[f], f }' > tops_per_file.txt
  found verilator < <(for t in $TOPS; do grep -E '^%(Warning|Error)' verilator.$t.log; done |
    awk 'NR == FNR { n[$2] = $1; next }
         /^%Warning-UNUSED[A-Z]*: [^ :]*_pkg\.sv:/ {
           f = $2; sub(/:.*/, "", f)
           if (++seen[$0] == n[f]) print
           next
         }
         { print }' tops_per_file.txt -)
  exit_check verilator $rc
}

run_yosys() {
  # the SIM_ONLY models (PLL clocks) are behavioural: check the netlist of the chip view only
  [ $VIEW = sim ] && { skip_view yosys; return; }
  have "$YOSYS" || { skip yosys "$YOSYS not found"; return; }
  bb || { skip yosys "no Xilinx stubs"; return; }
  local t rc
  : > yosys.log
  for t in $TOPS; do
    "$YOSYS" $YOSYS_ARGS -q -l yosys.$t.log -p "read_slang --allow-toplevel-iface-ports $SL_DEFS --top $t -I $INC \
        bb.sv $(top_sv $t); hierarchy -check -top $t; proc; check -nolatches -initdrv" >/dev/null 2>&1
    rc=$?
    cat yosys.$t.log >> yosys.log
    if [ $rc -ne 0 ] || ! grep -q 'Executing CHECK pass' yosys.$t.log; then
      failed yosys "top $t: exit $rc, CHECK pass not reached"; return
    fi
  done
  # read_slang's own warnings are the slang phase's business; take check's
  found yosys < <(for t in $TOPS; do awk '/Executing CHECK pass/ { c = 1 } c && /^Warning:/' yosys.$t.log; done)
}

# Our rule: every control flop and flag has a reset; data and address flops
# need none. A flop with no reset that reaches an enable, a select or a reset
# starts at X in a 4-state simulator and can lock the design up (eduBOS5
# dmem_vld). One finding per flop, at its source line; the rules are in
# run-lint-reset.py.
run_reset() {
  [ $VIEW = sim ] && { skip_view reset; return; }
  have "$YOSYS" || { skip reset "$YOSYS not found"; return; }
  bb || { skip reset "no Xilinx stubs"; return; }
  local t rc
  : > reset.log; : > reset.out
  for t in $TOPS; do
    "$YOSYS" $YOSYS_ARGS -q -l reset.$t.log -p "read_slang --allow-toplevel-iface-ports $SL_DEFS --top $t -I $INC \
        bb.sv $(top_sv $t); hierarchy -check -top $t; proc; write_json init.$t.json; flatten; opt_expr; opt_clean; \
        opt_dff; opt_clean; write_json reset.$t.json" >/dev/null 2>&1
    rc=$?
    cat reset.$t.log >> reset.log
    [ $rc -eq 0 ] && [ -s reset.$t.json ] || { failed reset "top $t: exit $rc, no netlist"; return; }
    "$PYTHON" "$HERE/run-lint-reset.py" reset.$t.json >> reset.out 2>> reset.log
    rc=$?
    [ $rc -eq 0 ] || { failed reset "top $t: netlist check exit $rc"; return; }
  done
  # eduBOS5 alone with the options no SoC build sets: the counters (RV32M is
  # on in the SoC too)
  local E=1.hw/ip.cpu/cpu.EDUBOS5
  "$YOSYS" $YOSYS_ARGS -q -l reset.cpu.log -p "read_slang --top edubos5 -G PLUS_HW_MUL=1 -G PLUS_COUNTERS=1 \
      $E/edubos5_pkg.sv $E/edubos5_rf.sv $E/edubos5_alu.sv $E/edubos5.sv; hierarchy -check -top edubos5; \
      proc; write_json init.cpu.json; flatten; opt_expr; opt_clean; opt_dff; opt_clean; write_json reset.cpu.json" \
      >/dev/null 2>&1
  rc=$?
  cat reset.cpu.log >> reset.log
  [ $rc -eq 0 ] && [ -s reset.cpu.json ] || { failed reset "eduBOS5 alone: exit $rc, no netlist"; return; }
  "$PYTHON" "$HERE/run-lint-reset.py" reset.cpu.json >> reset.out 2>> reset.log ||
    { failed reset "eduBOS5 alone: netlist check failed"; return; }
  # the generated cores, black boxes everywhere else, from their tracked netlist
  local c
  for c in $CORES; do
    gunzip -c "$(core_gz $c)" > $c.v &&
    "$YOSYS" $YOSYS_ARGS -q -l reset.$c.log -p "read_verilog $c.v; hierarchy -check -top $c; \
        proc; flatten; opt_expr; opt_clean; opt_dff; opt_clean; write_json reset.$c.json" >/dev/null 2>&1
    rc=$?
    cat reset.$c.log >> reset.log
    [ $rc -eq 0 ] && [ -s reset.$c.json ] || { failed reset "$c: exit $rc, no netlist"; return; }
    "$PYTHON" "$HERE/run-lint-reset.py" reset.$c.json >> reset.out 2>> reset.log ||
      { failed reset "$c: netlist check failed"; return; }
    rm -f $c.v
  done
  # paths relative to the work directory, as in the slang phase
  found reset < <(sed -E 's#^(\.\./)+[^ ]*/(1\.hw|bld)/#\2/#' reset.out | sort -u)
}

# Our rule: no initial value on an output port or a signal; a flop starts from
# its reset. Uses the netlists after proc that the reset phase writes when
# this run made them: the tops and eduBOS5 alone (the generated cores are not
# ours). The rules are in run-lint-init.py
run_init() {
  [ $VIEW = sim ] && { skip_view init; return; }
  have "$YOSYS" || { skip init "$YOSYS not found"; return; }
  bb || { skip init "no Xilinx stubs"; return; }
  local t rc E=1.hw/ip.cpu/cpu.EDUBOS5
  : > init.log; : > init.out
  for t in $TOPS cpu; do
    if [[ " $PHASES " != *" reset "* ]] || [ ! -s init.$t.json ]; then
      if [ $t = cpu ]; then
        "$YOSYS" $YOSYS_ARGS -q -l init.$t.log -p "read_slang --top edubos5 -G PLUS_HW_MUL=1 -G PLUS_COUNTERS=1 \
            $E/edubos5_pkg.sv $E/edubos5_rf.sv $E/edubos5_alu.sv $E/edubos5.sv; hierarchy -check -top edubos5; \
            proc; write_json init.$t.json" >/dev/null 2>&1
      else
        "$YOSYS" $YOSYS_ARGS -q -l init.$t.log -p "read_slang --allow-toplevel-iface-ports $SL_DEFS --top $t -I $INC \
            bb.sv $(top_sv $t); hierarchy -check -top $t; proc; write_json init.$t.json" >/dev/null 2>&1
      fi
      rc=$?
      cat init.$t.log >> init.log
      [ $rc -eq 0 ] && [ -s init.$t.json ] || { failed init "$t: exit $rc, no netlist"; return; }
    fi
    "$PYTHON" "$HERE/run-lint-init.py" init.$t.json >> init.out 2>> init.log ||
      { failed init "$t: netlist check failed"; return; }
  done
  found init < <(sed -E 's#^(\.\./)+[^ ]*/(1\.hw|bld)/#\2/#' init.out | sort -u)
}

# A memory mapped to block or LUT RAM must need no read-first or transparency
# logic in fabric: Yosys builds it there, saying so only in its debug log.
# synth_xilinx up to its memory mapping, then that step under debug, so the
# libraries and options are synth_xilinx's own. The memories' source lines
# come from a netlist written before it (after it, the simulation models it
# reads stop write_json). One finding per memory, at its source line; the
# rules are in run-lint-ram.py.
# Also the size of each memory, from a dump of the memories just before the
# mapping: depth first, LUT RAM up to RAM_LUT_MAX_DEPTH_XILINX words (256),
# block RAM deeper; width never decides (run-lint-ram.py)
run_ram() {
  [ $VIEW = sim ] && { skip_view ram; return; }
  have "$YOSYS" || { skip ram "$YOSYS not found"; return; }
  bb || { skip ram "no Xilinx stubs"; return; }
  local t rc syn
  : > ram.log; : > ram.out
  for t in $TOPS; do
    syn="synth_xilinx -family xc7 -top $t"
    "$YOSYS" $YOSYS_ARGS -q -l ram.$t.log -p "read_slang --allow-toplevel-iface-ports $SL_DEFS --top $t -I $INC \
        bb.sv $(top_sv $t); hierarchy -check -top $t; proc; flatten; write_json ram.$t.json; \
        $syn -run begin:map_memory; tee -q -o ram.$t.mem dump t:\$mem_v2; debug $syn -run map_memory:map_ffram" \
        >/dev/null 2>&1
    rc=$?
    cat ram.$t.log >> ram.log
    [ $rc -eq 0 ] && [ -s ram.$t.json ] && [ -e ram.$t.mem ] && grep -q 'Executing MEMORY_LIBMAP' ram.$t.log ||
      { failed ram "top $t: exit $rc, memory_libmap not reached"; return; }
    "$PYTHON" "$HERE/run-lint-ram.py" ram.$t.log ram.$t.json ram.$t.mem >> ram.out 2>> ram.log ||
      { failed ram "top $t: log check failed"; return; }
  done
  found ram < <(sed -E 's#^(\.\./)+[^ ]*/(1\.hw|bld)/#\2/#' ram.out | sort -u)
}

# IOB flops: every data pin of top reaches its flop directly, so Vivado and
# nextpnr can put the flop in the I/O tile (run-lint-iob.py). Uses the reset
# phase's netlist of top when this run made one
run_iob() {
  [ $VIEW = sim ] && { skip_view iob; return; }
  have "$YOSYS" || { skip iob "$YOSYS not found"; return; }
  bb || { skip iob "no Xilinx stubs"; return; }
  local rc
  if [[ " $PHASES " != *" reset "* ]] || [ ! -s reset.top.json ]; then
    "$YOSYS" $YOSYS_ARGS -q -l iob.log -p "read_slang --allow-toplevel-iface-ports $SL_DEFS --top top -I $INC \
        bb.sv $(top_sv top); hierarchy -check -top top; proc; flatten; opt_expr; opt_clean; opt_dff; \
        opt_clean; write_json reset.top.json" >/dev/null 2>&1
    rc=$?
    [ $rc -eq 0 ] && [ -s reset.top.json ] || { failed iob "exit $rc, no netlist"; return; }
  fi
  "$PYTHON" "$HERE/run-lint-iob.py" reset.top.json > iob.out 2>> iob.log ||
    { failed iob "netlist check failed"; return; }
  found iob < <(sed -E 's#^(\.\./)+[^ ]*/(1\.hw|bld)/#\2/#' iob.out | sort -u)
}

# Ticks, strobes and clock enables must be flopped: logic in their place adds
# itself to every path they enable (run-lint-strobe.py). The tops, on the
# reset phase's netlists when this run made them; not the generated cores
# (not ours)
run_strobe() {
  [ $VIEW = sim ] && { skip_view strobe; return; }
  have "$YOSYS" || { skip strobe "$YOSYS not found"; return; }
  bb || { skip strobe "no Xilinx stubs"; return; }
  local t rc
  : > strobe.log; : > strobe.out
  for t in $TOPS; do
    if [[ " $PHASES " != *" reset "* ]] || [ ! -s reset.$t.json ]; then
      "$YOSYS" $YOSYS_ARGS -q -l strobe.$t.log -p "read_slang --allow-toplevel-iface-ports $SL_DEFS --top $t -I $INC \
          bb.sv $(top_sv $t); hierarchy -check -top $t; proc; flatten; opt_expr; opt_clean; opt_dff; \
          opt_clean; write_json reset.$t.json" >/dev/null 2>&1
      rc=$?
      cat strobe.$t.log >> strobe.log
      [ $rc -eq 0 ] && [ -s reset.$t.json ] || { failed strobe "top $t: exit $rc, no netlist"; return; }
    fi
    "$PYTHON" "$HERE/run-lint-strobe.py" reset.$t.json >> strobe.out 2>> strobe.log ||
      { failed strobe "top $t: netlist check failed"; return; }
  done
  found strobe < <(sed -E 's#^(\.\./)+[^ ]*/(1\.hw|bld)/#\2/#' strobe.out | sort -u)
}

# CDC, reset and clock checks with the checkrtl plugin, on the netlist of top
# after opt_dff, as the reset phase makes it: read_slang gives a synchronous
# reset as a mux before a $dff, which the plugin would take for logic before a
# synchronizer; opt_dff makes it the flop's reset pin. Only top: the block tops
# have one clock.
#   checkrtl_models the plugin's pass (8ce297e2 or newer): plain RTL in place of
#                   the black boxes that have a model in our checkrtl_models
#                   (<name>.sv, -dir, ahead of the plugin's own) or are listed
#                   in one-clock.txt (a clocked shell made from the ports: the
#                   crypto core, DSP48E1). The checker follows clocks through
#                   them and sees what samples their pins. README.md there: the
#                   method, how to add one.
#                   NO_CHECKRTL_MODELS=1 runs without the pass: no models at all,
#                   to compare
#   -clock-buffers  only these black boxes pass a clock on. Not the BUFGMUX family, which
#                   the plugin's default list has: it has a model
#   -cdc-attr none  ASYNC_REG does not excuse a crossing: the plugin would
#                   accept a single marked flop with no second stage
#   -sdc            top.xdc, the reference for rule sdc: every clock of the
#                   design declared, every declared clock on a real object, and
#                   every crossing between two clocks declared asynchronous
# The rules are those on clocks and resets, sdc, and xctrl (17fbba4a or newer):
# a register with no reset and no power-up value whose X decides what a reset
# register captures (unreset_control; not when that register captures under an
# enable of reset registers alone, chipsalliance/uhdm2rtlil#1920), or what it
# captures itself (unreset_self: X for ever). Data and address flops need no
# reset here (the reset phase checks the control ones); the data registers of
# third-party code that it still takes for control are declared:
#   -data           CHECKRTL_DATA, as design names: the module forms of the
#                   pattern find nothing in the flattened netlist. Each was read
#                   against its users: looked at only under its valid, or in a
#                   state that comes after its load, or (PicoRV32) steering only
#                   data whose per-operation clear opt_dff makes a reset pin
# Then rstglitch once more with -all, in a run of its own (-all also widens
# cdc, rdc and cdcbus): kind gated, any logic on an asynchronous reset, as
# Vivado's LUTAR-1. No -testmode: the design has no scan test pin.
# Not rstmix: opt_dff makes a synchronous reset pin of any select that picks a
# constant, of either level. Widths, unused signals, latches and loops are the
# business of the verilator and yosys phases
CHECKRTL_RULES="cdc cdcbus cdcdup reconv rdc rstsync rstglitch rstclk clkdata clkgate clkedge looppath sdc xctrl"
CHECKRTL_DATA=(
  '*.g_skid.m_axis_tdata_reg'                 # axis_register (skid): AXI-Stream data
  '*.axis_gmii_rx_inst.gmii_rxd_d?'           # axis_gmii_rx: the received bytes
  '*.pcpi_div.dividend' '*.pcpi_div.divisor'  # PicoRV32: divider operands (CPU=picorv32)
  '*.pcpi_mul.rs1'                            # PicoRV32: multiplier operand
)
run_checkrtl() {
  [ $VIEW = sim ] && { skip_view checkrtl; return; }
  have "$YOSYS" || { skip checkrtl "$YOSYS not found"; return; }
  bb || { skip checkrtl "no Xilinx stubs"; return; }
  rm -rf checkrtl.* checkrtl_models
  if ! "$YOSYS" -m "$CHECKRTL" -p 'help checkrtl' > checkrtl.log 2>&1 ||
     ! grep -q '^ *checkrtl \[' checkrtl.log; then
    if [ -z "$CHECKRTL_SET" ] && grep -q 'checkrtl\.so: cannot open shared object file' checkrtl.log; then
      skip checkrtl "no checkrtl plugin in $YOSYS (set CHECKRTL=<checkrtl.so>)"
    else
      failed checkrtl "plugin $CHECKRTL does not load"
    fi
    return
  fi
  # a black box that has a model is that RTL here
  local rc models="checkrtl_models -dir $HERE/checkrtl_models -one-clock-file $HERE/checkrtl_models/one-clock.txt;"
  if [ -n "${NO_CHECKRTL_MODELS:-}" ]; then
    models=""
  elif ! "$YOSYS" -m "$CHECKRTL" -p 'help checkrtl_models' > checkrtl.log 2>&1 ||
       ! grep -q '^ *checkrtl_models \[' checkrtl.log; then
    failed checkrtl "checkrtl plugin too old, need 8ce297e2 or newer (no checkrtl_models pass)"
    return
  fi
  # CHECKRTL_MODELS_PATH unset: only our models and the plugin's
  env -u CHECKRTL_MODELS_PATH \
  "$YOSYS" $YOSYS_ARGS -m "$CHECKRTL" -q -l checkrtl.log -p "read_slang --allow-toplevel-iface-ports $SL_DEFS \
      --top top -I $INC bb.sv $(top_sv top); $models hierarchy -check -top top; \
      proc; flatten; opt_expr; opt_clean; opt_dff; opt_clean; write_json checkrtl.net.json; \
      checkrtl $(printf -- '-rule %s ' $CHECKRTL_RULES) \
      $(printf -- '-data %s ' "${CHECKRTL_DATA[@]}") \
      -clock-buffers BUFG,IBUFGDS -cdc-attr none \
      -sdc 1.hw/constraints/top.xdc \
      -max-violations 0 -json checkrtl.json; \
      checkrtl -rule rstglitch -all -clock-buffers BUFG,IBUFGDS -cdc-attr none \
      -max-violations 0 -json checkrtl.rstglitch.json" >/dev/null 2>&1
  rc=$?
  [ $rc -eq 0 ] && [ "$(grep -c '^==== end of checkrtl report' checkrtl.log)" -eq 2 ] &&
    [ -s checkrtl.json ] && [ -s checkrtl.rstglitch.json ] ||
    { failed checkrtl "exit $rc, no report"; return; }
  "$PYTHON" "$HERE/run-lint-checkrtl.py" checkrtl.json checkrtl.net.json checkrtl.rstglitch.json \
    > checkrtl.out 2>> checkrtl.log ||
    { failed checkrtl "report check failed"; return; }
  found checkrtl < <(sed -E -e 's#^(\.\./)+[^ ]*/(1\.hw|bld)/#\2/#' \
    -e 's#^[^ :]*/hw_build\.openXC7/(checkrtl_models/)#\1#' checkrtl.out | sort -u)
}

# The chip view through read_slang, the front end that synthesizes it; the
# simulation view through standalone slang, a full IEEE compiler: read_slang
# rejects the SIM_ONLY constructs a synthesis front end has no use for
# ($value$plusargs, dynamic strings, reals, SVA action blocks), and the
# simulation view is never synthesized
run_slang() {
  bb || { skip slang "no Xilinx stubs"; return; }
  local t rc=0
  if [ $VIEW = sim ]; then
    have "$SLANG" || { skip slang "$SLANG not found (standalone slang, OSS CAD Suite)"; return; }
    for t in $TOPS; do
      "$SLANG" -q --allow-toplevel-iface-ports $SL_DEFS --top $t -I $INC -Wextra \
        bb.sv $(top_sv $t) > slang.$t.log 2>&1 || rc=$?
    done
  else
    have "$YOSYS" || { skip slang "$YOSYS not found"; return; }
    for t in $TOPS; do
      "$YOSYS" $YOSYS_ARGS -q -l slang.$t.log -p "read_slang --allow-toplevel-iface-ports $SL_DEFS \
          --top $t -I $INC -Wextra bb.sv $(top_sv $t)" >/dev/null 2>&1 || rc=$?
    done
  fi
  for t in $TOPS; do echo "-- top $t"; cat slang.$t.log; done > slang.log
  # slang and the built-in read_slang print "file:line:col: warning:" and
  # "error:"; the yosys-slang plugin "file:line: Warning:", read_slang's
  # elaboration errors "file:line: ERROR:" (or "Error:"): bring all to the first
  # form, so the waivers match either and every error is a finding. A Yosys
  # ERROR with no source line is one too ("Design elaboration failed" only sums
  # up the errors above it). Paths come relative to the work directory, after
  # any ../. The stubs' and PicoRV32's warnings are not shown, their errors are
  found slang < <(sed -E 's#^(\.\./)+[^ ]*/(1\.hw|bld)/#\2/#;
                          s/^([^ :]+:[0-9]+): Warning:/\1:0: warning:/;
                          s/^([^ :]+:[0-9]+): (Error|ERROR):/\1:0: error:/;
                          /^ERROR: Design elaboration failed/d;
                          s/^ERROR: /yosys: error: /' slang.log |
                  grep -E '^([^ ]+: )?(warning|error):' |
                  grep -v -E '^(bb\.sv|1\.hw/ip\.cpu/cpu\.PICORV32/[^ :]+):[0-9:]+ warning:')
  exit_check slang $rc
}

run_verible() {
  have "$VERIBLE" || { skip verible "$VERIBLE not found"; return; }
  cp "$HERE/run-lint.verible" .
  "$VERIBLE" --rules_config=run-lint.verible $OWN > verible.log 2>&1
  local rc=$?
  [ $rc -le 1 ] || { failed verible "exit $rc"; return; }
  found verible < <(grep -E ':[0-9]+:[0-9]+' verible.log)
  exit_check verible $rc any
}

# Pypeline VHDL, generated once into $W/pypeline for both ghdl phases
pypeline_vhdl() {
  [ -s pypeline/vhdl_files.txt ] && return 0
  [ -e pypeline.failed ] && return 1
  # no __pycache__ in the source tree. --comb with --no_synth: with Vivado
  # found, a plain --no_synth build writes no vhdl_files.txt (without a
  # synthesis tool pypelinec switches to --comb itself)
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

# Vivado has its own primitives, so no stubs here; the generated core is a
# black box (Vivado's attribute). One synthesis serves the cdc, check-timing
# and methodology phases (about 3 min); VIVADO_RC keeps its outcome
VIVADO_RC=
vivado_run() {
  [ -n "$VIVADO_RC" ] && return $VIVADO_RC
  local c
  : > core_bb.tmp
  for c in $CORES; do
    "$PYTHON" "$HERE/gen_core_bb.py" "$(core_gz $c)" $c >> core_bb.tmp ||
      { VIVADO_RC=2; echo "core black box" > vivado.err; return 2; }
  done
  sed 's/(\* blackbox \*)/(* black_box *)/' core_bb.tmp > core_bb.sv
  cat > vivado.tcl <<EOT
read_verilog -sv {core_bb.sv $SV}
read_xdc 1.hw/constraints/top.xdc
synth_design -top top -part $PART -flatten_hierarchy rebuilt -include_dirs $INC
report_cdc -details -file cdc.rpt
report_clock_interaction -file clock_interaction.rpt
check_timing -verbose -file check_timing.rpt
report_methodology -file methodology.rpt
EOT
  rm -f cdc.rpt check_timing.rpt methodology.rpt
  "$VIVADO" -mode batch -nojournal -log vivado.log -source vivado.tcl >/dev/null 2>&1
  VIVADO_RC=$?
  echo "exit $VIVADO_RC" > vivado.err
  [ $VIVADO_RC -eq 0 ] && [ -s cdc.rpt ] && [ -s check_timing.rpt ] && [ -s methodology.rpt ] ||
    { [ $VIVADO_RC -eq 0 ] && VIVADO_RC=3; echo "exit $VIVADO_RC, a report is missing" > vivado.err; }
  return $VIVADO_RC
}

vivado_phase() {  # $1 phase: skip without Vivado or in the sim view, else run it once
  [ $VIEW = sim ] && { skip_view $1; return 1; }
  have "$VIVADO" || { skip $1 "$VIVADO not found"; return 1; }
  vivado_run || { failed $1 "Vivado: $(cat vivado.err)" "$W/vivado.log"; return 1; }
}

run_cdc() {
  vivado_phase cdc || return
  # detail rows: <row> CDC-<n> <severity> <description> ... <from> <to>
  found cdc < <(grep -E '^ +[0-9]+ +CDC-[0-9]+ +(Critical|Warning) ' cdc.rpt)
}

# check_timing: every HIGH or MEDIUM line, as "<check>: <line>" (no_clock,
# unconstrained_internal_endpoints, no_input_delay, multiple_clock, loops, ...)
run_check_timing() {
  vivado_phase check-timing || return
  found check-timing < <(awk '/^[0-9]+\. checking / { chk = $3 }
      /\((HIGH|MEDIUM)\) *$/ { l = $0; sub(/^ +/, "", l); print chk ": " l }' check_timing.rpt)
}

# report_methodology: every Critical Warning and Warning, as
# "<rule> <severity>: <message>" (TIMING-17 Critical Warning: The clock pin ...);
# and every CRITICAL WARNING of the Vivado run that points at an XDC line
# (a constraint on nothing: "'set_property' expects at least one object"), as
# "XDC <file>:<line>: <message>"
run_methodology() {
  vivado_phase methodology || return
  found methodology < <(awk '/^[A-Z]+-[0-9]+#[0-9]+ (Critical Warning|Warning) *$/ {
      r = $1; sub(/#.*/, "", r); s = $0; sub(/^[^ ]+ /, "", s); sub(/ +$/, "", s)
      getline; getline m; sub(/ +$/, "", m); print r " " s ": " m }' methodology.rpt
    sed -n -E 's#^CRITICAL WARNING: (.*) \[([^]]*/)?([^]/]+\.xdc):([0-9]+)\]$#XDC \3:\4: \1#p' vivado.log)
}

for ph in $PHASES; do
  echo "== $ph"; run_${ph//-/_}  # names checked at start-up
done

echo; echo "== summary  ($VIEW view${LINT_WORK:+, $W})"
FAIL=0
for ph in $PHASES; do
  printf '  %-14s %s\n' "$ph" "${RESULT[$ph]}"
  case ${RESULT[$ph]} in skipped*|"0 finding"*) ;; *) FAIL=1 ;; esac
done
[ $FAIL = 1 ] || LINT_PASSED=1
exit $FAIL

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# Ported from: openPCIE / openCologne-PCIE (4.build)
# -----------------------------------------------------------------------------
