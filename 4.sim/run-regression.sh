#!/bin/bash
# SPDX-FileCopyrightText: 2026 Chili.CHIPS
#
# SPDX-License-Identifier: BSD-3-Clause
#
# Regression, before a push (about 13.5 min at the default JOBS, 8 here: all of it
# cosim-e2e, which starts first; about 42 min with JOBS=1): run-sanity.sh, then the other
# block benches, the DPE throughput (perf: clocks per frame, a ceiling),
# other simulators, and the co-simulation with the VProc CPU, under UART
# bus stress (#61), across a reboot (#86, #4), with a saved configuration in
# the flash (#4), a PCAP replay (the firmware on the ISS and on the host),
# and the end-to-end WireGuard test. Prints one line per run, logs in
# logs/regression/; exits 1 if any run fails.
#
# REGRESS_RINGS=1 also runs the TRNG bench on its ring-oscillator model
# (+trng_rings=1, about 30 min more).
#
# The runs go side by side, JOBS at a time (default: half the cores, at most
# one per RUN_MB of free memory), the longest first (the last passes' times,
# else EST's), each in a folder of its own (a bench: rtl/<bench>/output-<name>/,
# make OUT; a co-simulation: logs/regression/<name>/, make RUN_DIR) with its
# share of the cores (NPROC; sanity takes up to 2 slots, cosim-e2e 3/8 of
# them). A passed run's folder is removed, a failed one's kept (KEEP=1 keeps
# all). The lines come in the order below. JOBS=1: one after the other in
# the usual folders, as before. One regression at a time per checkout;
# Ctrl-C stops every run.
#
# Usage: [JOBS=N] [KEEP=1] bash run-regression.sh [-j N]

set -u
if [ "${BASH_VERSINFO[0]}" -lt 5 ] || { [ "${BASH_VERSINFO[0]}" = 5 ] && [ "${BASH_VERSINFO[1]}" -lt 1 ]; }; then
  echo "regression: needs bash 5.1 or later (wait -n -p), not $BASH_VERSION"; exit 2
fi
cd "$(dirname "$0")"
LOG=$PWD/logs/regression  # not obj/: the co-simulation's make clean removes it
mkdir -p "$LOG"
exec 9> "$LOG/.lock"  # held by the runs too, until the last ends
flock -n 9 || { echo "regression: already running in this checkout"; exit 2; }
fails=0

case "${1:-}" in
  -j) JOBS=${2:-}; shift; [ $# = 0 ] || shift ;;
  -j*) JOBS=${1#-j}; shift ;;
esac
[ $# = 0 ] || { echo "usage: [JOBS=N] bash run-regression.sh [-j N]"; exit 2; }
# a run's peak memory, measured 2026-11-30 cold (no ccache, NPROC=2): 2.3 GB, a
# co-simulation's Verilator (single-threaded); all runs at JOBS=8: 10 GB
RUN_MB=3000
MEM_BOUND=
KEEP=${KEEP:-0}
if [ -z "${JOBS+set}" ]; then  # not given (-j or JOBS=, even empty, is checked below)
  JOBS=$(($(nproc) / 2))
  mem=$(awk '/^MemAvailable:/ { print int($2 / 1024) }' /proc/meminfo)
  [ $((mem / RUN_MB)) -lt $JOBS ] && JOBS=$((mem / RUN_MB)) MEM_BOUND=1
  [ $JOBS -ge 1 ] || JOBS=1
fi
case $JOBS in '' | *[!0-9]* | 0*) echo "JOBS must be a positive number (got \"$JOBS\")"; exit 2 ;; esac
# a slot's share of the cores (a run's NPROC: its slots times this); 2 when
# memory set JOBS (RUN_MB's)
CORES=$(($(nproc) / JOBS))
[ -n "${MEM_BOUND:-}" ] && [ $CORES -gt 2 ] && CORES=2
[ $CORES -ge 1 ] || CORES=1

report() {  # name, ok (1/0), seconds, what, result
  # only a pass's time orders the next regression: a fast fail would put the
  # run last
  if [ "$2" = 1 ]; then TIMES[$1]=$3; else fails=$((fails + 1)); fi
  printf '%-22s %4d s  %-4s %-40s %s\n' "$1" "$3" "$([ "$2" = 1 ] && echo PASS || echo FAIL)" "$4" "$5"
}

# ---- the runs: each prints its report() call, made in list order ----------
result() { printf 'report'; printf ' %q' "$@"; echo; }
own_out() { [ $JOBS = 1 ] || echo "OUT=output-$1"; }      # a bench's folder
own_run() { [ $JOBS = 1 ] || echo "RUN_DIR=$LOG/$1"; }    # a co-simulation's
# a passed run's own folder goes (about 5 GB in all); a failed one's stays,
# for debugging; KEEP=1 keeps them all. JOBS=1: the usual folders stay
tidy() {  # ok (1/0), folder
  [ "$1" = 1 ] && [ $JOBS != 1 ] && [ "$KEEP" != 1 ] && rm -rf "$2"
  return 0
}

do_sanity() {
  local t0=$SECONDS ok=0
  bash ./run-sanity.sh > "$LOG/sanity.log" 2>&1 && ok=1
  printf 'cat %q\n' "$LOG/sanity.log"
  result sanity $ok $((SECONDS - t0)) "run-sanity.sh" "$(tail -1 "$LOG/sanity.log")"
}

do_bench() {  # name, bench folder, make variables
  local n=$1 b=$2 t0=$SECONDS ok=0 r
  shift 2
  make -C rtl/"$b" all $(own_out $n) "$@" > "$LOG/$n.log" 2>&1 && ok=1
  r=$(grep -a 'RESULT:' "$LOG/$n.log" | tail -1)
  tidy $ok rtl/"$b"/output-"$n"
  result "$n" $ok $((SECONDS - t0)) "rtl/$b $*" "${r:-exit $([ $ok = 1 ] && echo 0 || echo 1)}"
}

do_cosim() {  # name, the line that must appear, make variables
  local n=$1 want=$2 t0=$SECONDS ok=0 r
  shift 2
  make -f MakefileVProc.mk clean $(own_run $n) > /dev/null 2>&1
  make -f MakefileVProc.mk run $(own_run $n) "$@" > "$LOG/$n.log" 2>&1 && ok=1
  grep -a -q -i "All frames received" "$LOG/$n.log" || ok=0  # (PCAP: "all frames")
  [ -z "$want" ] || grep -a -q "$want" "$LOG/$n.log" || ok=0
  ! grep -a -q -E "(UART_SOP_TEST|UART_REBOOT_TEST|UART_PRELOAD_TEST|CHK_UART_BUS|UDP_TEST).*FAIL" "$LOG/$n.log" || ok=0
  r=$(grep -a -i -E "All frames received|UDP_TEST|UART_SOP_TEST|UART_REBOOT_TEST|UART_PRELOAD_TEST|UART_BUS_STRESS:|time limit" \
    "$LOG/$n.log" | tail -1)
  tidy $ok "$LOG/$n"
  result "$n" $ok $((SECONDS - t0)) "$*" "${r:-no result, see $LOG/$n.log}"
}

# a co-simulation with the flash preloaded (#4): its images made first, in a
# folder of its own (2.sw/tests/config "make preload", OUT), then do_cosim
# with FLASH_INIT the one named
do_preload() {  # name, image (flash_preload.hex, flash_full.hex), the line that must appear, make variables
  local n=$1 img=$LOG/$1-img f=$2
  shift 2
  if ! make -C ../2.sw/tests/config preload OUT="$img" > "$LOG/$n-img.log" 2>&1; then
    result "$n" 0 0 "2.sw/tests/config preload" "no flash image, see $LOG/$n-img.log"
    return
  fi
  do_cosim "$n" "$@" FLASH_INIT="$img/$f"
  [ "$KEEP" = 1 ] || rm -rf "$img"
}

# the end-to-end WireGuard test (README.md "End-to-end WireGuard test"):
# every check must print its PASS line
E2E_CHECKS="0-config 0-net 0s-save 2p-port 2d-default 1-handshake 4a-confirm-wait 2n-neighbor 2x-ingress 2c-collide 2a-peer-to-lan 4b-confirmed 2b-lan-to-peer
  3-replay 5a-keepalive 4c-rekey-peer 4d-keep 5d-prompt-guard 5c-reject 4e-initiator 5b-rekey-time
  7-keepalive-only 6-cookie 8-keepalive-confirms 9-input-lost 10-net-change 11-erase 2t-ttl 2w-ping 2h-csum 2g-gateway 2o-order 2o-auto 12-peer-remove"
do_e2e() {  # name, make variables
  local n=$1 t0=$SECONDS ok=0 r c
  shift
  make -f MakefileVProc.mk clean $(own_run $n) > /dev/null 2>&1
  make -f MakefileVProc.mk run WG_E2E=1 $(own_run $n) "$@" > "$LOG/$n.log" 2>&1 && ok=1
  for c in $E2E_CHECKS; do grep -a -q "E2E: PASS $c " "$LOG/$n.log" || ok=0; done
  grep -a -q "E2E: ALL PASS" "$LOG/$n.log" || ok=0
  ! grep -a -q "E2E: FAIL" "$LOG/$n.log" || ok=0
  r=$(grep -a -E "E2E: (ALL PASS|FAILED)|time limit" "$LOG/$n.log" | tail -1)
  tidy $ok "$LOG/$n"
  result "$n" $ok $((SECONDS - t0)) "WG_E2E=1 $*" "${r:-no result, see $LOG/$n.log}"
}

do_perf() {  # name, CASE, the most clocks per frame (out): the DPE's throughput
  local n=$1 c=$2 max=$3 t0=$SECONDS ok=0 r clk
  [ $JOBS = 1 ] || make -C rtl/dpe_switch clean $(own_out $n) > /dev/null 2>&1
  make -C rtl/dpe_switch perf CASE="$c" $(own_out $n) > "$LOG/$n.log" 2>&1 && ok=1
  r=$(grep -a '^PERF: out' "$LOG/$n.log" | tail -1)
  clk=$(echo "$r" | sed -n 's/.* frames, \([0-9.]*\) clocks per frame.*/\1/p')
  [ -n "$clk" ] && awk -v c="$clk" -v m="$max" 'BEGIN { exit !(c <= m) }' || ok=0
  tidy $ok rtl/dpe_switch/output-"$n"
  result "$n" $ok $((SECONDS - t0)) "rtl/dpe_switch perf $c (<= $max)" "${r:-no PERF line}"
}

# ---- the list --------------------------------------------------------------
N=0
declare -a NAME SLOTS CMD
job() {  # name, slots (of JOBS: its NPROC is slots x CORES), function, arguments
  local s=$(($2 < 1 ? 1 : $2))
  NAME[N]=$1 SLOTS[N]=$((s < JOBS ? s : JOBS)) CMD[N]=$(printf '%q ' "${@:3}"); N=$((N + 1))
}
# sanity: its runs one after the other, mostly one thread each: a quarter of
# the slots, at most 2. cosim-e2e, the longest: 3/8 of them, for its build
sanity() { job sanity $((JOBS / 4 < 2 ? JOBS / 4 : 2)) do_sanity; }
bench()  { job "$1" 1 do_bench "$@"; }
cosim()  { job "$1" 1 do_cosim "$@"; }
e2e()    { job "$1" $((JOBS * 3 / 8)) do_e2e "$@"; }
perf()   { job "$1" 1 do_perf "$@"; }
preload() { job "$1" 1 do_preload "$@"; }
# a run's seconds (JOBS=8, a fresh copy, 2026-11-30) until a pass times it
# (.times): so the longest start first on a fresh copy too. Not listed: 30.
# cosim-pcap-host: alone, cold, 2026-12-08
declare -A EST=([cosim-e2e]=800 [sanity]=340 [cosim-pcap]=300 [cosim-pcap-host]=450 [cosim-stress]=220
  [cosim-vproc]=150 [cosim-reboot]=620 [cosim-preload]=300 [cosim-preload-full]=400 [dpe-switch]=80 [perf-enc]=80 [perf-dec]=70 [perf-mix]=50
  [perf-enc20]=40 [perf-dec20]=40 [perf-mix20]=40 [flash-janushdl]=40 [trng-janushdl]=35 [trng-rings]=2100)

sanity
bench chacha20poly1305 chacha20poly1305_encrypt
bench dpe              dpe
bench dpe-mux          dpe_mux
bench dpe-demux        dpe_demux
bench dpe-switch       dpe_switch
# throughput, 1420- and 20-byte packets back to back (3.build/pypeline_build/
# README.md, "Throughput in the SoC"): fail when a change makes the DPE slower
perf  perf-enc         enc1420 101
perf  perf-dec         dec1420 101
perf  perf-mix         mix1420 101
perf  perf-enc20       enc20   10.5
perf  perf-dec20       dec20   10.5
perf  perf-mix20       mix20   9.4
bench gmii2gmii        gmii2gmii_test
bench pcap-rw          pcap_reader_writer
bench trng-icarus      trng SIM=icarus
bench trng-janushdl    trng SIM=janushdl
bench flash-janushdl   flash_spi SIM=janushdl
bench peer-janushdl    lkup_peer_table SIM=janushdl
[ "${REGRESS_RINGS:-0}" = 1 ] && bench trng-rings trng PLUSARGS="+trng_rings=1 +notrace"

cosim cosim-vproc  "" CPU=vproc
# the UART takes the bus while the firmware stores (#61): every write lands
cosim cosim-stress "UART_BUS_STRESS: 4 bus writes, 0 data errors" CPU=rtl \
  USRSIMOPTS="-GUART_BUS_STRESS_N=4"
# no cryptokey entry survives "reboot" (#86), the saved configuration does
# (#4): on the RTL CPU (VProc parks on reboot), no waveform
cosim cosim-reboot "UART_REBOOT_TEST: PASS" CPU=rtl TRACE=0 USRSIMOPTS="-GUART_REBOOT_TEST=1"
# a saved configuration restored at boot (#4): the flash preloaded with a
# record (2.sw/tests/config "make preload"): key pair, a peer, routes, network
preload cosim-preload flash_preload.hex "UART_PRELOAD_TEST: PASS" CPU=rtl TRACE=0 \
  USRSIMOPTS="-GUART_PRELOAD_TEST=1"
# the same with the full image: 63 peers, 63 routes (its boot and wg show
# of 63 peers take longer than the default TIMEOUTUS)
preload cosim-preload-full flash_full.hex "UART_PRELOAD_TEST: PASS" CPU=rtl TRACE=0 \
  USRSIMOPTS="-GUART_PRELOAD_TEST=2" TIMEOUTUS=120000
# a PCAP replayed through the device to two receivers (usercode/VUserMainPcap.cpp,
# the firmware on the rv32 ISS): routed to each receiver's MAC (#82), every frame in
cosim cosim-pcap   "PCAP: all frames received" BUILD=ISS UDP_C=VUserMainPcap.cpp
# the same with the firmware compiled for the host (BUILD=DEFAULT)
cosim cosim-pcap-host "PCAP: all frames received" BUILD=DEFAULT UDP_C=VUserMainPcap.cpp
# the firmware on VProc against the real data plane: handshakes, data both
# ways, replay, the session pool, the timers (scaled), a cookie reply
e2e   cosim-e2e    CPU=vproc

# ---- run the list, JOBS at a time ------------------------------------------
# Ctrl-C, TERM or an early exit: the runs' shells first (they start the next
# command, and carry no tag: only an exec'd process shows it), then every
# process of the runs, found by the tag in its environment (unique to this
# regression), is stopped
ID=$$-$(date +%s%N)
tagged() { grep -l -s -z -E "^WG_REGRESSION=$ID/" /proc/[0-9]*/environ | cut -d/ -f3; }
kill_runs() {
  local p
  p=$(jobs -p); [ -z "$p" ] || kill -TERM $p 2> /dev/null
  p=$(tagged); [ -n "$p" ] || return 0
  kill -TERM $p 2> /dev/null; sleep 2
  p=$(tagged); [ -z "$p" ] || kill -KILL $p 2> /dev/null
}
trap 'trap - INT TERM EXIT; kill_runs; wait; echo "regression: interrupted"; exit 130' INT TERM
trap kill_runs EXIT

# the longest first, by the last passes' times, else EST (JOBS=1: in list
# order). .times: "name seconds" lines; any other line is skipped
declare -A TIMES=()
if [ -f "$LOG/.times" ]; then
  while read -r n t _; do
    [[ $n =~ ^[A-Za-z0-9_.-]+$ && $t =~ ^[0-9]+$ ]] && TIMES[$n]=$t
  done < "$LOG/.times"
fi
ORDER=($(for ((i = 0; i < N; i++)); do
  t=${TIMES[${NAME[i]}]:-${EST[${NAME[i]}]:-30}}; [ $JOBS = 1 ] && t=0; echo "$t $i"
done | sort -s -k1,1rn | awk '{ print $2 }'))

if [ $JOBS -gt 1 ]; then  # what the runs share, made once before they start
  echo "regression: JOBS=$JOBS, NPROC=$CORES a slot"
  ( make -f MakefileVProc.mk vip unpack || exit 1
    for m in rtl/*/Makefile; do make -C "${m%/Makefile}" unpack || exit 1; done
  ) > "$LOG/prepare.log" 2>&1 || { echo "regression: preparing failed, see $LOG/prepare.log"; exit 1; }
elif [ -n "$MEM_BOUND" ]; then  # one at a time for the memory: its cores too
  echo "regression: JOBS=1 (memory), NPROC=$CORES"
fi

RES=$LOG/.runs  # run i's report() call, and its shell's own errors
rm -rf "$RES"
mkdir -p "$RES"
declare -a STATE  # run i: "" waiting, r running, d ended
declare -A RUN_OF  # pid: its run
next=0 out=0 free=$JOBS  # free: the slots not taken
while :; do
  while [ $out -lt $N ] && [ "${STATE[out]:-}" = d ]; do  # the ended ones, in list order
    if [ -s "$RES/$out" ]; then . "$RES/$out"
    else report "${NAME[out]}" 0 0 "" "no result, see $RES/$out.err"; fi
    out=$((out + 1))
  done
  [ $out -lt $N ] || break
  while [ $next -lt $N ] && [ ${SLOTS[${ORDER[next]}]} -le $free ]; do  # in ORDER
    i=${ORDER[next]}
    ( export WG_REGRESSION=$ID/${NAME[i]}
      [ $JOBS = 1 ] && [ -z "$MEM_BOUND" ] || export NPROC=$((SLOTS[i] * CORES))
      eval "${CMD[i]}" ) > "$RES/$i" 2> "$RES/$i.err" &
    RUN_OF[$!]=$i; STATE[i]=r; next=$((next + 1)) free=$((free - SLOTS[i]))
  done
  pid=
  wait -n -p pid
  [ -n "${pid:-}" ] && [ -n "${RUN_OF[$pid]:-}" ] || { echo "regression: lost track of the runs"; exit 1; }
  i=${RUN_OF[$pid]}; STATE[i]=d; unset "RUN_OF[$pid]"; free=$((free + SLOTS[i]))
done
# this list's runs only; written whole, then put in place
for n in "${NAME[@]}"; do
  [ -z "${TIMES[$n]:-}" ] || echo "$n ${TIMES[$n]}"
done > "$LOG/.times.tmp" && mv -f "$LOG/.times.tmp" "$LOG/.times"

echo "regression: $fails failed"
[ $fails = 0 ]

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
