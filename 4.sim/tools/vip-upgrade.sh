#!/bin/bash
# SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba
#
# SPDX-License-Identifier: BSD-3-Clause
#
# Upgrade the co-simulation models in 4.sim/models from their upstream sources
# (github.com/wyvernSemi): VProc, mem_model, rv32, udpIpPg. Rebuilds
# libcosimlnx.a and the udpIpPg libraries, copies headers and HDL, refreshes
# the rv32 sources and re-applies our local changes (the *.patch files; see
# 4.sim/README.md, "Local changes"), and sets VPROCVERSION and MEMVERSION in
# MakefileVProc.mk, which clones the same versions for its build. VProc,
# mem_model and rv32 are used at commits past their last tags, so pass their
# refs to keep them.
#
# usage:  bash 4.sim/tools/vip-upgrade.sh          latest tag of each model
#         VPROC_REF=ae80e5b5 MEM_MODEL_REF=c7b9c62 RV32_REF=774d84fa \
#         UDPIPPG_REF=VERSION_1_0_5 bash 4.sim/tools/vip-upgrade.sh
#
# Upstream clones go to VIP_WORK (default ~/.cache/wireguard-vip). Linux/WSL
# only. Needs git, gcc, make, sed, patch. Afterwards: make -f MakefileVProc.mk
# run, with BUILD=DEFAULT and BUILD=ISS, update the version table in
# 4.sim/README.md, and review the diff before committing.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
M=$HERE/../models
MK=$HERE/../MakefileVProc.mk
W=${VIP_WORK:-$HOME/.cache/wireguard-vip}
mkdir -p "$W"

# clone or update a repo, check out $2 (default: its newest tag); prints the ref
fetch() {
    local repo=$1 ref=${2:-}
    [ -d "$W/$repo" ] || git clone -q "https://github.com/wyvernSemi/$repo.git" "$W/$repo"
    git -C "$W/$repo" fetch -q --tags origin
    [ -n "$ref" ] || ref=$(git -C "$W/$repo" tag --sort=-creatordate | head -1)
    git -C "$W/$repo" -c advice.detachedHead=false checkout -q "$ref"
    echo "$ref"
}

# upstream mixes CRLF and LF; we keep LF, with our SPDX line on top
# REUSE-IgnoreStart
SPDX_LINE='// SPDX-License-Identifier: GPL-3.0-or-later'
# REUSE-IgnoreEnd
put() {
    { printf '%s\n\n' "$SPDX_LINE"; tr -d '\r' < "$1"; } > "$2"
    [ -z "$(tail -c1 "$2")" ] || echo >> "$2"
}

VPROC_REF=$(fetch vproc "${VPROC_REF:-}")
MEM_MODEL_REF=$(fetch mem_model "${MEM_MODEL_REF:-}")
RV32_REF=$(fetch rv32 "${RV32_REF:-}")
UDPIPPG_REF=$(fetch udpIpPg "${UDPIPPG_REF:-}")
echo "VProc $VPROC_REF, mem_model $MEM_MODEL_REF, rv32 $RV32_REF, udpIpPg $UDPIPPG_REF"

O=$(mktemp -d)
trap 'rm -rf "$O"' EXIT

# ---- VProc C sources, patched: models/cosim/vproc-coroutine.patch ------------
# (from openPCIE_BFM; the user code as a coroutine on the simulator's thread).
# MakefileVProc.mk applies the same patch to its own clone.
V=$W/vproc
VC=$O/vproc/code
mkdir -p "$VC"
for f in "$V"/code/*; do [ -f "$f" ] && tr -d '\r' < "$f" > "$VC/$(basename "$f")"; done
if ! patch -s -p1 -d "$O/vproc" < "$M/cosim/vproc-coroutine.patch"; then
    echo "ERROR: vproc-coroutine.patch no longer applies to VProc $VPROC_REF."
    exit 1
fi

# ---- VProc + mem_model: libcosimlnx.a (for the RTL-only Makefile) ----------
MM=$W/mem_model
# no path of this machine in the libraries' debug information
MAP="-ffile-prefix-map=$O=vip -ffile-prefix-map=$W=vip -ffile-prefix-map=$PWD=."
F="-c -fPIC -m64 -g $MAP -DVPROC_SV -DVERILATOR -DVP_MAX_NODES=64 -DMEM_MODEL_DEFAULT_ENDIAN=1 -I$VC -I$MM/src"
for f in "$VC/VSched.c" "$VC/VUser.c" "$MM/src/mem.c" "$MM/src/mem_model.c"; do
    gcc $F "$f" -o "$O/$(basename "$f" .c).o"
done
rm -f "$M/cosim/lib/libcosimlnx.a"
ar cr "$M/cosim/lib/libcosimlnx.a" "$O"/VSched.o "$O"/VUser.o "$O"/mem.o "$O"/mem_model.o

# ---- VProc headers and HDL --------------------------------------------------
for f in VProc.h VProcClass.h VProcIrqClass.h VSched_pli.h VUser.h; do
    put "$VC/$f" "$M/cosim/include/$f"
done
for f in f_VProc.v f_VProc.sv extradefs.v vprocdefs.vh vprocdpi.vh; do put "$V/$f" "$M/cosim/$f"; done
# As openPCIE_BFM's build-vip.sh: no `timescale in the HDL (the simulator
# command line gives it), and VProc's Update flag a plain non-blocking
# assignment (upstream: <= `MINDELAY, #0 on all simulators but Verilator)
sed -i -E 's/^( *`define VProcTimeScale +)`timescale.*/\1/' "$M/cosim/extradefs.v"
sed -i -E 's/<= *`MINDELAY +/<= /' "$M/cosim/f_VProc.v"
# and its #0 before VInit (so that Node holds its value): a non-blocking
# assignment whose edge calls VInit (models/cosim/f_VProc-vinit.patch)
if ! patch -s --no-backup-if-mismatch -p1 -d "$M/cosim" < "$M/cosim/f_VProc-vinit.patch"; then
    echo "ERROR: f_VProc-vinit.patch no longer applies to VProc $VPROC_REF."
    exit 1
fi
if grep -q '^ *`MINDELAY' "$M/cosim/f_VProc.v"; then
    echo 'ERROR: f_VProc.v still has a `MINDELAY statement'
    exit 1
fi

# ---- mem_model headers and HDL; mem_model.sv is ours ------------------------
for f in mem.h mem_model.h mem_model_pli.h; do put "$MM/src/$f" "$M/cosim/include/$f"; done
put "$MM/mem_model.v" "$M/cosim/f_mem_model.v"
put "$MM/mem_model_dpi.vh" "$M/cosim/mem_model_dpi.vh"
sed -i '/^`timescale/d' "$M/cosim/f_mem_model.v"

# ---- the versions MakefileVProc.mk clones for libvproc.a --------------------
MEM_HASH=$(git -C "$MM" rev-parse --short=7 HEAD)
sed -i -E -e "s/^(VPROCVERSION +=).*/\1 $VPROC_REF/" -e "s/^(MEMVERSION +=).*/\1 $MEM_HASH/" "$MK"

# ---- rv32: library sources (MakefileVProc.mk builds the library) -----------
# Only the files in models/rv32/src are refreshed; a file upstream adds to the
# library must be added there and to RV32_CPP in MakefileVProc.mk by hand.
R=$W/rv32/iss
for f in "$M"/rv32/src/*; do
    src="$R/src/$(basename "$f")"
    if [ -f "$src" ]; then tr -d '\r' < "$src" > "$f"; else echo "note: $(basename "$f") not in rv32 $RV32_REF, kept"; fi
done
if ! patch -s --no-backup-if-mismatch -p0 -d "$M/rv32/src" < "$M/rv32/rv32-openpcie.patch"; then
    echo "ERROR: rv32-openpcie.patch no longer applies to rv32 $RV32_REF."
    echo "       Port the fixes by hand into models/rv32/src, then regenerate the patch."
    exit 1
fi

# ---- udpIpPg: headers, HDL, and its library, built from patched source ------
# models/udpIpPg/udp_ip_pg-wireguard.patch: no `timescale, the GMII inputs
# read directly (no #1 or negedge copies; VProc reads before the DUT's
# non-blocking updates of the same edge). udpIpPg-preamble.patch: 7 preamble
# bytes (#50; upstream sends 6). udpIpPg-short-frame.patch: a received frame
# too short for its headers is ignored (upstream crashes). Upstream has no lib/: libudplnx.a (and
# libudpwin.a, with the MinGW cross compiler if installed) is udpIpPg.o alone.
U=$W/udpIpPg
UO=$O/udpIpPg
mkdir -p "$UO/src" "$UO/verilog"
for f in src/udpIpPg.cpp src/udpIpPg.h src/udpVProc.h verilog/udp_ip_pg.v; do
    tr -d '\r' < "$U/$f" | sed 's/[ \t]*$//' > "$UO/$f"
done
for p in udp_ip_pg-wireguard udpIpPg-preamble udpIpPg-short-frame; do
    if ! patch -s --no-backup-if-mismatch -p1 -d "$UO" < "$M/udpIpPg/$p.patch"; then
        echo "ERROR: $p.patch no longer applies to udpIpPg $UDPIPPG_REF."
        exit 1
    fi
done
put "$UO/src/udpIpPg.h" "$M/udpIpPg/include/udpIpPg.h"
put "$UO/src/udpVProc.h" "$M/udpIpPg/include/udpVProc.h"
put "$U/test/src/udpPrintPkt.h" "$M/udpIpPg/include/udpPrintPkt.h"
put "$U/test/src/udpTestBase.h" "$M/udpIpPg/include/udpTestBase.h"
put "$UO/verilog/udp_ip_pg.v" "$M/udpIpPg/udp_ip_pg.v"
UF="-c -fPIC -m64 -g $MAP -DVPROC_SV -DVERILATOR -I$UO/src -I$VC"
g++ $UF "$UO/src/udpIpPg.cpp" -o "$UO/udpIpPg.o"
rm -f "$M/udpIpPg/lib/libudplnx.a"
ar cr "$M/udpIpPg/lib/libudplnx.a" "$UO/udpIpPg.o"
if command -v x86_64-w64-mingw32-g++ >/dev/null; then
    x86_64-w64-mingw32-g++ ${UF/-fPIC /} "$UO/src/udpIpPg.cpp" -o "$UO/udpIpPg_win.o"
    rm -f "$M/udpIpPg/lib/libudpwin.a"
    x86_64-w64-mingw32-ar cr "$M/udpIpPg/lib/libudpwin.a" "$UO/udpIpPg_win.o"
else
    echo "note: no x86_64-w64-mingw32-g++: libudpwin.a kept as it was"
fi

echo "Done. Next: make -f MakefileVProc.mk run (BUILD=DEFAULT and BUILD=ISS),"
echo "update the version table in 4.sim/README.md, review the diff."

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
