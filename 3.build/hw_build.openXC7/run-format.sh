#!/bin/bash
# SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba
#
# SPDX-License-Identifier: BSD-3-Clause
#
# Format our RTL (own_rtl in sources.sh) in the project style. The steps and
# rules are qa-kit's (qa-kit/format/format-lib.sh, the same in every repo):
# begin/end bodies, struct bit slices, Verible format with every alignment,
# wrapped assignments, connection spacing, aligned declarations and ports,
# blank lines between typedefs; reported: expressions in port connections,
# && || outside conditions, package imports, code macros. This file is
# wireguard-fpga's configuration of it.
#
# usage:  bash run-format.sh            format every RTL file in place
#         bash run-format.sh --check    only report the files that are not
#                                       formatted; exit 1 if there are any
#
# Generated code (the PeakRDL csr.sv / csr_pkg.sv in 3.build/csr_build) is left
# as the generator writes it. Our forks of third-party code (external_lib,
# PicoRV32) are formatted like our own RTL.

set -u
HERE=$(cd "$(dirname "$0")" && pwd)
# ---- this repository: paths are shown relative to ROOT -----------------------
ROOT=$(cd "$HERE/../.." && pwd)
. "$HERE/sources.sh"
FILES=($(own_rtl "$ROOT/1.hw" "$ROOT/3.build"))
HDL=($(find "$ROOT/1.hw" \( -name '*.sv' -o -name '*.v' -o -name '*.svh' -o -name '*.vh' \) -not -path '*/obj/*'))
# eduBOS5's instruction formats keep the RISC-V instruction bit positions
SLICE_OK_FILES=${SLICE_OK_FILES:-/edubos5_pkg\.sv$}
# eduBOS5 keeps its own code macros
MACRO_OK_FILES=${MACRO_OK_FILES:-/cpu\.EDUBOS5/|/CPU\.eduBOS5/}
# ------------------------------------------------------------------------------
. "${QA_KIT:-$ROOT/qa-kit}/format/format-lib.sh" "$@"

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
