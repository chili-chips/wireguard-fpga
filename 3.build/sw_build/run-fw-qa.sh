#!/bin/bash
# SPDX-FileCopyrightText: 2026 Chili.CHIPS
#
# SPDX-License-Identifier: BSD-3-Clause
#
# Firmware QA of the RISC-V firmware (2.sw/app, built as C++11 by
# 3.build/MakefileSW), qa-kit's engine (qa-kit/fw/fw-qa-lib.sh).
#   lite:  clang-format (a report: no .clang-format here, so the lines
#          changed since BASE in clang-format's default style), cppcheck,
#          clang-tidy (.clang-tidy), the firmware at -Os (it must fit), -O1
#          and -O2 (IMEM 1 MB: sizes only), size, reuse
#   heavy: the host suites (2.sw/tests/*: plain, then ASan + UBSan, every
#          finding fatal) and the -O level compare (each suite at -O0 .. -O2)
# The shipped image check and check-image-secrets.sh stay in firmware.yml.
#
# usage:  bash run-fw-qa.sh [lite | heavy | step ...]    default: lite
# Tools: qa-kit/ci/pins.env. Output: OUT (default build/qa). Exit status:
# the number of failed steps.

set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
. "${QA_KIT:-$REPO/qa-kit}/fw/fw-qa-lib.sh"
OUT=${OUT:-$REPO/build/qa}
FW_SRCS=$(cd "$REPO" && git ls-files '2.sw/app/*.c' '2.sw/app/*.cpp' | tr '\n' ' ')
FW_CFLAGS="-DTCM=1 -DHARVARD=1 -DUART_TEST -I3.build/csr_build/generated-files -I3.build/csr_build -I2.sw/app"
FW_TIDY_ARGS="-x c++ -std=c++11 -march=rv32im -mabi=ilp32 -ffreestanding"
FW_SYSROOT_GCC=riscv-none-elf-g++
FW_SYSROOT_GCC_ARGS="-march=rv32im -mabi=ilp32 -x c++"
FW_CPPCHECK_STD=c++11
FW_CPPCHECK_ARGS="--language=c++ --platform=unix32"
FW_FORMAT=report

# the firmware at each -O level; -O1 and -O2 need not fit (a 1 MB IMEM)
FW_BUILD='make -s -C 3.build -f MakefileSW CROSS=riscv-none-elf- OPT="$FW_OPT" SW_BLD="$FW_BLD" \
  $([ "$FW_OPT" = -Os ] || echo IMEM_BYTES=1048576) sw_elf'
FW_OLEVEL_ELF=main.elf
FW_SIZE=riscv-none-elf-size
# report only: the linker script holds the -Os image to IMEM and DMEM
FW_SIZE_CHECKS="$OUT/build-Os/main.elf - -"
# the host suites: each folder's Makefile (make SANITIZE=... OPT=... test)
FW_HOST_SUITES=$(for t in config console cookie flash network noise rng rtc wg_session; do printf '2.sw/tests/%s ' $t; done)

fw_main "$@"
# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
