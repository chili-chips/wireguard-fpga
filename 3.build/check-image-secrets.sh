#!/bin/bash
# SPDX-FileCopyrightText: 2026 Chili.CHIPS
#
# SPDX-License-Identifier: BSD-3-Clause
#
# No secret in the firmware image (#4): keys come over the console and live
# in the flash (2.sw/README.md, "Configuration in flash"), never in IMEM.
# Checks the firmware image (3.build/sw_build):
#   - .data is empty (main.map): no initialised variable, so nothing a key
#     could sit in unnoticed
#   - no 32-byte object in the image but known public constants, by full
#     name (the size of a key), and no object of any size with a bench key
#     (main.elf's symbols)
#   - main.bin and imem.INIT.vh (the tracked images) hold none of the
#     benches' keys (4.sim: the end-to-end test's 0x10.., 0x40.., 0x90..;
#     the reboot test's bytes 1 .. 64; the preload test's 0xA0.., 0xC0..),
#     as raw bytes, in the CSR word order (main.cpp key_words) either way
#     round, or in base64
# main.elf and main.map are not tracked: without them (or older than
# main.bin) the ELF is linked into a temporary folder (MakefileSW sw_elf),
# the tracked images left alone. run-sanity.sh runs it. Needs python3, make
# and the RISC-V toolchain (CROSS, as MakefileSW: riscv64-unknown-elf- if
# there, else riscv-none-elf-).
#
# Usage: bash 3.build/check-image-secrets.sh

set -u
cd "$(dirname "$0")/sw_build" || exit 2
if [ -z "${CROSS:-}" ]; then
  CROSS=riscv64-unknown-elf-
  command -v ${CROSS}readelf > /dev/null || CROSS=riscv-none-elf-
fi
READELF=${CROSS}readelf
command -v "$READELF" > /dev/null || { echo "FAIL no RISC-V toolchain (CROSS=<prefix>)"; exit 2; }
fails=0

ELF=main.elf MAP=main.map
if [ ! -f main.elf ] || [ ! -f main.map ] || [ main.elf -ot main.bin ]; then
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  make -C .. -f MakefileSW CROSS="$CROSS" SW_BLD="$tmp" sw_elf > "$tmp/log" 2>&1 ||
    { echo "FAIL the firmware does not link (see MakefileSW sw_elf)"; exit 2; }
  ELF=$tmp/main.elf MAP=$tmp/main.map
  "${CROSS}objcopy" -O binary "$ELF" "$tmp/main.bin"
  cmp -s "$tmp/main.bin" main.bin ||
    echo "note: main.bin is not this toolchain's build of the sources (its keys are checked all the same)"
fi

# 1: .data empty
if grep -q -E '^\.data +0x[0-9a-f]+ +0x0 ' "$MAP"; then
  echo "pass .data is empty (main.map)"
else
  echo "FAIL .data is not empty: $(grep -E '^\.data ' "$MAP")"; fails=$((fails + 1))
fi

# 2, 3: the objects in the image (IMEM: section 1, .text, which holds the
# constants too) and the images themselves, in one pass
#   - a 32-byte object (the size of a key) only when it is a known public
#     constant, by its full (mangled) name: the RFC 8439 test vectors (CLI
#     test chacha20poly1305), BLAKE2s's IV, X25519's base point 9, and two
#     all-zero constants (noise.c: dh, mix_ss2), which must read all zero
#   - no object of any size holds a bench key; nor does main.bin or
#     imem.INIT.vh anywhere
"${CROSS}objcopy" -O binary "$ELF" "${tmp:-/tmp}/elf.$$.bin" || { echo "FAIL objcopy"; exit 2; }
"$READELF" -sW "$ELF" > "${tmp:-/tmp}/syms.$$.txt" || { echo "FAIL main.elf's symbols not read"; exit 2; }
python3 -I - "${tmp:-/tmp}/syms.$$.txt" "${tmp:-/tmp}/elf.$$.bin" main.bin imem.INIT.vh << 'EOF' || fails=$((fails + 1))
import base64, re, sys
syms, elfbin = open(sys.argv[1]).read().splitlines(), open(sys.argv[2], "rb").read()
img = open(sys.argv[3], "rb").read()
vh = b"".join(int(w, 16).to_bytes(4, "little")
              for w in re.findall(r"32'h([0-9A-Fa-f]{8})", open(sys.argv[4]).read()))
ALLOW = {"_ZL12rfc_poly_key", "_ZL12rfc_aead_key", "_ZL10blake2s_iv", "_ZL2_9"}
ZERO = {"_ZZL2dhPhPKhS1_E4zero", "_ZZL7mix_ss2PhS_PKhS1_S1_E4zero"}
keys = {"e2e private 0x10..": bytes(0x10 + i for i in range(32)),
        "e2e peer 0x40..": bytes(0x40 + i for i in range(32)),
        "e2e psk 0x90..": bytes(0x90 + i for i in range(32)),
        "reboot test 1..32": bytes(range(1, 33)),
        "reboot test 33..64": bytes(range(33, 65)),
        "preload private 0xA0..": bytes(0xA0 + i for i in range(32)),
        "preload psk 0xC0..": bytes(0xC0 + i for i in range(32))}
forms = []
for name, k in keys.items():
    words = [k[28 - 4 * j:32 - 4 * j] for j in range(8)]  # key_words: word 0 = bytes 31 .. 28
    forms += [(f"{name} (raw)", k), (f"{name} (CSR words, LE)", b"".join(words)),
              (f"{name} (CSR words, BE)", b"".join(w[::-1] for w in words)),
              (f"{name} (base64)", base64.b64encode(k))]
bad, objs, seen = [], 0, set()
for line in syms:
    f = line.split()
    if len(f) < 8 or f[3] != "OBJECT" or f[6] != "1":
        continue
    addr, size, name = int(f[1], 16), int(f[2]), f[7]
    base = re.sub(r"\.lto_priv\.[0-9]+$", "", name)
    data = elfbin[addr:addr + size]
    objs += 1
    seen.add(base)
    if size == 32 and base not in ALLOW | ZERO:
        bad.append(f"a 32-byte object not known to be public: {name}")
    if base in ZERO and data != bytes(size):
        bad.append(f"{name} is not all zero")
    for what, pat in forms:
        if pat in data:
            bad.append(f"{what} in object {name}")
if not {"_ZL12rfc_poly_key", "_ZL10blake2s_iv"} <= seen:
    bad.append("the symbols do not look like this firmware's (rfc_poly_key, blake2s_iv missing)")
for what, pat in forms:
    for where, data in (("main.bin", img), ("imem.INIT.vh", vh)):
        if pat in data:
            bad.append(f"{what} in {where}")
if vh[:len(img)] != img:
    bad.append("imem.INIT.vh is not main.bin")
for b in bad:
    print("FAIL", b)
if not bad:
    print(f"pass {objs} objects: no 32-byte one but public constants, none with a bench key")
    print(f"pass none of {len(keys)} bench keys in main.bin or imem.INIT.vh (raw, CSR words, base64)")
sys.exit(1 if bad else 0)
EOF
rm -f "${tmp:-/tmp}/elf.$$.bin" "${tmp:-/tmp}/syms.$$.txt"

echo "check-image-secrets: $fails failed"
[ $fails = 0 ]

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
