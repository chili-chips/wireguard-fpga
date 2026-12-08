#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chili.CHIPS
#
# SPDX-License-Identifier: BSD-3-Clause
#
# The crypto core profile of 1.hw/top_pkg.sv (CORE_*, TOP_STREAM_DECRYPT;
# the verify FIFO: dpe_pkg's DPE_VERIFY_BEATS)
# against the netlist top.filelist lists (3.build/pypeline_build/soc/, kept
# gzip'd). The netlist carries no metadata of its own, but PypelineC names
# each module after its build arguments, so its module names tell its
# profile: verify_fifo_depth_N and tag_fifo_depth_N (decrypt_dataflow_core),
# stream_to_verify (build.py --decrypt-stream) or wait_to_verify,
# poly1305_mac_shared (one MAC for both directions) or poly1305_mac_pipelined
# (a MAC per direction); its ports
# tell the beat (decrypt_s_axis_tdata) and the clock (clk_<MHz>p0). Prints a
# finding per mismatch, as file:line: text; nothing when they match or when
# no core is listed (the DUMMY switch). run-lint.sh's tags phase runs it.
#   usage: check-core-profile.py <top_pkg.sv> <top.filelist> <3.build>
import gzip
import os
import re
import sys

pkg_f, list_f, bld = sys.argv[1:4]
# top_pkg, and dpe_pkg, which it imports (a constant may name one of its)
pkgs = [pkg_f, os.path.join(os.path.dirname(pkg_f), 'ip.dpe', 'dpe_pkg.sv')]


def const(name):
    """A localparam's value (an int, a 1'b0/1'b1 bit, or another localparam's
    name), in top_pkg or dpe_pkg; the line of its top_pkg declaration."""
    for f in pkgs:
        for n, line in enumerate(open(f).read().split('\n'), 1):
            m = re.match(r"\s*localparam\s+\w+\s+" + name + r"\s*=\s*(?:1'b)?(\w+)\s*;", line)
            if m:
                v = m.group(1).replace('_', '') if m.group(1)[0].isdigit() else m.group(1)
                return (int(v) if v.isdigit() else const(v)[0]), f"{f}:{n}"
    sys.exit(f'check-core-profile.py: no localparam {name} in {" or ".join(pkgs)}')


# the core netlist: the active top.filelist line under pypeline_build/soc/
core = None
for n, line in enumerate(open(list_f).read().split('\n'), 1):
    line = line.strip()
    if not line.startswith('#') and '/pypeline_build/soc/' in line:
        core = (line.replace('${BLD_DIR}', bld), n)
if core is None:
    sys.exit(0)  # the DUMMY switch: no core
path = core[0] + ('' if core[0].endswith('.gz') else '.gz')
if not os.path.exists(path):
    path = core[0]
text = (gzip.open(path, 'rt') if path.endswith('.gz') else open(path)).read()
where = f'{list_f}:{core[1]}'

found = []
def check(name, got, what):
    want, at = const(name)
    if got is None:
        found.append(f'{where}: {os.path.basename(path)}: no {what} found ({at}: {name} = {want})')
    elif got != want:
        found.append(f"{at}: {name} = {want}, but the netlist "
                     f'{os.path.basename(path)} has {what} {got}')


def num(pattern):
    m = re.search(pattern, text, re.M)
    return int(m.group(1)) if m else None


check('DPE_VERIFY_BEATS', num(r'^module \w*decrypt_dataflow_core\w*_verify_fifo_depth_(\d+)_'),
      'verify_fifo_depth')
check('CORE_TAG_QUEUE', num(r'^module \w*decrypt_dataflow_core\w*_tag_fifo_depth_(\d+)_'),
      'tag_fifo_depth')
check('CORE_DATA_W', (lambda w: None if w is None else w + 1)(
    num(r'^\s*input \[(\d+):0\] decrypt_s_axis_tdata;')), 'decrypt_s_axis_tdata bits')
check('CORE_MHZ', num(r'^\s*input clk_(\d+)p0;'), 'clock port clk_<MHz>p0, MHz')
stream = bool(re.search(r'^module \w*stream_to_verify', text, re.M))
held = bool(re.search(r'^module \w*wait_to_verify_from', text, re.M))
check('TOP_STREAM_DECRYPT', None if stream == held else int(stream),
      'stream_to_verify (1, --decrypt-stream) or wait_to_verify (0):')
# the shared MAC's MAIN, or a direction's MAC (a factory's, so _from_); other
# modules only name these files after a helper's own name. A standalone core's
# modules start with build.py's enc_ or dec_
shared_mac = bool(re.search(r'^module (?:enc_|dec_)?poly1305_mac_shared_0clk_', text, re.M))
own_macs = bool(re.search(r'^module (?:enc_|dec_)?poly1305_mac_pipelined_from_', text, re.M))
check('CORE_SHARE_POLY1305', None if shared_mac == own_macs else int(shared_mac),
      'poly1305_mac_shared (1, --shared) or poly1305_mac_pipelined (0):')
for f in found:
    print(f)

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
