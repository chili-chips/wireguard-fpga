# SPDX-FileCopyrightText: 2026 Chili.CHIPS
#
# SPDX-License-Identifier: BSD-3-Clause

#=============================================================
# The CPU's memory sizes, read from the one place they are set:
# 1.hw/ip.infra/soc_pkg.sv (IMEM_BYTES, DMEM_BYTES, e.g. "72 * 1024").
# For imem.INIT.py and imem.UART.py, which check the image against IMEM.
#=============================================================

import os
import re

SOC_PKG = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       '..', '1.hw', 'ip.infra', 'soc_pkg.sv')


def soc_bytes(name):
    """The value of localparam int <name> in soc_pkg.sv: a product of integers"""
    with open(SOC_PKG) as f:
        for line in f:
            m = re.match(r'\s*localparam\s+int\s+' + name + r'\s*=\s*([0-9*\s]+);', line)
            if m:
                v = 1
                for n in m.group(1).split('*'):
                    v *= int(n)
                return v
    raise SystemExit(f"{name} not found in {SOC_PKG}")


IMEM_BYTES = soc_bytes('IMEM_BYTES')
DMEM_BYTES = soc_bytes('DMEM_BYTES')

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
