# SPDX-FileCopyrightText: 2026 Chili.CHIPS
#
# SPDX-License-Identifier: BSD-3-Clause

# pyright: reportInvalidTypeForm=none
"""The core's clock and its synchronous reset, the top port rst (active high).

Every hardware MAIN with registers is
@MAIN(core_clock.CORE_CLOCK, reset_registers="all"): rst resets all its
registers, the library FIFOs' pointers among them, except Reg[T, NO_RESET].
Use that for a register that holds only data, a key or a product. Import the
module, not its names: native simulation looks for rst in imported modules.
See ../README.md#reset.
"""
import wireguard_env

from pypeline import Input, make_clock, make_reset, uint1_t

rst: Input[uint1_t] = make_reset()
CORE_CLOCK = make_clock(wireguard_env.TARGET_MHZ, reset=rst)

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
