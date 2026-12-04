# SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba
# 
# SPDX-License-Identifier: BSD-3-Clause

# Open a new hardware target
open_hw_manager
connect_hw_server
open_hw_target

# Get the first hardware device in the chain (adjust if multiple devices exist)
set device [lindex [get_hw_devices] 0]

# The bitfile: the last build, or the one given with -tclargs
set bitfile [expr {$argc > 0 ? [lindex $argv 0] : "wireguard.runs/impl_1/top.bit"}]
set_property PROGRAM.FILE $bitfile $device

# Program the hardware device
program_hw_devices $device

# Close the hardware manager (optional)
close_hw_manager

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
