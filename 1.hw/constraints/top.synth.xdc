# SPDX-FileCopyrightText: 2026 Chili.CHIPS
#
# SPDX-License-Identifier: BSD-3-Clause

# Vivado synthesis settings for top; the project reads this file in synthesis
# only. Its cells are hierarchical instances, gone or renamed in implementation.

# ChaCha20 of the crypto core: the last add of each quarter round at a stage
# register (dsp_add_p) goes into a DSP48E1, add and P register; 36 DSPs.
# Vivado puts an add into a DSP only when told so. The core's other adds stay
# in the fabric: a DSP between two fabric adds in a ChaCha20 round misses
# 80 MHz.
# (3.build/pypeline_build/src/chacha20/chacha20_design.md, "Adds in DSP48E1s")
# The add is a helper instance (bin_op_plus_*) inside each dsp_add_p call;
# USE_DSP on the call's own instance does not reach it. Synthesis takes the
# property, then warns 36 times "could not find object" when it applies the
# file again on the flattened netlist: harmless, the SoC gets 36 more DSPs.
set_property USE_DSP yes [get_cells -hier -filter {NAME =~ *_dsp_add_p_chacha20_py_*/bin_op_plus_*}]

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
