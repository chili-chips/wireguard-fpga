// SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba
//
// SPDX-License-Identifier: BSD-3-Clause
//
// Simulation model of the Xilinx clock multiplexer BUFGMUX_CTRL, as simple as
// Xilinx's BUFGMUX.v in no-change/: it switches at once. The primitive waits for
// the low phase of each clock.

module BUFGMUX_CTRL (
    input  logic I0,
    input  logic I1,
    input  logic S,
    output logic O
);

  always @(I0 or I1 or S) begin
    if (S) O <= I1;
    else O <= I0;
  end

endmodule

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
