// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause
//
// a register of one clock of a BUFGCTRL, into its output clock with no synchronizer
// without: cdc/single_flop
// with:    cdc/single_flop

module t (
    input  logic clk_a,
    input  logic clk_m,
    input  logic sel,
    input  logic d,
    output logic y
);
  logic clk_t, a_q;
  BUFGCTRL u_mux (
      .I0 (clk_a), .I1 (clk_m), .S0 (~sel), .S1 (sel), .CE0 (1'b1), .CE1 (1'b1),
      .IGNORE0 (1'b0), .IGNORE1 (1'b0), .O (clk_t)
  );
  always_ff @(posedge clk_a) a_q <= d;
  always_ff @(posedge clk_t) y <= ~a_q;
endmodule

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
