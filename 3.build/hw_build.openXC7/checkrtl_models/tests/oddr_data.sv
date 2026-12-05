// SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba
//
// SPDX-License-Identifier: BSD-3-Clause
//
// a register of another clock into D1 of an ODDR
// without: none
// with:    cdc/single_flop

module t (
    input  logic clk_a,
    input  logic clk_b,
    input  logic d,
    output logic y
);
  logic a_q;
  always_ff @(posedge clk_a) a_q <= d;
  ODDR #(.SRTYPE ("SYNC")) u_oddr (
      .Q  (y),
      .C  (clk_b),
      .CE (1'b1),
      .D1 (a_q),
      .D2 (1'b0),
      .R  (1'b0),
      .S  (1'b0)
  );
endmodule

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
