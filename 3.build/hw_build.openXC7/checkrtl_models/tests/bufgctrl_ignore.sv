// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause
//
// the select of a BUFGCTRL with IGNORE1 on, from a third clock: IGNORE is not modelled (the
// short pulse it allows is no crossing), so as with IGNORE off: allowed
// without: none
// with:    none

module t (
    input  logic clk_a,
    input  logic clk_m,
    input  logic clk_c,
    input  logic sel,
    input  logic d,
    output logic y
);
  logic clk_t, sel_q, t_q;
  always_ff @(posedge clk_c) sel_q <= sel;
  BUFGCTRL u_mux (
      .I0 (clk_a), .I1 (clk_m), .S0 (~sel_q), .S1 (sel_q), .CE0 (1'b1), .CE1 (1'b1),
      .IGNORE0 (1'b0), .IGNORE1 (1'b1), .O (clk_t)
  );
  always_ff @(posedge clk_t) begin
    t_q <= d;
    y   <= t_q;
  end
endmodule

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
