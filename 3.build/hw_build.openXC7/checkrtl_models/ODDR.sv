// SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba
//
// SPDX-License-Identifier: BSD-3-Clause
//
// ODDR in plain RTL, for the checkrtl phase of run-lint.sh only. With it instead
// of a black box, the checker sees that C samples D1, D2 and CE, and that R and
// S are asynchronous unless SRTYPE is "SYNC".
//
// D2 is sampled on the rising edge too, as in "SAME_EDGE"; the falling edge of
// "OPPOSITE_EDGE", the IS_*_INVERTED parameters and the timing of Q are not
// modeled: they change the edge, not the clock. MSGON and XON (simulation
// messages and X) are there because the Yosys stub has them: the checkrtl_models
// pass keeps the parameters that read_slang gave each instance from the stub.

module ODDR #(
    parameter DDR_CLK_EDGE = "OPPOSITE_EDGE",
    parameter INIT = 1'b0,
    parameter IS_C_INVERTED = 1'b0,
    parameter IS_D1_INVERTED = 1'b0,
    parameter IS_D2_INVERTED = 1'b0,
    parameter SRTYPE = "SYNC",
    parameter MSGON = "TRUE",
    parameter XON = "TRUE"
) (
    output logic Q,
    input  logic C,
    input  logic CE,
    input  logic D1,
    input  logic D2,
    input  logic R,
    input  logic S
);

  // one copy of the two flops for R and one for S: read_slang takes one
  // asynchronous reset per flop
  logic [1:0] r_q, s_q;

  if (SRTYPE == "ASYNC") begin : g_async
    always_ff @(posedge C or posedge R) begin
      if (R) r_q <= 2'b00;
      else if (CE) r_q <= {D2, D1};
    end
    always_ff @(posedge C or posedge S) begin
      if (S) s_q <= 2'b11;
      else if (CE) s_q <= {D2, D1};
    end
  end
  else begin : g_sync
    always_ff @(posedge C) begin
      if (R) r_q <= 2'b00;
      else if (CE) r_q <= {D2, D1};
      if (S) s_q <= 2'b11;
      else if (CE) s_q <= {D2, D1};
    end
  end

  assign Q = C ? (r_q[0] & s_q[0]) : (r_q[1] & s_q[1]);

endmodule

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
