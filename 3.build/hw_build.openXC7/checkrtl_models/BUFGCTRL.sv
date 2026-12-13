// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause
//
// BUFGCTRL in plain RTL, for the checkrtl phase of run-lint.sh only: the clock
// multiplexer that BUFGMUX and BUFGMUX_CTRL are built on (UG472). With it
// instead of a black box, the checker sees that the output has the clocks of
// both inputs, and what samples each pin.
//
// Each clock has an enable in a latch that is open while that clock is low.
// S0 and S1 may change at any time (UG472: a missed setup passes one more
// pulse, with no glitch): a two-flop synchronizer of each in its clock stands
// for that guarantee, as in BUFGMUX_CTRL.sv. CE0 and CE1 reach the latch with
// no synchronizer: a missed setup glitches the output (UG472), so a clock
// enable from another clock is a finding. The wait of one clock for the other
// is left out: it changes no crossing. So this is no simulation model (that is
// 4.sim/models/BUFGCTRL.sv).
//
// IGNORE0, IGNORE1 are not modelled. IGNOREn high lets the primitive switch
// to and from In at once, which may cut a pulse short: no crossing, but a
// short clock pulse, which the design must keep harmless (gmii_phy_if holds
// its TX side in reset across a switch). Modelled as a select that skips the
// synchronizer, it hid In as a clock from the checker: In then clocked no
// flop of the model, and the output lost its clock.

module BUFGCTRL #(
    parameter bit INIT_OUT            = 1'b0,
    parameter     PRESELECT_I0        = "FALSE",
    parameter     PRESELECT_I1        = "FALSE",
    parameter bit IS_CE0_INVERTED     = 1'b0,
    parameter bit IS_CE1_INVERTED     = 1'b0,
    parameter bit IS_IGNORE0_INVERTED = 1'b0,
    parameter bit IS_IGNORE1_INVERTED = 1'b0,
    parameter bit IS_S0_INVERTED      = 1'b0,
    parameter bit IS_S1_INVERTED      = 1'b0
) (
    input  logic I0,
    input  logic I1,
    input  logic S0,
    input  logic S1,
    input  logic CE0,
    input  logic CE1,
    input  logic IGNORE0,
    input  logic IGNORE1,
    output logic O
);

  logic s0_m, s0, s1_m, s1;  // each select, synchronized to its clock
  logic en0, en1;  // which clock is on

  always_ff @(posedge I0) begin
    s0_m <= S0 ^ IS_S0_INVERTED;
    s0   <= s0_m;
  end

  always_ff @(posedge I1) begin
    s1_m <= S1 ^ IS_S1_INVERTED;
    s1   <= s1_m;
  end

  always_latch begin
    if (~I0) en0 = s0 & (CE0 ^ IS_CE0_INVERTED);
  end
  always_latch begin
    if (~I1) en1 = s1 & (CE1 ^ IS_CE1_INVERTED);
  end

  assign O = (I0 & en0) | (I1 & en1);

endmodule

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
