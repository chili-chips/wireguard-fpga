// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause
//
// Simulation model of the Xilinx clock multiplexer BUFGCTRL (7 series): the
// switching of Xilinx's unisims/BUFGCTRL.v (UG472, BUFGCTRL), in plain SV that
// all our simulators take, without its GSR, timing and attribute checks. The
// attributes stay at their defaults (INIT_OUT 0, no PRESELECT, no inversion).
//
// Each input has two latches: input 0 turns on when S0 is seen in a high
// phase of I0 (and input 1 is off), then I0 goes low; it turns off the same
// way. So the output leaves a clock only after that clock's high phase, and
// takes the new one in its low phase: no glitch, but a clock that stopped is
// never left. IGNOREn opens input n's latches: the output leaves (and takes)
// In at once, whatever In does, and can then get a short pulse.

module BUFGCTRL (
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

  // input n: Sn seen in a high phase of In (qn_h), then in a low phase (qn_l: on).
  // The four latches make a loop, never open all at once: the two of an input
  // with IGNORE off never are (both IGNOREs on is not modelled)
  // verilator lint_off UNOPTFLAT
  logic q0_h, q0_l;
  logic q1_h, q1_l;
  // verilator lint_on UNOPTFLAT

  initial begin  // after configuration: both off (no PRESELECT)
    q0_h = 1'b0;
    q0_l = 1'b0;
    q1_h = 1'b0;
    q1_l = 1'b0;
  end

  always @* if (IGNORE0 | I0) q0_h = S0 & ~q1_l;
  always @* if (IGNORE0 | ~I0) q0_l = q0_h & CE0;
  always @* if (IGNORE1 | I1) q1_h = S1 & ~q0_l;
  always @* if (IGNORE1 | ~I1) q1_l = q1_h & CE1;

  assign O = (q0_l & ~q1_l & I0) | (q1_l & ~q0_l & I1);

endmodule

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
