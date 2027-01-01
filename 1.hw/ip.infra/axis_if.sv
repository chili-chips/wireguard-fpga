// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// Wireguard-1GE FPGA * NLnet-sponsored open-source implementation
//--------------------------------------------------------------------------
// Description: AXI4-Stream interface, one for every stream of the design:
//  the DPE (dpe_pkg's widths and dpe_tuser_t), the Ethernet MACs, the CPU
//  FIFOs and the AXIS library (external_lib). The instance sets the widths;
//  a module with an axis_if port takes them from its port ($bits(x.tdata)),
//  never as parameters of its own. tkeep has a bit per byte of tdata.
//  Reset: rst_n, asynchronous and active low, for our RTL and the AXIS
//  library (external_lib). rst is its inverse, the synchronous active-high
//  reset of the generated ChaCha20-Poly1305 core (dpe_switch) and of bench
//  models (4.sim)
//==========================================================================

interface axis_if #(
    parameter int  DATA_W = 8,                 // tdata
    parameter int  KEEP_W = (DATA_W + 7) / 8,  // tkeep: a bit per byte
    parameter int  ID_W   = 8,                 // tid
    parameter type user_t = logic              // tuser
) (
    // verilator lint_off UNUSED
    input logic clk,
    input logic rst_n
);
  logic               tready;
  logic               tvalid;
  logic  [DATA_W-1:0] tdata;
  logic               tlast;
  logic  [KEEP_W-1:0] tkeep;
  user_t              tuser;
  logic  [  ID_W-1:0] tid;

  logic  rst;  // the crypto core's reset, and bench models'
  assign rst = ~rst_n;
  // verilator lint_on UNUSED

  modport m_axis(
      input clk,
      input rst_n,
      input rst,
      input tready,
      output tvalid,
      output tdata,
      output tlast,
      output tkeep,
      output tuser,
      output tid
  );

  modport s_axis(
      input clk,
      input rst_n,
      input rst,
      output tready,
      input tvalid,
      input tdata,
      input tlast,
      input tkeep,
      input tuser,
      input tid
  );
endinterface

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
