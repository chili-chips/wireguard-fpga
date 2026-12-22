// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// Enhanced by Chili.CHIPS with NLnet-sponsored project
// wireguard-fpga (https://github.com/chili-chips/wireguard-fpga).
// The original header follows.

// Copyright (c) 2018 Alex Forencich
//
// SPDX-License-Identifier: MIT

// Language: Verilog 2001 (ports: SystemVerilog axis_if, by Chili.CHIPS)

/*
 * AXI4-Stream pipeline register
 */
module axis_pipeline_register #(
    // Propagate tkeep signal
    parameter bit KEEP_ENABLE = 1,
    // Propagate tlast signal
    parameter bit LAST_ENABLE = 1,
    // Propagate tid signal
    // (Chili.CHIPS: on by default, the DPE carries the peer index in tid)
    parameter bit ID_ENABLE   = 1,
    // Propagate tuser signal
    parameter bit USER_ENABLE = 1,
    // Register type
    // 0 to bypass, 1 for simple buffer, 2 for skid buffer
    parameter int REG_TYPE    = 2,
    // Number of registers in pipeline
    parameter int LENGTH      = 2
) (
    axis_if.s_axis s_axis,
    axis_if.m_axis m_axis
);

  // Chili.CHIPS: LENGTH registers in a chain of axis_if links, as wide as
  // the ports; link[0] is the input, link[LENGTH] the output
  localparam int DATA_WIDTH = $bits(s_axis.tdata);
  localparam int KEEP_WIDTH = $bits(s_axis.tkeep);
  localparam int ID_WIDTH   = $bits(s_axis.tid);
  localparam int USER_WIDTH = $bits(s_axis.tuser);

  axis_if #(
      .DATA_W (DATA_WIDTH),
      .KEEP_W (KEEP_WIDTH),
      .ID_W   (ID_WIDTH),
      .user_t (logic [USER_WIDTH-1:0])
  ) link[LENGTH+1] (
      .clk   (s_axis.clk),
      .rst_n (s_axis.rst_n)
  );

  assign link[0].tdata       = s_axis.tdata;
  assign link[0].tkeep       = s_axis.tkeep;
  assign link[0].tvalid      = s_axis.tvalid;
  assign s_axis.tready       = link[0].tready;
  assign link[0].tlast       = s_axis.tlast;
  assign link[0].tid         = s_axis.tid;
  assign link[0].tuser       = s_axis.tuser;

  assign m_axis.tdata        = link[LENGTH].tdata;
  assign m_axis.tkeep        = link[LENGTH].tkeep;
  assign m_axis.tvalid       = link[LENGTH].tvalid;
  assign link[LENGTH].tready = m_axis.tready;
  assign m_axis.tlast        = link[LENGTH].tlast;
  assign m_axis.tid          = link[LENGTH].tid;
  assign m_axis.tuser        = link[LENGTH].tuser;

  for (genvar i = 0; i < LENGTH; i = i + 1) begin : g_pipe_reg
    axis_register #(
        .KEEP_ENABLE (KEEP_ENABLE),
        .LAST_ENABLE (LAST_ENABLE),
        .ID_ENABLE   (ID_ENABLE),
        .USER_ENABLE (USER_ENABLE),
        .REG_TYPE    (REG_TYPE)
    ) reg_inst (
        .s_axis (link[i]),
        .m_axis (link[i+1])
    );
  end

endmodule

