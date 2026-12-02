// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// Enhanced by Chili.CHIPS with NLnet-sponsored project
// wireguard-fpga (https://github.com/chili-chips/wireguard-fpga).
// The original header follows.

// Copyright (c) 2019 Alex Forencich
//
// SPDX-License-Identifier: MIT

// Language: Verilog 2001 (ports: SystemVerilog axis_if, by Chili.CHIPS; the widths
// come from the interfaces, so the *KEEP_ENABLE defaults are 1, not DATA_WIDTH > 8)

/*
 * AXI4-Stream asynchronous FIFO with width converter
 */
module axis_async_fifo_adapter #(
    // FIFO depth in words
    // KEEP_WIDTH words per cycle if KEEP_ENABLE set
    // Rounded up to nearest power of 2 cycles
    parameter int          DEPTH                = 4096,
    // Chili.CHIPS: the widths (data, keep, user) and each side's clock and
    // reset are the interfaces' (axis_if)
    // Propagate tkeep signal on input interface
    // If disabled, tkeep assumed to be 1'b1
    // (Chili.CHIPS: was S_DATA_WIDTH > 8 by default, which a parameter
    // cannot take from an interface port: set it)
    parameter bit          S_KEEP_ENABLE        = 1,
    // Propagate tkeep signal on output interface
    // If disabled, tkeep assumed to be 1'b1
    // (Chili.CHIPS: was M_DATA_WIDTH > 8 by default: set it)
    parameter bit          M_KEEP_ENABLE        = 1,
    // Propagate tuser signal
    parameter bit          USER_ENABLE          = 1,
    // number of RAM pipeline registers in FIFO
    parameter int          RAM_PIPELINE         = 1,
    // Frame FIFO mode - operate on frames instead of cycles
    // When set, m_axis_tvalid will not be deasserted within a frame
    // Requires LAST_ENABLE set
    parameter bit          FRAME_FIFO           = 0,
    // tuser value for bad frame marker
    // (Chili.CHIPS: 32 bits, cut to the width of tuser)
    parameter logic [31:0] USER_BAD_FRAME_VALUE = 32'd1,
    // tuser mask for bad frame marker
    parameter logic [31:0] USER_BAD_FRAME_MASK  = 32'd1,
    // Drop frames larger than FIFO
    // Requires FRAME_FIFO set
    parameter bit          DROP_OVERSIZE_FRAME  = FRAME_FIFO,
    // Drop frames marked bad
    // Requires FRAME_FIFO and DROP_OVERSIZE_FRAME set
    parameter bit          DROP_BAD_FRAME       = 0,
    // Drop incoming frames when full
    // When set, s_axis_tready is always asserted
    // Requires FRAME_FIFO and DROP_OVERSIZE_FRAME set
    parameter bit          DROP_WHEN_FULL       = 0,
    // Chili.CHIPS: the FIFO stores tkeep as a byte count (see axis_async_fifo)
    parameter bit          KEEP_AS_COUNT        = 0
) (
    axis_if.s_axis s_axis,  // AXI input
    axis_if.m_axis m_axis   // AXI output
);

  // Chili.CHIPS: the widths are the interfaces'
  localparam int S_DATA_WIDTH     = $bits(s_axis.tdata);
  localparam int S_KEEP_WIDTH     = $bits(s_axis.tkeep);
  localparam int M_DATA_WIDTH     = $bits(m_axis.tdata);
  localparam int M_KEEP_WIDTH     = $bits(m_axis.tkeep);
  localparam int USER_WIDTH       = $bits(s_axis.tuser);

  // force keep width to 1 when disabled
  localparam int S_BYTE_LANES     = S_KEEP_ENABLE ? S_KEEP_WIDTH : 1;
  localparam int M_BYTE_LANES     = M_KEEP_ENABLE ? M_KEEP_WIDTH : 1;

  // bus byte sizes (must be identical)
  localparam int S_BYTE_SIZE      = S_DATA_WIDTH / S_BYTE_LANES;
  localparam int M_BYTE_SIZE      = M_DATA_WIDTH / M_BYTE_LANES;
  // output bus is wider
  localparam bit EXPAND_BUS       = M_BYTE_LANES > S_BYTE_LANES;
  // tkeep in the FIFO: on the wider side's setting
  localparam bit FIFO_KEEP_ENABLE = EXPAND_BUS ? M_KEEP_ENABLE : S_KEEP_ENABLE;
  // total data and keep widths
  localparam int DATA_WIDTH       = EXPAND_BUS ? M_DATA_WIDTH : S_DATA_WIDTH;
  localparam int KEEP_WIDTH       = EXPAND_BUS ? M_BYTE_LANES : S_BYTE_LANES;

  // bus width assertions
  initial begin
    if (S_BYTE_SIZE * S_BYTE_LANES != S_DATA_WIDTH) begin
      $error("Error: input data width not evenly divisible (instance %m)");
      $finish;
    end

    if (M_BYTE_SIZE * M_BYTE_LANES != M_DATA_WIDTH) begin
      $error("Error: output data width not evenly divisible (instance %m)");
      $finish;
    end

    if (S_BYTE_SIZE != M_BYTE_SIZE) begin
      $error("Error: byte size mismatch (instance %m)");
      $finish;
    end
  end

  // Chili.CHIPS: the FIFO's two sides, in the clock of s_axis (pre_fifo)
  // and of m_axis (post_fifo)
  axis_if #(
      .DATA_W (DATA_WIDTH),
      .KEEP_W (KEEP_WIDTH),
      .ID_W   (1),
      .user_t (logic [USER_WIDTH-1:0])
  ) pre_fifo_axis (
      .clk (s_axis.clk),
      .rst (s_axis.rst)
  );

  axis_if #(
      .DATA_W (DATA_WIDTH),
      .KEEP_W (KEEP_WIDTH),
      .ID_W   (1),
      .user_t (logic [USER_WIDTH-1:0])
  ) post_fifo_axis (
      .clk (m_axis.clk),
      .rst (m_axis.rst)
  );

  generate

    if (M_BYTE_LANES > S_BYTE_LANES) begin : g_upsize_pre

      // output wider, adapt width before FIFO

      axis_adapter #(
          .S_KEEP_ENABLE (S_KEEP_ENABLE),
          .M_KEEP_ENABLE (M_KEEP_ENABLE),
          .USER_ENABLE   (USER_ENABLE)
      ) adapter_inst (
          .s_axis (s_axis),
          .m_axis (pre_fifo_axis)
      );

    end
    else begin : g_bypass_pre

      assign pre_fifo_axis.tdata  = s_axis.tdata;
      assign pre_fifo_axis.tkeep  = s_axis.tkeep;
      assign pre_fifo_axis.tvalid = s_axis.tvalid;
      assign s_axis.tready        = pre_fifo_axis.tready;
      assign pre_fifo_axis.tlast  = s_axis.tlast;
      assign pre_fifo_axis.tuser  = s_axis.tuser;
      assign pre_fifo_axis.tid    = '0;  // no tid

    end

    axis_async_fifo #(
        .DEPTH                (DEPTH),
        .KEEP_ENABLE          (FIFO_KEEP_ENABLE),
        .KEEP_AS_COUNT        (KEEP_AS_COUNT),
        .LAST_ENABLE          (1),
        .USER_ENABLE          (USER_ENABLE),
        .RAM_PIPELINE         (RAM_PIPELINE),
        .FRAME_FIFO           (FRAME_FIFO),
        .USER_BAD_FRAME_VALUE (USER_BAD_FRAME_VALUE),
        .USER_BAD_FRAME_MASK  (USER_BAD_FRAME_MASK),
        .DROP_OVERSIZE_FRAME  (DROP_OVERSIZE_FRAME),
        .DROP_BAD_FRAME       (DROP_BAD_FRAME),
        .DROP_WHEN_FULL       (DROP_WHEN_FULL)
    ) fifo_inst (
        .s_axis (pre_fifo_axis),
        .m_axis (post_fifo_axis)
    );

    if (M_BYTE_LANES < S_BYTE_LANES) begin : g_downsize_post

      // input wider, adapt width after FIFO

      axis_adapter #(
          .S_KEEP_ENABLE (S_KEEP_ENABLE),
          .M_KEEP_ENABLE (M_KEEP_ENABLE),
          .USER_ENABLE   (USER_ENABLE)
      ) adapter_inst (
          .s_axis (post_fifo_axis),
          .m_axis (m_axis)
      );

    end
    else begin : g_bypass_post

      assign m_axis.tdata          = post_fifo_axis.tdata;
      assign m_axis.tkeep          = post_fifo_axis.tkeep;
      assign m_axis.tvalid         = post_fifo_axis.tvalid;
      assign post_fifo_axis.tready = m_axis.tready;
      assign m_axis.tlast          = post_fifo_axis.tlast;
      assign m_axis.tuser          = post_fifo_axis.tuser;
      assign m_axis.tid            = '0;  // no tid

    end

  endgenerate

endmodule
