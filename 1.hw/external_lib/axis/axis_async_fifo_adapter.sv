// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// Enhanced by Chili.CHIPS with NLnet-sponsored project
// wireguard-fpga (https://github.com/chili-chips/wireguard-fpga).
// The original header follows.

// Copyright (c) 2019 Alex Forencich
//
// SPDX-License-Identifier: MIT

// Language: Verilog 2001 (ports: SystemVerilog axis_if, by Chili.CHIPS)
// Chili.CHIPS: trimmed to what the Ethernet MAC uses: a frame FIFO (see
// axis_async_fifo) between a byte stream and a wide stream, the width
// adapter on the byte side. Removed: the parameters S_KEEP_ENABLE,
// M_KEEP_ENABLE, USER_ENABLE, RAM_PIPELINE, FRAME_FIFO, USER_BAD_FRAME_VALUE,
// USER_BAD_FRAME_MASK, DROP_OVERSIZE_FRAME, DROP_BAD_FRAME and KEEP_AS_COUNT

/*
 * AXI4-Stream asynchronous frame FIFO with width converter
 */
module axis_async_fifo_adapter #(
    // FIFO depth in bytes: a power of 2 words of the wide side, 4 or more
    parameter int DEPTH          = 4096,
    // Drop incoming frames when full
    // When clear, s_axis_tready goes low when full; when set, it stays high
    parameter bit DROP_WHEN_FULL = 0,
    // Chili.CHIPS: count the frames a reset of the read side wipes
    // (s_status_flush; axis_async_fifo)
    parameter bit COUNT_FLUSH    = 0
) (
    // Chili.CHIPS: the widths (data, keep, user) and each side's clock and
    // reset are the interfaces' (axis_if). One side is a byte a beat, the
    // other 2**n bytes (see axis_adapter, axis_async_fifo); tuser is 1 bit,
    // the bad-frame flag
    axis_if.s_axis s_axis,             // AXI input
    axis_if.m_axis m_axis,             // AXI output
    // Chili.CHIPS: m_axis's clock, a pulse for each frame the reader is done
    // with (axis_async_fifo)
    input  logic   m_frame_done,
    // Status (s_axis's clock): a pulse for each frame dropped as it came in
    // (axis_async_fifo)
    output logic   s_status_overflow,
    // Chili.CHIPS: a pulse for each frame a reset of the read side wiped
    // (axis_async_fifo: COUNT_FLUSH)
    output logic   s_status_flush
);

  // Chili.CHIPS: the widths are the interfaces'
  localparam int S_DATA_WIDTH = $bits(s_axis.tdata);
  localparam int M_DATA_WIDTH = $bits(m_axis.tdata);
  localparam int USER_WIDTH   = $bits(s_axis.tuser);

  // output bus is wider: the FIFO holds the output words
  localparam bit EXPAND_BUS   = M_DATA_WIDTH > S_DATA_WIDTH;
  // the FIFO's data and keep widths: the wide side's
  localparam int DATA_WIDTH   = EXPAND_BUS ? M_DATA_WIDTH : S_DATA_WIDTH;
  localparam int KEEP_WIDTH   = EXPAND_BUS ? $bits(m_axis.tkeep) : $bits(s_axis.tkeep);

  // Chili.CHIPS: the FIFO's two sides, in the clock of s_axis (pre_fifo)
  // and of m_axis (post_fifo)
  axis_if #(
      .DATA_W (DATA_WIDTH),
      .KEEP_W (KEEP_WIDTH),
      .ID_W   (1),
      .user_t (logic [USER_WIDTH-1:0])
  ) pre_fifo_axis (
      .clk   (s_axis.clk),
      .rst_n (s_axis.rst_n)
  );

  axis_if #(
      .DATA_W (DATA_WIDTH),
      .KEEP_W (KEEP_WIDTH),
      .ID_W   (1),
      .user_t (logic [USER_WIDTH-1:0])
  ) post_fifo_axis (
      .clk   (m_axis.clk),
      .rst_n (m_axis.rst_n)
  );

  generate

    if (EXPAND_BUS) begin : g_upsize_pre

      // output wider, adapt width before FIFO

      axis_adapter adapter_inst (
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
        .DEPTH          (DEPTH),
        .DROP_WHEN_FULL (DROP_WHEN_FULL),
        .COUNT_FLUSH    (COUNT_FLUSH)
    ) fifo_inst (
        .s_axis            (pre_fifo_axis),
        .m_axis            (post_fifo_axis),
        .m_frame_done      (m_frame_done),
        .s_status_overflow (s_status_overflow),
        .s_status_flush    (s_status_flush)
    );

    if (!EXPAND_BUS) begin : g_downsize_post

      // input wider, adapt width after FIFO

      axis_adapter adapter_inst (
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
