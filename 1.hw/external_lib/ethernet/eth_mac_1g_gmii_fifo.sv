// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// Enhanced by Chili.CHIPS with NLnet-sponsored project
// wireguard-fpga (https://github.com/chili-chips/wireguard-fpga).
// The original header follows.

// Copyright (c) 2015-2018 Alex Forencich
//
// SPDX-License-Identifier: MIT

// Language: Verilog 2001 (AXIS ports: SystemVerilog axis_if, by Chili.CHIPS)

/*
 * 1G Ethernet MAC with GMII interface and TX and RX FIFOs
 */
module eth_mac_1g_gmii_fifo #(
    parameter bit ENABLE_PADDING         = 1,
    parameter int MIN_FRAME_LENGTH       = 64,
    parameter int TX_FIFO_DEPTH          = 4096,
    parameter int TX_FIFO_RAM_PIPELINE   = 1,
    parameter int TX_FRAME_FIFO          = 1,
    parameter int TX_DROP_OVERSIZE_FRAME = TX_FRAME_FIFO,
    parameter int TX_DROP_BAD_FRAME      = TX_DROP_OVERSIZE_FRAME,
    parameter int TX_DROP_WHEN_FULL      = 0,
    parameter int RX_FIFO_DEPTH          = 4096,
    parameter int RX_FIFO_RAM_PIPELINE   = 1,
    parameter int RX_FRAME_FIFO          = 1,
    parameter int RX_DROP_OVERSIZE_FRAME = RX_FRAME_FIFO,
    parameter int RX_DROP_BAD_FRAME      = RX_DROP_OVERSIZE_FRAME,
    parameter int RX_DROP_WHEN_FULL      = RX_DROP_OVERSIZE_FRAME
) (
    input  logic       gtx_clk,
    input  logic       gtx_rst,
    // the logic side, in its clock domain (tx_axis.clk, also rx_axis's);
    // tdata a multiple of 8 bits, tkeep a bit per byte
    axis_if.s_axis     tx_axis,
    axis_if.m_axis     rx_axis,

    /*
     * GMII interface
     */
    input  logic       gmii_rx_clk,
    input  logic [7:0] gmii_rxd,
    input  logic       gmii_rx_dv,
    input  logic       gmii_rx_er,
    input  logic       mii_tx_clk,
    output logic       gmii_tx_clk,
    output logic [7:0] gmii_txd,
    output logic       gmii_tx_en,
    output logic       gmii_tx_er,

    /*
     * Status
     */
    output logic [1:0] speed,

    /*
     * Configuration
     */
    input  logic [7:0] cfg_ifg,
    input  logic       cfg_tx_enable,
    input  logic       cfg_rx_enable
);

  // Chili.CHIPS: the AXIS side is axis_if, its widths the interface's
  localparam int AXIS_DATA_WIDTH  = $bits(tx_axis.tdata);
  localparam bit AXIS_KEEP_ENABLE = 1;
  localparam int AXIS_KEEP_WIDTH  = $bits(tx_axis.tkeep);

  logic  logic_clk;
  assign logic_clk = tx_axis.clk;
  logic  logic_rst;
  assign logic_rst = tx_axis.rst;

  // the FIFOs' logic side (tx_logic_axis, rx_logic_axis): tuser a bad-frame flag (1 bit), no tid
  axis_if #(
      .DATA_W (AXIS_DATA_WIDTH),
      .KEEP_W (AXIS_KEEP_WIDTH),
      .ID_W   (1)
  ) tx_logic_axis (
      .clk (logic_clk),
      .rst (logic_rst)
  );

  axis_if #(
      .DATA_W (AXIS_DATA_WIDTH),
      .KEEP_W (AXIS_KEEP_WIDTH),
      .ID_W   (1)
  ) rx_logic_axis (
      .clk (logic_clk),
      .rst (logic_rst)
  );

  assign tx_logic_axis.tdata  = tx_axis.tdata;
  assign tx_logic_axis.tkeep  = tx_axis.tkeep;
  assign tx_logic_axis.tvalid = tx_axis.tvalid;
  assign tx_axis.tready       = tx_logic_axis.tready;
  assign tx_logic_axis.tlast  = tx_axis.tlast;
  assign tx_logic_axis.tuser  = 1'b0;  // no bad-frame marking
  assign tx_logic_axis.tid    = '0;

  assign rx_axis.tdata        = rx_logic_axis.tdata;
  assign rx_axis.tkeep        = rx_logic_axis.tkeep;
  assign rx_axis.tvalid       = rx_logic_axis.tvalid;
  assign rx_logic_axis.tready = rx_axis.tready;
  assign rx_axis.tlast        = rx_logic_axis.tlast;
  assign rx_axis.tuser        = '0;  // no DPE routing yet: the multiplexer sets src
  assign rx_axis.tid          = '0;  // no peer yet (the bad-frame flag is not used)

  logic tx_clk;
  logic rx_clk;
  logic tx_rst;
  logic rx_rst;

  // the FIFOs' MAC side: a byte a beat, tuser the bad-frame flag
  axis_if tx_fifo_axis (
      .clk (tx_clk),
      .rst (tx_rst)
  );
  axis_if rx_fifo_axis (
      .clk (rx_clk),
      .rst (rx_rst)
  );

  logic [1:0] speed_int;

  // Chili.CHIPS: ASYNC_REG; the bits are synchronized one by one, so a change
  // of both (gigabit <-> 100M) can read as 00 or 11 for one clock. speed_reg
  // takes a value only when two consecutive synchronized samples agree: the
  // speed holds for many clocks, so it goes from the old value to the new one
  (* ASYNC_REG = "TRUE", SHREG_EXTRACT = "NO" *)
  logic [1:0] speed_sync_reg_1;
  (* ASYNC_REG = "TRUE", SHREG_EXTRACT = "NO" *)
  logic [1:0] speed_sync_reg_2;
  logic [1:0] speed_sync_reg_3;
  logic [1:0] speed_reg;

  assign speed = speed_reg;

  // the link speed, synchronized: a select, reset to gigabit (as the MAC)
  always_ff @(posedge logic_clk) begin
    if (logic_rst) begin
      speed_sync_reg_1 <= 2'b10;
      speed_sync_reg_2 <= 2'b10;
      speed_sync_reg_3 <= 2'b10;
      speed_reg        <= 2'b10;
    end
    else begin
      speed_sync_reg_1 <= speed_int;
      speed_sync_reg_2 <= speed_sync_reg_1;
      speed_sync_reg_3 <= speed_sync_reg_2;
      if (speed_sync_reg_2 == speed_sync_reg_3) begin
        speed_reg <= speed_sync_reg_3;
      end
    end
  end

  eth_mac_1g_gmii #(
      .ENABLE_PADDING   (ENABLE_PADDING),
      .MIN_FRAME_LENGTH (MIN_FRAME_LENGTH)
  ) eth_mac_1g_gmii_inst (
      .gtx_clk       (gtx_clk),
      .gtx_rst       (gtx_rst),
      .tx_clk        (tx_clk),
      .tx_rst        (tx_rst),
      .rx_clk        (rx_clk),
      .rx_rst        (rx_rst),
      .tx_axis       (tx_fifo_axis),
      .rx_axis       (rx_fifo_axis),
      .gmii_rx_clk   (gmii_rx_clk),
      .gmii_rxd      (gmii_rxd),
      .gmii_rx_dv    (gmii_rx_dv),
      .gmii_rx_er    (gmii_rx_er),
      .gmii_tx_clk   (gmii_tx_clk),
      .mii_tx_clk    (mii_tx_clk),
      .gmii_txd      (gmii_txd),
      .gmii_tx_en    (gmii_tx_en),
      .gmii_tx_er    (gmii_tx_er),
      .speed         (speed_int),
      .cfg_ifg       (cfg_ifg),
      .cfg_tx_enable (cfg_tx_enable),
      .cfg_rx_enable (cfg_rx_enable)
  );

  axis_async_fifo_adapter #(
      .DEPTH                (TX_FIFO_DEPTH),
      .S_KEEP_ENABLE        (AXIS_KEEP_ENABLE),
      .M_KEEP_ENABLE        (0),
      .KEEP_AS_COUNT        (1),                       // frames: tkeep contiguous
      .USER_ENABLE          (1),
      .RAM_PIPELINE         (TX_FIFO_RAM_PIPELINE),
      .FRAME_FIFO           (TX_FRAME_FIFO),
      .USER_BAD_FRAME_VALUE (32'd1),
      .USER_BAD_FRAME_MASK  (32'd1),
      .DROP_OVERSIZE_FRAME  (TX_DROP_OVERSIZE_FRAME),
      .DROP_BAD_FRAME       (TX_DROP_BAD_FRAME),
      .DROP_WHEN_FULL       (TX_DROP_WHEN_FULL)
  ) tx_fifo (
      .s_axis (tx_logic_axis),
      .m_axis (tx_fifo_axis)
  );

  axis_async_fifo_adapter #(
      .DEPTH                (RX_FIFO_DEPTH),
      .S_KEEP_ENABLE        (0),
      .M_KEEP_ENABLE        (AXIS_KEEP_ENABLE),
      .KEEP_AS_COUNT        (1),                       // frames: tkeep contiguous
      .USER_ENABLE          (1),
      .RAM_PIPELINE         (RX_FIFO_RAM_PIPELINE),
      .FRAME_FIFO           (RX_FRAME_FIFO),
      .USER_BAD_FRAME_VALUE (32'd1),
      .USER_BAD_FRAME_MASK  (32'd1),
      .DROP_OVERSIZE_FRAME  (RX_DROP_OVERSIZE_FRAME),
      .DROP_BAD_FRAME       (RX_DROP_BAD_FRAME),
      .DROP_WHEN_FULL       (RX_DROP_WHEN_FULL)
  ) rx_fifo (
      .s_axis (rx_fifo_axis),
      .m_axis (rx_logic_axis)
  );

endmodule

