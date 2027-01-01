// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// Enhanced by Chili.CHIPS with NLnet-sponsored project
// wireguard-fpga (https://github.com/chili-chips/wireguard-fpga).
// The original header follows.

// Copyright (c) 2015-2018 Alex Forencich
//
// SPDX-License-Identifier: MIT

// Language: Verilog 2001 (AXIS ports: SystemVerilog axis_if, by Chili.CHIPS)
// Chili.CHIPS: the FIFOs are frame FIFOs that drop oversize and bad frames, and
// frames that find them full (the only mode the design uses); removed: the
// parameters TX_ and RX_FIFO_RAM_PIPELINE, _FRAME_FIFO, _DROP_OVERSIZE_FRAME,
// _DROP_BAD_FRAME and _DROP_WHEN_FULL, and the status outputs but
// tx_fifo_overflow. Added: tx_clk_ok, the TX clock runs, and tx_fifo_flush, the
// frames a TX reset wiped from the TX FIFO

/*
 * 1G Ethernet MAC with GMII interface and TX and RX FIFOs
 */
module eth_mac_1g_gmii_fifo #(
    parameter bit ENABLE_PADDING   = 1,
    parameter int MIN_FRAME_LENGTH = 64,
    parameter int TX_FIFO_DEPTH    = 4096,  // bytes
    parameter int RX_FIFO_DEPTH    = 4096   // bytes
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
    // Chili.CHIPS: in the logic side's clock. tx_fifo_overflow: a pulse for
    // each frame the TX FIFO dropped as it came in (full). tx_fifo_flush: a
    // pulse for each frame a TX reset (gmii_phy_if: the TX clock switch, at a
    // link up or speed change) wiped before it was whole on the GMII pins.
    // tx_clk_ok: the MAC's TX clock runs
    output logic       tx_fifo_overflow,
    output logic       tx_fifo_flush,
    output logic       tx_clk_ok,

    /*
     * Configuration
     */
    input  logic [7:0] cfg_ifg,
    input  logic       cfg_tx_enable,
    input  logic       cfg_rx_enable
);

  // Chili.CHIPS: the AXIS side is axis_if, its widths the interface's
  localparam int AXIS_DATA_WIDTH = $bits(tx_axis.tdata);
  localparam int AXIS_KEEP_WIDTH = $bits(tx_axis.tkeep);

  logic  logic_clk;
  assign logic_clk   = tx_axis.clk;
  logic  logic_rst_n;  // Chili.CHIPS: asynchronous, active low
  assign logic_rst_n = tx_axis.rst_n;

  // the FIFOs' logic side (tx_logic_axis, rx_logic_axis): tuser a bad-frame flag (1 bit), no tid
  axis_if #(
      .DATA_W (AXIS_DATA_WIDTH),
      .KEEP_W (AXIS_KEEP_WIDTH),
      .ID_W   (1)
  ) tx_logic_axis (
      .clk   (logic_clk),
      .rst_n (tx_axis.rst_n)
  );

  axis_if #(
      .DATA_W (AXIS_DATA_WIDTH),
      .KEEP_W (AXIS_KEEP_WIDTH),
      .ID_W   (1)
  ) rx_logic_axis (
      .clk   (logic_clk),
      .rst_n (tx_axis.rst_n)
  );

  assign tx_logic_axis.tdata  = tx_axis.tdata;
  assign tx_logic_axis.tkeep  = tx_axis.tkeep;
  assign tx_logic_axis.tvalid = tx_axis.tvalid;
  assign tx_axis.tready       = tx_logic_axis.tready;
  assign tx_logic_axis.tlast  = tx_axis.tlast;
  assign tx_logic_axis.tuser  = tx_axis.tuser;  // the bad-frame flag (1 bit, at tlast)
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

  // Chili.CHIPS: axis_if takes its reset active low
  logic  tx_rst_n;
  assign tx_rst_n = ~tx_rst;
  logic  rx_rst_n;
  assign rx_rst_n = ~rx_rst;

  // the FIFOs' MAC side: a byte a beat, tuser the bad-frame flag
  axis_if tx_fifo_axis (
      .clk   (tx_clk),
      .rst_n (tx_rst_n)
  );
  axis_if rx_fifo_axis (
      .clk   (rx_clk),
      .rst_n (rx_rst_n)
  );

  logic [1:0] speed_int;
  logic       tx_frame_done;  // tx_clk's: a frame whole on the GMII pins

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
  always_ff @(negedge logic_rst_n or posedge logic_clk) begin
    if (logic_rst_n == 1'b0) begin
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
      .tx_frame_done (tx_frame_done),
      .cfg_ifg       (cfg_ifg),
      .cfg_tx_enable (cfg_tx_enable),
      .cfg_rx_enable (cfg_rx_enable)
  );

  // Chili.CHIPS: the TX clock runs. At 10 and 100 Mb/s the MAC sends on the
  // PHY's MII TXC (gmii_phy_if: BUFGCTRL), and with no RX clock the
  // speed detect reads 10 Mb/s. A PHY without link may stop TXC: then the
  // MAC sends nothing, and so does a TX clock held in its reset. A bit of
  // a counter in the TX clock crosses (as rx_prescale, the speed detect);
  // no edge of it for 2**TX_QUIET_W logic clocks (12.8 us at 80 MHz; at 10
  // Mb/s it changes every 1.6 us): the TX clock has stopped
  localparam int TX_QUIET_W = 10;

  logic [2:0] tx_prescale;

  always_ff @(negedge tx_rst_n or posedge tx_clk) begin
    if (tx_rst_n == 1'b0) begin
      tx_prescale <= '0;
    end
    else begin
      tx_prescale <= tx_prescale + 3'd1;
    end
  end

  (* ASYNC_REG = "TRUE", srl_style = "register" *)
  logic [           2:0] tx_prescale_sync;
  logic [TX_QUIET_W-1:0] tx_quiet;  // logic clocks since its last edge, held at all ones

  always_ff @(negedge logic_rst_n or posedge logic_clk) begin
    if (logic_rst_n == 1'b0) begin
      tx_prescale_sync <= '0;
      tx_quiet         <= '1;
    end
    else begin
      tx_prescale_sync <= {tx_prescale_sync[1:0], tx_prescale[2]};
      if (tx_prescale_sync[1] ^ tx_prescale_sync[2]) begin
        tx_quiet <= '0;
      end
      else if (~&tx_quiet) begin
        tx_quiet <= tx_quiet + 1'b1;
      end
    end
  end

  assign tx_clk_ok = ~&tx_quiet;

  // TX: a frame that finds the FIFO full, or its write side in the TX
  // clock's reset, is dropped (Chili.CHIPS; Alex's default waits for room,
  // and for the reset to end). Waiting would hold the data plane: a port
  // slower than its traffic, or one whose TX clock has stopped in its reset
  // (gmii_phy_if: a switch to a stopped TXC), would stop every other port
  // and the drain a table write waits for
  axis_async_fifo_adapter #(
      .DEPTH          (TX_FIFO_DEPTH),
      .DROP_WHEN_FULL (1),
      .COUNT_FLUSH    (1)
  ) tx_fifo (
      .s_axis            (tx_logic_axis),
      .m_axis            (tx_fifo_axis),
      .m_frame_done      (tx_frame_done),
      .s_status_overflow (tx_fifo_overflow),
      .s_status_flush    (tx_fifo_flush)
  );

  // RX: the MAC cannot wait, so a frame that finds the FIFO full is dropped
  axis_async_fifo_adapter #(
      .DEPTH          (RX_FIFO_DEPTH),
      .DROP_WHEN_FULL (1)
  ) rx_fifo (
      .s_axis            (rx_fifo_axis),
      .m_axis            (rx_logic_axis),
      .m_frame_done      (1'b0),           // RX: no COUNT_FLUSH
      .s_status_overflow (  /*LINT:OK*/),  // RX drops not counted
      .s_status_flush    (  /*LINT:OK*/)   // nor frames an RX reset wiped
  );

endmodule

