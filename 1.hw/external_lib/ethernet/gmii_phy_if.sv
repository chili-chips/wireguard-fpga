// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// Enhanced by Chili.CHIPS with NLnet-sponsored project
// wireguard-fpga (https://github.com/chili-chips/wireguard-fpga).
// The original header follows.

// Copyright (c) 2015-2018 Alex Forencich
//
// SPDX-License-Identifier: MIT

// Language: Verilog 2001

/*
 * GMII PHY interface
 */
module gmii_phy_if (
    input  logic       clk,
    input  logic       rst,

    /*
     * GMII interface to MAC
     */
    output logic       mac_gmii_rx_clk,
    output logic       mac_gmii_rx_rst,
    output logic [7:0] mac_gmii_rxd,
    output logic       mac_gmii_rx_dv,
    output logic       mac_gmii_rx_er,
    output logic       mac_gmii_tx_clk,
    output logic       mac_gmii_tx_rst,
    input  logic [7:0] mac_gmii_txd,
    input  logic       mac_gmii_tx_en,
    input  logic       mac_gmii_tx_er,

    /*
     * GMII interface to PHY
     */
    input  logic       phy_gmii_rx_clk,
    input  logic [7:0] phy_gmii_rxd,
    input  logic       phy_gmii_rx_dv,
    input  logic       phy_gmii_rx_er,
    input  logic       phy_mii_tx_clk,
    output logic       phy_gmii_tx_clk,
    output logic [7:0] phy_gmii_txd,
    output logic       phy_gmii_tx_en,
    output logic       phy_gmii_tx_er,

    /*
     * Control
     */
    input  logic       mii_select
);

  ssio_sdr_in #(
      .WIDTH (10)
  ) rx_ssio_sdr_inst (
      .input_clk  (phy_gmii_rx_clk),
      .input_d    ({phy_gmii_rxd, phy_gmii_rx_dv, phy_gmii_rx_er}),
      .output_clk (mac_gmii_rx_clk),
      .output_q   ({mac_gmii_rxd, mac_gmii_rx_dv, mac_gmii_rx_er})
  );

  ssio_sdr_out #(
      .WIDTH (10)
  ) tx_ssio_sdr_inst (
      .clk        (mac_gmii_tx_clk),
      .input_d    ({mac_gmii_txd, mac_gmii_tx_en, mac_gmii_tx_er}),
      .output_clk (phy_gmii_tx_clk),
      .output_q   ({phy_gmii_txd, phy_gmii_tx_en, phy_gmii_tx_er})
  );

  // the TX clock: the MII clock from the PHY at 10/100, else the GMII clock
  // Chili.CHIPS: a BUFGCTRL with IGNORE1, not Alex's BUFGMUX (it can glitch
  // when its select comes from another clock, as mii_select does) nor a
  // BUFGMUX_CTRL. Without IGNORE, a BUFGCTRL lets go of a clock only after
  // that clock's high phase (UG472, BUFGCTRL): with no link the PHY may stop
  // its MII TXC (the speed detect reads 10 Mb/s, so the mux is on TXC), and
  // after a re-link at 1000 Mb/s, where the PHY drives no TXC, the mux would
  // stay on the stopped TXC: no TX clock until the bitfile is reloaded.
  // IGNORE1 lets go of TXC at once. IGNORE0 stays off: clk always runs, so
  // leaving it is glitch-free. IGNORE1 also takes TXC at once, so a switch
  // either way may put one short pulse on the TX clock: the TX side is held
  // in reset across each switch (tx_sw_rst), so the pulse finds it in reset
  // with no data moving. The switch comes 512 ns into the reset, more than a
  // period of the slowest TXC (400 ns at 10 Mb/s): a TXC that runs clocks
  // the reset into the TX side before the mux leaves it, and a stopped one
  // is left after the same 512 ns (counted on clk, not on TXC)
  localparam int SW_W  = 7;   // tx_sw_rst lasts 2**SW_W clocks (1024 ns)
  localparam int SW_AT = 64;  // the switch, this many clocks into it (512 ns)

  logic            tx_sel;  // the mux's select: mii_select, SW_AT clocks late
  logic            tx_sw;  // in a switch (or after rst): counting
  logic            tx_sw_rst;  // tx_sw again, used only as the TX side's reset
  logic [SW_W-1:0] tx_sw_cnt;  // clocks into tx_sw

  // asserted with rst, as Alex's TX reset synchronizer was, and held for
  // 2**SW_W clocks after it, as after a switch
  always_ff @(posedge clk or posedge rst) begin
    if (rst) begin
      tx_sel    <= 1'b0;
      tx_sw     <= 1'b1;
      tx_sw_rst <= 1'b1;
      tx_sw_cnt <= '0;
    end
    else if (tx_sw) begin
      tx_sw_cnt <= tx_sw_cnt + 1'b1;
      if (tx_sw_cnt == SW_W'(SW_AT)) begin
        tx_sel <= mii_select;
      end
      if (&tx_sw_cnt) begin
        tx_sw     <= 1'b0;
        tx_sw_rst <= 1'b0;
      end
    end
    else if (mii_select ^ tx_sel) begin
      tx_sw     <= 1'b1;
      tx_sw_rst <= 1'b1;
    end
  end

  logic  tx_sel_n;  // S0: I0 (clk) selected
  assign tx_sel_n = ~tx_sel;

  BUFGCTRL gmii_bufgmux_inst (
      .I0      (clk),
      .I1      (phy_mii_tx_clk),
      .S0      (tx_sel_n),
      .S1      (tx_sel),
      .CE0     (1'b1),
      .CE1     (1'b1),
      .IGNORE0 (1'b0),
      .IGNORE1 (1'b1),
      .O       (mac_gmii_tx_clk)
  );

  // reset sync (Chili.CHIPS: ASYNC_REG, as Alex's gmii_phy_if.tcl sets it;
  // from tx_sw_rst: rst, and across a switch of the TX clock)
  (* ASYNC_REG = "TRUE" *)
  logic [3:0] tx_rst_reg;
  assign      mac_gmii_tx_rst = tx_rst_reg[0];

  always_ff @(posedge mac_gmii_tx_clk or posedge tx_sw_rst) begin
    if (tx_sw_rst) begin
      tx_rst_reg <= 4'hf;
    end
    else begin
      tx_rst_reg <= {1'b0, tx_rst_reg[3:1]};
    end
  end

  (* ASYNC_REG = "TRUE" *)
  logic [3:0] rx_rst_reg;
  assign      mac_gmii_rx_rst = rx_rst_reg[0];

  always_ff @(posedge mac_gmii_rx_clk or posedge rst) begin
    if (rst) begin
      rx_rst_reg <= 4'hf;
    end
    else begin
      rx_rst_reg <= {1'b0, rx_rst_reg[3:1]};
    end
  end

endmodule

