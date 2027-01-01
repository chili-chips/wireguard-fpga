// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// Enhanced by Chili.CHIPS with NLnet-sponsored project
// wireguard-fpga (https://github.com/chili-chips/wireguard-fpga).
// The original header follows.

// Copyright (c) 2015-2018 Alex Forencich
//
// SPDX-License-Identifier: MIT

// Language: Verilog 2001 (ports: SystemVerilog axis_if, by Chili.CHIPS)
// Chili.CHIPS: the width checks are elaboration-time ($fatal in generate
// blocks), not initial blocks

/*
 * AXI4-Stream GMII frame receiver (GMII in, AXI out)
 */
module axis_gmii_rx #(
    parameter int DATA_WIDTH = 8  // GMII, and the tdata of m_axis
) (
    /*
     * GMII input
     */
    input  logic [DATA_WIDTH-1:0] gmii_rxd,
    input  logic                  gmii_rx_dv,
    input  logic                  gmii_rx_er,

    /*
     * AXI output (Chili.CHIPS: axis_if, its clk and rst_n the receiver's;
     * tuser is 1 bit, a bad frame; no tready, the receiver cannot wait)
     */
    axis_if.m_axis                m_axis,

    /*
     * Control
     */
    input  logic                  mii_select,

    /*
     * Configuration
     */
    input  logic                  cfg_rx_enable
);

  // Chili.CHIPS: the body below keeps its original port names, bound here
  // to the interface port. The reset is asynchronous, active low (rst_n);
  // data has none
  logic  clk;
  assign clk   = m_axis.clk;
  logic  rst_n;
  assign rst_n = m_axis.rst_n;

  logic [DATA_WIDTH-1:0] m_axis_tdata;
  logic                  m_axis_tvalid;
  logic                  m_axis_tlast;
  logic                  m_axis_tuser;
  assign                 m_axis.tdata  = m_axis_tdata;
  assign                 m_axis.tkeep  = '1;  // a byte a beat
  assign                 m_axis.tvalid = m_axis_tvalid;
  assign                 m_axis.tlast  = m_axis_tlast;
  assign                 m_axis.tuser  = m_axis_tuser;
  assign                 m_axis.tid    = '0;  // no tid

  // bus width assertions
  if (DATA_WIDTH != 8) begin : g_check_data_width
    $fatal(1, "Error: Interface width must be 8");
  end
  if ($bits(m_axis.tdata) != DATA_WIDTH) begin : g_check_tdata_width
    $fatal(1, "Error: m_axis tdata must be DATA_WIDTH wide (Chili.CHIPS)");
  end

  localparam logic [7:0] ETH_SFD    = 8'hD5;

  localparam logic [2:0] STATE_IDLE = 3'd0, STATE_PAYLOAD = 3'd1, STATE_WAIT_LAST = 3'd2;

  logic [2:0] state_reg, state_next;

  // datapath control signals
  logic                  reset_crc;
  logic                  update_crc;

  logic                  mii_odd;
  logic                  in_frame;

  logic [DATA_WIDTH-1:0] gmii_rxd_d0;
  logic [DATA_WIDTH-1:0] gmii_rxd_d1;
  logic [DATA_WIDTH-1:0] gmii_rxd_d2;
  logic [DATA_WIDTH-1:0] gmii_rxd_d3;
  logic [DATA_WIDTH-1:0] gmii_rxd_d4;

  logic                  gmii_rx_dv_d0;
  logic                  gmii_rx_dv_d1;
  logic                  gmii_rx_dv_d2;
  logic                  gmii_rx_dv_d3;
  logic                  gmii_rx_dv_d4;

  logic                  gmii_rx_er_d0;
  logic                  gmii_rx_er_d1;
  logic                  gmii_rx_er_d2;
  logic                  gmii_rx_er_d3;
  logic                  gmii_rx_er_d4;

  logic [DATA_WIDTH-1:0] m_axis_tdata_reg, m_axis_tdata_next;
  logic m_axis_tvalid_reg, m_axis_tvalid_next;
  logic m_axis_tlast_reg, m_axis_tlast_next;
  logic m_axis_tuser_reg, m_axis_tuser_next;

  logic [31:0] crc_state;
  logic [31:0] crc_next;

  assign m_axis_tdata  = m_axis_tdata_reg;
  assign m_axis_tvalid = m_axis_tvalid_reg;
  assign m_axis_tlast  = m_axis_tlast_reg;
  assign m_axis_tuser  = m_axis_tuser_reg;

  lfsr #(
      .LFSR_WIDTH        (32),
      .LFSR_POLY         (32'h4c11db7),
      .LFSR_CONFIG       ("GALOIS"),
      .LFSR_FEED_FORWARD (0),
      .REVERSE           (1),
      .DATA_WIDTH        (8),
      .STYLE             ("AUTO")
  ) eth_crc_8 (
      .data_in   (gmii_rxd_d4),
      .state_in  (crc_state),
      .data_out  (  /*LINT:OK*/),
      .state_out (crc_next)
  );

  always_comb begin
    state_next         = STATE_IDLE;

    reset_crc          = 1'b0;
    update_crc         = 1'b0;

    m_axis_tdata_next  = {DATA_WIDTH{1'b0}};
    m_axis_tvalid_next = 1'b0;
    m_axis_tlast_next  = 1'b0;
    m_axis_tuser_next  = 1'b0;

    if (mii_select && !mii_odd) begin
      // MII even cycle - hold state
      state_next = state_reg;
    end
    else begin
      unique case (state_reg)
        STATE_IDLE: begin
          // idle state - wait for packet
          reset_crc = 1'b1;

          if (gmii_rx_dv_d4 && !gmii_rx_er_d4 && gmii_rxd_d4 == ETH_SFD && cfg_rx_enable) begin
            state_next = STATE_PAYLOAD;
          end
          else begin
            state_next = STATE_IDLE;
          end
        end
        STATE_PAYLOAD: begin
          // read payload
          update_crc         = 1'b1;

          m_axis_tdata_next  = gmii_rxd_d4;
          m_axis_tvalid_next = 1'b1;

          if (gmii_rx_dv_d4 && gmii_rx_er_d4) begin
            // error
            m_axis_tlast_next = 1'b1;
            m_axis_tuser_next = 1'b1;
            state_next        = STATE_WAIT_LAST;
          end
          else if (!gmii_rx_dv) begin
            // end of packet
            m_axis_tlast_next = 1'b1;
            if (gmii_rx_er_d0 || gmii_rx_er_d1 || gmii_rx_er_d2 || gmii_rx_er_d3) begin
              // error received in FCS bytes
              m_axis_tuser_next = 1'b1;
            end
            else if ({gmii_rxd_d0, gmii_rxd_d1, gmii_rxd_d2, gmii_rxd_d3} == ~crc_next) begin
              // FCS good
              m_axis_tuser_next = 1'b0;
            end
            else begin
              // FCS bad
              m_axis_tuser_next = 1'b1;
            end
            state_next = STATE_IDLE;
          end
          else begin
            state_next = STATE_PAYLOAD;
          end
        end
        STATE_WAIT_LAST: begin
          // wait for end of packet

          if (~gmii_rx_dv) begin
            state_next = STATE_IDLE;
          end
          else begin
            state_next = STATE_WAIT_LAST;
          end
        end
        default: state_next = STATE_IDLE;  // not a state: back to idle
      endcase
    end
  end

  always_ff @(negedge rst_n or posedge clk) begin
    if (rst_n == 1'b0) begin
      state_reg         <= STATE_IDLE;

      m_axis_tvalid_reg <= 1'b0;

      in_frame          <= 1'b0;
      crc_state         <= 32'hFFFFFFFF;
      mii_odd           <= 1'b0;

      gmii_rx_dv_d0     <= 1'b0;
      gmii_rx_dv_d1     <= 1'b0;
      gmii_rx_dv_d2     <= 1'b0;
      gmii_rx_dv_d3     <= 1'b0;
      gmii_rx_dv_d4     <= 1'b0;
      m_axis_tlast_reg  <= '0;
      m_axis_tuser_reg  <= '0;
      gmii_rx_er_d0     <= '0;
      gmii_rx_er_d1     <= '0;
      gmii_rx_er_d2     <= '0;
      gmii_rx_er_d3     <= '0;
      gmii_rx_er_d4     <= '0;
    end
    else begin
      state_reg         <= state_next;

      m_axis_tvalid_reg <= m_axis_tvalid_next;
      m_axis_tlast_reg  <= m_axis_tlast_next;
      m_axis_tuser_reg  <= m_axis_tuser_next;

      if (mii_select) begin
        mii_odd <= ~mii_odd;

        if (in_frame) begin
          in_frame <= gmii_rx_dv;
        end
        else if (gmii_rx_dv && {gmii_rxd[3:0], gmii_rxd_d0[7:4]} == ETH_SFD) begin
          in_frame <= 1'b1;
          mii_odd  <= 1'b1;
        end

        if (mii_odd) begin
          gmii_rx_dv_d0 <= gmii_rx_dv & gmii_rx_dv_d0;
          gmii_rx_dv_d1 <= gmii_rx_dv_d0 & gmii_rx_dv;
          gmii_rx_dv_d2 <= gmii_rx_dv_d1 & gmii_rx_dv;
          gmii_rx_dv_d3 <= gmii_rx_dv_d2 & gmii_rx_dv;
          gmii_rx_dv_d4 <= gmii_rx_dv_d3 & gmii_rx_dv;

          gmii_rx_er_d0 <= gmii_rx_er | gmii_rx_er_d0;
          gmii_rx_er_d1 <= gmii_rx_er_d0;
          gmii_rx_er_d2 <= gmii_rx_er_d1;
          gmii_rx_er_d3 <= gmii_rx_er_d2;
          gmii_rx_er_d4 <= gmii_rx_er_d3;
        end
        else begin
          gmii_rx_dv_d0 <= gmii_rx_dv;
          gmii_rx_er_d0 <= gmii_rx_er;
        end
      end
      else begin
        if (in_frame) begin
          in_frame <= gmii_rx_dv;
        end
        else if (gmii_rx_dv && gmii_rxd == ETH_SFD) begin
          in_frame <= 1'b1;
        end

        gmii_rx_dv_d0 <= gmii_rx_dv;
        gmii_rx_dv_d1 <= gmii_rx_dv_d0 & gmii_rx_dv;
        gmii_rx_dv_d2 <= gmii_rx_dv_d1 & gmii_rx_dv;
        gmii_rx_dv_d3 <= gmii_rx_dv_d2 & gmii_rx_dv;
        gmii_rx_dv_d4 <= gmii_rx_dv_d3 & gmii_rx_dv;

        gmii_rx_er_d0 <= gmii_rx_er;
        gmii_rx_er_d1 <= gmii_rx_er_d0;
        gmii_rx_er_d2 <= gmii_rx_er_d1;
        gmii_rx_er_d3 <= gmii_rx_er_d2;
        gmii_rx_er_d4 <= gmii_rx_er_d3;
      end

      if (reset_crc) begin
        crc_state <= 32'hFFFFFFFF;
      end
      else if (update_crc) begin
        crc_state <= crc_next;
      end
    end
  end

  // the data bytes: no reset
  always_ff @(posedge clk) begin
    m_axis_tdata_reg <= m_axis_tdata_next;

    if (mii_select) begin
      gmii_rxd_d0 <= {gmii_rxd[3:0], gmii_rxd_d0[7:4]};

      if (mii_odd) begin
        gmii_rxd_d1 <= gmii_rxd_d0;
        gmii_rxd_d2 <= gmii_rxd_d1;
        gmii_rxd_d3 <= gmii_rxd_d2;
        gmii_rxd_d4 <= gmii_rxd_d3;
      end
    end
    else begin
      gmii_rxd_d0 <= gmii_rxd;
      gmii_rxd_d1 <= gmii_rxd_d0;
      gmii_rxd_d2 <= gmii_rxd_d1;
      gmii_rxd_d3 <= gmii_rxd_d2;
      gmii_rxd_d4 <= gmii_rxd_d3;
    end
  end

endmodule

