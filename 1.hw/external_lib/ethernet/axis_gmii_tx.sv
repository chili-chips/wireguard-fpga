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
// blocks), not initial blocks. Added: tx_frame_done; gmii_tx_en low in a reset

/*
 * AXI4-Stream GMII frame transmitter (AXI in, GMII out)
 */
module axis_gmii_tx #(
    parameter int DATA_WIDTH       = 8,  // GMII, and the tdata of s_axis
    parameter bit ENABLE_PADDING   = 1,
    parameter int MIN_FRAME_LENGTH = 64
) (
    /*
     * AXI input (Chili.CHIPS: axis_if, its clk and rst_n the transmitter's;
     * tuser is 1 bit, a bad frame; a byte a beat, tkeep and tid unused)
     */
    axis_if.s_axis                s_axis,

    /*
     * GMII output
     */
    output logic [DATA_WIDTH-1:0] gmii_txd,
    output logic                  gmii_tx_en,
    output logic                  gmii_tx_er,

    /*
     * Status (Chili.CHIPS): a pulse for each frame whole on the GMII pins
     */
    output logic                  tx_frame_done,

    /*
     * Control
     */
    input  logic                  mii_select,

    /*
     * Configuration
     */
    input  logic [7:0]            cfg_ifg,
    input  logic                  cfg_tx_enable
);

  // Chili.CHIPS: the body below keeps its original port names, bound here
  // to the interface port. The reset is asynchronous, active low (rst_n);
  // data has none
  logic  clk;
  assign clk   = s_axis.clk;
  logic  rst_n;
  assign rst_n = s_axis.rst_n;

  logic [DATA_WIDTH-1:0] s_axis_tdata;
  assign                 s_axis_tdata  = s_axis.tdata;
  logic                  s_axis_tvalid;
  assign                 s_axis_tvalid = s_axis.tvalid;
  logic                  s_axis_tready;
  assign                 s_axis.tready = s_axis_tready;
  logic                  s_axis_tlast;
  assign                 s_axis_tlast  = s_axis.tlast;
  logic                  s_axis_tuser;
  assign                 s_axis_tuser  = s_axis.tuser;

  localparam int MIN_LEN_WIDTH = $clog2(MIN_FRAME_LENGTH - 4 - 1 + 1);

  // bus width assertions
  if (DATA_WIDTH != 8) begin : g_check_data_width
    $fatal(1, "Error: Interface width must be 8");
  end
  if ($bits(s_axis.tdata) != DATA_WIDTH) begin : g_check_tdata_width
    $fatal(1, "Error: s_axis tdata must be DATA_WIDTH wide (Chili.CHIPS)");
  end

  localparam logic [7:0] ETH_PRE = 8'h55, ETH_SFD = 8'hD5;

  localparam logic [2:0]
    STATE_IDLE = 3'd0,
    STATE_PREAMBLE = 3'd1,
    STATE_PAYLOAD = 3'd2,
    STATE_LAST = 3'd3,
    STATE_PAD = 3'd4,
    STATE_FCS = 3'd5,
    STATE_IFG = 3'd6;

  logic [2:0] state_reg, state_next;

  // datapath control signals
  logic reset_crc;
  logic update_crc;

  logic [7:0] s_tdata_reg, s_tdata_next;

  logic mii_odd_reg, mii_odd_next;
  logic [3:0] mii_msn_reg, mii_msn_next;

  logic frame_reg, frame_next;
  logic frame_error_reg, frame_error_next;
  logic [7:0] frame_ptr_reg, frame_ptr_next;
  logic [MIN_LEN_WIDTH-1:0] frame_min_count_reg, frame_min_count_next;

  logic [7:0] gmii_txd_reg, gmii_txd_next;
  logic gmii_tx_en_reg, gmii_tx_en_next;
  logic gmii_tx_er_reg, gmii_tx_er_next;

  logic s_axis_tready_reg, s_axis_tready_next;

  logic [31:0] crc_state;
  logic [31:0] crc_next;

  assign s_axis_tready = s_axis_tready_reg;

  assign gmii_txd      = gmii_txd_reg;
  assign gmii_tx_er    = gmii_tx_er_reg;

  // Chili.CHIPS: a frame is whole once its last byte (MII: its last nibble)
  // has left gmii_txd: tx_frame_done pulses on that clock, out of reset. A
  // reset ends the frame on the pins at once, also the byte it would put out
  // on that clock (gmii_tx_en low), so a frame is whole on the pins when
  // tx_frame_done counts it. axis_async_fifo counts the others as lost (a TX
  // reset: gmii_phy_if's clock switch). The count must hold from the reset
  // on, before the FIFO's flush reads it, also with a slow or stopped clock.
  // Neither needs a gate of its own: gmii_tx_en_reg resets asynchronously
  // (rst_n), which clears both at once. The cost: the reset reaches the pin
  // flop and the count by untimed paths (its assertion is false-pathed), a
  // few ns apart, so a reset that rises within that difference of the very
  // edge that ends a frame may count one frame wrong at most (a TX reset
  // comes only at a link up or speed change)
  assign gmii_tx_en    = gmii_tx_en_reg;
  assign tx_frame_done = gmii_tx_en_reg & ~gmii_tx_en_next;

  lfsr #(
      .LFSR_WIDTH        (32),
      .LFSR_POLY         (32'h4c11db7),
      .LFSR_CONFIG       ("GALOIS"),
      .LFSR_FEED_FORWARD (0),
      .REVERSE           (1),
      .DATA_WIDTH        (8),
      .STYLE             ("AUTO")
  ) eth_crc_8 (
      .data_in   (s_tdata_reg),
      .state_in  (crc_state),
      .data_out  (  /*LINT:OK*/),
      .state_out (crc_next)
  );

  always_comb begin
    state_next           = STATE_IDLE;

    reset_crc            = 1'b0;
    update_crc           = 1'b0;

    mii_odd_next         = mii_odd_reg;
    mii_msn_next         = mii_msn_reg;

    frame_next           = frame_reg;
    frame_error_next     = frame_error_reg;
    frame_ptr_next       = frame_ptr_reg;
    frame_min_count_next = frame_min_count_reg;

    s_axis_tready_next   = 1'b0;

    s_tdata_next         = s_tdata_reg;

    gmii_txd_next        = {DATA_WIDTH{1'b0}};
    gmii_tx_en_next      = 1'b0;
    gmii_tx_er_next      = 1'b0;

    if (s_axis_tvalid && s_axis_tready) begin
      frame_next = ~s_axis_tlast;
    end

    if (mii_select && mii_odd_reg) begin
      // MII odd cycle - hold state, output MSN
      mii_odd_next    = 1'b0;
      gmii_txd_next   = {4'd0, mii_msn_reg};
      gmii_tx_en_next = gmii_tx_en_reg;
      gmii_tx_er_next = gmii_tx_er_reg;
      state_next      = state_reg;
    end
    else begin
      unique case (state_reg)
        STATE_IDLE: begin
          // idle state - wait for packet
          reset_crc            = 1'b1;

          mii_odd_next         = 1'b0;
          frame_ptr_next       = 1;

          frame_error_next     = 1'b0;
          frame_min_count_next = MIN_LEN_WIDTH'(MIN_FRAME_LENGTH - 4 - 1);

          if (s_axis_tvalid && cfg_tx_enable) begin
            mii_odd_next    = 1'b1;
            gmii_txd_next   = ETH_PRE;
            gmii_tx_en_next = 1'b1;
            state_next      = STATE_PREAMBLE;
          end
          else begin
            state_next = STATE_IDLE;
          end
        end
        STATE_PREAMBLE: begin
          // send preamble
          reset_crc       = 1'b1;

          mii_odd_next    = 1'b1;
          frame_ptr_next  = frame_ptr_reg + 1;

          gmii_txd_next   = ETH_PRE;
          gmii_tx_en_next = 1'b1;

          if (frame_ptr_reg == 6) begin
            s_axis_tready_next = 1'b1;
            s_tdata_next       = s_axis_tdata;
            state_next         = STATE_PREAMBLE;
          end
          else if (frame_ptr_reg == 7) begin
            // end of preamble; start payload
            frame_ptr_next = 0;
            if (s_axis_tready_reg) begin
              s_axis_tready_next = 1'b1;
              s_tdata_next       = s_axis_tdata;
            end
            gmii_txd_next = ETH_SFD;
            state_next    = STATE_PAYLOAD;
          end
          else begin
            state_next = STATE_PREAMBLE;
          end
        end
        STATE_PAYLOAD: begin
          // send payload

          update_crc         = 1'b1;
          s_axis_tready_next = 1'b1;

          mii_odd_next       = 1'b1;

          if (frame_min_count_reg != 0) begin
            frame_min_count_next = frame_min_count_reg - 1;
          end

          gmii_txd_next   = s_tdata_reg;
          gmii_tx_en_next = 1'b1;

          s_tdata_next    = s_axis_tdata;

          if (!s_axis_tvalid || s_axis_tlast) begin
            s_axis_tready_next = frame_next;  // drop frame
            frame_error_next   = ~s_axis_tvalid | s_axis_tuser;

            state_next         = STATE_LAST;
          end
          else begin
            state_next = STATE_PAYLOAD;
          end
        end
        STATE_LAST: begin
          // last payload word

          update_crc         = 1'b1;
          s_axis_tready_next = 1'b0;

          mii_odd_next       = 1'b1;

          gmii_txd_next      = s_tdata_reg;
          gmii_tx_en_next    = 1'b1;

          if (ENABLE_PADDING && frame_min_count_reg != 0) begin
            frame_min_count_next = frame_min_count_reg - 1;
            s_tdata_next         = 8'd0;
            state_next           = STATE_PAD;
          end
          else begin
            frame_ptr_next = 0;
            state_next     = STATE_FCS;
          end
        end
        STATE_PAD: begin
          // send padding
          s_axis_tready_next = frame_next;  // drop frame

          update_crc         = 1'b1;
          mii_odd_next       = 1'b1;

          gmii_txd_next      = 8'd0;
          gmii_tx_en_next    = 1'b1;

          s_tdata_next       = 8'd0;

          if (frame_min_count_reg != 0) begin
            frame_min_count_next = frame_min_count_reg - 1;
            state_next           = STATE_PAD;
          end
          else begin
            frame_ptr_next = 0;
            state_next     = STATE_FCS;
          end
        end
        STATE_FCS: begin
          // send FCS
          s_axis_tready_next = frame_next;  // drop frame

          mii_odd_next       = 1'b1;
          frame_ptr_next     = frame_ptr_reg + 1;

          unique case (frame_ptr_reg)
            8'd0:    gmii_txd_next = ~crc_state[7:0];
            8'd1:    gmii_txd_next = ~crc_state[15:8];
            8'd2:    gmii_txd_next = ~crc_state[23:16];
            8'd3:    gmii_txd_next = ~crc_state[31:24];
            default: ;  // frame_ptr_reg counts 0 to 3 here
          endcase
          gmii_tx_en_next = 1'b1;
          gmii_tx_er_next = frame_error_reg;

          if (frame_ptr_reg < 3) begin
            state_next = STATE_FCS;
          end
          else begin
            frame_ptr_next = 0;
            state_next     = STATE_IFG;
          end
        end
        STATE_IFG: begin
          // send IFG
          s_axis_tready_next = frame_next;  // drop frame

          mii_odd_next       = 1'b1;
          frame_ptr_next     = frame_ptr_reg + 1;

          if (frame_ptr_reg < cfg_ifg - 1 || frame_reg) begin
            state_next = STATE_IFG;
          end
          else begin
            state_next = STATE_IDLE;
          end
        end
        default: state_next = STATE_IDLE;  // not a state: back to idle
      endcase

      if (mii_select) begin
        mii_msn_next       = gmii_txd_next[7:4];
        gmii_txd_next[7:4] = 4'd0;
      end
    end
  end

  always_ff @(negedge rst_n or posedge clk) begin
    if (rst_n == 1'b0) begin
      state_reg           <= STATE_IDLE;

      frame_reg           <= 1'b0;

      s_axis_tready_reg   <= 1'b0;

      gmii_tx_en_reg      <= 1'b0;
      gmii_tx_er_reg      <= 1'b0;

      frame_min_count_reg <= '0;
      frame_ptr_reg       <= '0;
      mii_odd_reg         <= '0;
      mii_msn_reg         <= '0;
      s_tdata_reg         <= '0;
      crc_state           <= 32'hFFFFFFFF;
    end
    else begin
      state_reg           <= state_next;

      frame_reg           <= frame_next;
      frame_ptr_reg       <= frame_ptr_next;
      frame_min_count_reg <= frame_min_count_next;

      mii_odd_reg         <= mii_odd_next;
      mii_msn_reg         <= mii_msn_next;

      s_tdata_reg         <= s_tdata_next;

      s_axis_tready_reg   <= s_axis_tready_next;

      gmii_tx_en_reg      <= gmii_tx_en_next;
      gmii_tx_er_reg      <= gmii_tx_er_next;

      if (reset_crc) begin
        crc_state <= 32'hFFFFFFFF;
      end
      else if (update_crc) begin
        crc_state <= crc_next;
      end
    end
  end

  // no reset: the error flag (cleared in idle) and the data byte
  always_ff @(posedge clk) begin
    frame_error_reg <= frame_error_next;
    gmii_txd_reg    <= gmii_txd_next;
  end

endmodule

