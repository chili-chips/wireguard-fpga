// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// Enhanced by Chili.CHIPS with NLnet-sponsored project
// wireguard-fpga (https://github.com/chili-chips/wireguard-fpga).
// The original header follows.

// Copyright (c) 2014-2023 Alex Forencich
//
// SPDX-License-Identifier: MIT

// Language: Verilog 2001 (ports: SystemVerilog axis_if, by Chili.CHIPS)
// Chili.CHIPS: trimmed to what the Ethernet FIFOs use: a byte stream on one
// side, a wide stream with tkeep on the other, tuser always passed. Removed:
// the same-width bypass and the S_KEEP_ENABLE, M_KEEP_ENABLE and USER_ENABLE
// parameters (the widths of the two sides select what they did). The
// configuration checks are elaboration-time ($fatal in generate blocks), not
// initial blocks

/*
 * AXI4-Stream bus width adapter
 */
module axis_adapter (
    // Chili.CHIPS: the widths (data, keep, user) are the interfaces' (axis_if).
    // One side is a byte a beat (8-bit tdata; its tkeep is not read on input,
    // all ones on output), the other 8 bits a tkeep bit: upsize when m_axis is
    // the wide one, downsize when s_axis is
    axis_if.s_axis s_axis,  // AXI input
    axis_if.m_axis m_axis   // AXI output, in the clock of s_axis
);

  // Chili.CHIPS: the widths are the interfaces'; the body below keeps its
  // original port names, bound here to the interface ports
  localparam int S_DATA_WIDTH = $bits(s_axis.tdata);
  localparam int S_KEEP_WIDTH = $bits(s_axis.tkeep);
  localparam int M_DATA_WIDTH = $bits(m_axis.tdata);
  localparam int M_KEEP_WIDTH = $bits(m_axis.tkeep);
  localparam int USER_WIDTH   = $bits(s_axis.tuser);

  // Chili.CHIPS: the reset is asynchronous, active low (rst_n); tdata has none
  logic  clk;
  assign clk   = s_axis.clk;
  logic  rst_n;
  assign rst_n = s_axis.rst_n;

  logic [S_DATA_WIDTH-1:0] s_axis_tdata;
  assign                   s_axis_tdata  = s_axis.tdata;
  logic                    s_axis_tvalid;
  assign                   s_axis_tvalid = s_axis.tvalid;
  logic                    s_axis_tready;
  assign                   s_axis.tready = s_axis_tready;
  logic                    s_axis_tlast;
  assign                   s_axis_tlast  = s_axis.tlast;
  logic [USER_WIDTH-1:0]   s_axis_tuser;
  assign                   s_axis_tuser  = s_axis.tuser;

  logic [M_DATA_WIDTH-1:0] m_axis_tdata;
  logic [M_KEEP_WIDTH-1:0] m_axis_tkeep;
  logic                    m_axis_tvalid;
  logic                    m_axis_tready;
  assign                   m_axis_tready = m_axis.tready;
  logic                    m_axis_tlast;
  logic [USER_WIDTH-1:0]   m_axis_tuser;
  assign                   m_axis.tdata  = m_axis_tdata;
  assign                   m_axis.tkeep  = m_axis_tkeep;
  assign                   m_axis.tvalid = m_axis_tvalid;
  assign                   m_axis.tlast  = m_axis_tlast;
  assign                   m_axis.tuser  = m_axis_tuser;
  assign                   m_axis.tid    = '0;  // no tid

  // the byte side and the wide side, and which is which
  localparam bit UPSIZE     = M_DATA_WIDTH > S_DATA_WIDTH;
  localparam int BYTE_WIDTH = UPSIZE ? S_DATA_WIDTH : M_DATA_WIDTH;
  localparam int WIDE_WIDTH = UPSIZE ? M_DATA_WIDTH : S_DATA_WIDTH;
  localparam int WIDE_LANES = UPSIZE ? M_KEEP_WIDTH : S_KEEP_WIDTH;

  // bus width assertions
  if (BYTE_WIDTH != 8) begin : g_check_byte_side
    $fatal(1, "Error: one side must be 8 bits, the other wider (instance %m)");
  end

  if ((WIDE_LANES < 2) || (WIDE_WIDTH != 8 * WIDE_LANES)) begin : g_check_wide_side
    $fatal(1, "Error: the wide side must be 2 bytes or more, a tkeep bit each (instance %m)");
  end

  generate

    if (UPSIZE) begin : g_upsize
      // output is wider; upsize, a byte to a segment

      // required number of segments in wider bus
      localparam int SEG_COUNT      = M_KEEP_WIDTH;
      // data width per segment
      localparam int SEG_DATA_WIDTH = S_DATA_WIDTH;

      logic [$clog2(SEG_COUNT)-1:0] seg_reg;

      logic [     S_DATA_WIDTH-1:0] s_axis_tdata_reg;
      logic                         s_axis_tvalid_reg;
      logic                         s_axis_tlast_reg;
      logic [       USER_WIDTH-1:0] s_axis_tuser_reg;

      logic [     M_DATA_WIDTH-1:0] m_axis_tdata_reg;
      logic [     M_KEEP_WIDTH-1:0] m_axis_tkeep_reg;
      logic                         m_axis_tvalid_reg;
      logic                         m_axis_tlast_reg;
      logic [       USER_WIDTH-1:0] m_axis_tuser_reg;

      // s_axis's tkeep is not read: each beat is a byte, so each segment
      // sets its tkeep bit
      assign s_axis_tready = ~s_axis_tvalid_reg;

      assign m_axis_tdata  = m_axis_tdata_reg;
      assign m_axis_tkeep  = m_axis_tkeep_reg;
      assign m_axis_tvalid = m_axis_tvalid_reg;
      assign m_axis_tlast  = m_axis_tlast_reg;
      assign m_axis_tuser  = m_axis_tuser_reg;

      always_ff @(negedge rst_n or posedge clk) begin
        if (rst_n == 1'b0) begin
          seg_reg           <= 0;
          s_axis_tvalid_reg <= 1'b0;
          m_axis_tvalid_reg <= 1'b0;
          m_axis_tkeep_reg  <= '0;
          m_axis_tlast_reg  <= '0;
          m_axis_tuser_reg  <= '0;
          s_axis_tlast_reg  <= '0;
          s_axis_tuser_reg  <= '0;
        end
        else begin
          m_axis_tvalid_reg <= m_axis_tvalid_reg & ~m_axis_tready;

          if (!m_axis_tvalid_reg || m_axis_tready) begin
            // output register empty

            if (seg_reg == 0) begin
              m_axis_tkeep_reg <= M_KEEP_WIDTH'(1'b1);
            end
            else begin
              m_axis_tkeep_reg[seg_reg] <= 1'b1;
            end
            m_axis_tlast_reg <= s_axis_tvalid_reg ? s_axis_tlast_reg : s_axis_tlast;
            m_axis_tuser_reg <= s_axis_tvalid_reg ? s_axis_tuser_reg : s_axis_tuser;

            if (s_axis_tvalid_reg) begin
              // consume data from buffer
              s_axis_tvalid_reg <= 1'b0;

              if (s_axis_tlast_reg || seg_reg == ($clog2(SEG_COUNT))'(SEG_COUNT - 1)) begin
                seg_reg           <= 0;
                m_axis_tvalid_reg <= 1'b1;
              end
              else begin
                seg_reg <= seg_reg + 1;
              end
            end
            else if (s_axis_tvalid) begin
              // data direct from input
              if (s_axis_tlast || seg_reg == ($clog2(SEG_COUNT))'(SEG_COUNT - 1)) begin
                seg_reg           <= 0;
                m_axis_tvalid_reg <= 1'b1;
              end
              else begin
                seg_reg <= seg_reg + 1;
              end
            end
          end
          else if (s_axis_tvalid && s_axis_tready) begin
            // store input data in skid buffer
            s_axis_tvalid_reg <= 1'b1;
            s_axis_tlast_reg  <= s_axis_tlast;
            s_axis_tuser_reg  <= s_axis_tuser;
          end
        end
      end

      // tdata: no reset
      always_ff @(posedge clk) begin
        if (!m_axis_tvalid_reg || m_axis_tready) begin
          if (seg_reg == 0) begin
            m_axis_tdata_reg[seg_reg*SEG_DATA_WIDTH +: SEG_DATA_WIDTH] <=
                s_axis_tvalid_reg ? s_axis_tdata_reg : s_axis_tdata;
          end
          else begin
            m_axis_tdata_reg[seg_reg*SEG_DATA_WIDTH+:SEG_DATA_WIDTH] <= s_axis_tdata;
          end
        end
        else if (s_axis_tvalid && s_axis_tready) begin
          s_axis_tdata_reg <= s_axis_tdata;
        end
      end

    end
    else begin : g_downsize
      // output is narrower; downsize, a segment to a byte

      // data width per segment
      localparam int SEG_DATA_WIDTH = M_DATA_WIDTH;

      logic [S_KEEP_WIDTH-1:0] s_axis_tkeep;
      assign                   s_axis_tkeep = s_axis.tkeep;

      logic [S_DATA_WIDTH-1:0] s_axis_tdata_reg;
      logic [S_KEEP_WIDTH-1:0] s_axis_tkeep_reg;
      logic                    s_axis_tvalid_reg;
      logic                    s_axis_tlast_reg;
      logic [  USER_WIDTH-1:0] s_axis_tuser_reg;

      logic [M_DATA_WIDTH-1:0] m_axis_tdata_reg;
      logic                    m_axis_tvalid_reg;
      logic                    m_axis_tlast_reg;
      logic [  USER_WIDTH-1:0] m_axis_tuser_reg;

      assign s_axis_tready = ~s_axis_tvalid_reg;

      assign m_axis_tdata  = m_axis_tdata_reg;
      assign m_axis_tkeep  = '1;  // a byte a beat
      assign m_axis_tvalid = m_axis_tvalid_reg;
      assign m_axis_tlast  = m_axis_tlast_reg;
      assign m_axis_tuser  = m_axis_tuser_reg;

      always_ff @(negedge rst_n or posedge clk) begin
        if (rst_n == 1'b0) begin
          s_axis_tvalid_reg <= 1'b0;
          m_axis_tvalid_reg <= 1'b0;
          m_axis_tlast_reg  <= '0;
          m_axis_tuser_reg  <= '0;
          s_axis_tkeep_reg  <= '0;
          s_axis_tlast_reg  <= '0;
          s_axis_tuser_reg  <= '0;
        end
        else begin
          m_axis_tvalid_reg <= m_axis_tvalid_reg & ~m_axis_tready;

          if (!m_axis_tvalid_reg || m_axis_tready) begin
            // output register empty

            m_axis_tlast_reg <= 1'b0;
            m_axis_tuser_reg <= s_axis_tvalid_reg ? s_axis_tuser_reg : s_axis_tuser;

            if (s_axis_tvalid_reg) begin
              // buffer has data; shift out from buffer
              s_axis_tkeep_reg  <= s_axis_tkeep_reg >> 1;

              m_axis_tvalid_reg <= 1'b1;

              if ((s_axis_tkeep_reg >> 1) == 0) begin
                s_axis_tvalid_reg <= 1'b0;
                m_axis_tlast_reg  <= s_axis_tlast_reg;
              end
            end
            else if (s_axis_tvalid && s_axis_tready) begin
              // buffer is empty; store from input
              s_axis_tkeep_reg  <= s_axis_tkeep >> 1;
              s_axis_tlast_reg  <= s_axis_tlast;
              s_axis_tuser_reg  <= s_axis_tuser;

              m_axis_tvalid_reg <= 1'b1;

              if ((s_axis_tkeep >> 1) == 0) begin
                s_axis_tvalid_reg <= 1'b0;
                m_axis_tlast_reg  <= s_axis_tlast;
              end
              else begin
                s_axis_tvalid_reg <= 1'b1;
              end
            end
          end
          else if (s_axis_tvalid && s_axis_tready) begin
            // store input data
            s_axis_tkeep_reg  <= s_axis_tkeep;
            s_axis_tvalid_reg <= 1'b1;
            s_axis_tlast_reg  <= s_axis_tlast;
            s_axis_tuser_reg  <= s_axis_tuser;
          end
        end
      end

      // tdata: no reset
      always_ff @(posedge clk) begin
        if (!m_axis_tvalid_reg || m_axis_tready) begin
          // the lowest output segment of the input word
          m_axis_tdata_reg <= M_DATA_WIDTH'(s_axis_tvalid_reg ? s_axis_tdata_reg : s_axis_tdata);

          if (s_axis_tvalid_reg) begin
            s_axis_tdata_reg <= s_axis_tdata_reg >> SEG_DATA_WIDTH;
          end
          else if (s_axis_tvalid && s_axis_tready) begin
            s_axis_tdata_reg <= s_axis_tdata >> SEG_DATA_WIDTH;
          end
        end
        else if (s_axis_tvalid && s_axis_tready) begin
          s_axis_tdata_reg <= s_axis_tdata;
        end
      end

    end

  endgenerate

endmodule
