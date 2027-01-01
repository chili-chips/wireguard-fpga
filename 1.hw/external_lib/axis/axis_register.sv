// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// Enhanced by Chili.CHIPS with NLnet-sponsored project
// wireguard-fpga (https://github.com/chili-chips/wireguard-fpga).
// The original header follows.

// Copyright (c) 2014-2018 Alex Forencich
//
// SPDX-License-Identifier: MIT

// Language: Verilog 2001 (ports: SystemVerilog axis_if, by Chili.CHIPS)

/*
 * AXI4-Stream register
 */
module axis_register #(
    // Propagate tkeep signal
    parameter bit KEEP_ENABLE = 1,

    // Propagate tlast signal
    parameter bit LAST_ENABLE = 1,

    // Propagate tid signal
    // (Chili.CHIPS: on by default, the DPE carries the peer index in tid)
    parameter bit ID_ENABLE = 1,

    // Propagate tuser signal
    parameter bit USER_ENABLE = 1,

    // Register type
    // 0 to bypass, 1 for simple buffer, 2 for skid buffer
    parameter int REG_TYPE = 2
) (
    axis_if.s_axis s_axis,
    axis_if.m_axis m_axis
);

  // Chili.CHIPS: the widths are the interface's (axis_if); the body below
  // keeps its original port names, bound here to the interface ports
  localparam int DATA_WIDTH = $bits(s_axis.tdata);
  localparam int KEEP_WIDTH = $bits(s_axis.tkeep);
  localparam int ID_WIDTH   = $bits(s_axis.tid);
  localparam int USER_WIDTH = $bits(s_axis.tuser);

  // Chili.CHIPS: the reset is asynchronous, active low (rst_n); tdata has none
  logic  clk;
  assign clk   = s_axis.clk;
  logic  rst_n;
  assign rst_n = s_axis.rst_n;

  logic [DATA_WIDTH-1:0] s_axis_tdata;
  assign                 s_axis_tdata  = s_axis.tdata;
  logic [KEEP_WIDTH-1:0] s_axis_tkeep;
  assign                 s_axis_tkeep  = s_axis.tkeep;
  logic                  s_axis_tvalid;
  assign                 s_axis_tvalid = s_axis.tvalid;
  logic                  s_axis_tready;
  logic                  s_axis_tlast;
  assign                 s_axis_tlast  = s_axis.tlast;
  logic [ID_WIDTH-1:0]   s_axis_tid;
  assign                 s_axis_tid    = s_axis.tid;
  logic [USER_WIDTH-1:0] s_axis_tuser;
  assign                 s_axis_tuser  = s_axis.tuser;
  assign                 s_axis.tready = s_axis_tready;

  logic [DATA_WIDTH-1:0] m_axis_tdata;
  logic [KEEP_WIDTH-1:0] m_axis_tkeep;
  logic                  m_axis_tvalid;
  logic                  m_axis_tready;
  assign                 m_axis_tready = m_axis.tready;
  logic                  m_axis_tlast;
  logic [ ID_WIDTH-1:0]  m_axis_tid;
  logic [USER_WIDTH-1:0] m_axis_tuser;
  assign                 m_axis.tdata  = m_axis_tdata;
  assign                 m_axis.tkeep  = m_axis_tkeep;
  assign                 m_axis.tvalid = m_axis_tvalid;
  assign                 m_axis.tlast  = m_axis_tlast;
  assign                 m_axis.tid    = m_axis_tid;
  assign                 m_axis.tuser  = m_axis_tuser;

  generate

    if (REG_TYPE > 1) begin : g_skid
      // skid buffer, no bubble cycles

      // datapath registers
      logic                  s_axis_tready_reg;

      logic [DATA_WIDTH-1:0] m_axis_tdata_reg;
      logic [KEEP_WIDTH-1:0] m_axis_tkeep_reg;
      logic m_axis_tvalid_reg, m_axis_tvalid_next;
      logic                  m_axis_tlast_reg;
      logic [  ID_WIDTH-1:0] m_axis_tid_reg;
      logic [USER_WIDTH-1:0] m_axis_tuser_reg;

      logic [DATA_WIDTH-1:0] temp_m_axis_tdata_reg;
      logic [KEEP_WIDTH-1:0] temp_m_axis_tkeep_reg;
      logic temp_m_axis_tvalid_reg, temp_m_axis_tvalid_next;
      logic                  temp_m_axis_tlast_reg;
      logic [  ID_WIDTH-1:0] temp_m_axis_tid_reg;
      logic [USER_WIDTH-1:0] temp_m_axis_tuser_reg;

      // datapath control
      logic                  store_axis_input_to_output;
      logic                  store_axis_input_to_temp;
      logic                  store_axis_temp_to_output;

      assign s_axis_tready = s_axis_tready_reg;

      assign m_axis_tdata  = m_axis_tdata_reg;
      assign m_axis_tkeep  = KEEP_ENABLE ? m_axis_tkeep_reg : {KEEP_WIDTH{1'b1}};
      assign m_axis_tvalid = m_axis_tvalid_reg;
      assign m_axis_tlast  = LAST_ENABLE ? m_axis_tlast_reg : 1'b1;
      assign m_axis_tid    = ID_ENABLE   ? m_axis_tid_reg   : {ID_WIDTH{1'b0}};
      assign m_axis_tuser  = USER_ENABLE ? m_axis_tuser_reg : {USER_WIDTH{1'b0}};

      // enable ready input next cycle if output is ready or the temp reg will
      // not be filled on the next cycle (output reg empty or no input)
      logic s_axis_tready_early;
      assign s_axis_tready_early =
          m_axis_tready | (~temp_m_axis_tvalid_reg & (~m_axis_tvalid_reg | ~s_axis_tvalid));

      always_comb begin
        // transfer sink ready state to source
        m_axis_tvalid_next         = m_axis_tvalid_reg;
        temp_m_axis_tvalid_next    = temp_m_axis_tvalid_reg;

        store_axis_input_to_output = 1'b0;
        store_axis_input_to_temp   = 1'b0;
        store_axis_temp_to_output  = 1'b0;

        if (s_axis_tready_reg) begin
          // input is ready
          if (m_axis_tready || !m_axis_tvalid_reg) begin
            // output is ready or currently not valid, transfer data to output
            m_axis_tvalid_next         = s_axis_tvalid;
            store_axis_input_to_output = 1'b1;
          end
          else begin
            // output is not ready, store input in temp
            temp_m_axis_tvalid_next  = s_axis_tvalid;
            store_axis_input_to_temp = 1'b1;
          end
        end
        else if (m_axis_tready) begin
          // input is not ready, but output is ready
          m_axis_tvalid_next        = temp_m_axis_tvalid_reg;
          temp_m_axis_tvalid_next   = 1'b0;
          store_axis_temp_to_output = 1'b1;
        end
      end

      always_ff @(negedge rst_n or posedge clk) begin
        if (rst_n == 1'b0) begin
          s_axis_tready_reg      <= 1'b0;
          m_axis_tvalid_reg      <= 1'b0;
          temp_m_axis_tvalid_reg <= 1'b0;
          m_axis_tid_reg         <= '0;
          m_axis_tkeep_reg       <= '0;
          m_axis_tlast_reg       <= '0;
          m_axis_tuser_reg       <= '0;
          temp_m_axis_tid_reg    <= '0;
          temp_m_axis_tkeep_reg  <= '0;
          temp_m_axis_tlast_reg  <= '0;
          temp_m_axis_tuser_reg  <= '0;
        end
        else begin
          s_axis_tready_reg      <= s_axis_tready_early;
          m_axis_tvalid_reg      <= m_axis_tvalid_next;
          temp_m_axis_tvalid_reg <= temp_m_axis_tvalid_next;

          // datapath
          if (store_axis_input_to_output) begin
            m_axis_tkeep_reg <= s_axis_tkeep;
            m_axis_tlast_reg <= s_axis_tlast;
            m_axis_tid_reg   <= s_axis_tid;
            m_axis_tuser_reg <= s_axis_tuser;
          end
          else if (store_axis_temp_to_output) begin
            m_axis_tkeep_reg <= temp_m_axis_tkeep_reg;
            m_axis_tlast_reg <= temp_m_axis_tlast_reg;
            m_axis_tid_reg   <= temp_m_axis_tid_reg;
            m_axis_tuser_reg <= temp_m_axis_tuser_reg;
          end

          if (store_axis_input_to_temp) begin
            temp_m_axis_tkeep_reg <= s_axis_tkeep;
            temp_m_axis_tlast_reg <= s_axis_tlast;
            temp_m_axis_tid_reg   <= s_axis_tid;
            temp_m_axis_tuser_reg <= s_axis_tuser;
          end
        end
      end

      // tdata: no reset
      always_ff @(posedge clk) begin
        if (store_axis_input_to_output) begin
          m_axis_tdata_reg <= s_axis_tdata;
        end
        else if (store_axis_temp_to_output) begin
          m_axis_tdata_reg <= temp_m_axis_tdata_reg;
        end

        if (store_axis_input_to_temp) begin
          temp_m_axis_tdata_reg <= s_axis_tdata;
        end
      end

    end
    else if (REG_TYPE == 1) begin : g_simple
      // simple register, inserts bubble cycles

      // datapath registers
      logic                  s_axis_tready_reg;

      logic [DATA_WIDTH-1:0] m_axis_tdata_reg;
      logic [KEEP_WIDTH-1:0] m_axis_tkeep_reg;
      logic m_axis_tvalid_reg, m_axis_tvalid_next;
      logic                  m_axis_tlast_reg;
      logic [  ID_WIDTH-1:0] m_axis_tid_reg;
      logic [USER_WIDTH-1:0] m_axis_tuser_reg;

      // datapath control
      logic                  store_axis_input_to_output;

      assign s_axis_tready = s_axis_tready_reg;

      assign m_axis_tdata  = m_axis_tdata_reg;
      assign m_axis_tkeep  = KEEP_ENABLE ? m_axis_tkeep_reg : {KEEP_WIDTH{1'b1}};
      assign m_axis_tvalid = m_axis_tvalid_reg;
      assign m_axis_tlast  = LAST_ENABLE ? m_axis_tlast_reg : 1'b1;
      assign m_axis_tid    = ID_ENABLE   ? m_axis_tid_reg   : {ID_WIDTH{1'b0}};
      assign m_axis_tuser  = USER_ENABLE ? m_axis_tuser_reg : {USER_WIDTH{1'b0}};

      // enable ready input next cycle if output buffer will be empty
      logic  s_axis_tready_early;
      assign s_axis_tready_early = ~m_axis_tvalid_next;

      always_comb begin
        // transfer sink ready state to source
        m_axis_tvalid_next         = m_axis_tvalid_reg;

        store_axis_input_to_output = 1'b0;

        if (s_axis_tready_reg) begin
          m_axis_tvalid_next         = s_axis_tvalid;
          store_axis_input_to_output = 1'b1;
        end
        else if (m_axis_tready) begin
          m_axis_tvalid_next = 1'b0;
        end
      end

      always_ff @(negedge rst_n or posedge clk) begin
        if (rst_n == 1'b0) begin
          s_axis_tready_reg <= 1'b0;
          m_axis_tvalid_reg <= 1'b0;
          m_axis_tid_reg    <= '0;
          m_axis_tkeep_reg  <= '0;
          m_axis_tlast_reg  <= '0;
          m_axis_tuser_reg  <= '0;
        end
        else begin
          s_axis_tready_reg <= s_axis_tready_early;
          m_axis_tvalid_reg <= m_axis_tvalid_next;

          // datapath
          if (store_axis_input_to_output) begin
            m_axis_tkeep_reg <= s_axis_tkeep;
            m_axis_tlast_reg <= s_axis_tlast;
            m_axis_tid_reg   <= s_axis_tid;
            m_axis_tuser_reg <= s_axis_tuser;
          end
        end
      end

      // tdata: no reset
      always_ff @(posedge clk) begin
        if (store_axis_input_to_output) begin
          m_axis_tdata_reg <= s_axis_tdata;
        end
      end

    end
    else begin : g_bypass
      // bypass

      assign m_axis_tdata  = s_axis_tdata;
      assign m_axis_tkeep  = KEEP_ENABLE ? s_axis_tkeep : {KEEP_WIDTH{1'b1}};
      assign m_axis_tvalid = s_axis_tvalid;
      assign m_axis_tlast  = LAST_ENABLE ? s_axis_tlast : 1'b1;
      assign m_axis_tid    = ID_ENABLE   ? s_axis_tid   : {ID_WIDTH{1'b0}};
      assign m_axis_tuser  = USER_ENABLE ? s_axis_tuser : {USER_WIDTH{1'b0}};

      assign s_axis_tready = m_axis_tready;

    end

  endgenerate

endmodule

