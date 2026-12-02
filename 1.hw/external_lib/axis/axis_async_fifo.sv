// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// Enhanced by Chili.CHIPS with NLnet-sponsored project
// wireguard-fpga (https://github.com/chili-chips/wireguard-fpga).
// The original header follows.

// Copyright (c) 2014-2023 Alex Forencich
//
// SPDX-License-Identifier: MIT

// Language: Verilog 2001 (ports: SystemVerilog axis_if, by Chili.CHIPS; the widths
// come from the interfaces, so the *KEEP_ENABLE defaults are 1, not DATA_WIDTH > 8)

/*
 * AXI4-Stream asynchronous FIFO
 */
module axis_async_fifo #(
    // FIFO depth in words
    // KEEP_WIDTH words per cycle if KEEP_ENABLE set
    // Rounded up to nearest power of 2 cycles
    parameter int          DEPTH                = 4096,
    // Propagate tkeep signal
    // If disabled, tkeep assumed to be 1'b1
    // (Chili.CHIPS: was DATA_WIDTH > 8 by default, which a parameter cannot
    // take from an interface port: set it)
    parameter bit          KEEP_ENABLE          = 1,
    // Chili.CHIPS: store tkeep as a byte count, $clog2(KEEP_WIDTH) bits
    // instead of KEEP_WIDTH (4, not 16; see KEEP_CNT_W). tkeep must be
    // contiguous from byte 0 and not empty (only a last beat partial), as on
    // our Ethernet and DPE streams; SIM_ONLY asserts it
    parameter bit          KEEP_AS_COUNT        = 0,
    // Propagate tlast signal
    parameter bit          LAST_ENABLE          = 1,
    // Propagate tuser signal
    parameter bit          USER_ENABLE          = 1,
    // number of RAM pipeline registers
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
    parameter bit          DROP_WHEN_FULL       = 0
) (
    // Chili.CHIPS: the widths (data, keep, user) and each side's clock and
    // reset are the interfaces' (axis_if)
    axis_if.s_axis s_axis,  // AXI input
    axis_if.m_axis m_axis   // AXI output
);

  // Chili.CHIPS: the body below keeps its original port names, bound here to
  // the interface ports
  localparam int DATA_WIDTH = $bits(s_axis.tdata);
  localparam int KEEP_WIDTH = $bits(s_axis.tkeep);
  localparam int USER_WIDTH = $bits(s_axis.tuser);

  logic  s_clk;
  assign s_clk = s_axis.clk;
  logic  s_rst;
  assign s_rst = s_axis.rst;
  logic  m_clk;
  assign m_clk = m_axis.clk;
  logic  m_rst;
  assign m_rst = m_axis.rst;

  logic [DATA_WIDTH-1:0] s_axis_tdata;
  assign                 s_axis_tdata  = s_axis.tdata;
  logic [KEEP_WIDTH-1:0] s_axis_tkeep;
  assign                 s_axis_tkeep  = s_axis.tkeep;
  logic                  s_axis_tvalid;
  assign                 s_axis_tvalid = s_axis.tvalid;
  logic                  s_axis_tready;
  assign                 s_axis.tready = s_axis_tready;
  logic                  s_axis_tlast;
  assign                 s_axis_tlast  = s_axis.tlast;
  logic [USER_WIDTH-1:0] s_axis_tuser;
  assign                 s_axis_tuser  = s_axis.tuser;

  logic [DATA_WIDTH-1:0] m_axis_tdata;
  logic [KEEP_WIDTH-1:0] m_axis_tkeep;
  logic                  m_axis_tvalid;
  logic                  m_axis_tready;
  assign                 m_axis_tready = m_axis.tready;
  logic                  m_axis_tlast;
  logic [USER_WIDTH-1:0] m_axis_tuser;
  assign                 m_axis.tdata  = m_axis_tdata;
  assign                 m_axis.tkeep  = m_axis_tkeep;
  assign                 m_axis.tvalid = m_axis_tvalid;
  assign                 m_axis.tlast  = m_axis_tlast;
  assign                 m_axis.tuser  = m_axis_tuser;
  assign                 m_axis.tid    = '0;  // no tid

  localparam int ADDR_WIDTH = ((KEEP_ENABLE != 0) & (KEEP_WIDTH > 1)) ? $clog2(
      DEPTH / KEEP_WIDTH
  ) : $clog2(
      DEPTH
  );

  // Chili.CHIPS: the bad-frame value and mask cut to the width of tuser
  localparam logic [USER_WIDTH-1:0] USER_BAD_VALUE = USER_WIDTH'(USER_BAD_FRAME_VALUE);
  localparam logic [USER_WIDTH-1:0] USER_BAD_MASK = USER_WIDTH'(USER_BAD_FRAME_MASK);

  // check configuration
  initial begin
    if (FRAME_FIFO && !LAST_ENABLE) begin
      $error("Error: FRAME_FIFO set requires LAST_ENABLE set (instance %m)");
      $finish;
    end

    if (DROP_OVERSIZE_FRAME && !FRAME_FIFO) begin
      $error("Error: DROP_OVERSIZE_FRAME set requires FRAME_FIFO set (instance %m)");
      $finish;
    end

    if (DROP_BAD_FRAME && !(FRAME_FIFO && DROP_OVERSIZE_FRAME)) begin
      $error("Error: DROP_BAD_FRAME needs FRAME_FIFO and DROP_OVERSIZE_FRAME (instance %m)");
      $finish;
    end

    if (DROP_WHEN_FULL && !(FRAME_FIFO && DROP_OVERSIZE_FRAME)) begin
      $error("Error: DROP_WHEN_FULL needs FRAME_FIFO and DROP_OVERSIZE_FRAME (instance %m)");
      $finish;
    end

    if (DROP_BAD_FRAME && USER_BAD_MASK == '0) begin
      $error("Error: Invalid USER_BAD_FRAME_MASK value (instance %m)");
      $finish;
    end

    if (USER_WIDTH > 32) begin  // Chili.CHIPS: USER_BAD_FRAME_VALUE and _MASK hold 32
      $error("Error: tuser over 32 bits (instance %m)");
      $finish;
    end

  end

  // KEEP_AS_COUNT (Chili.CHIPS): tkeep as a byte count in the FIFO word, and
  // back. A beat carries 1 to KEEP_WIDTH bytes, never 0, so the count needs
  // no extra bit for a full beat: $clog2(KEEP_WIDTH) bits, 0 standing for
  // KEEP_WIDTH. At 16 bytes that is 4 bits, not 5 ($clog2(KEEP_WIDTH + 1)):
  // the bit that keeps a 128-bit word and its sideband within 4 RAMB18 of 36
  // bits (cpu_fifo's axis_fifo; the same here, one meaning per parameter). An
  // improvement over storing tkeep whole, as Alex's IP does
  localparam int KEEP_CNT_W = (KEEP_WIDTH > 1) ? $clog2(KEEP_WIDTH) : 1;
  localparam int KEEP_MEM_W = KEEP_AS_COUNT ? KEEP_CNT_W : KEEP_WIDTH;    // tkeep's bits in a word

  function automatic logic [KEEP_CNT_W-1:0] keep2cnt(logic [KEEP_WIDTH-1:0] keep);
    int cnt;
    cnt = 0;
    for (int i = 0; i < KEEP_WIDTH; i++) begin
      cnt = cnt + int'(keep[i]);
    end
    return KEEP_CNT_W'(cnt);  // a full beat wraps to 0 (KEEP_WIDTH a power of 2)
  endfunction

  function automatic logic [KEEP_WIDTH-1:0] cnt2keep(logic [KEEP_CNT_W-1:0] cnt);
    logic [KEEP_WIDTH-1:0] keep;
    for (int i = 0; i < KEEP_WIDTH; i++) begin
      keep[i] = (cnt == '0) | (KEEP_CNT_W'(i) < cnt);  // 0: a full beat
    end
    return keep;
  endfunction

  localparam int KEEP_OFFSET = DATA_WIDTH;
  localparam int LAST_OFFSET = KEEP_OFFSET + (KEEP_ENABLE ? KEEP_MEM_W : 0);
  localparam int USER_OFFSET = LAST_OFFSET + (LAST_ENABLE ? 1 : 0);
  localparam int WIDTH       = USER_OFFSET + (USER_ENABLE ? USER_WIDTH : 0);

  function automatic [ADDR_WIDTH:0] bin2gray(input logic [ADDR_WIDTH:0] b);
    bin2gray = b ^ (b >> 1);
  endfunction

  function automatic [ADDR_WIDTH:0] gray2bin(input logic [ADDR_WIDTH:0] g);
    integer i;
    for (i = 0; i <= ADDR_WIDTH; i = i + 1) begin
      gray2bin[i] = ^(g >> i);
    end
  endfunction

  logic [ADDR_WIDTH:0] wr_ptr_reg;
  logic [ADDR_WIDTH:0] wr_ptr_commit_reg;
  logic [ADDR_WIDTH:0] wr_ptr_gray_reg;
  logic [ADDR_WIDTH:0] wr_ptr_sync_commit_reg;
  logic [ADDR_WIDTH:0] rd_ptr_reg;
  logic [ADDR_WIDTH:0] rd_ptr_gray_reg;

  // the pointers plus one (Chili.CHIPS: in place of blocking temporaries in the always_ff)
  logic [ADDR_WIDTH:0] wr_ptr_inc;
  assign               wr_ptr_inc = wr_ptr_reg + 1;
  logic [ADDR_WIDTH:0] rd_ptr_inc;
  assign               rd_ptr_inc = rd_ptr_reg + 1;

  // Chili.CHIPS: ASYNC_REG on each synchronizer stage in the receiving domain (as
  // Alex's axis_async_fifo.tcl sets it); wr_ptr_commit_sync_reg samples a bus held
  // stable by the update/ack handshake, and the *_rst_sync1 flops launch in the
  // other domain, so neither is a synchronizer stage
  (* ASYNC_REG = "TRUE", SHREG_EXTRACT = "NO" *)
  logic [  ADDR_WIDTH:0] wr_ptr_gray_sync2_reg;
  (* SHREG_EXTRACT = "NO" *)
  logic [  ADDR_WIDTH:0] wr_ptr_commit_sync_reg;
  (* ASYNC_REG = "TRUE", SHREG_EXTRACT = "NO" *)
  logic [  ADDR_WIDTH:0] rd_ptr_gray_sync1_reg;
  (* ASYNC_REG = "TRUE", SHREG_EXTRACT = "NO" *)
  logic [  ADDR_WIDTH:0] rd_ptr_gray_sync2_reg;

  logic                  wr_ptr_update_valid_reg;
  logic                  wr_ptr_update_reg;
  (* ASYNC_REG = "TRUE", SHREG_EXTRACT = "NO" *)
  logic                  wr_ptr_update_sync1_reg;
  (* ASYNC_REG = "TRUE", SHREG_EXTRACT = "NO" *)
  logic                  wr_ptr_update_sync2_reg;
  (* ASYNC_REG = "TRUE", SHREG_EXTRACT = "NO" *)
  logic                  wr_ptr_update_sync3_reg;
  (* ASYNC_REG = "TRUE", SHREG_EXTRACT = "NO" *)
  logic                  wr_ptr_update_ack_sync1_reg;
  (* ASYNC_REG = "TRUE", SHREG_EXTRACT = "NO" *)
  logic                  wr_ptr_update_ack_sync2_reg;

  (* SHREG_EXTRACT = "NO" *)
  logic                  s_rst_sync1_reg;
  (* ASYNC_REG = "TRUE", SHREG_EXTRACT = "NO" *)
  logic                  s_rst_sync2_reg;
  (* ASYNC_REG = "TRUE", SHREG_EXTRACT = "NO" *)
  logic                  s_rst_sync3_reg;
  (* SHREG_EXTRACT = "NO" *)
  logic                  m_rst_sync1_reg;
  (* ASYNC_REG = "TRUE", SHREG_EXTRACT = "NO" *)
  logic                  m_rst_sync2_reg;
  (* ASYNC_REG = "TRUE", SHREG_EXTRACT = "NO" *)
  logic                  m_rst_sync3_reg;

  (* ramstyle = "no_rw_check" *)
  logic [     WIDTH-1:0] mem                         [ 2**ADDR_WIDTH];

  (* shreg_extract = "no" *)
  logic [     WIDTH-1:0] m_axis_pipe_reg             [RAM_PIPELINE+1];
  logic [RAM_PIPELINE:0] m_axis_tvalid_pipe_reg;

  // full when first TWO MSBs do NOT match, but rest matches
  // (gray code equivalent of first MSB different but rest same)
  logic  full;
  assign full = wr_ptr_gray_reg == (rd_ptr_gray_sync2_reg ^ {2'b11, {ADDR_WIDTH - 1{1'b0}}});
  // empty when pointers match exactly
  logic  empty;
  assign empty = FRAME_FIFO
               ? (rd_ptr_reg == wr_ptr_commit_sync_reg)
               : (rd_ptr_gray_reg == wr_ptr_gray_sync2_reg);
  // overflow within packet
  logic  full_wr;
  assign full_wr = wr_ptr_reg == (wr_ptr_commit_reg ^ {1'b1, {ADDR_WIDTH{1'b0}}});

  // control signals

  logic s_frame_reg;
  logic m_frame_reg;

  logic drop_frame_reg;
  logic send_frame_reg;

  logic m_drop_frame_reg;
  logic m_terminate_frame_reg;

  // ready by the FIFO's fill, before the reset
  logic s_axis_ready_fifo;
  assign s_axis_ready_fifo = FRAME_FIFO
                         ? (~full | (full_wr & (DROP_OVERSIZE_FRAME != 0)) | (DROP_WHEN_FULL != 0))
                         : ~full;
  assign s_axis_tready = s_axis_ready_fifo & ~s_rst_sync3_reg;

  logic [WIDTH-1:0] s_axis_word;

  generate
    assign s_axis_word[DATA_WIDTH-1:0] = s_axis_tdata;
    if (KEEP_ENABLE) begin : g_keep
      if (KEEP_AS_COUNT) begin : g_count
        assign s_axis_word[KEEP_OFFSET+:KEEP_CNT_W] = keep2cnt(s_axis_tkeep);
      end
      else begin : g_mask
        assign s_axis_word[KEEP_OFFSET+:KEEP_WIDTH] = s_axis_tkeep;
      end
    end
    if (LAST_ENABLE) begin : g_last
      assign s_axis_word[LAST_OFFSET] = s_axis_tlast;
    end
    if (USER_ENABLE) begin : g_user
      assign s_axis_word[USER_OFFSET+:USER_WIDTH] = s_axis_tuser;
    end
  endgenerate

  logic [WIDTH-1:0] m_axis_word;
  assign            m_axis_word = m_axis_pipe_reg[RAM_PIPELINE+1-1];

  logic  m_axis_tready_pipe;
  logic  m_axis_tvalid_pipe;
  assign m_axis_tvalid_pipe = m_axis_tvalid_pipe_reg[RAM_PIPELINE+1-1];

  logic [DATA_WIDTH-1:0] m_axis_tdata_pipe;
  assign                 m_axis_tdata_pipe = m_axis_word[DATA_WIDTH-1:0];
  logic [KEEP_WIDTH-1:0] m_axis_tkeep_pipe;
  generate
    if (!KEEP_ENABLE) begin : g_rd_keep_none
      assign m_axis_tkeep_pipe = {KEEP_WIDTH{1'b1}};
    end
    else if (KEEP_AS_COUNT) begin : g_rd_keep_count
      assign m_axis_tkeep_pipe = cnt2keep(m_axis_word[KEEP_OFFSET+:KEEP_CNT_W]);
    end
    else begin : g_rd_keep_mask
      assign m_axis_tkeep_pipe = m_axis_word[KEEP_OFFSET+:KEEP_WIDTH];
    end
  endgenerate
  logic m_axis_tlast_pipe;
  assign m_axis_tlast_pipe = LAST_ENABLE ? m_axis_word[LAST_OFFSET] | m_terminate_frame_reg : 1'b1;
  logic [USER_WIDTH-1:0] m_axis_tuser_fifo;  // tuser from the FIFO, or the bad-frame value
  assign m_axis_tuser_fifo = m_terminate_frame_reg
                           ? USER_BAD_VALUE
                           : m_axis_word[USER_OFFSET +: USER_WIDTH];

  logic [USER_WIDTH-1:0] m_axis_tuser_pipe;
  assign                 m_axis_tuser_pipe = USER_ENABLE ? m_axis_tuser_fifo : {USER_WIDTH{1'b0}};

  // reset synchronization
  always_ff @(posedge m_clk or posedge m_rst) begin
    if (m_rst) begin
      s_rst_sync1_reg <= 1'b1;
    end
    else begin
      s_rst_sync1_reg <= 1'b0;
    end
  end

  always_ff @(posedge s_clk or posedge s_rst) begin
    if (s_rst) begin
      s_rst_sync2_reg <= 1'b1;
      s_rst_sync3_reg <= 1'b1;
    end
    else begin
      s_rst_sync2_reg <= s_rst_sync1_reg;
      s_rst_sync3_reg <= s_rst_sync2_reg;
    end
  end

  always_ff @(posedge s_clk or posedge s_rst) begin
    if (s_rst) begin
      m_rst_sync1_reg <= 1'b1;
    end
    else begin
      m_rst_sync1_reg <= 1'b0;
    end
  end

  always_ff @(posedge m_clk or posedge m_rst) begin
    if (m_rst) begin
      m_rst_sync2_reg <= 1'b1;
      m_rst_sync3_reg <= 1'b1;
    end
    else begin
      m_rst_sync2_reg <= m_rst_sync1_reg;
      m_rst_sync3_reg <= m_rst_sync2_reg;
    end
  end

  // the tuser of a beat marks a bad frame
  logic s_axis_tuser_bad;
  assign s_axis_tuser_bad =
      (DROP_BAD_FRAME != 0) & |(USER_BAD_MASK & ~(s_axis_tuser ^ USER_BAD_VALUE));

  // Write logic
  always_ff @(posedge s_clk) begin
    if (FRAME_FIFO && wr_ptr_update_valid_reg) begin
      // have updated pointer to sync
      if (wr_ptr_update_reg == wr_ptr_update_ack_sync2_reg) begin
        // no sync in progress; sync update
        wr_ptr_update_valid_reg <= 1'b0;
        wr_ptr_sync_commit_reg  <= wr_ptr_commit_reg;
        wr_ptr_update_reg       <= ~wr_ptr_update_ack_sync2_reg;
      end
    end

    if (s_axis_tready && s_axis_tvalid && LAST_ENABLE) begin
      // track input frame status
      s_frame_reg <= ~s_axis_tlast;
    end

    if (s_rst_sync3_reg && LAST_ENABLE) begin
      // if sink side is reset during transfer, drop partial frame
      if (s_frame_reg && !(s_axis_tready && s_axis_tvalid && s_axis_tlast)) begin
        drop_frame_reg <= 1'b1;
      end
      if (s_axis_tready && s_axis_tvalid && !s_axis_tlast) begin
        drop_frame_reg <= 1'b1;
      end
    end

    if (FRAME_FIFO) begin
      // frame FIFO mode
      if (s_axis_tready && s_axis_tvalid) begin
        // transfer in
        if ((full && DROP_WHEN_FULL) || (full_wr && DROP_OVERSIZE_FRAME) || drop_frame_reg) begin
          // full, packet overflow, or currently dropping frame
          // drop frame
          drop_frame_reg <= 1'b1;
          if (s_axis_tlast) begin
            // end of frame, reset write pointer
            wr_ptr_reg      <= wr_ptr_commit_reg;
            wr_ptr_gray_reg <= bin2gray(wr_ptr_commit_reg);
            drop_frame_reg  <= 1'b0;
          end
        end
        else begin
          mem[wr_ptr_reg[ADDR_WIDTH-1:0]] <= s_axis_word;
          wr_ptr_reg                      <= wr_ptr_inc;
          wr_ptr_gray_reg                 <= bin2gray(wr_ptr_inc);
          if (s_axis_tlast || (!DROP_OVERSIZE_FRAME && (full_wr || send_frame_reg))) begin
            // end of frame or send frame
            send_frame_reg <= ~s_axis_tlast;
            if (s_axis_tlast && s_axis_tuser_bad) begin
              // bad packet, reset write pointer
              wr_ptr_reg      <= wr_ptr_commit_reg;
              wr_ptr_gray_reg <= bin2gray(wr_ptr_commit_reg);
            end
            else begin
              // good packet or packet overflow, update write pointer
              wr_ptr_reg        <= wr_ptr_inc;
              wr_ptr_commit_reg <= wr_ptr_inc;
              wr_ptr_gray_reg   <= bin2gray(wr_ptr_inc);

              if (wr_ptr_update_reg == wr_ptr_update_ack_sync2_reg) begin
                // no sync in progress; sync update
                wr_ptr_update_valid_reg <= 1'b0;
                wr_ptr_sync_commit_reg  <= wr_ptr_inc;
                wr_ptr_update_reg       <= ~wr_ptr_update_ack_sync2_reg;
              end
              else begin
                // sync in progress; flag it for later
                wr_ptr_update_valid_reg <= 1'b1;
              end
            end
          end
        end
      end
      else if (s_axis_tvalid && full_wr && FRAME_FIFO && !DROP_OVERSIZE_FRAME) begin
        // data valid with packet overflow
        // update write pointer
        send_frame_reg    <= 1'b1;
        wr_ptr_reg        <= wr_ptr_reg;
        wr_ptr_commit_reg <= wr_ptr_reg;
        wr_ptr_gray_reg   <= bin2gray(wr_ptr_reg);

        if (wr_ptr_update_reg == wr_ptr_update_ack_sync2_reg) begin
          // no sync in progress; sync update
          wr_ptr_update_valid_reg <= 1'b0;
          wr_ptr_sync_commit_reg  <= wr_ptr_reg;
          wr_ptr_update_reg       <= ~wr_ptr_update_ack_sync2_reg;
        end
        else begin
          // sync in progress; flag it for later
          wr_ptr_update_valid_reg <= 1'b1;
        end
      end
    end
    else begin
      // normal FIFO mode
      if (s_axis_tready && s_axis_tvalid) begin
        if (drop_frame_reg && LAST_ENABLE) begin
          // dropping a frame the sink side reset cut: to its end (also in
          // normal mode, unlike upstream, so no half frame reaches the sink)
          if (s_axis_tlast) begin
            drop_frame_reg <= 1'b0;
          end
        end
        else begin
          // transfer in
          mem[wr_ptr_reg[ADDR_WIDTH-1:0]] <= s_axis_word;
          wr_ptr_reg                      <= wr_ptr_inc;
          wr_ptr_commit_reg               <= wr_ptr_inc;
          wr_ptr_gray_reg                 <= bin2gray(wr_ptr_inc);
        end
      end
    end

    if (s_rst_sync3_reg) begin
      wr_ptr_reg              <= {ADDR_WIDTH + 1{1'b0}};
      wr_ptr_commit_reg       <= {ADDR_WIDTH + 1{1'b0}};
      wr_ptr_gray_reg         <= {ADDR_WIDTH + 1{1'b0}};
      wr_ptr_sync_commit_reg  <= {ADDR_WIDTH + 1{1'b0}};

      wr_ptr_update_valid_reg <= 1'b0;
      wr_ptr_update_reg       <= 1'b0;
    end

    if (s_rst) begin
      wr_ptr_reg              <= {ADDR_WIDTH + 1{1'b0}};
      wr_ptr_commit_reg       <= {ADDR_WIDTH + 1{1'b0}};
      wr_ptr_gray_reg         <= {ADDR_WIDTH + 1{1'b0}};
      wr_ptr_sync_commit_reg  <= {ADDR_WIDTH + 1{1'b0}};

      wr_ptr_update_valid_reg <= 1'b0;
      wr_ptr_update_reg       <= 1'b0;

      s_frame_reg             <= 1'b0;

      drop_frame_reg          <= 1'b0;
      send_frame_reg          <= 1'b0;
    end
  end

  // pointer synchronization
  always_ff @(posedge s_clk) begin
    rd_ptr_gray_sync1_reg       <= rd_ptr_gray_reg;
    rd_ptr_gray_sync2_reg       <= rd_ptr_gray_sync1_reg;
    wr_ptr_update_ack_sync1_reg <= wr_ptr_update_sync3_reg;
    wr_ptr_update_ack_sync2_reg <= wr_ptr_update_ack_sync1_reg;

    if (s_rst) begin
      rd_ptr_gray_sync1_reg       <= {ADDR_WIDTH + 1{1'b0}};
      rd_ptr_gray_sync2_reg       <= {ADDR_WIDTH + 1{1'b0}};
      wr_ptr_update_ack_sync1_reg <= 1'b0;
      wr_ptr_update_ack_sync2_reg <= 1'b0;
    end
  end

  // Chili.CHIPS: a frame FIFO reads the committed pointer, never the gray one, so
  // only a plain FIFO synchronizes it (ASYNC_REG would keep the dead flops)
  generate
    if (FRAME_FIFO) begin : g_wr_gray_none
      assign wr_ptr_gray_sync2_reg = {ADDR_WIDTH + 1{1'b0}};
    end
    else begin : g_wr_gray_sync
      (* ASYNC_REG = "TRUE", SHREG_EXTRACT = "NO" *)
      logic [ADDR_WIDTH:0] wr_ptr_gray_sync1_reg;

      always_ff @(posedge m_clk) begin
        if (m_rst) begin
          wr_ptr_gray_sync1_reg <= {ADDR_WIDTH + 1{1'b0}};
          wr_ptr_gray_sync2_reg <= {ADDR_WIDTH + 1{1'b0}};
        end
        else begin
          wr_ptr_gray_sync1_reg <= wr_ptr_gray_reg;
          wr_ptr_gray_sync2_reg <= wr_ptr_gray_sync1_reg;
        end
      end
    end
  endgenerate

  always_ff @(posedge m_clk) begin
    if (FRAME_FIFO && wr_ptr_update_sync2_reg ^ wr_ptr_update_sync3_reg) begin
      wr_ptr_commit_sync_reg <= wr_ptr_sync_commit_reg;
    end
    wr_ptr_update_sync1_reg <= wr_ptr_update_reg;
    wr_ptr_update_sync2_reg <= wr_ptr_update_sync1_reg;
    wr_ptr_update_sync3_reg <= wr_ptr_update_sync2_reg;

    if (m_rst) begin
      wr_ptr_commit_sync_reg  <= {ADDR_WIDTH + 1{1'b0}};
      wr_ptr_update_sync1_reg <= 1'b0;
      wr_ptr_update_sync2_reg <= 1'b0;
      wr_ptr_update_sync3_reg <= 1'b0;
    end
  end

  // Read logic
  // the output side takes a beat: the pipeline's last stage is free
  logic  m_out_ready;
  assign m_out_ready = m_axis_tready_pipe | ~m_axis_tvalid_pipe;

  always_ff @(posedge m_clk) begin
    if (m_axis_tready_pipe) begin
      // output ready; invalidate stage
      m_axis_tvalid_pipe_reg[RAM_PIPELINE+1-1] <= 1'b0;
      m_terminate_frame_reg                    <= 1'b0;
    end

    for (int j = RAM_PIPELINE + 1 - 1; j > 0; j = j - 1) begin
      if (m_axis_tready_pipe || |((~m_axis_tvalid_pipe_reg) >> j)) begin
        // output ready or bubble in pipeline; transfer down pipeline
        m_axis_tvalid_pipe_reg[j]   <= m_axis_tvalid_pipe_reg[j-1];
        m_axis_pipe_reg[j]          <= m_axis_pipe_reg[j-1];
        m_axis_tvalid_pipe_reg[j-1] <= 1'b0;
      end
    end

    if (m_axis_tready_pipe || |(~m_axis_tvalid_pipe_reg)) begin
      // output ready or bubble in pipeline; read new data from FIFO
      m_axis_tvalid_pipe_reg[0] <= 1'b0;
      if (!empty && !m_rst_sync3_reg && !m_drop_frame_reg) begin
        // not empty: read a word, increment pointer (a stage loads
        // only a word that is there, so its tlast and tuser are never X)
        m_axis_pipe_reg[0]        <= mem[rd_ptr_reg[ADDR_WIDTH-1:0]];
        m_axis_tvalid_pipe_reg[0] <= 1'b1;
        rd_ptr_reg                <= rd_ptr_inc;
        rd_ptr_gray_reg           <= rd_ptr_inc ^ (rd_ptr_inc >> 1);
      end
    end

    if (m_axis_tvalid_pipe && LAST_ENABLE) begin
      // track output frame status
      if (m_axis_tlast_pipe && m_axis_tready_pipe) begin
        m_frame_reg <= 1'b0;
      end
      else begin
        m_frame_reg <= 1'b1;
      end
    end

    if (m_drop_frame_reg && m_out_ready && LAST_ENABLE) begin
      // terminate frame
      // (only for frame transfers interrupted by source reset)
      m_axis_tvalid_pipe_reg[RAM_PIPELINE+1-1] <= 1'b1;
      m_terminate_frame_reg                    <= 1'b1;
      m_drop_frame_reg                         <= 1'b0;
    end

    if (m_rst_sync3_reg && LAST_ENABLE) begin
      // if source side is reset during transfer, drop partial frame

      // empty output pipeline, except for last stage
      if (RAM_PIPELINE > 0) begin
        m_axis_tvalid_pipe_reg[RAM_PIPELINE+1-2:0] <= 0;
      end

      if (m_frame_reg && (!m_axis_tvalid_pipe || (m_axis_tvalid_pipe && !m_axis_tlast_pipe)) &&
                !(m_drop_frame_reg || m_terminate_frame_reg)) begin
        // terminate frame
        m_drop_frame_reg <= 1'b1;
      end
    end

    if (m_rst_sync3_reg) begin
      rd_ptr_reg      <= {ADDR_WIDTH + 1{1'b0}};
      rd_ptr_gray_reg <= {ADDR_WIDTH + 1{1'b0}};
    end

    if (m_rst) begin
      rd_ptr_reg             <= {ADDR_WIDTH + 1{1'b0}};
      rd_ptr_gray_reg        <= {ADDR_WIDTH + 1{1'b0}};
      m_axis_tvalid_pipe_reg <= 0;
      m_axis_pipe_reg        <= '{default: '0};  // no X out, also before the first word
      m_frame_reg            <= 1'b0;
      m_drop_frame_reg       <= 1'b0;
      m_terminate_frame_reg  <= 1'b0;
    end
  end

  assign m_axis_tready_pipe = m_axis_tready;
  assign m_axis_tvalid      = m_axis_tvalid_pipe;
  assign m_axis_tdata       = m_axis_tdata_pipe;
  assign m_axis_tkeep       = m_axis_tkeep_pipe;
  assign m_axis_tlast       = m_axis_tlast_pipe;
  assign m_axis_tuser       = m_axis_tuser_pipe;

`ifdef SIM_ONLY
  // KEEP_AS_COUNT keeps only a byte count: tkeep must be contiguous from byte
  // 0, and not empty (a count of 0 reads back as a full beat)
  // verilog_format: off
  a_keep_contiguous :
  assert property (@(posedge s_clk) disable iff (s_rst)
      ((KEEP_AS_COUNT != 0) & (KEEP_ENABLE != 0) & s_axis_tvalid & s_axis_tready)
      |-> (((s_axis_tkeep & (s_axis_tkeep + 1'b1)) == '0) & (s_axis_tkeep != '0)))
  else begin $error("tkeep %b empty or not contiguous from byte 0 (%m)", s_axis_tkeep); end
  // verilog_format: on
`endif

endmodule

