// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// Enhanced by Chili.CHIPS with NLnet-sponsored project
// wireguard-fpga (https://github.com/chili-chips/wireguard-fpga).
// The original header follows.

// Copyright (c) 2014-2023 Alex Forencich
//
// SPDX-License-Identifier: MIT

// Language: Verilog 2001 (ports: SystemVerilog axis_if, by Chili.CHIPS)
// Chili.CHIPS: trimmed to what the Ethernet FIFOs use: a frame FIFO that
// drops oversize frames and frames marked bad, tkeep stored as a byte count,
// tlast and a 1-bit tuser (the bad-frame flag), one RAM pipeline register.
// Removed: the plain (non-frame) FIFO mode, the parameters KEEP_ENABLE,
// KEEP_AS_COUNT, LAST_ENABLE, USER_ENABLE, RAM_PIPELINE, FRAME_FIFO,
// USER_BAD_FRAME_VALUE, USER_BAD_FRAME_MASK, DROP_OVERSIZE_FRAME and
// DROP_BAD_FRAME, the send-oversize-frame logic, and the status outputs but
// s_status_overflow (the Ethernet TX drop count). The configuration checks
// are elaboration-time ($fatal in generate blocks), not initial blocks.
// With DROP_WHEN_FULL, s_axis_tready stays high also while the write side
// is in the read side's reset (Alex's FIFO holds it low then): what comes
// in meanwhile is dropped, so the writer never waits on the read clock.
// Added: m_frame_done and s_status_flush, the frames a reset of the read
// side wipes (committed, not yet done), counted

/*
 * AXI4-Stream asynchronous frame FIFO
 */
module axis_async_fifo #(
    // FIFO depth in bytes, KEEP_WIDTH a word: a power of 2 words, 4 or more
    parameter int DEPTH = 4096,

    // Drop incoming frames when full
    // When clear, s_axis_tready goes low when full and in a reset; when set,
    // it stays high: a frame that finds the FIFO full or its write side in a
    // reset (the read side's, too: a stopped read clock holds it) is dropped
    parameter bit DROP_WHEN_FULL = 0,

    // Chili.CHIPS: count the frames a reset of the read side wipes
    // (s_status_flush, from m_frame_done). Clear: s_status_flush stays low,
    // m_frame_done is not read, and the count's flops are not built
    parameter bit COUNT_FLUSH = 0
) (
    // Chili.CHIPS: the widths (data, keep, user) and each side's clock and
    // reset are the interfaces' (axis_if). tdata is 8 bits a tkeep bit, at
    // least 2 bytes, tkeep contiguous from byte 0 and not empty (only a
    // frame's last beat partial; SIM_ONLY asserts it); tuser is 1 bit, set on
    // a frame's last beat to drop the frame, and set on the last beat out of
    // a frame the write side's reset cut short
    axis_if.s_axis s_axis,             // AXI input
    axis_if.m_axis m_axis,             // AXI output
    // Chili.CHIPS: m_axis's clock, a pulse for each frame the reader is done
    // with (sent whole), low in m_axis's reset. A plain reader: its last beat
    // taken; the Ethernet TX: the frame whole on the GMII pins
    input  logic   m_frame_done,
    // Status (s_axis's clock): a pulse for each frame dropped as it came in:
    // full (DROP_WHEN_FULL), oversize, or cut short by a reset
    output logic   s_status_overflow,
    // Chili.CHIPS: a pulse for each frame a reset of the read side wiped:
    // committed and not yet done (m_frame_done), one a clock, a few clocks
    // into that reset (COUNT_FLUSH)
    output logic   s_status_flush
);

  // Chili.CHIPS: the body below keeps its original port names, bound here to
  // the interface ports
  localparam int DATA_WIDTH = $bits(s_axis.tdata);
  localparam int KEEP_WIDTH = $bits(s_axis.tkeep);
  localparam int USER_WIDTH = $bits(s_axis.tuser);

  // Chili.CHIPS: each side's reset is asynchronous, active low (s_rst_n,
  // m_rst_n); the comments below call them s_rst and m_rst. The RAM has none
  logic  s_clk;
  assign s_clk   = s_axis.clk;
  logic  s_rst_n;
  assign s_rst_n = s_axis.rst_n;
  logic  m_clk;
  assign m_clk   = m_axis.clk;
  logic  m_rst_n;
  assign m_rst_n = m_axis.rst_n;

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
  logic                  s_axis_tuser;
  assign                 s_axis_tuser  = s_axis.tuser;

  logic [DATA_WIDTH-1:0] m_axis_tdata;
  logic [KEEP_WIDTH-1:0] m_axis_tkeep;
  logic                  m_axis_tvalid;
  logic                  m_axis_tready;
  assign                 m_axis_tready = m_axis.tready;
  logic                  m_axis_tlast;
  logic                  m_axis_tuser;
  assign                 m_axis.tdata  = m_axis_tdata;
  assign                 m_axis.tkeep  = m_axis_tkeep;
  assign                 m_axis.tvalid = m_axis_tvalid;
  assign                 m_axis.tlast  = m_axis_tlast;
  assign                 m_axis.tuser  = m_axis_tuser;
  assign                 m_axis.tid    = '0;  // no tid

  localparam int ADDR_WIDTH = $clog2(DEPTH / KEEP_WIDTH);

  // check configuration
  if ((KEEP_WIDTH < 2) || (DATA_WIDTH != 8 * KEEP_WIDTH) ||
      (KEEP_WIDTH & (KEEP_WIDTH - 1)) != 0) begin : g_check_data_width
    $fatal(1, "Error: tdata must be 2**n bytes, n > 0, a tkeep bit each (instance %m)");
  end

  localparam int M_DATA_WIDTH = $bits(m_axis.tdata);
  localparam int M_KEEP_WIDTH = $bits(m_axis.tkeep);
  if ((M_DATA_WIDTH != DATA_WIDTH) || (M_KEEP_WIDTH != KEEP_WIDTH)) begin : g_check_same_width
    $fatal(1, "Error: s_axis and m_axis must have the same widths (instance %m)");
  end

  if ((USER_WIDTH != 1) || ($bits(m_axis.tuser) != 1)) begin : g_check_user_width
    $fatal(1, "Error: tuser must be 1 bit, the bad-frame flag (instance %m)");
  end

  if ((DEPTH % KEEP_WIDTH != 0) || (2 ** ADDR_WIDTH != DEPTH / KEEP_WIDTH) ||
      (ADDR_WIDTH < 2)) begin : g_check_depth
    $fatal(1, "Error: DEPTH must be a power of 2 words, 4 or more (instance %m)");
  end

  // Chili.CHIPS: tkeep as a byte count in the FIFO word, and
  // back. A beat carries 1 to KEEP_WIDTH bytes, never 0, so the count needs
  // no extra bit for a full beat: $clog2(KEEP_WIDTH) bits, 0 standing for
  // KEEP_WIDTH. At 16 bytes that is 4 bits, not 5 ($clog2(KEEP_WIDTH + 1)):
  // the bit that keeps a 128-bit word and its sideband within 4 RAMB18 of 36
  // bits (cpu_fifo's axis_fifo; the same here). An improvement over storing
  // tkeep whole, as Alex's IP does
  localparam int KEEP_CNT_W = $clog2(KEEP_WIDTH);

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

  // the FIFO word: tdata, the byte count, tlast, tuser
  localparam int KEEP_OFFSET = DATA_WIDTH;
  localparam int LAST_OFFSET = KEEP_OFFSET + KEEP_CNT_W;
  localparam int USER_OFFSET = LAST_OFFSET + 1;
  localparam int WIDTH       = USER_OFFSET + 1;

  function automatic [ADDR_WIDTH:0] bin2gray(input logic [ADDR_WIDTH:0] b);
    bin2gray = b ^ (b >> 1);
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
  // other domain, so neither is a synchronizer stage. The write pointer crosses
  // only as the committed one (wr_ptr_sync_commit_reg, a whole frame at a time)
  (* SHREG_EXTRACT = "NO" *)
  logic [ADDR_WIDTH:0] wr_ptr_commit_sync_reg;
  (* ASYNC_REG = "TRUE", SHREG_EXTRACT = "NO" *)
  logic [ADDR_WIDTH:0] rd_ptr_gray_sync1_reg;
  (* ASYNC_REG = "TRUE", SHREG_EXTRACT = "NO" *)
  logic [ADDR_WIDTH:0] rd_ptr_gray_sync2_reg;

  logic                wr_ptr_update_valid_reg;
  logic                wr_ptr_update_reg;
  (* ASYNC_REG = "TRUE", SHREG_EXTRACT = "NO" *)
  logic                wr_ptr_update_sync1_reg;
  (* ASYNC_REG = "TRUE", SHREG_EXTRACT = "NO" *)
  logic                wr_ptr_update_sync2_reg;
  (* ASYNC_REG = "TRUE", SHREG_EXTRACT = "NO" *)
  logic                wr_ptr_update_sync3_reg;
  (* ASYNC_REG = "TRUE", SHREG_EXTRACT = "NO" *)
  logic                wr_ptr_update_ack_sync1_reg;
  (* ASYNC_REG = "TRUE", SHREG_EXTRACT = "NO" *)
  logic                wr_ptr_update_ack_sync2_reg;

  (* SHREG_EXTRACT = "NO" *)
  logic                s_rst_sync1_reg;
  (* ASYNC_REG = "TRUE", SHREG_EXTRACT = "NO" *)
  logic                s_rst_sync2_reg;
  (* ASYNC_REG = "TRUE", SHREG_EXTRACT = "NO" *)
  logic                s_rst_sync3_reg;
  (* SHREG_EXTRACT = "NO" *)
  logic                m_rst_sync1_reg;
  (* ASYNC_REG = "TRUE", SHREG_EXTRACT = "NO" *)
  logic                m_rst_sync2_reg;
  (* ASYNC_REG = "TRUE", SHREG_EXTRACT = "NO" *)
  logic                m_rst_sync3_reg;

  (* ramstyle = "no_rw_check" *)
  logic [   WIDTH-1:0] mem                         [2**ADDR_WIDTH];

  // the read pipeline: [0] the RAM output register, [1] the output register
  (* shreg_extract = "no" *)
  logic [   WIDTH-1:0] m_axis_pipe_reg             [            2];
  logic [         1:0] m_axis_tvalid_pipe_reg;

  // full when first TWO MSBs do NOT match, but rest matches
  // (gray code equivalent of first MSB different but rest same)
  logic  full;
  assign full    = wr_ptr_gray_reg == (rd_ptr_gray_sync2_reg ^ {2'b11, {ADDR_WIDTH - 1{1'b0}}});
  // empty when the read pointer reaches the last committed frame
  logic  empty;
  assign empty   = rd_ptr_reg == wr_ptr_commit_sync_reg;
  // overflow within packet
  logic  full_wr;
  assign full_wr = wr_ptr_reg == (wr_ptr_commit_reg ^ {1'b1, {ADDR_WIDTH{1'b0}}});

  // control signals

  logic s_frame_reg;
  logic m_frame_reg;

  logic drop_frame_reg;

  logic m_drop_frame_reg;
  logic m_terminate_frame_reg;

  logic  s_status_overflow_reg;
  assign s_status_overflow = s_status_overflow_reg;

  // ready by the FIFO's fill, before the reset: an oversize frame and, with
  // DROP_WHEN_FULL, a frame that finds the FIFO full are taken in and dropped.
  // With DROP_WHEN_FULL, also a beat in the write side's reset (s_drop_rst):
  // s_rst_sync3_reg ends only on read clock edges, and a read clock that has
  // stopped (an Ethernet TX clock without link) must not hold the writer
  logic  s_axis_ready_fifo;
  assign s_axis_ready_fifo = ~full | full_wr | (DROP_WHEN_FULL != 0);
  assign s_axis_tready     = s_axis_ready_fifo & (~s_rst_sync3_reg | (DROP_WHEN_FULL != 0));
  logic  s_drop_rst;
  assign s_drop_rst        = s_rst_sync3_reg & (DROP_WHEN_FULL != 0);

  // a beat taken in is dropped: full, packet overflow, the frame dropped, or
  // in the reset
  logic  s_drop_beat;
  assign s_drop_beat = (full & (DROP_WHEN_FULL != 0)) | full_wr | drop_frame_reg | s_drop_rst;

  logic [WIDTH-1:0] s_axis_word;
  assign s_axis_word = {s_axis_tuser, s_axis_tlast, keep2cnt(s_axis_tkeep), s_axis_tdata};

  logic [WIDTH-1:0] m_axis_word;
  assign            m_axis_word = m_axis_pipe_reg[1];

  logic  m_axis_tready_pipe;
  logic  m_axis_tvalid_pipe;
  assign m_axis_tvalid_pipe = m_axis_tvalid_pipe_reg[1];

  logic [DATA_WIDTH-1:0] m_axis_tdata_pipe;
  assign                 m_axis_tdata_pipe = m_axis_word[DATA_WIDTH-1:0];
  logic [KEEP_WIDTH-1:0] m_axis_tkeep_pipe;
  assign                 m_axis_tkeep_pipe = cnt2keep(m_axis_word[KEEP_OFFSET+:KEEP_CNT_W]);
  // a frame the write side's reset cut short ends here, marked bad
  logic                  m_axis_tlast_pipe;
  assign                 m_axis_tlast_pipe = m_axis_word[LAST_OFFSET] | m_terminate_frame_reg;
  logic                  m_axis_tuser_pipe;
  assign                 m_axis_tuser_pipe = m_axis_word[USER_OFFSET] | m_terminate_frame_reg;

  // reset synchronization
  always_ff @(negedge m_rst_n or posedge m_clk) begin
    if (m_rst_n == 1'b0) begin
      s_rst_sync1_reg <= 1'b1;
    end
    else begin
      s_rst_sync1_reg <= 1'b0;
    end
  end

  always_ff @(negedge s_rst_n or posedge s_clk) begin
    if (s_rst_n == 1'b0) begin
      s_rst_sync2_reg <= 1'b1;
      s_rst_sync3_reg <= 1'b1;
    end
    else begin
      s_rst_sync2_reg <= s_rst_sync1_reg;
      s_rst_sync3_reg <= s_rst_sync2_reg;
    end
  end

  always_ff @(negedge s_rst_n or posedge s_clk) begin
    if (s_rst_n == 1'b0) begin
      m_rst_sync1_reg <= 1'b1;
    end
    else begin
      m_rst_sync1_reg <= 1'b0;
    end
  end

  always_ff @(negedge m_rst_n or posedge m_clk) begin
    if (m_rst_n == 1'b0) begin
      m_rst_sync2_reg <= 1'b1;
      m_rst_sync3_reg <= 1'b1;
    end
    else begin
      m_rst_sync2_reg <= m_rst_sync1_reg;
      m_rst_sync3_reg <= m_rst_sync2_reg;
    end
  end

  // Write logic
  always_ff @(negedge s_rst_n or posedge s_clk) begin
    if (s_rst_n == 1'b0) begin
      wr_ptr_reg              <= {ADDR_WIDTH + 1{1'b0}};
      wr_ptr_commit_reg       <= {ADDR_WIDTH + 1{1'b0}};
      wr_ptr_gray_reg         <= {ADDR_WIDTH + 1{1'b0}};
      wr_ptr_sync_commit_reg  <= {ADDR_WIDTH + 1{1'b0}};

      wr_ptr_update_valid_reg <= 1'b0;
      wr_ptr_update_reg       <= 1'b0;

      s_frame_reg             <= 1'b0;

      drop_frame_reg          <= 1'b0;

      s_status_overflow_reg   <= 1'b0;
    end
    else begin
      // status
      s_status_overflow_reg <= 1'b0;

      if (wr_ptr_update_valid_reg) begin
        // have updated pointer to sync
        if (wr_ptr_update_reg == wr_ptr_update_ack_sync2_reg) begin
          // no sync in progress; sync update
          wr_ptr_update_valid_reg <= 1'b0;
          wr_ptr_sync_commit_reg  <= wr_ptr_commit_reg;
          wr_ptr_update_reg       <= ~wr_ptr_update_ack_sync2_reg;
        end
      end

      if (s_axis_tready && s_axis_tvalid) begin
        // track input frame status
        s_frame_reg <= ~s_axis_tlast;
      end

      if (s_rst_sync3_reg) begin
        // if sink side is reset during transfer, drop partial frame
        if (s_frame_reg && !(s_axis_tready && s_axis_tvalid && s_axis_tlast)) begin
          drop_frame_reg <= 1'b1;
        end
        if (s_axis_tready && s_axis_tvalid && !s_axis_tlast) begin
          drop_frame_reg <= 1'b1;
        end
      end

      if (s_axis_tready && s_axis_tvalid) begin
        // transfer in
        if (s_drop_beat) begin
          // full, packet overflow, currently dropping frame, or in the reset
          // drop frame
          drop_frame_reg <= 1'b1;
          if (s_axis_tlast) begin
            // end of frame, reset write pointer
            wr_ptr_reg            <= wr_ptr_commit_reg;
            wr_ptr_gray_reg       <= bin2gray(wr_ptr_commit_reg);
            drop_frame_reg        <= 1'b0;
            s_status_overflow_reg <= 1'b1;
          end
        end
        else begin
          wr_ptr_reg      <= wr_ptr_inc;
          wr_ptr_gray_reg <= bin2gray(wr_ptr_inc);
          if (s_axis_tlast) begin
            // end of frame
            if (s_axis_tuser) begin
              // bad packet, reset write pointer
              wr_ptr_reg      <= wr_ptr_commit_reg;
              wr_ptr_gray_reg <= bin2gray(wr_ptr_commit_reg);
            end
            else begin
              // good packet, update write pointer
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

      if (s_rst_sync3_reg) begin
        wr_ptr_reg              <= {ADDR_WIDTH + 1{1'b0}};
        wr_ptr_commit_reg       <= {ADDR_WIDTH + 1{1'b0}};
        wr_ptr_gray_reg         <= {ADDR_WIDTH + 1{1'b0}};
        wr_ptr_sync_commit_reg  <= {ADDR_WIDTH + 1{1'b0}};

        wr_ptr_update_valid_reg <= 1'b0;
        wr_ptr_update_reg       <= 1'b0;
      end
    end
  end

  // the RAM write: a beat taken in and not dropped
  always_ff @(posedge s_clk) begin
    if (s_axis_tready && s_axis_tvalid && !s_drop_beat) begin
      mem[wr_ptr_reg[ADDR_WIDTH-1:0]] <= s_axis_word;
    end
  end

  // pointer synchronization
  always_ff @(negedge s_rst_n or posedge s_clk) begin
    if (s_rst_n == 1'b0) begin
      rd_ptr_gray_sync1_reg       <= {ADDR_WIDTH + 1{1'b0}};
      rd_ptr_gray_sync2_reg       <= {ADDR_WIDTH + 1{1'b0}};
      wr_ptr_update_ack_sync1_reg <= 1'b0;
      wr_ptr_update_ack_sync2_reg <= 1'b0;
    end
    else begin
      rd_ptr_gray_sync1_reg       <= rd_ptr_gray_reg;
      rd_ptr_gray_sync2_reg       <= rd_ptr_gray_sync1_reg;
      wr_ptr_update_ack_sync1_reg <= wr_ptr_update_sync3_reg;
      wr_ptr_update_ack_sync2_reg <= wr_ptr_update_ack_sync1_reg;
    end
  end

  always_ff @(negedge m_rst_n or posedge m_clk) begin
    if (m_rst_n == 1'b0) begin
      wr_ptr_commit_sync_reg  <= {ADDR_WIDTH + 1{1'b0}};
      wr_ptr_update_sync1_reg <= 1'b0;
      wr_ptr_update_sync2_reg <= 1'b0;
      wr_ptr_update_sync3_reg <= 1'b0;
    end
    else begin
      if (wr_ptr_update_sync2_reg ^ wr_ptr_update_sync3_reg) begin
        wr_ptr_commit_sync_reg <= wr_ptr_sync_commit_reg;
      end
      wr_ptr_update_sync1_reg <= wr_ptr_update_reg;
      wr_ptr_update_sync2_reg <= wr_ptr_update_sync1_reg;
      wr_ptr_update_sync3_reg <= wr_ptr_update_sync2_reg;
    end
  end

  // Read logic
  // the output side takes a beat: the pipeline's last stage is free
  logic  m_out_ready;
  assign m_out_ready = m_axis_tready_pipe | ~m_axis_tvalid_pipe;

  always_ff @(negedge m_rst_n or posedge m_clk) begin
    if (m_rst_n == 1'b0) begin
      rd_ptr_reg             <= {ADDR_WIDTH + 1{1'b0}};
      rd_ptr_gray_reg        <= {ADDR_WIDTH + 1{1'b0}};
      m_axis_tvalid_pipe_reg <= '0;
      m_axis_pipe_reg        <= '{default: '0};  // no X out, also before the first word
      m_frame_reg            <= 1'b0;
      m_drop_frame_reg       <= 1'b0;
      m_terminate_frame_reg  <= 1'b0;
    end
    else begin
      if (m_axis_tready_pipe) begin
        // output ready; invalidate stage
        m_axis_tvalid_pipe_reg[1] <= 1'b0;
        m_terminate_frame_reg     <= 1'b0;
      end

      if (m_out_ready) begin
        // output ready or output stage empty; transfer down pipeline
        m_axis_tvalid_pipe_reg[1] <= m_axis_tvalid_pipe_reg[0];
        m_axis_pipe_reg[1]        <= m_axis_pipe_reg[0];
        m_axis_tvalid_pipe_reg[0] <= 1'b0;
      end

      if (m_out_ready || !m_axis_tvalid_pipe_reg[0]) begin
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

      if (m_axis_tvalid_pipe) begin
        // track output frame status
        if (m_axis_tlast_pipe && m_axis_tready_pipe) begin
          m_frame_reg <= 1'b0;
        end
        else begin
          m_frame_reg <= 1'b1;
        end
      end

      if (m_drop_frame_reg && m_out_ready) begin
        // terminate frame
        // (only for frame transfers interrupted by source reset)
        m_axis_tvalid_pipe_reg[1] <= 1'b1;
        m_terminate_frame_reg     <= 1'b1;
        m_drop_frame_reg          <= 1'b0;
      end

      if (m_rst_sync3_reg) begin
        // if source side is reset during transfer, drop partial frame

        // empty output pipeline, except for last stage
        m_axis_tvalid_pipe_reg[0] <= 1'b0;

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
    end
  end

  // Chili.CHIPS: the frames a reset of the read side wipes (m_rst: an
  // Ethernet TX clock switch). It clears both pointers, the write side's
  // through s_rst_sync3_reg, so each frame committed and not yet done is
  // lost: in the memory, being read, or in the reader (the MAC). The write
  // side counts them: frames committed less frames done (s_unread_reg). The
  // done count is a gray counter that steps in place (no binary copy), so a
  // step changes one bit: an edge that m_rst or a short clock pulse catches
  // in mid-step leaves the old count or the new one, never another, and the
  // count crosses as rd_ptr_gray_reg does. It is reset with s_rst only, never
  // with m_rst (a frame done just before m_rst would be lost to the count),
  // through a reset synchronizer of its own: m_rst also sets
  // m_rst_sync3_reg. s_rst without m_rst is safe here only because a TX
  // clock restart always comes with a switch reset, eth_mac drops while
  // tx_clk_ok is low, and a PLL relock outlasts any frame.
  // m_frame_done is low in m_rst, so the count's last step is at an m_clk
  // edge no later than m_rst plus its path to m_frame_done (untimed: the
  // Ethernet TX reset's assertion is false-pathed, a few ns). s_rst_sync3_reg
  // rises two s_clk edges after m_rst or later, and the flush (s_flush) waits
  // 4 clocks more (s_flush_arm_reg): it reads the count the synchronizer took
  // 4 s_clk periods or more after m_rst (50 ns at 80 MHz), which leaves the
  // gray bits over 40 ns to cross (set_bus_skew bounds their skew to 8 ns,
  // not their delay: the clocks are false-pathed, as for rd_ptr_gray_reg).
  // What s_unread_reg holds then is lost (moved to s_flush_cnt_reg, which
  // pulses s_status_flush once a clock). m_rst must last that long (the
  // Ethernet TX reset lasts over 1 us). No frame is committed in the reset
  // (s_drop_rst; with DROP_WHEN_FULL clear, tready is low). A frame still
  // done after s_rst (committed before it) is counted below 0 never:
  // s_unread_reg stops at 0. At most 2**ADDR_WIDTH frames in the memory and
  // four past it (the two read pipeline stages, the adapter's word, the
  // MAC's frame): FRAMES_W bits hold the counts
  if (COUNT_FLUSH) begin : g_count_flush
    localparam int FRAMES_W = $clog2(2 ** ADDR_WIDTH + 4 + 1);

    function automatic logic [FRAMES_W-1:0] gray2bin(input logic [FRAMES_W-1:0] g);
      logic [FRAMES_W-1:0] b;
      b[FRAMES_W-1] = g[FRAMES_W-1];
      for (int i = FRAMES_W - 2; i >= 0; i--) begin
        b[i] = b[i+1] ^ g[i];
      end
      return b;
    endfunction

    // a frame committed
    logic  s_commit;
    assign s_commit = s_axis_tready & s_axis_tvalid & s_axis_tlast & ~s_axis_tuser & ~s_drop_beat;

    (* ASYNC_REG = "TRUE", SHREG_EXTRACT = "NO" *)
    logic [ 1:0]         m_done_rst_sync_reg;  // s_rst in m_clk, not m_rst
    logic [FRAMES_W-1:0] m_done_gray_reg;  // frames done (read side), gray-coded
    logic [FRAMES_W-1:0] m_done_inc;  // the count plus one, binary
    assign               m_done_inc = gray2bin(m_done_gray_reg) + 1'b1;

    always_ff @(negedge s_rst_n or posedge m_clk) begin
      if (s_rst_n == 1'b0) begin
        m_done_rst_sync_reg <= 2'b11;
      end
      else begin
        m_done_rst_sync_reg <= {m_done_rst_sync_reg[0], 1'b0};
      end
    end

    always_ff @(posedge m_clk) begin
      if (m_done_rst_sync_reg[1]) begin
        m_done_gray_reg <= '0;
      end
      else if (m_frame_done) begin
        m_done_gray_reg <= m_done_inc ^ (m_done_inc >> 1);
      end
    end

    (* ASYNC_REG = "TRUE", SHREG_EXTRACT = "NO" *)
    logic [FRAMES_W-1:0] m_done_gray_sync1_reg;
    (* ASYNC_REG = "TRUE", SHREG_EXTRACT = "NO" *)
    logic [FRAMES_W-1:0] m_done_gray_sync2_reg;
    logic [FRAMES_W-1:0] s_done;  // frames done, synchronized
    assign               s_done       = gray2bin(m_done_gray_sync2_reg);
    logic [FRAMES_W-1:0] s_done_prev_reg;  // s_done a clock ago
    logic [FRAMES_W-1:0] s_done_new;  // frames done since
    assign               s_done_new   = s_done - s_done_prev_reg;
    logic [FRAMES_W-1:0] s_unread_reg;  // frames committed, not yet done
    logic [ FRAMES_W:0]  s_unread_sum;
    assign               s_unread_sum = {1'b0, s_unread_reg} + (FRAMES_W + 1)'(s_commit);
    logic [FRAMES_W-1:0] s_unread_next;
    assign               s_unread_next = (s_unread_sum > {1'b0, s_done_new})
                                       ? FRAMES_W'(s_unread_sum - {1'b0, s_done_new})
                                       : '0;
    logic [3:0]          s_flush_arm_reg;  // s_rst_sync3_reg 1 to 4 clocks ago
    logic                s_flush;  // in the read side's reset, the done count final
    assign               s_flush         = s_rst_sync3_reg & s_flush_arm_reg[3];
    logic [FRAMES_W-1:0] s_flush_cnt_reg;  // frames wiped, still to pulse
    logic [FRAMES_W-1:0] s_flush_cnt_dec;  // less the one pulsed this clock
    assign               s_flush_cnt_dec = s_flush_cnt_reg - FRAMES_W'(|s_flush_cnt_reg);
    logic                s_status_flush_reg;
    assign               s_status_flush  = s_status_flush_reg;

    always_ff @(negedge s_rst_n or posedge s_clk) begin
      if (s_rst_n == 1'b0) begin
        m_done_gray_sync1_reg <= '0;
        m_done_gray_sync2_reg <= '0;
        s_done_prev_reg       <= '0;
        s_unread_reg          <= '0;
        s_flush_arm_reg       <= '0;
        s_flush_cnt_reg       <= '0;
        s_status_flush_reg    <= 1'b0;
      end
      else begin
        m_done_gray_sync1_reg <= m_done_gray_reg;
        m_done_gray_sync2_reg <= m_done_gray_sync1_reg;
        s_done_prev_reg       <= s_done;
        s_flush_arm_reg       <= {s_flush_arm_reg[2:0], s_rst_sync3_reg};
        s_status_flush_reg    <= |s_flush_cnt_reg;
        if (s_flush) begin
          s_unread_reg    <= '0;
          s_flush_cnt_reg <= s_flush_cnt_dec + s_unread_next;
        end
        else begin
          s_unread_reg    <= s_unread_next;
          s_flush_cnt_reg <= s_flush_cnt_dec;
        end
      end
    end

`ifdef SIM_ONLY
    // the frames wiped and those still to pulse fit their count
    // verilog_format: off
    a_flush_cnt_fits :
    assert property (@(posedge s_clk) disable iff (!s_rst_n)
        s_flush
        |-> ({1'b0, s_flush_cnt_dec} + {1'b0, s_unread_next} < (FRAMES_W + 1)'(2 ** FRAMES_W)))
    else begin $error("s_flush_cnt_reg wraps (%m)"); end
    // verilog_format: on
`endif
  end
  else begin : g_no_count_flush
    assign s_status_flush = 1'b0;  // m_frame_done not read (a lint waiver)
  end

  assign m_axis_tready_pipe = m_axis_tready;
  assign m_axis_tvalid      = m_axis_tvalid_pipe;
  assign m_axis_tdata       = m_axis_tdata_pipe;
  assign m_axis_tkeep       = m_axis_tkeep_pipe;
  assign m_axis_tlast       = m_axis_tlast_pipe;
  assign m_axis_tuser       = m_axis_tuser_pipe;

`ifdef SIM_ONLY
  // the FIFO keeps only a byte count: tkeep must be contiguous from byte 0,
  // and not empty (a count of 0 reads back as a full beat)
  // verilog_format: off
  a_keep_contiguous :
  assert property (@(posedge s_clk) disable iff (!s_rst_n)
      (s_axis_tvalid & s_axis_tready)
      |-> (((s_axis_tkeep & (s_axis_tkeep + 1'b1)) == '0) & (s_axis_tkeep != '0)))
  else begin $error("tkeep %b empty or not contiguous from byte 0 (%m)", s_axis_tkeep); end
  // verilog_format: on
`endif

endmodule
