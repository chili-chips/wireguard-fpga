// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// Wireguard-1GE FPGA * NLnet-sponsored open-source implementation
//--------------------------------------------------------------------------
// Description:
//   dpe_wg_decryptor bench. LOOPBACK=1 (default): plaintext frames into
//   dpe_wg_encryptor, its WireGuard frames into dpe_wg_decryptor, its
//   output to a pcap. Every link stalls (dpe_tb_throttle). One bit of frame
//   CORRUPT_FRAME's ciphertext is flipped on the way: the decryptor must
//   drop that frame (its tag fails) and give back all others.
//   ../wg_check.py checks the output (see the Makefile). Then no session
//   (#105): the first REPLAY_FRAMES WireGuard frames again, on an entry
//   whose valid bit is clear (its key set), then on one whose key is all
//   zero (valid set: the backstop). Each must be dropped before the core
//   (nothing out, nothing fed), its window not written back, and pulse
//   drop_nosession; the bench prints RESULT: FAIL if not.
//==========================================================================

module tb
  import dpe_pkg::*;
  import net_pkg::*;
#(
    parameter bit LOOPBACK = 1,
    // streaming decrypt (make STREAM_DECRYPT=1: the streaming core netlist):
    // the corrupted frame comes out cut, tuser.bad on its last beat, and the
    // frame FIFO after the decryptor (as the Ethernet TX FIFO) drops it
    parameter bit STREAM_DECRYPT = 1'b0
);

  localparam int CORRUPT_FRAME = 3;  // the Makefile's check knows it too
  localparam int CORRUPT_BEAT = 6;  // in the ciphertext of that frame

  logic clk, rst;
  logic pcapfinished, enc_idle, dec_idle;

  axis_if #(.DATA_W(DPE_DATA_W), .ID_W(DPE_ID_W), .user_t(dpe_tuser_t)) from_pcap (.clk(clk), .rst_n(~rst));
  axis_if #(.DATA_W(DPE_DATA_W), .ID_W(DPE_ID_W), .user_t(dpe_tuser_t)) to_enc    (.clk(clk), .rst_n(~rst));
  axis_if #(.DATA_W(DPE_DATA_W), .ID_W(DPE_ID_W), .user_t(dpe_tuser_t)) from_enc  (.clk(clk), .rst_n(~rst));
  axis_if #(.DATA_W(DPE_DATA_W), .ID_W(DPE_ID_W), .user_t(dpe_tuser_t)) wire_in   (.clk(clk), .rst_n(~rst));  // the WireGuard frames, stalled
  axis_if #(.DATA_W(DPE_DATA_W), .ID_W(DPE_ID_W), .user_t(dpe_tuser_t)) to_dec    (.clk(clk), .rst_n(~rst));  // the same, one frame corrupted
  axis_if #(.DATA_W(DPE_DATA_W), .ID_W(DPE_ID_W), .user_t(dpe_tuser_t)) from_dec  (.clk(clk), .rst_n(~rst));
  axis_if #(.DATA_W(DPE_DATA_W), .ID_W(DPE_ID_W), .user_t(dpe_tuser_t)) to_pcap   (.clk(clk), .rst_n(~rst));

  // The peer's routing-table entry; MAC, IP and port in bus byte order
  localparam wg_peer_cfg_t PEER = '{
      valid: 1'b1,
      local_mac: 48'hAABBCCDDEEFF,
      local_ip: 32'h0100A8C0,  // 192.168.0.1
      local_port: 16'h6DCA,
      remote_mac: 48'hFFEEDDCCBBAA,
      remote_ip: 32'h0200A8C0,  // 192.168.0.2
      remote_port: 16'h6CCA,
      remote_id: 32'hAABBCCDD,
      key: 256'h0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF,
      send_cnt: 64'd1
  };
  // the decryptor's view of it: its tag (no lookup after it here), the key,
  // and an empty replay window (the bench writes nothing back, so every
  // counter passes)
  localparam wg_dec_peer_t DEC_PEER = '{
      valid: 1'b1, peer: '0, key: PEER.key, recv_cnt: '0, recv_win: '0
  };
  wg_dec_peer_t dec_peer;  // DEC_PEER, then for the replays without a session
  wg_dec_req_t  dec_req;
  lkup_if #(.req_t(wg_dec_req_t), .rsp_t(wg_dec_peer_t)) dec_lkup ();
  assign dec_req      = dec_lkup.req;
  assign dec_lkup.rsp = dec_peer;
  logic         drop_nosession;

  // LOOPBACK 1: the plaintext through dpe_wg_encryptor; 0: the WireGuard
  // frames ../wg_check.py builds (RFC 8439), so the decryptor is checked
  // without the encryptor
  dpe_pcapreader #(
      .PCAP_FILENAME     (LOOPBACK ? "../../dpe_wg_encryptor/plaintext_mix.pcap" :
                                     "../wg_mix.pcap"),
      .TUSER_BYPASS_STAGE(1'b0),
      .TID               (6'd1)  // entry 1: entry 0 is never a peer (#97)
  ) pcaprd (
      .outp        (from_pcap),
      .pcapfinished(pcapfinished)
  );

  if (LOOPBACK) begin : g_loopback
    dpe_tb_throttle #(.PASS_PCT(60), .SEED(16'hACE1)) stall_in (.inp(from_pcap), .outp(to_enc));

    // its core: standalone encrypt (in the SoC, dpe_switch's shared one)
    axis_if #(.DATA_W(DPE_DATA_W), .ID_W(DPE_ID_W), .user_t(dpe_tuser_t)) to_enc_core   (.clk(clk), .rst_n(~rst));
    axis_if #(.DATA_W(DPE_DATA_W), .ID_W(DPE_ID_W), .user_t(dpe_tuser_t)) from_enc_core (.clk(clk), .rst_n(~rst));
    logic [255:0] enc_key;
    logic [ 95:0] enc_nonce;

    lkup_if #(.req_t(peer_req_t), .rsp_t(wg_peer_cfg_t)) enc_lkup ();  // req not read
    assign enc_lkup.rsp = PEER;

    dpe_wg_encryptor encryptor (
        .inp          (to_enc),
        .outp         (from_enc),
        .idle         (enc_idle),
        .drop_nosession (  /*LINT:OK*/),  // no session here
        .peer_lkup    (enc_lkup),
        .core_key     (enc_key),
        .core_nonce   (enc_nonce),
        .to_encrypt   (to_enc_core),
        .from_encrypt (from_enc_core)
    );

    chacha20poly1305_encrypt u_enc_core (
        .clk_80p0              (clk),
        .rst                   (rst),
        .encrypt_key           (enc_key),
        .encrypt_nonce         (enc_nonce),
        .encrypt_aad           (256'd0),
        .encrypt_aad_len       (8'd0),
        .encrypt_s_axis_tdata  (to_enc_core.tdata),
        .encrypt_s_axis_tkeep  (to_enc_core.tkeep),
        .encrypt_s_axis_tlast  (to_enc_core.tlast),
        .encrypt_s_axis_tvalid (to_enc_core.tvalid),
        .encrypt_s_axis_tready (to_enc_core.tready),
        .encrypt_m_axis_tdata  (from_enc_core.tdata),
        .encrypt_m_axis_tkeep  (from_enc_core.tkeep),
        .encrypt_m_axis_tlast  (from_enc_core.tlast),
        .encrypt_m_axis_tvalid (from_enc_core.tvalid),
        .encrypt_m_axis_tready (from_enc_core.tready)
    );

    dpe_tb_throttle #(.PASS_PCT(60), .SEED(16'h5A5A)) stall_mid (.inp(from_enc), .outp(wire_in));
  end
  else begin : g_reference
    assign enc_idle = 1'b1;
    assign from_enc.tvalid = 1'b0;
    dpe_tb_throttle #(.PASS_PCT(60), .SEED(16'h5A5A)) stall_mid (.inp(from_pcap), .outp(wire_in));
  end

  // the link: passes everything, but flips bit 0 of beat CORRUPT_BEAT of
  // frame CORRUPT_FRAME
  int link_frame = 0, link_beat = 0;
  always_ff @(posedge clk) begin
    if (rst) begin
      link_frame <= 0;
      link_beat  <= 0;
    end
    else if (wire_in.tvalid && wire_in.tready) begin
      if (wire_in.tlast) begin
        link_frame <= link_frame + 1;
        link_beat  <= 0;
      end
      else begin
        link_beat <= link_beat + 1;
      end
    end
  end
  // the replays: the first REPLAY_FRAMES frames into the decryptor, kept
  // as they went in, then sent again in place of the link's
  localparam int REPLAY_FRAMES = 2;
  localparam int REPLAY_BEATS = 256;
  typedef struct packed {
    dpe_data_t data;
    dpe_keep_t keep;
    logic      last;
  } cap_beat_t;
  cap_beat_t cap[REPLAY_BEATS];
  int cap_n = 0, cap_frames = 0;
  logic replay = 1'b0;  // the bench drives to_dec
  logic rp_valid = 1'b0;
  cap_beat_t rp_beat;

  always_ff @(posedge clk) begin
    if (!rst && !replay && to_dec.tvalid && to_dec.tready && cap_frames < REPLAY_FRAMES &&
        cap_n < REPLAY_BEATS) begin
      cap[cap_n] <= '{data: to_dec.tdata, keep: to_dec.tkeep, last: to_dec.tlast};
      cap_n <= cap_n + 1;
      if (to_dec.tlast) cap_frames <= cap_frames + 1;
    end
  end

  assign to_dec.tvalid  = replay ? rp_valid : wire_in.tvalid;
  assign wire_in.tready = ~replay & to_dec.tready;
  assign to_dec.tdata   = replay ? rp_beat.data : wire_in.tdata ^ dpe_data_t'(
      link_frame == CORRUPT_FRAME && link_beat == CORRUPT_BEAT);
  assign to_dec.tkeep   = replay ? rp_beat.keep : wire_in.tkeep;
  assign to_dec.tlast   = replay ? rp_beat.last : wire_in.tlast;
  assign to_dec.tuser   = wire_in.tuser;  // the PCAP reader's (and the encryptor's), constant
  assign to_dec.tid     = wire_in.tid;

  // the core: standalone decrypt (in the SoC, dpe_switch's shared one)
  axis_if #(.DATA_W(DPE_DATA_W), .ID_W(DPE_ID_W), .user_t(dpe_tuser_t)) to_core   (.clk(clk), .rst_n(~rst));
  axis_if #(.DATA_W(DPE_DATA_W), .ID_W(DPE_ID_W), .user_t(dpe_tuser_t)) from_core (.clk(clk), .rst_n(~rst));
  logic [255:0] core_key;
  logic [ 95:0] core_nonce;
  logic         core_verified;

  dpe_wg_decryptor #(
      .STREAM (STREAM_DECRYPT)
  ) decryptor (
      .inp           (to_dec),
      .outp          (from_dec),
      .idle          (dec_idle),
      .drop_nosession (drop_nosession),
      .peer_lkup     (dec_lkup),
      .core_key      (core_key),
      .core_nonce    (core_nonce),
      .to_decrypt    (to_core),
      .from_decrypt  (from_core),
      .core_verified (core_verified)
  );

  chacha20poly1305_decrypt u_core (
      .clk_80p0              (clk),
      .rst                   (rst),
      .decrypt_key           (core_key),
      .decrypt_nonce         (core_nonce),
      .decrypt_aad           (256'd0),
      .decrypt_aad_len       (8'd0),
      .decrypt_s_axis_tdata  (to_core.tdata),
      .decrypt_s_axis_tkeep  (to_core.tkeep),
      .decrypt_s_axis_tlast  (to_core.tlast),
      .decrypt_s_axis_tvalid (to_core.tvalid),
      .decrypt_s_axis_tready (to_core.tready),
      .decrypt_m_axis_tdata  (from_core.tdata),
      .decrypt_m_axis_tkeep  (from_core.tkeep),
      .decrypt_m_axis_tlast  (from_core.tlast),
      .decrypt_m_axis_tvalid (from_core.tvalid),
      .decrypt_m_axis_tready (from_core.tready),
      .decrypt_m_verified    (core_verified)
  );

  // a frame FIFO that drops a frame marked bad at its tlast, as the Ethernet
  // TX FIFO (eth_mac) and the CPU's (cpu_fifo) do: with STREAM_DECRYPT the
  // corrupted frame ends there; without it none is marked
  axis_if #(.DATA_W(DPE_DATA_W), .ID_W(DPE_ID_W), .user_t(dpe_tuser_t)) dropped (.clk(clk), .rst_n(~rst));
  axis_fifo #(
      .DEPTH                (8192),
      .FRAME_FIFO           (1),
      .DROP_BAD_FRAME       (1),
      .USER_BAD_FRAME_VALUE (dpe_tuser_bad_mask()),
      .USER_BAD_FRAME_MASK  (dpe_tuser_bad_mask())
  ) mac_fifo (
      .s_axis (from_dec),
      .m_axis (dropped)
  );

  // the frames out of the decryptor, those marked bad, and where: only on a
  // last beat, and only the corrupted frame
  int dec_frames = 0, bad_frames = 0, bad_at = -1, bad_mid = 0;
  always_ff @(posedge clk) begin
    if (!rst && from_dec.tvalid && from_dec.tready) begin
      if (from_dec.tuser.bad && !from_dec.tlast) bad_mid <= bad_mid + 1;
      if (from_dec.tlast) begin
        dec_frames <= dec_frames + 1;
        if (from_dec.tuser.bad) begin
          bad_frames <= bad_frames + 1;
          bad_at     <= dec_frames;
        end
      end
    end
  end

  dpe_tb_throttle #(.PASS_PCT(60), .SEED(16'h1D2C)) stall_out (.inp(dropped), .outp(to_pcap));

  dpe_pcapwriter #(
      .PCAP_FILENAME("decrypted_mix.pcap")  // in output/
  ) pcapwr (
      .inp(to_pcap)
  );

  // 80 MHz at 1 ns precision: halves of 6, 6, 7, 6 ns, 12.5 ns on average
  initial begin
    clk = 1'b0;
    forever begin
      #6ns clk = 1'b1;
      #6ns clk = 1'b0;
      #7ns clk = 1'b1;
      #6ns clk = 1'b0;
    end
  end

  // the replays: what comes out, what reaches the core, what is written back
  int out_frames = 0, fed = 0, drops = 0, wbs = 0;
  always_ff @(posedge clk) begin
    if (replay) begin
      if (from_dec.tvalid && from_dec.tready && from_dec.tlast) out_frames <= out_frames + 1;
      if (to_core.tvalid && to_core.tready) fed <= fed + 1;
      if (drop_nosession) drops <= drops + 1;
      if (dec_req.update_recv) wbs <= wbs + 1;
    end
  end

  task automatic replay_frames();
    for (int k = 0; k < cap_n; k++) begin
      @(negedge clk);
      rp_valid = 1'b1;
      rp_beat  = cap[k];
      do @(posedge clk); while (!to_dec.tready);
    end
    @(negedge clk);
    rp_valid = 1'b0;
    repeat (16) @(negedge clk);
    while (!dec_idle) @(negedge clk);
  endtask

  // done: all frames read, both blocks idle, and nothing on the links
  initial begin
    dec_peer = DEC_PEER;
    rst = 1'b1;
    @(negedge clk);
    rst = 1'b0;
    while (!pcapfinished) @(negedge clk);
    do begin
      repeat (64) @(negedge clk);
    end while (!enc_idle || !dec_idle || to_dec.tvalid || from_enc.tvalid || to_pcap.tvalid ||
               dropped.tvalid);
    // the marks: with STREAM_DECRYPT the corrupted frame alone (LOOPBACK: the
    // frames before it all decrypt, so it is the CORRUPT_FRAME-th out; the
    // reference frames drop some before the core), on its last beat; without
    // it none
    if (bad_mid != 0 || (STREAM_DECRYPT ? (bad_frames != 1 ||
        (LOOPBACK && bad_at != CORRUPT_FRAME)) : (bad_frames != 0))) begin
      $display("RESULT: FAIL (marked bad: %0d frames, the last frame %0d of %0d out, %0d not on a last beat)",
               bad_frames, bad_at, dec_frames, bad_mid);
    end
    else begin
      $display("marked bad: %0d frame(s) of %0d out (frame %0d), each on its last beat only",
               bad_frames, dec_frames, bad_at);
    end
    // no session: valid clear (the key still set), then the key all zero
    replay = 1'b1;
    dec_peer.valid = 1'b0;
    replay_frames();
    dec_peer.valid = 1'b1;
    dec_peer.key = '0;
    replay_frames();
    if (cap_frames != REPLAY_FRAMES || out_frames != 0 || fed != 0 ||
        drops != 2 * REPLAY_FRAMES || wbs != 0) begin
      $display("RESULT: FAIL (no session: %0d frames replayed, %0d out, %0d beats fed, %0d drop pulses, %0d window write-backs)",
               cap_frames, out_frames, fed, drops, wbs);
    end
    else begin
      $display("no session: %0d frames each with valid clear and with a zero key: dropped, window kept",
               REPLAY_FRAMES);
    end
    repeat (2) @(negedge clk);
    $finish;
  end
endmodule

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
