// SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba
//
// SPDX-License-Identifier: BSD-3-Clause

//========================================================================== 
// Wireguard-1GE FPGA * NLnet-sponsored open-source implementation   
//--------------------------------------------------------------------------
//                   Copyright (C) 2026 Chili.CHIPS*ba
// 
// Redistribution and use in source and binary forms, with or without 
// modification, are permitted provided that the following conditions 
// are met:
//
// 1. Redistributions of source code must retain the above copyright 
// notice, this list of conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright 
// notice, this list of conditions and the following disclaimer in the 
// documentation and/or other materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its 
// contributors may be used to endorse or promote products derived
// from this software without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS 
// IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED 
// TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A 
// PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT 
// HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, 
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT 
// LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, 
// DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY 
// THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT 
// (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE 
// OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
//
//              https://opensource.org/license/bsd-3-clause
//--------------------------------------------------------------------------
// Description:
//   WireGuard Encryptor testbench: plaintext_mix.pcap through the encryptor
//   (../wg_check.py checks its output, see the Makefile). Then no session
//   (#105): the PCAP's first REPLAY_FRAMES frames again, on an entry whose
//   valid bit is clear (its key set), then on one whose key is all zero
//   (valid set: the backstop). Each must be dropped (nothing out), still
//   counted in send_cnt (a write-back of send_cnt + 1), and pulse
//   drop_nosession; the bench prints RESULT: FAIL if not.
//==========================================================================

`define NULL 0

module tb #(
   // streaming decrypt (make STREAM_DECRYPT=1): every 3rd frame in is marked
   // bad at its tlast (tuser.bad, as the decryptor marks a frame whose tag
   // did not check out); its encrypted frame must leave marked, and no other
   parameter bit STREAM_DECRYPT = 1'b0
);
   import dpe_pkg::*;
   import net_pkg::*;
   // Inputs
   logic clk;
   logic rst;
   logic pcapfinished;
   logic idle;

   axis_if #(.DATA_W(DPE_DATA_W), .ID_W(DPE_ID_W), .user_t(dpe_tuser_t)) from_pcap(.clk(clk), .rst_n(~rst));
   axis_if #(.DATA_W(DPE_DATA_W), .ID_W(DPE_ID_W), .user_t(dpe_tuser_t)) to_encryptor(.clk(clk), .rst_n(~rst));
   axis_if #(.DATA_W(DPE_DATA_W), .ID_W(DPE_ID_W), .user_t(dpe_tuser_t)) from_encryptor(.clk(clk), .rst_n(~rst));
   axis_if #(.DATA_W(DPE_DATA_W), .ID_W(DPE_ID_W), .user_t(dpe_tuser_t)) to_pcap(.clk(clk), .rst_n(~rst));

   dpe_pcapreader #(
      .PCAP_FILENAME("../plaintext_mix.pcap"),
      .TUSER_BYPASS_STAGE(1'b0),
      .TID(6'd1)  // entry 1: entry 0 is never a peer (#97)
   ) pcaprd (
	   .outp(from_pcap),
      .pcapfinished(pcapfinished)
   );

   // The peer's routing-table entry; MAC, IP and port in bus byte order
   localparam wg_peer_cfg_t PEER = '{
      valid:       1'b1,
      local_mac:   48'hAABBCCDDEEFF,
      local_ip:    32'h0100A8C0,  // 192.168.0.1
      local_port:  16'h6DCA,
      remote_mac:  48'hFFEEDDCCBBAA,
      remote_ip:   32'h0200A8C0,  // 192.168.0.2
      remote_port: 16'h6CCA,
      remote_id:   32'hAABBCCDD,
      key:         256'h0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF,
      send_cnt:    64'd1
   };

   // Stalls on both sides: bubbles into the encryptor, backpressure out of
   // it. ../wg_check.py checks the output (see the Makefile)
   axis_if #(.DATA_W(DPE_DATA_W), .ID_W(DPE_ID_W), .user_t(dpe_tuser_t)) from_stall(.clk(clk), .rst_n(~rst));
   dpe_tb_throttle #(.PASS_PCT(60), .SEED(16'hACE1)) stall_in (
      .inp (from_pcap),
      .outp(from_stall)
   );

   // the entry the encryptor reads: PEER, then for the replays without a
   // session
   wg_peer_cfg_t peer;
   peer_req_t    peer_req;
   lkup_if #(.req_t(peer_req_t), .rsp_t(wg_peer_cfg_t)) peer_lkup ();
   assign peer_req      = peer_lkup.req;
   assign peer_lkup.rsp = peer;
   logic         drop_nosession;

   // the replays: the first REPLAY_FRAMES frames into the encryptor, kept
   // as they went in, then sent again in place of the PCAP's
   localparam int REPLAY_FRAMES = 2;
   localparam int REPLAY_BEATS  = 256;
   typedef struct packed {
      logic [127:0] data;
      logic [15:0]  keep;
      logic         last;
   } cap_beat_t;
   cap_beat_t cap[REPLAY_BEATS];
   int     cap_n = 0, cap_frames = 0;
   logic   replay = 1'b0;  // the bench drives to_encryptor
   logic   rp_valid = 1'b0;
   cap_beat_t rp_beat;

   always_ff @(posedge clk) begin
      if (!replay && to_encryptor.tvalid && to_encryptor.tready && cap_frames < REPLAY_FRAMES &&
          cap_n < REPLAY_BEATS) begin
         cap[cap_n] <= '{data: to_encryptor.tdata, keep: to_encryptor.tkeep,
                         last: to_encryptor.tlast};
         cap_n <= cap_n + 1;
         if (to_encryptor.tlast) cap_frames <= cap_frames + 1;
      end
   end

   assign to_encryptor.tvalid = replay ? rp_valid : from_stall.tvalid;
   assign to_encryptor.tdata  = replay ? rp_beat.data : from_stall.tdata;
   assign to_encryptor.tkeep  = replay ? rp_beat.keep : from_stall.tkeep;
   assign to_encryptor.tlast  = replay ? rp_beat.last : from_stall.tlast;
   // the PCAP reader's, constant; STREAM_DECRYPT: the marks (below)
   int   in_frame = 0;  // frames into the encryptor so far (not the replays)
   logic mark_in;
   assign mark_in = STREAM_DECRYPT & ~replay & (in_frame % 3 == 1);
   always_comb begin
      to_encryptor.tuser     = from_stall.tuser;
      to_encryptor.tuser.bad = mark_in & to_encryptor.tlast;
   end
   assign to_encryptor.tid    = from_stall.tid;
   assign from_stall.tready   = ~replay & to_encryptor.tready;

   dpe_tb_throttle #(.PASS_PCT(60), .SEED(16'h1D2C)) stall_out (
      .inp (from_encryptor),
      .outp(to_pcap)
   );

   // the core: standalone encrypt (in the SoC, dpe_switch's shared one)
   axis_if #(.DATA_W(DPE_DATA_W), .ID_W(DPE_ID_W), .user_t(dpe_tuser_t)) to_core   (.clk(clk), .rst_n(~rst));
   axis_if #(.DATA_W(DPE_DATA_W), .ID_W(DPE_ID_W), .user_t(dpe_tuser_t)) from_core (.clk(clk), .rst_n(~rst));
   logic [255:0] core_key;
   logic [ 95:0] core_nonce;

   // the marks in, in frame order, against the marks out: each frame out
   // marked as its frame came in, on its last beat only. A frame the
   // encryptor drops (an IPv4 length under 20 or over the core's limit, or
   // none: it ends in beat 0) has no frame out, so its mark is not queued
   bit   marks[256];  // the queued marks, by frame out (the PCAP has fewer)
   int   mark_wr = 0, mark_rd = 0, in_beat = 0;
   int   mark_bad = 0, marked_in = 0, marked_out = 0;
   len16_t in_len;
   logic in_keep;
   assign in_keep = (in_beat > IPV4_TOTAL_LEN_OFFSET / BEAT_BYTES) &&
                    (in_len >= len16_t'(IPV4_HDR_LEN)) && (in_len <= AEAD_MAX_PT_BYTES);
   always_ff @(posedge clk) begin
      if (!rst && !replay && to_encryptor.tvalid && to_encryptor.tready) begin
         in_beat <= to_encryptor.tlast ? 0 : in_beat + 1;
         if (in_beat == IPV4_TOTAL_LEN_OFFSET / BEAT_BYTES) begin
            in_len <= be16(to_encryptor.tdata, IPV4_TOTAL_LEN_OFFSET % BEAT_BYTES);
         end
         if (to_encryptor.tlast) begin
            in_frame <= in_frame + 1;
            if (in_keep) begin
               marks[mark_wr] <= to_encryptor.tuser.bad;
               mark_wr <= mark_wr + 1;
               if (to_encryptor.tuser.bad) marked_in <= marked_in + 1;
            end
         end
      end
      if (!rst && !replay && from_encryptor.tvalid && from_encryptor.tready) begin
         if (from_encryptor.tlast) begin
            if (mark_rd >= mark_wr || marks[mark_rd] != from_encryptor.tuser.bad) begin
               mark_bad <= mark_bad + 1;
               $display("%t marks: frame out %0d marked %0b, its frame in %0b", $time, mark_rd,
                        from_encryptor.tuser.bad, marks[mark_rd]);
            end
            mark_rd <= mark_rd + 1;
            if (from_encryptor.tuser.bad) marked_out <= marked_out + 1;
         end
         else if (from_encryptor.tuser.bad) begin
            mark_bad <= mark_bad + 1;
         end
      end
   end

   dpe_wg_encryptor #(
      .STREAM(STREAM_DECRYPT)
   ) encryptor (
      .inp(to_encryptor),
      .outp(from_encryptor),

      .idle(idle),
      .drop_nosession(drop_nosession),

      .peer_lkup(peer_lkup),

      .core_key(core_key),
      .core_nonce(core_nonce),
      .to_encrypt(to_core),
      .from_encrypt(from_core)
   );

   chacha20poly1305_encrypt u_core (
      .clk_80p0              (clk),
      .rst                   (rst),
      .encrypt_key           (core_key),
      .encrypt_nonce         (core_nonce),
      .encrypt_aad           (256'd0),
      .encrypt_aad_len       (8'd0),
      .encrypt_s_axis_tdata  (to_core.tdata),
      .encrypt_s_axis_tkeep  (to_core.tkeep),
      .encrypt_s_axis_tlast  (to_core.tlast),
      .encrypt_s_axis_tvalid (to_core.tvalid),
      .encrypt_s_axis_tready (to_core.tready),
      .encrypt_m_axis_tdata  (from_core.tdata),
      .encrypt_m_axis_tkeep  (from_core.tkeep),
      .encrypt_m_axis_tlast  (from_core.tlast),
      .encrypt_m_axis_tvalid (from_core.tvalid),
      .encrypt_m_axis_tready (from_core.tready)
   );

   dpe_pcapwriter #(
	   .PCAP_FILENAME("ciphertext_mix.pcap")  // in output/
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

   // the replays: what comes out, what is counted
   int out_frames = 0, drops = 0, counted = 0, bad_cnt = 0;
   always_ff @(posedge clk) begin
      if (replay) begin
         if (from_encryptor.tvalid && from_encryptor.tready && from_encryptor.tlast)
            out_frames <= out_frames + 1;
         if (drop_nosession) drops <= drops + 1;
         if (peer_req.update_send_cnt) begin
            counted <= counted + 1;
            if (peer_req.new_send_cnt !== PEER.send_cnt + 1) bad_cnt <= bad_cnt + 1;
         end
      end
   end

   task automatic replay_frames();
      for (int k = 0; k < cap_n; k++) begin
         @(negedge clk);
         rp_valid = 1'b1;
         rp_beat  = cap[k];
         do @(posedge clk); while (!to_encryptor.tready);
      end
      @(negedge clk);
      rp_valid = 1'b0;
      repeat (16) @(negedge clk);
      while (~idle) @(negedge clk);
   endtask

   initial begin
      peer = PEER;
      rst = 1;
      @(negedge clk);
      rst = 0;

      while (~pcapfinished) begin
	      @(negedge clk);
	   end

      while (~idle) begin
	      @(negedge clk);
	   end
      repeat (8) @(negedge clk);
      if (mark_bad != 0 || mark_rd != mark_wr || marked_out != marked_in ||
          (STREAM_DECRYPT && marked_out == 0)) begin
         $display("RESULT: FAIL (marks: %0d frames out not marked as they came in, %0d of %0d marked out)",
                  mark_bad, marked_out, marked_in);
      end
      else begin
         $display("marks: %0d frames out marked bad (%0d marked in, of %0d), each as it came in",
                  marked_out, marked_in, in_frame);
      end

      // no session: valid clear (the key still set), then the key all zero
      repeat (2) @(negedge clk);
      replay = 1'b1;
      peer.valid = 1'b0;
      replay_frames();
      peer.valid = 1'b1;
      peer.key = '0;
      replay_frames();
      if (cap_frames != REPLAY_FRAMES || out_frames != 0 || drops != 2 * REPLAY_FRAMES ||
          counted != 2 * REPLAY_FRAMES || bad_cnt != 0) begin
         $display("RESULT: FAIL (no session: %0d frames replayed, %0d out, %0d drop pulses, %0d send_cnt write-backs, %0d wrong)",
                  cap_frames, out_frames, drops, counted, bad_cnt);
      end
      else begin
         $display("no session: %0d frames each with valid clear and with a zero key: dropped, counted",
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
