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
//   DPE WireGuard Decryptor. In: a WireGuard transport-data frame
//   (Ethernet, IPv4, UDP, WireGuard headers: 58 bytes, then the encrypted
//   IPv4 packet in 16-byte blocks, then its 16-byte tag), tid = its peer.
//   Out: the outer Ethernet header, then the decrypted IPv4 packet, cut to
//   its own total length; tid = the entry's peer tag (wg_dec_peer_t.peer:
//   the entry the peer's routes point at, for lkup_egress's AllowedIPs
//   check), not the entry it decrypted on. Dropped whole:
//   - a frame whose tag does not check out: the core holds the plaintext
//     until its tag is checked (wait_to_verify), then flags it with
//     decrypt_m_verified. With STREAM (streaming decrypt) it is sent whole,
//     marked bad on its last beat, not dropped here: see below;
//   - one too short to hold a block and a tag: the core would give no
//     plaintext for it, so it never reaches the core. A WireGuard keepalive
//     (an empty payload: the tag alone) does not come here: the
//     disassembler sends it to the CPU (#92), which checks it; a frame with
//     the tag alone and another outer IPv4 length is dropped here;
//   - one whose outer IPv4 length says more than the core takes
//     (AEAD_MAX_PT_BYTES of plaintext): skipped before the core;
//   - one longer than that in fact, whatever its IPv4 length says: the core
//     gets at most AEAD_MAX_PT_BYTES and a tag, the last beat as its tlast
//     (so the tag does not check out), and the rest of the frame is skipped.
//     A frame whose AEAD_MAX_PT_BYTES payload and tag fit, with bytes after
//     them, still decrypts: those bytes are never fed. A shorter one with
//     bytes after its tag is fed up to its tlast, so its last 16 bytes are
//     taken as the tag and it is dropped (WireGuard frames carry no padding);
//   - one whose plaintext IPv4 length is under 20, or over the plaintext;
//   - a replay (WireGuard paper 5.4.6, #79): a counter at or over
//     REJECT_AFTER_MESSAGES, one already seen, or one REPLAY_WIN (64) or
//     more below the highest counter accepted. Checked twice against the
//     peer's window (wg_dec_peer_t: recv_cnt, recv_win): in FEED_WG, before
//     the core (the frame is skipped, never fed), and before its plaintext
//     goes out (dropped), see below;
//   - one on an entry without a session: its valid bit clear (#105; the
//     disassembler already drops data to an invalid entry, so this one
//     was cleared since), or its decrypt key all zero (a backstop: a
//     local_id written without a key would else take frames forged under
//     the public zero key): rejected like a replay, never fed, the window
//     kept; drop_nosession pulses (csr.dpe_drops.rx_nosession). The test is
//     registered in PEER_RSP (no_key), from the same read as the key, as in
//     the encryptor.
//
//   Up to OVERLAP packets in the core at once: the core takes key and nonce
//   with each packet's first beat (#32), so the next packet goes in while
//   this one waits for its tag. Two FSMs, each on its own packet:
//   - feed: the peer table read, then frame beats into the core. The
//     headers end 10 bytes into frame beat 3, so a core beat is 6 bytes of
//     one frame beat and 10 of the next; the nonce counter comes from the
//     WireGuard header (beat 3). With the packet's last core beat, what
//     emit needs (Ethernet header, counter, length) goes into a queue, in
//     packet order. Feed is back in IDLE the clock after the packet's last
//     core beat (the frame's last beat, or the tail beat after it): a
//     20-byte packet's frame (6 beats, then the tail core beat) takes 10
//     clocks with the peer table read.
//   - emit: takes the oldest packet from the queue, checks its counter
//     against the peer's window as it is now, then sends the outer Ethernet
//     header (14 bytes) with the plaintext's first 2 bytes, then the
//     plaintext shifted by 2, up to the IPv4 total length; the zero
//     padding and anything after is dropped.
//   A new packet starts its feed (the peer table read) only with fewer than
//   OVERLAP packets in the core: fed, their plaintext not yet out. Every
//   beat moves on its own handshake, so stalls on either side change only
//   the timing.
//
//   A frame that passes (bypass: not WireGuard data of a known peer) goes
//   out between two frames of emit, ahead of packets still in the core
//   (PASS_AHEAD, the default; else it waits until every packet before it is out). Emit
//   has the output first: it starts a frame when the core releases the
//   plaintext (all of it, after the tag check), and keeps the output to the
//   frame's end. So the decrypted frames keep their order, and the passing
//   ones theirs. An inner flow (an IPv4 5-tuple) comes in the tunnel or
//   outside it, so its frames keep their order. The outer UDP flow of a
//   peer carries data (decrypted here) and handshakes and keepalives (to
//   the CPU, passing): those may pass data still in the core. WireGuard
//   takes them in any order (counters and the replay window, timers), as
//   UDP may reorder them anyway.
//
//   The peer table answers a synchronous read: peer_lkup.rsp is valid from
//   the 2nd clock after peer_lkup.req.idx. The replay window is updated only
//   for a packet whose tag checked out (core_verified on its first plaintext
//   beat), so a forged frame cannot mark its counter seen. A counter c over
//   the highest, recv_cnt, shifts the window up to it (recv_win <<
//   (c - recv_cnt) | 1; a shift of 64 or more clears it) and becomes
//   recv_cnt; an older one sets bit recv_cnt - c. peer_lkup.req.update_recv
//   then pulses, and the peer table writes the window back at once.
//   Packets overlap, so FEED_WG may check a counter against a window that
//   a packet still in the core will change: that check is only a filter
//   (an older window never rejects a counter the newer one takes, so
//   nothing good is lost), and it lets a duplicate of a packet in flight
//   through. So emit reads the peer's window again before each packet's
//   plaintext (EMIT_RD to EMIT_WIN; the write-backs go in packet order, each
//   before the next read) and decides on that: the one check and the one
//   update of a peer's window per packet, in packet order. emit has the
//   peer table port first; feed's read waits a clock for it. Timing: each
//   check (two 64-bit subtracts, a window bit) is registered; the window
//   shift runs on registers a clock later.
//
//   STREAM (streaming decrypt, top_pkg STREAM_DECRYPT; the core built with
//   build.py --decrypt-stream, stream_to_verify): the core releases a
//   packet's plaintext as it decrypts it, decrypt_m_verified 0, and holds
//   only its last beat until the tag is checked; that beat carries the
//   verdict. Emit sends the frame on at once (the replay window and the
//   lengths are checked before its first beat, as without STREAM) and holds
//   the frame's last beat until the core's last beat is in: with the usual
//   padding (to 16 bytes) the same beat, else emit takes the rest of the
//   core's beats first (EMIT_HOLD). A frame whose tag checked out ends as
//   usual; one whose tag did not ends with tuser.bad on its last beat, and
//   nothing after it changes: the frame FIFO it goes to drops it (Ethernet
//   TX, the CPU). The replay window is marked seen only with a good tag, on
//   the core's last beat, so a forged frame never marks its counter seen.
//
//   The ChaCha20-Poly1305 core is outside, on the core_* ports: dpe_switch
//   connects one core shared by both directions (decrypt_* side), the
//   block bench (4.sim/rtl/dpe_wg_decryptor) a standalone decrypt core.
//   core_key and core_nonce are the fed packet's, from its counter
//   (FEED_WG) until the next packet's: valid with its first core beat, as
//   the core takes them.
//==========================================================================

module dpe_wg_decryptor
  import dpe_pkg::*;
  import net_pkg::*;
#(
    // packets in the core at once, at least 1. 1: one at a time (the next
    // waits for the plaintext to leave): the least area, about 2x slower for
    // full-size packets. More: up to the core's own rate, one queue entry
    // (about 210 bits of LUTRAM) each; 3 reach it at 1420 B, 8 at 20 B. At
    // most 8: the core holds their plaintext until their tags are checked
    // (see VERIFY_BEATS)
    parameter int OVERLAP      = DPE_OVERLAP,
    // A frame that passes (bypass) may leave before packets that came
    // before it and are still in the core (1), or waits for them (0).
    // 1 (default, DPE_PASS_AHEAD in dpe_pkg): mixed traffic (encrypt and
    //    decrypt packets alternating) overlaps too: 100 clocks a frame at
    //    1420 B, 8.4 at 20 B, against 184 and 41. Safe: the packets
    //    decrypted keep their order among themselves, and so do the
    //    passing frames; an inner IPv4 flow (5-tuple) comes in the tunnel
    //    or outside it, so it keeps its order.
    //    On a peer's outer UDP flow, handshakes and keepalives (to the CPU)
    //    may pass data still in the core (see the header): WireGuard takes
    //    them in any order (counters, the replay window, timers), as UDP may
    //    reorder them anyway. Frames of different flows change order, which
    //    IPv4 allows. The system bench checks it (sys_check.py flow_order).
    // 0: every frame leaves in the order it came, and mixed traffic goes one
    //    packet at a time through each block.
    parameter bit PASS_AHEAD   = DPE_PASS_AHEAD,
    // the core's verify FIFO, in beats (DPE_VERIFY_BEATS in dpe_pkg: the
    // netlist's verify_fifo_depth)
    parameter int VERIFY_BEATS = DPE_VERIFY_BEATS,
    // streaming decrypt (top_pkg STREAM_DECRYPT has the pros and cons). 1:
    // the plaintext leaves before its tag is checked, a bad tag marks the
    // frame (tuser.bad on its last beat); needs the core built with
    // build.py --decrypt-stream. 0 (default): the core holds the plaintext
    // until its tag is checked, a bad packet never leaves
    parameter bit STREAM       = 1'b0
) (
    axis_if.s_axis       inp,
    axis_if.m_axis       outp,

    output logic         idle,
    output logic         drop_nosession,  // a frame dropped: no session (a pulse)

    // the peer table: req wg_dec_req_t, rsp the packet's peer (wg_dec_peer_t),
    // from the 2nd clock after the request
    lkup_if.m_lkup       peer_lkup,

    // the core (decrypt_*): key and nonce of the packet being fed, valid with
    // its first beat; the nonce is 4 zero bytes, then the counter
    // (little-endian; byte 0 in [7:0])
    output logic [255:0] core_key,
    output logic [95:0]  core_nonce,
    axis_if.m_axis       to_decrypt,      // ciphertext, then the tag (decrypt_s_axis)
    axis_if.s_axis       from_decrypt,    // plaintext (decrypt_m_axis)
    input  logic         core_verified    // decrypt_m_verified: from_decrypt's tag checked out
);

  // The core holds the plaintext of every packet in it until its tag is
  // checked: its verify FIFO (VERIFY_BEATS, the --soc build's) must take
  // OVERLAP packets of the most plaintext. If not, a full FIFO stops the
  // shared ChaCha20 for both directions while the encryptor waits for its
  // packets (a bypass frame waits for them), and the egress lookup for the
  // encryptor: a deadlock with mixed traffic. The streaming core holds less
  // (a packet's last beat and what comes behind it), but the same bound
  // keeps it from ever filling
  if ((OVERLAP < 1) ||
      (OVERLAP * ((int'(AEAD_MAX_PT_BYTES) + BEAT_BYTES - 1) / BEAT_BYTES) > VERIFY_BEATS))
  begin : g_bad_overlap
    $error(
        "dpe_wg_decryptor: OVERLAP = %0d, 1 to %0d (the core's verify FIFO)",
        OVERLAP,
        VERIFY_BEATS / ((int'(AEAD_MAX_PT_BYTES) + BEAT_BYTES - 1) / BEAT_BYTES)
    );
  end

  typedef enum logic [2:0] {
    IDLE,      // wait for a frame; a bypass frame passes once emit is done
    PASS,      // the rest of a bypass frame
    PEER_REQ,  // peer_lkup.req.idx is out (unless emit has the port)
    PEER_RSP,  // peer_lkup.rsp is valid: take it
    FEED       // the frame's beats into the core
  } state_t;

  typedef enum logic [2:0] {
    FEED_HDR,   // frame beats 0 to 2: headers only (keep the Ethernet one)
    FEED_WG,    // frame beat 3: the counter, then the first 6 payload bytes
    FEED_DATA,  // one core beat per frame beat
    FEED_TAIL,  // the frame's last 6 bytes, when its last beat had more than 10
    FEED_SKIP   // the rest of a frame too long for the core: not fed
  } feed_t;

  typedef enum logic [2:0] {
    EMIT_IDLE,   // take the next packet from the queue
    EMIT_RD,     // peer_lkup.req.idx is the packet's entry: its window
    EMIT_CHK,    // peer_lkup.rsp is valid: take the window
    EMIT_WIN,    // check the counter against it
    EMIT_FIRST,  // Ethernet header and plaintext bytes 0, 1; or drop it all
    EMIT_BODY,   // the plaintext, shifted by 2
    EMIT_DROP,   // the rest of the core's beats: padding, or a bad packet
    EMIT_HOLD    // STREAM: the frame's last beat (held) waits for the core's
                 // last beat, the verdict; then goes, tuser.bad if bad
  } emit_t;

  // a core beat: the frame beat before's last CARRY_BYTES bytes, then
  // WG_HDR_TAIL_BYTES of this one
  localparam int     CARRY_BYTES   = BEAT_BYTES - WG_HDR_TAIL_BYTES;        // 6
  localparam int     CARRY_W       = 8 * CARRY_BYTES;
  localparam int     HEAD_W        = 8 * WG_HDR_TAIL_BYTES;                 // 80
  // the output's first beat: the Ethernet header, then plaintext bytes
  localparam int     ETH_W         = 8 * ETH_HDR_LEN;                       // 112
  localparam int     PT_HEAD_W     = DPE_DATA_W - ETH_W;                    // 16
  localparam int     PT_HEAD_BYTES = PT_HEAD_W / 8;                         // 2
  // header-only beats: the payload (and the counter) start in the next
  localparam int     WG_HDR_BEATS  = WG_PAYLOAD_OFFSET / BEAT_BYTES;        // 3
  // the outer IPv4 total length: its header beat, and the most the core takes
  localparam int     IP_LEN_BEAT   = beat_of(IPV4_TOTAL_LEN_OFFSET);        // 1
  localparam len16_t IP_LEN_MAX    = WG_IPV4_OVERHEAD + AEAD_MAX_PT_BYTES;
  // the replay window: a bit index, and a shift (REPLAY_WIN or more clears it)
  localparam int     WIN_BIT_W     = $clog2(REPLAY_WIN);                    // 6
  typedef logic [WIN_BIT_W:0] win_shift_t;
  // the queue: an entry per packet in the core
  localparam int QA_W = (OVERLAP > 1) ? $clog2(OVERLAP) : 1;
  typedef logic [QA_W-1:0] q_addr_t;
  typedef logic [$clog2(OVERLAP+1)-1:0] q_cnt_t;  // 0 to OVERLAP

  // what emit needs of a packet
  typedef struct packed {
    dpe_addr_t        tuser_dst;   // [209:207]
    dpe_addr_t        tuser_src;   // [206:204]
    dpe_peer_idx_t    peer_idx;    // [203:198] the entry: its window
    dpe_peer_idx_t    peer;        // [197:192] its peer tag: tid out
    logic [ETH_W-1:0] eth_hdr;     // [191:80] the outer Ethernet header
    wg_counter_t      counter;     // [79:16] the packet's counter: the nonce
    len16_t           core_bytes;  // [15:0]  bytes fed to the core: ciphertext and tag
  } pkt_t;

  // feed's registers: r, and r_next, what they hold in the next clock
  typedef struct packed {
    logic               offered;     // [654]   a bypass beat is on muxed, not taken
    logic               no_sess;     // [653]   a frame dropped: no session (a pulse)
    logic               no_key;      // [652]   no session: not valid, or no decrypt key
    state_t             state;       // [651:649]
    feed_t              feed;        // [648:646]
    dpe_addr_t          tuser_dst;   // [645:643]
    dpe_addr_t          tuser_src;   // [642:640]
    dpe_peer_idx_t      peer_idx;    // [639:634] the entry
    wg_dec_peer_t       peer_cfg;    // [633:243] the packet's peer, from the peer table
    logic [1:0]         hdr_k;       // [242:241] header beats in so far
    logic [ETH_W-1:0]   eth_hdr;     // [240:129] the outer Ethernet header
    wg_counter_t        counter;     // [128:65] the packet's counter: the nonce
    logic               fresh;       // [64]    the counter passed feed's replay check
    logic [CARRY_W-1:0] carry;       // [63:16] the frame beat before: its last bytes
    len16_t             core_bytes;  // [15:0]  bytes fed to the core: ciphertext and tag
  } regs_t;
  regs_t r, r_next;

  // emit's registers
  typedef struct packed {
    emit_t          emit;       // [639:637]
    pkt_t           pkt;        // [636:427] the packet being emitted
    logic           fresh;      // [426]   its counter passed the replay check (EMIT_WIN)
    logic           newer;      // [425]   it is over recv_cnt
    win_shift_t     win_shift;  // [424:418] by how much (newer: at most REPLAY_WIN)
    wg_counter_t    recv_cnt;   // [417:354] the peer's window, read in EMIT_RD
    wg_replay_win_t recv_win;   // [353:290]
    wg_counter_t    next_cnt;   // [289:226] the window after this packet: recv_cnt
    wg_replay_win_t next_win;   // [225:162] and recv_win
    logic           win_wb;     // [161]   write it back: the tag checked out
    len16_t         ip_len;     // [160:145] the plaintext IPv4 total length
    len16_t         sent;       // [144:129] IPv4 bytes out so far
    logic           core_done;  // [128]   the core's last beat is in
    beat_t          held;       // [127:0] the plaintext beat before (EMIT_HOLD: the frame's last)
  } emit_regs_t;
  emit_regs_t e, e_next;
  // STREAM: the core's last beat is in (core_done) and its tag checked out
  logic e_ok, e_ok_next;

  // the queue: one entry per packet fed and not yet emitting (LUTRAM, data:
  // no reset)
  pkt_t q[OVERLAP];
  logic q_push, q_pop, done_pkt;  // a packet in; out to emit; its plaintext out
  pkt_t q_in;

  // the next queue address, wrapping at OVERLAP
  function automatic q_addr_t q_next(q_addr_t a);
    return (int'(a) == OVERLAP - 1) ? '0 : a + 1'b1;
  endfunction

  // the queue's pointers and counts
  q_addr_t q_wr, q_rd;  // the entry the next packet takes; the oldest
  q_cnt_t q_cnt;  // packets in the queue
  q_cnt_t in_core;  // packets in the core: fed, their plaintext not out
  always_ff @(negedge inp.rst_n or posedge inp.clk) begin
    if (inp.rst_n == 1'b0) begin
      q_wr    <= '0;
      q_rd    <= '0;
      q_cnt   <= '0;
      in_core <= '0;
    end
    else begin
      if (q_push) begin
        q_wr <= q_next(q_wr);
      end
      if (q_pop) begin
        q_rd <= q_next(q_rd);
      end
      q_cnt   <= q_cnt + q_cnt_t'(q_push) - q_cnt_t'(q_pop);
      in_core <= in_core + q_cnt_t'(q_push) - q_cnt_t'(done_pkt);
    end
  end

  dpe_tuser_t tuser_out;
  assign tuser_out = '{
          bad: 1'b0,  // STREAM: set on a bad frame's last beat (emit)
          bypass_all: 1'b0,
          bypass_stage: 1'b0,
          src: e.pkt.tuser_src,
          dst: e.pkt.tuser_dst
      };

  // Internal signals
  axis_if #(
      .DATA_W (DPE_DATA_W),
      .ID_W   (DPE_ID_W),
      .user_t (dpe_tuser_t)
  ) piped (
      .clk   (inp.clk),
      .rst_n (inp.rst_n)
  );
  axis_if #(
      .DATA_W (DPE_DATA_W),
      .ID_W   (DPE_ID_W),
      .user_t (dpe_tuser_t)
  ) muxed (
      .clk   (inp.clk),
      .rst_n (inp.rst_n)
  );
  logic  verified;  // the core's plaintext beats are of a packet whose tag checked out
  assign verified = core_verified;

  logic  piped_hs, dec_in_hs, dec_out_hs, muxed_hs;
  assign piped_hs   = piped.tvalid & piped.tready;
  assign dec_in_hs  = to_decrypt.tvalid & to_decrypt.tready;
  assign dec_out_hs = from_decrypt.tvalid & from_decrypt.tready;
  assign muxed_hs   = muxed.tvalid & muxed.tready;

  // nothing in the core or the queue, emit idle: a bypass frame may pass
  logic  emit_done;
  assign emit_done = (in_core == '0);

  // emit has the output: inside a frame, or starting one (the core releases
  // the packet's plaintext)
  logic emit_out;
  assign emit_out = (e.emit           == EMIT_BODY)
                  | ((e.emit          == EMIT_FIRST) & from_decrypt.tvalid)
                  | (STREAM & (e.emit == EMIT_HOLD));

  // the tag did not check out: the core's verdict, on every beat; STREAM
  // (the streaming core), on its last beat only
  logic  tag_bad;
  assign tag_bad = STREAM ? (from_decrypt.tlast & ~verified) : ~verified;

  // a bypass frame may start now; it has the output (pass_now)
  logic  pass_ok, pass_now;
  // offered: a bypass beat is on muxed, not taken yet: it stays (AXI-Stream)
  assign pass_ok = PASS_AHEAD ? (~emit_out | r.offered) : emit_done;
  assign pass_now = (r.state == PASS) | ((r.state == IDLE) & piped.tvalid &
      (piped.tuser.bypass_stage | piped.tuser.bypass_all) & pass_ok);

  // emit has the peer table port: its read (EMIT_RD), its write-back
  logic  emit_port;
  assign emit_port = (e.emit == EMIT_RD) | e.win_wb;

  // the plaintext's IPv4 total length, in its first beat
  len16_t ip_len_first;
  assign ip_len_first = be16(from_decrypt.tdata, 2);

  len16_t rem;  // IPv4 bytes still to go out
  assign rem = e.ip_len - e.sent;

  // this core beat is the last the core takes: AEAD_MAX_PT_BYTES of
  // plaintext and the tag in all, whatever the frame's IPv4 length says
  logic  core_full;
  assign core_full = (r.core_bytes == AEAD_MAX_PT_BYTES + len16_t'(POLY1305_TAG_LEN - BEAT_BYTES));

  // The replay check of a counter c against a peer's highest counter
  // accepted (H: recv_cnt) and its window (W: recv_win); c > H is the borrow
  // of H - c. Accepted if c is under REJECT_AFTER_MESSAGES and over H, or
  // H - c < REPLAY_WIN and bit H - c of W is 0
  function automatic logic replay_fresh(wg_counter_t c, wg_counter_t h, wg_replay_win_t w);
    wg_counter_t behind;
    logic        newer;
    {newer, behind} = {1'b0, h} - {1'b0, c};
    return (c < REJECT_AFTER_MESSAGES)
         & (newer | ((behind < wg_counter_t'(REPLAY_WIN)) & ~w[behind[WIN_BIT_W-1:0]]));
  endfunction

  // the window's shift for c: behind, or ahead up to REPLAY_WIN (clears
  // it); newer: c > H, the shift is ahead
  typedef struct packed {
    logic       newer;  // [7]
    win_shift_t shift;  // [6:0]
  } win_move_t;

  function automatic win_move_t replay_move(wg_counter_t c, wg_counter_t h);
    wg_counter_t ahead;
    win_move_t   m;
    ahead   = c - h;
    m.newer = h < c;
    if (m.newer) begin
      m.shift = (|ahead[63:WIN_BIT_W]) ? win_shift_t'(REPLAY_WIN) : win_shift_t'(ahead);
    end
    else begin
      m.shift = win_shift_t'(h - c);  // the window bit: under REPLAY_WIN if fresh
    end
    return m;
  endfunction

  // feed's check, on the counter in piped (FEED_WG), against the window
  // read at PEER_RSP; never on an entry without a session (no_key)
  wg_counter_t wg_cnt;
  logic  wg_fresh;
  assign wg_cnt   = le64(piped.tdata, WG_COUNTER_OFFSET);
  assign wg_fresh = replay_fresh(wg_cnt, r.peer_cfg.recv_cnt, r.peer_cfg.recv_win) & ~r.no_key;

  // emit's check, on the packet's counter against the window just read (EMIT_WIN)
  logic      rd_fresh;
  win_move_t rd_move;
  assign rd_fresh = replay_fresh(e.pkt.counter, e.recv_cnt, e.recv_win);
  assign rd_move  = replay_move(e.pkt.counter, e.recv_cnt);

  // the window after this packet, from the check's registers: used from
  // two clocks after EMIT_WIN (the first plaintext beat is a clock after it
  // at the earliest, its write-back a clock after that)
  wg_replay_win_t win_up, win_set;
  assign win_up = (e.recv_win << e.win_shift) | wg_replay_win_t'(1);  // c over H
  assign win_set = e.recv_win | (wg_replay_win_t'(1) << e.win_shift);  // H - c

  // the queue entry of the packet being fed, pushed with its last core beat
  assign q_in = '{
          tuser_dst: r.tuser_dst,
          tuser_src: r.tuser_src,
          peer_idx: r.peer_idx,
          peer: r.peer_cfg.peer,
          eth_hdr: r.eth_hdr,
          counter: r.counter,
          core_bytes: r.core_bytes + len16_t'(BEAT_BYTES)
      };

  always_ff @(posedge inp.clk) begin
    if (q_push) begin
      q[q_wr] <= q_in;
    end
  end

  // FSM registers
  always_ff @(negedge inp.rst_n or posedge inp.clk) begin
    if (inp.rst_n == 1'b0) begin
      r.offered    <= 1'b0;
      r.no_sess    <= 1'b0;
      r.no_key     <= 1'b0;
      r.state      <= IDLE;
      r.feed       <= FEED_HDR;
      r.tuser_dst  <= DPE_ADDR_CPU;
      r.tuser_src  <= DPE_ADDR_CPU;
      r.peer_idx   <= '0;
      r.peer_cfg   <= '0;
      r.hdr_k      <= '0;
      r.eth_hdr    <= '0;
      r.counter    <= '0;
      r.fresh      <= 1'b0;
      r.carry      <= '0;
      r.core_bytes <= '0;
      e.emit       <= EMIT_IDLE;
      e.pkt        <= '0;
      e.fresh      <= 1'b0;
      e.newer      <= 1'b0;
      e.win_shift  <= '0;
      e.recv_cnt   <= '0;
      e.recv_win   <= '0;
      e.next_cnt   <= '0;
      e.next_win   <= '0;
      e.win_wb     <= 1'b0;
      e.ip_len     <= '0;
      e.sent       <= '0;
      e.core_done  <= 1'b0;
      e_ok         <= 1'b0;
      e.held       <= '0;
    end
    else begin
      r    <= r_next;
      e    <= e_next;
      e_ok <= e_ok_next;
    end
  end

  // The FSMs: next state and the handshake signals
  always_comb begin
    r_next              = r;
    r_next.offered      = 1'b0;
    e_next              = e;
    e_ok_next           = e_ok;
    q_push              = 1'b0;
    q_pop               = 1'b0;
    done_pkt            = 1'b0;

    piped.tready        = 1'b0;

    to_decrypt.tvalid   = 1'b0;
    to_decrypt.tdata    = '0;
    to_decrypt.tkeep    = '1;
    to_decrypt.tlast    = 1'b0;
    to_decrypt.tuser    = '0;
    to_decrypt.tid      = '0;

    from_decrypt.tready = 1'b0;

    muxed.tvalid        = 1'b0;
    muxed.tdata         = '0;
    muxed.tkeep         = '1;
    muxed.tlast         = 1'b0;
    muxed.tuser         = tuser_out;
    muxed.tid           = e.pkt.peer;  // the peer tag (the AllowedIPs check)

    e_next.win_wb       = 1'b0;  // a pulse
    r_next.no_sess      = 1'b0;  // a pulse
    e_next.next_cnt     = e.newer ? e.pkt.counter : e.recv_cnt;
    e_next.next_win     = e.newer ? win_up : win_set;

    // feed: the peer table read, then the frame into the core
    unique case (r.state)
      IDLE: begin
        if (piped.tvalid) begin
          if (piped.tuser.bypass_stage || piped.tuser.bypass_all) begin
            // between two of emit's frames, or after every packet before it
            if (pass_ok) begin
              r_next.offered = ~piped_hs;
              muxed.tvalid   = 1'b1;
              muxed.tdata    = piped.tdata;
              muxed.tkeep    = piped.tkeep;
              muxed.tlast    = piped.tlast;
              muxed.tuser    = piped.tuser;
              muxed.tid      = piped.tid;
              piped.tready   = muxed.tready;
              if (piped_hs && !piped.tlast) begin
                r_next.state = PASS;
              end
            end
          end
          else if (int'(in_core) < OVERLAP) begin
            // the frame stays in piped until feed takes it
            r_next.tuser_dst = piped.tuser.dst;
            r_next.tuser_src = piped.tuser.src;
            r_next.peer_idx  = piped.tid;
            r_next.state     = PEER_REQ;
          end
        end
      end

      PASS: begin
        muxed.tvalid = piped.tvalid;
        muxed.tdata  = piped.tdata;
        muxed.tkeep  = piped.tkeep;
        muxed.tlast  = piped.tlast;
        muxed.tuser  = piped.tuser;
        muxed.tid    = piped.tid;
        piped.tready = muxed.tready;
        if (piped_hs && piped.tlast) begin
          r_next.state = IDLE;
        end
      end

      // the read goes out in a clock emit leaves the port free
      PEER_REQ: begin
        if (!emit_port) begin
          r_next.state = PEER_RSP;
        end
      end

      PEER_RSP: begin
        r_next.peer_cfg = peer_lkup.rsp;
        r_next.no_key   = ~peer_lkup.rsp.valid | ~|peer_lkup.rsp.key;
        r_next.feed     = FEED_HDR;
        r_next.hdr_k    = '0;
        r_next.state    = FEED;
      end

      FEED: begin
        unique case (r.feed)
          FEED_HDR: begin
            piped.tready = 1'b1;
            if (piped_hs) begin
              if (r.hdr_k == 2'd0) begin
                r_next.eth_hdr = piped.tdata[ETH_W-1:0];
              end
              r_next.hdr_k = r.hdr_k + 2'd1;
              if (piped.tlast) begin
                // too short: nothing for the core, nothing out
                r_next.state = IDLE;
              end
              else if ((r.hdr_k == 2'(IP_LEN_BEAT)) & (be16(
                      piped.tdata, IPV4_TOTAL_LEN_OFFSET % BEAT_BYTES
                  ) > IP_LEN_MAX)) begin
                // more than the core takes: skip it, nothing out
                r_next.feed = FEED_SKIP;
              end
              else if (r.hdr_k == 2'(WG_HDR_BEATS - 1)) begin
                r_next.feed = FEED_WG;
              end
            end
          end

          FEED_WG: begin
            piped.tready = 1'b1;
            if (piped_hs) begin
              r_next.counter    = wg_cnt;
              r_next.fresh      = wg_fresh;
              r_next.carry      = piped.tdata[DPE_DATA_W-1-:CARRY_W];
              r_next.core_bytes = '0;
              r_next.feed       = FEED_DATA;
              if (piped.tlast) begin
                r_next.state = IDLE;
              end
            end
          end

          FEED_DATA: begin
            if (!r.fresh) begin
              // a replay, a counter past the limit or no session: skipped, never fed
              piped.tready = 1'b1;
              if (piped_hs) begin
                r_next.feed    = FEED_SKIP;
                r_next.no_sess = r.no_key;
                if (piped.tlast) begin
                  r_next.state = IDLE;
                end
              end
            end
            else if ((r.core_bytes == '0) & piped.tlast & ~piped.tkeep[WG_HDR_TAIL_BYTES]) begin
              // one core beat in all, the tag alone (a keepalive goes to the
              // CPU, so this one lies in its IPv4 length): the core would
              // give no plaintext, so the frame never reaches it
              piped.tready = 1'b1;
              if (piped_hs) begin
                r_next.state = IDLE;
              end
            end
            else begin
              // the frame's next 16 payload bytes; the core's last beat at
              // the core's limit, whatever follows (core_full)
              to_decrypt.tvalid = piped.tvalid;
              to_decrypt.tdata  = {piped.tdata[HEAD_W-1:0], r.carry};
              to_decrypt.tlast  = (piped.tlast & ~piped.tkeep[WG_HDR_TAIL_BYTES]) | core_full;
              piped.tready      = to_decrypt.tready;
              if (dec_in_hs) begin
                // the last core beat: the packet is in the core, emit's
                // entry into the queue
                q_push            = to_decrypt.tlast;
                r_next.carry      = piped.tdata[DPE_DATA_W-1-:CARRY_W];
                r_next.core_bytes = r.core_bytes + len16_t'(BEAT_BYTES);
                if (core_full) begin
                  r_next.feed = FEED_SKIP;
                  if (piped.tlast) begin
                    r_next.state = IDLE;
                  end
                end
                else if (piped.tlast) begin
                  if (piped.tkeep[WG_HDR_TAIL_BYTES]) begin
                    r_next.feed = FEED_TAIL;
                  end
                  else begin
                    r_next.state = IDLE;
                  end
                end
              end
            end
          end

          FEED_TAIL: begin
            to_decrypt.tvalid = 1'b1;
            to_decrypt.tdata  = beat_t'(r.carry);
            to_decrypt.tlast  = 1'b1;
            if (dec_in_hs) begin
              q_push            = 1'b1;
              r_next.core_bytes = r.core_bytes + len16_t'(BEAT_BYTES);
              r_next.state      = IDLE;
            end
          end

          FEED_SKIP: begin
            piped.tready = 1'b1;
            if (piped_hs && piped.tlast) begin
              r_next.state = IDLE;
            end
          end

          default: r_next.state = IDLE;
        endcase
      end

      default: r_next.state = IDLE;
    endcase

    // emit: the oldest packet's plaintext, once the core has checked its tag
    unique case (e.emit)
      EMIT_IDLE: begin
        if (q_cnt != '0) begin
          q_pop       = 1'b1;
          e_next.pkt  = q[q_rd];
          e_next.emit = EMIT_RD;
        end
      end

      EMIT_RD: e_next.emit = EMIT_CHK;

      // the window as it is now: every packet before this one has written
      // its own back
      EMIT_CHK: begin
        e_next.recv_cnt = peer_lkup.rsp.recv_cnt;
        e_next.recv_win = peer_lkup.rsp.recv_win;
        e_next.emit     = EMIT_WIN;
      end

      EMIT_WIN: begin
        e_next.fresh     = rd_fresh;
        e_next.newer     = rd_move.newer;
        e_next.win_shift = rd_move.shift;
        e_next.emit      = EMIT_FIRST;
      end

      EMIT_FIRST: begin
        // PASS_AHEAD: not while a bypass frame goes out (it starts only
        // when the core has no plaintext for emit)
        if (!PASS_AHEAD || !pass_now) begin
          // the tag checked out, the counter is new: mark it seen (whatever
          // the plaintext holds, as WireGuard does). STREAM: with the core's
          // last beat, below
          if (!STREAM && dec_out_hs && verified && e.fresh) begin
            e_next.win_wb = 1'b1;
          end
          // the feed of this packet is done: the core keeps the plaintext until the tag
          // (STREAM: its last beat only)
          if (tag_bad || !e.fresh || ip_len_first < len16_t'(IPV4_HDR_LEN) ||
              ip_len_first > e.pkt.core_bytes - len16_t'(POLY1305_TAG_LEN)) begin
            from_decrypt.tready = 1'b1;
            if (dec_out_hs) begin
              done_pkt    = from_decrypt.tlast;
              e_next.emit = from_decrypt.tlast ? EMIT_IDLE : EMIT_DROP;
            end
          end
          else begin
            muxed.tvalid        = from_decrypt.tvalid;
            muxed.tdata         = {from_decrypt.tdata[PT_HEAD_W-1:0], e.pkt.eth_hdr};
            from_decrypt.tready = muxed.tready;
            if (dec_out_hs) begin
              e_next.held      = from_decrypt.tdata;
              e_next.ip_len    = ip_len_first;
              e_next.sent      = len16_t'(PT_HEAD_BYTES);
              e_next.core_done = from_decrypt.tlast;
              e_ok_next        = verified;
              e_next.emit      = EMIT_BODY;
            end
          end
        end
      end

      EMIT_BODY: begin
        if (rem <= len16_t'(BEAT_BYTES - PT_HEAD_BYTES) || e.core_done) begin
          if (STREAM && !e.core_done) begin
            // STREAM: the rest is in held, but the core has more (padding
            // past the IPv4 length): the frame's last beat waits for the
            // core's last, the verdict
            e_next.held = beat_t'(e.held[DPE_DATA_W-1:PT_HEAD_W]);
            e_next.emit = EMIT_HOLD;
          end
          else begin
            // the rest is in held (or the core has no more: cut there)
            muxed.tvalid = 1'b1;
            muxed.tdata  = beat_t'(e.held[DPE_DATA_W-1:PT_HEAD_W]);
            muxed.tkeep  = keep_first(rem) & keep_first(len16_t'(BEAT_BYTES - PT_HEAD_BYTES));
            muxed.tlast  = 1'b1;
            if (STREAM) begin
              muxed.tuser.bad = ~e_ok;  // only STREAM marks: else untouched
            end
            if (muxed_hs) begin
              done_pkt    = e.core_done;
              e_next.emit = e.core_done ? EMIT_IDLE : EMIT_DROP;
            end
          end
        end
        else if (STREAM && rem <= len16_t'(BEAT_BYTES) && !from_decrypt.tlast) begin
          // STREAM: the frame's last beat, not the core's: take the core's
          // beat into it and hold it for the verdict
          from_decrypt.tready = 1'b1;
          if (dec_out_hs) begin
            e_next.held = {from_decrypt.tdata[PT_HEAD_W-1:0], e.held[DPE_DATA_W-1:PT_HEAD_W]};
            e_next.emit = EMIT_HOLD;
          end
        end
        else begin
          muxed.tvalid = from_decrypt.tvalid;
          muxed.tdata  = {from_decrypt.tdata[PT_HEAD_W-1:0], e.held[DPE_DATA_W-1:PT_HEAD_W]};
          muxed.tkeep  = keep_first(rem);
          muxed.tlast  = rem <= len16_t'(BEAT_BYTES);
          if (STREAM) begin
            muxed.tuser.bad = muxed.tlast & ~verified;
          end
          from_decrypt.tready = muxed.tready;
          if (dec_out_hs) begin
            e_next.held      = from_decrypt.tdata;
            e_next.sent      = e.sent + len16_t'(BEAT_BYTES);
            e_next.core_done = from_decrypt.tlast;
            e_ok_next        = verified;
            if (muxed.tlast) begin
              done_pkt    = from_decrypt.tlast;
              e_next.emit = from_decrypt.tlast ? EMIT_IDLE : EMIT_DROP;
            end
          end
        end
      end

      EMIT_DROP: begin
        from_decrypt.tready = 1'b1;
        if (dec_out_hs && from_decrypt.tlast) begin
          done_pkt    = 1'b1;
          e_next.emit = EMIT_IDLE;
        end
      end

      // STREAM: the frame's last beat in held; the core's beats up to its
      // last (the padding past the IPv4 length) go first, then the beat,
      // tuser.bad if the tag did not check out. Without STREAM never entered
      // (as default)
      EMIT_HOLD: begin
        if (!STREAM) begin
          e_next.emit = EMIT_IDLE;
        end
        else if (!e.core_done) begin
          from_decrypt.tready = 1'b1;
          if (dec_out_hs) begin
            e_next.core_done = from_decrypt.tlast;
            e_ok_next        = verified;
          end
        end
        else begin
          muxed.tvalid    = 1'b1;
          muxed.tdata     = e.held;
          muxed.tkeep     = keep_first(rem);
          muxed.tlast     = 1'b1;
          muxed.tuser.bad = ~e_ok;
          if (muxed_hs) begin
            done_pkt    = 1'b1;
            e_next.emit = EMIT_IDLE;
          end
        end
      end

      default: e_next.emit = EMIT_IDLE;
    endcase

    // STREAM: the verdict comes with the core's last beat, in whichever
    // state emit takes it (FIRST, BODY, DROP, HOLD): a good tag on a fresh
    // counter marks the counter seen; a bad tag never does
    if (STREAM && dec_out_hs && from_decrypt.tlast && verified && e.fresh) begin
      e_next.win_wb = 1'b1;
    end
  end

  assign idle = (r.state == IDLE) & ~piped.tvalid & ~outp.tvalid & emit_done;
  assign drop_nosession = r.no_sess;
  // the peer table port: emit's read and write-back first, else feed's read
  assign peer_lkup.req = '{
          idx: emit_port ? e.pkt.peer_idx : r.peer_idx,
          new_recv_cnt: e.next_cnt,
          new_recv_win: e.next_win,
          update_recv: e.win_wb
      };

  // the core's key and nonce: the packet being fed (the core: outside, on
  // to_decrypt/from_decrypt)
  assign core_key = r.peer_cfg.key;
  assign core_nonce = {r.counter, 32'd0};

`ifdef SIM_ONLY
  // the queue never overflows: a packet starts only with room in the core
  always_ff @(negedge inp.rst_n or posedge inp.clk) begin
    if (inp.rst_n == 1'b1) begin
      assert (!(q_push && int'(q_cnt) == OVERLAP))
      else begin
        $error("dpe_wg_decryptor: queue overflow");
      end
      assert (int'(in_core) <= OVERLAP)
      else begin
        $error("dpe_wg_decryptor: %0d packets in the core", in_core);
      end
    end
  end

  // the core netlist matches STREAM (top_pkg's core profile): a holding core
  // (wait_to_verify) gives the verdict on every beat of a packet, the
  // streaming one (build.py --decrypt-stream) on its last beat only, 0 before
  logic sim_mid;  // a packet's beat came, not its last
  logic sim_ver;  // the verdict on that packet's beats so far
  always_ff @(negedge inp.rst_n or posedge inp.clk) begin
    if (inp.rst_n == 1'b0) begin
      sim_mid <= 1'b0;
      sim_ver <= 1'b0;
    end
    else begin
      if (dec_out_hs) begin
        sim_mid <= ~from_decrypt.tlast;
        sim_ver <= verified;
      end
      if (STREAM) begin
        assert (!(from_decrypt.tvalid && !from_decrypt.tlast && verified))
        else begin
          $error("dpe_wg_decryptor: STREAM, %s",
                 "a verdict before a packet's last beat: a core built without --decrypt-stream");
        end
      end
      else begin
        assert (!(from_decrypt.tvalid && sim_mid && verified != sim_ver))
        else begin
          $error("dpe_wg_decryptor: %s",
                 "the verdict changes within a packet: a --decrypt-stream core needs STREAM");
        end
      end
    end
  end
`endif

  // Input pipeline
  dpe_if_pipeline #(
      .LENGTH (1)
  ) u_dpe_if_pipeline_input (
      .inp  (inp),
      .outp (piped)
  );

  // Output skid buffer
  dpe_if_skid_buffer u_dpe_if_skid_buffer_output (
      .inp  (muxed),
      .outp (outp)
  );
endmodule

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
