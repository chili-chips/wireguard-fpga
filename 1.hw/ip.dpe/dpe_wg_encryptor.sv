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
//   DPE WireGuard Encryptor. In: an Ethernet frame that carries an IPv4
//   packet, tid = its peer. Out: the WireGuard transport-data frame to that
//   peer: Ethernet, IPv4, UDP and WireGuard headers (58 bytes), then the
//   IPv4 packet, zero-padded to 16-byte blocks and ChaCha20-Poly1305
//   encrypted, then its 16-byte tag.
//
//   Up to OVERLAP packets in the core at once: the core takes key and nonce
//   with each packet's first beat (#32), so the next packet goes in while
//   this one waits for its tag. Two FSMs, each on its own packet:
//   - feed: takes the frame's first beat (the Ethernet header) as it reads
//     the peer table, then frame beats into the core. A core
//     beat is the IPv4 packet's next 16 bytes: 2 from the frame beat
//     before, 14 from this one (the Ethernet header is 14 bytes). Bytes
//     past the IPv4 total length go in as zero; frame beats past the last
//     block are dropped. A frame whose IPv4 total length is under 20, or
//     too long for the core once padded (over AEAD_MAX_PT_BYTES), is
//     dropped whole, nothing out. With the packet's first core beat, what
//     emit needs (headers, length) goes into a queue, in packet order.
//   - emit: takes the oldest packet from the queue: 3 header beats, then
//     the header tail (10 bytes) with the ciphertext's first 6 bytes, then
//     the ciphertext and tag shifted by 6. The next packet follows at once.
//   A new packet starts its feed (the peer table read) only with fewer than
//   OVERLAP packets in the core (fed, their tags not yet out of it) and
//   fewer than OVERLAP in the queue (fed, not yet emitting). Every beat
//   moves on its own handshake, so stalls on either side change only the
//   timing.
//
//   A frame that passes (bypass: not to be encrypted) goes out between two
//   frames of emit, ahead of packets still in the core (PASS_AHEAD, the
//   default; else it waits until every packet before it is out). Emit has
//   the output first and keeps it to the frame's end. With PASS_AHEAD, the
//   core's ciphertext and tag go into a frame buffer first (FRAME_BEATS),
//   and emit starts a frame only when its tag is in; between two frames of
//   emit, a waiting passing frame goes first (pass_turn). So a passing
//   frame waits at most for one frame going out at a beat a clock, never
//   for a tag still in the core (the MAC's Finish), and emit for at most one
//   passing frame. Without PASS_AHEAD nothing passes, so emit starts with
//   the core's first ciphertext beat, no buffer. So the encrypted frames
//   keep their order, and the passing ones theirs. A flow
//   (an IPv4 5-tuple) is routed by its destination, so all its frames take
//   one of the two paths and keep their order; only frames the route or TTL
//   sends elsewhere (to the CPU: TTL 1, our address) can pass frames of
//   their flow, which the CPU answers anyway. Frames of different flows may
//   change order, which IPv4 allows; so may packets to one peer, which take
//   their counters in the order they are encrypted.
//
//   Each packet takes the next send_cnt as its nonce counter and writes
//   send_cnt + 1 back at once, in the clock after the peer table's answer,
//   so the next packet of that peer reads the new value (its read goes out
//   in IDLE, after that clock): no nonce is used
//   twice, however many of its packets are in the core. So send_cnt (the
//   CSR) counts packets started, not packets sent, and a frame dropped
//   later (a bad IPv4 length) has used its counter: counters only need to
//   be unique and rising (decided 2026-12-06).
//
//   An entry whose valid bit is clear (#105), whose encrypt key is all
//   zero (a backstop: valid is the authority), or entry 0 (never a peer,
//   #97: the firmware's drop routes point at it), has no session (never
//   written, being written, or removed by the firmware): its frames are
//   dropped whole, nothing out and nothing into the core, but send_cnt
//   still counts them, so the firmware sees the demand and starts a
//   handshake; drop_nosession pulses for each (csr.dpe_drops.tx_nosession).
//   The test is registered as the peer table answers (no_key), from the
//   same read as the key, and acts before the first core beat.
//
//   The peer table answers a synchronous read: peer_lkup.rsp is valid in
//   the clock after peer_lkup.req.idx (LUTRAM, then a register). In IDLE,
//   idx is the tid of the frame in piped, so a frame's read goes out as feed takes its
//   first beat, and the answer is registered while its second beat waits:
//   its first core beat goes in 2 clocks after its first frame beat. Else
//   idx is the packet's own (the send_cnt write-back).
//
//   STREAM (streaming decrypt, top_pkg STREAM_DECRYPT): a frame to encrypt
//   may end with tuser.bad (the decryptor sent its plaintext before the tag
//   check, and the tag did not check out; routed back into the tunnel, a
//   hairpin). Its encrypted frame then ends with tuser.bad too, so the frame
//   FIFO after it drops it: a forged packet never leaves with a valid tag
//   for another peer. Its counter is used. The frame's mark is known only
//   at its tlast, which may come after the packet's last core beat (bytes
//   past the IPv4 length): each queued packet's mark goes into a queue of
//   its own (vq), in packet order, once both are in, and emit's last beat
//   waits for it.
//
//   The ChaCha20-Poly1305 core is outside, on the core_* ports: dpe_switch
//   connects one core shared by both directions (encrypt_* side), the
//   block bench (4.sim/rtl/dpe_wg_encryptor) a standalone encrypt core.
//   core_key and core_nonce are the fed packet's, from its peer table read
//   until the next packet's: valid with its first core beat, as the core
//   takes them.
//==========================================================================

module dpe_wg_encryptor
  import dpe_pkg::*;
  import net_pkg::*;
#(
    // packets in the core at once, at least 1. 1: one at a time (the next
    // waits for the tag): the least area, about 2x slower for full-size
    // packets. More: up to the core's own rate, one queue entry (about 320
    // bits of LUTRAM) each
    parameter int OVERLAP    = DPE_OVERLAP,
    // A frame that passes (bypass) may leave before packets that came
    // before it and are still in the core (1), or waits for them (0).
    // 1 (default, DPE_PASS_AHEAD in dpe_pkg): mixed traffic (encrypt and
    //    decrypt packets alternating) overlaps too: 100 clocks a frame at
    //    1420 B, 8.4 at 20 B, against 184 and 41; it costs the frame buffer
    //    (FRAME_BEATS). Safe: the packets to encrypt keep their order among
    //    themselves, and so do the passing frames; an IPv4 flow (5-tuple)
    //    takes one of the two paths, so it keeps its order, but for its
    //    frames that go to the CPU (TTL 1, our address: see the header), which
    //    may pass it. Frames of different flows change order, which IPv4
    //    allows. So a packet to a peer may take a later counter than one that
    //    came earlier (a hairpin still being decrypted): counters stay unique
    //    and rising in the order sent, all WireGuard asks. The system bench
    //    checks exactly that (sys_check.py flow_order).
    // 0: every frame leaves in the order it came, and mixed traffic goes one
    //    packet at a time through each block.
    parameter bit PASS_AHEAD = DPE_PASS_AHEAD,
    // streaming decrypt (top_pkg STREAM_DECRYPT): 1, a frame marked bad at
    // its tlast (tuser.bad) leaves encrypted with the mark (see the header).
    // 0 (default): no frame in is marked, nothing to carry
    parameter bit STREAM     = 1'b0
) (
    axis_if.s_axis       inp,
    axis_if.m_axis       outp,

    output logic         idle,
    output logic         drop_nosession,  // a frame dropped: no session (a pulse)

    // the peer table: req peer_req_t, rsp the packet's peer (wg_peer_cfg_t), in
    // the clock after the request (idx)
    lkup_if.m_lkup       peer_lkup,

    // the core (encrypt_*): key and nonce of the packet being fed, valid with
    // its first beat; the nonce is 4 zero bytes, then the counter
    // (little-endian; byte 0 in [7:0])
    output logic [255:0] core_key,
    output logic [ 95:0] core_nonce,
    axis_if.m_axis       to_encrypt,      // plaintext blocks (encrypt_s_axis)
    axis_if.s_axis       from_encrypt     // ciphertext, then the tag (encrypt_m_axis)
);

  if (OVERLAP < 1) begin : g_bad_overlap
    $error("dpe_wg_encryptor: OVERLAP = %0d, at least 1", OVERLAP);
  end

  typedef enum logic [1:0] {
    IDLE,  // wait for a frame; a bypass frame passes when emit lets it; a
           // frame to encrypt: its first beat is taken, its peer read
    PASS,  // the rest of a bypass frame
    FEED   // the frame's beats into the core
  } state_t;

  typedef enum logic {
    FEED_DATA,  // one core beat per frame beat, then zero-padding beats
    FEED_DRAIN  // frame beats past the last block
  } feed_t;

  typedef enum logic [2:0] {
    EMIT_IDLE,   // take the next packet from the queue
    EMIT_HDR_0,
    EMIT_HDR_1,
    EMIT_HDR_2,
    EMIT_TAIL,   // header tail, then the ciphertext's first bytes
    EMIT_BODY,   // the ciphertext and the tag, shifted by 6 bytes
    EMIT_LAST    // the tag's last 10 bytes
  } emit_t;

  // The last header beat holds the headers' last WG_HDR_TAIL_BYTES bytes,
  // then the first bytes of the encrypted payload
  localparam int PAYLOAD_HEAD_W = 8 * (BEAT_BYTES - WG_HDR_TAIL_BYTES);            // 48
  // a core beat takes this many bytes from the frame beat before
  localparam int CARRY_BYTES    = BEAT_BYTES - ETH_HDR_LEN;                        // 2
  localparam int CARRY_W        = 8 * CARRY_BYTES;
  // the frame buffer (PASS_AHEAD): the core's beats of 2 packets of the most
  // ciphertext (AEAD_MAX_PT_BYTES and the tag: 128 beats each), so the next
  // one comes in while one goes out. 256 x 129 bits: block RAM
  localparam int FRAME_BEATS    = 2 * (int'(AEAD_MAX_PT_BYTES) / BEAT_BYTES + 1);  // 256
  // the queue: an entry per packet fed and not yet emitting, in the core or
  // in the frame buffer: OVERLAP entries (twice as many measured the same)
  localparam int QA_W           = (OVERLAP > 1) ? $clog2(OVERLAP) : 1;
  typedef logic [QA_W-1:0] q_addr_t;
  typedef logic [$clog2(OVERLAP+1)-1:0] q_cnt_t;  // 0 to OVERLAP

  // what emit needs of a packet: its frame's headers and its length
  typedef struct packed {
    dpe_addr_t     tuser_dst;    // [315:313]
    dpe_addr_t     tuser_src;    // [312:310]
    dpe_peer_idx_t peer_idx;     // [309:304] tid out
    mac_addr_t     local_mac;    // [303:256]
    ipv4_addr_t    local_ip;     // [255:224]
    udp_port_t     local_port;   // [223:208]
    mac_addr_t     remote_mac;   // [207:160]
    ipv4_addr_t    remote_ip;    // [159:128]
    udp_port_t     remote_port;  // [127:112]
    wg_receiver_t  remote_id;    // [111:80]
    wg_counter_t   counter;      // [79:16] the nonce counter: send_cnt at the read
    len16_t        out_len;      // [15:0]  the outer IPv4 total length
  } pkt_t;

  // feed's registers: r, and r_next, what they hold in the next clock
  typedef struct packed {
    logic               offered;          // [677]   a bypass beat is on muxed, not taken
    logic               no_key;           // [676]   no session: not valid, or no encrypt key
    state_t             state;            // [675:674]
    feed_t              feed;             // [673]
    logic               peer_rd;          // [672]   peer_lkup.rsp is the packet's: take it
    dpe_addr_t          tuser_dst;        // [671:669]
    dpe_addr_t          tuser_src;        // [668:666]
    dpe_peer_idx_t      peer_idx;         // [665:660]
    wg_peer_cfg_t       peer_cfg;         // [659:115] the packet's peer, from the peer table
    wg_counter_t        new_send_cnt;     // [114:51]
    logic               update_send_cnt;  // [50]
    logic [CARRY_W-1:0] carry;            // [49:34] the frame beat before: its last bytes
    logic               in_done;          // [33]    the frame's last beat is in
    logic               have_len;         // [32]    ip_len holds the IPv4 total length
    len16_t             ip_len;           // [31:16]
    len16_t             fed;              // [15:0]  IPv4 bytes into the core so far
  } regs_t;
  regs_t r, r_next;

  // emit's registers
  typedef struct packed {
    logic  pass_turn;  // [447]   a passing frame goes before emit's next frame
    emit_t emit;       // [446:444]
    pkt_t  pkt;        // [443:128] the packet being emitted
    beat_t held;       // [127:0] the core beat out before this one
  } emit_regs_t;
  emit_regs_t e, e_next;

  // the queue: one entry per packet fed and not yet emitting (LUTRAM, data:
  // no reset)
  pkt_t q[OVERLAP];
  logic q_push, q_pop;  // a packet in; out to emit
  logic tag_out;  // a packet's tag out of the core
  pkt_t q_in;

  // the next queue address, wrapping at OVERLAP
  function automatic q_addr_t q_next(q_addr_t a);
    return (int'(a) == OVERLAP - 1) ? '0 : a + 1'b1;
  endfunction

  // the queue's pointers and counts
  q_addr_t q_wr, q_rd;  // the entry the next packet takes; the oldest
  q_cnt_t q_cnt;  // packets in the queue
  q_cnt_t in_core;  // packets in the core: fed, their tags not out of it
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
      in_core <= in_core + q_cnt_t'(q_push) - q_cnt_t'(tag_out);
    end
  end

  // The headers of the outgoing frame. The routing table holds MAC, IP and
  // UDP port in bus byte order (wire byte 0 in [7:0]): bswap*() gives their
  // natural values. Receivers check the IPv4 header checksum, so it is
  // filled in; the UDP checksum may be 0 (none). The outer length comes
  // from the queue, its sum done at the push: the checksum's carry chains
  // are a long enough path from the queue entry
  ipv4_hdr_t ip_hdr;
  always_comb begin
    ip_hdr = '{
        version: IPV4_VERSION,
        ihl: IPV4_IHL,
        dscp_ecn: '0,
        total_len: e.pkt.out_len,
        id: '0,
        flags_frag: '0,
        ttl: IPV4_TTL,
        proto: IP_PROTO_UDP,
        checksum: '0,
        src: bswap32(e.pkt.local_ip),
        dst: bswap32(e.pkt.remote_ip)
    };
    ip_hdr.checksum = ipv4_checksum(ip_hdr);
  end

  wg_frame_bytes_t hdr;
  assign hdr = wg_frame_bytes(
      '{
          eth: '{
              dst: bswap48(e.pkt.remote_mac),
              src: bswap48(e.pkt.local_mac),
              ethertype: ETHERTYPE_IPV4
          },
          ipv4: ip_hdr,
          udp: '{
              src_port: bswap16(e.pkt.local_port),
              dst_port: bswap16(e.pkt.remote_port),
              len: e.pkt.out_len - len16_t'(IPV4_HDR_LEN),
              checksum: '0
          },
          wg: '{msg_type: WG_TYPE_DATA, receiver: e.pkt.remote_id, counter: e.pkt.counter}
      }
  );

  // the headers' last WG_HDR_TAIL_BYTES bytes, in bus order: the low bytes of the
  // last header beat
  typedef logic [8*WG_HDR_TAIL_BYTES-1:0] hdr_tail_t;
  hdr_tail_t hdr_tail;
  assign hdr_tail = hdr_tail_t'(hdr_beat(hdr, WG_FRAME_HDR_LEN / BEAT_BYTES));

  // STREAM: the mark of emit's packet (g_stream, below)
  logic       v_any;  // emit's packet has its mark (always without STREAM)
  logic       v_bad;  // ... and it is bad

  dpe_tuser_t tuser_out;
  assign tuser_out = '{
          bad: 1'b0,  // STREAM: the frame's mark, on its last beat (EMIT_LAST)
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

  // the core's ciphertext and tag as emit takes them: from the frame buffer
  // (PASS_AHEAD: a frame's first beat only once its tag is in), or straight
  // from the core
  axis_if #(
      .DATA_W (DPE_DATA_W),
      .ID_W   (DPE_ID_W),
      .user_t (dpe_tuser_t)
  ) ct (
      .clk   (inp.clk),
      .rst_n (inp.rst_n)
  );

  logic  piped_hs, enc_in_hs, ct_hs, muxed_hs;
  assign piped_hs  = piped.tvalid & piped.tready;
  assign enc_in_hs = to_encrypt.tvalid & to_encrypt.tready;
  assign ct_hs     = ct.tvalid & ct.tready;
  assign muxed_hs  = muxed.tvalid & muxed.tready;
  assign tag_out   = from_encrypt.tvalid & from_encrypt.tready & from_encrypt.tlast;

  // nothing in the core, the frame buffer or the queue, emit idle: a bypass
  // frame may pass (every packet fed is in the queue or being emitted)
  logic  emit_done;
  assign emit_done = (q_cnt == '0) & (e.emit == EMIT_IDLE);

  // emit has the output: inside a frame, or starting one (its first beat is
  // there)
  logic  emit_out;
  assign emit_out = (e.emit != EMIT_IDLE) & ((e.emit != EMIT_HDR_0) | ct.tvalid);

  // a bypass frame may start now; it has the output (pass_now)
  logic pass_ok, pass_now;
  // offered: a bypass beat is on muxed, not taken yet: it stays (AXI-Stream)
  // pass_turn: after a frame of emit, a waiting passing frame goes first, also
  // when emit's next frame is already whole (emit then waits in EMIT_HDR_0,
  // nothing of it out yet)
  assign pass_ok = PASS_AHEAD
                 ? (~emit_out | r.offered | ((e.emit == EMIT_HDR_0) & e.pass_turn))
                 : emit_done;
  assign pass_now = (r.state == PASS) | ((r.state == IDLE) & piped.tvalid &
      (piped.tuser.bypass_stage | piped.tuser.bypass_all) & pass_ok);

  // a frame to encrypt starts its feed now: its first beat is taken, and
  // its peer read (peer_lkup.req.idx = its tid) goes out. Only with room
  // for it in the core and the queue
  logic start;
  assign start = (r.state == IDLE)
               & piped.tvalid
               & ~(piped.tuser.bypass_stage | piped.tuser.bypass_all)
               & (int'(in_core) < OVERLAP)
               & (int'(q_cnt) < OVERLAP);

  // the IPv4 total length, as soon as the frame beat with it is here (an
  // implausible frame of 16 bytes or less: 0)
  len16_t ip_len_now;
  assign ip_len_now = r.have_len ? r.ip_len : r.in_done ? '0 : be16(
      piped.tdata, IPV4_TOTAL_LEN_OFFSET
  );

  len16_t ip_padded;  // the bytes into the core
  assign ip_padded = wg_padded_len(ip_len_now);

  // the queue entry of the packet being fed, pushed with its first core beat
  assign q_in = '{
          tuser_dst: r.tuser_dst,
          tuser_src: r.tuser_src,
          peer_idx: r.peer_idx,
          local_mac: r.peer_cfg.local_mac,
          local_ip: r.peer_cfg.local_ip,
          local_port: r.peer_cfg.local_port,
          remote_mac: r.peer_cfg.remote_mac,
          remote_ip: r.peer_cfg.remote_ip,
          remote_port: r.peer_cfg.remote_port,
          remote_id: r.peer_cfg.remote_id,
          counter: r.peer_cfg.send_cnt,
          out_len: ip_padded + WG_IPV4_OVERHEAD
      };

  always_ff @(posedge inp.clk) begin
    if (q_push) begin
      q[q_wr] <= q_in;
    end
  end

  // FSM registers
  always_ff @(negedge inp.rst_n or posedge inp.clk) begin
    if (inp.rst_n == 1'b0) begin
      r.offered         <= 1'b0;
      r.no_key          <= 1'b0;
      r.state           <= IDLE;
      r.feed            <= FEED_DATA;
      r.peer_rd         <= 1'b0;
      r.tuser_dst       <= DPE_ADDR_CPU;
      r.tuser_src       <= DPE_ADDR_CPU;
      r.peer_idx        <= '0;
      r.peer_cfg        <= '0;
      r.new_send_cnt    <= '0;
      r.update_send_cnt <= 1'b0;
      r.carry           <= '0;
      r.in_done         <= 1'b0;
      r.have_len        <= 1'b0;
      r.ip_len          <= '0;
      r.fed             <= '0;
      e.pass_turn       <= 1'b0;
      e.emit            <= EMIT_IDLE;
      e.pkt             <= '0;
      e.held            <= '0;
    end
    else begin
      r <= r_next;
      e <= e_next;
    end
  end

  // The FSMs: next state and the handshake signals
  always_comb begin
    r_next                 = r;
    r_next.offered         = 1'b0;
    r_next.peer_rd         = 1'b0;
    r_next.update_send_cnt = 1'b0;
    e_next                 = e;
    q_push                 = 1'b0;
    q_pop                  = 1'b0;

    piped.tready           = 1'b0;

    to_encrypt.tvalid      = 1'b0;
    to_encrypt.tdata       = '0;
    to_encrypt.tkeep       = '1;
    to_encrypt.tlast       = 1'b0;
    to_encrypt.tuser       = '0;
    to_encrypt.tid         = '0;

    ct.tready              = 1'b0;

    muxed.tvalid           = 1'b0;
    muxed.tdata            = '0;
    muxed.tkeep            = '1;
    muxed.tlast            = 1'b0;
    muxed.tuser            = tuser_out;
    muxed.tid              = e.pkt.peer_idx;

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
          else if (start) begin
            // its first beat (the Ethernet header): keep its last 2 bytes
            // (IPv4 bytes 0, 1); its peer is read now (peer_lkup.req.idx)
            piped.tready     = 1'b1;
            r_next.tuser_dst = piped.tuser.dst;
            r_next.tuser_src = piped.tuser.src;
            r_next.peer_idx  = piped.tid;
            r_next.peer_rd   = 1'b1;
            r_next.carry     = piped.tdata[DPE_DATA_W-1-:CARRY_W];
            r_next.in_done   = piped.tlast;
            r_next.have_len  = 1'b0;
            r_next.fed       = '0;
            r_next.feed      = FEED_DATA;
            r_next.state     = FEED;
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

      FEED: begin
        unique case (r.feed)
          FEED_DATA: begin
            if (r.peer_rd) begin
              // the peer table's answer, in the clock after the read (start):
              // the core's first beat waits for it (key, counter, no_key)
              r_next.peer_cfg        = peer_lkup.rsp;
              // entry 0 is never a peer (#97): no session, whatever it holds
              // (the firmware's drop routes point at it)
              r_next.no_key          = ~peer_lkup.rsp.valid | ~|peer_lkup.rsp.key | ~|r.peer_idx;
              // this packet's counter is send_cnt: the next one gets send_cnt
              // + 1, also a frame without a session (counted, so the firmware
              // starts a handshake)
              r_next.new_send_cnt    = peer_lkup.rsp.send_cnt + 1;
              r_next.update_send_cnt = 1'b1;
            end
            else if (r.no_key) begin
              // no session: drop it, nothing out (counted with its answer)
              r_next.feed = FEED_DRAIN;
              if (r.in_done) begin
                r_next.state = IDLE;
              end
            end
            else if (~r.have_len & (r.in_done | piped.tvalid) &
                ((ip_len_now < len16_t'(IPV4_HDR_LEN)) | (ip_len_now > AEAD_MAX_PT_BYTES))) begin
              // implausible, or more than the core takes: drop it, nothing
              // out (nothing is queued for emit yet)
              r_next.feed = FEED_DRAIN;
              if (r.in_done) begin
                r_next.state = IDLE;
              end
            end
            else begin
              // the IPv4 packet's next 16 bytes; past its end, zeros
              to_encrypt.tvalid = r.in_done | piped.tvalid;
              to_encrypt.tdata = keep_bytes(
                r.in_done ? beat_t'(r.carry) : {piped.tdata[DPE_DATA_W-CARRY_W-1:0], r.carry},
                keep_first(
                  ip_len_now - r.fed)
              );
              to_encrypt.tlast = (r.fed + len16_t'(BEAT_BYTES)) >= ip_padded;
              piped.tready = ~r.in_done & to_encrypt.tready;
              if (enc_in_hs) begin
                // the first core beat: the packet is in the core, emit's
                // entry (with the length) into the queue
                q_push          = ~r.have_len;
                r_next.fed      = r.fed + len16_t'(BEAT_BYTES);
                r_next.ip_len   = ip_len_now;
                r_next.have_len = 1'b1;
                r_next.carry    = r.in_done ? '0 : piped.tdata[DPE_DATA_W-1-:CARRY_W];
                r_next.in_done  = r.in_done | piped.tlast;
                if (to_encrypt.tlast) begin
                  r_next.feed = FEED_DRAIN;
                  if (r_next.in_done) begin
                    r_next.state = IDLE;
                  end
                end
              end
            end
          end

          FEED_DRAIN: begin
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

    // emit: the oldest packet's headers, then the core's beats
    unique case (e.emit)
      EMIT_HDR_0: begin
        // PASS_AHEAD: once its frame is in the frame buffer (ct.tvalid), and
        // not while a bypass frame goes out
        if (!PASS_AHEAD || (ct.tvalid && !pass_now)) begin
          muxed.tvalid = 1'b1;
          muxed.tdata  = hdr_beat(hdr, 0);
          if (muxed_hs) begin
            e_next.emit = EMIT_HDR_1;
          end
        end
      end

      EMIT_HDR_1: begin
        muxed.tvalid = 1'b1;
        muxed.tdata  = hdr_beat(hdr, 1);
        if (muxed_hs) begin
          e_next.emit = EMIT_HDR_2;
        end
      end

      EMIT_HDR_2: begin
        muxed.tvalid = 1'b1;
        muxed.tdata  = hdr_beat(hdr, 2);
        if (muxed_hs) begin
          e_next.emit = EMIT_TAIL;
        end
      end

      EMIT_TAIL, EMIT_BODY: begin
        muxed.tvalid = ct.tvalid;
        muxed.tdata = {
          ct.tdata[PAYLOAD_HEAD_W-1:0],
          (e.emit == EMIT_TAIL) ? hdr_tail : e.held[DPE_DATA_W-1:PAYLOAD_HEAD_W]
        };
        ct.tready = muxed.tready;
        if (ct_hs) begin
          e_next.held = ct.tdata;
          e_next.emit = ct.tlast ? EMIT_LAST : EMIT_BODY;
        end
      end

      EMIT_LAST: begin
        // STREAM: once the frame's mark is in (v_any; always without STREAM)
        if (v_any) begin
          muxed.tvalid = 1'b1;
          muxed.tdata  = beat_t'(e.held[DPE_DATA_W-1:PAYLOAD_HEAD_W]);
          muxed.tkeep  = keep_first(len16_t'(WG_HDR_TAIL_BYTES));
          muxed.tlast  = 1'b1;
          if (STREAM) begin
            muxed.tuser.bad = v_bad;  // only STREAM marks: else untouched
          end
          if (muxed_hs) begin
            e_next.pass_turn = 1'b1;
            e_next.emit      = EMIT_IDLE;
          end
        end
      end

      default: e_next.emit = EMIT_IDLE;  // EMIT_IDLE: the next packet, below
    endcase

    // a passing frame is out: emit's turn again
    if (pass_now && piped_hs && piped.tlast) begin
      e_next.pass_turn = 1'b0;
    end

    // the next packet from the queue, also in the clock its predecessor's
    // last beat goes out (no clock in EMIT_IDLE between two packets)
    if ((e_next.emit == EMIT_IDLE) && (q_cnt != '0)) begin
      q_pop       = 1'b1;
      e_next.pkt  = q[q_rd];
      e_next.emit = EMIT_HDR_0;
    end
  end

  assign idle = (r.state == IDLE) & ~piped.tvalid & ~outp.tvalid & emit_done;
  // a frame without a session counts in send_cnt as it is dropped: the
  // write-back in the clock after the peer table's answer, with no_key from
  // the same read
  assign drop_nosession = r.update_send_cnt & r.no_key;
  // the peer table's read: in IDLE the frame in piped (its read goes out as
  // feed takes its first beat; a read for a frame that does not start is
  // never used), else the packet's own entry (the send_cnt write-back). A
  // mux of two registers on the address: the answer stays registered
  assign peer_lkup.req = '{
          idx: (r.state == IDLE) ? piped.tid : r.peer_idx,
          new_send_cnt: r.new_send_cnt,
          update_send_cnt: r.update_send_cnt
      };

  // the core's key and nonce: the packet being fed (the core: outside, on
  // to_encrypt/from_encrypt)
  assign core_key = r.peer_cfg.key;
  assign core_nonce = {r.peer_cfg.send_cnt, 32'd0};

  // STREAM: the marks of the queued packets (see the header), one each in
  // packet order: in once the packet is queued (its first core beat) and its
  // frame's tlast is in, whichever comes last; out with emit's last beat.
  // Packets queued and the one emitting: at most OVERLAP + 1
  if (STREAM) begin : g_stream
    localparam int VQ   = OVERLAP + 1;
    localparam int VA_W = $clog2(VQ);
    typedef logic [VA_W-1:0] v_addr_t;
    typedef logic [$clog2(VQ+1)-1:0] v_cnt_t;  // 0 to VQ

    function automatic v_addr_t v_next(v_addr_t a);
      return (int'(a) == VQ - 1) ? '0 : a + 1'b1;
    endfunction

    logic vq[VQ];  // the marks (data: no reset)
    v_addr_t v_wr, v_rd;
    v_cnt_t v_cnt;
    logic   in_end;  // the fed frame's tlast goes in now
    logic v_push, v_in, v_pop;

    assign in_end = piped_hs & piped.tlast & (r.state == FEED);
    // queued now with its tlast going in, or its tlast after it was queued.
    // Its tlast is never in before it is queued: a frame whose tlast came
    // with its first beat has no IPv4 length, so it is dropped, never queued
    assign v_push = (q_push & r_next.in_done) | (in_end & r.have_len);
    assign v_in   = piped.tuser.bad;
    assign v_pop  = (e.emit == EMIT_LAST) & muxed_hs;
    assign v_any  = (v_cnt != '0);
    assign v_bad  = vq[v_rd];

    always_ff @(negedge inp.rst_n or posedge inp.clk) begin
      if (inp.rst_n == 1'b0) begin
        v_wr  <= '0;
        v_rd  <= '0;
        v_cnt <= '0;
      end
      else begin
        if (v_push) begin
          v_wr <= v_next(v_wr);
        end
        if (v_pop) begin
          v_rd <= v_next(v_rd);
        end
        v_cnt <= v_cnt + v_cnt_t'(v_push) - v_cnt_t'(v_pop);
      end
    end
    always_ff @(posedge inp.clk) begin
      if (v_push) begin
        vq[v_wr] <= v_in;
      end
    end

`ifdef SIM_ONLY
    always_ff @(negedge inp.rst_n or posedge inp.clk) begin
      if (inp.rst_n == 1'b1) begin
        assert (!(v_push && !v_pop && int'(v_cnt) == VQ))
        else begin
          $error("dpe_wg_encryptor: mark queue overflow");
        end
      end
    end
`endif
  end
  else begin : g_no_stream
    assign v_any = 1'b1;
    assign v_bad = 1'b0;
  end

  // the core's beats to emit: through the frame buffer (PASS_AHEAD), or
  // straight
  if (PASS_AHEAD) begin : g_frame_buffer
    // frame mode: a frame's first beat goes out only once its tlast (the
    // tag) is in. A frame never exceeds the buffer (FRAME_BEATS: 2 of the
    // longest); if one did, it would go out as it comes (not dropped)
    axis_fifo #(
        .DEPTH               (FRAME_BEATS),
        .KEEP_ENABLE         (0),
        .ID_ENABLE           (0),
        .USER_ENABLE         (0),
        .FRAME_FIFO          (1),
        .DROP_OVERSIZE_FRAME (0)
    ) u_frame_buffer (
        .s_axis (from_encrypt),
        .m_axis (ct)
    );
  end
  else begin : g_direct
    assign ct.tvalid           = from_encrypt.tvalid;
    assign ct.tdata            = from_encrypt.tdata;
    assign ct.tkeep            = from_encrypt.tkeep;
    assign ct.tlast            = from_encrypt.tlast;
    assign ct.tuser            = from_encrypt.tuser;
    assign ct.tid              = from_encrypt.tid;
    assign from_encrypt.tready = ct.tready;
  end

`ifdef SIM_ONLY
  // the queue never overflows: a packet starts only with room in the core
  // and the queue. Its read goes out in IDLE, after the write-back of the
  // packet before (no read of a stale send_cnt)
  always_ff @(negedge inp.rst_n or posedge inp.clk) begin
    if (inp.rst_n == 1'b1) begin
      assert (!(q_push && int'(q_cnt) == OVERLAP))
      else begin
        $error("dpe_wg_encryptor: queue overflow");
      end
      assert (int'(in_core) <= OVERLAP)
      else begin
        $error("dpe_wg_encryptor: %0d packets in the core", in_core);
      end
      assert (!(r.update_send_cnt && r.state == IDLE))
      else begin
        $error("dpe_wg_encryptor: send_cnt write-back in IDLE");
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
