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
//   - feed: the peer table read, then frame beats into the core. A core
//     beat is the IPv4 packet's next 16 bytes: 2 from the frame beat
//     before, 14 from this one (the Ethernet header is 14 bytes). Bytes
//     past the IPv4 total length go in as zero; frame beats past the last
//     block are dropped. A frame whose IPv4 total length is under 20, or
//     too long for the core once padded (over AEAD_MAX_PT_BYTES), is
//     dropped whole, nothing out. With the packet's first core beat, what
//     emit needs (headers, length) goes into a queue, in packet order.
//   - emit: takes the oldest packet from the queue: 3 header beats, then
//     the header tail (10 bytes) with the ciphertext's first 6 bytes, then
//     the ciphertext and tag shifted by 6.
//   A new packet starts its feed (the peer table read) only with fewer than
//   OVERLAP packets in the core: fed, their tags not yet out. Every beat
//   moves on its own handshake, so stalls on either side change only the
//   timing.
//
//   A frame that passes (bypass: not to be encrypted) goes out between two
//   frames of emit, ahead of packets still in the core (PASS_AHEAD, the
//   default; else it waits until every packet before it is out). Emit has
//   the output first: it starts a frame when the core has its first
//   ciphertext beat, and keeps the output to the frame's end. So the
//   encrypted frames keep their order, and the passing ones theirs. A flow
//   (an IPv4 5-tuple) is routed by its destination, so all its frames take
//   one of the two paths and keep their order; only frames the route or TTL
//   sends elsewhere (to the CPU: TTL 1, our address) can pass frames of
//   their flow, which the CPU answers anyway. Frames of different flows may
//   change order, which IPv4 allows; so may packets to one peer, which take
//   their counters in the order they are encrypted.
//
//   Each packet takes the next send_cnt as its nonce counter and writes
//   send_cnt + 1 back at once, in the clock after the peer table's answer,
//   so the next packet of that peer reads the new value: no nonce is used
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
//   The test is registered in PEER_RSP (no_key), from the same read as the
//   key, and acts on frame beat 0.
//
//   The peer table answers a synchronous read: peer_rsp is valid from the
//   2nd clock after peer_req.idx.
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
    //    decrypt packets alternating) overlaps too: 130 clocks a frame at
    //    1420 B, 14 at 20 B, against 185
    //    and 41. Safe: the packets to encrypt keep their order among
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
    parameter bit PASS_AHEAD = DPE_PASS_AHEAD
) (
    axis_if.s_axis               inp,
    axis_if.m_axis               outp,

    output logic                 idle,
    output logic                 drop_nosession,  // a frame dropped: no session (a pulse)

    // the peer table: the packet's peer, from the 2nd clock after the request
    output peer_req_t            peer_req,
    input  wg_peer_cfg_t         peer_rsp,

    // the core (encrypt_*): key and nonce of the packet being fed, valid with
    // its first beat; the nonce is 4 zero bytes, then the counter
    // (little-endian; byte 0 in [7:0])
    output logic         [255:0] core_key,
    output logic         [ 95:0] core_nonce,
    axis_if.m_axis               to_encrypt,      // plaintext blocks (encrypt_s_axis)
    axis_if.s_axis               from_encrypt     // ciphertext, then the tag (encrypt_m_axis)
);

  if (OVERLAP < 1) begin : g_bad_overlap
    $error("dpe_wg_encryptor: OVERLAP = %0d, at least 1", OVERLAP);
  end

  typedef enum logic [2:0] {
    IDLE,      // wait for a frame; a bypass frame passes once emit is done
    PASS,      // the rest of a bypass frame
    PEER_REQ,  // peer_req.idx is out
    PEER_RSP,  // peer_rsp is valid: take it
    FEED       // the frame's beats into the core
  } state_t;

  typedef enum logic [1:0] {
    FEED_ETH,    // frame beat 0: keep its last 2 bytes (IPv4 bytes 0, 1)
    FEED_DATA,   // one core beat per frame beat, then zero-padding beats
    FEED_DRAIN,  // frame beats past the last block
    FEED_DONE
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
  localparam int PAYLOAD_HEAD_W = 8 * (BEAT_BYTES - WG_HDR_TAIL_BYTES);  // 48
  // a core beat takes this many bytes from the frame beat before
  localparam int CARRY_BYTES    = BEAT_BYTES - ETH_HDR_LEN;              // 2
  localparam int CARRY_W        = 8 * CARRY_BYTES;
  // the queue: an entry per packet in the core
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
    len16_t        ip_len;       // [15:0]  the IPv4 total length
  } pkt_t;

  // feed's registers: r, and r_next, what they hold in the next clock
  typedef struct packed {
    logic               offered;          // [678]   a bypass beat is on muxed, not taken
    logic               no_key;           // [677]   no session: not valid, or no encrypt key
    state_t             state;            // [676:674]
    feed_t              feed;             // [673:672]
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
    emit_t emit;  // [446:444]
    pkt_t  pkt;   // [443:128] the packet being emitted
    beat_t held;  // [127:0] the core beat out before this one
  } emit_regs_t;
  emit_regs_t e, e_next;

  // the queue: one entry per packet fed and not yet emitting (LUTRAM, data:
  // no reset)
  pkt_t q[OVERLAP];
  logic q_push, q_pop, done_pkt;  // a packet in; out to emit; its tag out
  pkt_t q_in;

  // the next queue address, wrapping at OVERLAP
  function automatic q_addr_t q_next(q_addr_t a);
    return (int'(a) == OVERLAP - 1) ? '0 : a + 1'b1;
  endfunction

  // the queue's pointers and counts
  q_addr_t q_wr, q_rd;  // the entry the next packet takes; the oldest
  q_cnt_t q_cnt;  // packets in the queue
  q_cnt_t in_core;  // packets in the core: fed, their tags not out
  always_ff @(posedge inp.clk) begin
    if (inp.rst) begin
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

  // The headers of the outgoing frame. The routing table holds MAC, IP and
  // UDP port in bus byte order (wire byte 0 in [7:0]): bswap*() gives their
  // natural values. Receivers check the IPv4 header checksum, so it is
  // filled in; the UDP checksum may be 0 (none)
  ipv4_hdr_t ip_hdr;
  always_comb begin
    ip_hdr = '{
        version: IPV4_VERSION,
        ihl: IPV4_IHL,
        dscp_ecn: '0,
        total_len: wg_padded_len(e.pkt.ip_len) + WG_IPV4_OVERHEAD,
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
              len: wg_padded_len(e.pkt.ip_len) + WG_UDP_OVERHEAD,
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

  dpe_tuser_t tuser_out;
  assign tuser_out = '{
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
      .clk (inp.clk),
      .rst (inp.rst)
  );
  axis_if #(
      .DATA_W (DPE_DATA_W),
      .ID_W   (DPE_ID_W),
      .user_t (dpe_tuser_t)
  ) muxed (
      .clk (inp.clk),
      .rst (inp.rst)
  );

  logic  piped_hs, enc_in_hs, enc_out_hs, muxed_hs;
  assign piped_hs   = piped.tvalid & piped.tready;
  assign enc_in_hs  = to_encrypt.tvalid & to_encrypt.tready;
  assign enc_out_hs = from_encrypt.tvalid & from_encrypt.tready;
  assign muxed_hs   = muxed.tvalid & muxed.tready;

  // nothing in the core or the queue, emit idle: a bypass frame may pass
  logic  emit_done;
  assign emit_done = (in_core == '0);

  // emit has the output: inside a frame, or starting one (the core has its
  // first beat)
  logic  emit_out;
  assign emit_out = (e.emit != EMIT_IDLE) & ((e.emit != EMIT_HDR_0) | from_encrypt.tvalid);

  // a bypass frame may start now; it has the output (pass_now)
  logic  pass_ok, pass_now;
  // offered: a bypass beat is on muxed, not taken yet: it stays (AXI-Stream)
  assign pass_ok = PASS_AHEAD ? (~emit_out | r.offered) : emit_done;
  assign pass_now = (r.state == PASS) | ((r.state == IDLE) & piped.tvalid &
      (piped.tuser.bypass_stage | piped.tuser.bypass_all) & pass_ok);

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
          ip_len: ip_len_now
      };

  always_ff @(posedge inp.clk) begin
    if (q_push) begin
      q[q_wr] <= q_in;
    end
  end

  // FSM registers
  always_ff @(posedge inp.clk) begin
    if (inp.rst) begin
      r.offered         <= 1'b0;
      r.no_key          <= 1'b0;
      r.state           <= IDLE;
      r.feed            <= FEED_ETH;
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
    r_next.update_send_cnt = 1'b0;
    e_next                 = e;
    q_push                 = 1'b0;
    q_pop                  = 1'b0;
    done_pkt               = 1'b0;

    piped.tready           = 1'b0;

    to_encrypt.tvalid      = 1'b0;
    to_encrypt.tdata       = '0;
    to_encrypt.tkeep       = '1;
    to_encrypt.tlast       = 1'b0;
    to_encrypt.tuser       = '0;
    to_encrypt.tid         = '0;

    from_encrypt.tready    = 1'b0;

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

      PEER_REQ: r_next.state = PEER_RSP;

      PEER_RSP: begin
        r_next.peer_cfg        = peer_rsp;
        // entry 0 is never a peer (#97): no session, whatever it holds (the
        // firmware's drop routes point at it)
        r_next.no_key          = ~peer_rsp.valid | ~|peer_rsp.key | ~|r.peer_idx;
        // this packet's counter is send_cnt: the next one gets send_cnt + 1,
        // also a frame without a session (counted, so the firmware starts a
        // handshake)
        r_next.new_send_cnt    = peer_rsp.send_cnt + 1;
        r_next.update_send_cnt = 1'b1;
        r_next.feed            = FEED_ETH;
        r_next.in_done         = 1'b0;
        r_next.have_len        = 1'b0;
        r_next.fed             = '0;
        r_next.state           = FEED;
      end

      FEED: begin
        unique case (r.feed)
          FEED_ETH: begin
            piped.tready = 1'b1;
            if (piped_hs) begin
              r_next.carry   = piped.tdata[DPE_DATA_W-1-:CARRY_W];
              r_next.in_done = piped.tlast;
              r_next.feed    = FEED_DATA;
              if (r.no_key) begin
                // no session: drop it, nothing out (counted in PEER_RSP)
                r_next.feed = piped.tlast ? FEED_DONE : FEED_DRAIN;
              end
            end
          end

          FEED_DATA: begin
            if (~r.have_len & (r.in_done | piped.tvalid) &
                ((ip_len_now < len16_t'(IPV4_HDR_LEN)) | (ip_len_now > AEAD_MAX_PT_BYTES))) begin
              // implausible, or more than the core takes: drop it, nothing
              // out (nothing is queued for emit yet)
              r_next.feed = r.in_done ? FEED_DONE : FEED_DRAIN;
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
                  r_next.feed = r_next.in_done ? FEED_DONE : FEED_DRAIN;
                end
              end
            end
          end

          FEED_DRAIN: begin
            piped.tready = 1'b1;
            if (piped_hs && piped.tlast) begin
              r_next.feed = FEED_DONE;
            end
          end

          default: r_next.state = IDLE;  // FEED_DONE
        endcase
      end

      default: r_next.state = IDLE;
    endcase

    // emit: the oldest packet's headers, then the core's beats
    unique case (e.emit)
      EMIT_IDLE: begin
        if (q_cnt != '0) begin
          q_pop       = 1'b1;
          e_next.pkt  = q[q_rd];
          e_next.emit = EMIT_HDR_0;
        end
      end

      EMIT_HDR_0: begin
        // PASS_AHEAD: once the core has the packet's first beat, and not
        // while a bypass frame goes out
        if (!PASS_AHEAD || (from_encrypt.tvalid && !pass_now)) begin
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
        muxed.tvalid = from_encrypt.tvalid;
        muxed.tdata = {
          from_encrypt.tdata[PAYLOAD_HEAD_W-1:0],
          (e.emit == EMIT_TAIL) ? hdr_tail : e.held[DPE_DATA_W-1:PAYLOAD_HEAD_W]
        };
        from_encrypt.tready = muxed.tready;
        if (enc_out_hs) begin
          e_next.held = from_encrypt.tdata;
          e_next.emit = from_encrypt.tlast ? EMIT_LAST : EMIT_BODY;
        end
      end

      EMIT_LAST: begin
        muxed.tvalid = 1'b1;
        muxed.tdata  = beat_t'(e.held[DPE_DATA_W-1:PAYLOAD_HEAD_W]);
        muxed.tkeep  = keep_first(len16_t'(WG_HDR_TAIL_BYTES));
        muxed.tlast  = 1'b1;
        if (muxed_hs) begin
          done_pkt    = 1'b1;
          e_next.emit = EMIT_IDLE;
        end
      end

      default: e_next.emit = EMIT_IDLE;
    endcase
  end

  assign idle = (r.state == IDLE) & ~piped.tvalid & ~outp.tvalid & emit_done;
  // a frame without a session counts in send_cnt as it is dropped: the
  // write-back in the clock after PEER_RSP, with no_key from the same read
  assign drop_nosession = r.update_send_cnt & r.no_key;
  assign peer_req = '{
          idx: r.peer_idx,
          new_send_cnt: r.new_send_cnt,
          update_send_cnt: r.update_send_cnt
      };

  // the core's key and nonce: the packet being fed (the core: outside, on
  // to_encrypt/from_encrypt)
  assign core_key = r.peer_cfg.key;
  assign core_nonce = {r.peer_cfg.send_cnt, 32'd0};

`ifdef SIM_ONLY
  // the queue never overflows: a packet starts only with room in the core
  always_ff @(posedge inp.clk) begin
    if (!inp.rst) begin
      assert (!(q_push && int'(q_cnt) == OVERLAP))
      else begin
        $error("dpe_wg_encryptor: queue overflow");
      end
      assert (int'(in_core) <= OVERLAP)
      else begin
        $error("dpe_wg_encryptor: %0d packets in the core", in_core);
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
