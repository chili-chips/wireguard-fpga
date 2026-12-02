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
//   Egress IP Lookup module for WireGuard Data Plane.
//
//   Functionality:
//   1. Control Plane: Acts as a bridge between the CSR interface and the internal
//      Routing Memory (`lkup_route_mem`). Handles address decoding/multiplexing
//      for writing and reading routing rules.
//
//   2. Data Plane: Parses incoming AXI Stream packets to extract the IPv4
//      Destination Address. Uses a store-and-forward mechanism (beat buffer)
//      to hold data while performing the routing table lookup.
//
//   3. Routing Action: Updates the outgoing AXI Stream sideband signals
//      (tuser_dst, tid/peer_idx) based on the lookup result, directing the
//      packet to the correct physical port and associating it with a Peer;
//      tuser.bypass_stage is the route's encrypt flag inverted, for the
//      encryptor after this stage. A frame that ends before its IPv4
//      destination does goes to the CPU, peer 0, not encrypted.
//
//   4. Neighbor: a frame the route sends out of an Ethernet port as it is
//      (not encrypted) goes to the MAC of its next hop, the route's gateway
//      or (gateway 0) its IPv4 destination: the neighbor table (CSR, filled
//      by the CPU from ARP) gives it, the port's own MAC (csr.ethernet) is
//      the source. No entry for the next hop: the frame goes to the CPU as
//      it is, which asks for the MAC (ARP) and marks the entry pending;
//      frames to a pending next hop are dropped here until the CPU writes
//      its MAC or gives up.
//
//   5. Ingress: a frame in from an Ethernet port is routed only when sent to
//      that port's MAC; to a group address (broadcast, multicast) it goes to
//      the CPU, to another host's MAC it is dropped. A decrypted frame keeps
//      the outer header its peer sent: to a group or another host's MAC, it
//      is dropped too (never to the CPU in the clear, past its source check).
//
//   6. Drops: a pulse on drop for each frame dropped, by reason (csr.dpe_drops
//      counts them): ingress (l2), a pending next hop, a source check, a
//      decrypted frame for this device (own), TTL (ttl).
//
//   7. Local: IPv4 to one of the ports' own addresses (port_ip, csr.eth_ip)
//      goes to the CPU, whatever the routes say (a default route through a
//      gateway would send it back out). Decrypted, it is dropped past its
//      source check: the device serves nothing through the tunnel, and the
//      CPU's answer would leave in the clear.
//
//   8. TTL (#93): IPv4 routed on, out of one Ethernet port or into the
//      tunnel, leaves with its TTL 1 lower and its header checksum updated
//      (RFC 1624, ipv4_csum_ttl_dec): plain, decrypted, and the inner packet
//      before the encryptor (whose outer header has a TTL of its own). With
//      TTL 0 or 1 it goes to the CPU as it is instead (an ICMP Time
//      Exceeded), at most at the rate of a token bucket (TTL_BURST tokens,
//      one more every TTL_TOKEN_CLKS clocks; lkup_pkg TTL_RATE_*), over it
//      dropped; decrypted, it
//      is dropped (never to the CPU in the clear). The rewrite goes into the
//      buffered beat 1 in FLUSH, while beat 0 leaves: no clock added. Never
//      changed or checked: bypass_all, whatever goes to the CPU (a route to
//      it, to_us, a group address, no route, a next hop without a MAC: the
//      CPU tells that one from an expired TTL by its TTL), a route to several
//      ports, and what the CPU sends (src CPU: its own TTL). IPv4 means
//      EtherType IPv4, version 4 and IHL 5 or more: anything else takes the
//      default route (the CPU drops it), decrypted it is dropped (src).
//==========================================================================


module lkup_egress
  import csr_pkg::*;
  import dpe_pkg::*;
  import net_pkg::*;
  import lkup_pkg::*;
#(
    parameter int ENTRY_COUNT    = 64,
    // the rate of TTL-expired frames to the CPU (lkup_pkg; a bench sets less)
    parameter int TTL_TOKEN_CLKS = TTL_RATE_CLKS,
    parameter int TTL_BURST      = TTL_RATE_BURST
) (
    dpe_if.s_axis     inp,
    dpe_if.m_axis     outp,
    output logic      idle,      // no frame in it

    // the CSR routing_table regfile (csr.rdl): one port for the whole table
    input  rt_cfg_t   csr_cfg,
    output rt_sta_t   csr_sta,
    // and the neighbor_table regfile
    input  nb_cfg_t   nb_cfg,
    output nb_sta_t   nb_sta,
    input  port_mac_t port_mac,  // the Ethernet ports' MACs (csr.ethernet)
    input  port_ip_t  port_ip,   // and their IPv4 addresses (csr.eth_ip; 0: none)
    output drop_t     drop       // a frame dropped, by reason: a clock's pulse
);

  // -----------------------------------------------------------
  // CSR ACCESS: entry[addr[10:5]], its field at addr[4:2]
  // -----------------------------------------------------------
  typedef enum logic [2:0] {
    FIELD_PREFIX  = 3'd0,  // entry.ip       (offset 0x00)
    FIELD_MASK    = 3'd1,  // entry.mask     (offset 0x04)
    FIELD_PEER    = 3'd2,  // entry.peer_idx (offset 0x08)
    FIELD_DST     = 3'd3,  // entry.dst      (offset 0x0C)
    FIELD_GATEWAY = 3'd4   // entry.gateway  (offset 0x10); 0x14 to 0x1C: none
  } rt_field_t;

  localparam int ENTRY_W = $clog2(ENTRY_COUNT);  // 6: addr[10:5]

  logic csr_wr, csr_rd;
  logic      [       ENTRY_W-1:0] mem_idx;
  rt_field_t                      field;
  logic      [CSR_DATA_WIDTH-1:0] wr_data;

  assign csr_wr  = csr_cfg.req & csr_cfg.req_is_wr;
  assign csr_rd  = csr_cfg.req & ~csr_cfg.req_is_wr;
  assign mem_idx = csr_cfg.addr[ENTRY_W+4:5];
  assign field   = rt_field_t'(csr_cfg.addr[4:2]);
  assign wr_data = csr_cfg.wr_data;

  // the CPU writes one register of an entry: the fields it holds. The
  // peer_idx register has peer_idx in byte 0 and encrypt in byte 1 (bit 8),
  // each written with its byte lane
  route_we_t we;
  route_t wdata, rdata;
  assign we = '{
          valid: csr_wr & (field == FIELD_DST) & csr_cfg.wr_biten[8],
          prefix: csr_wr & (field == FIELD_PREFIX),
          mask: csr_wr & (field == FIELD_MASK),
          gateway: csr_wr & (field == FIELD_GATEWAY),
          peer_idx: csr_wr & (field == FIELD_PEER) & csr_cfg.wr_biten[0],
          encrypt: csr_wr & (field == FIELD_PEER) & csr_cfg.wr_biten[8],
          dst: csr_wr & (field == FIELD_DST)
      };
  assign wdata = '{
          valid: wr_data[8],
          prefix: wr_data,
          mask: wr_data,
          gateway: wr_data,
          act: '{
              peer_idx: dpe_peer_idx_t'(wr_data),
              encrypt: wr_data[8],
              dst: dpe_addr_t'(wr_data[$bits(dpe_addr_t)-1:0])
          }
      };

  // A write is done in its request's clock. A read answers one clock later:
  // lkup_route_mem registers the entry the request addresses (rdata)
  logic      rd_ack;
  rt_field_t rd_field;
  always_ff @(posedge inp.clk) begin
    if (inp.rst) begin
      rd_ack   <= 1'b0;
      rd_field <= FIELD_PREFIX;
    end
    else begin
      rd_ack <= csr_rd;
      if (csr_rd) begin
        rd_field <= field;
      end
    end
  end

  logic [CSR_DATA_WIDTH-1:0] rd_data;
  always_comb begin
    rd_data = '0;
    unique case (rd_field)
      FIELD_PREFIX:  rd_data = rdata.prefix;
      FIELD_MASK:    rd_data = rdata.mask;
      FIELD_PEER:    rd_data = CSR_DATA_WIDTH'({rdata.act.encrypt, rdata.act.peer_idx});
      FIELD_DST:     rd_data = CSR_DATA_WIDTH'({rdata.valid, 5'd0, rdata.act.dst});
      FIELD_GATEWAY: rd_data = rdata.gateway;
      default:       rd_data = '0;
    endcase
  end
  assign csr_sta.wr_ack  = csr_wr;
  assign csr_sta.rd_ack  = rd_ack;
  assign csr_sta.rd_data = rd_data;

  // -----------------------------------------------------------
  // NEIGHBOR TABLE: entry[addr[9:4]], its field at addr[3:2]. The neighbor
  // with IPv4 address a is in entry a[5:0]: its address (the tag), MAC in
  // LUTRAM, written by the CPU a word at a time, read by the CPU (on the
  // write port) and the lookup (nh_ip, the next hop) at once; the valid
  // flags in flops, clear after reset
  // -----------------------------------------------------------
  typedef enum logic [1:0] {
    NB_IP     = 2'd0,  // entry.ip        (offset 0x0)
    NB_MAC_HI = 2'd1,  // entry.mac_47_32 (offset 0x4)
    NB_MAC_LO = 2'd2,  // entry.mac_31_0  (offset 0x8)
    NB_VALID  = 2'd3   // entry.valid     (offset 0xC)
  } nb_field_t;

  logic nb_wr, nb_rd;
  logic      [NB_ENTRY_W-1:0] nb_idx;
  nb_field_t                  nb_field;
  assign nb_wr    = nb_cfg.req & nb_cfg.req_is_wr;
  assign nb_rd    = nb_cfg.req & ~nb_cfg.req_is_wr;
  assign nb_idx   = nb_cfg.addr[NB_ENTRY_W+3:4];
  assign nb_field = nb_field_t'(nb_cfg.addr[3:2]);

  ipv4_addr_t        nb_ip    [NB_ENTRIES];  // LUTRAM, no reset
  logic       [15:0] nb_mac_hi[NB_ENTRIES];
  logic       [31:0] nb_mac_lo[NB_ENTRIES];
  logic              nb_valid [NB_ENTRIES];  // flops
  // pending (valid word bit 1): the CPU has asked for this address (ARP);
  // until it answers, frames to it are dropped here, not sent to the CPU
  logic              nb_pend  [NB_ENTRIES];

  always_ff @(posedge inp.clk) begin
    if (nb_wr && nb_field == NB_IP) begin
      nb_ip[nb_idx] <= nb_cfg.wr_data;
    end
    if (nb_wr && nb_field == NB_MAC_HI) begin
      nb_mac_hi[nb_idx] <= nb_cfg.wr_data[15:0];
    end
    if (nb_wr && nb_field == NB_MAC_LO) begin
      nb_mac_lo[nb_idx] <= nb_cfg.wr_data;
    end
  end

  always_ff @(posedge inp.clk) begin
    if (inp.rst) begin
      for (int i = 0; i < NB_ENTRIES; i++) begin
        nb_valid[i] <= 1'b0;
        nb_pend[i]  <= 1'b0;
      end
    end
    else if (nb_wr && nb_field == NB_VALID) begin
      nb_valid[nb_idx] <= nb_cfg.wr_data[0];
      nb_pend[nb_idx]  <= nb_cfg.wr_data[1];
    end
  end

  // a read answers one clock later, as the routing table's
  logic                      nb_rd_ack;
  logic [CSR_DATA_WIDTH-1:0] nb_rd_data;
  always_ff @(posedge inp.clk) begin
    if (inp.rst) begin
      nb_rd_ack <= 1'b0;
    end
    else begin
      nb_rd_ack <= nb_rd;
    end
  end
  always_ff @(posedge inp.clk) begin
    unique case (nb_field)
      NB_IP:     nb_rd_data <= nb_ip[nb_idx];
      NB_MAC_HI: nb_rd_data <= CSR_DATA_WIDTH'(nb_mac_hi[nb_idx]);
      NB_MAC_LO: nb_rd_data <= nb_mac_lo[nb_idx];
      NB_VALID:  nb_rd_data <= CSR_DATA_WIDTH'({nb_pend[nb_idx], nb_valid[nb_idx]});
      default:   nb_rd_data <= '0;
    endcase
  end
  assign nb_sta.wr_ack  = nb_wr;
  assign nb_sta.rd_ack  = nb_rd_ack;
  assign nb_sta.rd_data = nb_rd_data;

  // what the entry the lookup picks for lookup_ip does, and its gateway when
  // it has one. lkup_route_mem answers a clock after lookup_ip (its compares
  // registered), so the lookups start as the addresses come in, from the
  // beats themselves (COLLECT): the inner source with beat 1, its answer
  // kept (src_peer, src_enc) the clock after; the destination with beat 2, its
  // answer there in DECIDE. No clock is lost to the register
  route_act_t    route;
  logic          route_has_gw;
  ipv4_addr_t    route_gw;
  ipv4_addr_t    route_req_ip;  // the destination, once in
  ipv4_addr_t    lookup_ip;
  // the inner source's route, what SRC needs of it: its peer, through the tunnel
  dpe_peer_idx_t src_peer;
  logic          src_enc;
  logic          src_pend;  // the lookup answers for the inner source now

  lkup_route_mem #(
      .ENTRY_COUNT (ENTRY_COUNT)
  ) u_mem (
      .clk (inp.clk),
      .rst (inp.rst),

      .waddr (mem_idx),
      .we    (we),
      .wdata (wdata),

      .raddr (mem_idx),
      .rdata (rdata),

      .req_ip        (lookup_ip),
      .rsp_hit       (  /*LINT:OK*/),  // a miss takes the defaults
      .rsp_route_idx (  /*LINT:OK*/),  // not needed: the entry comes with it
      .rsp           (route),
      .rsp_has_gw    (route_has_gw),
      .rsp_gateway   (route_gw)
  );

  // --------------------------------------------------------------------------
  // 3. DATA PLANE LOGIC (Packet Processing FSM)
  // --------------------------------------------------------------------------

  typedef enum logic [2:0] {
    IDLE,
    COLLECT,
    DECIDE,
    SRC,      // a decrypted packet: is its inner source its peer's? (and NBR)
    NBR,      // to a neighbor: its MAC, or to the CPU
    DROP,     // no: drop it
    FLUSH,
    FWD
  } state_t;
  state_t state, state_next;

  // the beats buffered before the decision: up to the IPv4 destination's
  localparam int BUF_BEATS = beat_of(IPV4_DST_OFFSET + 2) + 1;  // 3
  typedef logic [$clog2(BUF_BEATS)-1:0] buf_idx_t;

  buf_idx_t in_beat;
  // the beats that hold the IPv4 destination: its bytes 0, 1, then 2, 3
  localparam buf_idx_t DA_HI_BEAT = buf_idx_t'(beat_of(IPV4_DST_OFFSET));      // 1
  localparam buf_idx_t DA_LO_BEAT = buf_idx_t'(beat_of(IPV4_DST_OFFSET + 2));  // 2

  // the frame's own tuser fields, from its first beat
  dpe_addr_t     frame_src;
  logic          frame_bypass_all;
  logic          da_ok;  // the frame holds its whole IPv4 destination
  // EtherType IPv4, version 4, IHL 5 or more: anything else takes the
  // default route (decrypted: dropped)
  logic          ipv4;
  // TTL (#93): 0 or 1 (ttl_le1, from beat 1); routed_on: the route sends
  // the frame on (one Ethernet port, or into the tunnel), not the CPU's own
  // (set in DECIDE)
  logic          ttl_le1;
  logic          routed_on;
  // decrypted: it came out of the decryptor (bypass_stage clear), from peer
  // from_peer (tid: the entry's peer tag, the entry that peer's routes
  // point at, also for its next or old session); its inner source must be
  // one that peer may use
  logic          decrypted;
  dpe_peer_idx_t from_peer;
  logic          last_in;  // the frame's last beat is in the buffer
  // its Ethernet destination, for a frame in from an Ethernet port (l2_in;
  // a decrypted one keeps its outer header): a group address (broadcast,
  // multicast: to the CPU), the port's own MAC (routed), or another host's
  // (dropped: a router takes only what is sent to it)
  logic          l2_in;
  logic          l2_group;
  logic          l2_ours;
  // its IPv4 destination is one of the ports' own addresses (with beat 2)
  logic          to_us;

  typedef struct packed {
    dpe_data_t data;  // [144:17]
    dpe_keep_t keep;  // [16:1]
    logic      last;  // [0]
  } buf_beat_t;

  buf_beat_t beat_buf   [BUF_BEATS];  // the buffered beats (no reset)
  logic      beat_valid [BUF_BEATS];  // which of them hold a beat
  buf_idx_t  buf_rd_ptr;

  route_act_t decided, decided_next;  // what happens to the frame

  buf_idx_t flush_limit, flush_limit_next;

  logic  in_hs;
  assign in_hs = inp.tvalid & inp.tready;

  // the beat with the TTL and the header checksum (both in beat 1)
  localparam buf_idx_t TTL_BEAT = buf_idx_t'(beat_of(IPV4_TTL_OFFSET));  // 1

  // the header after the TTL goes down by 1, from beat 1 (data, no reset)
  logic [ 7:0] ttl_new;
  logic [15:0] csum_new;

  // the IPv4 header's first byte and the TTL, as they come in
  logic [7:0] in_ver_ihl, in_ttl;
  assign      in_ver_ihl = byte_at(inp.tdata, IPV4_VER_IHL_OFFSET);
  assign      in_ttl     = byte_at(inp.tdata, IPV4_TTL_OFFSET);

  // The rate of TTL-expired frames to the CPU: a token bucket, TTL_BURST
  // tokens at reset, one more every TTL_TOKEN_CLKS clocks up to TTL_BURST;
  // each frame to the CPU takes one (ttl_take). None left: dropped
  localparam int TTL_TICK_W = $clog2(TTL_TOKEN_CLKS);
  localparam int TTL_TOK_W  = $clog2(TTL_BURST + 1);
  if ((TTL_TOKEN_CLKS < 2) || (TTL_BURST < 1)) begin : g_ttl_param_check
    $error("lkup_egress: TTL_TOKEN_CLKS must be 2 or more and TTL_BURST 1 or more");
  end
  logic [TTL_TICK_W-1:0] ttl_ticks;
  logic [ TTL_TOK_W-1:0] ttl_tokens;
  logic                  ttl_tick, ttl_have, ttl_take, ttl_refill;
  assign                 ttl_tick   = ttl_ticks == TTL_TICK_W'(TTL_TOKEN_CLKS - 1);
  assign                 ttl_have   = ttl_tokens != '0;
  assign                 ttl_refill = ttl_tick & ((ttl_tokens != TTL_TOK_W'(TTL_BURST)) | ttl_take);

  always_ff @(posedge inp.clk) begin
    if (inp.rst) begin
      ttl_ticks  <= '0;
      ttl_tokens <= TTL_TOK_W'(TTL_BURST);
    end
    else begin
      ttl_ticks  <= ttl_tick ? '0 : ttl_ticks + TTL_TICK_W'(1);
      ttl_tokens <= ttl_tokens - TTL_TOK_W'(ttl_take) + TTL_TOK_W'(ttl_refill);
    end
  end

  // the neighbor step: a frame the route sends out of an Ethernet port as it
  // is (not encrypted) goes to the MAC of its next hop, nh_ip (the route's
  // gateway, or its IPv4 destination). nb_req: it does; looked up in NBR,
  // or for a decrypted frame in SRC, the same clock as its source check (a
  // frame that check drops loses its rewrite with it: no need to wait for it)
  logic                        nb_req;
  ipv4_addr_t                  nh_ip;
  logic       [NB_ENTRY_W-1:0] nh_idx;
  logic                        nb_tag;  // nh_ip's entry holds nh_ip
  logic                        nb_hit;  // and is valid
  logic                        nb_wait;  // or pending: the CPU waits for its MAC
  mac_addr_t nb_mac, src_mac;
  logic nb_apply;  // the step's clock, and nb_req: its MACs, the CPU, or dropped

  assign nh_idx   = nh_ip[NB_ENTRY_W-1:0];
  assign nb_tag   = nb_ip[nh_idx] == nh_ip;
  assign nb_hit   = nb_valid[nh_idx] & nb_tag;
  assign nb_wait  = ~nb_valid[nh_idx] & nb_pend[nh_idx] & nb_tag;
  assign nb_mac   = {nb_mac_hi[nh_idx], nb_mac_lo[nh_idx]};
  assign src_mac  = port_mac[eth_port(decided.dst)];
  assign nb_apply = nb_req & ((state == NBR) | (state == SRC));

  // the port_mac index of Ethernet port dst (1 to 4)
  function automatic logic [$clog2(ETH_PORTS)-1:0] eth_port(dpe_addr_t dst);
    return $clog2(ETH_PORTS)'(dst - DPE_ADDR_ETH_1);
  endfunction

  // a is one of the ports' own addresses (0: a port without one)
  function automatic logic is_ours(ipv4_addr_t a);
    logic ours = 1'b0;
    for (int k = 0; k < ETH_PORTS; k++) begin
      ours |= (port_ip[k] != '0) & (a == port_ip[k]);
    end
    return ours;
  endfunction

  // dst is one Ethernet port
  function automatic logic one_port(dpe_addr_t dst);
    return (dst >= DPE_ADDR_ETH_1) & (dst <= DPE_ADDR_ETH_4);
  endfunction

  // DECIDE: the route sends the frame on, so its TTL goes down (a frame to
  // the CPU, or one the CPU sends, keeps its TTL)
  logic ttl_route;
  assign ttl_route = da_ok
                   & ipv4
                   & ~to_us
                   & (frame_src != DPE_ADDR_CPU)
                   & (route.encrypt | one_port(route.dst));

  // FLUSH: routed on, the decision final (a next hop without a MAC sends it
  // to the CPU, unchanged): the new TTL and checksum go into beat 1
  logic  ttl_rewrite;
  assign ttl_rewrite = routed_on & ~ttl_le1 & (decided.encrypt | one_port(decided.dst));

  always_comb begin
    unique case (state)
      IDLE, COLLECT:           inp.tready = 1'b1;
      DECIDE, SRC, NBR, FLUSH: inp.tready = 1'b0;
      DROP:                    inp.tready = ~last_in;
      FWD:                     inp.tready = outp.tready;
      default:                 inp.tready = 1'b0;
    endcase
  end

  drop_t drop_next;  // the frame is dropped now, and why

  // what the route lookup compares this clock: with beat 1 the inner source
  // (all in it), with beat 2 the destination (its first half from beat 1),
  // else the destination as held
  always_comb begin
    lookup_ip = route_req_ip;
    if (state == COLLECT && in_beat == DA_HI_BEAT) begin
      lookup_ip = {be16(inp.tdata, IPV4_SRC_OFFSET), be16(inp.tdata, IPV4_SRC_OFFSET + 2)};
    end
    else if (state == COLLECT && in_beat == DA_LO_BEAT) begin
      lookup_ip = {route_req_ip[31:16], be16(inp.tdata, IPV4_DST_OFFSET + 2)};
    end
  end

  // the frame's last beat goes (DROP, FLUSH, FWD back to IDLE): as the FSM
  // below, spelled out, so that the buffer's reset does not wait for the
  // route-driven decisions
  logic frame_done;
  assign frame_done = ((state == DROP) & (last_in | (in_hs & inp.tlast))) |
      ((state == FLUSH) & outp.tready & beat_valid[buf_rd_ptr] & beat_buf[buf_rd_ptr].last) |
      ((state == FWD) & in_hs & inp.tlast);

  always_comb begin
    state_next       = state;
    decided_next     = decided;
    flush_limit_next = flush_limit;
    drop_next        = '0;
    ttl_take         = 1'b0;

    unique case (state)
      IDLE: begin
        if (in_hs) begin
          if (inp.tuser.bypass_all) begin
            decided_next = '{
                peer_idx: inp.tid,
                encrypt: ~inp.tuser.bypass_stage,
                dst: inp.tuser.dst
            };
            flush_limit_next = '0;
            state_next = FLUSH;
          end
          else if (inp.tlast) begin
            // no IPv4 destination in it: the lookup takes what there is
            flush_limit_next = '0;
            state_next       = DECIDE;
          end
          else begin
            state_next = COLLECT;
          end
        end
      end

      // the IPv4 destination: bytes 0, 1 in beat 1, bytes 2, 3 in beat 2; a frame
      // that ends before is decided at its end
      COLLECT: begin
        if (in_hs && (in_beat == DA_LO_BEAT || inp.tlast)) begin
          flush_limit_next = in_beat;
          state_next       = DECIDE;
        end
      end

      DECIDE: begin
        // the encryptor after this stage: through the tunnel only when the
        // route says so (the routing entry's encrypt flag). A frame that ends
        // before its IPv4 destination does takes the defaults: to the CPU,
        // never into the tunnel
        // Not IPv4 (ARP, ...): the defaults as well
        // To one of our own addresses: the CPU, whatever the route
        decided_next = (da_ok & ipv4 & ~to_us) ? route : ROUTE_DEFAULT;
        // Decrypted, its outer header (as the peer sent it) to a group or
        // another host's MAC: dropped, not to the CPU (it would reach the CPU
        // in the clear without its source check)
        if (decrypted && l2_in && (l2_group || !l2_ours)) begin
          state_next   = DROP;
          drop_next.l2 = 1'b1;
        end
        else if (decrypted && da_ok && ipv4) begin
          state_next = SRC;
        end
        // Decrypted, not IPv4 (version 4, IHL 5 or more: no inner source to
        // check): dropped, as a source the peer may not use
        else if (decrypted) begin
          state_next    = DROP;
          drop_next.src = 1'b1;
        end
        // In from a port to a group address: to the CPU; to another host's
        // MAC: dropped
        else if (l2_in && l2_group) begin
          decided_next = ROUTE_DEFAULT;
          state_next   = FLUSH;
        end
        else if (l2_in && !l2_ours) begin
          state_next   = DROP;
          drop_next.l2 = 1'b1;
        end
        // routed on with TTL 0 or 1: to the CPU as it is (an ICMP Time
        // Exceeded) while the bucket has a token, else dropped; into the
        // tunnel too (as Linux checks the TTL before WireGuard)
        else if (ttl_route && ttl_le1) begin
          decided_next = ROUTE_DEFAULT;
          if (ttl_have) begin
            ttl_take   = 1'b1;
            state_next = FLUSH;
          end
          else begin
            state_next    = DROP;
            drop_next.ttl = 1'b1;
          end
        end
        else if (da_ok && ipv4 && !to_us && !route.encrypt && one_port(route.dst)) begin
          state_next = NBR;
        end
        else begin
          state_next = FLUSH;
        end
      end

      // the inner source's route (src_peer, src_enc: looked up in COLLECT): through
      // the tunnel from that peer, or the packet goes (WireGuard's AllowedIPs)
      // (and a next hop the CPU waits for: dropped)
      SRC: begin
        if (!(src_enc && src_peer == from_peer)) begin
          state_next    = DROP;
          drop_next.src = 1'b1;
        end
        else if (to_us) begin
          state_next    = DROP;
          drop_next.own = 1'b1;
        end
        // routed on with TTL 0 or 1: dropped (to the CPU it would arrive in
        // the clear)
        else if (routed_on && ttl_le1) begin
          state_next    = DROP;
          drop_next.ttl = 1'b1;
        end
        else if (nb_apply && nb_wait) begin
          state_next        = DROP;
          drop_next.pending = 1'b1;
        end
        else begin
          state_next = FLUSH;
        end
      end

      NBR: begin
        state_next        = nb_wait ? DROP : FLUSH;
        drop_next.pending = nb_wait;
      end

      DROP: begin
        if (last_in || (in_hs && inp.tlast)) begin
          state_next = IDLE;
        end
      end

      FLUSH: begin
        if (outp.tready && beat_valid[buf_rd_ptr]) begin
          if (beat_buf[buf_rd_ptr].last) begin
            state_next = IDLE;
          end
          else if (buf_rd_ptr == flush_limit) begin
            state_next = FWD;
          end
        end
      end

      FWD: begin
        if (in_hs && inp.tlast) begin
          state_next = IDLE;
        end
      end

      default: begin
        state_next = state;
      end

    endcase

    // no MAC for the next hop: to the CPU as it is, which asks for it (ARP);
    // already asked (pending): dropped, above
    if (nb_apply && !nb_hit && !nb_wait) begin
      decided_next = '{peer_idx: decided.peer_idx, encrypt: 1'b0, dst: DPE_ADDR_CPU};
    end
  end

  always_ff @(posedge inp.clk) begin
    if (inp.rst) begin
      state      <= IDLE;
      in_beat    <= '0;
      buf_rd_ptr <= '0;
      for (int i = 0; i < BUF_BEATS; i++) begin
        beat_valid[i] <= 1'b0;
      end
      decided          <= ROUTE_DEFAULT;
      route_req_ip     <= '0;
      src_peer         <= '0;
      src_enc          <= 1'b0;
      src_pend         <= 1'b0;
      flush_limit      <= '0;
      frame_src        <= DPE_ADDR_CPU;
      frame_bypass_all <= 1'b0;
      da_ok            <= 1'b0;
      ipv4             <= 1'b0;
      ttl_le1          <= 1'b0;
      routed_on        <= 1'b0;
      decrypted        <= 1'b0;
      from_peer        <= '0;
      last_in          <= 1'b0;
      nb_req           <= 1'b0;
      nh_ip            <= '0;
      l2_in            <= 1'b0;
      l2_group         <= 1'b0;
      l2_ours          <= 1'b0;
      to_us            <= 1'b0;
    end
    else begin
      state       <= state_next;
      flush_limit <= flush_limit_next;

      if (state == DECIDE) begin
        nb_req    <= da_ok & ipv4 & ~to_us & ~route.encrypt & one_port(route.dst);
        nh_ip     <= route_has_gw ? route_gw : route_req_ip;
        routed_on <= ttl_route;
      end
      else if (state == IDLE) begin
        nb_req    <= 1'b0;
        routed_on <= 1'b0;
      end

      if (state == IDLE && in_hs) begin
        frame_src <= inp.tuser.src;
        frame_bypass_all <= inp.tuser.bypass_all;
        da_ok <= 1'b0;
        to_us <= 1'b0;
        ipv4 <= (be16(inp.tdata, ETH_TYPE_OFFSET) == ETHERTYPE_IPV4)
             & (in_ver_ihl[7:4] == IPV4_VERSION)
             & (in_ver_ihl[3:0] >= IPV4_IHL);
        decrypted <= ~inp.tuser.bypass_all & ~inp.tuser.bypass_stage;
        from_peer <= inp.tid;
        // frame bytes 0 to 5: the destination MAC (bit 0 of byte 0: a group)
        l2_in <= ~inp.tuser.bypass_all & one_port(inp.tuser.src);
        l2_group <= inp.tdata[0];
        l2_ours <= bswap48(inp.tdata[0+:$bits(mac_addr_t)]) == port_mac[eth_port(inp.tuser.src)];
      end

      if ((state == IDLE || state == COLLECT) && in_hs) begin
        last_in <= inp.tlast;
      end
      // the lookup's answer for the inner source (beat 1 a clock ago)
      src_pend <= (state == COLLECT) & in_hs & (in_beat == DA_HI_BEAT);
      if (src_pend) begin
        src_peer <= route.peer_idx;
        src_enc  <= route.encrypt;
      end

      if (state == IDLE) begin
        if (in_hs && !inp.tuser.bypass_all) begin
          in_beat <= buf_idx_t'(1);
        end
        else begin
          in_beat <= '0;
        end
      end
      else if (state == COLLECT && in_hs) begin
        in_beat <= in_beat + buf_idx_t'(1);
      end
      else if (state == FWD && in_hs && inp.tlast) begin
        in_beat <= '0;
      end

      if (state == IDLE && in_hs) begin
        beat_valid[0] <= 1'b1;
      end

      if (state == COLLECT && in_hs) begin
        beat_valid[in_beat] <= 1'b1;

        if (in_beat == DA_HI_BEAT) begin
          route_req_ip[31:16] <= be16(inp.tdata, IPV4_DST_OFFSET);
        end
        if (in_beat == TTL_BEAT) begin
          ttl_le1 <= ~|in_ttl[7:1];
        end
        if (in_beat == DA_LO_BEAT) begin
          route_req_ip[15:0] <= be16(inp.tdata, IPV4_DST_OFFSET + 2);
          da_ok              <= inp.tkeep[(IPV4_DST_OFFSET+3)%BEAT_BYTES];
          to_us              <= is_ours(lookup_ip);  // the destination, as it comes in
        end
      end

      // (FLUSH)
      if (state == FLUSH && outp.tready && beat_valid[buf_rd_ptr]) begin
        beat_valid[buf_rd_ptr] <= 1'b0;
        if (!beat_buf[buf_rd_ptr].last && (buf_rd_ptr < flush_limit)) begin
          buf_rd_ptr <= buf_rd_ptr + buf_idx_t'(1);
        end
        else begin
          buf_rd_ptr <= '0;
        end
      end

      // Buffer reset when the frame ends (to IDLE). Not "state_next == IDLE":
      // that compare waits for the route-driven decisions of every state,
      // while only DROP, FLUSH and FWD return to IDLE (and in IDLE the buffer
      // is empty already)
      if (frame_done) begin
        for (int i = 0; i < BUF_BEATS; i++) begin
          beat_valid[i] <= 1'b0;
        end
        buf_rd_ptr <= '0;
      end

      decided <= decided_next;
    end
  end

  // The buffered beats' data: no reset value (only their valid flags above),
  // and held while in reset, as before
  always_ff @(posedge inp.clk) begin
    if (!inp.rst && state == IDLE && in_hs) begin
      beat_buf[0].data <= inp.tdata;
      beat_buf[0].keep <= inp.tkeep;
      beat_buf[0].last <= inp.tlast;
    end
    // to a neighbor: its MAC the destination, the port's the source (frame
    // bytes 0 to 5 and 6 to 11, network order)
    if (!inp.rst && nb_apply && nb_hit) begin
      beat_buf[0].data[0+:2*$bits(mac_addr_t)] <= {bswap48(src_mac), bswap48(nb_mac)};
    end
    if (!inp.rst && state == COLLECT && in_hs) begin
      beat_buf[in_beat].data <= inp.tdata;
      beat_buf[in_beat].keep <= inp.tkeep;
      beat_buf[in_beat].last <= inp.tlast;
    end
    // the TTL 1 lower and the checksum to match, from beat 1 as it comes in
    if (!inp.rst && state == COLLECT && in_hs && in_beat == TTL_BEAT) begin
      ttl_new  <= in_ttl - 8'd1;
      csum_new <= ipv4_csum_ttl_dec(be16(inp.tdata, IPV4_CSUM_OFFSET));
    end
    // written while beat 0 leaves, before beat 1 is read; again in a
    // stalled clock, the same bytes
    if (!inp.rst && state == FLUSH && buf_rd_ptr == '0 && ttl_rewrite) begin
      beat_buf[TTL_BEAT].data[8*(IPV4_TTL_OFFSET%BEAT_BYTES)+:8]      <= ttl_new;
      beat_buf[TTL_BEAT].data[8*(IPV4_CSUM_OFFSET%BEAT_BYTES)+:8]     <= csum_new[15:8];
      beat_buf[TTL_BEAT].data[8*((IPV4_CSUM_OFFSET+1)%BEAT_BYTES)+:8] <= csum_new[7:0];
    end
  end


  dpe_data_t flush_tdata;
  dpe_keep_t flush_tkeep;
  logic      flush_tlast;
  logic      flush_tvalid;

  assign flush_tdata = beat_buf[buf_rd_ptr].data;
  assign flush_tkeep = beat_buf[buf_rd_ptr].keep;
  assign flush_tlast = beat_buf[buf_rd_ptr].last;
  assign flush_tvalid = (state == FLUSH) & beat_valid[buf_rd_ptr];

  assign outp.tvalid = (state == FLUSH) ? flush_tvalid : (state == FWD) ? inp.tvalid : 1'b0;
  assign outp.tdata = (state == FLUSH) ? flush_tdata : (state == FWD) ? inp.tdata : '0;
  assign outp.tkeep = (state == FLUSH) ? flush_tkeep : (state == FWD) ? inp.tkeep : '0;
  assign outp.tlast = (state == FLUSH) ? flush_tlast : (state == FWD) ? inp.tlast : 1'b0;

  // the encryptor after this stage takes bypass_stage: clear to encrypt
  assign outp.tuser = '{
          bypass_all: frame_bypass_all,
          bypass_stage: ~decided.encrypt,
          src: frame_src,
          dst: decided.dst
      };
  assign outp.tid = decided.peer_idx;
  assign idle = state == IDLE;

  // the drop pulses, a clock later (csr.dpe_drops: a counter's increment)
  always_ff @(posedge inp.clk) begin
    if (inp.rst) begin
      drop <= '0;
    end
    else begin
      drop <= drop_next;
    end
  end

endmodule

/*
-----------------------------------------------------------------------------
Version History:
-----------------------------------------------------------------------------
 2025/12/7 IV: original creation
*/

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
