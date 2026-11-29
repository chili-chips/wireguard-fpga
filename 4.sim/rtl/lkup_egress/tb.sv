// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// Wireguard-1GE FPGA * NLnet-sponsored open-source implementation
//--------------------------------------------------------------------------
// Description:
//   lkup_egress unit bench.
//   1. The CPU's view: all 64 routing-table entries written over the CSR
//      port, then each field of a few read back.
//   2. The data plane: Ethernet/IPv4 frames of several lengths, back to
//      back, with bubbles in and backpressure out (dpe_tb_throttle). Each
//      must come out unchanged, with tuser.dst and tid of the entry its
//      IPv4 destination selects (the first entry that matches, as
//      lkup_route_mem does), and a bypass_all frame with its own.
//   3. The neighbor step: a frame routed out of an Ethernet port, not
//      encrypted, leaves with the MAC of its next hop (the route's gateway,
//      else its IPv4 destination) from the neighbor table as destination
//      and its port's MAC as source; with no valid entry for the next hop
//      (none, invalid, or another neighbor in its entry) it goes to the
//      CPU as it is. Decrypted to the LAN, LAN to LAN, a gateway route, an
//      encrypted route, a CPU route; the neighbor table read back. A next
//      hop whose entry is pending (the CPU asked for its MAC): dropped,
//      plain or decrypted; another address in that entry: to the CPU.
//   4. Ingress: frames in from an Ethernet port to its MAC are routed, to
//      another unicast MAC dropped (also decrypted ones), to broadcast or
//      multicast sent to the CPU.
//   5. Local: IPv4 to one of the ports' own addresses goes to the CPU, also
//      when a route through a gateway with a known MAC covers it; decrypted,
//      it is dropped (own) after its source check. A free routing entry
//      (valid clear, 0/0) matches nothing.
//   Every output beat is checked: tdata (kept bytes), tkeep, tlast, tuser,
//   tid.
//==========================================================================

module tb;
  import dpe_pkg::*;
  import csr_pkg::*;
  import lkup_pkg::*;

  localparam int ENTRIES = 64;
  localparam int MAX_FRAMES = 38;
  localparam int TIMEOUT_CLKS = 20000;

  logic clk, rst;

  dpe_if from_src (.clk(clk), .rst(rst));
  dpe_if to_dut   (.clk(clk), .rst(rst));
  dpe_if from_dut (.clk(clk), .rst(rst));
  dpe_if to_snk   (.clk(clk), .rst(rst));

  rt_cfg_t csr_cfg;
  rt_sta_t csr_sta;
  nb_cfg_t nb_cfg;
  nb_sta_t nb_sta;
  port_mac_t port_mac;
  port_ip_t  port_ip;
  drop_t     drop;
  logic      dut_idle;

  dpe_tb_throttle #(.PASS_PCT(60), .SEED(16'hACE1)) stall_in  (.inp(from_src), .outp(to_dut));
  dpe_tb_throttle #(.PASS_PCT(60), .SEED(16'h1D2C)) stall_out (.inp(from_dut), .outp(to_snk));

  lkup_egress #(.ENTRY_COUNT(ENTRIES)) dut (
      .inp  (to_dut),
      .outp  (from_dut),
      .idle(dut_idle),
      .csr_cfg (csr_cfg),
      .csr_sta (csr_sta),
      .nb_cfg (nb_cfg),
      .nb_sta (nb_sta),
      .port_mac (port_mac),
      .port_ip (port_ip),
      .drop (drop)
  );

  // port k + 1: 02:00:5e:00:00:0(k + 1)
  for (genvar k = 0; k < ETH_PORTS; k++) begin : g_port_mac
    assign port_mac[k] = 48'h02_00_5E_00_00_00 | 48'(k + 1);
  end
  // their addresses: eth2's in 10.1/16, whose route goes through the
  // gateway 10.1.0.1 (a valid neighbor); eth3 none (0.0.0.0 is not ours)
  assign port_ip = '{ip4(203, 0, 113, 1), '0, ip4(10, 1, 0, 254), ip4(192, 168, 1, 250)};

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

  //------------------------------------------------------------------
  // The routing table, as the bench writes it. Entry 63: the default
  // route; entries 4 to 62: host routes nothing here uses
  //------------------------------------------------------------------
  typedef struct {
    logic          valid;  // clear: a free entry, it matches nothing
    logic [31:0]   prefix;
    logic [31:0]   mask;
    dpe_peer_idx_t peer_idx;
    logic          encrypt;  // through the tunnel to peer
    dpe_addr_t     dst;
    logic [31:0]   gateway;  // the next hop; 0: the IPv4 destination
  } route_t;

  route_t table_m[ENTRIES];

  function automatic logic [31:0] ip4(int a, int b, int c, int d);
    return {8'(a), 8'(b), 8'(c), 8'(d)};
  endfunction

  initial begin
    for (int i = 0; i < ENTRIES; i++)
      table_m[i] = '{valid: 1, prefix: ip4(172, 31, 255, i), mask: '1,
                     peer_idx: dpe_peer_idx_t'(8'h40 + i), encrypt: i[0], dst: DPE_ADDR_CPU,
                     gateway: ip4(172, 31, 0, i)};
    // 62: free, 0/0: were it taken, it would match every address left
    table_m[62] = '{valid: 0, prefix: '0, mask: '0, peer_idx: 8'h22, encrypt: 0, dst: DPE_ADDR_ETH_1,
                    gateway: '0};
    table_m[0]  = '{valid: 1, prefix: ip4(10, 1, 2, 0),    mask: ip4(255, 255, 255, 0), peer_idx: 8'd9, encrypt: 1,
                    dst: DPE_ADDR_ETH_3, gateway: ip4(10, 1, 2, 1)};
    // through a gateway, 10.1.0.1 (neighbor entry 1)
    table_m[1]  = '{valid: 1, prefix: ip4(10, 1, 0, 0),    mask: ip4(255, 255, 0, 0),   peer_idx: 8'd5, encrypt: 0,
                    dst: DPE_ADDR_ETH_2, gateway: ip4(10, 1, 0, 1)};
    table_m[2]  = '{valid: 1, prefix: ip4(10, 0, 0, 0),    mask: ip4(255, 0, 0, 0),     peer_idx: 8'd3, encrypt: 1,
                    dst: DPE_ADDR_ETH_1, gateway: '0};
    // directly connected: the next hop is the destination
    table_m[3]  = '{valid: 1, prefix: ip4(192, 168, 1, 0), mask: ip4(255, 255, 255, 0), peer_idx: 8'd7, encrypt: 0,
                    dst: DPE_ADDR_ETH_4, gateway: '0};
    // 0.0.0.0/16, unlike the defaults: a short frame (its address read as 0.0.x.x)
    // must not get it; other addresses can miss the table
    table_m[63] = '{valid: 1, prefix: '0, mask: ip4(255, 255, 0, 0), peer_idx: 8'h3F, encrypt: 1, dst: DPE_ADDR_ETH_4,
                    gateway: '0};
  end

  //------------------------------------------------------------------
  // The neighbor table: neighbor a in entry a[5:0]
  //------------------------------------------------------------------
  typedef struct {
    logic [31:0] ip;
    logic [47:0] mac;
    logic        valid;
    logic        pend;  // the CPU asked for its MAC: frames to ip dropped
  } nbr_t;

  nbr_t nbr_m[NB_ENTRIES];
  int   nb_check[5] = '{1, 9, 33, 42, 63};  // the entries read back

  initial begin
    for (int i = 0; i < NB_ENTRIES; i++)
      nbr_m[i] = '{ip: ip4(172, 30, 0, i), mac: 48'hA0_00_00_00_00_00 | 48'(i), valid: 1'b0,
                   pend: 1'b0};
    // 10.1.0.1, the gateway of entry 1
    nbr_m[1]  = '{ip: ip4(10, 1, 0, 1),     mac: 48'h00_10_01_00_01_01, valid: 1'b1, pend: 1'b0};
    // hosts of 192.168.1.0/24 (entry 3): .5 and .77
    nbr_m[5]  = '{ip: ip4(192, 168, 1, 5),  mac: 48'h00_C0_A8_01_05_05, valid: 1'b1, pend: 1'b0};
    nbr_m[13] = '{ip: ip4(192, 168, 1, 77), mac: 48'h00_C0_A8_01_4D_4D, valid: 1'b1, pend: 1'b0};
    // .9: its address, but not valid
    nbr_m[9]  = '{ip: ip4(192, 168, 1, 9),  mac: 48'h00_C0_A8_01_09_09, valid: 1'b0, pend: 1'b0};
    // .33: asked for (pending); .97 shares the entry
    nbr_m[33] = '{ip: ip4(192, 168, 1, 33), mac: 48'h00_C0_A8_01_21_21, valid: 1'b0, pend: 1'b1};
    // entry 42: valid, for the read-back
    nbr_m[42] = '{ip: ip4(172, 30, 0, 42),  mac: 48'hFE_DC_BA_98_76_54, valid: 1'b1, pend: 1'b0};
  end

  // the peer_idx register: peer_idx in [7:0], encrypt in bit 8
  function automatic logic [31:0] peer_word(route_t e);
    return {23'd0, e.encrypt, e.peer_idx};
  endfunction

  // the dst register: dst in [2:0], valid in bit 8
  function automatic logic [31:0] dst_word(route_t e);
    return {23'd0, e.valid, 5'd0, e.dst};
  endfunction

  // the entry lkup_route_mem picks: the first that matches
  function automatic route_t lookup(logic [31:0] prefix);
    for (int i = 0; i < ENTRIES; i++)
      if (table_m[i].valid && (prefix & table_m[i].mask) == (table_m[i].prefix & table_m[i].mask))
        return table_m[i];
    return '{valid: 0, prefix: '0, mask: '0, peer_idx: '0, encrypt: 0, dst: DPE_ADDR_CPU, gateway: '0};  // the defaults
  endfunction

  //------------------------------------------------------------------
  // CSR access: entry[addr[10:5]], field at addr[4:2] (0 ip, 1 mask,
  // 2 peer, 3 dst, 4 gateway); the block answers in the request's clock
  //------------------------------------------------------------------
  int errors = 0;

  task automatic csr_write(int idx, int field, logic [31:0] data, logic [31:0] biten = '1);
    @(negedge clk);
    csr_cfg.req       = 1'b1;
    csr_cfg.req_is_wr = 1'b1;
    csr_cfg.addr      = 11'({idx[5:0], field[2:0], 2'b00});
    csr_cfg.wr_data   = data;
    csr_cfg.wr_biten  = biten;
    #3ns;
    if (!csr_sta.wr_ack) begin
      $display("ERROR: CSR write entry %0d field %0d: no wr_ack", idx, field);
      errors++;
    end
    @(negedge clk);
    csr_cfg.req = 1'b0;
  endtask

  task automatic csr_read(int idx, int field, logic [31:0] want);
    @(negedge clk);
    csr_cfg.req       = 1'b1;
    csr_cfg.req_is_wr = 1'b0;
    csr_cfg.addr      = 11'({idx[5:0], field[2:0], 2'b00});
    // a one-clock request, as PeakRDL's external access makes it; the answer
    // (rd_ack with rd_data) may come in that clock or up to 3 later
    for (int t = 0; t < 4; t++) begin
      #3ns;
      if (csr_sta.rd_ack) begin
        if (csr_sta.rd_data !== want) begin
          $display("ERROR: CSR read entry %0d field %0d: data %h, want %h", idx, field,
                   csr_sta.rd_data, want);
          errors++;
        end
        @(negedge clk);
        csr_cfg.req  = 1'b0;
        return;
      end
      @(negedge clk);
      csr_cfg.req  = 1'b0;
      csr_cfg.addr = '1;  // the block must not need it after the request
    end
    $display("ERROR: CSR read entry %0d field %0d: no rd_ack", idx, field);
    errors++;
  endtask

  // the neighbor table's port: entry[addr[9:4]], field at addr[3:2] (0 ip,
  // 1 MAC 47:32, 2 MAC 31:0, 3 valid); a read answers a clock later
  task automatic nb_write(int idx, int field, logic [31:0] data);
    @(negedge clk);
    nb_cfg.req       = 1'b1;
    nb_cfg.req_is_wr = 1'b1;
    nb_cfg.addr      = 10'({idx[5:0], field[1:0], 2'b00});
    nb_cfg.wr_data   = data;
    nb_cfg.wr_biten  = '1;
    #3ns;
    if (!nb_sta.wr_ack) begin
      $display("ERROR: neighbor write entry %0d field %0d: no wr_ack", idx, field);
      errors++;
    end
    @(negedge clk);
    nb_cfg.req = 1'b0;
  endtask

  task automatic nb_read(int idx, int field, logic [31:0] want);
    @(negedge clk);
    nb_cfg.req       = 1'b1;
    nb_cfg.req_is_wr = 1'b0;
    nb_cfg.addr      = 10'({idx[5:0], field[1:0], 2'b00});
    for (int t = 0; t < 4; t++) begin
      #3ns;
      if (nb_sta.rd_ack) begin
        if (nb_sta.rd_data !== want) begin
          $display("ERROR: neighbor read entry %0d field %0d: data %h, want %h", idx, field,
                   nb_sta.rd_data, want);
          errors++;
        end
        @(negedge clk);
        nb_cfg.req = 1'b0;
        return;
      end
      @(negedge clk);
      nb_cfg.req  = 1'b0;
      nb_cfg.addr = '1;
    end
    $display("ERROR: neighbor read entry %0d field %0d: no rd_ack", idx, field);
    errors++;
  endtask

  function automatic logic [31:0] nb_word(nbr_t e, int field);
    unique case (field)
      0: return e.ip;
      1: return 32'(e.mac[47:32]);
      2: return e.mac[31:0];
      default: return 32'({e.pend, e.valid});
    endcase
  endfunction

  //------------------------------------------------------------------
  // Frames: Ethernet + IPv4 header (destination at bytes 30 to 33), then a
  // pattern; byte n of a frame goes in tdata[8*(n%16)+:8]
  //------------------------------------------------------------------
  typedef struct {
    int          len;
    logic [31:0] ip_dst;
    logic        bypass_all;
    dpe_addr_t   dst;  // tuser.dst in: kept only by a bypass_all frame
    logic        bypass_stage;
    dpe_peer_idx_t tid;
  } frame_t;

  frame_t frames[MAX_FRAMES];
  int     n_frames;
  // each frame's IPv4 source (bytes 26 to 29) and EtherType
  logic [31:0] ip_src [MAX_FRAMES];
  logic [15:0] eth_type[MAX_FRAMES];
  // its tuser.src (the CPU, or the Ethernet port it came in on) and, from a
  // port, its destination MAC (bytes 0 to 5)
  dpe_addr_t   f_src  [MAX_FRAMES];
  logic [47:0] f_dmac [MAX_FRAMES];

  function automatic logic from_port(int f);
    return f_src[f] >= DPE_ADDR_ETH_1 && f_src[f] <= DPE_ADDR_ETH_4 && !frames[f].bypass_all;
  endfunction

  function automatic byte_t frame_byte(int f, int n);
    if (n < 6 && f_src[f] != DPE_ADDR_CPU) return f_dmac[f][8*(5-n)+:8];
    unique case (n)
      12: return eth_type[f][15:8];
      13: return eth_type[f][7:0];
      26: return ip_src[f][31:24];
      27: return ip_src[f][23:16];
      28: return ip_src[f][15:8];
      29: return ip_src[f][7:0];
      14: return 8'h45;
      30: return frames[f].ip_dst[31:24];
      31: return frames[f].ip_dst[23:16];
      32: return frames[f].ip_dst[15:8];
      33: return frames[f].ip_dst[7:0];
      default: return 8'((f << 4) ^ n ^ (n >> 8));
    endcase
  endfunction

  function automatic dpe_keep_t keep_of(int f, int beat);
    int left = frames[f].len - 16 * beat;
    for (int b = 0; b < 16; b++) keep_of[b] = b < left;
  endfunction

  // the source: one frame after the other, back to back
  initial begin
    from_src.tvalid = 1'b0;
    from_src.tdata  = '0;
    from_src.tkeep  = '0;
    from_src.tlast  = 1'b0;
    from_src.tuser  = '0;
    from_src.tid    = '0;
    wait (n_frames > 0 && !rst);
    @(negedge clk);
    for (int f = 0; f < n_frames; f++) begin
      automatic int beats = (frames[f].len + 15) / 16;
      for (int k = 0; k < beats; k++) begin
        from_src.tvalid = 1'b1;
        for (int b = 0; b < 16; b++)
          from_src.tdata[8*b+:8] = (16 * k + b < frames[f].len) ? frame_byte(f, 16 * k + b) : 8'h00;
        from_src.tkeep = keep_of(f, k);
        from_src.tlast = (k == beats - 1);
        from_src.tuser = '{bypass_all: frames[f].bypass_all, bypass_stage: frames[f].bypass_stage,
                           src: f_src[f], dst: frames[f].dst};
        from_src.tid = frames[f].tid;
        do @(posedge clk); while (!from_src.tready);
        @(negedge clk);
      end
    end
    from_src.tvalid = 1'b0;
  end

  // IPv4 with its whole destination: routed; anything else takes the defaults
  function automatic logic routed(int f);
    return frames[f].len >= 34 && eth_type[f] == 16'h0800;
  endfunction

  // in from a port to a group address (bit 0 of byte 0): to the CPU
  function automatic logic l2_group(int f);
    return from_port(f) && f_dmac[f][40];
  endfunction

  // frame f (its route: r) goes to a neighbor: routed out of a port as it is
  function automatic logic to_nbr(int f, route_t r);
    return routed(f) && !frames[f].bypass_all && !l2_group(f) && !r.encrypt &&
        r.dst >= DPE_ADDR_ETH_1 && r.dst <= DPE_ADDR_ETH_4;
  endfunction

  // its next hop's entry holds it: valid (mac, its MAC), or pending
  function automatic logic nbr_tag(int f, route_t r, output nbr_t e);
    logic [31:0] nh = (r.gateway != 0) ? r.gateway : frames[f].ip_dst;
    e = nbr_m[nh[5:0]];
    return e.ip == nh;
  endfunction

  function automatic logic nbr_hit(int f, route_t r, output logic [47:0] mac);
    nbr_t e;
    logic t = nbr_tag(f, r, e);
    mac = e.mac;
    return t && e.valid;
  endfunction

  // Dropped, and why (as lkup_egress counts it, csr.dpe_drops): DR_L2 in from
  // a port to another host's MAC, or decrypted (bypass_stage clear) with its
  // outer header to a group or another host's MAC; DR_SRC decrypted, an inner
  // source that is not its peer's (the source route: encrypted, to that
  // peer); DR_PEND to a pending next hop; DR_OWN decrypted, past its source
  // check, to one of our own addresses. 0: not dropped
  localparam int DR_L2 = 1, DR_PEND = 2, DR_SRC = 3, DR_OWN = 4;

  // IPv4 to one of the ports' own addresses (port_ip; 0 is none): the CPU's
  function automatic logic to_us(int f);
    if (!routed(f)) return 1'b0;
    foreach (port_ip[k]) if (port_ip[k] != 0 && frames[f].ip_dst == port_ip[k]) return 1'b1;
    return 1'b0;
  endfunction

  function automatic int drop_why(int f);
    route_t rs = lookup(ip_src[f]);
    route_t rd = lookup(frames[f].ip_dst);
    nbr_t   e;
    logic   dec = !frames[f].bypass_all && !frames[f].bypass_stage;
    logic   ours = from_port(f) && f_dmac[f] == port_mac[f_src[f] - DPE_ADDR_ETH_1];
    logic   pend = to_nbr(f, rd) && nbr_tag(f, rd, e) && !e.valid && e.pend;
    if (dec && from_port(f) && (f_dmac[f][40] || !ours)) return DR_L2;
    if (dec && routed(f)) begin
      if (!(rs.encrypt && rs.peer_idx == frames[f].tid)) return DR_SRC;
      if (to_us(f)) return DR_OWN;
      return pend ? DR_PEND : 0;
    end
    if (l2_group(f)) return 0;
    if (from_port(f) && !ours) return DR_L2;
    if (to_us(f)) return 0;  // to the CPU
    return pend ? DR_PEND : 0;
  endfunction

  function automatic logic dropped(int f);
    return drop_why(f) != 0;
  endfunction

  // the drop pulses, counted as csr.dpe_drops counts them
  int hw_drops[5] = '{0, 0, 0, 0, 0};
  always @(posedge clk) begin
    if (!rst) begin
      if (drop.l2) hw_drops[DR_L2]++;
      if (drop.pending) hw_drops[DR_PEND]++;
      if (drop.src) hw_drops[DR_SRC]++;
      if (drop.own) hw_drops[DR_OWN]++;
    end
  end

  // the sink: always ready (stall_out makes the backpressure); checks
  // every beat against the frame it belongs to
  assign to_snk.tready = 1'b1;
  int rx_frame = 0, rx_beat = 0;
  int nb_hits = 0, nb_misses = 0;  // frames to a neighbor: rewritten, to the CPU

  always @(posedge clk) begin
    if (!rst && to_snk.tvalid && to_snk.tready) begin
      while (rx_beat == 0 && rx_frame < n_frames && dropped(rx_frame)) rx_frame++;
      if (rx_frame >= n_frames) begin
        $display("ERROR: a beat after the last frame");
        errors++;
      end
      else begin
        automatic int f = rx_frame;
        automatic int beats = (frames[f].len + 15) / 16;
        // a frame shorter than its IPv4 destination: the defaults (CPU, not encrypted)
        // (and one to a group address, or to one of our own addresses)
        automatic route_t r = (routed(f) && !l2_group(f) && !to_us(f)) ? lookup(frames[f].ip_dst) :
            '{valid: 0, prefix: '0, mask: '0, peer_idx: '0, encrypt: 0, dst: DPE_ADDR_CPU, gateway: '0};
        automatic dpe_tuser_t want_user;
        automatic dpe_peer_idx_t want_tid;
        automatic logic bad = 1'b0;
        automatic logic [47:0] nb_mac = '0;
        // to a neighbor: its MAC and the port's (frame bytes 0 to 11), or
        // no entry: to the CPU as it is
        automatic logic rewrite = to_nbr(f, r) && nbr_hit(f, r, nb_mac);
        if (to_nbr(f, r) && !rewrite) begin
          r.dst = DPE_ADDR_CPU;
          if (rx_beat == 0) nb_misses++;
        end
        if (rewrite && rx_beat == 0) nb_hits++;
        if (frames[f].bypass_all) begin
          want_user = '{bypass_all: 1'b1, bypass_stage: frames[f].bypass_stage,
                        src: f_src[f], dst: frames[f].dst};
          want_tid = frames[f].tid;
        end
        else begin
          // the encryptor next: bypassed unless the route goes through the tunnel
          want_user = '{bypass_all: 1'b0, bypass_stage: ~r.encrypt,
                        src: f_src[f], dst: r.dst};
          want_tid = r.peer_idx;
        end
        if (to_snk.tkeep !== keep_of(f, rx_beat) || to_snk.tlast !== (rx_beat == beats - 1))
          bad = 1'b1;
        for (int b = 0; b < 16; b++) begin
          automatic int n = 16 * rx_beat + b;
          automatic byte_t want = frame_byte(f, n);
          if (rewrite && n < 6) want = nb_mac[8*(5-n)+:8];
          if (rewrite && n >= 6 && n < 12) want = port_mac[r.dst - DPE_ADDR_ETH_1][8*(11-n)+:8];
          if (n < frames[f].len && to_snk.tdata[8*b+:8] !== want) bad = 1'b1;
        end
        // a frame without its full IPv4 destination (under 34 bytes): any route
        if (to_snk.tuser.dst !== want_user.dst || to_snk.tid !== want_tid)
          bad = 1'b1;
        if (to_snk.tuser.bypass_all !== want_user.bypass_all || to_snk.tuser.src !== want_user.src ||
            to_snk.tuser.bypass_stage !== want_user.bypass_stage)
          bad = 1'b1;
        if (bad) begin
          $display("ERROR: frame %0d beat %0d: keep %h last %b tuser %b tid %h; want keep %h last %b tuser %b tid %h",
                   f, rx_beat, to_snk.tkeep, to_snk.tlast, to_snk.tuser, to_snk.tid,
                   keep_of(f, rx_beat), rx_beat == beats - 1, want_user, want_tid);
          errors++;
        end
        if (to_snk.tlast) begin
          rx_frame++;
          rx_beat = 0;
        end
        else rx_beat++;
      end
    end
  end

  //------------------------------------------------------------------
  initial begin
    // dst, peer of each frame: 10.1.2.3 ETH_3 9; 10.1.9.9 ETH_2 5;
    // 10.200.0.1 ETH_1 3; 192.168.1.77 ETH_4 7; 8.8.8.8 the default
    frames[0] = '{len: 60,   ip_dst: ip4(10, 1, 2, 3),     bypass_all: 0, dst: DPE_ADDR_CPU,
                  bypass_stage: 0, tid: 0};
    frames[1] = '{len: 64,   ip_dst: ip4(10, 1, 9, 9),     bypass_all: 0, dst: DPE_ADDR_CPU,
                  bypass_stage: 1, tid: 0};
    frames[2] = '{len: 77,   ip_dst: ip4(10, 200, 0, 1),   bypass_all: 0, dst: DPE_ADDR_CPU,
                  bypass_stage: 1, tid: 0};
    frames[3] = '{len: 128,  ip_dst: ip4(192, 168, 1, 77), bypass_all: 0, dst: DPE_ADDR_CPU,
                  bypass_stage: 1, tid: 0};
    frames[4] = '{len: 48,   ip_dst: ip4(8, 8, 8, 8),      bypass_all: 0, dst: DPE_ADDR_CPU,
                  bypass_stage: 1, tid: 0};
    frames[5] = '{len: 100,  ip_dst: ip4(10, 1, 2, 200),   bypass_all: 1, dst: DPE_ADDR_ETH_2,
                  bypass_stage: 1, tid: 8'h42};
    frames[6] = '{len: 1514, ip_dst: ip4(192, 168, 1, 1),  bypass_all: 0, dst: DPE_ADDR_CPU,
                  bypass_stage: 1, tid: 0};
    frames[7] = '{len: 34,   ip_dst: ip4(10, 1, 2, 4),     bypass_all: 0, dst: DPE_ADDR_CPU,
                  bypass_stage: 1, tid: 0};
    frames[8] = '{len: 20,   ip_dst: ip4(10, 1, 2, 5),     bypass_all: 0, dst: DPE_ADDR_CPU,
                  bypass_stage: 1, tid: 0};
    frames[9] = '{len: 14,   ip_dst: ip4(10, 1, 2, 6),     bypass_all: 0, dst: DPE_ADDR_CPU,
                  bypass_stage: 0, tid: 0};
    // a frame of entry 0 (encrypted), then one of 33 bytes: 3 of its 4 IPv4
    // destination bytes, the 4th left from the frame before; it must take the
    // defaults, not entry 0
    frames[10] = '{len: 100, ip_dst: ip4(10, 1, 2, 7),     bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 1, tid: 0};
    frames[11] = '{len: 33,  ip_dst: ip4(10, 1, 2, 7),     bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 0, tid: 0};
    // a destination no entry matches: the defaults (CPU, not encrypted)
    frames[12] = '{len: 64,  ip_dst: ip4(203, 0, 113, 9),  bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 1, tid: 0};

    for (int f = 0; f < MAX_FRAMES; f++) begin
      ip_src[f]   = ip4(198, 51, 100, f);  // no route: dropped if decrypted
      eth_type[f] = 16'h0800;
      f_src[f]    = DPE_ADDR_CPU;
      f_dmac[f]   = '0;
    end
    // decrypted from peer 9, whose route (entry 0) has its source
    frames[0].tid = 8'd9;
    ip_src[0]     = ip4(10, 1, 2, 77);
    // 13: decrypted from peer 9, its source; to 192.168.1.5 (ETH_4, plain)
    frames[13] = '{len: 80,  ip_dst: ip4(192, 168, 1, 5),  bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 0, tid: 8'd9};
    ip_src[13] = ip4(10, 1, 2, 50);
    // 14: decrypted from peer 9, a source of peer 3's (entry 2): dropped
    frames[14] = '{len: 80,  ip_dst: ip4(192, 168, 1, 5),  bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 0, tid: 8'd9};
    ip_src[14] = ip4(10, 200, 0, 9);
    // 15: decrypted from peer 5, its route (entry 1) not encrypted: dropped
    frames[15] = '{len: 80,  ip_dst: ip4(192, 168, 1, 5),  bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 0, tid: 8'd5};
    ip_src[15] = ip4(10, 1, 9, 1);
    // 16: ARP, its bytes 30 to 33 like entry 0's: the defaults (to the CPU)
    frames[16] = '{len: 60,  ip_dst: ip4(10, 1, 2, 3),     bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 1, tid: 0};
    eth_type[16] = 16'h0806;
    // 17: decrypted, no source route: dropped; 18: a plain frame after it
    frames[17] = '{len: 64,  ip_dst: ip4(10, 1, 9, 9),     bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 0, tid: 8'd9};
    frames[18] = '{len: 64,  ip_dst: ip4(10, 1, 9, 9),     bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 1, tid: 0};
    // 19: decrypted, 40 bytes (all in the buffer), a source of peer 3's: dropped
    frames[19] = '{len: 40,  ip_dst: ip4(192, 168, 1, 5),  bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 0, tid: 8'd9};
    ip_src[19] = ip4(10, 200, 0, 9);
    // 20: a plain frame right after it
    frames[20] = '{len: 60,  ip_dst: ip4(10, 1, 2, 3),     bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 1, tid: 0};

    // 21: plain to 192.168.1.9: its entry has its address, not valid: to the CPU
    frames[21] = '{len: 70,  ip_dst: ip4(192, 168, 1, 9),  bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 1, tid: 0};
    // 22: plain to 192.168.1.200: entry 8 holds another address: to the CPU
    frames[22] = '{len: 64,  ip_dst: ip4(192, 168, 1, 200), bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 1, tid: 0};
    // 23: decrypted from peer 9, its source, to 10.1.5.5: through the
    // gateway of entry 1 (ETH_2)
    frames[23] = '{len: 96,  ip_dst: ip4(10, 1, 5, 5),     bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 0, tid: 8'd9};
    ip_src[23] = ip4(10, 1, 2, 60);

    // Ingress (in from a port): 24 to eth1's MAC, to 192.168.1.5: routed and
    // rewritten; 25 to another host's MAC: dropped; 26 broadcast, 27
    // multicast: to the CPU; 30 decrypted, its outer header to another MAC:
    // dropped
    for (int f = 24; f < 28; f++)
      frames[f] = '{len: 72, ip_dst: ip4(192, 168, 1, 5), bypass_all: 0, dst: DPE_ADDR_CPU,
                    bypass_stage: 1, tid: 0};
    f_src[24] = DPE_ADDR_ETH_1;
    f_dmac[24] = 48'h02_00_5E_00_00_01;
    f_src[25] = DPE_ADDR_ETH_1;
    f_dmac[25] = 48'h00_11_22_33_44_55;
    f_src[26] = DPE_ADDR_ETH_2;
    f_dmac[26] = '1;
    f_src[27] = DPE_ADDR_ETH_2;
    f_dmac[27] = 48'h01_00_5E_00_00_01;
    // the pending next hop 192.168.1.33: 28 plain, 29 decrypted (from peer 9,
    // its source): dropped; 31 to 192.168.1.97, the same entry: to the CPU
    frames[28] = '{len: 64,  ip_dst: ip4(192, 168, 1, 33), bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 1, tid: 0};
    frames[29] = '{len: 80,  ip_dst: ip4(192, 168, 1, 33), bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 0, tid: 8'd9};
    ip_src[29] = ip4(10, 1, 2, 51);
    frames[30] = '{len: 80,  ip_dst: ip4(192, 168, 1, 5),  bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 0, tid: 8'd9};
    ip_src[30] = ip4(10, 1, 2, 52);
    f_src[30]  = DPE_ADDR_ETH_3;
    f_dmac[30] = 48'h02_00_5E_00_00_04;  // eth4's, not eth3's
    frames[31] = '{len: 64,  ip_dst: ip4(192, 168, 1, 97), bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 1, tid: 0};
    // decrypted from peer 9, its source, the outer header to a group address
    // (32 broadcast, 33 multicast): dropped, not to the CPU (review of #82)
    for (int f = 32; f < 34; f++) begin
      frames[f] = '{len: 80, ip_dst: ip4(192, 168, 1, 5), bypass_all: 0, dst: DPE_ADDR_CPU,
                    bypass_stage: 0, tid: 8'd9};
      ip_src[f] = ip4(10, 1, 2, 53 + f);
      f_src[f]  = DPE_ADDR_ETH_1;
    end
    f_dmac[32] = '1;
    f_dmac[33] = 48'h01_00_5E_00_00_09;
    // Local (review of #82): 34 in from eth2 to its own address 10.1.0.254,
    // which route 1 covers through the gateway 10.1.0.1 (a valid neighbor):
    // to the CPU, not back out; 35 decrypted from peer 9, its source, to it:
    // dropped (own); 36 decrypted, a source of peer 3's, to it: the source
    // check first (src); 37 to 0.0.0.0 (eth3 has no address): routed (63)
    for (int f = 34; f < 37; f++) begin
      frames[f] = '{len: 72, ip_dst: ip4(10, 1, 0, 254), bypass_all: 0, dst: DPE_ADDR_CPU,
                    bypass_stage: 0, tid: 8'd9};
    end
    frames[34].bypass_stage = 1;
    frames[34].tid = 0;
    f_src[34]  = DPE_ADDR_ETH_2;
    f_dmac[34] = 48'h02_00_5E_00_00_02;
    ip_src[35] = ip4(10, 1, 2, 90);
    ip_src[36] = ip4(10, 200, 0, 90);
    frames[37] = '{len: 64, ip_dst: '0, bypass_all: 0, dst: DPE_ADDR_CPU, bypass_stage: 1, tid: 0};

    csr_cfg = '{req: 1'b0, addr: '0, req_is_wr: 1'b0, wr_data: '0, wr_biten: '0};
    nb_cfg  = '{req: 1'b0, addr: '0, req_is_wr: 1'b0, wr_data: '0, wr_biten: '0};
    n_frames = 0;
    rst = 1'b1;
    repeat (4) @(negedge clk);
    rst = 1'b0;

    // 1. the table, over the CSR port, then read back
    for (int i = 0; i < ENTRIES; i++) begin
      csr_write(i, 0, table_m[i].prefix);
      csr_write(i, 1, table_m[i].mask);
      csr_write(i, 2, peer_word(table_m[i]));
      csr_write(i, 3, dst_word(table_m[i]));
      csr_write(i, 4, table_m[i].gateway);
    end
    for (int i = 0; i < 4; i++) begin
      csr_read(i, 0, table_m[i].prefix);
      csr_read(i, 1, table_m[i].mask);
      csr_read(i, 2, peer_word(table_m[i]));
      csr_read(i, 3, dst_word(table_m[i]));
      csr_read(i, 4, table_m[i].gateway);
    end
    csr_read(62, 3, dst_word(table_m[62]));  // free: valid clear
    csr_read(30, 4, table_m[30].gateway);
    csr_read(30, 5, '0);  // no field there

    // the neighbor table: empty after reset; every entry written (valid
    // last), then a few read back
    nb_read(13, 3, '0);
    for (int i = 0; i < NB_ENTRIES; i++) begin
      for (int w = 0; w < 4; w++) nb_write(i, w, nb_word(nbr_m[i], w));
    end
    foreach (nb_check[k]) begin
      for (int w = 0; w < 4; w++) nb_read(nb_check[k], w, nb_word(nbr_m[nb_check[k]], w));
    end

    // byte lanes: the CPU writes encrypt alone (byte 1), peer_idx stays
    csr_write(60, 2, 32'h0000_0100, 32'h0000_FF00);
    table_m[60].encrypt = 1'b1;
    csr_read(60, 2, peer_word(table_m[60]));
    // and peer_idx alone (byte 0): encrypt stays
    csr_write(61, 2, 32'h0000_0055, 32'h0000_00FF);
    table_m[61].peer_idx = 8'h55;
    csr_read(61, 2, peer_word(table_m[61]));

    // 2. the frames
    n_frames = 38;
    for (int t = 0; t < TIMEOUT_CLKS && rx_frame < n_frames; t++) begin
      @(negedge clk);
      while (rx_frame < n_frames && dropped(rx_frame) && !to_snk.tvalid) rx_frame++;
    end
    if (rx_frame < n_frames) begin
      $display("ERROR: %0d of %0d frames out", rx_frame, n_frames);
      errors++;
    end
    // 3. to a neighbor: frames 1, 3, 13, 18, 23, 24 rewritten; 6, 21, 22, 31
    // to the CPU; 4. 25, 28, 29, 30, 32, 33 dropped
    if (nb_hits != 6 || nb_misses != 4) begin
      $display("ERROR: %0d frames to a neighbor, %0d to the CPU; want 6, 4", nb_hits, nb_misses);
      errors++;
    end
    if (drop_why(25) != DR_L2 || drop_why(28) != DR_PEND || drop_why(29) != DR_PEND ||
        drop_why(30) != DR_L2 || drop_why(32) != DR_L2 || drop_why(33) != DR_L2 ||
        drop_why(14) != DR_SRC || dropped(26) || dropped(27) || dropped(24) || dropped(31) ||
        dropped(34) || !to_us(34) || drop_why(35) != DR_OWN || drop_why(36) != DR_SRC ||
        dropped(37) || to_us(37) || lookup(ip4(8, 8, 8, 8)).valid) begin
      $display("ERROR: the bench's model drops the wrong frames");
      errors++;
    end
    // 5. the drop pulses: one per dropped frame, its reason (the counters)
    begin
      automatic int want[5] = '{0, 0, 0, 0, 0};
      for (int f = 0; f < n_frames; f++) want[drop_why(f)]++;
      // the last frames may be dropped ones, still in the block: wait for
      // the source to finish and the block to empty
      wait (!from_src.tvalid);
      repeat (8) @(negedge clk);
      wait (dut_idle && !to_dut.tvalid);
      repeat (4) @(negedge clk);
      for (int k = 1; k < 5; k++) begin
        if (hw_drops[k] != want[k]) begin
          $display("ERROR: drops (1 l2, 2 pending, 3 src, 4 own) %0d: %0d pulses, want %0d", k,
                   hw_drops[k], want[k]);
          errors++;
        end
      end
      $display("drops: l2 %0d, pending %0d, src %0d, own %0d", hw_drops[DR_L2], hw_drops[DR_PEND],
               hw_drops[DR_SRC], hw_drops[DR_OWN]);
    end

    if (errors == 0)
      $display("RESULT: PASS (%0d frames, %0d to a neighbor, %0d neighbor misses, %0d drops counted, CSR read-back)",
               n_frames, nb_hits, nb_misses,
               hw_drops[DR_L2] + hw_drops[DR_PEND] + hw_drops[DR_SRC] + hw_drops[DR_OWN]);
    else $display("RESULT: FAIL (%0d errors)", errors);
    $finish(2);
  end
endmodule

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
