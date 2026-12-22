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
//      (none, invalid, or other neighbors in both ways of its set) it goes
//      to the CPU as it is. Decrypted to the LAN, LAN to LAN, a gateway
//      route, an encrypted route, a CPU route; the neighbor table read back
//      (both ways). A next hop whose entry is pending (the CPU asked for its
//      MAC): dropped, plain or decrypted; another address in its set: to
//      the CPU. 2-way set associative (#94): two neighbors in one set
//      (192.168.1.5 and .69, way 1 and way 0) both hit, each with its own
//      MAC, plain and decrypted; a third in it (.133) misses.
//   4. Ingress: frames in from an Ethernet port to its MAC are routed, to
//      another unicast MAC dropped (also decrypted ones), to broadcast or
//      multicast sent to the CPU.
//   5. Local: IPv4 to one of the ports' own addresses goes to the CPU, also
//      when a route through a gateway with a known MAC covers it; decrypted,
//      it is dropped (own) after its source check. A free routing entry
//      (valid clear, 0/0) matches nothing.
//   6. TTL (#93): every frame carries a real IPv4 header (its checksum
//      right). Routed on (out of one Ethernet port, or encrypted) from a
//      port, plain or decrypted: TTL 1 lower, the checksum the bench's own
//      full recompute (64 to 63, 2 to 1; 9 to 8 decrypted and encrypted
//      again; checksums 0x0000, 0x00FF, 0xFEFF and 0x0100 before). TTL 1 or
//      0 routed on (plain, encrypt route): to the CPU as it is, while the
//      token bucket (TTL_BURST 3 here, refilled every TTL_TOKEN_CLKS 50000)
//      has a token, else dropped (ttl); decrypted: dropped (ttl). Never
//      changed: what the CPU sends (src CPU), bypass_all, to one of our
//      addresses, to a group address, a neighbor miss (to the CPU with its
//      TTL), a route to the CPU, no route. Version 6 or IHL 4: the defaults
//      (the CPU), decrypted dropped (src). A second batch after a refill:
//      one token. And ipv4_csum_ttl_dec against the full checksum on 1000
//      random headers.
//   7. Pings through the tunnel (#97): a decrypted ICMP echo request to one
//      of our addresses, past its source check, goes to the CPU with tid =
//      its peer while its bucket (ECHO_BURST 2 here) has a token, else it
//      is dropped (own); an echo reply, a fragment, IHL 6 or a source of
//      another peer's: dropped (own, src); one not to us is routed on. A
//      plain echo to us goes to the CPU with tid 0, as does every plain
//      frame. The CPU's frame for one peer (tid set): out encrypted through
//      that peer's route; to another peer's route, a plain route, no route,
//      to us, not IPv4: dropped (src). Every decrypted frame to the CPU
//      carries its peer: a decrypted one whose next hop has no MAC too. A
//      decrypted frame tagged 0 (no peer) is dropped (src), as is a CPU
//      frame that is bypass_all with a tid.
//   8. Header checksum (#106): routed on with a bad IPv4 header checksum,
//      dropped (csum): plain, into the tunnel, decrypted, to a pending next
//      hop, TTL 1 (no token taken: after the refill, a bad one, then a TTL
//      1 frame that gets the token); decrypted with a source of another
//      peer's: the source check first (src). Unchanged with a bad one: to
//      us, no route (to the CPU), the CPU's own, bypass_all. Options: IHL 6
//      and 8 (decrypted) with their checksum right routed on, TTL 1 lower;
//      IHL 7 with the checksum over the first 20 bytes only, IHL 8 cut short
//      by the frame: dropped (csum); IHL 9 and 15 (also to us): dropped
//      (opts), plain or decrypted. A total length under the header (IHL 5,
//      19; IHL 6 decrypted, 23): dropped (csum). And ipv4_hdr_sum, beat by
//      beat, on 1000 random headers of IHL 5 to 8 (the other beat bytes
//      junk) and an IHL 8 header of 0xFF bytes (the most carries): 0xFFFF
//      folded, not with the checksum wrong.
//   Every output beat is checked: tdata (kept bytes), tkeep, tlast, tuser,
//   tid (a plain frame's: 0, but the decrypted echo request's).
//==========================================================================

module tb;
  import dpe_pkg::*;
  import csr_pkg::*;
  import net_pkg::*;
  import lkup_pkg::*;

  localparam int ENTRIES = 64;
  localparam int MAX_FRAMES = 105;
  localparam int PHASE1_FRAMES = MAX_FRAMES - 3;  // then, after a refill, the rest
  // after the refill: a TTL 1 frame with a bad checksum (dropped, csum: no
  // token taken), then the two TTL frames REFILL0, REFILL0 + 1
  localparam int REFILL0 = PHASE1_FRAMES + 1;
  localparam int CS0 = 83;  // the checksum frames (#106): CS0 to CS0 + 18
  localparam int TIMEOUT_CLKS = 20000;
  // the TTL token bucket: small, so that the bench runs it dry
  localparam int TOKEN_CLKS = 50_000;
  localparam int BURST = 3;
  // and the echo requests' (#97)
  localparam int ECHO_BURST = 2;

  logic clk, rst;

  axis_if #(.DATA_W(DPE_DATA_W), .ID_W(DPE_ID_W), .user_t(dpe_tuser_t)) from_src (.clk(clk), .rst_n(~rst));
  axis_if #(.DATA_W(DPE_DATA_W), .ID_W(DPE_ID_W), .user_t(dpe_tuser_t)) to_dut   (.clk(clk), .rst_n(~rst));
  axis_if #(.DATA_W(DPE_DATA_W), .ID_W(DPE_ID_W), .user_t(dpe_tuser_t)) from_dut (.clk(clk), .rst_n(~rst));
  axis_if #(.DATA_W(DPE_DATA_W), .ID_W(DPE_ID_W), .user_t(dpe_tuser_t)) to_snk   (.clk(clk), .rst_n(~rst));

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

  lkup_egress #(.ENTRY_COUNT(ENTRIES), .TTL_TOKEN_CLKS(TOKEN_CLKS), .TTL_BURST(BURST),
                .ECHO_TOKEN_CLKS(TOKEN_CLKS), .ECHO_BURST(ECHO_BURST)) dut (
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
                     peer_idx: dpe_peer_idx_t'(63 - i), encrypt: i[0], dst: DPE_ADDR_CPU,
                     gateway: ip4(172, 31, 0, i)};
    // 62: free, 0/0: were it taken, it would match every address left
    table_m[62] = '{valid: 0, prefix: '0, mask: '0, peer_idx: 6'h22, encrypt: 0, dst: DPE_ADDR_ETH_1,
                    gateway: '0};
    table_m[0]  = '{valid: 1, prefix: ip4(10, 1, 2, 0),    mask: ip4(255, 255, 255, 0), peer_idx: 6'd9, encrypt: 1,
                    dst: DPE_ADDR_ETH_3, gateway: ip4(10, 1, 2, 1)};
    // through a gateway, 10.1.0.1 (neighbor entry 1)
    table_m[1]  = '{valid: 1, prefix: ip4(10, 1, 0, 0),    mask: ip4(255, 255, 0, 0),   peer_idx: 6'd5, encrypt: 0,
                    dst: DPE_ADDR_ETH_2, gateway: ip4(10, 1, 0, 1)};
    table_m[2]  = '{valid: 1, prefix: ip4(10, 0, 0, 0),    mask: ip4(255, 0, 0, 0),     peer_idx: 6'd3, encrypt: 1,
                    dst: DPE_ADDR_ETH_1, gateway: '0};
    // directly connected: the next hop is the destination
    table_m[3]  = '{valid: 1, prefix: ip4(192, 168, 1, 0), mask: ip4(255, 255, 255, 0), peer_idx: 6'd7, encrypt: 0,
                    dst: DPE_ADDR_ETH_4, gateway: '0};
    // 4: 172.31.255.4/32 encrypted to peer 0 (#97: no peer; a frame
    // decrypted with tag 0 from it is dropped all the same)
    table_m[4].peer_idx = '0;
    table_m[4].encrypt  = 1'b1;
    // 0.0.0.0/16, unlike the defaults: a short frame (its address read as 0.0.x.x)
    // must not get it; other addresses can miss the table
    table_m[63] = '{valid: 1, prefix: '0, mask: ip4(255, 255, 0, 0), peer_idx: 6'h3F, encrypt: 1, dst: DPE_ADDR_ETH_4,
                    gateway: '0};
  end

  //------------------------------------------------------------------
  // The neighbor table (#94): 2-way set associative, neighbor a in set
  // a[4:0], either way; entry e (the CSR's) is set e[5:1], way e[0]
  //------------------------------------------------------------------
  typedef struct {
    logic [31:0] ip;
    logic [47:0] mac;
    logic        valid;
    logic        pend;  // the CPU asked for its MAC: frames to ip dropped
  } nbr_t;

  nbr_t nbr_m[NB_ENTRIES];
  // the entries read back: both ways of sets 1 and 5, and a few more
  int   nb_check[8] = '{2, 3, 10, 11, 18, 33, 42, 63};

  function automatic int nb_e(int set, int way);
    return NB_WAYS * set + way;
  endfunction

  initial begin
    // by default, an invalid entry of an address in its set (172.30.0.x)
    for (int i = 0; i < NB_ENTRIES; i++)
      nbr_m[i] = '{ip: ip4(172, 30, 0, i / NB_WAYS + NB_SETS * (i % NB_WAYS)),
                   mac: 48'hA0_00_00_00_00_00 | 48'(i), valid: 1'b0, pend: 1'b0};
    // set 1: 10.1.0.1, the gateway of route 1 (way 0); 192.168.1.33, asked
    // for (pending, way 1); .97 (set 1 too): in neither way
    nbr_m[nb_e(1, 0)]  = '{ip: ip4(10, 1, 0, 1),     mac: 48'h00_10_01_00_01_01, valid: 1'b1,
                           pend: 1'b0};
    nbr_m[nb_e(1, 1)]  = '{ip: ip4(192, 168, 1, 33), mac: 48'h00_C0_A8_01_21_21, valid: 1'b0,
                           pend: 1'b1};
    // hosts of 192.168.1.0/24 (route 3): set 5 holds .69 (way 0) and .5
    // (way 1), both valid (#94: they share address bits 5:0 too); .133
    // (set 5) is in neither; .77 in set 13
    nbr_m[nb_e(5, 0)]  = '{ip: ip4(192, 168, 1, 69), mac: 48'h00_C0_A8_01_45_45, valid: 1'b1,
                           pend: 1'b0};
    nbr_m[nb_e(5, 1)]  = '{ip: ip4(192, 168, 1, 5),  mac: 48'h00_C0_A8_01_05_05, valid: 1'b1,
                           pend: 1'b0};
    nbr_m[nb_e(13, 0)] = '{ip: ip4(192, 168, 1, 77), mac: 48'h00_C0_A8_01_4D_4D, valid: 1'b1,
                           pend: 1'b0};
    // .9: its address, but not valid
    nbr_m[nb_e(9, 0)]  = '{ip: ip4(192, 168, 1, 9),  mac: 48'h00_C0_A8_01_09_09, valid: 1'b0,
                           pend: 1'b0};
    // entry 42 (set 21, way 0): valid, for the read-back
    nbr_m[42] = '{ip: ip4(172, 30, 0, 21),  mac: 48'hFE_DC_BA_98_76_54, valid: 1'b1, pend: 1'b0};
  end

  // the peer_idx register: peer_idx in [7:0], encrypt in bit 8
  function automatic logic [31:0] peer_word(route_t e);
    return 32'({e.encrypt, 2'b00, e.peer_idx});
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

  // the neighbor table's port: entry[addr[9:4]] (set addr[9:5], way
  // addr[4]), field at addr[3:2] (0 ip, 1 MAC 47:32, 2 MAC 31:0, 3 valid); a
  // read answers a clock later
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
  // its IPv4 header: version and IHL (byte 14), TTL (byte 22), and an
  // identification (bytes 18, 19) picked for a given checksum (f_hc_set)
  logic [7:0]  f_verihl[MAX_FRAMES];
  logic [7:0]  f_ttl   [MAX_FRAMES];
  logic        f_hc_set[MAX_FRAMES];
  logic [15:0] f_hc    [MAX_FRAMES];
  // ICMP (#97), when f_icmp: flags and fragment offset (bytes 20, 21),
  // protocol (23), and after an IHL 5 header the ICMP type and code (34, 35)
  logic        f_icmp  [MAX_FRAMES];
  logic [15:0] f_frag  [MAX_FRAMES];
  logic [7:0]  f_proto [MAX_FRAMES];
  logic [7:0]  f_itype [MAX_FRAMES];
  logic [7:0]  f_icode [MAX_FRAMES];
  // its header checksum (#106): XOR f_csx (0: right); f_hc20: taken over
  // the first 20 bytes only, the options left out
  logic [15:0] f_csx   [MAX_FRAMES];
  logic        f_hc20  [MAX_FRAMES];
  // its IPv4 total length (bytes 16, 17): f_tlen, or (0) the frame's length - 14
  logic [15:0] f_tlen  [MAX_FRAMES];

  function automatic logic from_port(int f);
    return f_src[f] >= DPE_ADDR_ETH_1 && f_src[f] <= DPE_ADDR_ETH_4 && !frames[f].bypass_all;
  endfunction

  // its IPv4 total length
  function automatic logic [15:0] tlen(int f);
    return (f_tlen[f] != 0) ? f_tlen[f] : 16'(frames[f].len - 14);
  endfunction

  // a frame's bytes, its IPv4 identification and checksum as the pattern
  // has them
  function automatic byte_t raw_byte(int f, int n);
    if (n < 6 && f_src[f] != DPE_ADDR_CPU) return f_dmac[f][8*(5-n)+:8];
    if (f_icmp[f]) begin
      unique0 case (n)
        20: return f_frag[f][15:8];
        21: return f_frag[f][7:0];
        23: return f_proto[f];
        34: return f_itype[f];
        35: return f_icode[f];
      endcase
    end
    unique case (n)
      12: return eth_type[f][15:8];
      13: return eth_type[f][7:0];
      16: return 8'(tlen(f) >> 8);
      17: return 8'(tlen(f));
      26: return ip_src[f][31:24];
      27: return ip_src[f][23:16];
      28: return ip_src[f][15:8];
      29: return ip_src[f][7:0];
      14: return f_verihl[f];
      22: return f_ttl[f];
      30: return frames[f].ip_dst[31:24];
      31: return frames[f].ip_dst[23:16];
      32: return frames[f].ip_dst[15:8];
      33: return frames[f].ip_dst[7:0];
      default: return 8'((f << 4) ^ n ^ (n >> 8));
    endcase
  endfunction

  // one's-complement sum of 16-bit words
  function automatic logic [15:0] oc_add(logic [15:0] a, logic [15:0] b);
    logic [16:0] t = {1'b0, a} + {1'b0, b};
    return t[15:0] + 16'(t[16]);
  endfunction

  // the header's length: IHL words, 20 bytes for an IHL under 5
  function automatic int hdr_len(int f);
    return (f_verihl[f][3:0] > 4'd5) ? 4 * int'(f_verihl[f][3:0]) : 20;
  endfunction

  // the header (bytes 14 to 33, and its options) with identification id and
  // TTL ttl: the sum of its words, the checksum taken as 0 (the bench's own,
  // word by word)
  function automatic logic [15:0] hdr_sum(int f, logic [15:0] id, logic [7:0] ttl);
    logic [15:0] sum = '0;
    for (int n = 14; n < 14 + (f_hc20[f] ? 20 : hdr_len(f)); n += 2) begin
      logic [15:0] w = {raw_byte(f, n), raw_byte(f, n + 1)};
      if (n == 18) w = id;
      if (n == 22) w[15:8] = ttl;
      if (n == 24) w = '0;
      sum = oc_add(sum, w);
    end
    return sum;
  endfunction

  // lkup_egress's header sum (#106): ipv4_hdr_sum over the 3 beats of a
  // frame with an ihl-word header hb at byte 14 (every other byte junk), beat
  // by beat, its carries folded in
  typedef logic [7:0] hbytes_t[32];
  function automatic logic [15:0] beats_sum(hbytes_t hb, logic [3:0] ihl, logic [7:0] junk);
    beat_t       b[3];
    logic [19:0] s = '0;
    for (int i = 0; i < 3; i++) b[i] = {BEAT_BYTES{junk}};
    for (int n = 0; n < 4 * int'(ihl); n++)
      b[(IPV4_OFFSET+n)/16][8*((IPV4_OFFSET+n)%16)+:8] = hb[n];
    for (int i = 0; i < 3; i++) s += 20'(ipv4_hdr_sum(b[i], 2'(i), ihl));
    s = 20'(s[15:0]) + 20'(s[19:16]);
    return s[15:0] + 16'(s[16]);
  endfunction

  // the checksum of an ihl-word header hb, its checksum field taken as 0
  function automatic logic [15:0] hb_csum(hbytes_t hb, logic [3:0] ihl);
    logic [15:0] sum = '0;
    for (int n = 0; n < 4 * int'(ihl); n += 2)
      if (n != 10) sum = oc_add(sum, {hb[n], hb[n+1]});
    return ~sum;
  endfunction

  // the identification: the pattern's, or the one that gives checksum f_hc
  function automatic logic [15:0] hdr_id(int f);
    logic [15:0] pat = {raw_byte(f, 18), raw_byte(f, 19)};
    if (!f_hc_set[f]) return pat;
    // the other words' sum s: id = ~hc - s, so that s + id = ~hc
    return oc_add(~f_hc[f], ~hdr_sum(f, '0, f_ttl[f]));
  endfunction

  function automatic logic [15:0] hdr_csum(int f, logic [7:0] ttl);
    return ~hdr_sum(f, hdr_id(f), ttl);
  endfunction

  function automatic byte_t frame_byte(int f, int n);
    logic [15:0] id = hdr_id(f), hc = hdr_csum(f, f_ttl[f]) ^ f_csx[f];
    unique case (n)
      18: return id[15:8];
      19: return id[7:0];
      24: return hc[15:8];
      25: return hc[7:0];
      default: return raw_byte(f, n);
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
    for (int f = 0; f < MAX_FRAMES; f++) begin
      automatic int beats = (frames[f].len + 15) / 16;
      // the next batch
      while (f >= n_frames) begin
        from_src.tvalid = 1'b0;
        @(negedge clk);
      end
      for (int k = 0; k < beats; k++) begin
        from_src.tvalid = 1'b1;
        for (int b = 0; b < 16; b++)
          from_src.tdata[8*b+:8] = (16 * k + b < frames[f].len) ? frame_byte(f, 16 * k + b) : 8'h00;
        from_src.tkeep = keep_of(f, k);
        from_src.tlast = (k == beats - 1);
        from_src.tuser = '{bad: 1'b0, bypass_all: frames[f].bypass_all, bypass_stage: frames[f].bypass_stage,
                           src: f_src[f], dst: frames[f].dst};
        from_src.tid = frames[f].tid;
        do @(posedge clk); while (!from_src.tready);
        @(negedge clk);
      end
    end
    from_src.tvalid = 1'b0;
  end

  // IPv4 (version 4, IHL 5 to 8) with its whole destination: routed;
  // anything else takes the defaults
  function automatic logic routed(int f);
    return frames[f].len >= 34 && eth_type[f] == 16'h0800 && f_verihl[f][7:4] == 4'd4 &&
        f_verihl[f][3:0] >= 4'd5 && f_verihl[f][3:0] <= 4'd8;
  endfunction

  // its IPv4 header checksum is wrong, its total length under the header's,
  // or the frame cuts the header short (#106)
  function automatic logic csum_bad(int f);
    return f_csx[f] != 0 || (f_hc20[f] && hdr_len(f) > 20) || frames[f].len < 14 + hdr_len(f) ||
        int'(tlen(f)) < hdr_len(f);
  endfunction

  // IPv4 with IHL 9 to 15, in from a port (#106): options longer than the
  // block checks, dropped (opts)
  function automatic logic hdr_long(int f);
    return frames[f].len >= 34 && eth_type[f] == 16'h0800 && f_verihl[f][7:4] == 4'd4 &&
        f_verihl[f][3:0] > 4'd8 && !frames[f].bypass_all;
  endfunction

  function automatic logic one_port(dpe_addr_t d);
    return d >= DPE_ADDR_ETH_1 && d <= DPE_ADDR_ETH_4;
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

  // a way of its next hop's set holds it, valid (mac: its MAC)
  function automatic logic nbr_hit(int f, route_t r, output logic [47:0] mac);
    logic [31:0] nh = (r.gateway != 0) ? r.gateway : frames[f].ip_dst;
    mac = '0;
    for (int w = 0; w < NB_WAYS; w++) begin
      nbr_t e = nbr_m[nb_e(int'(nh[NB_SET_W-1:0]), w)];
      if (e.ip == nh && e.valid) begin
        mac = e.mac;
        return 1'b1;
      end
    end
    return 1'b0;
  endfunction

  // none does, but one holds it pending (the CPU asked for its MAC)
  function automatic logic nbr_pend(int f, route_t r);
    logic [31:0] nh = (r.gateway != 0) ? r.gateway : frames[f].ip_dst;
    logic [47:0] mac;
    logic        pend = 1'b0;
    for (int w = 0; w < NB_WAYS; w++) begin
      nbr_t e = nbr_m[nb_e(int'(nh[NB_SET_W-1:0]), w)];
      if (e.ip == nh && !e.valid && e.pend) pend = 1'b1;
    end
    return pend && !nbr_hit(f, r, mac);
  endfunction

  // Dropped, and why (as lkup_egress counts it, csr.dpe_drops): DR_L2 in from
  // a port to another host's MAC, or decrypted (bypass_stage clear) with its
  // outer header to a group or another host's MAC; DR_SRC decrypted, an inner
  // source that is not its peer's (the source route: encrypted, to that
  // peer); DR_PEND to a pending next hop; DR_OWN decrypted, past its source
  // check, to one of our own addresses. 0: not dropped
  // DR_TTL routed on with TTL 0 or 1: decrypted, or no token left; DR_CSUM
  // routed on with a bad IPv4 header checksum (#106), before its TTL counts;
  // DR_OPTS IHL 9 to 15 in from a port, plain or decrypted
  localparam int DR_L2 = 1, DR_PEND = 2, DR_SRC = 3, DR_OWN = 4, DR_TTL = 5, DR_CSUM = 6;
  localparam int DR_OPTS = 7, DR_N = 8;

  // IPv4 to one of the ports' own addresses (port_ip; 0 is none): the CPU's
  function automatic logic to_us(int f);
    if (!routed(f)) return 1'b0;
    foreach (port_ip[k]) if (port_ip[k] != 0 && frames[f].ip_dst == port_ip[k]) return 1'b1;
    return 1'b0;
  endfunction

  // routed on (out of one Ethernet port, or encrypted) by route r, so its
  // TTL is checked and goes down: not the CPU's own, not to the CPU
  function automatic logic ttl_route(int f, route_t r);
    return routed(f) && !frames[f].bypass_all && !to_us(f) && f_src[f] != DPE_ADDR_CPU &&
        (r.encrypt || one_port(r.dst));
  endfunction

  // plain, routed on with TTL 0 or 1: to the CPU while a token is left
  function automatic logic ttl_exp_plain(int f);
    logic ours = from_port(f) && f_dmac[f] == port_mac[f_src[f] - DPE_ADDR_ETH_1];
    if (frames[f].bypass_all || !frames[f].bypass_stage) return 1'b0;
    if (l2_group(f) || (from_port(f) && !ours)) return 1'b0;
    return ttl_route(f, lookup(frames[f].ip_dst)) && f_ttl[f] <= 1 && !csum_bad(f);
  endfunction

  // an ICMP echo request (#97): IHL 5, not a fragment, type 8 code 0, all in
  // the frame
  function automatic logic echo_req(int f);
    return routed(f) && f_icmp[f] && f_verihl[f][3:0] == 4'd5 && f_proto[f] == 8'd1 &&
        (f_frag[f] & 16'h3FFF) == 0 && f_itype[f] == 8'd8 && f_icode[f] == 8'd0 &&
        frames[f].len >= 36;
  endfunction

  // the CPU's frame for one peer (#97): tid set, not bypass_all, past the
  // decryptor (bypass_stage set)
  function automatic logic pinned(int f);
    return f_src[f] == DPE_ADDR_CPU && !frames[f].bypass_all && frames[f].bypass_stage &&
        frames[f].tid != 0;
  endfunction

  // a decrypted echo request to us, past its source check: to the CPU while
  // the echo bucket has a token
  function automatic logic echo_dec(int f);
    route_t rs = lookup(ip_src[f]);
    logic   ours = from_port(f) && f_dmac[f] == port_mac[f_src[f] - DPE_ADDR_ETH_1];
    if (frames[f].bypass_all || frames[f].bypass_stage) return 1'b0;
    if (from_port(f) && (f_dmac[f][40] || !ours)) return 1'b0;
    return routed(f) && frames[f].tid != 0 && rs.encrypt && rs.peer_idx == frames[f].tid && to_us(f) &&
        echo_req(f);
  endfunction

  // which of those got a token (to the CPU), in frame order: BURST at
  // reset, one more before the second batch (TOKEN_CLKS); the echo
  // requests' bucket the same way (ECHO_BURST)
  logic ttl_tok[MAX_FRAMES];
  logic echo_tok[MAX_FRAMES];
  function automatic void plan_tokens();
    int tokens = BURST, etok = ECHO_BURST;
    for (int f = 0; f < MAX_FRAMES; f++) begin
      if (f == PHASE1_FRAMES) begin
        tokens = (tokens + 1 > BURST) ? BURST : tokens + 1;
        etok   = (etok + 1 > ECHO_BURST) ? ECHO_BURST : etok + 1;
      end
      ttl_tok[f]  = 1'b0;
      echo_tok[f] = 1'b0;
      if (ttl_exp_plain(f)) begin
        ttl_tok[f] = tokens > 0;
        if (tokens > 0) tokens--;
      end
      if (echo_dec(f)) begin
        echo_tok[f] = etok > 0;
        if (etok > 0) etok--;
      end
    end
  endfunction

  function automatic int drop_why(int f);
    route_t rs = lookup(ip_src[f]);
    route_t rd = lookup(frames[f].ip_dst);
    logic   dec = !frames[f].bypass_all && !frames[f].bypass_stage;
    logic   ours = from_port(f) && f_dmac[f] == port_mac[f_src[f] - DPE_ADDR_ETH_1];
    logic   pend = to_nbr(f, rd) && nbr_pend(f, rd);
    // the CPU's bypass_all frame with a tid: dropped (#97)
    if (frames[f].bypass_all && f_src[f] == DPE_ADDR_CPU && frames[f].tid != 0) return DR_SRC;
    // the CPU's for one peer: only through an encrypt route to that peer
    if (pinned(f)) begin
      if (!routed(f) || to_us(f) || !(rd.encrypt && rd.peer_idx == frames[f].tid)) return DR_SRC;
      return 0;
    end
    if (dec && from_port(f) && (f_dmac[f][40] || !ours)) return DR_L2;
    if (dec && routed(f)) begin
      if (frames[f].tid == 0 || !(rs.encrypt && rs.peer_idx == frames[f].tid)) return DR_SRC;
      if (to_us(f)) return (echo_dec(f) && echo_tok[f]) ? 0 : DR_OWN;
      if (ttl_route(f, rd) && csum_bad(f)) return DR_CSUM;
      if (ttl_route(f, rd) && f_ttl[f] <= 1) return DR_TTL;
      return pend ? DR_PEND : 0;
    end
    if (dec) return hdr_long(f) ? DR_OPTS : DR_SRC;  // not IPv4: no inner source to check
    if (l2_group(f)) return 0;
    if (from_port(f) && !ours) return DR_L2;
    if (hdr_long(f) && from_port(f)) return DR_OPTS;
    if (to_us(f)) return 0;  // to the CPU
    if (ttl_route(f, rd) && csum_bad(f)) return DR_CSUM;
    if (ttl_exp_plain(f)) return ttl_tok[f] ? 0 : DR_TTL;
    return pend ? DR_PEND : 0;
  endfunction

  function automatic logic dropped(int f);
    return drop_why(f) != 0;
  endfunction

  // the drop pulses, counted as csr.dpe_drops counts them
  int hw_drops[DR_N] = '{default: 0};
  always @(posedge clk) begin
    if (!rst) begin
      if (drop.l2) hw_drops[DR_L2]++;
      if (drop.pending) hw_drops[DR_PEND]++;
      if (drop.src) hw_drops[DR_SRC]++;
      if (drop.own) hw_drops[DR_OWN]++;
      if (drop.ttl) hw_drops[DR_TTL]++;
      if (drop.csum) hw_drops[DR_CSUM]++;
      if (drop.opts) hw_drops[DR_OPTS]++;
    end
  end

  // the sink: always ready (stall_out makes the backpressure); checks
  // every beat against the frame it belongs to
  assign to_snk.tready = 1'b1;
  int rx_frame = 0, rx_beat = 0;
  int nb_hits = 0, nb_misses = 0;  // frames to a neighbor: rewritten, to the CPU
  int ttl_decs = 0, ttl_cpu = 0;  // frames out with TTL - 1; TTL-expired to the CPU
  int echo_cpu = 0;  // decrypted echo requests to the CPU (#97)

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
        // (and TTL-expired, routed on: to the CPU)
        automatic route_t r = (routed(f) && !l2_group(f) && !to_us(f) && !ttl_exp_plain(f)) ?
            lookup(frames[f].ip_dst) :
            '{valid: 0, prefix: '0, mask: '0, peer_idx: '0, encrypt: 0, dst: DPE_ADDR_CPU, gateway: '0};
        automatic logic ttl_dec;
        automatic logic [15:0] hc_new;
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
        // routed on (the route as it ends up: a neighbor miss goes to the
        // CPU): TTL 1 lower, the checksum recomputed in full
        ttl_dec = !frames[f].bypass_all && !l2_group(f) && ttl_route(f, r) && f_ttl[f] > 1;
        hc_new = hdr_csum(f, f_ttl[f] - 8'd1);
        if (ttl_dec && rx_beat == 0) ttl_decs++;
        if (ttl_exp_plain(f) && rx_beat == 0) ttl_cpu++;
        if (echo_dec(f) && rx_beat == 0) echo_cpu++;
        if (frames[f].bypass_all) begin
          want_user = '{bad: 1'b0, bypass_all: 1'b1, bypass_stage: frames[f].bypass_stage,
                        src: f_src[f], dst: frames[f].dst};
          want_tid = frames[f].tid;
        end
        else begin
          // the encryptor next: bypassed unless the route goes through the tunnel
          want_user = '{bad: 1'b0, bypass_all: 1'b0, bypass_stage: ~r.encrypt,
                        src: f_src[f], dst: r.dst};
          // its peer through the tunnel; plain: 0, but a decrypted frame to
          // the CPU (#97: the echo request, a next hop without a MAC): its peer
          want_tid = r.encrypt ? r.peer_idx :
              (!frames[f].bypass_stage && (r.dst == DPE_ADDR_CPU || r.dst == DPE_ADDR_BCAST)) ?
              frames[f].tid : '0;
        end
        if (to_snk.tkeep !== keep_of(f, rx_beat) || to_snk.tlast !== (rx_beat == beats - 1))
          bad = 1'b1;
        for (int b = 0; b < 16; b++) begin
          automatic int n = 16 * rx_beat + b;
          automatic byte_t want = frame_byte(f, n);
          if (rewrite && n < 6) want = nb_mac[8*(5-n)+:8];
          if (rewrite && n >= 6 && n < 12) want = port_mac[r.dst - DPE_ADDR_ETH_1][8*(11-n)+:8];
          if (ttl_dec && n == 22) want = f_ttl[f] - 8'd1;
          if (ttl_dec && n == 24) want = hc_new[15:8];
          if (ttl_dec && n == 25) want = hc_new[7:0];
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
    // (in from eth3: the CPU's bypass_all frames carry no tid, #97)
    frames[5] = '{len: 100,  ip_dst: ip4(10, 1, 2, 200),   bypass_all: 1, dst: DPE_ADDR_ETH_2,
                  bypass_stage: 1, tid: 6'h2A};
    frames[6] = '{len: 1514, ip_dst: ip4(192, 168, 1, 1),  bypass_all: 0, dst: DPE_ADDR_CPU,
                  bypass_stage: 1, tid: 0};
    frames[7] = '{len: 34,   ip_dst: ip4(10, 1, 2, 4),     bypass_all: 0, dst: DPE_ADDR_CPU,
                  bypass_stage: 1, tid: 0};
    frames[8] = '{len: 20,   ip_dst: ip4(10, 1, 2, 5),     bypass_all: 0, dst: DPE_ADDR_CPU,
                  bypass_stage: 1, tid: 0};
    frames[9] = '{len: 14,   ip_dst: ip4(10, 1, 2, 6),     bypass_all: 0, dst: DPE_ADDR_CPU,
                  bypass_stage: 1, tid: 0};
    // a frame of entry 0 (encrypted), then one of 33 bytes: 3 of its 4 IPv4
    // destination bytes, the 4th left from the frame before; it must take the
    // defaults, not entry 0
    frames[10] = '{len: 100, ip_dst: ip4(10, 1, 2, 7),     bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 1, tid: 0};
    frames[11] = '{len: 33,  ip_dst: ip4(10, 1, 2, 7),     bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 1, tid: 0};
    // a destination no entry matches: the defaults (CPU, not encrypted)
    frames[12] = '{len: 64,  ip_dst: ip4(203, 0, 113, 9),  bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 1, tid: 0};

    for (int f = 0; f < MAX_FRAMES; f++) begin
      ip_src[f]   = ip4(198, 51, 100, f);  // no route: dropped if decrypted
      eth_type[f] = 16'h0800;
      f_src[f]    = DPE_ADDR_CPU;
      f_dmac[f]   = '0;
      f_verihl[f] = 8'h45;
      f_ttl[f]    = 8'd64;
      f_hc_set[f] = 1'b0;
      f_hc[f]     = '0;
      f_icmp[f]   = 1'b0;
      f_frag[f]   = '0;
      f_proto[f]  = 8'd1;
      f_itype[f]  = 8'd8;
      f_icode[f]  = 8'd0;
      f_csx[f]    = '0;
      f_hc20[f]   = 1'b0;
      f_tlen[f]   = '0;
    end
    // decrypted from peer 9, whose route (entry 0) has its source
    frames[0].tid = 6'd9;
    f_src[5] = DPE_ADDR_ETH_3;
    ip_src[0]     = ip4(10, 1, 2, 77);
    // 13: decrypted from peer 9, its source; to 192.168.1.5 (ETH_4, plain)
    frames[13] = '{len: 80,  ip_dst: ip4(192, 168, 1, 5),  bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 0, tid: 6'd9};
    ip_src[13] = ip4(10, 1, 2, 50);
    // 14: decrypted from peer 9, a source of peer 3's (entry 2): dropped
    frames[14] = '{len: 80,  ip_dst: ip4(192, 168, 1, 5),  bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 0, tid: 6'd9};
    ip_src[14] = ip4(10, 200, 0, 9);
    // 15: decrypted from peer 5, its route (entry 1) not encrypted: dropped
    frames[15] = '{len: 80,  ip_dst: ip4(192, 168, 1, 5),  bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 0, tid: 6'd5};
    ip_src[15] = ip4(10, 1, 9, 1);
    // 16: ARP, its bytes 30 to 33 like entry 0's: the defaults (to the CPU)
    frames[16] = '{len: 60,  ip_dst: ip4(10, 1, 2, 3),     bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 1, tid: 0};
    eth_type[16] = 16'h0806;
    // 17: decrypted, no source route: dropped; 18: a plain frame after it
    frames[17] = '{len: 64,  ip_dst: ip4(10, 1, 9, 9),     bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 0, tid: 6'd9};
    frames[18] = '{len: 64,  ip_dst: ip4(10, 1, 9, 9),     bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 1, tid: 0};
    // 19: decrypted, 40 bytes (all in the buffer), a source of peer 3's: dropped
    frames[19] = '{len: 40,  ip_dst: ip4(192, 168, 1, 5),  bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 0, tid: 6'd9};
    ip_src[19] = ip4(10, 200, 0, 9);
    // 20: a plain frame right after it
    frames[20] = '{len: 60,  ip_dst: ip4(10, 1, 2, 3),     bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 1, tid: 0};

    // 21: plain to 192.168.1.9: its entry has its address, not valid: to the CPU
    frames[21] = '{len: 70,  ip_dst: ip4(192, 168, 1, 9),  bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 1, tid: 0};
    // 22: plain to 192.168.1.200: set 8 holds other addresses: to the CPU
    frames[22] = '{len: 64,  ip_dst: ip4(192, 168, 1, 200), bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 1, tid: 0};
    // 23: decrypted from peer 9, its source, to 10.1.5.5: through the
    // gateway of entry 1 (ETH_2)
    frames[23] = '{len: 96,  ip_dst: ip4(10, 1, 5, 5),     bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 0, tid: 6'd9};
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
                   bypass_stage: 0, tid: 6'd9};
    ip_src[29] = ip4(10, 1, 2, 51);
    frames[30] = '{len: 80,  ip_dst: ip4(192, 168, 1, 5),  bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 0, tid: 6'd9};
    ip_src[30] = ip4(10, 1, 2, 52);
    f_src[30]  = DPE_ADDR_ETH_3;
    f_dmac[30] = 48'h02_00_5E_00_00_04;  // eth4's, not eth3's
    frames[31] = '{len: 64,  ip_dst: ip4(192, 168, 1, 97), bypass_all: 0, dst: DPE_ADDR_CPU,
                   bypass_stage: 1, tid: 0};
    // decrypted from peer 9, its source, the outer header to a group address
    // (32 broadcast, 33 multicast): dropped, not to the CPU (review of #82)
    for (int f = 32; f < 34; f++) begin
      frames[f] = '{len: 80, ip_dst: ip4(192, 168, 1, 5), bypass_all: 0, dst: DPE_ADDR_CPU,
                    bypass_stage: 0, tid: 6'd9};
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
                    bypass_stage: 0, tid: 6'd9};
    end
    frames[34].bypass_stage = 1;
    frames[34].tid = 0;
    f_src[34]  = DPE_ADDR_ETH_2;
    f_dmac[34] = 48'h02_00_5E_00_00_02;
    ip_src[35] = ip4(10, 1, 2, 90);
    ip_src[36] = ip4(10, 200, 0, 90);
    frames[37] = '{len: 64, ip_dst: '0, bypass_all: 0, dst: DPE_ADDR_CPU, bypass_stage: 1, tid: 0};

    // 6. TTL (#93), in from eth1 to its MAC unless said: 38 to 192.168.1.77
    // (eth4, a neighbor) TTL 64, 39 TTL 2: out 1 lower; 40 TTL 1, 41 to
    // 10.200.0.1 (encrypt route) TTL 0: to the CPU (tokens 1, 2); 42
    // decrypted (peer 9, its source) TTL 1: dropped (ttl); 43 decrypted
    // TTL 5: out with 4; 44 decrypted to 10.200.0.1 (encrypted again) TTL 9:
    // 8; 45 the CPU's own (src CPU) TTL 1: out as it is; 46 bypass_all TTL 1;
    // 47 to eth2's address TTL 1: to the CPU (no token); 48 broadcast in
    // from eth2 TTL 1: to the CPU; 49 to 192.168.1.9 (neighbor miss) TTL 64:
    // to the CPU with 64; 50 version 6, 51 IHL 4: the defaults; 52 decrypted
    // version 6: dropped (src); 53 TTL 1: token 3; 54 TTL 1: none left,
    // dropped (ttl); 55 to 8.8.8.8 (no route) TTL 1, 56 to 172.31.255.10 (a
    // route to the CPU) TTL 1: to the CPU, no token; 57 to 60 the checksum
    // near its wrap (0x0000, 0x00FF, 0xFEFF, 0x0100), TTL 64. After a
    // refill: REFILL0 TTL 1 to the CPU, REFILL0 + 1 TTL 1 dropped
    for (int f = 38; f < MAX_FRAMES; f++) begin
      frames[f] = '{len: 80, ip_dst: ip4(192, 168, 1, 77), bypass_all: 0, dst: DPE_ADDR_CPU,
                    bypass_stage: 1, tid: 0};
      f_src[f]  = DPE_ADDR_ETH_1;
      f_dmac[f] = 48'h02_00_5E_00_00_01;
      f_ttl[f]  = 8'd1;
    end
    f_ttl[38] = 8'd64;
    f_ttl[39] = 8'd2;
    frames[41].ip_dst = ip4(10, 200, 0, 1);
    f_ttl[41] = 8'd0;
    for (int f = 42; f < 45; f++) begin
      frames[f].bypass_stage = 0;
      frames[f].tid = 6'd9;
      frames[f].ip_dst = ip4(192, 168, 1, 5);
      ip_src[f] = ip4(10, 1, 2, 70 + f);
    end
    f_ttl[43] = 8'd5;
    frames[44].ip_dst = ip4(10, 200, 0, 1);
    f_ttl[44] = 8'd9;
    f_src[45] = DPE_ADDR_CPU;
    f_dmac[45] = '0;
    frames[46].bypass_all = 1'b1;
    frames[46].dst = DPE_ADDR_ETH_3;
    frames[46].tid = 6'h26;
    frames[47].ip_dst = ip4(10, 1, 0, 254);
    f_src[48] = DPE_ADDR_ETH_2;
    f_dmac[48] = '1;
    frames[49].ip_dst = ip4(192, 168, 1, 9);
    f_ttl[49] = 8'd64;
    f_verihl[50] = 8'h65;
    f_ttl[50] = 8'd64;
    f_verihl[51] = 8'h44;
    f_ttl[51] = 8'd64;
    frames[52].bypass_stage = 0;
    frames[52].tid = 6'd9;
    ip_src[52] = ip4(10, 1, 2, 99);
    f_verihl[52] = 8'h65;
    f_ttl[52] = 8'd64;
    frames[55].ip_dst = ip4(8, 8, 8, 8);
    frames[56].ip_dst = ip4(172, 31, 255, 10);
    f_hc[57] = 16'h0000;
    f_hc[58] = 16'h00FF;
    f_hc[59] = 16'hFEFF;
    f_hc[60] = 16'h0100;
    for (int f = 57; f < 61; f++) begin
      f_hc_set[f] = 1'b1;
      f_ttl[f] = 8'd64;
    end

    // 7. Pings through the tunnel (#97), TTL 64. Decrypted from peer 9 (in
    // on eth1, to its MAC), its source, to eth2's address 10.1.0.254: 61, 62
    // echo requests: to the CPU, tid 9 (echo tokens 1, 2); 63 none left:
    // dropped (own); 64 an echo reply, 65 a fragment (MF), 66 IHL 6: not an
    // echo request, dropped (own); 67 a source of peer 3's: dropped (src);
    // 68 an echo request to 192.168.1.5: routed on (eth4). The CPU's with tid
    // 9 (pinned): 69 to 10.1.2.3 (entry 0, encrypt, peer 9): out encrypted;
    // 70 to 10.200.0.1 (peer 3's), 71 to 192.168.1.77 (plain), 72 to 8.8.8.8
    // (no route), 73 to 10.1.0.254 (us), 74 ARP: dropped (src). 75 a plain
    // echo request in from eth2 to its address: to the CPU, tid 0
    for (int f = 61; f < 76; f++) begin
      frames[f] = '{len: 80, ip_dst: ip4(10, 1, 0, 254), bypass_all: 0, dst: DPE_ADDR_CPU,
                    bypass_stage: 0, tid: 6'd9};
      f_ttl[f]  = 8'd64;
      f_icmp[f] = 1'b1;
      ip_src[f] = ip4(10, 1, 2, 100 + f);
    end
    f_itype[64] = 8'd0;
    f_frag[65]  = 16'h2000;
    f_verihl[66] = 8'h46;
    ip_src[67] = ip4(10, 200, 0, 67);
    frames[68].ip_dst = ip4(192, 168, 1, 5);
    for (int f = 69; f < 75; f++) begin
      frames[f].bypass_stage = 1;
      f_src[f]  = DPE_ADDR_CPU;
      f_dmac[f] = '0;
      f_itype[f] = 8'd0;  // echo replies
    end
    frames[69].ip_dst = ip4(10, 1, 2, 3);
    frames[70].ip_dst = ip4(10, 200, 0, 1);
    frames[71].ip_dst = ip4(192, 168, 1, 77);
    frames[72].ip_dst = ip4(8, 8, 8, 8);
    eth_type[74] = 16'h0806;
    frames[75].bypass_stage = 1;
    frames[75].tid = 0;
    f_src[75]  = DPE_ADDR_ETH_2;
    f_dmac[75] = 48'h02_00_5E_00_00_02;
    // (#97 review) 76, 79 decrypted from peer 9, its source, to 192.168.1.9
    // (its entry not valid) and 192.168.1.200 (another neighbor in it): to
    // the CPU with tid 9; 77 decrypted, tag 0, a source of peer 0's (entry
    // 4): dropped (src); 78 the CPU's bypass_all frame with tid 5: dropped
    // (src)
    for (int f = 76; f < 80; f++) begin
      frames[f] = '{len: 80, ip_dst: ip4(192, 168, 1, 9), bypass_all: 0, dst: DPE_ADDR_CPU,
                    bypass_stage: 0, tid: 6'd9};
      f_ttl[f]  = 8'd64;
      ip_src[f] = ip4(10, 1, 2, 120 + f);
    end
    frames[79].ip_dst = ip4(192, 168, 1, 200);
    frames[77].tid = 0;
    ip_src[77] = ip4(172, 31, 255, 4);
    frames[78] = '{len: 80, ip_dst: ip4(10, 1, 2, 3), bypass_all: 1, dst: DPE_ADDR_ETH_3,
                   bypass_stage: 1, tid: 6'd5};
    f_src[78]  = DPE_ADDR_CPU;
    f_dmac[78] = '0;
    // 3. (#94) set 5's two neighbors and a third: in from eth1 to its MAC,
    // TTL 64: 80 to 192.168.1.69 (way 0): out to its MAC; 81 decrypted from
    // peer 9, its source, to .69: out to its MAC as well (the step in SRC);
    // 82 to 192.168.1.133 (set 5, in neither way): to the CPU
    for (int f = 80; f < 83; f++) begin
      frames[f].ip_dst = ip4(192, 168, 1, 69);
      f_ttl[f] = 8'd64;
    end
    frames[81].bypass_stage = 0;
    frames[81].tid = 6'd9;
    ip_src[81] = ip4(10, 1, 2, 181);
    frames[82].ip_dst = ip4(192, 168, 1, 133);
    // 8. (#106) the header checksum, in from eth1 to its MAC, TTL 64, to
    // 192.168.1.77 (eth4, a neighbor) unless said. A bad one (XOR 0x0001):
    // CS0 plain, CS0 + 1 to 10.200.0.1 (encrypt route), CS0 + 2 decrypted
    // (peer 9, its source) to 192.168.1.5: dropped (csum); CS0 + 3
    // decrypted, a source of peer 3's: src first; CS0 + 4 to 10.1.0.254
    // (us), CS0 + 5 to 8.8.8.8 (no route): to the CPU as it came; CS0 + 6
    // the CPU's own: out to the neighbor as it is; CS0 + 7 bypass_all: as
    // it is; CS0 + 14 to the pending 192.168.1.33: csum, not pending;
    // CS0 + 15 TTL 1: dropped (csum), not to the CPU. Options: CS0 + 8 IHL 6
    // and CS0 + 9 IHL 8 (decrypted, to .5), right: TTL 1 lower; CS0 + 10 IHL
    // 7, its checksum without the options, CS0 + 11 IHL 8 in a 40-byte frame
    // (the header to byte 45): dropped (csum); CS0 + 12 IHL 9, CS0 + 13 IHL 9
    // decrypted, CS0 + 18 IHL 15 to us: dropped (opts). A total length under
    // the header's: CS0 + 16 IHL 5, 19; CS0 + 17 IHL 6 decrypted, 23: dropped
    // (csum). After
    // the refill, PHASE1_FRAMES TTL 1 with a bad one: dropped (csum), so
    // REFILL0 gets the token
    for (int f = CS0; f < CS0 + 19; f++) f_ttl[f] = 8'd64;
    for (int f = CS0; f < PHASE1_FRAMES + 1; f++) f_csx[f] = 16'h0001;
    for (int f = CS0 + 8; f < CS0 + 14; f++) f_csx[f] = '0;
    for (int f = CS0 + 16; f < CS0 + 19; f++) f_csx[f] = '0;
    f_tlen[CS0+16] = 16'd19;
    f_verihl[CS0+17] = 8'h46;
    f_tlen[CS0+17] = 16'd23;
    frames[CS0+17].bypass_stage = 0;
    frames[CS0+17].tid = 6'd9;
    frames[CS0+17].ip_dst = ip4(192, 168, 1, 5);
    ip_src[CS0+17] = ip4(10, 1, 2, 217);
    f_verihl[CS0+18] = 8'h4F;
    frames[CS0+18].ip_dst = ip4(10, 1, 0, 254);
    frames[CS0+1].ip_dst = ip4(10, 200, 0, 1);
    for (int f = CS0 + 2; f < CS0 + 4; f++) begin
      frames[f].bypass_stage = 0;
      frames[f].tid = 6'd9;
      frames[f].ip_dst = ip4(192, 168, 1, 5);
      ip_src[f] = ip4(10, 1, 2, 200 + f - CS0);
    end
    ip_src[CS0+3] = ip4(10, 200, 0, 83);
    frames[CS0+4].ip_dst = ip4(10, 1, 0, 254);
    frames[CS0+5].ip_dst = ip4(8, 8, 8, 8);
    f_src[CS0+6]  = DPE_ADDR_CPU;
    f_dmac[CS0+6] = '0;
    frames[CS0+7].bypass_all = 1'b1;
    frames[CS0+7].dst = DPE_ADDR_ETH_2;
    f_verihl[CS0+8] = 8'h46;
    f_verihl[CS0+9] = 8'h48;
    frames[CS0+9].bypass_stage = 0;
    frames[CS0+9].tid = 6'd9;
    frames[CS0+9].ip_dst = ip4(192, 168, 1, 5);
    ip_src[CS0+9] = ip4(10, 1, 2, 209);
    f_verihl[CS0+10] = 8'h47;
    f_hc20[CS0+10] = 1'b1;
    f_verihl[CS0+11] = 8'h48;
    frames[CS0+11].len = 40;
    f_verihl[CS0+12] = 8'h49;
    f_verihl[CS0+13] = 8'h49;
    frames[CS0+13].bypass_stage = 0;
    frames[CS0+13].tid = 6'd9;
    ip_src[CS0+13] = ip4(10, 1, 2, 213);
    frames[CS0+14].ip_dst = ip4(192, 168, 1, 33);
    f_ttl[CS0+15] = 8'd1;

    csr_cfg = '{req: 1'b0, addr: '0, req_is_wr: 1'b0, wr_data: '0, wr_biten: '0};
    nb_cfg  = '{req: 1'b0, addr: '0, req_is_wr: 1'b0, wr_data: '0, wr_biten: '0};
    n_frames = 0;
    rst = 1'b1;
    repeat (4) @(negedge clk);
    rst = 1'b0;
    // after time 0: it reads port_ip and port_mac, whose assigns may not have
    // run before this initial at time 0
    plan_tokens();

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
    table_m[61].peer_idx = 6'h15;  // bits 7:6 of the write are not peer_idx
    csr_read(61, 2, peer_word(table_m[61]));

    // the checksum update against the full checksum (6.): random headers,
    // TTL 2 to 255
    for (int k = 0; k < 1000; k++) begin
      automatic ipv4_hdr_t h = ipv4_hdr_t'({$urandom, $urandom, $urandom, $urandom, $urandom});
      automatic logic [15:0] hc;
      if (h.ttl < 8'd2) h.ttl = 8'd2 + h.ttl;
      h.checksum = ipv4_checksum(h);
      hc = h.checksum;
      h.ttl = h.ttl - 8'd1;
      if (ipv4_csum_ttl_dec(hc) !== ipv4_checksum(h)) begin
        $display("ERROR: ipv4_csum_ttl_dec(%h) %h, full %h", hc, ipv4_csum_ttl_dec(hc),
                 ipv4_checksum(h));
        errors++;
      end
      // (#106) its sum, beat by beat: 0xFFFF; with the checksum 1 off, not.
      // IHL 5 to 8 (h, then random options), the other beat bytes junk
      begin
        automatic hbytes_t    hb;
        automatic logic [3:0] ihl = 4'(5 + k % 4);
        for (int n = 0; n < 32; n++) hb[n] = (n < 20) ? h[8*(19-n)+:8] : 8'($urandom);
        hb[0] = {4'd4, ihl};
        {hb[10], hb[11]} = hb_csum(hb, ihl);
        if (beats_sum(hb, ihl, 8'($urandom)) !== 16'hFFFF) begin
          $display("ERROR: ipv4_hdr_sum, IHL %0d, a right checksum: not ffff", ihl);
          errors++;
        end
        hb[11] ^= 8'h01;
        if (beats_sum(hb, ihl, 8'($urandom)) === 16'hFFFF) begin
          $display("ERROR: ipv4_hdr_sum, IHL %0d, a bad checksum: ffff", ihl);
          errors++;
        end
      end
    end
    // and an IHL 8 header of 0xFF bytes: the most carries (the junk 0xFF too)
    begin
      automatic hbytes_t hb = '{default: 8'hFF};
      hb[0] = 8'h48;
      {hb[10], hb[11]} = hb_csum(hb, 4'd8);
      if (beats_sum(hb, 4'd8, 8'hFF) !== 16'hFFFF) begin
        $display("ERROR: ipv4_hdr_sum, IHL 8 of 0xFF bytes: not ffff");
        errors++;
      end
      hb[11] ^= 8'h01;
      if (beats_sum(hb, 4'd8, 8'hFF) === 16'hFFFF) begin
        $display("ERROR: ipv4_hdr_sum, IHL 8 of 0xFF bytes, a bad checksum: ffff");
        errors++;
      end
    end

    // 2. the frames: the first batch
    n_frames = PHASE1_FRAMES;
    for (int t = 0; t < TIMEOUT_CLKS && rx_frame < n_frames; t++) begin
      @(negedge clk);
      while (rx_frame < n_frames && dropped(rx_frame) && !to_snk.tvalid) rx_frame++;
    end
    // after a refill (one token: the second batch)
    wait (dut.g_bucket[0].tokens == 0);
    wait (dut.g_bucket[0].tokens == 1);
    n_frames = MAX_FRAMES;
    for (int t = 0; t < TIMEOUT_CLKS && rx_frame < n_frames; t++) begin
      @(negedge clk);
      while (rx_frame < n_frames && dropped(rx_frame) && !to_snk.tvalid) rx_frame++;
    end
    if (rx_frame < n_frames) begin
      $display("ERROR: %0d of %0d frames out", rx_frame, n_frames);
      errors++;
    end
    // 3. to a neighbor: frames 1, 3, 13, 18, 23, 24, 38, 39, 43, 45, 57 to
    // 60, 68, 80, 81 rewritten; 6, 21, 22, 31, 49, 82 to the CPU; 4. 25, 28,
    // 29, 30, 32, 33 dropped. Set 5 (#94): .5 (way 1: 13, 24, 43, ...) and
    // .69 (way 0: 80, 81) both hit, .133 (82) misses
    // (#106) CS0 + 6, CS0 + 8, CS0 + 9 rewritten too
    if (nb_hits != 20 || nb_misses != 8) begin
      $display("ERROR: %0d frames to a neighbor, %0d to the CPU; want 20, 8", nb_hits, nb_misses);
      errors++;
    end
    begin
      automatic logic [47:0] m5, m69, m133;
      automatic route_t      r3 = lookup(ip4(192, 168, 1, 0));
      if (!nbr_hit(13, r3, m5) || m5 != 48'h00_C0_A8_01_05_05 || !nbr_hit(80, r3, m69) ||
          !nbr_hit(81, r3, m69) || m69 != 48'h00_C0_A8_01_45_45 || nbr_hit(82, r3, m133) ||
          dropped(80) || dropped(81) || dropped(82)) begin
        $display("ERROR: the bench's model: set 5's neighbors");
        errors++;
      end
    end
    // 6. TTL: 24, 38, 39, 43, 44, 57 to 60, 68, 80, 81, CS0 + 8, CS0 + 9 out
    // 1 lower; 40, 41, 53, REFILL0 to the CPU; 42, 54, REFILL0 + 1 dropped
    // (ttl), 52 (src)
    if (ttl_decs != 14 || ttl_cpu != 4 || drop_why(42) != DR_TTL || drop_why(54) != DR_TTL ||
        drop_why(REFILL0 + 1) != DR_TTL || drop_why(52) != DR_SRC || dropped(45) ||
        dropped(46) || dropped(55) || dropped(56)) begin
      $display("ERROR: TTL: %0d out 1 lower, %0d to the CPU (want 14, 4), or the model's drops",
               ttl_decs, ttl_cpu);
      errors++;
    end
    // 7. pings through the tunnel (#97): 61, 62 to the CPU, 75 too (plain);
    // 63 to 66 dropped (own), 67 (src); 68 routed; 69 out encrypted, 70 to
    // 74 dropped (src)
    if (dropped(61) || dropped(62) || !echo_dec(61) || !echo_dec(62) || drop_why(63) != DR_OWN ||
        drop_why(64) != DR_OWN || drop_why(65) != DR_OWN || drop_why(66) != DR_OWN ||
        drop_why(67) != DR_SRC || dropped(68) || echo_dec(68) || dropped(69) || !pinned(69) ||
        drop_why(70) != DR_SRC || drop_why(71) != DR_SRC || drop_why(72) != DR_SRC ||
        drop_why(73) != DR_SRC || drop_why(74) != DR_SRC || dropped(75) || echo_dec(75) ||
        !echo_req(75) || dropped(76) || drop_why(77) != DR_SRC || drop_why(78) != DR_SRC ||
        dropped(79) || dropped(5)) begin
      $display("ERROR: pings through the tunnel: the bench's model drops the wrong frames");
      errors++;
    end
    if (echo_cpu != ECHO_BURST) begin
      $display("ERROR: %0d decrypted echo requests to the CPU, want %0d", echo_cpu, ECHO_BURST);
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
    // 8. the header checksum (#106)
    if (drop_why(CS0) != DR_CSUM || drop_why(CS0 + 1) != DR_CSUM ||
        drop_why(CS0 + 2) != DR_CSUM || drop_why(CS0 + 3) != DR_SRC || dropped(CS0 + 4) ||
        dropped(CS0 + 5) || dropped(CS0 + 6) || dropped(CS0 + 7) || dropped(CS0 + 8) ||
        dropped(CS0 + 9) || drop_why(CS0 + 10) != DR_CSUM || drop_why(CS0 + 11) != DR_CSUM ||
        drop_why(CS0 + 12) != DR_OPTS || routed(CS0 + 12) || drop_why(CS0 + 13) != DR_OPTS ||
        drop_why(CS0 + 16) != DR_CSUM || drop_why(CS0 + 17) != DR_CSUM ||
        drop_why(CS0 + 18) != DR_OPTS ||
        drop_why(CS0 + 14) != DR_CSUM || drop_why(CS0 + 15) != DR_CSUM ||
        drop_why(PHASE1_FRAMES) != DR_CSUM || dropped(REFILL0) || !ttl_tok[REFILL0] ||
        !csum_bad(CS0 + 4) || !csum_bad(CS0 + 7) || csum_bad(CS0 + 9)) begin
      $display("ERROR: header checksum: the bench's model drops the wrong frames");
      errors++;
    end
    // 5. the drop pulses: one per dropped frame, its reason (the counters)
    begin
      automatic int want[DR_N] = '{default: 0};
      for (int f = 0; f < n_frames; f++) want[drop_why(f)]++;
      // the last frames may be dropped ones, still in the block: wait for
      // the source to finish and the block to empty
      wait (!from_src.tvalid);
      repeat (8) @(negedge clk);
      wait (dut_idle && !to_dut.tvalid);
      repeat (4) @(negedge clk);
      for (int k = 1; k < DR_N; k++) begin
        if (hw_drops[k] != want[k]) begin
          $display("ERROR: drops, reason %0d (1 l2 .. 7 opts, DR_*): %0d pulses, want %0d",
                   k, hw_drops[k], want[k]);
          errors++;
        end
      end
      $display("drops: l2 %0d, pending %0d, src %0d, own %0d, ttl %0d, csum %0d, opts %0d",
               hw_drops[DR_L2], hw_drops[DR_PEND], hw_drops[DR_SRC], hw_drops[DR_OWN],
               hw_drops[DR_TTL], hw_drops[DR_CSUM], hw_drops[DR_OPTS]);
    end

    if (errors == 0)
      $display("RESULT: PASS (%0d frames, %0d to a neighbor, %0d neighbor misses, %0d TTL - 1, %0d TTL to the CPU, %0d decrypted pings to the CPU, %0d drops counted, CSR read-back)",
               n_frames, nb_hits, nb_misses, ttl_decs, ttl_cpu, echo_cpu,
               hw_drops[DR_L2] + hw_drops[DR_PEND] + hw_drops[DR_SRC] + hw_drops[DR_OWN] +
               hw_drops[DR_TTL] + hw_drops[DR_CSUM] + hw_drops[DR_OPTS]);
    else $display("RESULT: FAIL (%0d errors)", errors);
    $finish(2);
  end
endmodule

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
