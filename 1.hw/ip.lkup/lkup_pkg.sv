// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// Wireguard-1GE FPGA * NLnet-sponsored open-source implementation
//--------------------------------------------------------------------------
// Description: the IP lookup engine's (ip.lkup) types. Its CSR port is the
//  routing_table regfile of csr.rdl (external): the generated structs by
//  short names, named from the lookup's side
//   - rt_cfg_t: CPU to table: request, write, address, data
//   - rt_sta_t: table to CPU: write and read acknowledge, read data
//  and the same for the neighbor_table regfile (nb_cfg_t, nb_sta_t) and
//  the cryptokey_table regfile (the peer table, lkup_peer_table), ck_cfg_t
//  and ck_sta_t, with its word map
//==========================================================================

package lkup_pkg;
  import csr_pkg::*;
  import dpe_pkg::*;
  import soc_pkg::*;
  import net_pkg::*;

  // what a route does with a packet: to dst, for peer, through the tunnel
  // when encrypt is set
  typedef struct packed {
    dpe_peer_idx_t peer_idx;  // [9:4]
    logic          encrypt;   // [3]
    dpe_addr_t     dst;       // [2:0]
  } route_act_t;

  // a routing-table entry (csr.rdl routing_table.entry): a packet whose IPv4
  // destination matches prefix under mask gets act; out of an Ethernet port
  // (not encrypted) it goes to the MAC of its next hop, gateway (0: the
  // packet's IPv4 destination). A free entry (valid clear, as after reset)
  // matches nothing
  typedef struct packed {
    logic        valid;    // [106]
    logic [31:0] prefix;   // [105:74]
    logic [31:0] mask;     // [73:42]
    ipv4_addr_t  gateway;  // [41:10]
    route_act_t  act;      // [9:0]
  } route_t;

  // a write enable per field: the CPU writes one register per access (valid
  // with dst: both in the dst register)
  typedef struct packed {
    logic valid;     // [6]
    logic prefix;    // [5]
    logic mask;      // [4]
    logic gateway;   // [3]
    logic peer_idx;  // [2]
    logic encrypt;   // [1]
    logic dst;       // [0]
  } route_we_t;

  // no route matches: to the CPU, as it is
  localparam route_act_t ROUTE_DEFAULT = '{peer_idx: '0, encrypt: 1'b0, dst: DPE_ADDR_CPU};

  typedef csr__routing_table__external__out_t rt_cfg_t;
  typedef csr__routing_table__external__in_t rt_sta_t;

  // the neighbor table (csr.rdl neighbor_table, lkup_egress): the MAC of a
  // next hop, 2-way set associative (#94): the neighbor with IPv4 address a
  // is in set a[4:0], in either of its ways (the CPU picks which), so two
  // neighbors whose addresses share bits 4:0 are both in it. Entry e of the
  // CSR block is set e[5:1], way e[0]
  typedef csr__neighbor_table__external__out_t nb_cfg_t;
  typedef csr__neighbor_table__external__in_t nb_sta_t;
  // the routing table (csr.rdl routing_table.entry[0..63]): first match wins
  // (lkup_route_mem); the firmware keeps it in longest-prefix order (#118)
  localparam int RT_ENTRIES = 64;

  localparam int NB_ENTRIES = 64;
  localparam int NB_ENTRY_W = $clog2(NB_ENTRIES);     // 6: addr[9:4]
  localparam int NB_WAYS    = 2;
  localparam int NB_WAY_W   = $clog2(NB_WAYS);        // 1: addr[4]
  localparam int NB_SETS    = NB_ENTRIES / NB_WAYS;   // 32
  localparam int NB_SET_W   = NB_ENTRY_W - NB_WAY_W;  // 5: addr[9:5], the IPv4 bits 4:0

  // the MACs of Ethernet ports 1 to 4 (csr.ethernet[0..3].mac), the source
  // of a packet the egress lookup sends to a neighbor
  localparam int ETH_PORTS  = DPE_PORTS - 1;
  typedef mac_addr_t [ETH_PORTS-1:0] port_mac_t;  // [k]: port k + 1
  // and their IPv4 addresses (csr.eth_ip; 0: none): IPv4 to any of them goes
  // to the CPU
  typedef ipv4_addr_t [ETH_PORTS-1:0] port_ip_t;  // [k]: port k + 1

  // a frame the egress lookup drops, by reason (csr.dpe_drops counts them):
  // a clock's pulse each
  typedef struct packed {
    logic opts;     // [6]   IPv4 options longer than the buffered beats: unchecked (#106)
    logic csum;     // [5]   to be routed on, a bad IPv4 header checksum or total length (#106)
    logic ttl;      // [4]   TTL 0 or 1 to be routed on: decrypted, or over the CPU's rate
    logic own;      // [3]   decrypted, to one of this device's own addresses (but an echo
                    //       request within its rate, #97)
    logic l2;       // [2]   to another host's MAC (or decrypted: a group or foreign one)
    logic pending;  // [1]   to a pending next hop
    logic src;      // [0]   decrypted, an inner source its peer may not use, or not IPv4;
                    //       the CPU's for one peer (tid, #97), its route not to that peer
  } drop_t;

  // and the switch's: the egress lookup's, and the frames the encryptor and
  // the decryptor drop for an entry without a session (#105)
  typedef struct packed {
    logic  tx_nosession;  // [8]   the encryptor: valid clear, or no encrypt key
    logic  rx_nosession;  // [7]   the decryptor: valid clear, or no decrypt key
    drop_t lkup;          // [6:0]
  } switch_drop_t;

  // IPv4 to be routed on with TTL 0 or 1 goes to the CPU (for an ICMP Time
  // Exceeded, #93) at most at this rate: a token bucket of TTL_RATE_BURST
  // tokens, one more every TTL_RATE_CLKS clocks (1 ms of soc_pkg's
  // PERIOD_PS clock: 1000 a second); a frame over it is dropped (drop_t.ttl).
  // lkup_egress's TTL_TOKEN_CLKS and TTL_BURST, which a bench may lower
  localparam int TTL_RATE_CLKS   = 1_000_000_000 / PERIOD_PS;
  localparam int TTL_RATE_BURST  = 16;

  // An ICMP echo request to one of this device's addresses that came
  // through the tunnel goes to the CPU decrypted (#97: the only decrypted
  // frame that does; tid its peer, for the encrypted reply) at most at this
  // rate, a bucket of its own; over it the frame is dropped (drop_t.own).
  // lkup_egress's ECHO_TOKEN_CLKS and ECHO_BURST
  localparam int ECHO_RATE_CLKS  = 1_000_000_000 / PERIOD_PS;
  localparam int ECHO_RATE_BURST = 16;

  typedef csr__cryptokey_table__external__out_t ck_cfg_t;
  typedef csr__cryptokey_table__external__in_t ck_sta_t;

  // the cryptokey table: 64 entries of 32 words (csr.rdl, stride 0x80), so
  // a CSR address is {entry, word, 2'b00}
  localparam int CK_ENTRIES = DPE_PEERS;           // one per peer (dpe_pkg), 64
  localparam int CK_ENTRY_W = $clog2(CK_ENTRIES);  // 6: addr[12:7]
  localparam int CK_WORDS   = 32;
  localparam int CK_WORD_W  = $clog2(CK_WORDS);    // 5: addr[6:2]

  // its words, in csr.rdl order
  typedef enum logic [CK_WORD_W-1:0] {
    CK_LOCAL_MAC_HI  = 5'd0,   // [15:0]: MAC bits 47:32; the valid bit, CK_VALID_BIT
    CK_LOCAL_MAC_LO  = 5'd1,
    CK_LOCAL_IP      = 5'd2,
    CK_LOCAL_PORT    = 5'd3,   // [15:0]; the peer tag in [CK_TAG_LSB +: CK_ENTRY_W]
    CK_LOCAL_ID      = 5'd4,   // our receiver index: random upper bits, the entry in [5:0]
    CK_REMOTE_MAC_HI = 5'd5,
    CK_REMOTE_MAC_LO = 5'd6,
    CK_REMOTE_IP     = 5'd7,
    CK_REMOTE_PORT   = 5'd8,
    CK_REMOTE_ID     = 5'd9,
    // key bits 255:224, ... CK_ENC_KEY_0 + 7: bits 31:0; key byte i is bits
    // 8i+7:8i (the core's order), so this word holds bytes 31 to 28
    CK_ENC_KEY_0     = 5'd10,
    CK_DEC_KEY_0     = 5'd18,
    CK_SEND_CNT_HI   = 5'd26,
    CK_SEND_CNT_LO   = 5'd27,
    CK_RECV_CNT_HI   = 5'd28,
    CK_RECV_CNT_LO   = 5'd29,
    // the replay window (net_pkg wg_replay_win_t): bits 63:32, 31:0
    CK_RECV_WIN_HI   = 5'd30,
    CK_RECV_WIN_LO   = 5'd31
  } ck_word_t;

  // the peer tag (csr.rdl local_port.tag, [21:16]): the entry the peer's
  // routes point at, the same in every entry of that peer (its current,
  // next and old session), 0 in a free one. The decryptor tags a packet
  // with it, so the AllowedIPs check (lkup_egress) passes a packet decrypted
  // on any session of the peer the source route leads to
  localparam int CK_TAG_LSB   = 16;

  // the valid bit (csr.rdl local_mac_47_32.valid, #105): bit 24 of word
  // CK_LOCAL_MAC_HI, alone in its byte. Clear, the data plane uses nothing
  // of the entry: the encryptor and the decryptor drop its frames, the
  // disassembler knows none of its receiver indices. The firmware clears it
  // before it writes a key and sets it last, so a packet that sees it set
  // sees a whole key. The table starts zero (configuration): invalid
  localparam int CK_VALID_BIT = 24;

endpackage

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
