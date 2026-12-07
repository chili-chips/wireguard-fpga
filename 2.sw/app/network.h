// SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba
//
// SPDX-License-Identifier: BSD-3-Clause

#ifndef NETWORK_H
#define NETWORK_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include "csr_regs.h"
#include "string_bare.h"
#include "ethernet.h"

typedef enum {
   NET_PROTO_UNKNOWN,
   NET_PROTO_ARP,
   NET_PROTO_ICMP,
   NET_PROTO_UDP
} net_protocol_t;

typedef uint8_t ip_t[4];
typedef uint8_t mac_t[6];

// Each Ethernet port is an interface of its own, a router's (#82): its own
// IPv4 address and subnet, and MAC. The device answers ARP on a port for
// that port's address only, and sends from it (ARP, ICMP); it learns a
// neighbor only from a port whose subnet holds the neighbor's address. A port
// with address 0.0.0.0 has none: it neither answers ARP nor asks, nor learns.
// The MACs: port 1's is mac, port k's that with its last byte + (k - 1).
// WireGuard listens on one port's address (wg_ifc; csr.dpe.wg_ip): the
// address the peers reach, the source of what it sends them, out of
// whichever port each peer's endpoint is on. A default route is a routing
// table entry (0.0.0.0/0 with a gateway), not a setting here
#define NET_PORTS 4  // Ethernet ports 1 to 4 (DPE_ADDR_ETH_1 ..)

typedef struct {
   ip_t     ip;        // 0.0.0.0: no address
   ip_t     sub_mask;
} net_ifc_t;

typedef struct {
   net_ifc_t ifc[NET_PORTS];  // [k]: port k + 1
   mac_t     mac;             // port 1's MAC; port k's: the last byte + (k - 1)
   uint8_t   wg_ifc;          // the port WireGuard listens on (1 to 4): its address is wg_ip
   uint16_t  wg_port;         // WireGuard listen port
} net_config_t;

// an IPv4 address as one word, the first byte in bits 31:24, and back
uint32_t net_ip_word         (const uint8_t ip[4]);
void     net_word_ip         (uint32_t w, uint8_t ip[4]);
// port's MAC (port 1 to 4)
void     net_port_mac        (const net_config_t* config, uint8_t port, uint8_t mac[6]);
// port's address, 0 for none or not a port (port 1 to 4)
uint32_t net_port_ip         (const net_config_t* config, uint8_t port);
// the port (1 to 4) whose address ip is, else 0
uint8_t  net_our_ip          (const net_config_t* config, uint32_t ip);
// ip is on port's subnet (and not its subnet's own or broadcast address); the
// port has an address
int      net_on_link         (const net_config_t* config, uint8_t port, uint32_t ip);
// ip is the broadcast address of a port's subnet
int      net_subnet_bcast    (const net_config_t* config, uint32_t ip);
// the address WireGuard listens on (csr.dpe.wg_ip): wg_ifc's
uint32_t net_wg_ip           (const net_config_t* config);
// the network the device runs when none is set (its MAC all zero): eth1
// 192.168.1.98/24 with WireGuard on it, the other ports without an address;
// the WireGuard port kept, 51820 when 0 (init_network, cfg_boot)
void     net_config_defaults (net_config_t* config);
// a routing table entry (its dst, encrypt flag, gateway and valid bit) that
// routes plain to a gateway out of an Ethernet port without an address
// (#96): that port (1 to 4), else 0. Such a port sends no ARP, so the
// gateway's MAC is never found: config routes refuses the route, a saved
// configuration's is skipped at boot. A directly connected route (gateway 0)
// out of it is allowed: its neighbors' entries can be written over the CSR
// (the benches, a UART BUSW), as ARP cannot; a miss is counted (no_link)
uint8_t  net_route_unnumbered(const net_config_t* config, uint8_t dst, int encrypt,
                              uint32_t gw, int valid);
// The routing table's order (#118): the data plane takes the first valid
// entry that matches (lkup_route_mem), so a route must come before every
// route that holds it (a shorter prefix that covers it) and after every
// route it holds; then the first match is the longest prefix. The firmware
// sorts nothing: each route stays at the index the operator gave, and a
// write that breaks the order is refused (config routes; a saved one is
// skipped at boot). A default route (0.0.0.0/0) holds every route: last
typedef struct {
   uint32_t ip, mask;
} net_prefix_t;
#define NET_RT_OK     0
#define NET_RT_DUP    1  // entry `with` has the same prefix and mask
#define NET_RT_AFTER  2  // entry `with`, before it, holds it: it would never match
#define NET_RT_BEFORE 3  // it holds entry `with`, after it: that one would never match
#define NET_RT_FULL   4  // net_route_auto: no free entry in lo .. hi (or lo > hi)
typedef struct {
   int with;    // the entry it conflicts with
   int lo, hi;  // the entries where it would be in order (lo > hi: none), with
                // entry e left out: a hint, the write there is checked again
   int at;      // net_route_auto: the entry picked (-1: none)
} net_place_t;
// route ip/mask at entry e of an n-entry table rt, against its valid
// entries (bit i of valid; entry e itself not compared): NET_RT_*; where it
// fits and what it conflicts with in *place. Holds means the set of
// addresses, so any masks work; config routes refuses a mask that is not
// contiguous first (net_mask_ok). Pure: no CSR access
int      net_route_place     (const net_prefix_t* rt, uint64_t valid, int n, int e,
                              uint32_t ip, uint32_t mask, net_place_t* place);
// Auto-place (#118, config routes without an index): a free entry for a
// new route ip/mask, in order with the valid ones, in place->at; entries
// never move. The longest run of free entries in the in-order range
// lo .. hi (the first of equal ones), and in it the place of the prefix
// length: a /32 at the run's start, a /0 at its end, a /16 half-way, so
// room stays before it for more specific routes and after it for less
// specific ones. NET_RT_OK; NET_RT_DUP (place->with); NET_RT_FULL: lo .. hi
// all taken, or none (lo > hi: entry lo - 1, which it holds, is not before
// entry hi + 1, which holds it). Pure: no CSR access
int      net_route_auto      (const net_prefix_t* rt, uint64_t valid, int n, uint32_t ip,
                              uint32_t mask, net_place_t* place);
// a mask of contiguous ones from bit 31 (0.0.0.0 too)
int      net_mask_ok         (uint32_t mask);
// the prefix length of a contiguous mask (0 to 32)
int      net_mask_len        (uint32_t mask);
// a gratuitous ARP for port's address, in tx (out of that port): neighbors
// that knew another MAC for it learn the new one. 0: the port has no address
uint8_t  net_garp            (const net_config_t* config, eth_raw_packet_t* tx, uint8_t port);

// The ARP cache is the data plane's neighbor table (csr.neighbor_table,
// #82): the MAC of each next hop. 2-way set associative (#94): the neighbor
// with address a is in set a[4:0], in either way; entry e is set
// e / NET_NBR_WAYS, way e % NET_NBR_WAYS (as in the CSR block), so two
// neighbors whose addresses share bits 4:0 are both in it and a third takes
// a way of theirs. The firmware picks the way (net_nbr_miss, the ARP
// learning): the one that holds the address, else a free one, a stale one,
// a pending one (another next hop's request), one not a route's gateway, the
// older. This is the firmware's copy, with what the table does not hold
#define NET_NBR_ENTRIES     64
#define NET_NBR_WAYS        2
#define NET_NBR_SETS        (NET_NBR_ENTRIES / NET_NBR_WAYS)
#define NET_NBR_REQ_MS      1000u              // ARP requests for one next hop: 1 a second
#define NET_NBR_PEND_MS     3000u              // no answer in 3 s: pending ends
#define NET_NBR_REFRESH_MS  (4u * 60u * 1000u)  // not heard from in 4 min: stale, asked again,
#define NET_NBR_RETRY_MS    (20u * 1000u)       // every 20 s
#define NET_NBR_AGE_MS      (5u * 60u * 1000u)  // in 5 min: forgotten (entry invalid)
// Budgets (token buckets, a token every _MS, up to _BURST): table writes
// that a frame from the network causes (each pauses the DPE), and ARP
// requests from this device
#define NET_NBR_WR_MS       125u                // 8 writes a second
#define NET_NBR_WR_BURST    8u
#define NET_ARP_TX_MS       125u                // 8 requests a second
#define NET_ARP_TX_BURST    8u
#define NET_NBR_AGE_ASKS    4                   // refresh requests per aging pass (a second)

// the data plane's valid word (csr.neighbor_table.set.way.valid)
#define NET_NBR_INVALID     0
#define NET_NBR_VALID       1
#define NET_NBR_PENDING     2  // asked for: frames to it dropped in the data plane

typedef struct {
   uint32_t ip;      // the neighbor (ip_word order: first byte in 31:24)
   uint32_t seen;    // the time (ms) of its last ARP to us
   uint32_t req_ip;  // the last ARP request this entry sent: for whom
   uint32_t req_t;   // and when (ms)
   uint32_t pend_t;  // when it went pending (ms)
   mac_t    mac;
   uint8_t  port;    // where it was heard (DPE_ADDR_ETH_1 .. 4)
   uint8_t  valid;   // the data plane's valid word: NET_NBR_INVALID, _VALID, _PENDING
} net_nbr_t;

typedef struct {
   uint32_t t;  // when it last got its tokens (ms)
   uint32_t n;  // tokens left
} net_bucket_t;

typedef struct {
   net_nbr_t    e[NET_NBR_ENTRIES];
   net_bucket_t wr;        // table writes caused by frames
   net_bucket_t arp;       // ARP requests sent
   uint32_t     no_link;   // misses whose next hop is not on its port's subnet (or the
                           // port has no address): pending, no request (show drops)
   uint32_t     held;      // misses whose next hop's set other neighbors in use hold, both
                           // ways (#98, #94): not pending, so its frames keep coming
                           // (show drops, show neighbors)
   uint8_t      age_next;  // the entry the next aging pass starts at
} net_arp_cache_t;

// The platform side (main.cpp): neighbor entry e (set e / NET_NBR_WAYS, way
// e % NET_NBR_WAYS) into the data plane, the DPE paused, valid its valid
// word (NET_NBR_INVALID: only that word); 0, or -1 when the DPE did not
// drain (nothing written)
int net_hw_nbr_write(int e, uint32_t ip, const uint8_t mac[6], int valid);
// the route the data plane takes for IPv4 destination dst: 1 when it goes
// out of an Ethernet port as it is (not encrypted), with its next hop and
// port; else 0
int net_hw_route(uint32_t dst, uint32_t *next_hop, uint8_t *port);
// 1 when ip is the gateway of a route (it keeps its way against a host, #94)
int net_hw_gateway(uint32_t ip);
// 1 when the data plane routes IPv4 destination dst on: out of one Ethernet
// port, or into the tunnel (lkup_egress then checks the TTL, #93); else 0
int net_hw_route_on(uint32_t dst);

// ICMP Time Exceeded (#93): the data plane hands the CPU what it would route
// on with TTL 0 or 1 (at most about 1000 a second, lkup_egress); the CPU
// answers at most NET_ICMP_TE_BURST at once, one more every NET_ICMP_TE_MS
#define NET_ICMP_TE_MS      100u                // 10 a second
#define NET_ICMP_TE_BURST   10u

typedef struct {
   net_bucket_t bucket;
   uint32_t     sent;     // Time Exceeded sent (show drops)
   uint32_t     limited;  // not sent: over the budget
} net_icmp_te_t;

typedef struct {
   uint8_t  dst_mac[6];
   uint8_t  src_mac[6];
   uint8_t  ethertype[2];
} net_hdr_eth_t;

typedef struct {
   uint8_t  htype[2];
   uint8_t  ptype[2];
   uint8_t  hlen;
   uint8_t  plen;
   uint8_t  oper[2];
   uint8_t  sha[6];
   uint8_t  spa[4];
   uint8_t  tha[6];
   uint8_t  tpa[4];
} net_hdr_arp_t;

typedef struct {
   uint8_t  ihl :4;
   uint8_t  version :4;
   uint8_t  tos;
   uint8_t  tot_len[2];
   uint8_t  id[2];
   uint16_t frag_off;
   uint8_t  ttl;
   uint8_t  protocol;
   uint8_t  check[2];
   uint8_t  saddr[4];
   uint8_t  daddr[4];
} net_hdr_ipv4_t;

typedef struct {
   uint8_t  type;
   uint8_t  code;
   uint8_t  checksum[2];
   uint8_t  id[2];
   uint8_t  sequence[2];
} net_hdr_icmp_t;

uint8_t        net_str_parse_ip        (const char*       str,
                                        ip_t*             ip);
uint16_t       net_calculate_checksum  (const uint8_t* data, size_t len);
net_protocol_t net_parse_packet_header (eth_raw_packet_t* packet);
uint8_t        net_process_arp         (net_config_t*     config,
                                        net_arp_cache_t*  arp_cache,
                                        eth_raw_packet_t* rx_packet,
                                        eth_raw_packet_t* tx_packet,
                                        uint32_t          now_ms);
// an IPv4 frame to the CPU that is not for us: the data plane had no MAC
// for its next hop. 0: not one; else the frame is dropped, and 2 when an
// ARP request for the next hop is in tx_packet, to send. A way of its set
// (the one the answer will take) goes pending when one holds no neighbor in
// use, request or not (none for a next hop off its port's subnet, counted
// in no_link, or past the request budget); both ways held by neighbors in
// use, the miss is counted in held (#98, #94). No request for a multicast or
// broadcast next hop
uint8_t        net_nbr_miss            (net_config_t*     config,
                                        net_arp_cache_t*  arp_cache,
                                        eth_raw_packet_t* rx_packet,
                                        eth_raw_packet_t* tx_packet,
                                        uint32_t          now_ms);
// the neighbors' ages, now and then (a second): a neighbor not heard from
// in NET_NBR_REFRESH_MS is asked again (1: an ARP request in tx_packet, to
// send; call again for the next, up to NET_NBR_AGE_ASKS a pass), one not
// heard from in NET_NBR_AGE_MS forgotten, a pending entry with no answer in
// NET_NBR_PEND_MS cleared
uint8_t        net_nbr_age             (net_config_t*     config,
                                        net_arp_cache_t*  arp_cache,
                                        eth_raw_packet_t* tx_packet,
                                        uint32_t          now_ms);
// forget neighbor entry e (the CLI): 0, or -1 (the DPE did not drain)
int            net_nbr_clear           (net_arp_cache_t*  arp_cache, int e);
// the entry that holds neighbor ip, valid or pending (a way of its set), or -1
int            net_nbr_find            (const net_arp_cache_t* arp_cache,
                                        uint32_t          ip);
// forget the neighbors heard on a port whose subnet no longer holds them
// (config network changed it): the number forgotten, or -1 (the DPE did not
// drain; the rest kept)
int            net_nbr_recheck         (net_config_t*     config,
                                        net_arp_cache_t*  arp_cache);
// a port's address ip and mask (words, 0: none): 0 if they can be set; 1:
// the mask is not contiguous ones from bit 31, or is 0 with an address (every
// address would be on the port's link); 2: ip is its subnet's network or
// broadcast address (masks shorter than /31; /31 and /32 have neither)
int            net_ifc_check           (uint32_t          ip,
                                        uint32_t          mask);
// an ICMP echo request to one of our addresses, in from a port (not
// decrypted: tid 0): 1 when its echo reply is in tx_packet, out of that port
// past the data plane, from the address asked (IHL 5 only, no fragment)
uint8_t        net_process_icmp        (net_config_t*     config,
                                        eth_raw_packet_t* rx_packet,
                                        eth_raw_packet_t* tx_packet);
// the same through the tunnel (#97): the data plane hands the CPU a
// decrypted echo request to one of our addresses, tid its peer's tag (the
// other decrypted frame it hands over, tid set too: a next hop without a
// MAC, for net_nbr_miss). 1 when its echo reply is in tx_packet, with
// that tid: the data plane sends it on only through an encrypt route to that
// peer (never in the clear), encrypted. Anything else decrypted: 0, dropped
uint8_t        net_tunnel_echo         (net_config_t*     config,
                                        eth_raw_packet_t* rx_packet,
                                        eth_raw_packet_t* tx_packet);
// an IPv4 frame to the CPU, from an Ethernet port, that the data plane would
// route on but for its TTL of 0 or 1 (#93; a next hop without a MAC comes
// with its TTL as it was). 0: not one; else dropped, and 2 when an ICMP Time
// Exceeded for it is in tx_packet, to send: to its sender from the address
// of the port it came in on, out of that port, quoting its IPv4 header and
// 8 bytes after it (RFC 792). None for a source of 0 or a group, a later
// fragment, an ICMP error, or over the budget (te: counted)
uint8_t        net_ttl_exceeded        (net_config_t*     config,
                                        net_icmp_te_t*    te,
                                        eth_raw_packet_t* rx_packet,
                                        eth_raw_packet_t* tx_packet,
                                        uint32_t          now_ms);

#ifdef __cplusplus
}
#endif

#endif // NETWORK_H

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
