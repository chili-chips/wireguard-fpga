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
//   Network protocol stack library
//==========================================================================

#include "network.h"

uint32_t net_ip_word(const uint8_t ip[4]) {
   return ((uint32_t)ip[0] << 24) | ((uint32_t)ip[1] << 16) | ((uint32_t)ip[2] << 8) | ip[3];
}

void net_word_ip(uint32_t w, uint8_t ip[4]) {
   for (int k = 0; k < 4; k++) ip[k] = (uint8_t)(w >> (24 - 8 * k));
}

/**********************************************************************
 * The ports: an interface each (network.h)
 **********************************************************************/

static int is_port(uint8_t port) { return port >= DPE_ADDR_ETH_1 && port <= DPE_ADDR_ETH_4; }

void net_port_mac(const net_config_t* config, uint8_t port, uint8_t mac[6]) {
   memcpy(mac, config->mac, 6);
   mac[5] = (uint8_t)(mac[5] + (port - DPE_ADDR_ETH_1));
}

uint32_t net_port_ip(const net_config_t* config, uint8_t port) {
   return is_port(port) ? net_ip_word(config->ifc[port - DPE_ADDR_ETH_1].ip) : 0;
}

static uint32_t port_mask(const net_config_t* config, uint8_t port) {
   return net_ip_word(config->ifc[port - DPE_ADDR_ETH_1].sub_mask);
}

uint8_t net_our_ip(const net_config_t* config, uint32_t ip) {
   for (uint8_t p = DPE_ADDR_ETH_1; p <= DPE_ADDR_ETH_4; p++) {
      if (ip != 0 && net_port_ip(config, p) == ip) return p;
   }
   return 0;
}

// a subnet's own address (host bits 0) and its broadcast address (all 1):
// none in a /31 or a /32
static int subnet_end(uint32_t ip, uint32_t mask) {
   return mask < 0xFFFFFFFEu && ((ip & ~mask) == 0 || (ip | mask) == 0xFFFFFFFFu);
}

int net_on_link(const net_config_t* config, uint8_t port, uint32_t ip) {
   uint32_t my = net_port_ip(config, port);
   if (my == 0) return 0;
   uint32_t mask = port_mask(config, port);
   return (ip & mask) == (my & mask) && !subnet_end(ip, mask);
}

int net_subnet_bcast(const net_config_t* config, uint32_t ip) {
   for (uint8_t p = DPE_ADDR_ETH_1; p <= DPE_ADDR_ETH_4; p++) {
      uint32_t my = net_port_ip(config, p), mask = port_mask(config, p);
      if (my != 0 && mask < 0xFFFFFFFEu && (ip & mask) == (my & mask) &&
          (ip | mask) == 0xFFFFFFFFu) {
         return 1;
      }
   }
   return 0;
}

uint32_t net_wg_ip(const net_config_t* config) { return net_port_ip(config, config->wg_ifc); }

void net_config_defaults(net_config_t* config) {
   // eth1 192.168.1.98/24, WireGuard on it; eth2 to eth4 without an address
   static const net_config_t def = {
      {{{192, 168, 1, 98}, {255, 255, 255, 0}}}, {0xCC, 0xBA, 0xCA, 0xCA, 0x00, 0x01},
      DPE_ADDR_ETH_1, 0};
   static const uint8_t no_mac[6] = {0};
   if (memcmp(config->mac, no_mac, 6) == 0) {  // not set: the defaults
      uint16_t port = config->wg_port;
      *config = def;
      config->wg_port = port;
   }
   if (config->wg_port == 0) config->wg_port = 51820;
}

uint8_t net_route_unnumbered(const net_config_t* config, uint8_t dst, int encrypt, uint32_t gw,
                             int valid) {
   return (valid && !encrypt && gw != 0 && is_port(dst) && net_port_ip(config, dst) == 0) ? dst : 0;
}

// a holds b: every address b matches, a matches (a's mask bits all in b's,
// the prefixes equal on them)
static int rt_holds(uint32_t a_ip, uint32_t a_mask, uint32_t b_ip, uint32_t b_mask) {
   return (a_mask & ~b_mask) == 0 && ((a_ip ^ b_ip) & a_mask) == 0;
}

int net_mask_len(uint32_t mask) {
   int k = 0;
   while (k < 32 && ((mask << k) & 0x80000000u)) k++;
   return k;
}

int net_mask_ok(uint32_t mask) {
   uint32_t host = ~mask;
   return (host & (host + 1u)) == 0;
}

int net_route_place(const net_prefix_t* rt, uint64_t valid, int n, int e, uint32_t ip,
                    uint32_t mask, net_place_t* p) {
   int r = NET_RT_OK;
   p->with = -1;
   p->lo   = 0;
   p->hi   = n - 1;
   for (int i = 0; i < n; i++) {
      if (i == e || !((valid >> i) & 1)) continue;
      int holds = rt_holds(rt[i].ip, rt[i].mask, ip, mask);  // i holds the route
      int held  = rt_holds(ip, mask, rt[i].ip, rt[i].mask);  // the route holds i
      if (holds && held) {  // the same: no place is right
         p->with = i;
         p->lo   = 1;
         p->hi   = 0;
         return NET_RT_DUP;
      }
      if (holds && i <= p->hi) p->hi = i - 1;  // before every route that holds it
      if (held && i >= p->lo) p->lo = i + 1;   // after every route it holds
      if (r == NET_RT_OK && holds && i < e) {
         r       = NET_RT_AFTER;
         p->with = i;
      } else if (r == NET_RT_OK && held && i > e) {
         r       = NET_RT_BEFORE;
         p->with = i;
      }
   }
   return r;
}

int net_route_auto(const net_prefix_t* rt, uint64_t valid, int n, uint32_t ip, uint32_t mask,
                   net_place_t* p) {
   p->at = -1;
   // no entry left out (e = -1): lo .. hi is the in-order range
   if (net_route_place(rt, valid, n, -1, ip, mask, p) == NET_RT_DUP) return NET_RT_DUP;
   int run = 0, at = 0;  // the longest free run in lo .. hi: its length, start
   for (int i = p->lo; i <= p->hi; i++) {
      int j = i;
      while (j <= p->hi && !((valid >> j) & 1)) j++;
      if (j - i > run) {
         run = j - i;
         at  = i;
      }
      i = j;  // j is taken (or past hi)
   }
   if (!run) return NET_RT_FULL;
   p->at = at + (run - 1) * (32 - net_mask_len(mask)) / 32;
   return NET_RT_OK;
}

/**********************************************************************
 * The neighbor table (#82): learn, ask, age
 **********************************************************************/

// a token from bucket b (a token every ms, up to burst): 1, or 0 when none
// is left. b->n counts the tokens taken, so a zeroed bucket is full
static int bucket_take(net_bucket_t* b, uint32_t now, uint32_t ms, uint32_t burst) {
   uint32_t k = (now - b->t) / ms;
   if (k) {
      b->n = b->n > k ? b->n - k : 0;
      b->t = b->n ? b->t + k * ms : now;
   }
   if (b->n >= burst) return 0;
   b->n++;
   return 1;
}

// neighbor entry n (index e): heard from in the last NET_NBR_REFRESH_MS
static int nbr_fresh(const net_nbr_t* n, uint32_t now) {
   return n->valid == NET_NBR_VALID && (uint32_t)(now - n->seen) < NET_NBR_REFRESH_MS;
}

// the first entry of ip's set (#94): set ip[4:0], its ways after it
static int nbr_set(uint32_t ip) { return (int)(ip % NET_NBR_SETS) * NET_NBR_WAYS; }

int net_nbr_find(const net_arp_cache_t* c, uint32_t ip) {
   for (int e = nbr_set(ip); e < nbr_set(ip) + NET_NBR_WAYS; e++) {
      if (c->e[e].valid != NET_NBR_INVALID && c->e[e].ip == ip) return e;
   }
   return -1;
}

// How readily entry n gives way to another neighbor (#94), the lowest first:
// free, stale (valid, not heard from in NET_NBR_REFRESH_MS), pending
// (another next hop's request in flight), in use, in use and a route's
// gateway
enum { NBR_FREE, NBR_STALE, NBR_PEND, NBR_IN_USE, NBR_GATEWAY };
static int nbr_rank(const net_nbr_t* n, uint32_t now) {
   if (n->valid == NET_NBR_INVALID) return NBR_FREE;
   if (n->valid == NET_NBR_PENDING) return NBR_PEND;
   if (!nbr_fresh(n, now)) return NBR_STALE;
   return net_hw_gateway(n->ip) ? NBR_GATEWAY : NBR_IN_USE;
}

// the way of ip's set that a neighbor not in it takes: the one that gives
// way most readily (nbr_rank, in *rank), of two alike the older (heard from,
// or gone pending, longer ago; free: the lower way)
static int nbr_victim(const net_arp_cache_t* c, uint32_t ip, uint32_t now, int* rank) {
   int best = -1, best_rank = 0;
   for (int e = nbr_set(ip); e < nbr_set(ip) + NET_NBR_WAYS; e++) {
      const net_nbr_t* n = &c->e[e];
      int r = nbr_rank(n, now);
      if (best >= 0 && r == best_rank && r != NBR_FREE) {
         const net_nbr_t* b = &c->e[best];
         uint32_t tn = n->valid == NET_NBR_PENDING ? n->pend_t : n->seen;
         uint32_t tb = b->valid == NET_NBR_PENDING ? b->pend_t : b->seen;
         if ((uint32_t)(now - tn) > (uint32_t)(now - tb)) best = e;
      } else if (best < 0 || r < best_rank) {
         best      = e;
         best_rank = r;
      }
   }
   *rank = best_rank;
   return best;
}

// neighbor ip at mac, heard on port: into the way of its set that holds it,
// else the one nbr_victim picks; the data plane's only when something
// changed (a pause each, within the write budget). Neighbors in use (heard
// from recently) in both ways give way only to the answer to our own request
// (solicited), a route's gateway only to another gateway: a host cannot
// evict the entries in use
static void nbr_learn(net_arp_cache_t* c, uint32_t ip, const uint8_t mac[6], uint8_t port,
                      uint32_t now, int solicited) {
   int e = net_nbr_find(c, ip), rank = NBR_FREE;
   if (e < 0) {
      e = nbr_victim(c, ip, now, &rank);
      if (rank >= NBR_IN_USE && (!solicited || (rank == NBR_GATEWAY && !net_hw_gateway(ip)))) {
         return;
      }
   }
   net_nbr_t *n = &c->e[e];
   if (!(n->valid == NET_NBR_VALID && n->ip == ip && n->port == port &&
         memcmp(n->mac, mac, 6) == 0)) {
      if (!bucket_take(&c->wr, now, NET_NBR_WR_MS, NET_NBR_WR_BURST) ||
          net_hw_nbr_write(e, ip, mac, NET_NBR_VALID) != 0) {
         return;
      }
      n->ip = ip;
      memcpy(n->mac, mac, 6);
      n->port  = port;
      n->valid = NET_NBR_VALID;
   }
   n->seen = now;
}

// an ARP request for ip out of port, in tx (broadcast, past the data plane),
// from the port's address and MAC
static void arp_request(const net_config_t* config, eth_raw_packet_t* tx, uint32_t ip,
                        uint8_t port) {
   net_hdr_eth_t* eth = (net_hdr_eth_t*)tx->payload;
   net_hdr_arp_t* arp = (net_hdr_arp_t*)(tx->payload + sizeof(net_hdr_eth_t));
   static const uint8_t hdr[8] = {0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x01};  // htype .. oper
   memset(tx->payload, 0, 60);
   memset(eth->dst_mac, 0xFF, 6);
   net_port_mac(config, port, eth->src_mac);
   eth->ethertype[0] = 0x08;
   eth->ethertype[1] = 0x06;
   memcpy(arp, hdr, sizeof(hdr));
   memcpy(arp->sha, eth->src_mac, 6);
   net_word_ip(net_port_ip(config, port), arp->spa);
   net_word_ip(ip, arp->tpa);  // tha: 0
   tx->dst          = port;
   tx->bypass_all   = 1;
   tx->bypass_stage = 0;
   tx->tid          = 0;
   tx->len          = 60;  // 42 and the Ethernet padding
}

// an ARP request from entry n for ip, at most one an interval (ms) and
// within the request budget: 1 when it is in tx. None for an address not on
// port's subnet (nor out of a port without an address). The interval counts
// for ip's own requests; any: for the way's requests whatever their address
// (a way in use that misses ask through, #94: next hops taking turns on it
// share one interval)
static uint8_t nbr_ask(const net_config_t* config, net_arp_cache_t* c, net_nbr_t* n,
                       eth_raw_packet_t* tx, uint32_t ip, uint8_t port, uint32_t now,
                       uint32_t interval, int any) {
   if (!net_on_link(config, port, ip)) return 0;
   if ((any || n->req_ip == ip) && (uint32_t)(now - n->req_t) < interval) return 0;
   if (!bucket_take(&c->arp, now, NET_ARP_TX_MS, NET_ARP_TX_BURST)) return 0;
   n->req_ip = ip;
   n->req_t  = now;
   arp_request(config, tx, ip, port);
   return 1;
}

// a group: multicast or broadcast (224/4 and up), a subnet's broadcast
static int ip_group(const net_config_t* config, uint32_t ip) {
   return ip >= 0xE0000000u || net_subnet_bcast(config, ip);
}

// rx's IPv4 header (after its Ethernet header) whole in the frame, its
// total length at least the header's, with a right checksum (RFC 1812
// 5.2.2, #106): what a router checks before it acts on a header. IHL 5 or
// more
// the longest IPv4 header the data plane routes (lkup_egress IHL_MAX)
#define NET_IHL_MAX 8

static int ipv4_hdr_ok(const eth_raw_packet_t* rx) {
   const uint8_t *ip = rx->payload + 14;
   uint32_t hl = (uint32_t)(ip[0] & 15) * 4, ip_len = ((uint32_t)ip[2] << 8) | ip[3];
   return rx->len >= 34 && hl >= 20 && hl <= rx->len - 14u && ip_len >= hl &&
          net_calculate_checksum(ip, hl) == 0;
}

uint8_t net_nbr_miss(net_config_t* config, net_arp_cache_t* c, eth_raw_packet_t* rx,
                     eth_raw_packet_t* tx, uint32_t now) {
   const uint8_t *f = rx->payload;
   uint32_t nh, dst;
   uint8_t  port;
   if (rx->len < 34 || f[12] != 0x08 || f[13] != 0x00 || (f[14] >> 4) != 4) return 0;
   // a bad header, or options longer than the data plane checks (IHL 9 or
   // more, #106): dropped, no request (the data plane drops those it would
   // route on; this one came anyway)
   if ((f[14] & 15) > NET_IHL_MAX || !ipv4_hdr_ok(rx)) return 1;
   dst = net_ip_word(f + 30);
   if (net_our_ip(config, dst)) return 0;  // for us
   // TTL 0 or 1: the data plane sent it here as expired (#93), never as a
   // neighbor miss (its TTL check comes first). Not answered by
   // net_ttl_exceeded (a route changed meanwhile, the rate limit): dropped,
   // no request for its next hop
   if (f[22] <= 1) return 1;
   // sent to a group (an Ethernet group address, an IPv4 multicast or
   // broadcast one): the data plane hands those to the CPU, no neighbor
   // missed. Dropped, no request
   if ((f[0] & 1) || ip_group(config, dst)) return 1;
   if (!net_hw_route(dst, &nh, &port)) return 0;
   // nobody answers for a group address, 0, or one of ours: dropped, no request
   if (nh == 0 || ip_group(config, nh) || net_our_ip(config, nh)) return 1;
   if (net_nbr_find(c, nh) >= 0) return 1;  // learnt or asked for meanwhile
   // the way its answer will take (#94): free, stale, pending (another next
   // hop's), else of two neighbors in use the one not a route's gateway, the
   // older; the request goes from it (its time, for the request rate)
   int        rank;
   int        e = nbr_victim(c, nh, now, &rank);
   net_nbr_t *n = &c->e[e];
   // a request, unless nh is off its port's subnet (or the port has no
   // address: counted, nobody to ask) or the request budget is spent. None
   // either when both ways hold route gateways in use and nh is none: its
   // answer could not take a way (nbr_learn). A way in use: at most one
   // request an interval, for whichever next hop (nbr_ask any)
   uint8_t asked   = 0;
   int     on_link = net_on_link(config, port, nh);
   if (!on_link) {
      c->no_link++;
   } else if (!(rank == NBR_GATEWAY && !net_hw_gateway(nh))) {
      asked = nbr_ask(config, c, n, tx, nh, port, now, NET_NBR_REQ_MS, rank >= NBR_IN_USE);
   }
   // asked or not, that way pending when it holds no neighbor in use: the
   // data plane drops the next frames to nh for NET_NBR_PEND_MS instead of
   // sending them here. Neighbors in use in both ways: they keep coming,
   // each counted in held (#98, #94; one off its port's subnet only in
   // no_link)
   if (rank >= NBR_IN_USE) {
      if (on_link) c->held++;
   } else if (bucket_take(&c->wr, now, NET_NBR_WR_MS, NET_NBR_WR_BURST) &&
              net_hw_nbr_write(e, nh, n->mac, NET_NBR_PENDING) == 0) {
      n->ip     = nh;
      n->port   = port;  // the route's (show neighbors)
      n->valid  = NET_NBR_PENDING;
      n->pend_t = now;
   }
   return asked ? 2 : 1;
}

uint8_t net_nbr_age(net_config_t* config, net_arp_cache_t* c, eth_raw_packet_t* tx,
                    uint32_t now) {
   for (int k = 0; k < NET_NBR_ENTRIES; k++) {
      int        e = (c->age_next + k) & (NET_NBR_ENTRIES - 1);
      net_nbr_t *n = &c->e[e];
      if (n->valid == NET_NBR_PENDING) {  // no answer: frames to it reach us again
         if ((uint32_t)(now - n->pend_t) >= NET_NBR_PEND_MS &&
             net_hw_nbr_write(e, n->ip, n->mac, NET_NBR_INVALID) == 0) {
            n->valid = NET_NBR_INVALID;
         }
         continue;
      }
      if (n->valid != NET_NBR_VALID) continue;
      uint32_t age = now - n->seen;
      if (age >= NET_NBR_AGE_MS) {
         if (net_hw_nbr_write(e, n->ip, n->mac, NET_NBR_INVALID) == 0) n->valid = NET_NBR_INVALID;
      } else if (age >= NET_NBR_REFRESH_MS &&
                 nbr_ask(config, c, n, tx, n->ip, n->port, now, NET_NBR_RETRY_MS, 0)) {
         c->age_next = (uint8_t)(e + 1);  // the next call goes on from there
         return 1;
      }
   }
   return 0;
}

int net_nbr_clear(net_arp_cache_t* c, int e) {
   net_nbr_t *n = &c->e[e & (NET_NBR_ENTRIES - 1)];
   if (net_hw_nbr_write(e & (NET_NBR_ENTRIES - 1), n->ip, n->mac, NET_NBR_INVALID) != 0) return -1;
   n->valid = NET_NBR_INVALID;
   return 0;
}

int net_ifc_check(uint32_t ip, uint32_t mask) {
   uint32_t host = ~mask;  // the host bits
   if ((host & (host + 1u)) != 0 || (ip != 0 && mask == 0)) return 1;
   if (ip != 0 && host > 1u && ((ip & host) == 0 || (ip & host) == host)) return 2;
   return 0;
}

int net_nbr_recheck(net_config_t* config, net_arp_cache_t* c) {
   int k = 0;
   for (int e = 0; e < NET_NBR_ENTRIES; e++) {
      net_nbr_t *n = &c->e[e];
      // a pending entry ends on its own (NET_NBR_PEND_MS), whatever the
      // subnets: it may be off them already (no_link)
      if (n->valid != NET_NBR_VALID || net_on_link(config, n->port, n->ip)) continue;
      if (net_nbr_clear(c, e) != 0) return -1;
      k++;
   }
   return k;
}

uint8_t net_garp(const net_config_t* config, eth_raw_packet_t* tx, uint8_t port) {
   uint32_t my = net_port_ip(config, port);
   if (my == 0) return 0;
   arp_request(config, tx, my, port);  // for its own address (RFC 5227: an announcement)
   return 1;
}

/**********************************************************************
 * Function:    net_str_parse_ip()
 *
 * Description: Parses IP address from string (xxx.xxx.xxx.xxx)
 *
 * Returns:     1 if successful, 0 otherwise
 * write function without using scanf sscanf from stdlib
 **********************************************************************/
uint8_t net_str_parse_ip(const char* str, ip_t *ip) {
   int part = 0;
   int value = 0;
   ip_t temp_ip = {0, 0, 0, 0};
   while (*str != '\n' && *str != '\0') {
      if (*str >= '0' && *str <= '9') {
         value = value * 10 + (*str - '0');
         if (value > 255) {
            return 0; // Invalid value
         }
      } else if (*str == '.') {
         if (part >= 3) {
            return 0; // Too many parts
         }
         temp_ip[part++] = (uint8_t)value;
         value = 0;
      } else {
         return 0; // Invalid character
      }
      str++;
   }
   if (part != 3) {
      return 0; // Not enough parts
   }
   (*ip)[0] = temp_ip[0];
   (*ip)[1] = temp_ip[1];
   (*ip)[2] = temp_ip[2];
   (*ip)[3] = (uint8_t)value;
   return 1; // Success
}

/**********************************************************************
 * Function:    net_calculate_checksum()
 *
 * Description: Calculates 16-bit one's complement checksum
 *
 * Returns:     Checksum
 **********************************************************************/
uint16_t net_calculate_checksum(const uint8_t *data, size_t len) {
   uint32_t sum = 0;

   size_t i;
   for (i = 0; i + 1 < len; i += 2) {
      uint16_t word = ((uint16_t)data[i] << 8) | data[i + 1];
      sum += word;

      if (sum > 0xFFFF) {
         sum = (sum & 0xFFFF) + 1;
      }
   }

   if (i < len) {
      uint16_t word = ((uint16_t)data[i] << 8);
      sum += word;

      if (sum > 0xFFFF) {
         sum = (sum & 0xFFFF) + 1;
      }
   }

   return (uint16_t)(~sum & 0xFFFF);
}

/**********************************************************************
 * Function:    net_parse_packet_header()
 *
 * Description: Parses Ethernet packet header
 *
 * Returns:     Protocol type
 **********************************************************************/
net_protocol_t net_parse_packet_header (eth_raw_packet_t* packet) {
   net_hdr_eth_t* hdr_eth = (net_hdr_eth_t*)(packet->payload);
   net_hdr_ipv4_t* hdr_ipv4 = (net_hdr_ipv4_t*)(packet->payload + sizeof(net_hdr_eth_t));
   if (hdr_eth->ethertype[0] == 0x08 && hdr_eth->ethertype[1] == 0x06) {
      return NET_PROTO_ARP;
   } else if (hdr_eth->ethertype[0] == 0x08 && hdr_eth->ethertype[1] == 0x00 && hdr_ipv4->version == 4) {
      if (hdr_ipv4->protocol == 1) {
         return NET_PROTO_ICMP;
      } else if (hdr_ipv4->protocol == 17) {
         return NET_PROTO_UDP;
      }
   }
   return NET_PROTO_UNKNOWN;
}

/**********************************************************************
 * Function:    net_process_arp()
 *
 * Description: Executes Address Resolution Protocol by:
 *               - processing ARP request, and generating ARP reply, or
 *               - processing ARP reply, and updating ARP cache
 *              The sender of an ARP to us (request or reply) goes into
 *              the neighbor table, and so does one it already holds
 *              (its MAC changed, or a gratuitous ARP)
 * Returns:     1 if ARP reply is generated, 0 otherwise
 **********************************************************************/
uint8_t net_process_arp (net_config_t*     config,
                         net_arp_cache_t*  arp_cache,
                         eth_raw_packet_t* rx_packet,
                         eth_raw_packet_t* tx_packet,
                         uint32_t          now_ms) {
   // Get Ethernet and ARP headers to RX and TX packets
   net_hdr_eth_t* rx_hdr_eth = (net_hdr_eth_t*)(rx_packet->payload);
   net_hdr_arp_t* rx_hdr_arp = (net_hdr_arp_t*)(rx_packet->payload + sizeof(net_hdr_eth_t));
   net_hdr_eth_t* tx_hdr_eth = (net_hdr_eth_t*)(tx_packet->payload);
   net_hdr_arp_t* tx_hdr_arp = (net_hdr_arp_t*)(tx_packet->payload + sizeof(net_hdr_eth_t));
   (void)rx_hdr_eth;
   if (rx_packet->len < 42) {
      return 0;
   }
   // Check if hardware type is Ethernet (0x0001)
   if (rx_hdr_arp->htype[0] != 0x00 || rx_hdr_arp->htype[1] != 0x01) {
      return 0;
   }
   // Check if protocol type is IPv4 (0x0800), with 6- and 4-byte addresses
   if (rx_hdr_arp->ptype[0] != 0x08 || rx_hdr_arp->ptype[1] != 0x00 ||
       rx_hdr_arp->hlen != 6 || rx_hdr_arp->plen != 4) {
      return 0;
   }
   // The port it came in on: its address is the one it asks for (a port
   // without one takes no part in ARP)
   uint8_t  port = rx_packet->src;
   uint32_t my   = net_port_ip(config, port);
   if (my == 0) {
      return 0;
   }
   // The sender, a neighbor: a unicast MAC, an address on that port's subnet
   // (not 0, a probe; not ours), so a host elsewhere cannot take the entry of
   // one of ours, nor make the DPE pause for it. It asks us, or a way of its
   // set holds it already (a new MAC, a gratuitous ARP)
   uint32_t spa = net_ip_word(rx_hdr_arp->spa);
   int to_us = net_ip_word(rx_hdr_arp->tpa) == my;
   // solicited: the reply to a request a way of its set sent for spa
   int solicited = 0;
   for (int e = nbr_set(spa); e < nbr_set(spa) + NET_NBR_WAYS; e++) {
      const net_nbr_t *n = &arp_cache->e[e];
      solicited |= rx_hdr_arp->oper[1] == 0x02 && n->req_ip == spa &&
                   (uint32_t)(now_ms - n->req_t) < NET_NBR_PEND_MS;
   }
   if (!(rx_hdr_arp->sha[0] & 1) && net_on_link(config, port, spa) && !net_our_ip(config, spa) &&
       (to_us || net_nbr_find(arp_cache, spa) >= 0)) {
      nbr_learn(arp_cache, spa, rx_hdr_arp->sha, port, now_ms, solicited);
   }
   // Check if targeted to this port's IP
   if (!to_us) {
      return 0;
   }
   // Check if opcode is request (0x0001)
   if (rx_hdr_arp->oper[0] == 0x00 && rx_hdr_arp->oper[1] == 0x01) {
      // Assemble ARP reply
      tx_packet->dst = port;
      tx_packet->bypass_all = 1;
      tx_packet->bypass_stage = 0;
      tx_packet->tid = 0;
      tx_packet->len = 42;
      memcpy(tx_hdr_eth->dst_mac, rx_hdr_arp->sha, 6);
      net_port_mac(config, port, tx_hdr_eth->src_mac);
      tx_hdr_eth->ethertype[0] = 0x08;
      tx_hdr_eth->ethertype[1] = 0x06;
      tx_hdr_arp->htype[0] = 0x00;
      tx_hdr_arp->htype[1] = 0x01;
      tx_hdr_arp->ptype[0] = 0x08;
      tx_hdr_arp->ptype[1] = 0x00;
      tx_hdr_arp->hlen = 0x06;
      tx_hdr_arp->plen = 0x04;
      tx_hdr_arp->oper[0] = 0x00;
      tx_hdr_arp->oper[1] = 0x02;
      memcpy(tx_hdr_arp->sha, tx_hdr_eth->src_mac, 6);
      net_word_ip(my, tx_hdr_arp->spa);
      memcpy(tx_hdr_arp->tha, rx_hdr_arp->sha, 6);
      memcpy(tx_hdr_arp->tpa, rx_hdr_arp->spa, 4);
      return 1;
   }
   return 0;  // a reply: its sender learnt above
}

/**********************************************************************
 * ICMP echo: answered from the address asked, out of the port it came in
 * on; through the tunnel (#97), back into it to the same peer
 **********************************************************************/

// rx an ICMP echo request to one of our addresses, from a port: its echo
// reply into tx's payload (Ethernet: to its sender's MAC, from the port's;
// IPv4: from the address asked), its IPv4 total length back; else 0 and tx
// untouched. What the reply cannot handle is not answered: IPv4 options (IHL
// > 5), a frame shorter than its headers, an IPv4 length beyond the frame (the
// ICMP length comes from the IPv4 total length, not the frame, which can carry
// Ethernet padding), a bad IPv4 header checksum, a fragment (MF or a fragment
// offset; DF is fine: the echo needs the whole datagram)
static uint32_t icmp_echo(const net_config_t* config, const eth_raw_packet_t* rx,
                          eth_raw_packet_t* tx) {
   const uint8_t *f = rx->payload, *ip = f + 14, *icmp = ip + 20;
   uint8_t       *t = tx->payload, *tip = t + 14, *ticmp = tip + 20;
   uint32_t ip_len = ((uint32_t)ip[2] << 8) | ip[3];
   if (rx->len < 42 || ip[0] != 0x45 || ip_len < 28 || ip_len > rx->len - 14) return 0;
   if (net_calculate_checksum(ip, 20) != 0 || (ip[6] & 0x3F) != 0 || ip[7] != 0) return 0;
   // to one of our addresses (any port's: the data plane hands a packet to
   // one of them to the CPU, whatever port it came in on), from a port
   if (ip[9] != 1 || !net_our_ip(config, net_ip_word(ip + 16)) || !is_port(rx->src)) return 0;
   if (icmp[0] != 8 || icmp[1] != 0) return 0;  // an echo request
   memcpy(t, f + 6, 6);
   net_port_mac(config, rx->src, t + 6);
   t[12] = 0x08;
   t[13] = 0x00;
   memset(tip, 0, 20);
   tip[0] = 0x45;
   tip[2] = ip[2];  // the same total length
   tip[3] = ip[3];
   tip[8] = 0xFF;  // TTL
   tip[9] = 1;     // ICMP
   memcpy(tip + 12, ip + 16, 4);  // from the address asked, to its sender
   memcpy(tip + 16, ip + 12, 4);
   uint16_t c = net_calculate_checksum(tip, 20);
   tip[10] = (uint8_t)(c >> 8);
   tip[11] = (uint8_t)c;
   // type 0 (echo reply), code 0; its identifier, sequence and data
   ticmp[0] = 0;
   ticmp[1] = 0;
   ticmp[2] = 0;
   ticmp[3] = 0;
   memcpy(ticmp + 4, icmp + 4, ip_len - 24);  // rx and tx: two buffers
   c = net_calculate_checksum(ticmp, ip_len - 20);
   ticmp[2] = (uint8_t)(c >> 8);
   ticmp[3] = (uint8_t)c;
   return ip_len;
}

uint8_t net_process_icmp(net_config_t* config, eth_raw_packet_t* rx_packet,
                         eth_raw_packet_t* tx_packet) {
   // decrypted (tid set, #97): never answered in the clear (net_tunnel_echo)
   if (rx_packet->tid != 0 && !rx_packet->bypass_all) return 0;
   uint32_t ip_len = icmp_echo(config, rx_packet, tx_packet);
   if (ip_len == 0) return 0;
   tx_packet->dst          = rx_packet->src;
   tx_packet->bypass_all   = 1;
   tx_packet->bypass_stage = 0;
   tx_packet->tid          = 0;
   tx_packet->len          = 14 + ip_len;
   return 1;
}

uint8_t net_tunnel_echo(net_config_t* config, eth_raw_packet_t* rx_packet,
                        eth_raw_packet_t* tx_packet) {
   // decrypted for us: not bypass_all, not encrypted (bypass_stage set), its
   // peer's tag (a cryptokey entry, 1 to 63) in tid
   uint8_t peer = rx_packet->tid;
   if (peer == 0 || peer >= 64 || rx_packet->bypass_all || !rx_packet->bypass_stage) return 0;
   uint32_t ip_len = icmp_echo(config, rx_packet, tx_packet);
   if (ip_len == 0) return 0;
   // into the data plane (not bypass_all), pinned to that peer: the egress
   // lookup sends it on only through an encrypt route to it, else drops it.
   // It skips the disassembler and the decryptor (bypass_stage); the route
   // picks the port, the encryptor the outer headers
   tx_packet->dst          = DPE_ADDR_CPU;
   tx_packet->bypass_all   = 0;
   tx_packet->bypass_stage = 1;
   tx_packet->tid          = peer;
   tx_packet->len          = 14 + ip_len < 60 ? 60 : 14 + ip_len;
   if (tx_packet->len > 14 + ip_len) memset(tx_packet->payload + 14 + ip_len, 0, tx_packet->len - 14 - ip_len);
   return 1;
}

/**********************************************************************
 * ICMP Time Exceeded (#93)
 **********************************************************************/

// ICMP errors, never answered with another (RFC 1122 3.2.2): destination
// unreachable, source quench, redirect, time exceeded, parameter problem
static int icmp_error(uint8_t type) {
   return type == 3 || type == 4 || type == 5 || type == 11 || type == 12;
}

uint8_t net_ttl_exceeded(net_config_t* config, net_icmp_te_t* te, eth_raw_packet_t* rx,
                         eth_raw_packet_t* tx, uint32_t now) {
   const uint8_t *f = rx->payload, *ip = f + 14;
   if (rx->len < 34 || f[12] != 0x08 || f[13] != 0x00 || (ip[0] >> 4) != 4 || (ip[0] & 15) < 5 ||
       ip[8] > 1) {
      return 0;
   }
   // options longer than the data plane checks (#106): it drops them; dropped
   // here too, no answer
   if ((ip[0] & 15) > NET_IHL_MAX) return 1;
   uint32_t dst = net_ip_word(ip + 16), src = net_ip_word(ip + 12);
   // what the data plane routes on with this TTL: not to us, not to a group,
   // in from a port, a route out of a port or into the tunnel
   if (net_our_ip(config, dst) || (f[0] & 1) || ip_group(config, dst) || !is_port(rx->src) ||
       !net_hw_route_on(dst)) {
      return 0;
   }
   // expired: dropped. Answered unless its source is no host's, it is a
   // later fragment or an ICMP error, or it does not hold what it says, or
   // its header checksum is wrong (#106: the data plane drops those; never
   // an ICMP error for a header that may lie)
   uint32_t hl = (uint32_t)(ip[0] & 15) * 4, ip_len = ((uint32_t)ip[2] << 8) | ip[3];
   uint32_t my = net_port_ip(config, rx->src);
   if (my == 0 || src == 0 || (f[6] & 1) || ip_group(config, src) || (ip[6] & 0x1F) || ip[7] ||
       ip_len < hl || ip_len > rx->len - 14u || net_calculate_checksum(ip, hl) != 0 ||
       (ip[9] == 1 && (ip_len == hl || icmp_error(ip[hl])))) {
      return 1;
   }
   if (!bucket_take(&te->bucket, now, NET_ICMP_TE_MS, NET_ICMP_TE_BURST)) {
      te->limited++;
      return 1;
   }
   // the quote: its IPv4 header and the first 8 bytes after it (or fewer)
   uint32_t q   = ip_len < hl + 8 ? ip_len : hl + 8;
   uint32_t len = 20 + 8 + q;  // the IPv4 total length
   uint8_t *t = tx->payload, *tip = t + 14, *icmp = tip + 20;
   memset(t, 0, 60);
   memcpy(t, f + 6, 6);  // to its sender's MAC, from the port's
   net_port_mac(config, rx->src, t + 6);
   t[12] = 0x08;
   tip[0] = 0x45;
   tip[2] = (uint8_t)(len >> 8);
   tip[3] = (uint8_t)len;
   tip[8] = 64;  // TTL
   tip[9] = 1;   // ICMP
   net_word_ip(my, tip + 12);  // from the port's address
   memcpy(tip + 16, ip + 12, 4);
   uint16_t c = net_calculate_checksum(tip, 20);
   tip[10] = (uint8_t)(c >> 8);
   tip[11] = (uint8_t)c;
   icmp[0] = 11;  // Time Exceeded, code 0: TTL exceeded in transit; 4 bytes unused
   memcpy(icmp + 8, ip, q);
   c = net_calculate_checksum(icmp, 8 + q);
   icmp[2] = (uint8_t)(c >> 8);
   icmp[3] = (uint8_t)c;
   tx->dst          = rx->src;
   tx->bypass_all   = 1;
   tx->bypass_stage = 0;
   tx->tid          = 0;
   tx->len          = 14 + len < 60 ? 60 : 14 + len;
   te->sent++;
   return 2;
}

//==========================================================================
// End-of-File
//==========================================================================

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
