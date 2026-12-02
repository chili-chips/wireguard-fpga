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

// neighbor ip at mac, heard on port: into its entry (ip[5:0]), the data
// plane's only when something changed (a pause each, within the write
// budget). Another neighbor in that entry, heard from recently, gives way
// only to the answer to our own request (solicited), and a route's gateway
// only to another gateway: a host cannot evict the entries in use
static void nbr_learn(net_arp_cache_t* c, uint32_t ip, const uint8_t mac[6], uint8_t port,
                      uint32_t now, int solicited) {
   int        e = (int)(ip & (NET_NBR_ENTRIES - 1));
   net_nbr_t *n = &c->e[e];
   if (!(n->valid == NET_NBR_VALID && n->ip == ip && n->port == port &&
         memcmp(n->mac, mac, 6) == 0)) {
      if (n->ip != ip && nbr_fresh(n, now) &&
          (!solicited || (net_hw_gateway(n->ip) && !net_hw_gateway(ip)))) {
         return;
      }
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
   tx->len          = 60;  // 42 and the Ethernet padding
}

// an ARP request from entry n for ip, at most one an interval (ms) and
// within the request budget: 1 when it is in tx. None for an address not on
// port's subnet (nor out of a port without an address)
static uint8_t nbr_ask(const net_config_t* config, net_arp_cache_t* c, net_nbr_t* n,
                       eth_raw_packet_t* tx, uint32_t ip, uint8_t port, uint32_t now,
                       uint32_t interval) {
   if (!net_on_link(config, port, ip)) return 0;
   if (n->req_ip == ip && (uint32_t)(now - n->req_t) < interval) return 0;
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

uint8_t net_nbr_miss(net_config_t* config, net_arp_cache_t* c, eth_raw_packet_t* rx,
                     eth_raw_packet_t* tx, uint32_t now) {
   const uint8_t *f = rx->payload;
   uint32_t nh, dst;
   uint8_t  port;
   if (rx->len < 34 || f[12] != 0x08 || f[13] != 0x00 || (f[14] >> 4) != 4) return 0;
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
   int        e = (int)(nh & (NET_NBR_ENTRIES - 1));
   net_nbr_t *n = &c->e[e];
   if (n->valid != NET_NBR_INVALID && n->ip == nh) return 1;  // learnt or asked for meanwhile
   // a request, unless nh is off its port's subnet (or the port has no
   // address: counted, nobody to ask) or the request budget is spent
   uint8_t asked = 0;
   if (!net_on_link(config, port, nh)) {
      c->no_link++;
   } else {
      asked = nbr_ask(config, c, n, tx, nh, port, now, NET_NBR_REQ_MS);
   }
   // asked or not, the entry pending when it holds no neighbor in use: the
   // data plane drops the next frames to nh for NET_NBR_PEND_MS instead of
   // sending them here. Another neighbor in use in the entry: they keep
   // coming (#94)
   if (!nbr_fresh(n, now) && bucket_take(&c->wr, now, NET_NBR_WR_MS, NET_NBR_WR_BURST) &&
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
                 nbr_ask(config, c, n, tx, n->ip, n->port, now, NET_NBR_RETRY_MS)) {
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
   // one of ours, nor make the DPE pause for it. It asks us, or its entry
   // holds it already (a new MAC, a gratuitous ARP)
   uint32_t spa = net_ip_word(rx_hdr_arp->spa);
   net_nbr_t *n = &arp_cache->e[spa & (NET_NBR_ENTRIES - 1)];
   int to_us = net_ip_word(rx_hdr_arp->tpa) == my;
   // solicited: the reply to the request this entry sent for spa
   int solicited = rx_hdr_arp->oper[1] == 0x02 && n->req_ip == spa &&
                   (uint32_t)(now_ms - n->req_t) < NET_NBR_PEND_MS;
   if (!(rx_hdr_arp->sha[0] & 1) && net_on_link(config, port, spa) && !net_our_ip(config, spa) &&
       (to_us || (n->valid != NET_NBR_INVALID && n->ip == spa))) {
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
 * Function:    net_process_icmp()
 *
 * Description: Executes Internet Control Message Protocol by:
 *               - processing ICMP Echo, and generating Echo reply
 * Returns:     1 if ICMP Echo reply is generated, 0 otherwise
 **********************************************************************/
uint8_t net_process_icmp (net_config_t*     config,
                          eth_raw_packet_t* rx_packet,
                          eth_raw_packet_t* tx_packet) {
   // Get Ethernet, IPv4 and ICMP headers to RX and TX packets
   net_hdr_eth_t* rx_hdr_eth = (net_hdr_eth_t*)(rx_packet->payload);
   net_hdr_ipv4_t* rx_hdr_ipv4 = (net_hdr_ipv4_t*)(rx_packet->payload + sizeof(net_hdr_eth_t));
   net_hdr_icmp_t* rx_hdr_icmp = (net_hdr_icmp_t*)(rx_packet->payload + sizeof(net_hdr_eth_t) + sizeof(net_hdr_ipv4_t));
   net_hdr_eth_t* tx_hdr_eth = (net_hdr_eth_t*)(tx_packet->payload);
   net_hdr_ipv4_t* tx_hdr_ipv4 = (net_hdr_ipv4_t*)(tx_packet->payload + sizeof(net_hdr_eth_t));
   net_hdr_icmp_t* tx_hdr_icmp = (net_hdr_icmp_t*)(tx_packet->payload + sizeof(net_hdr_eth_t) + sizeof(net_hdr_ipv4_t));
   uint16_t checksum;
   // Drop what the reply below cannot handle: IPv4 options (IHL > 5), a frame
   // shorter than its headers, or an IPv4 length beyond the frame. The ICMP
   // length comes from the IPv4 total length, not the frame (which can carry
   // Ethernet padding)
   uint32_t ip_len = ((uint32_t)rx_hdr_ipv4->tot_len[0] << 8) | rx_hdr_ipv4->tot_len[1];
   if (rx_hdr_ipv4->ihl != 5 || rx_packet->len < 42 ||
       ip_len < 28 || ip_len > rx_packet->len - 14) {
      return 0;
   }
   // ... a bad IPv4 header checksum, or a fragment (MF or a fragment offset;
   // DF is fine): the echo needs the whole datagram
   const uint8_t *ip_hdr = (const uint8_t *)rx_hdr_ipv4;
   if (net_calculate_checksum((uint8_t *)ip_hdr, 20) != 0 ||
       (ip_hdr[6] & 0x3F) != 0 || ip_hdr[7] != 0) {
      return 0;
   }
   // Check if targeted to one of our addresses (any port's: the data plane
   // hands a packet to one of them to the CPU, whatever port it came in on),
   // and from a port: answered from that address, out of that port
   if (!net_our_ip(config, net_ip_word(rx_hdr_ipv4->daddr)) ||
       !is_port(rx_packet->src)) {
      return 0;
   }
   // Check if type is Echo request
   if (rx_hdr_icmp->type == 0x08 && rx_hdr_icmp->code == 0x00) {
      // Assemble ICMP Echo reply
      tx_packet->dst = rx_packet->src;
      tx_packet->bypass_all = 1;
      tx_packet->len = 14 + ip_len;
      memcpy(tx_hdr_eth->dst_mac, rx_hdr_eth->src_mac, 6);
      net_port_mac(config, rx_packet->src, tx_hdr_eth->src_mac);
      tx_hdr_eth->ethertype[0] = 0x08;
      tx_hdr_eth->ethertype[1] = 0x00;
      tx_hdr_ipv4->ihl = 5;
      tx_hdr_ipv4->version = 4;
      tx_hdr_ipv4->tos = 0x00;
      tx_hdr_ipv4->tot_len[0] = rx_hdr_ipv4->tot_len[0];
      tx_hdr_ipv4->tot_len[1] = rx_hdr_ipv4->tot_len[1];
      tx_hdr_ipv4->id[0] = 0x00;
      tx_hdr_ipv4->id[1] = 0x00;
      tx_hdr_ipv4->frag_off = 0;
      tx_hdr_ipv4->ttl = 0xFF;
      tx_hdr_ipv4->protocol = 1;
      tx_hdr_ipv4->check[0] = 0x00;
      tx_hdr_ipv4->check[1] = 0x00;
      memcpy(tx_hdr_ipv4->saddr, rx_hdr_ipv4->daddr, 4);
      memcpy(tx_hdr_ipv4->daddr, rx_hdr_ipv4->saddr, 4);
      checksum = net_calculate_checksum((uint8_t*)(tx_packet->payload + sizeof(net_hdr_eth_t)), 20);
      tx_hdr_ipv4->check[0] = (checksum >> 8) & 0xFF;
      tx_hdr_ipv4->check[1] = checksum & 0xFF;
      tx_hdr_icmp->type = 0x00;
      tx_hdr_icmp->code = 0x00;
      tx_hdr_icmp->checksum[0] = 0x00;
      tx_hdr_icmp->checksum[1] = 0x00;
      tx_hdr_icmp->id[0] = rx_hdr_icmp->id[0];
      tx_hdr_icmp->id[1] = rx_hdr_icmp->id[1];
      tx_hdr_icmp->sequence[0] = rx_hdr_icmp->sequence[0];
      tx_hdr_icmp->sequence[1] = rx_hdr_icmp->sequence[1];
      memcpy(tx_packet->payload + sizeof(net_hdr_eth_t) + sizeof(net_hdr_ipv4_t) + sizeof(net_hdr_icmp_t),
             rx_packet->payload + sizeof(net_hdr_eth_t) + sizeof(net_hdr_ipv4_t) + sizeof(net_hdr_icmp_t), ip_len - 28);
      checksum = net_calculate_checksum((uint8_t*)tx_hdr_icmp, ip_len - 20);
      tx_hdr_icmp->checksum[0] = (checksum >> 8) & 0xFF;
      tx_hdr_icmp->checksum[1] = checksum & 0xFF;
      return 1;
   } else {
      return 0;
   }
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
   uint32_t dst = net_ip_word(ip + 16), src = net_ip_word(ip + 12);
   // what the data plane routes on with this TTL: not to us, not to a group,
   // in from a port, a route out of a port or into the tunnel
   if (net_our_ip(config, dst) || (f[0] & 1) || ip_group(config, dst) || !is_port(rx->src) ||
       !net_hw_route_on(dst)) {
      return 0;
   }
   // expired: dropped. Answered unless its source is no host's, it is a
   // later fragment or an ICMP error, or it does not hold what it says
   uint32_t hl = (uint32_t)(ip[0] & 15) * 4, ip_len = ((uint32_t)ip[2] << 8) | ip[3];
   uint32_t my = net_port_ip(config, rx->src);
   if (my == 0 || src == 0 || (f[6] & 1) || ip_group(config, src) || (ip[6] & 0x1F) || ip[7] ||
       ip_len < hl || ip_len > rx->len - 14u || (ip[9] == 1 && (ip_len == hl || icmp_error(ip[hl])))) {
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
