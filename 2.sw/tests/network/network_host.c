// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

// Host test of 2.sw/app/network.c: the ports as interfaces (an address,
// subnet and MAC each: ARP, ICMP, the source of what the device sends), the
// ARP cache, the data plane's neighbor table (#82; 2-way set associative,
// #94: the way the firmware picks), and ICMP Time Exceeded (#93). The
// platform (net_hw_*) is faked: the neighbor entries it would write and the
// routes it would read are kept here.
#include <stdio.h>
#include <string.h>
#include "network.h"

static int fails, checks;
static void check(const char *what, int ok) {
    checks++;
    if (!ok) { fprintf(stderr, "FAIL %s\n", what); fails++; }
}

// ---- the fake platform ----
static struct { uint32_t ip; uint8_t mac[6]; int valid; } hw[NET_NBR_ENTRIES];
static int hw_writes, hw_busy;
int net_hw_nbr_write(int e, uint32_t ip, const uint8_t mac[6], int valid) {
    if (hw_busy) return -1;
    hw_writes++;
    if (valid) {
        hw[e].ip = ip;
        memcpy(hw[e].mac, mac, 6);
    }
    hw[e].valid = valid;
    return 0;
}
// 10.0.0.0/8 via 192.168.2.1 and 11.0.0.0/8 via 192.168.2.33 out of port
// 1; 192.168.2.0/24 on port 1, 192.168.1.0/24 on port 2; 172.20.0.0/16 out
// of port 3 (no address); 172.16.0.0/12 encrypted; the rest to the CPU
static int net_route_calls;
int net_hw_route(uint32_t dst, uint32_t *next_hop, uint8_t *port) {
    net_route_calls++;
    if ((dst >> 24) == 10)                  { *next_hop = 0xC0A80201u; *port = 1; return 1; }
    if ((dst >> 24) == 11)                  { *next_hop = 0xC0A80221u; *port = 1; return 1; }
    if ((dst & 0xFFFFFF00u) == 0xC0A80200u) { *next_hop = dst;         *port = 1; return 1; }
    if ((dst & 0xFFFFFF00u) == 0xC0A80100u) { *next_hop = dst;         *port = 2; return 1; }
    if ((dst >> 28) == 0xE)                 { *next_hop = dst;         *port = 2; return 1; }
    if ((dst >> 16) == 0xAC14u)             { *next_hop = dst;         *port = 3; return 1; }
    return 0;
}
// 192.168.2.1 and 192.168.2.33, the routes' gateways (both in set 1)
int net_hw_gateway(uint32_t ip) { return ip == 0xC0A80201u || ip == 0xC0A80221u; }
// routed on (#93): the routes out of a port above, and 172.16.0.0/12 into
// the tunnel
int net_hw_route_on(uint32_t dst) {
    uint32_t nh;
    uint8_t  port;
    int      calls = net_route_calls;
    int      r = net_hw_route(dst, &nh, &port) || (dst & 0xFFF00000u) == 0xAC100000u;
    net_route_calls = calls;  // not counted: the miss checks count net_hw_route's
    return r;
}

// port 1: 192.168.2.98/24, port 2: 192.168.1.98/24, ports 3 and 4: none;
// WireGuard on port 1
static net_config_t    cfg = {{{{192, 168, 2, 98}, {255, 255, 255, 0}},
                               {{192, 168, 1, 98}, {255, 255, 255, 0}}},
                              {0xCC, 0xBA, 0xCA, 0xCA, 0x00, 0x01}, 1, 51820};
static net_arp_cache_t cache;
static eth_raw_packet_t rx, tx;

static const uint8_t BCAST[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

// an ARP (oper 1 request, 2 reply) from sha/spa for tpa, in on port
static void arp(int oper, const uint8_t sha[6], uint32_t spa, uint32_t tpa, uint8_t port) {
    uint8_t *f = rx.payload;
    memset(&rx, 0, sizeof(rx));
    memcpy(f, oper == 1 ? BCAST : cfg.mac, 6);
    memcpy(f + 6, sha, 6);
    f[12] = 0x08; f[13] = 0x06;
    const uint8_t h[8] = {0, 1, 8, 0, 6, 4, 0, (uint8_t)oper};
    memcpy(f + 14, h, 8);
    memcpy(f + 22, sha, 6);
    for (int k = 0; k < 4; k++) f[28 + k] = (uint8_t)(spa >> (24 - 8 * k));
    for (int k = 0; k < 4; k++) f[38 + k] = (uint8_t)(tpa >> (24 - 8 * k));
    rx.len = 60;
    rx.src = port;
}

// an IPv4 frame to dst, in on port, its header checksum right
static void ipv4(uint32_t dst, uint8_t port) {
    uint8_t *f = rx.payload;
    memset(&rx, 0, sizeof(rx));
    f[12] = 0x08; f[13] = 0x00; f[14] = 0x45; f[17] = 50; f[22] = 64;  // length, TTL
    for (int k = 0; k < 4; k++) f[30 + k] = (uint8_t)(dst >> (24 - 8 * k));
    uint16_t c = net_calculate_checksum(f + 14, 20);
    f[24] = (uint8_t)(c >> 8); f[25] = (uint8_t)c;
    rx.len = 64;
    rx.src = port;
}

static uint32_t word_at(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

// port's MAC: cfg.mac, its last byte + (port - 1)
static void mac_of(uint8_t port, uint8_t m[6]) {
    memcpy(m, cfg.mac, 6);
    m[5] = (uint8_t)(m[5] + port - 1);
}

// tx is an ARP request for ip out of port, from that port's MAC and address
static int is_request(uint32_t ip, uint8_t port) {
    const uint8_t *f = tx.payload;
    uint8_t m[6];
    mac_of(port, m);
    return tx.dst == port && tx.bypass_all && tx.len == 60 && memcmp(f, BCAST, 6) == 0 &&
           memcmp(f + 6, m, 6) == 0 && f[12] == 0x08 && f[13] == 0x06 && f[21] == 1 &&
           memcmp(f + 22, m, 6) == 0 && word_at(f + 28) == net_port_ip(&cfg, port) &&
           word_at(f + 38) == ip;
}

// an ICMP echo request to dst from 192.168.1.5 (its MAC A), in on port
static void echo(uint32_t dst, uint8_t port, const uint8_t mac[6]) {
    uint8_t *f = rx.payload;
    memset(&rx, 0, sizeof(rx));
    memcpy(f, cfg.mac, 6);
    memcpy(f + 6, mac, 6);
    f[12] = 0x08; f[13] = 0x00;
    uint8_t *ip = f + 14;
    ip[0] = 0x45; ip[3] = 28 + 8; ip[8] = 64; ip[9] = 1;
    for (int k = 0; k < 4; k++) ip[12 + k] = (uint8_t)(0xC0A80105u >> (24 - 8 * k));
    for (int k = 0; k < 4; k++) ip[16 + k] = (uint8_t)(dst >> (24 - 8 * k));
    uint16_t c = net_calculate_checksum(ip, 20);
    ip[10] = (uint8_t)(c >> 8); ip[11] = (uint8_t)c;
    uint8_t *icmp = ip + 20;
    icmp[0] = 8; icmp[4] = 0x12; icmp[6] = 0x34;
    for (int k = 8; k < 16; k++) icmp[k] = (uint8_t)k;
    c = net_calculate_checksum(icmp, 16);
    icmp[2] = (uint8_t)(c >> 8); icmp[3] = (uint8_t)c;
    rx.len = 14 + 36 < 60 ? 60 : 14 + 36;
    rx.src = port;
}

// a routed IPv4 datagram with TTL ttl from 192.168.1.5 (its MAC src) to
// dst, in on port to that port's MAC: IHL ihl, protocol proto, data_len
// bytes after the header (pattern; for ICMP the first is its type)
static uint32_t TE_SRC = 0xC0A80105u;
static void ttl_pkt(uint32_t dst, uint8_t port, uint8_t ttl, uint8_t ihl, uint8_t proto,
                    uint32_t data_len, const uint8_t src[6]) {
    uint8_t *f = rx.payload;
    memset(&rx, 0, sizeof(rx));
    mac_of(port, f);
    memcpy(f + 6, src, 6);
    f[12] = 0x08; f[13] = 0x00;
    uint8_t *ip = f + 14;
    uint32_t hl = 4u * ihl, len = hl + data_len;
    ip[0] = (uint8_t)(0x40 | ihl);
    ip[2] = (uint8_t)(len >> 8); ip[3] = (uint8_t)len;
    ip[4] = 0x12; ip[5] = 0x34; ip[6] = 0x40;  // id, DF
    ip[8] = ttl; ip[9] = proto;
    for (int k = 0; k < 4; k++) ip[12 + k] = (uint8_t)(TE_SRC >> (24 - 8 * k));
    for (int k = 0; k < 4; k++) ip[16 + k] = (uint8_t)(dst >> (24 - 8 * k));
    for (uint32_t k = 20; k < hl; k++) ip[k] = 1;  // options: NOP
    for (uint32_t k = 0; k < data_len; k++) ip[hl + k] = (uint8_t)(0xA0 + k);
    uint16_t c = net_calculate_checksum(ip, hl);
    ip[10] = (uint8_t)(c >> 8); ip[11] = (uint8_t)c;
    rx.len = 14 + len < 60 ? 60 : 14 + len;
    rx.src = port;
}

// tx: the Time Exceeded for rx, as RFC 792 has it: to the sender's MAC from
// port's, from port's address my to the sender, TTL 64; type 11 code 0,
// quoting rx's IPv4 header and up to 8 bytes after it; out of port
static int is_time_exceeded(uint8_t port, uint32_t my) {
    const uint8_t *f = tx.payload, *r = rx.payload + 14, *ip = f + 14, *icmp = ip + 20;
    uint32_t hl = 4u * (r[0] & 15), rlen = ((uint32_t)r[2] << 8) | r[3];
    uint32_t q  = rlen < hl + 8 ? rlen : hl + 8, len = 28 + q;
    uint8_t  m[6];
    mac_of(port, m);
    return tx.dst == port && tx.bypass_all && tx.len == (14 + len < 60 ? 60 : 14 + len) &&
           memcmp(f, rx.payload + 6, 6) == 0 && memcmp(f + 6, m, 6) == 0 && f[12] == 0x08 &&
           f[13] == 0x00 && ip[0] == 0x45 && (((uint32_t)ip[2] << 8) | ip[3]) == len && ip[8] == 64 &&
           ip[9] == 1 && word_at(ip + 12) == my && word_at(ip + 16) == TE_SRC &&
           net_calculate_checksum(ip, 20) == 0 && icmp[0] == 11 && icmp[1] == 0 &&
           word_at(icmp + 4) == 0 && net_calculate_checksum(icmp, 8 + q) == 0 &&
           memcmp(icmp + 8, r, q) == 0;
}

// the entry that holds ip (a way of its set, #94), valid or pending; -1: none
static int ent(uint32_t ip) { return net_nbr_find(&cache, ip); }

// ip valid at mac in a way of its set, here and in the data plane
static int learnt(uint32_t ip, const uint8_t mac[6]) {
    int e = ent(ip);
    return e >= 0 && hw[e].valid == NET_NBR_VALID && hw[e].ip == ip &&
           memcmp(hw[e].mac, mac, 6) == 0 && cache.e[e].valid == NET_NBR_VALID;
}

// a way of ip's set pending for ip, here and in the data plane
static int pending(uint32_t ip) {
    int e = ent(ip);
    return e >= 0 && hw[e].valid == NET_NBR_PENDING && hw[e].ip == ip &&
           cache.e[e].valid == NET_NBR_PENDING;
}

// entry e of the table: set e / 2, way e % 2
#define E(set, way) ((set) * NET_NBR_WAYS + (way))

// ---- auto-place (#118): helpers ----
// every valid pair in order: each entry checked at its own index
static int rt_table_in_order(const net_prefix_t *t, uint64_t v) {
    net_place_t p;
    for (int i = 0; i < 64; i++) {
        if (((v >> i) & 1) && net_route_place(t, v, 64, i, t[i].ip, t[i].mask, &p) != NET_RT_OK) return 0;
    }
    return 1;
}

// auto-place ip/mask into t/v: the entry, or -1 (refused: then lo .. hi all taken)
static int rt_auto(net_prefix_t *t, uint64_t *v, uint32_t ip, uint32_t mask) {
    net_place_t p;
    int         o = net_route_auto(t, *v, 64, ip, mask, &p);
    if (o != NET_RT_OK) return -1 - o;
    if ((*v >> p.at) & 1) return -100;  // never a taken entry
    t[p.at].ip   = ip;
    t[p.at].mask = mask;
    *v |= 1ull << p.at;
    return p.at;
}

static uint32_t lcg_state;
static uint32_t lcg(void) {  // the same sequence on every libc
    lcg_state = lcg_state * 1664525u + 1013904223u;
    return lcg_state >> 8;
}
static uint32_t pmask(int len) { return len ? 0xFFFFFFFFu << (32 - len) : 0; }

// fill: n routes of r[] in a random order (seed), auto-placed; in order
// after each, no entry moved (*moved), every refusal FULL with no free
// entry in order (*bad); the routes placed
static int rt_fill(const net_prefix_t *r, int n, uint32_t seed, int *moved, int *bad) {
    net_prefix_t t[64], ord[64];
    uint64_t     v = 0;
    int          placed = 0;
    memset(t, 0, sizeof(t));
    memcpy(ord, r, (size_t)n * sizeof(*r));
    lcg_state = seed;
    for (int i = n - 1; i > 0; i--) {
        int          j = (int)(lcg() % (uint32_t)(i + 1));
        net_prefix_t x = ord[i];
        ord[i]         = ord[j];
        ord[j]         = x;
    }
    *moved = *bad = 0;
    for (int i = 0; i < n; i++) {
        net_prefix_t before[64];
        uint64_t     vb = v;
        net_place_t  p;
        memcpy(before, t, sizeof(t));
        int e = rt_auto(t, &v, ord[i].ip, ord[i].mask);
        if (e >= 0) {
            placed++;
        } else if (e != -1 - NET_RT_FULL) {
            (*bad)++;
        } else {  // refused: no free entry is in order (each tried as a typed index)
            for (int k = 0; k < 64; k++) {
                if (!((v >> k) & 1) && net_route_place(t, v, 64, k, ord[i].ip, ord[i].mask, &p) == NET_RT_OK)
                    (*bad)++;
            }
        }
        for (int k = 0; k < 64; k++) {  // the entries there before: as they were
            if (((vb >> k) & 1) &&
                (!((v >> k) & 1) || t[k].ip != before[k].ip || t[k].mask != before[k].mask))
                (*moved)++;
        }
        if (!rt_table_in_order(t, v)) (*bad)++;
    }
    return placed;
}

int main(void) {
    const uint8_t A[6] = {0x02, 0, 0, 0, 0, 0x0A}, A2[6] = {0x02, 0, 0, 0, 0, 0xA2};
    const uint8_t B[6] = {0x02, 0, 0, 0, 0, 0x0B}, G[6] = {0x02, 0, 0, 0, 0, 0x01};
    const uint8_t C3[6] = {0x02, 0, 0, 0, 0, 0x25}, D[6] = {0x02, 0, 0, 0, 0, 0x21};
    // .5, .69 and .37 of 192.168.1.0/24: all three in set 5 (.5 and .69 share
    // bits 5:0 too, the direct-mapped table's collision)
    const uint32_t IP_A = 0xC0A80105u, IP_B = 0xC0A80145u, IP_C = 0xC0A80125u;
    // US: port 2's address (192.168.1.98), US1 port 1's (192.168.2.98); GW:
    // set 1, as GW2 (192.168.2.33, the other route's gateway)
    const uint32_t US = 0xC0A80162u, US1 = 0xC0A80262u, GW = 0xC0A80201u, GW2 = 0xC0A80221u;
    uint8_t m1[6], m2[6];
    mac_of(1, m1);
    mac_of(2, m2);
    uint32_t t = 1000;

    // ---- learning ----
    arp(1, A, IP_A, US, 2);
    check("a request for port 2's address: answered out of port 2, from its MAC and address",
          net_process_arp(&cfg, &cache, &rx, &tx, t) == 1 && tx.dst == 2 &&
          memcmp(tx.payload, A, 6) == 0 && memcmp(tx.payload + 6, m2, 6) == 0 &&
          memcmp(tx.payload + 22, m2, 6) == 0 && word_at(tx.payload + 28) == US &&
          memcmp(tx.payload + 32, A, 6) == 0 && word_at(tx.payload + 38) == IP_A);
    check("... and its sender learnt (set 5, way 0: free; port 2)",
          learnt(IP_A, A) && ent(IP_A) == E(5, 0) && cache.e[E(5, 0)].port == 2 && hw_writes == 1);
    arp(1, A, IP_A, US, 2);
    net_process_arp(&cfg, &cache, &rx, &tx, t + 500);
    check("the same again: no write, its time refreshed",
          hw_writes == 1 && cache.e[E(5, 0)].seen == t + 500);
    arp(2, A2, IP_A, 0xC0A80163u, 2);
    check("a reply to another host from a neighbor we hold: not answered",
          net_process_arp(&cfg, &cache, &rx, &tx, t) == 0);
    check("... but its new MAC taken, in its way", learnt(IP_A, A2) && ent(IP_A) == E(5, 0) &&
          hw_writes == 2);
    arp(1, B, IP_B, 0xC0A80163u, 2);
    net_process_arp(&cfg, &cache, &rx, &tx, t);
    check("a request to another host, an unknown sender: not learnt", ent(IP_B) < 0 && hw_writes == 2);
    arp(2, B, IP_B, US, 2);
    check("a reply to us from .69 that we did not ask for: learnt in set 5's free way (#94)",
          net_process_arp(&cfg, &cache, &rx, &tx, t + 600) == 0 && learnt(IP_B, B) &&
          ent(IP_B) == E(5, 1) && learnt(IP_A, A2) && hw_writes == 3);
    arp(2, C3, IP_C, US, 2);
    check("a reply to us from .37 that we did not ask for: set 5's neighbors in use stay",
          net_process_arp(&cfg, &cache, &rx, &tx, t + 700) == 0 && ent(IP_C) < 0 &&
          learnt(IP_A, A2) && learnt(IP_B, B) && hw_writes == 3);
    uint32_t held = cache.held;
    ipv4(IP_C, 1);
    check("a frame to .37: a request; both ways in use: not pending, counted as held (#98)",
          net_nbr_miss(&cfg, &cache, &rx, &tx, t + 700) == 2 && is_request(IP_C, 2) &&
          hw_writes == 3 && ent(IP_C) < 0 && cache.held == held + 1);
    arp(2, C3, IP_C, US, 2);
    check("its reply: learnt in the older way (.5, heard from before .69)",
          net_process_arp(&cfg, &cache, &rx, &tx, t + 710) == 0 && learnt(IP_C, C3) &&
          ent(IP_C) == E(5, 0) && learnt(IP_B, B) && ent(IP_A) < 0 && hw_writes == 4);
    arp(1, A, 0, US, 2);
    net_process_arp(&cfg, &cache, &rx, &tx, t);
    check("a probe (sender 0.0.0.0): not learnt", hw_writes == 4 && ent(0) < 0);
    arp(1, BCAST, 0xC0A80107u, US, 2);
    net_process_arp(&cfg, &cache, &rx, &tx, t);
    check("a broadcast sender MAC: not learnt", hw_writes == 4 && ent(0xC0A80107u) < 0);
    arp(1, A, US, US, 2);
    net_process_arp(&cfg, &cache, &rx, &tx, t);
    check("a sender with our address: not learnt", hw_writes == 4 && ent(US) < 0);
    arp(1, A, 0xC0A80108u, US, 0);
    net_process_arp(&cfg, &cache, &rx, &tx, t);
    check("from the CPU port: not learnt", hw_writes == 4 && ent(0xC0A80108u) < 0);
    arp(1, A, 0xC0A80109u, US, 2);
    rx.len = 41;
    check("a frame too short for ARP: ignored",
          net_process_arp(&cfg, &cache, &rx, &tx, t) == 0 && ent(0xC0A80109u) < 0);
    arp(1, A, 0xC0A8010Bu, US1, 1);
    net_process_arp(&cfg, &cache, &rx, &tx, t);
    check("a sender whose route leads out of another port: not learnt", ent(0xC0A8010Bu) < 0);
    arp(1, A, 0x0808080Cu, US, 2);
    net_process_arp(&cfg, &cache, &rx, &tx, t);
    check("a sender with no route of ours (8.8.8.12): not learnt", ent(0x0808080Cu) < 0);
    arp(1, A, 0x0A00000Du, US1, 1);
    net_process_arp(&cfg, &cache, &rx, &tx, t);
    check("a sender behind a gateway (10.0.0.13): not learnt", ent(0x0A00000Du) < 0 && hw_writes == 4);
    arp(1, A, 0xC0A80111u, US1, 2);
    check("a request in on port 2 for port 1's address: not answered, not learnt",
          net_process_arp(&cfg, &cache, &rx, &tx, t) == 0 && ent(0xC0A80111u) < 0);
    arp(1, A, 0xAC140012u, 0xAC140001u, 3);
    check("on a port without an address (3): no answer, nothing learnt",
          net_process_arp(&cfg, &cache, &rx, &tx, t) == 0 && ent(0xAC140012u) < 0 && hw_writes == 4);
    hw_busy = 1;
    arp(1, A, 0xC0A8010Au, US, 2);
    net_process_arp(&cfg, &cache, &rx, &tx, t);
    check("the DPE does not drain: not learnt (asked again next time)", ent(0xC0A8010Au) < 0);
    hw_busy = 0;

    // ---- misses ----
    // a bad IPv4 header checksum (#106), or a header the frame cuts short:
    // dropped, no request, nothing pending
    ipv4(0x0A000005u, 2);
    rx.payload[25] ^= 1;
    memset(&tx, 0, sizeof(tx));
    check("to 10.0.0.5, a bad header checksum: dropped, no request",
          net_nbr_miss(&cfg, &cache, &rx, &tx, t) == 1 && tx.len == 0 && !pending(GW));
    ipv4(0x0A000005u, 2);
    rx.payload[14] = 0x4F;  // IHL 15: 60 bytes, the frame holds 50 of them
    check("... a header longer than the frame: dropped, no request",
          net_nbr_miss(&cfg, &cache, &rx, &tx, t) == 1 && tx.len == 0 && !pending(GW));
    ipv4(0x0A000005u, 2);
    rx.payload[17] = 19;  // a total length under the header's 20 (checksum made right)
    rx.payload[24] = rx.payload[25] = 0;
    {
        uint16_t c = net_calculate_checksum(rx.payload + 14, 20);
        rx.payload[24] = (uint8_t)(c >> 8); rx.payload[25] = (uint8_t)c;
    }
    check("... a total length under its header: dropped, no request",
          net_nbr_miss(&cfg, &cache, &rx, &tx, t) == 1 && tx.len == 0 && !pending(GW));
    ttl_pkt(0x0A000005u, 2, 64, 9, 17, 20, A);  // IHL 9, its checksum right
    check("... IHL 9 (options the data plane does not check): dropped, no request",
          net_nbr_miss(&cfg, &cache, &rx, &tx, t) == 1 && tx.len == 0 && !pending(GW));
    ipv4(0x0A000005u, 2);
    check("to 10.0.0.5 (via 192.168.2.1, port 1), no MAC: an ARP request for the gateway",
          net_nbr_miss(&cfg, &cache, &rx, &tx, t) == 2 && is_request(GW, 1));
    check("... a way of its set (1) pending: the data plane drops the next frames", pending(GW));
    ipv4(0x0A000006u, 2);
    check("... another on its way meanwhile: dropped, no request",
          net_nbr_miss(&cfg, &cache, &rx, &tx, t + 999) == 1);
    check("... and a second later (pending)", net_nbr_miss(&cfg, &cache, &rx, &tx, t + 1000) == 1);
    arp(2, G, GW, US1, 1);
    net_process_arp(&cfg, &cache, &rx, &tx, t + 1100);
    check("the gateway answers: learnt in that way (set 1, way 0; port 1)",
          learnt(GW, G) && ent(GW) == E(1, 0) && cache.e[E(1, 0)].port == 1);
    ipv4(0x0A000007u, 2);
    check("a frame that was on its way meanwhile: dropped, no request",
          net_nbr_miss(&cfg, &cache, &rx, &tx, t + 1200) == 1);
    ipv4(IP_B, 1);
    int eb = ent(IP_B);
    hw[eb].valid = 0;  // as if the frame came before .69's entry was valid
    check("to .69, its entry valid here: no request", net_nbr_miss(&cfg, &cache, &rx, &tx, t) == 1);
    hw[eb].valid = 1;
    ipv4(IP_A, 1);
    held = cache.held;
    check("to .5 (set 5 holds .37 and .69): a request for .5 out of port 2",
          net_nbr_miss(&cfg, &cache, &rx, &tx, t + 1300) == 2 && is_request(IP_A, 2) &&
          learnt(IP_B, B) && learnt(IP_C, C3));
    check("... counted as held (#98): neighbors in use keep both ways, not pending",
          cache.held == held + 1 && ent(IP_A) < 0);
    check("... the next one to .5 (no request within the second): counted again",
          net_nbr_miss(&cfg, &cache, &rx, &tx, t + 1400) == 1 && cache.held == held + 2);
    ipv4(0xC0A80185u, 1);  // 192.168.1.133: set 5 too
    memset(&tx, 0, sizeof(tx));
    check("... to .133, another next hop asked through the same way: not within the second",
          net_nbr_miss(&cfg, &cache, &rx, &tx, t + 1350) == 1 && tx.len == 0 &&
          cache.held == held + 3);
    check("... a second after .5's request: asked",
          net_nbr_miss(&cfg, &cache, &rx, &tx, t + 2300) == 2 && is_request(0xC0A80185u, 2) &&
          cache.held == held + 4);
    ipv4(US1, 1);
    int rc = net_route_calls;
    check("to us: not a miss (no route read)", net_nbr_miss(&cfg, &cache, &rx, &tx, t) == 0 &&
          net_route_calls == rc);
    ipv4(0xAC100001u, 1);
    check("routed to the CPU or encrypted: not a miss", net_nbr_miss(&cfg, &cache, &rx, &tx, t) == 0);
    ipv4(US1, 2);
    rc = net_route_calls;
    check("to port 1's address, in on port 2: not a miss either", net_nbr_miss(&cfg, &cache, &rx, &tx, t) == 0 &&
          net_route_calls == rc);
    ipv4(0xC0A80233u, 2);
    rx.payload[0] = 0xFF;  // to the Ethernet broadcast address
    check("an Ethernet group destination: dropped, no request, no route read",
          net_nbr_miss(&cfg, &cache, &rx, &tx, t) == 1 && net_route_calls == rc);
    ipv4(0xE00000FBu, 2);  // 224.0.0.251 (mDNS)
    check("an IPv4 multicast destination: dropped, no route read",
          net_nbr_miss(&cfg, &cache, &rx, &tx, t) == 1 && net_route_calls == rc);
    ipv4(0xC0A802FFu, 2);  // port 1's subnet's broadcast, from port 2
    check("another port's subnet broadcast: dropped, no request",
          net_nbr_miss(&cfg, &cache, &rx, &tx, t) == 1 && net_route_calls == rc);
    {
        uint32_t nl = cache.no_link;  // (after the gateway is learnt, t + 1100)
        held = cache.held;
        ipv4(0xAC140006u, 1);  // routed out of port 3, which has no address; set 6: free
        check("out of a port without an address: dropped, no request, pending, counted",
              net_nbr_miss(&cfg, &cache, &rx, &tx, t + 1200) == 1 && pending(0xAC140006u) &&
              cache.no_link == nl + 1 && cache.held == held);
        check("... the pending entry has the route's port (show neighbors)",
              cache.e[ent(0xAC140006u)].port == 3);
        check("... the next frame to it: dropped in the data plane, not here",
              net_nbr_miss(&cfg, &cache, &rx, &tx, t + 1200) == 1 && cache.no_link == nl + 1);
        arp(1, D, GW2, US1, 1);  // set 1's other way: the other gateway, in use
        net_process_arp(&cfg, &cache, &rx, &tx, t + 1200);
        ipv4(0xAC140001u, 1);  // set 1: both ways in use
        check("... another one whose set is in use, both ways: dropped, counted, not pending (#94)",
              learnt(GW2, D) && ent(GW2) == E(1, 1) &&
              net_nbr_miss(&cfg, &cache, &rx, &tx, t + 1200) == 1 && learnt(GW, G) &&
              ent(0xAC140001u) < 0 && cache.no_link == nl + 2);
        check("... counted in no_link only, not in held (#98)", cache.held == held);
    }
    arp(1, A, IP_A, US, 2);
    check("ARP: not a miss", net_nbr_miss(&cfg, &cache, &rx, &tx, t) == 0);
    // .37 and the other gateway forgotten (the CLI's neighbor clear): the
    // ages below have the gateway and .69 alone
    check("neighbor clear: .37 and 192.168.2.33 forgotten, here and in the data plane",
          net_nbr_clear(&cache, ent(IP_C)) == 0 && net_nbr_clear(&cache, ent(GW2)) == 0 &&
          ent(IP_C) < 0 && ent(GW2) < 0 && hw[E(5, 0)].valid == NET_NBR_INVALID &&
          hw[E(1, 1)].valid == NET_NBR_INVALID && learnt(GW, G) && learnt(IP_B, B));

    // ---- ICMP: to any of our addresses, from it, out of the port it came in on ----
    echo(US1, 2, A);
    check("an echo to port 1's address, in on port 2: answered from it, out of port 2",
          net_process_icmp(&cfg, &rx, &tx) == 1 && tx.dst == 2 && memcmp(tx.payload, A, 6) == 0 &&
          memcmp(tx.payload + 6, m2, 6) == 0 && word_at(tx.payload + 26) == US1 &&
          word_at(tx.payload + 30) == 0xC0A80105u && tx.payload[34] == 0 &&
          net_calculate_checksum(tx.payload + 14, 20) == 0 &&
          net_calculate_checksum(tx.payload + 34, 16) == 0);
    echo(0xC0A80163u, 2, A);
    check("an echo to another address: not answered", net_process_icmp(&cfg, &rx, &tx) == 0);
    echo(US, 0, A);
    check("an echo from the CPU port: not answered", net_process_icmp(&cfg, &rx, &tx) == 0);
    echo(US1, 2, A);
    check("... a plain one: not one for the tunnel", net_tunnel_echo(&cfg, &rx, &tx) == 0);

    // ---- ICMP through the tunnel (#97): decrypted, tid its peer; the reply pinned to it ----
    echo(US1, 1, A);
    rx.tid = 5;
    rx.bypass_stage = 1;
    check("a decrypted echo (tid 5): never answered in the clear", net_process_icmp(&cfg, &rx, &tx) == 0);
    memset(&tx, 0, sizeof(tx));
    check("... answered into the tunnel: tid 5, not bypass_all, past the decryptor",
          net_tunnel_echo(&cfg, &rx, &tx) == 1 && tx.tid == 5 && !tx.bypass_all && tx.bypass_stage &&
          tx.len == 60 && tx.payload[12] == 0x08 && tx.payload[13] == 0x00 &&
          word_at(tx.payload + 26) == US1 && word_at(tx.payload + 30) == 0xC0A80105u &&
          tx.payload[34] == 0 && tx.payload[35] == 0 && net_calculate_checksum(tx.payload + 14, 20) == 0 &&
          net_calculate_checksum(tx.payload + 34, 16) == 0 &&
          memcmp(tx.payload + 38, rx.payload + 38, 12) == 0);
    check("... the next frame the CPU sends (a gratuitous ARP): tid 0 again",
          net_garp(&cfg, &tx, 1) == 1 && tx.tid == 0 && tx.bypass_all && !tx.bypass_stage);
    echo(US1, 1, A);
    rx.bypass_stage = 1;
    check("tid 0: not one", net_tunnel_echo(&cfg, &rx, &tx) == 0);
    rx.tid = 64;
    check("tid 64 (no cryptokey entry): not one", net_tunnel_echo(&cfg, &rx, &tx) == 0);
    rx.tid = 5;
    rx.bypass_stage = 0;
    check("encrypted (bypass_stage clear): not one", net_tunnel_echo(&cfg, &rx, &tx) == 0);
    rx.bypass_stage = 1;
    rx.bypass_all = 1;
    check("bypass_all: not one", net_tunnel_echo(&cfg, &rx, &tx) == 0);
    echo(0xC0A80163u, 1, A);
    rx.tid = 5;
    rx.bypass_stage = 1;
    check("decrypted, to another address: not answered", net_tunnel_echo(&cfg, &rx, &tx) == 0);
    echo(US1, 1, A);
    rx.tid = 5;
    rx.bypass_stage = 1;
    rx.payload[34] = 0;  // an echo reply
    check("decrypted, an echo reply: not answered", net_tunnel_echo(&cfg, &rx, &tx) == 0);
    echo(US1, 1, A);
    rx.tid = 5;
    rx.bypass_stage = 1;
    rx.payload[20] = 0x20;  // MF: a first fragment (its header checksum now wrong too)
    check("decrypted, a fragment: not answered", net_tunnel_echo(&cfg, &rx, &tx) == 0);

    // ---- ICMP Time Exceeded (#93): from the port's address, out of it ----
    {
        net_icmp_te_t te = {0};
        uint32_t T0 = 50000000u;
        const uint8_t MC[6] = {0x01, 0, 0x5E, 0, 0, 1};
        ttl_pkt(0x0A000005u, 2, 1, 5, 17, 20, A);  // UDP to 10.0.0.5 (out of port 1), TTL 1
        check("TTL 1, routed on: a Time Exceeded from port 2's address, out of port 2, quoting "
              "the header and 8 bytes",
              net_ttl_exceeded(&cfg, &te, &rx, &tx, T0) == 2 && is_time_exceeded(2, US) &&
              tx.len == 70 && te.sent == 1);
        ttl_pkt(0x0A000005u, 1, 0, 5, 17, 20, A);
        check("TTL 0, in on port 1: answered from port 1's address",
              net_ttl_exceeded(&cfg, &te, &rx, &tx, T0) == 2 && is_time_exceeded(1, US1));
        ttl_pkt(0xAC100001u, 2, 1, 5, 17, 20, A);
        check("TTL 1 into the tunnel (172.16/12): answered",
              net_ttl_exceeded(&cfg, &te, &rx, &tx, T0) == 2 && is_time_exceeded(2, US));
        ttl_pkt(0x0A000005u, 2, 1, 6, 6, 30, A);  // TCP, IHL 6
        check("IHL 6 (an option): its 24-byte header and 8 bytes quoted",
              net_ttl_exceeded(&cfg, &te, &rx, &tx, T0) == 2 && is_time_exceeded(2, US) &&
              tx.len == 14 + 28 + 32);
        ttl_pkt(0x0A000005u, 2, 1, 5, 17, 4, A);
        check("a datagram of 24 bytes: all of it quoted",
              net_ttl_exceeded(&cfg, &te, &rx, &tx, T0) == 2 && is_time_exceeded(2, US) &&
              tx.len == 14 + 28 + 24);
        ttl_pkt(0x0A000005u, 2, 1, 5, 1, 16, A);
        rx.payload[34] = 8;  // an echo request
        check("an ICMP echo request: answered", net_ttl_exceeded(&cfg, &te, &rx, &tx, T0) == 2);
        rx.payload[20] = 0x20;  // MF, offset 0: a first fragment
        rx.payload[24] = rx.payload[25] = 0;
        {
            uint16_t c = net_calculate_checksum(rx.payload + 14, 20);
            rx.payload[24] = (uint8_t)(c >> 8); rx.payload[25] = (uint8_t)c;
        }
        check("a first fragment (MF): answered", net_ttl_exceeded(&cfg, &te, &rx, &tx, T0) == 2);
        check("... 7 sent so far", te.sent == 7 && te.limited == 0);
        memset(&tx, 0, sizeof(tx));
        // not one: 0, the caller goes on (a neighbor miss keeps its TTL)
        ttl_pkt(0x0A000005u, 2, 2, 5, 17, 20, A);
        check("TTL 2: not one", net_ttl_exceeded(&cfg, &te, &rx, &tx, T0) == 0);
        ttl_pkt(US1, 2, 1, 5, 17, 20, A);
        check("TTL 1 to one of our addresses: not one", net_ttl_exceeded(&cfg, &te, &rx, &tx, T0) == 0);
        ttl_pkt(0x08080808u, 2, 1, 5, 17, 20, A);
        check("TTL 1, no route (to the CPU): not one", net_ttl_exceeded(&cfg, &te, &rx, &tx, T0) == 0);
        ttl_pkt(0xE00000FBu, 2, 1, 5, 17, 20, A);
        check("TTL 1 to a multicast group: not one", net_ttl_exceeded(&cfg, &te, &rx, &tx, T0) == 0);
        ttl_pkt(0x0A000005u, 2, 1, 5, 17, 20, A);
        rx.payload[0] = 0xFF;
        check("TTL 1 to the Ethernet broadcast: not one", net_ttl_exceeded(&cfg, &te, &rx, &tx, T0) == 0);
        ttl_pkt(0x0A000005u, 2, 1, 5, 17, 20, A);
        rx.src = 0;
        check("from the CPU port: not one", net_ttl_exceeded(&cfg, &te, &rx, &tx, T0) == 0);
        ttl_pkt(0x0A000005u, 2, 1, 5, 17, 20, A);
        rx.payload[14] = 0x65;
        check("version 6: not one", net_ttl_exceeded(&cfg, &te, &rx, &tx, T0) == 0);
        ttl_pkt(0x0A000005u, 2, 1, 5, 17, 20, A);
        rx.payload[14] = 0x44;
        check("IHL 4: not one", net_ttl_exceeded(&cfg, &te, &rx, &tx, T0) == 0);
        check("... nothing in tx", tx.len == 0 && te.sent == 7);
        // expired, but not answered: 1, dropped
        ttl_pkt(0x0A000005u, 3, 1, 5, 17, 20, A);
        check("in on a port without an address: dropped, no answer",
              net_ttl_exceeded(&cfg, &te, &rx, &tx, T0) == 1);
        TE_SRC = 0;
        ttl_pkt(0x0A000005u, 2, 1, 5, 17, 20, A);
        check("from 0.0.0.0: dropped, no answer", net_ttl_exceeded(&cfg, &te, &rx, &tx, T0) == 1);
        TE_SRC = 0xE0000001u;
        ttl_pkt(0x0A000005u, 2, 1, 5, 17, 20, A);
        check("from a multicast address: dropped, no answer", net_ttl_exceeded(&cfg, &te, &rx, &tx, T0) == 1);
        TE_SRC = 0xC0A801FFu;
        ttl_pkt(0x0A000005u, 2, 1, 5, 17, 20, A);
        check("from a subnet's broadcast: dropped, no answer", net_ttl_exceeded(&cfg, &te, &rx, &tx, T0) == 1);
        TE_SRC = 0xC0A80105u;
        ttl_pkt(0x0A000005u, 2, 1, 5, 17, 20, MC);
        check("from a group MAC: dropped, no answer", net_ttl_exceeded(&cfg, &te, &rx, &tx, T0) == 1);
        ttl_pkt(0x0A000005u, 2, 1, 5, 17, 20, A);
        rx.payload[21] = 8;  // a fragment offset: a later fragment
        check("a later fragment: dropped, no answer", net_ttl_exceeded(&cfg, &te, &rx, &tx, T0) == 1);
        static const uint8_t errs[5] = {3, 4, 5, 11, 12};
        int quiet = 1;
        for (int k = 0; k < 5; k++) {
            ttl_pkt(0x0A000005u, 2, 1, 5, 1, 36, A);
            rx.payload[34] = errs[k];
            quiet &= net_ttl_exceeded(&cfg, &te, &rx, &tx, T0) == 1;
        }
        check("an ICMP error (types 3, 4, 5, 11, 12): dropped, no answer", quiet);
        ttl_pkt(0x0A000005u, 2, 1, 5, 17, 20, A);
        rx.payload[16] = 0x01;  // an IPv4 length beyond the frame
        check("an IPv4 length beyond the frame: dropped, no answer",
              net_ttl_exceeded(&cfg, &te, &rx, &tx, T0) == 1);
        ttl_pkt(0x0A000005u, 2, 1, 5, 17, 20, A);
        rx.payload[25] ^= 1;  // #106
        check("a bad header checksum: dropped, no answer",
              net_ttl_exceeded(&cfg, &te, &rx, &tx, T0) == 1);
        ttl_pkt(0x0A000005u, 2, 1, 7, 17, 20, A);
        rx.payload[36] ^= 0x10;  // an option byte: the checksum covers the options
        check("... in its options (IHL 7): dropped, no answer",
              net_ttl_exceeded(&cfg, &te, &rx, &tx, T0) == 1);
        ttl_pkt(0x0A000005u, 2, 1, 9, 17, 20, A);
        check("IHL 9 (options the data plane does not check): dropped, no answer",
              net_ttl_exceeded(&cfg, &te, &rx, &tx, T0) == 1);
        ttl_pkt(0x0A000005u, 2, 1, 6, 17, 20, A);
        rx.payload[17] = 22;  // shorter than its header
        check("an IPv4 length under its header's: dropped, no answer",
              net_ttl_exceeded(&cfg, &te, &rx, &tx, T0) == 1);
        check("... none sent, none counted over the budget", te.sent == 7 && te.limited == 0);
        // the budget: NET_ICMP_TE_BURST at once (3 left of it at T0), one more
        // every NET_ICMP_TE_MS
        int n = 0;
        for (int k = 0; k < 6; k++) {
            ttl_pkt(0x0A000005u, 2, 1, 5, 17, 20, A);
            n += net_ttl_exceeded(&cfg, &te, &rx, &tx, T0) == 2;
        }
        check("the budget: 10 at once, then none (counted)", n == 3 && te.sent == 10 && te.limited == 3);
        ttl_pkt(0x0A000005u, 2, 1, 5, 17, 20, A);
        check("... one more NET_ICMP_TE_MS later",
              net_ttl_exceeded(&cfg, &te, &rx, &tx, T0 + NET_ICMP_TE_MS - 1) == 1 &&
              net_ttl_exceeded(&cfg, &te, &rx, &tx, T0 + NET_ICMP_TE_MS) == 2 &&
              net_ttl_exceeded(&cfg, &te, &rx, &tx, T0 + NET_ICMP_TE_MS) == 1 && te.sent == 11);
        n = 0;
        for (int k = 0; k < 12; k++) n += net_ttl_exceeded(&cfg, &te, &rx, &tx, T0 + 100000u) == 2;
        check("... and 10 at once again after a while", n == (int)NET_ICMP_TE_BURST);
    }

    // ---- the ports ----
    check("our addresses: each port's", net_our_ip(&cfg, US) == 2 && net_our_ip(&cfg, US1) == 1 &&
          net_our_ip(&cfg, 0) == 0 && net_our_ip(&cfg, 0xC0A80163u) == 0);
    check("on link: a port's subnet, not its own or broadcast address, not another port's",
          net_on_link(&cfg, 2, IP_A) && !net_on_link(&cfg, 1, IP_A) && !net_on_link(&cfg, 2, 0xC0A80100u) &&
          !net_on_link(&cfg, 2, 0xC0A801FFu) && !net_on_link(&cfg, 3, 0xAC140005u) &&
          !net_on_link(&cfg, 0, IP_A));
    check("the WireGuard address: port 1's", net_wg_ip(&cfg) == US1);
    check("a gratuitous ARP out of port 1: for its own address, from its MAC",
          net_garp(&cfg, &tx, 1) == 1 && is_request(US1, 1));
    check("... none out of a port without an address", net_garp(&cfg, &tx, 3) == 0);
    {
        uint8_t m4[6];
        net_port_mac(&cfg, 4, m4);
        check("port 4's MAC: the last byte + 3", m4[5] == (uint8_t)(cfg.mac[5] + 3) &&
              memcmp(m4, cfg.mac, 5) == 0);
    }
    ipv4(0x0A000005u, 2);
    rx.len = 33;
    check("an IPv4 frame without its whole destination: not a miss",
          net_nbr_miss(&cfg, &cache, &rx, &tx, t) == 0);

    // ---- ages: the gateway heard from at g0, .69 a minute later ----
    uint32_t g0 = t + 1100, b0 = g0 + 60000;
    arp(2, B, IP_B, US, 2);
    net_process_arp(&cfg, &cache, &rx, &tx, b0);
    check("4 min less 1 ms: nothing", net_nbr_age(&cfg, &cache, &tx, g0 + NET_NBR_REFRESH_MS - 1) == 0);
    memset(&tx, 0, sizeof(tx));
    check("4 min, not heard from: asked again (unicast port)",
          net_nbr_age(&cfg, &cache, &tx, g0 + NET_NBR_REFRESH_MS) == 1 && is_request(GW, 1));
    check("... not again before NET_NBR_RETRY_MS",
          net_nbr_age(&cfg, &cache, &tx, g0 + NET_NBR_REFRESH_MS + NET_NBR_RETRY_MS - 1) == 0);
    check("... then again", net_nbr_age(&cfg, &cache, &tx, g0 + NET_NBR_REFRESH_MS + NET_NBR_RETRY_MS) == 1);
    arp(2, G, GW, US1, 1);
    net_process_arp(&cfg, &cache, &rx, &tx, g0 + NET_NBR_REFRESH_MS + 5);
    int w = hw_writes;
    check("its answer: the age starts over, no write",
          cache.e[ent(GW)].seen == g0 + NET_NBR_REFRESH_MS + 5 && hw_writes == w &&
          net_nbr_age(&cfg, &cache, &tx, g0 + NET_NBR_REFRESH_MS + 6) == 0);
    // .69 (set 5, way 1, heard at b0): 5 min, and the gateway (refreshed) stays
    hw_busy = 1;
    net_nbr_age(&cfg, &cache, &tx, b0 + NET_NBR_AGE_MS);
    check("5 min, the DPE does not drain: still valid", cache.e[eb].valid && hw[eb].valid);
    hw_busy = 0;
    net_nbr_age(&cfg, &cache, &tx, b0 + NET_NBR_AGE_MS);
    check("5 min: forgotten, in the data plane too", !cache.e[eb].valid && !hw[eb].valid && learnt(GW, G));

    // ---- the CLI ----
    int eg = ent(GW);
    check("neighbor clear (the gateway's entry)",
          net_nbr_clear(&cache, eg) == 0 && !cache.e[eg].valid && !hw[eg].valid);
    hw_busy = 1;
    arp(2, G, GW, US1, 1);
    net_process_arp(&cfg, &cache, &rx, &tx, t);
    hw_busy = 0;
    net_process_arp(&cfg, &cache, &rx, &tx, t);
    hw_busy = 1;
    check("... not cleared when the DPE does not drain",
          net_nbr_clear(&cache, ent(GW)) == -1 && learnt(GW, G));
    hw_busy = 0;

    // ---- collisions (#94: the way the firmware picks), budgets, pending
    // (#82 review), from T on ----
    uint32_t T = 10000000u;
    const uint8_t C[6] = {0x02, 0, 0, 0, 0, 0x0C}, E2[6] = {0x02, 0, 0, 0, 0, 0x0E};
    arp(2, G, GW, US1, 1);
    net_process_arp(&cfg, &cache, &rx, &tx, T);
    ipv4(0xC0A80241u, 2);  // 192.168.2.65: set 1, the gateway's
    held = cache.held;
    check("a frame to .2.65 (set 1 holds the gateway): a request, the free way pending",
          net_nbr_miss(&cfg, &cache, &rx, &tx, T) == 2 && is_request(0xC0A80241u, 1) &&
          pending(0xC0A80241u) && ent(0xC0A80241u) == E(1, 1) && learnt(GW, G));
    arp(2, C, 0xC0A80241u, US1, 1);
    net_process_arp(&cfg, &cache, &rx, &tx, T + 5);
    check("... its reply: both in set 1, the gateway kept", learnt(0xC0A80241u, C) && learnt(GW, G));
    ipv4(0x0B000001u, 2);  // 11.0.0.1: via 192.168.2.33, the other gateway (set 1)
    check("a frame via the other gateway (set 1 in use): a request, held, not pending",
          net_nbr_miss(&cfg, &cache, &rx, &tx, T + 1010) == 2 && is_request(GW2, 1) &&
          ent(GW2) < 0 && cache.held == held + 1);
    arp(2, D, GW2, US1, 1);
    net_process_arp(&cfg, &cache, &rx, &tx, T + 1020);
    check("... its reply: in the way that is no route's gateway (.2.65, the newer)",
          learnt(GW2, D) && ent(GW2) == E(1, 1) && learnt(GW, G) && ent(0xC0A80241u) < 0);
    ipv4(0xC0A80261u, 2);  // 192.168.2.97: set 1, now both gateways
    memset(&tx, 0, sizeof(tx));
    held = cache.held;
    int r97 = net_nbr_miss(&cfg, &cache, &rx, &tx, T + 1030);
    int r97b = net_nbr_miss(&cfg, &cache, &rx, &tx, T + 3030);
    check("a host of set 1, both ways route gateways in use: no request (its answer could not "
          "take a way), held",
          r97 == 1 && r97b == 1 && tx.len == 0 && cache.held == held + 2);
    arp(2, E2, 0xC0A80261u, US1, 1);
    net_process_arp(&cfg, &cache, &rx, &tx, T + 3040);
    check("... its unasked answer: not learnt, the gateways kept",
          ent(0xC0A80261u) < 0 && learnt(GW, G) && learnt(GW2, D));
    arp(1, C, 0xC0A80141u, US, 2);  // 192.168.1.65: set 1 too
    net_process_arp(&cfg, &cache, &rx, &tx, T + NET_NBR_REFRESH_MS);
    check("a request to us once the gateway is stale: learnt in its way (the other one fresh)",
          learnt(0xC0A80141u, C) && ent(0xC0A80141u) == E(1, 0) && learnt(GW2, D));

    T += 2 * NET_NBR_AGE_MS;  // all stale; the buckets full
    for (uint32_t k = 0; k < NET_NBR_WR_BURST + 1; k++) {
        uint8_t m[6] = {0x02, 0, 0, 0, 1, (uint8_t)k};
        arp(1, m, 0xC0A80114u + k, US, 2);  // .20 to .28: sets 20 to 28
        net_process_arp(&cfg, &cache, &rx, &tx, T);
    }
    check("9 new neighbors at once: 8 written (the write budget), the 9th not",
          ent(0xC0A80114u) == E(20, 0) && ent(0xC0A8011Bu) == E(27, 0) && ent(0xC0A8011Cu) < 0);
    // the other ways of sets 20 to 27: .52 to .59, a second later
    int full = 1;
    for (uint32_t k = 0; k < NET_NBR_WR_BURST; k++) {
        uint8_t m[6] = {0x02, 0, 0, 0, 2, (uint8_t)k};
        arp(1, m, 0xC0A80134u + k, US, 2);
        net_process_arp(&cfg, &cache, &rx, &tx, T + 2000);
        full = full && ent(0xC0A80134u + k) == E(20 + (int)k, 1);
    }
    check("... and 8 more in the other ways of their sets", full);
    T += 4000;  // the budgets full again
    // the request budget spent on next hops whose sets hold neighbors in use,
    // both ways (192.168.2.20 to .27: sets 20 to 27, no pending), then one
    // more: no request, but pending all the same (the write budget is left)
    {
        int a = 0;
        held = cache.held;
        for (uint32_t k = 0; k < NET_ARP_TX_BURST; k++) {
            ipv4(0xC0A80214u + k, 1);
            a += net_nbr_miss(&cfg, &cache, &rx, &tx, T) == 2;
        }
        ipv4(0xC0A80132u, 2);  // 192.168.1.50: set 18, free
        check("past the request budget: no request, the entry pending",
              a == (int)NET_ARP_TX_BURST && cache.held == held + NET_ARP_TX_BURST &&
              net_nbr_miss(&cfg, &cache, &rx, &tx, T) == 1 && pending(0xC0A80132u) &&
              cache.e[E(20, 0)].valid == NET_NBR_VALID && cache.e[E(20, 1)].valid == NET_NBR_VALID);
    }
    T += 2000;
    int asked = 0;
    for (uint32_t k = 0; k < NET_ARP_TX_BURST + 1; k++) {
        ipv4(0xC0A80128u + k, 1);  // .40 to .48: sets 8 to 16
        asked += net_nbr_miss(&cfg, &cache, &rx, &tx, T) == 2;
    }
    int e40 = ent(0xC0A80128u), e47 = ent(0xC0A8012Fu);
    check("9 next hops at once: 8 requests (the request budget), all pending",
          asked == (int)NET_ARP_TX_BURST && pending(0xC0A80128u) && pending(0xC0A8012Fu) &&
          ent(0xC0A80130u) < 0);
    ipv4(0xC0A80128u, 1);
    check("... a frame to a pending one later: dropped, no request",
          net_nbr_miss(&cfg, &cache, &rx, &tx, T + 1500) == 1);
    net_nbr_age(&cfg, &cache, &tx, T + NET_NBR_PEND_MS - 1);
    check("... pending for less than 3 s: kept", pending(0xC0A80128u));
    while (net_nbr_age(&cfg, &cache, &tx, T + NET_NBR_PEND_MS)) {}
    check("... no answer in 3 s: cleared, here and in the data plane",
          e40 >= 0 && e47 >= 0 && cache.e[e40].valid == NET_NBR_INVALID &&
          hw[e40].valid == NET_NBR_INVALID && cache.e[e47].valid == NET_NBR_INVALID);
    T += 10000;
    ipv4(0xC0A801FFu, 1);
    check("to our subnet's broadcast: dropped, no request",
          net_nbr_miss(&cfg, &cache, &rx, &tx, T) == 1 && ent(0xC0A801FFu) < 0);
    ipv4(0xE0000005u, 1);
    check("to a multicast next hop: dropped, no request", net_nbr_miss(&cfg, &cache, &rx, &tx, T) == 1);

    // the stale neighbors of set 20 (.20 heard at T - 16 s, .52 at T - 14 s):
    // asked one per call, each in turn
    uint32_t ts = T - 12000 + NET_NBR_REFRESH_MS;
    memset(&tx, 0, sizeof(tx));
    int a1 = net_nbr_age(&cfg, &cache, &tx, ts) == 1 && is_request(0xC0A80114u, 2);
    int a2 = net_nbr_age(&cfg, &cache, &tx, ts) == 1 && is_request(0xC0A80134u, 2);
    check("aging: the stale neighbors asked one per call, each in turn", a1 && a2);

    // ---- config network moves port 2 to 192.168.5.0/24: its neighbors go ----
    {
        ipv4(0xAC140007u, 1);  // out of port 3 (no address): entry 7 pending now
        net_nbr_miss(&cfg, &cache, &rx, &tx, ts);
        int on2 = 0, on1 = 0, pend = 0;
        for (int e = 0; e < NET_NBR_ENTRIES; e++) {
            if (cache.e[e].valid == NET_NBR_VALID) {
                if (cache.e[e].port == 2) on2++;
                if (cache.e[e].port == 1) on1++;
            }
            if (cache.e[e].valid == NET_NBR_PENDING) pend++;
        }
        cfg.ifc[1].ip[2] = 5;
        int k = net_nbr_recheck(&cfg, &cache);
        int left2 = 0, left1 = 0, pend_left = 0;
        for (int e = 0; e < NET_NBR_ENTRIES; e++) {
            if (cache.e[e].valid == NET_NBR_VALID) {
                if (cache.e[e].port == 2) left2++;
                if (cache.e[e].port == 1) left1++;
            }
            if (cache.e[e].valid == NET_NBR_PENDING) pend_left++;
        }
        check("a port's subnet changed: its neighbors forgotten, the other ports' kept",
              on2 > 0 && k == on2 && left2 == 0 && left1 == on1);
        check("... pending entries kept (they end on their own), even off every subnet",
              pend > 0 && pend_left == pend && pending(0xAC140007u));
        cfg.ifc[1].ip[2] = 1;
    }

    // ---- config network: a port's address and mask ----
    check("address check: /24 host, none (0/0), /31 and /32 ends: accepted",
          net_ifc_check(0xC0A80162u, 0xFFFFFF00u) == 0 && net_ifc_check(0, 0) == 0 &&
          net_ifc_check(0xC0A80100u, 0xFFFFFFFEu) == 0 &&
          net_ifc_check(0xC0A80101u, 0xFFFFFFFEu) == 0 &&
          net_ifc_check(0xC0A801FFu, 0xFFFFFFFFu) == 0);
    check("address check: a non-contiguous mask, or 0 with an address: refused (1)",
          net_ifc_check(0xC0A80162u, 0xFFFF00FFu) == 1 && net_ifc_check(0xC0A80162u, 0) == 1);
    check("address check: the subnet's network or broadcast address: refused (2)",
          net_ifc_check(0xC0A80100u, 0xFFFFFF00u) == 2 &&
          net_ifc_check(0xC0A801FFu, 0xFFFFFF00u) == 2 &&
          net_ifc_check(0xC0A80104u, 0xFFFFFFFCu) == 2 &&
          net_ifc_check(0xC0A80105u, 0xFFFFFFFCu) == 0);

    // ---- config routes: the first match must be the longest prefix (#118) ----
    {
        const uint32_t M8 = 0xFF000000u, M16 = 0xFFFF0000u, M24 = 0xFFFFFF00u;
        net_prefix_t   t[64];
        net_place_t    p;
        memset(t, 0, sizeof(t));
        t[0].ip   = 0x0A000000u;  // 10.0.0.0/16 at 0
        t[0].mask = M16;
        check("routes: a /24 inside an earlier /16: refused, that entry named, no entry in order",
              net_route_place(t, 1, 64, 1, 0x0A000100u, M24, &p) == NET_RT_AFTER && p.with == 0 &&
              p.lo > p.hi);
        t[5].ip   = 0x0A000100u;  // 10.0.1.0/24 at 5
        t[5].mask = M24;
        check("routes: a /16 before a /24 inside it: refused, that entry named, in order from 6",
              net_route_place(t, 1ull << 5, 64, 3, 0x0A000000u, M16, &p) == NET_RT_BEFORE &&
              p.with == 5 && p.lo == 6 && p.hi == 63);
        check("routes: the /24 first, then the /16 after it: taken",
              net_route_place(t, 1ull << 5, 64, 9, 0x0A000000u, M16, &p) == NET_RT_OK && p.lo == 6 &&
              p.hi == 63);
        check("routes: the same prefix and mask again: refused (a duplicate), whatever the index",
              net_route_place(t, 1ull << 5, 64, 2, 0x0A000100u, M24, &p) == NET_RT_DUP && p.with == 5 &&
              net_route_place(t, 1ull << 5, 64, 9, 0x0A0001FFu, M24, &p) == NET_RT_DUP);
        check("routes: a /24 rewritten in place, and one beside it (10.0.2.0/24): taken",
              net_route_place(t, 1ull << 5, 64, 5, 0x0A000100u, M24, &p) == NET_RT_OK &&
              net_route_place(t, 1ull << 5, 64, 0, 0x0A000200u, M24, &p) == NET_RT_OK);
        check("routes: a free entry takes no part (its old prefix still in the table)",
              net_route_place(t, 0, 64, 1, 0x0A000100u, M24, &p) == NET_RT_OK);
        t[9].ip   = 0x0A000000u;  // 10.0.0.0/16 at 9, after the /24
        t[9].mask = M16;
        uint64_t v = (1ull << 5) | (1ull << 9);
        check("routes: a default route before them: refused; after them: taken",
              net_route_place(t, v, 64, 7, 0, 0, &p) == NET_RT_BEFORE && p.with == 9 && p.lo == 10 &&
              p.hi == 63 && net_route_place(t, v, 64, 63, 0, 0, &p) == NET_RT_OK &&
              net_route_place(t, v, 64, 10, 0, 0, &p) == NET_RT_OK);
        t[63].ip   = 0;  // the default route at 63
        t[63].mask = 0;
        v |= 1ull << 63;
        check("routes: 10.0.0.0/8 between the /16 and the default route: entries 10 to 62",
              net_route_place(t, v, 64, 20, 0x0A000000u, M8, &p) == NET_RT_OK && p.lo == 10 &&
              p.hi == 62 && net_route_place(t, v, 64, 8, 0x0A000000u, M8, &p) == NET_RT_BEFORE &&
              p.with == 9);
        t[10].ip   = 0;  // a default route at 10: nothing after it would match
        t[10].mask = 0;
        check("routes: a route after a default route: refused, it named",
              net_route_place(t, 1ull << 10, 64, 20, 0xC0A80100u, M24, &p) == NET_RT_AFTER &&
              p.with == 10 && p.lo == 0 && p.hi == 9);
        t[1].ip   = 0xC0A80100u;  // 192.168.1.0/24 and 172.16.0.0/16: disjoint
        t[1].mask = M24;
        t[2].ip   = 0xAC100000u;
        t[2].mask = M16;
        check("routes: disjoint routes: taken in any order",
              net_route_place(t, 1ull << 1, 64, 0, 0xAC100000u, M16, &p) == NET_RT_OK &&
              net_route_place(t, 1ull << 2, 64, 3, 0xC0A80100u, M24, &p) == NET_RT_OK &&
              net_route_place(t, 6, 64, 0, 0x0AC80000u, M16, &p) == NET_RT_OK &&
              net_route_place(t, 6, 64, 40, 0x0AC80000u, M16, &p) == NET_RT_OK);
        check("routes: a mask not contiguous: refused (config routes, net_mask_ok)",
              !net_mask_ok(0xFF00FF00u) && net_mask_ok(0) && net_mask_ok(M24) && net_mask_ok(0xFFFFFFFFu));
        t[3].ip   = 0x0A000000u;  // 10.0.0.0 mask 255.0.255.0 (an older firmware took it)
        t[3].mask = 0xFF00FF00u;
        check("routes: ... one in the table holds by its set of addresses (10.9.0.0/24 inside it)",
              net_route_place(t, 1ull << 3, 64, 4, 0x0A090000u, M24, &p) == NET_RT_AFTER && p.with == 3);
        check("routes: prefix lengths", net_mask_len(0) == 0 && net_mask_len(M8) == 8 &&
                                            net_mask_len(M24) == 24 && net_mask_len(0xFFFFFFFFu) == 32);
    }

    // ---- config routes without an index: auto-place (#118) ----
    {
        const uint32_t M8 = 0xFF000000u, M16 = 0xFFFF0000u, M24 = 0xFFFFFF00u;
        net_prefix_t   t[64];
        net_place_t    p;
        uint64_t       v = 0;
        memset(t, 0, sizeof(t));
        // an empty table: the place of the prefix length in 0 .. 63
        check("auto: empty table: a /32 at 0, a /24 at 15, a /16 at 31, a /8 at 47, a /0 at 63",
              net_route_auto(t, 0, 64, 0x0A000001u, 0xFFFFFFFFu, &p) == NET_RT_OK && p.at == 0 &&
                  net_route_auto(t, 0, 64, 0x0A000000u, M24, &p) == NET_RT_OK && p.at == 15 &&
                  net_route_auto(t, 0, 64, 0x0A000000u, M16, &p) == NET_RT_OK && p.at == 31 &&
                  net_route_auto(t, 0, 64, 0x0A000000u, M8, &p) == NET_RT_OK && p.at == 47 &&
                  net_route_auto(t, 0, 64, 0, 0, &p) == NET_RT_OK && p.at == 63);
        // nested, the widest first: /16, default, /24, /8 (the README's example)
        int a = rt_auto(t, &v, 0x0A000000u, M16), b = rt_auto(t, &v, 0, 0);
        int c = rt_auto(t, &v, 0x0A000100u, M24), d = rt_auto(t, &v, 0x0A000000u, M8);
        check("auto: 10.0.0.0/16, 0.0.0.0/0, 10.0.1.0/24, 10.0.0.0/8: entries 31, 63, 7, 54, in order",
              a == 31 && b == 63 && c == 7 && d == 54 && rt_table_in_order(t, v));
        int h = rt_auto(t, &v, 0x0A000105u, 0xFFFFFFFFu), x = rt_auto(t, &v, 0x0A000000u, 0xFFF00000u);
        check("auto: then a /32 inside the /24 (before 7: 0), a /12 between the /16 and the /8 "
              "(32 .. 53: 45)",
              h == 0 && x == 45 && rt_table_in_order(t, v));
        check("auto: the same prefix again: a duplicate, that entry named, nothing picked",
              net_route_auto(t, v, 64, 0x0A0001FFu, M24, &p) == NET_RT_DUP && p.with == 7 && p.at == -1);
        // nested, the most specific first: /32, /24, /16, /8, default
        memset(t, 0, sizeof(t));
        v = 0;
        int n0 = rt_auto(t, &v, 0x0A000105u, 0xFFFFFFFFu), n1 = rt_auto(t, &v, 0x0A000100u, M24);
        int n2 = rt_auto(t, &v, 0x0A000000u, M16), n3 = rt_auto(t, &v, 0x0A000000u, M8);
        int n4 = rt_auto(t, &v, 0, 0);
        check("auto: /32, /24, /16, /8, default in that order: 0, 16, 40, 57, 63, in order",
              n0 == 0 && n1 == 16 && n2 == 40 && n3 == 57 && n4 == 63 && rt_table_in_order(t, v));
        // a default route: last; one after a route at 63 has no place
        memset(t, 0, sizeof(t));
        t[63].ip   = 0xC0A80000u;  // 192.168.0.0/16 typed in at 63
        t[63].mask = M16;
        check("auto: a default route with entry 63 taken by a /16: no free entry, after it (lo 64)",
              net_route_auto(t, 1ull << 63, 64, 0, 0, &p) == NET_RT_FULL && p.at == -1 && p.lo == 64 &&
                  p.hi == 63);
        // a full range: the /16 at 10, 0 .. 9 taken by disjoint routes; a /24 inside it
        memset(t, 0, sizeof(t));
        v = 0;
        for (int i = 0; i < 10; i++) {
            t[i].ip   = 0xAC100000u + ((uint32_t)i << 8);  // 172.16.i.0/24
            t[i].mask = M24;
            v |= 1ull << i;
        }
        t[10].ip   = 0x0A000000u;
        t[10].mask = M16;
        v |= 1ull << 10;
        check("auto: a /24 inside the /16 at 10, entries 0 .. 9 taken: refused, range 0 .. 9",
              net_route_auto(t, v, 64, 0x0A000300u, M24, &p) == NET_RT_FULL && p.lo == 0 && p.hi == 9 &&
                  p.at == -1);
        check("auto: ... a route outside it: the longest free run (11 .. 63)",
              net_route_auto(t, v, 64, 0xC0A80000u, M16, &p) == NET_RT_OK && p.at == 11 + 52 * 16 / 32);
        // no range: a /20 between a /24 at 5 and the /16 next to it at 6
        memset(t, 0, sizeof(t));
        t[5].ip   = 0x0A000100u;
        t[5].mask = M24;
        t[6].ip   = 0x0A000000u;
        t[6].mask = M16;
        check("auto: a /20 between a /24 at 5 and the /16 at 6: refused, after 5, before 6 (lo 6, hi 5)",
              net_route_auto(t, (1ull << 5) | (1ull << 6), 64, 0x0A000000u, 0xFFFFF000u, &p) == NET_RT_FULL &&
                  p.lo == 6 && p.hi == 5);
        // 64 routes in random orders: in order after each, nothing moved,
        // each refusal a range all taken. A tree: a default route, 3 /8,
        // 12 /16 (4 in each), 48 /24 (4 in each)
        net_prefix_t r[64];
        int          n = 0, moved = 0, bad = 0, all = 0, sum = 0, mv, bd;
        r[n].ip     = 0;
        r[n++].mask = 0;
        for (uint32_t i = 0; i < 3; i++) {
            r[n].ip     = (10u + i) << 24;
            r[n++].mask = M8;
            for (uint32_t j = 0; j < 4; j++) {
                r[n].ip     = ((10u + i) << 24) | (j << 16);
                r[n++].mask = M16;
                for (uint32_t k = 0; k < 4; k++) {
                    r[n].ip     = ((10u + i) << 24) | (j << 16) | (k << 8);
                    r[n++].mask = M24;
                }
            }
        }
        for (uint32_t s = 1; s <= 200; s++) {
            int k = rt_fill(r, 64, s, &mv, &bd);
            moved += mv;
            bad += bd;
            sum += k;
        }
        check("auto: a 64-route tree, 200 random orders: always in order, no entry moved, refusals only "
              "when no free entry is in order, 58 placed on average at least",
              n == 64 && moved == 0 && bad == 0 && sum >= 200 * 58);
        printf("  auto: 64-route tree, 200 random orders: %.1f placed on average\n", sum / 200.0);
        // 32 of those routes (a table half full): every one placed
        sum = 0;
        for (uint32_t s = 1; s <= 200; s++) {
            net_prefix_t h32[64];
            lcg_state = s * 7919u;
            memcpy(h32, r, sizeof(r));
            for (int i = 63; i > 0; i--) {  // 32 of the 64, any
                int          j = (int)(lcg() % (uint32_t)(i + 1));
                net_prefix_t y = h32[i];
                h32[i]         = h32[j];
                h32[j]         = y;
            }
            int k = rt_fill(h32, 32, s, &mv, &bd);
            moved += mv;
            bad += bd;
            all += k == 32;
        }
        printf("  auto: 32 of its routes, 200 random orders: all placed in %d\n", all);
        check("auto: 32 of its routes, 200 random orders: in order, nothing moved, all placed in 95%",
              moved == 0 && bad == 0 && all >= 190);
        // 64 random prefixes (/8 .. /32 in 10/8) and a default route
        sum = 0;
        for (uint32_t s = 1; s <= 200; s++) {
            lcg_state = s * 104729u;
            n         = 0;
            r[n].ip     = 0;
            r[n++].mask = 0;
            while (n < 64) {
                int      len = 8 + (int)(lcg() % 25u);
                uint32_t ip  = ((10u << 24) | (lcg() & 0xFFFFFFu)) & pmask(len);
                int      dup = 0;
                for (int i = 0; i < n; i++) dup |= r[i].ip == ip && r[i].mask == pmask(len);
                if (dup) continue;
                r[n].ip     = ip;
                r[n++].mask = pmask(len);
            }
            sum += rt_fill(r, 64, s, &mv, &bd);
            moved += mv;
            bad += bd;
        }
        printf("  auto: 64 random prefixes, 200 random orders: %.1f placed on average\n", sum / 200.0);
        check("auto: 64 random prefixes and a default route, 200 orders: in order, nothing moved, "
              "58 placed on average at least",
              moved == 0 && bad == 0 && sum >= 200 * 58);
    }

    fprintf(stderr, "%s %d checks, %d failed\n", fails ? "FAIL" : "PASS", checks, fails);
    return fails;
}

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
