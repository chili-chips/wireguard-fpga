// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// Wireguard-1GE FPGA * NLnet-sponsored open-source implementation
//--------------------------------------------------------------------------
// Description:
//   The end-to-end WireGuard co-simulation (MakefileVProc.mk WG_E2E=1,
//   4.sim/README.md "End-to-end WireGuard test"). The real firmware runs on
//   VProc node 0 (VUserMain0.cpp) against the RTL SoC and its data plane.
//   Here:
//   - node 1 (eth1) is a remote WireGuard peer, built from the firmware's
//     own noise.c and chacha20poly1305.c, compiled for the host: it runs
//     handshakes with the firmware and sends and checks transport data;
//   - node 2 (eth2) is a LAN host behind the device, on eth2's subnet: it
//     finds its gateway (eth2's address) by ARP, pings it, checks what the
//     data plane decrypts and sends plaintext for the peer's network, and
//     answers the firmware's ARP requests (the neighbor table, #82), also
//     for a second address with a MAC of its own (192.168.152.65: the
//     LAN host's set of the 2-way neighbor table, #94);
//   - node 3 (eth3) sends plain IPv4 to the LAN host (either address),
//     routed by the device;
//   each port is an interface of its own (#82): eth1 192.168.1.98 (WireGuard),
//   eth2 192.168.152.254, eth3 192.168.153.254 (config network), each with
//   its own MAC;
//   - node 4 idles.
//   Every packet the device routes leaves with its TTL 1 lower (#93): the
//   receivers check it, byte for byte; 2t-ttl (last) checks the TTL 0 and 1
//   cases, ICMP Time Exceeded to node 3 among them. 2h-csum: a packet with
//   its IPv4 header checksum wrong is dropped and counted (#106).
//   The peer configures the firmware over the UART console (models/
//   bfm_uart.sv, CLI_MAILBOX: a line mailbox and a log of what the firmware
//   prints, in the shared mem_model memory). The bench reads the cryptokey
//   and routing tables back over the co-sim HAL: wg_e2e_hook(), which the
//   firmware's main loop calls on node 0 in this build (WG_E2E_HOOK), reads
//   them with the firmware's own register accesses.
//   The firmware's timers run WG_TIME_SCALE times faster (wg_session.c),
//   so the protocol's 120 s and 180 s fit in simulated time. Every check
//   prints "E2E: PASS" or "E2E: FAIL"; the run ends with "E2E: ALL PASS".
//==========================================================================

#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cstdarg>
#include <string>
#include <vector>
#include <deque>
#include <map>
#include "udpVProc.h"

extern "C" {
#include "mem.h"
}

#include "csr_regs.h"
#include "noise.h"
#include "wg_session.h"
#include "rtc.h"
#include "flash.h"
#include "config.h"
#include "chacha20poly1305.h"
#include "xchacha20poly1305.h"
#include "blake2s.h"

#ifndef WG_TIME_SCALE
#define WG_TIME_SCALE 1
#endif

// ---- addresses ----------------------------------------------------------------
// the device (main.cpp init_network: the defaults). Not const: the MACs, the
// WireGuard address and its UDP port change in 10-net-change (the last check)
static uint8_t        FW_MAC[6]  = {0xCC, 0xBA, 0xCA, 0xCA, 0x00, 0x01};  // eth1's
static uint8_t        FW_IP[4]   = {192, 168, 1, 98};                     // eth1's: WireGuard
// its LAN ports (0-net: config network): eth2 on the LAN host's subnet, eth3
// on node 3's; port k's MAC is eth1's with its last byte + (k - 1)
static uint8_t        FW_MAC2[6] = {0xCC, 0xBA, 0xCA, 0xCA, 0x00, 0x02};
static uint8_t        FW_MAC3[6] = {0xCC, 0xBA, 0xCA, 0xCA, 0x00, 0x03};
static const uint8_t  FW_IP2[4]  = {192, 168, 152, 254};
static const uint8_t  FW_IP3[4]  = {192, 168, 153, 254};
static uint16_t       FW_PORT    = 51820;
// the remote peer, on eth1, and its network behind the tunnel
static const uint8_t  PEER_MAC[6] = {0x02, 0x00, 0x00, 0x00, 0x01, 0x08};
static const uint8_t  PEER_IP[4]  = {192, 168, 1, 8};
static const uint16_t PEER_PORT   = 51000;
static const uint8_t  PEER_NET[4] = {10, 0, 0, 2};   // its inner address, in 10.0.0.0/24
// the LAN host, on eth2, in 192.168.152.0/24
static const uint8_t  LAN_MAC[6] = {0x02, 0x00, 0x00, 0x00, 0x02, 0x01};
static const uint8_t  LAN_IP[4]  = {192, 168, 152, 1};
// and its second address (2c-collide, #94): in the same set of the neighbor
// table (address bits 4:0; bits 5:0 too, as .1 and .65), its own MAC
static const uint8_t  LAN_MAC2[6] = {0x02, 0x00, 0x00, 0x00, 0x02, 0x41};
static const uint8_t  LAN_IP2[4]  = {192, 168, 152, 65};
static const uint16_t IN_PORT_PEER = 5000, IN_PORT_LAN = 6000;  // the inner UDP ports

// the shared mem_model memory (models/bfm_uart.sv, CLI_MAILBOX)
#define CLI_TX_ADDR 0x50010000u  // a line for the console: length, then the bytes
#define CLI_UNPACED 0x80000000u  // in the length: the line at full speed (no pacing)
#define CLI_RX_ADDR 0x50020000u  // what the firmware printed: count, then the bytes
#define CLI_RX_SIZE 65536u
#define MEM_NODE    0

// ---- time: node 1's GMII clock, 125 MHz ----------------------------------------
// one scaled millisecond of the firmware's timers, in GMII clocks
static uint64_t ms(double scaled_ms) {
    return (uint64_t)(scaled_ms * 125000.0 / WG_TIME_SCALE + 0.5);
}

// ---- the checks ---------------------------------------------------------------
static int n_pass, n_fail;
static void check(const char *id, bool ok, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static void check(const char *id, bool ok, const char *fmt, ...) {
    char    buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    VPrint("E2E: %s %s %s\n", ok ? "PASS" : "FAIL", id, buf);
    if (ok) n_pass++; else n_fail++;
}

// ---- a raw GMII node -----------------------------------------------------------
// udpIpPg checks the MAC, IP and port of what it receives; the decrypted
// frames on the LAN keep the outer header (our MAC), and the peer needs the
// whole frame: so this node takes raw frames (CRC checked) and sends them
class wgNode : public udpVProc {
public:
    explicit wgNode(int n) : udpVProc(n) {}
    std::deque<std::vector<uint8_t>> rx;  // frames received: dst MAC .. payload
    uint64_t now = 0;                     // GMII clocks so far

    void idle(uint64_t n) {
        while (n) {
            uint32_t k = n > 1000 ? 1000 : (uint32_t)n;
            UdpVpSendIdle(k);
            now += k;
            n -= k;
        }
    }
    // f: dst MAC .. payload, no CRC; padded to 60 bytes
    void send(const uint8_t *f, size_t len) {
        std::vector<uint32_t> w;
        for (int i = 0; i < 7; i++) w.push_back(0x55);
        w.push_back(0xD5);
        size_t start = w.size();
        for (size_t i = 0; i < len; i++) w.push_back(f[i]);
        while (w.size() - start < 60) w.push_back(0);
        uint32_t c = crc(&w[start], w.size() - start);
        for (int i = 0; i < 4; i++) w.push_back((c >> (8 * i)) & 0xFF);
        UdpVpSendRawEthFrame(w.data(), (uint32_t)w.size());
        now += w.size() + 1;
        idle(12);  // the inter-frame gap
    }

protected:
    uint32_t processFrame(uint32_t *d, uint32_t len) override {
        if (len < 64 || crc(d, len - 4) != (d[len - 4] | (d[len - 3] << 8) | (d[len - 2] << 16) |
                                            ((uint32_t)d[len - 1] << 24))) {
            VPrint("Node%d: frame with a bad CRC or too short (%u bytes)\n", node, len);
            return 1;
        }
        std::vector<uint8_t> f(len - 4);
        for (uint32_t i = 0; i < len - 4; i++) f[i] = (uint8_t)d[i];
        rx.push_back(f);
        return 0;
    }

private:
    static uint32_t crc(const uint32_t *b, size_t n) {
        uint32_t c = 0xFFFFFFFF;
        while (n--) {
            uint32_t v = (c ^ *b++) & 0xFF;
            for (int i = 0; i < 8; i++) v = (v & 1) ? (v >> 1) ^ 0xEDB88320 : v >> 1;
            c = v ^ (c >> 8);
        }
        return c ^ 0xFFFFFFFF;
    }
};

// ---- frames ---------------------------------------------------------------------
static uint16_t csum(const uint8_t *p, size_t n) {
    uint32_t s = 0;
    for (size_t i = 0; i + 1 < n; i += 2) s += (p[i] << 8) | p[i + 1];
    if (n & 1) s += p[n - 1] << 8;
    while (s >> 16) s = (s & 0xFFFF) + (s >> 16);
    return (uint16_t)~s;
}

// Ethernet + IPv4 (TTL ttl) + UDP around data, into f: the frame's length
static size_t udp_frame(uint8_t *f, const uint8_t dmac[6], const uint8_t smac[6], const uint8_t sip[4],
                        const uint8_t dip[4], uint16_t sport, uint16_t dport, const uint8_t *data,
                        size_t len, bool udp_csum, uint8_t ttl = 64) {
    memcpy(f, dmac, 6);
    memcpy(f + 6, smac, 6);
    f[12] = 0x08; f[13] = 0x00;
    uint8_t *ip = f + 14, *u = ip + 20;
    size_t   ip_len = 20 + 8 + len;
    memset(ip, 0, 20);
    ip[0] = 0x45; ip[2] = (uint8_t)(ip_len >> 8); ip[3] = (uint8_t)ip_len;
    ip[6] = 0x40; ip[8] = ttl; ip[9] = 17;
    memcpy(ip + 12, sip, 4);
    memcpy(ip + 16, dip, 4);
    uint16_t c = csum(ip, 20);
    ip[10] = (uint8_t)(c >> 8); ip[11] = (uint8_t)c;
    u[0] = (uint8_t)(sport >> 8); u[1] = (uint8_t)sport;
    u[2] = (uint8_t)(dport >> 8); u[3] = (uint8_t)dport;
    u[4] = (uint8_t)((8 + len) >> 8); u[5] = (uint8_t)(8 + len);
    u[6] = 0; u[7] = 0;
    memcpy(u + 8, data, len);
    if (udp_csum) {  // over the pseudo header and the segment
        std::vector<uint8_t> ph(12 + 8 + len);
        memcpy(&ph[0], sip, 4); memcpy(&ph[4], dip, 4);
        ph[8] = 0; ph[9] = 17; ph[10] = (uint8_t)((8 + len) >> 8); ph[11] = (uint8_t)(8 + len);
        memcpy(&ph[12], u, 8 + len);
        c = csum(ph.data(), ph.size());
        if (c == 0) c = 0xFFFF;
        u[6] = (uint8_t)(c >> 8); u[7] = (uint8_t)c;
    }
    return 14 + ip_len;
}

// the inner packet: IPv4 + UDP, 64 bytes (a multiple of 16: no padding),
// its payload a magic, a sequence number and a pattern. Sent with TTL 64,
// or 2 or 1 for a sequence number with SEQ_TTL2, SEQ_TTL1 (2t-ttl); hops:
// as it arrives, routed that many times (TTL lower, checksum to match)
#define INNER_LEN 64
static const uint32_t SEQ_TTL2 = 0x40000000u, SEQ_TTL1 = 0x20000000u;
static void inner_packet(uint8_t pkt[INNER_LEN], bool from_peer, uint32_t seq, int hops = 0) {
    uint8_t f[14 + INNER_LEN], data[INNER_LEN - 28];
    uint8_t ttl = (seq & SEQ_TTL2) ? 2 : (seq & SEQ_TTL1) ? 1 : 64;
    memcpy(data, from_peer ? "WGP2" : "WGL2", 4);
    for (int i = 0; i < 4; i++) data[4 + i] = (uint8_t)(seq >> (8 * i));
    for (size_t i = 8; i < sizeof(data); i++) data[i] = (uint8_t)(seq * 7 + i);
    udp_frame(f, FW_MAC, FW_MAC, from_peer ? PEER_NET : LAN_IP, from_peer ? LAN_IP : PEER_NET,
              from_peer ? IN_PORT_PEER : IN_PORT_LAN, from_peer ? IN_PORT_LAN : IN_PORT_PEER, data,
              sizeof(data), true, (uint8_t)(ttl - hops));
    memcpy(pkt, f + 14, INNER_LEN);
}

// the sequence number of an inner packet from the peer (to the LAN) or from
// the LAN (to the peer), checked byte for byte as the device routes it (its
// TTL 1 lower, #93); -1 when it is not one
static long inner_seq(const uint8_t *ip, size_t len, bool from_peer) {
    if (len < INNER_LEN) return -1;
    uint32_t seq = ip[28 + 4] | (ip[28 + 5] << 8) | (ip[28 + 6] << 16) | ((uint32_t)ip[28 + 7] << 24);
    uint8_t  want[INNER_LEN];
    inner_packet(want, from_peer, seq, 1);
    return memcmp(ip, want, INNER_LEN) == 0 ? (long)seq : -1;
}

static uint32_t get32(const uint8_t *p) {
    return p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void put32(uint8_t *p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i)); }
static void put64(uint8_t *p, uint64_t v) { for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i)); }

static void b64(const uint8_t *in, char out[45]) {
    static const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    int o = 0;
    for (int i = 0; i < 30; i += 3) {
        uint32_t v = (in[i] << 16) | (in[i + 1] << 8) | in[i + 2];
        for (int j = 3; j >= 0; j--) out[o++] = t[(v >> (6 * j)) & 63];
    }
    uint32_t v = (in[30] << 16) | (in[31] << 8);
    out[o++] = t[(v >> 18) & 63]; out[o++] = t[(v >> 12) & 63]; out[o++] = t[(v >> 6) & 63];
    out[o++] = '='; out[o] = 0;
}

// ---- the bench's view of the tables, over the co-sim HAL (node 0) ------------------
// The peer asks (pending = 1) and waits; the firmware's main loop calls
// wg_e2e_hook() each time round, which reads the entries and routes with the
// firmware's own register accesses (csr_regs.h: VProc bus cycles on node 0,
// through soc_fabric and the CSR block) and copies the firmware's state
struct ck_entry_t {
    uint32_t local_mac_hi, local_mac_lo, local_ip;  // MAC bits 47:32, 31:0
    uint32_t local_port, local_id, remote_ip, remote_port, remote_id;
    uint32_t enc[8], dec[8];
    uint64_t send_cnt, recv_cnt, recv_win;
};
static struct {
    volatile int pending;
    ck_entry_t   ck[WG_ENTRIES];
    uint32_t     route_peer_idx[4];
    uint32_t     route_encrypt[4];  // the routes' encrypt bit
    wg_peer_t    peer;              // peer 1 (all zero once removed: 12-peer-remove)
    wg_stats_t   stats;
    int          pool_free;
    // the LAN host's neighbor set (#94), each way: ip, MAC 47:32, 31:0, valid
    uint32_t     nb[NET_NBR_WAYS][4];
    int          clock_ready;  // the clock's boot flash work done, no mark in flight (rtc.c)
    int          ck_also;      // an entry past 9 read too (0: none)
    int          ck_all;       // every entry read (12-peer-remove)
    // the saved configuration (#4), read from the flash with the firmware's
    // own decoder (config.c cfg_read): cfg 1 asks for it, 2 for the copies'
    // bytes (all 0xFF after erase config)
    int          cfg;
    cfg_copy_t   copies[2];
    int          cfg_read_rc, cfg_ids, cfg_nets, cfg_npeers, cfg_nrt;
    uint8_t      cfg_priv[32], cfg_pub[32];
    net_config_t cfg_net;
    struct { int n, flags; uint16_t ka; uint8_t pub[32], psk[32]; } cfg_peer[4];
    int          cfg_rt_r[WG_ROUTES];
    cfg_route_t  cfg_rt[WG_ROUTES];
    int          cfg_ff;       // both copies' 16 KiB read 0xFF
} hal;

// cfg_read's items, into hal
static void cfg_v_identity(void *, const uint8_t priv[32], const uint8_t pub[32]) {
    memcpy(hal.cfg_priv, priv, 32);
    memcpy(hal.cfg_pub, pub, 32);
    hal.cfg_ids++;
}
static void cfg_v_network(void *, const net_config_t *n) {
    hal.cfg_net = *n;
    hal.cfg_nets++;
}
static void cfg_v_peer(void *, int n, int flags, uint16_t ka, const uint8_t pub[32], const uint8_t psk[32],
                       const uint8_t *, const uint8_t *, uint16_t, uint8_t) {
    if (hal.cfg_npeers >= 4) { hal.cfg_npeers++; return; }
    auto &p = hal.cfg_peer[hal.cfg_npeers++];
    p.n = n; p.flags = flags; p.ka = ka;
    memcpy(p.pub, pub, 32);
    memcpy(p.psk, psk, 32);
}
static void cfg_v_route(void *, int r, const cfg_route_t *rt) {
    hal.cfg_rt_r[hal.cfg_nrt] = r;
    hal.cfg_rt[hal.cfg_nrt++] = *rt;
}

// the hook's part for the saved configuration: the clock's flash work done
// first (the flash answers nothing else while it programs)
static void cfg_hook(void) {
    rtc_flash_wait();
    cfg_copies(hal.copies);
    if (hal.cfg == 1) {
        static const cfg_visit_t v = {NULL, cfg_v_identity, cfg_v_network, cfg_v_peer, cfg_v_route};
        hal.cfg_ids = hal.cfg_nets = hal.cfg_npeers = hal.cfg_nrt = 0;
        int k = hal.copies[1].state == CFG_COPY_VALID &&
                (hal.copies[0].state != CFG_COPY_VALID || (int32_t)(hal.copies[1].seq - hal.copies[0].seq) > 0);
        hal.cfg_read_rc = cfg_read(k, &v);
    } else {
        uint8_t b[64];
        hal.cfg_ff = 1;
        for (uint32_t a = 0; a < 2 * CFG_COPY_BYTES; a += sizeof(b)) {
            flash_read(CFG_FLASH_A + a, b, sizeof(b));
            for (uint8_t x : b) hal.cfg_ff &= x == 0xFF;
        }
    }
    hal.cfg = 0;
}

#define CK(e, w) ((uint32_t)CSR_REG32(cryptokey_table.entry[e].w))
extern "C" void wg_e2e_hook(void) {
    if (!hal.pending) return;
    for (int e = 1; e < WG_ENTRIES; e++) {
        // entries 1..9, as before #88 (its loop read up to entry 9, then broke):
        // the checks use the first entries of the pool; and ck_also (10-net-change)
        if (e > 9 && e != hal.ck_also && !hal.ck_all) continue;
        ck_entry_t *k = &hal.ck[e];
        k->local_mac_hi = CK(e, local_mac_47_32);
        k->local_mac_lo = CK(e, local_mac_31_0);
        k->local_ip     = CK(e, local_ip);
        k->local_port   = CK(e, local_port);
        k->local_id     = CK(e, local_id);
        k->remote_ip    = CK(e, remote_ip);
        k->remote_port  = CK(e, remote_port);
        k->remote_id    = CK(e, remote_id);
        k->enc[0] = CK(e, encrypt_key_255_224); k->enc[1] = CK(e, encrypt_key_223_192);
        k->enc[2] = CK(e, encrypt_key_191_160); k->enc[3] = CK(e, encrypt_key_159_128);
        k->enc[4] = CK(e, encrypt_key_127_96);  k->enc[5] = CK(e, encrypt_key_95_64);
        k->enc[6] = CK(e, encrypt_key_63_32);   k->enc[7] = CK(e, encrypt_key_31_0);
        k->dec[0] = CK(e, decrypt_key_255_224); k->dec[1] = CK(e, decrypt_key_223_192);
        k->dec[2] = CK(e, decrypt_key_191_160); k->dec[3] = CK(e, decrypt_key_159_128);
        k->dec[4] = CK(e, decrypt_key_127_96);  k->dec[5] = CK(e, decrypt_key_95_64);
        k->dec[6] = CK(e, decrypt_key_63_32);   k->dec[7] = CK(e, decrypt_key_31_0);
        k->send_cnt = ((uint64_t)CK(e, send_cnt_63_32) << 32) | CK(e, send_cnt_31_0);
        k->recv_cnt = ((uint64_t)CK(e, recv_cnt_63_32) << 32) | CK(e, recv_cnt_31_0);
        k->recv_win = ((uint64_t)CK(e, recv_win_63_32) << 32) | CK(e, recv_win_31_0);
    }
    for (int r = 0; r < 4; r++) {
        uint32_t w = (uint32_t)CSR_REG32(routing_table.entry[r].peer_idx);
        hal.route_peer_idx[r] = RDL_FIELD(w, CSR__ROUTING_TABLE__ENTRY__PEER_IDX__PEER_IDX);
        hal.route_encrypt[r]  = RDL_FIELD(w, CSR__ROUTING_TABLE__ENTRY__PEER_IDX__ENCRYPT);
    }
    int s = LAN_IP[3] % NET_NBR_SETS;  // a neighbor in set address[4:0], either way (#94)
    for (int w = 0; w < NET_NBR_WAYS; w++) {
        hal.nb[w][0] = (uint32_t)CSR_REG32(neighbor_table.set[s].way[w].ip);
        hal.nb[w][1] = (uint32_t)CSR_REG32(neighbor_table.set[s].way[w].mac_47_32);
        hal.nb[w][2] = (uint32_t)CSR_REG32(neighbor_table.set[s].way[w].mac_31_0);
        hal.nb[w][3] = (uint32_t)CSR_REG32(neighbor_table.set[s].way[w].valid);
    }
    const wg_peer_t *p1 = wg_peer(1);
    if (p1) hal.peer = *p1;
    else memset(&hal.peer, 0, sizeof(hal.peer));
    hal.stats     = *wg_stats();
    hal.pool_free = wg_pool_free();
    hal.clock_ready = rtc_ready() && !rtc_state()->writing;  // rtc_state: ready, it does not wait
    if (hal.cfg) cfg_hook();
    hal.pending   = 0;
}

static int tag_of(int e) { return (hal.ck[e].local_port >> 16) & 0x3F; }
// the valid bit (#105): word 0 bit 24
static int valid_of(int e) { return (hal.ck[e].local_mac_hi >> 24) & 1; }

// the way of the LAN host's neighbor set (#94) that holds ip, valid, as last
// read (snap); -1 for none
static int nb_way(const uint8_t ip[4]) {
    uint32_t a = ((uint32_t)ip[0] << 24) | (ip[1] << 16) | (ip[2] << 8) | ip[3];
    for (int w = 0; w < NET_NBR_WAYS; w++) {
        if ((hal.nb[w][3] & 1) && hal.nb[w][0] == a) return w;
    }
    return -1;
}
// its MAC, as a number
static uint64_t nb_mac_of(int w) { return w < 0 ? 0 : ((uint64_t)hal.nb[w][1] << 32) | hal.nb[w][2]; }
static uint64_t mac_num(const uint8_t m[6]) {
    uint64_t v = 0;
    for (int i = 0; i < 6; i++) v = (v << 8) | m[i];
    return v;
}

// a key as its eight CSR words (main.cpp key_words): word 0 = bytes 31 .. 28
static bool key_is(const uint32_t w[8], const uint8_t *key) {
    for (int k = 0; k < 8; k++) {
        uint32_t v = 0;
        if (key) v = ((uint32_t)key[31 - 4 * k] << 24) | (key[30 - 4 * k] << 16) |
                     (key[29 - 4 * k] << 8) | key[28 - 4 * k];
        if (w[k] != v) return false;
    }
    return true;
}

// ---- the LAN host (node 2) ----------------------------------------------------------
static std::deque<uint32_t>     lan_tx;    // sequence numbers to send to the peer's network
static std::map<uint32_t, int>  lan_rx;    // what came from the peer: seq -> times
static int                      lan_other; // frames that are not one of the peer's
// the neighbor table (#82): the firmware's ARP requests for the LAN host
// (answered), and frames routed to it without its MAC as destination and
// the device's as source; and the same for its second address (#94)
static int                      lan_arp_req, lan_arp_bad, lan_mac_bad, lan_arp_req2;
// the LAN host's own ARP requests (lan_ask: for whom) and pings of its
// gateway (lan_ping: how many to send); the answers, the gateway's MAC as
// learnt; the device's gratuitous ARPs on eth2
static std::deque<uint32_t>     lan_ask;
static int                      lan_ping, lan_ping_ok, lan_ping_bad;
static const uint8_t           *lan_ping_ip;  // whom it pings: one of the device's addresses
static int                      lan_arp_ans, lan_arp_ans_bad, lan_garp, lan_arp_other;
static uint8_t                  lan_gw_mac[6];  // 0 until its ARP answer
static uint8_t                  lan_garp_mac[6];  // the last gratuitous ARP's MAC
// ---- another host (node 3, eth3), behind the device: plain IPv4 to the LAN
static const uint8_t  N3_MAC[6] = {0x02, 0x00, 0x00, 0x00, 0x03, 0x01};
static const uint8_t  N3_IP[4]  = {192, 168, 153, 3};
static std::deque<uint32_t>     n3_tx;     // sequence numbers to send to the LAN host
static const uint32_t           N3_OTHER = 0x1000;  // in a sequence number: to another MAC
static const uint8_t  N3_OTHER_MAC[6] = {0x02, 0x00, 0x00, 0x00, 0x09, 0x09};
static int                      n3_rx;     // the LAN host's: how many came
static int                      n3_rx2;    // and to its second address (#94)
// a sequence number sent to the LAN host's second address (#94)
static const uint32_t           N3_TO2 = 0x8000;
// a sequence number sent with TTL 2 (arrives with 1), or 1 (expired, #93);
// the LAN host checks the TTL (63, or 1) and the checksum of what comes
static const uint32_t           N3_TTL2 = 0x2000, N3_TTL1 = 0x4000;
// a sequence number sent with its IPv4 header checksum wrong (#106)
static const uint32_t           N3_BADCS = 0x10000;
static int                      n3_ttl_bad;
// node 3's ICMP Time Exceeded (#93): right ones (from eth3's address and
// MAC, quoting the expired packet's header and UDP header), and others
static int                      n3_te_ok, n3_te_bad;

// ---- the peer (node 1) --------------------------------------------------------------
struct sess_t {
    bool     ok;
    uint32_t me, them;          // our receiver index, the firmware's
    uint8_t  tx[32], rx[32];    // our send and receive keys
    uint64_t ctr;               // our next counter
};
static sess_t               s_cur, s_prev, s_next;  // s_next: ours as responder, unconfirmed
static wg_identity_t        peer_id;
static uint8_t              fw_pub[32], psk[32];
static wg_handshake_t       hs_init;                // our initiation in flight
static uint8_t              last_init[WG_MSG_INIT_LEN];
static uint32_t             k_index = 0x1000;       // our indices and ephemerals
static uint64_t             k_time  = 1798761600;   // our TAI64N seconds (2027-01-01), each one newer
static wgNode              *peer;

// what the peer saw
static std::map<uint32_t, int> peer_rx;            // data from the LAN: seq -> times
static std::map<uint32_t, uint32_t> peer_rx_sess;  // seq -> our index it came on
static std::map<uint32_t, uint64_t> peer_rx_ctr;   // seq -> its counter
static int      n_resp, n_init_rx, n_cookie, n_keepalive, n_bad, n_other;
static int      peer_garp;  // the device's gratuitous ARPs for eth1's address
static uint8_t  peer_garp_mac[6], peer_garp_ip[4];  // the last one's
static int      peer_src_bad;  // frames to it not from the WireGuard port's MAC and UDP port
static int      peer_clear;    // frames on its wire with the LAN's plaintext in them (12-peer-remove)
static uint64_t t_resp, t_init_rx, t_keepalive, ka_ctr;
static uint32_t ka_sess;
static uint8_t  cookie_msg[64];
// pings through the tunnel (#97): the device's encrypted echo replies to the
// peer's echo requests (right: from the address pinged, its id, sequence and
// data), and other ICMP that came through the tunnel
static int      peer_pong_ok, peer_pong_bad;
static const uint8_t *peer_ping_ip;  // the address the peer pings

static void peer_send_udp(const uint8_t *msg, size_t len) {
    uint8_t f[1600];
    size_t  n = udp_frame(f, FW_MAC, PEER_MAC, PEER_IP, FW_IP, PEER_PORT, FW_PORT, msg, len, false);
    peer->send(f, n);
}

static void nonce_of(uint8_t n[12], uint64_t c) { memset(n, 0, 4); put64(n + 4, c); }

// a transport message on s around the inner packet pkt (len bytes, padded
// to 16 with zeros; none: a keepalive); the frame in *out when asked
static void peer_send_inner(sess_t &s, const uint8_t *pkt, size_t len, std::vector<uint8_t> *out = nullptr) {
    uint8_t m[16 + INNER_LEN + 16] = {4};
    uint8_t n[12], pt[INNER_LEN] = {0};
    if (len) memcpy(pt, pkt, len);
    len = (len + 15) & ~(size_t)15;
    put32(m + 4, s.them);
    put64(m + 8, s.ctr);
    nonce_of(n, s.ctr);
    chacha20poly1305_encrypt(m + 16, m + 16 + len, s.tx, n, pt, len, NULL, 0);
    s.ctr++;
    uint8_t f[1600];
    size_t  fl = udp_frame(f, FW_MAC, PEER_MAC, PEER_IP, FW_IP, PEER_PORT, FW_PORT, m, 32 + len, false);
    if (out) out->assign(f, f + fl);
    peer->send(f, fl);
}

// a transport message on s: the inner packet seq (or a keepalive, seq < 0);
// the frame in *out when asked (for a replay)
static void peer_send_data(sess_t &s, long seq, std::vector<uint8_t> *out = nullptr) {
    uint8_t pt[INNER_LEN];
    if (seq >= 0) inner_packet(pt, true, (uint32_t)seq);
    peer_send_inner(s, pt, seq >= 0 ? INNER_LEN : 0, out);
}

// an ICMP echo (#97) from the peer's inner address to dst, type type, id
// "PG", sequence seq, 8 bytes of data: 36 bytes into pkt
static void ping_packet(uint8_t pkt[36], const uint8_t dst[4], uint8_t type, uint16_t seq) {
    memset(pkt, 0, 36);
    pkt[0] = 0x45; pkt[3] = 36; pkt[8] = 64; pkt[9] = 1;
    memcpy(pkt + 12, PEER_NET, 4);
    memcpy(pkt + 16, dst, 4);
    uint16_t c = csum(pkt, 20);
    pkt[10] = (uint8_t)(c >> 8); pkt[11] = (uint8_t)c;
    uint8_t *icmp = pkt + 20;
    icmp[0] = type; icmp[4] = 'P'; icmp[5] = 'G'; icmp[6] = (uint8_t)(seq >> 8); icmp[7] = (uint8_t)seq;
    for (int i = 8; i < 16; i++) icmp[i] = (uint8_t)(0xE0 + i);
    c = csum(icmp, 16);
    icmp[2] = (uint8_t)(c >> 8); icmp[3] = (uint8_t)c;
}

static void ephemeral(uint8_t e[32]) {
    k_index++;
    for (int i = 0; i < 32; i++) e[i] = (uint8_t)(0x70 + 13 * k_index + i);
}

// message 1 to the firmware: our new initiation (mac2 with a cookie, when given)
static void peer_initiate(const uint8_t *cookie = nullptr) {
    uint8_t e[32], ts[WG_TAI64N_LEN];
    ephemeral(e);
    wg_tai64n(ts, k_time++, 0);
    memset(&hs_init, 0, sizeof(hs_init));
    memcpy(hs_init.remote_static, fw_pub, 32);
    memcpy(hs_init.psk, psk, 32);
    uint32_t idx = 0xA0000000u | k_index;
    if (wg_create_initiation(&peer_id, &hs_init, idx, e, ts, last_init) != 0) {
        check("peer", false, "wg_create_initiation failed");
        return;
    }
    if (cookie) hash(last_init + WG_MSG_INIT_LEN - 16, 16, cookie, 16, last_init, WG_MSG_INIT_LEN - 16);
    peer_send_udp(last_init, sizeof(last_init));
}

// one frame the firmware sent to the peer
static void peer_rx_frame(const std::vector<uint8_t> &f) {
    const uint8_t *ip = &f[14], *u = ip + 20, *m = u + 8;
    // the sniff: the LAN's inner payload ("WGL2", inner_packet) anywhere in
    // a frame on the peer's wire is plaintext that left the tunnel
    for (size_t i = 0; i + 4 <= f.size(); i++) {
        if (memcmp(&f[i], "WGL2", 4) == 0) {
            peer_clear++;
            VPrint("E2E: peer: the LAN's plaintext on its wire (%zu bytes)\n", f.size());
            break;
        }
    }
    // a gratuitous ARP for eth1's address, from its MAC (at boot; 10-net-change:
    // the new ones): the address and MAC kept
    if (f.size() >= 42 && f[12] == 0x08 && f[13] == 0x06 && f[21] == 1 &&
        memcmp(&f[6], &f[22], 6) == 0 && memcmp(&f[28], &f[38], 4) == 0) {
        peer_garp++;
        memcpy(peer_garp_mac, &f[22], 6);
        memcpy(peer_garp_ip, &f[28], 4);
        return;
    }
    if (f.size() < 42 || f[12] != 0x08 || f[13] != 0x00 || ip[9] != 17 ||
        memcmp(ip + 12, FW_IP, 4) != 0 || memcmp(ip + 16, PEER_IP, 4) != 0 ||
        ((u[2] << 8) | u[3]) != PEER_PORT || memcmp(&f[0], PEER_MAC, 6) != 0) {
        n_other++;
        VPrint("E2E: peer: a frame not for it (%zu bytes)\n", f.size());
        return;
    }
    // from the WireGuard port's MAC and UDP port (its address checked above)
    if (memcmp(&f[6], FW_MAC, 6) != 0 || ((u[0] << 8) | u[1]) != FW_PORT) {
        peer_src_bad++;
        VPrint("E2E: peer: a frame from another MAC or UDP port than the device's\n");
    }
    size_t len = ((u[4] << 8) | u[5]) - 8;
    if (len < 4 || 42 + len > f.size()) { n_other++; return; }
    switch (m[0]) {
    case WG_MSG_RESP: {  // the answer to our initiation
        if (len != WG_MSG_RESP_LEN || hs_init.state != WG_HS_INITIATED ||
            wg_consume_response(&peer_id, &hs_init, m) != 0) {
            n_bad++;
            VPrint("E2E: peer: a message 2 it does not take\n");
            return;
        }
        s_prev = s_cur;  // the initiator sends on the new session at once
        memset(&s_cur, 0, sizeof(s_cur));
        s_cur.ok = true;
        s_cur.me = hs_init.local_index;
        s_cur.them = hs_init.remote_index;
        memcpy(s_cur.tx, hs_init.send_key, 32);
        memcpy(s_cur.rx, hs_init.recv_key, 32);
        wg_handshake_wipe(&hs_init);
        n_resp++;
        t_resp = peer->now;
        VPrint("E2E: peer: message 2 taken, session %08x <-> %08x\n", s_cur.me, s_cur.them);
        break;
    }
    case WG_MSG_INIT: {  // the firmware initiates: answer, as a WireGuard responder
        wg_handshake_t hs;
        uint8_t        is[32], ts[WG_TAI64N_LEN], e[32], out[WG_MSG_RESP_LEN];
        memset(&hs, 0, sizeof(hs));
        if (len != WG_MSG_INIT_LEN || wg_consume_initiation(&peer_id, &hs, m, is, ts) != 0 ||
            memcmp(is, fw_pub, 32) != 0) {
            n_bad++;
            VPrint("E2E: peer: a message 1 it does not take\n");
            return;
        }
        memcpy(hs.psk, psk, 32);
        ephemeral(e);
        if (wg_create_response(&hs, 0xB0000000u | k_index, e, out) != 0) { n_bad++; return; }
        memset(&s_next, 0, sizeof(s_next));  // used once the firmware confirms it
        s_next.ok = true;
        s_next.me = hs.local_index;
        s_next.them = hs.remote_index;
        memcpy(s_next.tx, hs.send_key, 32);
        memcpy(s_next.rx, hs.recv_key, 32);
        wg_handshake_wipe(&hs);
        peer_send_udp(out, sizeof(out));
        n_init_rx++;
        t_init_rx = peer->now;
        VPrint("E2E: peer: message 1 from the firmware answered, session %08x <-> %08x\n",
               s_next.me, s_next.them);
        break;
    }
    case WG_MSG_COOKIE:
        if (len == WG_MSG_COOKIE_LEN) memcpy(cookie_msg, m, 64);
        n_cookie++;
        VPrint("E2E: peer: a cookie reply\n");
        break;
    case WG_MSG_DATA: {
        uint32_t r = get32(m + 4);
        sess_t  *s = s_cur.ok && r == s_cur.me ? &s_cur : s_prev.ok && r == s_prev.me ? &s_prev
                   : s_next.ok && r == s_next.me ? &s_next : nullptr;
        uint64_t c = 0;
        for (int i = 0; i < 8; i++) c |= (uint64_t)m[8 + i] << (8 * i);
        uint8_t n[12], pt[1600];
        nonce_of(n, c);
        if (!s || len < 32 || chacha20poly1305_decrypt(pt, s->rx, n, m + 16, len - 32, m + len - 16, NULL, 0) != 0) {
            n_bad++;
            VPrint("E2E: peer: transport data that does not open (receiver %08x)\n", r);
            return;
        }
        if (s == &s_next) {  // the firmware's first packet on it: confirmed
            s_prev = s_cur;
            s_cur = s_next;
            memset(&s_next, 0, sizeof(s_next));
            s = &s_cur;
            VPrint("E2E: peer: session %08x confirmed by the firmware\n", s_cur.me);
        }
        if (len == 32) {
            n_keepalive++;
            t_keepalive = peer->now;
            ka_ctr = c;
            ka_sess = r;
            VPrint("E2E: peer: keepalive, counter %llu, on %08x\n", (unsigned long long)c, r);
            return;
        }
        // ICMP from the device (#97): the echo reply to its ping, from the
        // address pinged to its inner address, as the request was (TTL 255)
        if (len - 32 >= 36 && pt[0] == 0x45 && pt[9] == 1) {
            const uint8_t *icmp = pt + 20;
            bool ok = peer_ping_ip && memcmp(pt + 12, peer_ping_ip, 4) == 0 &&
                      memcmp(pt + 16, PEER_NET, 4) == 0 && pt[3] == 36 && csum(pt, 20) == 0 &&
                      icmp[0] == 0 && icmp[1] == 0 && icmp[4] == 'P' && icmp[5] == 'G' &&
                      csum(icmp, 16) == 0 && icmp[8] == 0xE8 && icmp[15] == 0xEF;
            (ok ? peer_pong_ok : peer_pong_bad)++;
            VPrint("E2E: peer: ICMP through the tunnel, type %d (%s)\n", icmp[0], ok ? "the echo reply" : "bad");
            return;
        }
        long seq = inner_seq(pt, len - 32, false);
        if (seq < 0) { n_bad++; VPrint("E2E: peer: plaintext that is not the LAN's\n"); return; }
        peer_rx[(uint32_t)seq]++;
        peer_rx_sess[(uint32_t)seq] = r;
        peer_rx_ctr[(uint32_t)seq] = c;
        break;
    }
    default:
        n_other++;
    }
}

// idle n clocks, taking what arrives
static void run(uint64_t n) {
    while (n) {
        uint64_t k = n > 50 ? 50 : n;
        peer->idle(k);
        n -= k;
        while (!peer->rx.empty()) {
            std::vector<uint8_t> f = peer->rx.front();
            peer->rx.pop_front();
            peer_rx_frame(f);
        }
    }
}

// idle until cond() or for at most max clocks; true when cond() held
template <class F> static bool run_until(uint64_t max, F cond) {
    uint64_t t0 = peer->now;
    while (!cond()) {
        if (peer->now - t0 >= max) return false;
        run(50);
    }
    return true;
}

// a snapshot of the tables and the firmware's state, over the co-sim HAL
static bool snap(uint64_t max = ms(200000)) {
    hal.pending = 1;
    if (!run_until(max, [] { return hal.pending == 0; })) {
        check("hal", false, "no snapshot: the firmware's main loop did not run");
        return false;
    }
    return true;
}

// ---- the console, over the UART BFM ------------------------------------------------
static uint32_t cli_seen;  // bytes of the firmware's output read so far
static uint32_t cli_count() { return ReadRamWord(CLI_RX_ADDR, 1, MEM_NODE); }
static std::string cli_text(uint32_t from) {
    std::string s;
    uint32_t    n = cli_count();
    for (uint32_t i = from; i < n; i++) s += (char)ReadRamByte(CLI_RX_ADDR + 4 + (i % CLI_RX_SIZE), MEM_NODE);
    return s;
}

// the firmware waits for input: its output ends with a prompt (": " or "# "),
// nothing more came for a while, and it has output at least `least` bytes
// (the line just sent, echoed: the old prompt does not count while the
// firmware is still busy, e.g. with the clock's flash work after its boot)
static bool cli_wait_prompt(uint32_t least = 0, uint64_t max = 12500000) {  // 100 ms
    uint64_t t0 = peer->now;
    uint32_t last = 0xFFFFFFFF;
    uint64_t t_last = 0;
    while (peer->now - t0 < max) {
        run(2000);
        uint32_t n = cli_count();
        if (n != last) { last = n; t_last = peer->now; continue; }
        if (n >= 2 && n >= least && ReadRamWord(CLI_TX_ADDR, 1, MEM_NODE) == 0 && peer->now - t_last >= 20000) {
            char a = (char)ReadRamByte(CLI_RX_ADDR + 4 + ((n - 2) % CLI_RX_SIZE), MEM_NODE);
            char b = (char)ReadRamByte(CLI_RX_ADDR + 4 + ((n - 1) % CLI_RX_SIZE), MEM_NODE);
            if ((a == ':' || a == '#') && b == ' ') return true;
        }
    }
    return false;
}

// one console line (CR added); the firmware's answer up to its next prompt
static std::string cli(const char *line) {
    uint32_t from = cli_count();
    size_t   n = strlen(line);
    for (size_t i = 0; i < n; i++) WriteRamByte(CLI_TX_ADDR + 4 + i, (uint8_t)line[i], MEM_NODE);
    WriteRamByte(CLI_TX_ADDR + 4 + n, '\r', MEM_NODE);
    WriteRamWord(CLI_TX_ADDR, (uint32_t)(n + 1), 1, MEM_NODE);
    if (!cli_wait_prompt(from + (uint32_t)n + 2)) check("cli", false, "no prompt after '%s'", line);
    return cli_text(from);
}

static bool has(const std::string &s, const char *what) { return s.find(what) != std::string::npos; }

// port k's MAC as show_network prints it last in s ("  ethk MAC:   CC:BA:..")
static bool shown_mac(const std::string &s, int k, uint8_t m[6]) {
    char key[16];
    snprintf(key, sizeof(key), "eth%d MAC:", k);
    size_t   i = s.rfind(key);
    unsigned v[6];
    if (i == std::string::npos ||
        sscanf(s.c_str() + i + strlen(key), " %x:%x:%x:%x:%x:%x", &v[0], &v[1], &v[2], &v[3], &v[4],
               &v[5]) != 6) {
        return false;
    }
    for (int j = 0; j < 6; j++) m[j] = (uint8_t)v[j];
    return true;
}

static int count(const std::string &s, const char *what) {
    int n = 0;
    for (size_t i = s.find(what); i != std::string::npos; i = s.find(what, i + 1)) n++;
    return n;
}

// ---- the test ------------------------------------------------------------------------
static uint32_t pseq = 1;   // the peer's next inner sequence number
static uint32_t lseq = 1;   // the LAN's

static bool all_once(const std::map<uint32_t, int> &m, uint32_t from, uint32_t to, uint32_t *lost) {
    *lost = 0;
    bool ok = true;
    for (uint32_t s = from; s < to; s++) {
        auto it = m.find(s);
        if (it == m.end()) { (*lost)++; ok = false; }
        else if (it->second != 1) ok = false;
    }
    return ok;
}

static void test(void) {
    uint8_t fw_priv[32], peer_priv[32];
    char    k64[45];
    for (int i = 0; i < 32; i++) { fw_priv[i] = (uint8_t)(0x10 + i); peer_priv[i] = (uint8_t)(0x40 + i); psk[i] = (uint8_t)(0x90 + i); }
    wg_identity_t fw_id;
    wg_identity_init(&fw_id, fw_priv);
    memcpy(fw_pub, fw_id.pub, 32);
    wg_identity_init(&peer_id, peer_priv);
    VPrint("E2E: scaled time: the firmware's timers run %d times faster (WG_TIME_SCALE)\n", WG_TIME_SCALE);

    // ---- 0: the firmware's set-up, over the console ----
    if (!cli_wait_prompt()) { check("0", false, "the firmware never prompted"); return; }
    std::string a = cli("wg key");
    b64(fw_priv, k64);
    a = cli(k64);
    char pub64[45];
    b64(fw_pub, pub64);
    bool ok = has(a, pub64);
    cli("wg peer add");
    b64(peer_id.pub, k64);
    cli(k64);
    b64(psk, k64);
    cli(k64);
    a = cli("");  // the endpoint: learnt from its handshake
    ok = ok && has(a, "Peer 1 added.");
    // entry, IP, mask, peer, encrypt, interface, gateway (0.0.0.0: directly connected)
    const char *routes[3][7] = {
        {"0", "10.0.0.0", "255.255.255.0", "1", "1", "1", "0.0.0.0"},       // the peer's network: tunnel, eth1
        {"1", "192.168.152.0", "255.255.255.0", "0", "0", "2", "0.0.0.0"},  // the LAN: plain, eth2
        {"63", "0.0.0.0", "0.0.0.0", "0", "0", "0", "0.0.0.0"}};            // the rest: the CPU, last (#118)
    // and Valid: Enter keeps 1 (a free entry is taken)
    for (int r = 0; r < 3; r++) {
        cli("config routes");
        for (int i = 0; i < 7; i++) a = cli(routes[r][i]);
        a = cli("");
        ok = ok && has(a, "Routing table entry updated.") && (r != 0 || has(a, "(WireGuard peer 1)"));
    }
    check("0-config", ok, "wg key (public key %s), wg peer add, 3 routes, over the UART console", pub64);

    // ---- 0n: the ports' addresses (#82): eth2 on the LAN's subnet, eth3 on node 3's ----
    // config network asks for each port's address and mask, the MAC (new
    // one: n), WireGuard's port and UDP port; Enter keeps a value
    const char *net[] = {"", "", "192.168.152.254", "255.255.255.0", "192.168.153.254",
                         "255.255.255.0", "", "", "n", "", ""};
    cli("config network");
    for (const char *l : net) a = cli(l);
    run(ms(1000));
    check("0-net", has(a, "Network configuration updated.") && has(a, "192.168.152.254") &&
          has(a, "eth3 MAC:          CC:BA:CA:CA:00:03") && peer_garp == 1 && lan_garp == 1 &&
          lan_arp_other == 0 && memcmp(peer_garp_mac, FW_MAC, 6) == 0 &&
          memcmp(peer_garp_ip, FW_IP, 4) == 0 && memcmp(lan_garp_mac, FW_MAC2, 6) == 0,
          "config network: eth2 192.168.152.254/24, eth3 192.168.153.254/24, a MAC each; a "
          "gratuitous ARP out of eth1 at boot (the peer got %d) and out of eth2 after (the LAN "
          "host got %d)", peer_garp, lan_garp);

    // ---- 0s: save (#4): the configuration as set above goes to copy A; the
    // bench reads it back from the flash with the firmware's own decoder
    // (cfg_read) and compares it with what it set: our key pair, peer 1 (its
    // key, the preshared key, no endpoint: learnt), the network, the 3 routes ----
    std::string sv = cli("save");
    std::string sc = cli("show config");
    hal.cfg = 1;
    snap(ms(4000000));  // the hook reads the flash: a copy twice, at its real speed
    {
        const net_config_t &nc = hal.cfg_net;
        const uint8_t ip2[4] = {192, 168, 152, 254}, ip3[4] = {192, 168, 153, 254}, m24[4] = {255, 255, 255, 0};
        bool net_ok = hal.cfg_nets == 1 && memcmp(nc.ifc[0].ip, FW_IP, 4) == 0 &&
                      memcmp(nc.ifc[1].ip, ip2, 4) == 0 && memcmp(nc.ifc[1].sub_mask, m24, 4) == 0 &&
                      memcmp(nc.ifc[2].ip, ip3, 4) == 0 && memcmp(nc.mac, FW_MAC, 6) == 0 &&
                      nc.wg_ifc == 1 && nc.wg_port == FW_PORT;
        const auto &p = hal.cfg_peer[0];
        bool peer_ok = hal.cfg_npeers == 1 && p.n == 1 && p.flags == CFG_PF_PSK && p.ka == 0 &&
                       memcmp(p.pub, peer_id.pub, 32) == 0 && memcmp(p.psk, psk, 32) == 0;
        bool rt_ok = hal.cfg_nrt == 3;
        for (int i = 0; i < hal.cfg_nrt && rt_ok; i++) {
            const cfg_route_t &r = hal.cfg_rt[i];
            rt_ok = hal.cfg_rt_r[i] == (i == 2 ? 63 : i) && r.valid == 1 && r.gw == 0 &&
                    (i == 0 ? r.ip == 0x0A000000u && r.encrypt == 1 && r.peer == 1 && r.dst == 1
                     : i == 1 ? r.ip == 0xC0A89800u && r.encrypt == 0 && r.dst == 2
                              : r.ip == 0 && r.mask == 0 && r.encrypt == 0 && r.dst == 0);
        }
        check("0s-save", has(sv, "Saved: copy A, sequence 1, ") && !has(sv, "drop routes") &&
              has(sc, "Configuration: the defaults, no saved configuration") &&
              has(sc, "Unsaved changes: no") && has(sc, "Copy A: valid, sequence 1") &&
              has(sc, "Copy B: empty") && hal.cfg_read_rc == CFG_COPY_VALID && hal.cfg_ids == 1 &&
              memcmp(hal.cfg_priv, fw_priv, 32) == 0 && memcmp(hal.cfg_pub, fw_pub, 32) == 0 &&
              net_ok && peer_ok && rt_ok,
              "save: copy A, sequence 1; read back from the flash with the firmware's decoder: our "
              "key pair, peer 1 (key, psk), the network (eth2, eth3, MAC, WireGuard on eth1), the 3 "
              "routes (route 0 encrypt to peer 1) (network %d, peer %d, routes %d of %d)",
              net_ok, peer_ok, rt_ok, hal.cfg_nrt);
    }

    // ---- 2p: the LAN host finds its gateway: eth2's address, by ARP ----
    lan_ask.push_back(0xC0A898FEu);  // 192.168.152.254: eth2's
    lan_ask.push_back(0xC0A80162u);  // 192.168.1.98: eth1's, asked on eth2
    run_until(ms(5000), [] { return lan_arp_ans >= 1; });
    run(ms(1000));
    lan_ping_ip = FW_IP2;
    lan_ping = 1;
    run_until(ms(5000), [] { return lan_ping_ok + lan_ping_bad >= 1; });
    snap();
    uint64_t lan_mac = mac_num(LAN_MAC);
    int      lw      = nb_way(LAN_IP);
    bool     learnt  = lw >= 0 && nb_mac_of(lw) == lan_mac;
    check("2p-port", lan_arp_ans == 1 && lan_arp_ans_bad == 0 && memcmp(lan_gw_mac, FW_MAC2, 6) == 0 &&
          lan_ping_ok == 1 && lan_ping_bad == 0 && learnt,
          "the LAN host asks for its gateway, eth2's address: answered from eth2's MAC, and the "
          "LAN host learnt from its request (neighbor set %d, way %d); eth1's address asked on "
          "eth2: no answer; a ping of eth2's address: answered from it and eth2's MAC",
          LAN_IP[3] % NET_NBR_SETS, lw);
    // ---- 2d: only a default route through a gateway (#82 review): the LAN
    // host pings eth3's address, which only route 63, 0.0.0.0/0 via the LAN
    // host (a known neighbor) out of eth2, covers. It is ours: to the CPU,
    // answered, not routed back out to the gateway ----
    const char *dflt[2][8] = {
        {"63", "0.0.0.0", "0.0.0.0", "0", "0", "2", "192.168.152.1", ""},  // via the LAN host
        {"63", "0.0.0.0", "0.0.0.0", "0", "0", "0", "0.0.0.0", ""}};       // the CPU again
    bool rt_ok = true;
    cli("config routes");
    for (const char *l : dflt[0]) a = cli(l);
    rt_ok = rt_ok && has(a, "Routing table entry updated.");
    int ping_ok0 = lan_ping_ok, other0 = lan_other;
    lan_ping_ip = FW_IP3;
    lan_ping = 1;
    run_until(ms(5000), [] { return lan_ping_ok + lan_ping_bad >= 2; });
    run(ms(500));
    cli("config routes");
    for (const char *l : dflt[1]) a = cli(l);
    rt_ok = rt_ok && has(a, "Routing table entry updated.");
    check("2d-default", rt_ok && lan_ping_ok == ping_ok0 + 1 && lan_ping_bad == 0 &&
          lan_other == other0,
          "only a default route through the LAN host covers eth3's address: the LAN host's ping "
          "of it reaches the CPU (csr.eth_ip) and is answered from it, not routed back out");

    // forgotten again, so that 2n sees the miss
    a = cli("neighbor clear 192.168.152.1");
    if (!has(a, "Cleared.")) check("2p-port", false, "neighbor clear 192.168.152.1: %s", a.c_str());

    // the clock's boot flash work (rtc.c) runs in the background, at the
    // flash's real speed: steps of up to 1.3 ms, seconds of the scaled
    // timers (on the hardware nothing next to them). The timed tests start
    // once it is done
    bool clk = false;
    for (int i = 0; i < 1000 && !clk; i++) {
        snap();
        clk = hal.clock_ready;
        if (!clk) run(ms(1000));
    }
    if (!clk) check("clock", false, "the clock's boot flash work not done");

    // ---- 1: handshake, the peer initiates ----
    peer_initiate();
    ok = run_until(ms(20000), [] { return n_resp == 1; });  // its first random number prints a line first
    snap();
    int e1 = (int)(s_cur.them & 63), c0 = hal.peer.cur.entry;
    ck_entry_t *k = &hal.ck[e1];
    check("1-handshake", ok && k->local_id == s_cur.them && k->remote_id == s_cur.me &&
          key_is(k->enc, s_cur.rx) && key_is(k->dec, s_cur.tx) &&
          k->remote_ip == 0xC0A80108u && k->remote_port == PEER_PORT && tag_of(e1) == c0 &&
          hal.peer.next.entry == e1 && hal.peer.next.state == WG_KP_PENDING && !hal.peer.live &&
          (int)hal.route_peer_idx[0] == c0 && c0 != e1 && valid_of(e1) && !valid_of(c0),
          "message 2 taken; entry %d (read back over the HAL): local_id %08x, remote_id %08x, both "
          "keys, endpoint, tag %d, valid; next entry, pending; the routes stay on keyless entry %d "
          "(not valid)", e1, k->local_id, k->remote_id, tag_of(e1), c0);

    // ---- 4a: key confirmation: nothing to the peer before its first packet ----
    lan_tx.push_back(lseq++);
    run(ms(1000));
    snap();
    check("4a-confirm-wait", peer_rx.empty() && n_keepalive == 0 && hal.ck[c0].send_cnt == 1 &&
          !hal.peer.live && !valid_of(c0),
          "a LAN packet before confirmation: nothing reaches the peer (dropped on keyless entry %d, "
          "not valid, its send_cnt %llu)", c0, (unsigned long long)hal.ck[c0].send_cnt);

    // ---- 2n: the neighbor table (#82): node 3 to the LAN host, routed out of eth2 ----
    n3_tx.push_back(1);
    bool asked = run_until(ms(20000), [] { return lan_arp_req >= 1; });
    run(ms(2000));  // the LAN host's answer into the table
    n3_tx.push_back(2);
    bool got = run_until(ms(20000), [] { return n3_rx >= 1; });
    snap();
    lw = nb_way(LAN_IP);
    uint64_t nb_mac = nb_mac_of(lw);
    check("2n-neighbor", asked && got && lan_arp_req == 1 && lan_arp_bad == 0 && n3_rx == 1 &&
          lan_mac_bad == 0 && n3_ttl_bad == 0 && lw >= 0 && nb_mac == lan_mac,
          "a plain packet to the LAN host, no MAC for it yet: to the CPU, dropped, one ARP request "
          "(answered); the next one out of eth2 to its MAC (%012llx in neighbor set %d, way %d), "
          "from ours", (unsigned long long)nb_mac, LAN_IP[3] % NET_NBR_SETS, lw);

    // ---- 2x: ingress: a frame to another host's MAC is neither routed nor bridged ----
    n3_tx.push_back(N3_OTHER | 3);
    run(ms(3000));
    int n3_after = n3_rx;
    n3_tx.push_back(4);
    bool got2 = run_until(ms(20000), [] { return n3_rx >= 2; });
    check("2x-ingress", n3_after == 1 && got2 && n3_rx == 2 && lan_mac_bad == 0 && n3_ttl_bad == 0,
          "node 3 to the LAN host, sent to another host's MAC: dropped (the LAN host gets nothing); "
          "the next one, to ours, routed");

    // ---- 2c: two next hops in one set (#94): node 3 to the LAN host's
    // second address, 192.168.152.65, in the set of the first (.1, in use).
    // Its first packet goes to the CPU, which asks for its MAC; the answer
    // takes the set's other way. Then packets to both go out, each to its
    // own MAC, with no CPU in between: no ARP request more, none lost ----
    {
        int n3a = n3_rx, req0 = lan_arp_req;
        n3_tx.push_back(N3_TO2 | 1);
        bool asked2 = run_until(ms(20000), [] { return lan_arp_req2 >= 1; });
        run(ms(2000));  // the answer into the table
        for (uint32_t i = 0; i < 3; i++) {
            n3_tx.push_back(0x20 + i);
            n3_tx.push_back(N3_TO2 | (0x20 + i));
        }
        bool both = run_until(ms(20000), [&] { return n3_rx >= n3a + 3 && n3_rx2 >= 3; });
        run(ms(1000));
        snap();
        int w1 = nb_way(LAN_IP), w2 = nb_way(LAN_IP2);
        std::string sn = cli("show neighbors");
        char l1[64], l2[64];
        snprintf(l1, sizeof(l1), "(set %d, way %d) IP: 192.168.152.1,", LAN_IP[3] % NET_NBR_SETS, w1);
        snprintf(l2, sizeof(l2), "(set %d, way %d) IP: 192.168.152.65,", LAN_IP2[3] % NET_NBR_SETS, w2);
        check("2c-collide", asked2 && both && lan_arp_req2 == 1 && lan_arp_req == req0 &&
              lan_arp_bad == 0 && n3_rx == n3a + 3 && n3_rx2 == 3 && lan_mac_bad == 0 &&
              n3_ttl_bad == 0 && w1 >= 0 && w2 >= 0 && w1 != w2 && nb_mac_of(w1) == lan_mac &&
              nb_mac_of(w2) == mac_num(LAN_MAC2) && has(sn, l1) && has(sn, l2),
              "node 3 to the LAN host's second address (.65, the set of .1): to the CPU, one ARP "
              "request, answered into the set's other way (.1 in way %d, .65 in way %d, show "
              "neighbors); then 3 packets to each out of eth2 to their own MACs, no request more, "
              "none lost", w1, w2);
    }

    // ---- 2a: data peer -> LAN ----
    uint32_t p0 = pseq;
    std::vector<uint8_t> cap[8];
    for (int i = 0; i < 3; i++) { peer_send_data(s_cur, pseq++, &cap[i]); run(ms(100)); }
    run(ms(500));
    uint32_t lost;
    check("2a-peer-to-lan", all_once(lan_rx, p0, pseq, &lost) && lan_other == 0 && lan_mac_bad == 0,
          "%u transport packets (counters 0-2) decrypted by the DPE, forwarded to eth2 (the LAN "
          "host's MAC, ours as source), plaintext checked (%u lost)", pseq - p0, lost);
    snap();
    check("4b-confirmed", hal.peer.live && hal.peer.cur.entry == e1 &&
          (int)hal.route_peer_idx[0] == e1 && tag_of(e1) == e1 && hal.stats.switches == 1 &&
          hal.peer.next.entry == 0,
          "the first data confirms the session: routes and tag on entry %d (switches %u)",
          e1, hal.stats.switches);

    // ---- 2b: data LAN -> peer ----
    uint32_t l0 = lseq;
    for (int i = 0; i < 3; i++) { lan_tx.push_back(lseq++); run(ms(100)); }
    run(ms(500));
    ok = all_once(peer_rx, l0, lseq, &lost);
    for (uint32_t s = l0; s < lseq && ok; s++) ok = peer_rx_sess[s] == s_cur.me && peer_rx_ctr[s] == s - l0;
    check("2b-lan-to-peer", ok && peer_rx.count(1) == 0,
          "%u LAN packets encrypted by the DPE on entry %d (counters 0-2), the peer decrypts and "
          "checks them (%u lost)", lseq - l0, e1, lost);

    // ---- 3: replay ----
    uint64_t t3 = peer->now;
    peer_send_data(s_cur, pseq++);            // counter 3
    run(ms(100));
    peer->send(cap[1].data(), cap[1].size());  // counter 1 again
    run(ms(100));
    s_cur.ctr = 6;
    std::vector<uint8_t> c6, c4;
    peer_send_data(s_cur, pseq + 1, &c6);     // counter 6, seq+1
    run(ms(100));
    s_cur.ctr = 4;
    peer_send_data(s_cur, pseq, &c4);         // counter 4, out of order: in the window
    run(ms(100));
    peer->send(c4.data(), c4.size());         // counter 4 again
    run(ms(100));
    peer->send(c6.data(), c6.size());         // counter 6 again
    pseq += 2;
    s_cur.ctr = 7;
    run(ms(500));
    snap();
    ok = all_once(lan_rx, p0, pseq, &lost);
    check("3-replay", ok && hal.ck[e1].recv_cnt == 6 && hal.ck[e1].recv_win == 0x7D,
          "counters 3, 1 (replay), 6, 4 (late), 4 and 6 (replays): the replays are dropped, each "
          "packet forwarded once (%u lost); recv_cnt %llu, recv_win 0x%llx (want 6, 0x7d)",
          lost, (unsigned long long)hal.ck[e1].recv_cnt, (unsigned long long)hal.ck[e1].recv_win);

    // ---- 5a: a keepalive after KEEPALIVE_TIMEOUT of receive only ----
    ok = run_until(ms(15000), [] { return n_keepalive == 1; });
    double dt = (double)(t_keepalive - t3) * WG_TIME_SCALE / 125000.0;
    uint64_t want_ctr = 3;  // the LAN's 3 packets on this entry
    snap();
    check("5a-keepalive", ok && dt >= KEEPALIVE_TIMEOUT_MS && dt < KEEPALIVE_TIMEOUT_MS + 1000 &&
          ka_ctr == want_ctr && ka_sess == s_cur.me && hal.ck[e1].send_cnt == want_ctr + 1 &&
          hal.stats.keepalive_tx == 1,
          "data in, nothing out: a keepalive %.0f ms after (KEEPALIVE_TIMEOUT %u), its counter %llu "
          "taken from send_cnt (now %llu)", dt, KEEPALIVE_TIMEOUT_MS, (unsigned long long)ka_ctr,
          (unsigned long long)hal.ck[e1].send_cnt);

    // ---- 4c: a rekey by the peer, with data both ways through the overlap ----
    uint32_t p1 = pseq, l1 = lseq;
    bool initiated = false, old_late = false;
    uint64_t t_hs2 = 0;
    sess_t old = s_cur;
    for (int i = 0; i < 24; i++) {  // a packet each way every 250 ms, 6 s
        if (i == 4) { peer_initiate(); initiated = true; }
        if (initiated && n_resp == 2 && !t_hs2) t_hs2 = peer->now;
        peer_send_data(s_cur, pseq++);  // on the new session once message 2 came
        lan_tx.push_back(lseq++);
        if (n_resp == 2 && i == 20 && !old_late) {  // late on the old keys, after the switch
            peer_send_data(s_prev, pseq++);
            old_late = true;
        }
        run(ms(250));
    }
    run(ms(500));
    snap();
    int e2 = (int)(s_cur.them & 63);
    uint32_t lost_l = 0, lost_p = 0;
    bool ok_l = all_once(lan_rx, p1, pseq, &lost_l), ok_p = all_once(peer_rx, l1, lseq, &lost_p);
    int on_old = 0, on_new = 0;
    for (uint32_t s = l1; s < lseq; s++) {
        if (peer_rx_sess[s] == old.me) on_old++;
        else if (peer_rx_sess[s] == s_cur.me) on_new++;
    }
    check("4c-rekey-peer", n_resp == 2 && old_late && ok_l && ok_p && e2 != e1 && on_old > 0 &&
          on_new > 0 && hal.peer.cur.entry == e2 && hal.peer.prev.entry == e1 &&
          (int)hal.route_peer_idx[0] == e2 && tag_of(e1) == e2 && tag_of(e2) == e2 &&
          hal.stats.switches == 2,
          "rekey from the peer under traffic: %u packets to the LAN (one late on the old keys after "
          "the switch), %u to the peer (%d on the old session, %d on the new), none lost or dropped "
          "at the AllowedIPs check (lost %u, %u); routes and both tags on entry %d, old entry %d kept",
          pseq - p1, lseq - l1, on_old, on_new, lost_l, lost_p, e2, e1);

    // ---- 4d: the old entry is kept (Linux's previous keypair) ----
    run(ms(2 * REKEY_TIMEOUT_MS));
    uint32_t pd = pseq;
    peer_send_data(s_prev, pseq++);  // late on the old keys, 10 s without data on them
    run(ms(500));
    snap();
    check("4d-keep", hal.peer.prev.entry == e1 && hal.stats.retired == 0 &&
          hal.ck[e1].local_id == old.them && lan_rx.count(pd) == 1,
          "old entry %d kept %u ms without data (until the next switch or its REJECT_AFTER_TIME): "
          "a packet on its keys still decrypts", e1, 2 * REKEY_TIMEOUT_MS);

    // ---- 5c: REJECT_AFTER_TIME ----
    // config cryptokeys on the session's entry, its prompts open over
    // REJECT_AFTER_TIME (5d, #102): the timers run while ask() waits
    int      init_pre = n_init_rx;
    uint64_t t_rej = t_hs2 + ms(REJECT_AFTER_TIME_MS + 1000);
    cli("config cryptokeys");
    char e2s[8];
    snprintf(e2s, sizeof(e2s), "%d", e2);
    std::string ck = cli(e2s);  // the next prompt stays open
    if (peer->now < t_rej) run(t_rej - peer->now);
    snap();
    ok = hal.stats.rejected == 1 && !hal.peer.live && hal.ck[e2].local_id == 0 &&
         key_is(hal.ck[e2].enc, nullptr) && key_is(hal.ck[e2].dec, nullptr) && !valid_of(e2);
    // ---- 5d: the prompts answered after the keys left: the entry is not
    // written back (nor its counters reset): Enter for each field, a key
    // for each key prompt, "y" to reset the counters ----
    const std::string key_ask = "base64 (Enter: 8 hex words): ";
    b64(peer_priv, k64);
    for (int i = 0; i < 20 && !has(ck, "written.") && !has(ck, "updated."); i++) {
        bool key = ck.size() >= key_ask.size() &&
                   ck.compare(ck.size() - key_ask.size(), key_ask.size(), key_ask) == 0;
        bool cnt = has(ck, "counters? (y/n)");
        ck = cli(key ? k64 : cnt ? "y" : "");
    }
    snap();
    check("5d-prompt-guard", has(ck, "Entry changed during the prompts; not written.") &&
          hal.ck[e2].local_id == 0 && key_is(hal.ck[e2].enc, nullptr) && key_is(hal.ck[e2].dec, nullptr) &&
          !valid_of(e2),
          "config cryptokeys on entry %d, its prompts open while REJECT_AFTER_TIME cleared its keys "
          "(the timers ran during ask()); answered after: nothing written back, still not valid", e2);
    // the old entry went at its own REJECT_AFTER_TIME, before
    bool old_gone = hal.peer.prev.entry == 0 && hal.stats.retired == 1 && hal.ck[e1].local_id == 0 &&
                    key_is(hal.ck[e1].enc, nullptr) && key_is(hal.ck[e1].dec, nullptr) && !valid_of(e1);
    uint32_t pr = pseq;
    peer_send_data(s_cur, pseq++);
    run(ms(300));
    ok = ok && lan_rx.count(pr) == 0;
    uint32_t lr = lseq;
    int init0 = n_init_rx, ka0 = n_keepalive;
    lan_tx.push_back(lseq++);
    bool quiet = init0 == init_pre;  // no initiation of its own before the LAN packet
    bool init_ok = run_until(ms(20000), [&] { return n_init_rx == init0 + 1; });
    uint64_t t_hs3 = peer->now;
    snap();
    check("5c-reject", ok && old_gone && quiet && init_ok && peer_rx.count(lr) == 0 && hal.stats.tx_init >= 1,
          "%u ms after the handshake the keys left entry %d and its valid bit (rejected %u; old "
          "entry %d retired at its own): the peer's data is dropped; a LAN packet is dropped (no "
          "session) but counted in send_cnt, and the firmware initiates a handshake", REJECT_AFTER_TIME_MS, e2,
          hal.stats.rejected, e1);

    // ---- 4e: the firmware as initiator: switch on message 2, its keepalive confirms ----
    ok = run_until(ms(20000), [&] { return n_keepalive == ka0 + 1; });
    snap();
    int e3 = hal.peer.cur.entry;
    check("4e-initiator", ok && ka_sess == s_cur.me && hal.peer.live && (int)hal.route_peer_idx[0] == e3 &&
          (hal.peer.tm & WG_TM_INITIATOR) && hal.ck[e3].local_id == s_cur.them,
          "the firmware's initiation answered: it installs entry %d on message 2 and its keepalive "
          "confirms the session to the peer", e3);

    // ---- 5b: REKEY_AFTER_TIME, the firmware initiator, traffic both ways ----
    uint32_t p2 = pseq, l2 = lseq;
    int      i0 = n_init_rx;
    uint64_t t_rk = 0;
    uint32_t me3 = s_cur.me;
    while (peer->now - t_hs3 < ms(REKEY_AFTER_TIME_MS + 6000)) {
        lan_tx.push_back(lseq++);
        run(ms(100));
        peer_send_data(s_cur, pseq++);
        run(ms(1900));
        if (!t_rk && n_init_rx > i0) t_rk = t_init_rx;
    }
    run(ms(500));
    double rk = (double)(t_rk - t_hs3) * WG_TIME_SCALE / 125000.0;
    ok_l = all_once(lan_rx, p2, pseq, &lost_l);
    ok_p = all_once(peer_rx, l2, lseq, &lost_p);
    check("5b-rekey-time", t_rk && rk >= REKEY_AFTER_TIME_MS && rk < REKEY_AFTER_TIME_MS + 3000 &&
          n_init_rx == i0 + 1 && s_cur.me != me3 && peer_rx_sess[lseq - 1] == s_cur.me && ok_l && ok_p,
          "the firmware rekeys %.0f ms after its handshake (REKEY_AFTER_TIME %u) while it sends; "
          "data goes on on the new session, none lost (%u, %u)", rk, REKEY_AFTER_TIME_MS, lost_l, lost_p);

    // ---- 7: the peer answers only with keepalives (#92) ----
    // The firmware initiates (wg initiate) and confirms with its keepalive;
    // the peer then sends nothing but keepalives, while the LAN sends to it.
    // The data plane hands them to the CPU, which checks them: the first one
    // confirms the session to the firmware (no more confirmation keepalives),
    // and they count as received, so no "sent, nothing back" handshake after
    // 15 s. A replayed keepalive is dropped (counted as a replay)
    {
        int i7 = n_init_rx, ka7 = n_keepalive;
        cli("wg initiate");
        a = cli("1");
        ok = has(a, "Handshake initiation sent.") &&
             run_until(ms(20000), [&] { return n_init_rx == i7 + 1 && n_keepalive == ka7 + 1; });
        snap();
        int      e7 = hal.peer.cur.entry;
        bool     waiting = ok && ka_sess == s_cur.me && (hal.peer.tm & WG_TM_CONFIRM) &&
                           hal.ck[e7].local_id == s_cur.them;
        uint32_t kr0 = hal.stats.keepalive_rx, dr0 = hal.stats.drop_replay, rk0 = hal.stats.rekeys;
        uint32_t l7 = lseq;
        int      i7b = n_init_rx, ka7b = n_keepalive, sent_ka = 0;
        std::vector<uint8_t> first;
        uint64_t t7 = peer->now;
        while (peer->now - t7 < ms(25000)) {  // 25 s: the LAN every 1 s, the peer's keepalive every 3 s
            if (sent_ka * 3000.0 <= (double)(peer->now - t7) * WG_TIME_SCALE / 125000.0) {
                peer_send_data(s_cur, -1, sent_ka == 0 ? &first : nullptr);
                sent_ka++;
            }
            lan_tx.push_back(lseq++);
            run(ms(1000));
        }
        peer->send(first.data(), first.size());  // counter 0 again
        run(ms(500));
        snap();
        uint64_t want_win = sent_ka >= 64 ? ~0ull : (1ull << sent_ka) - 1;
        ok = all_once(peer_rx, l7, lseq, &lost);
        check("7-keepalive-only", waiting && ok && !(hal.peer.tm & WG_TM_CONFIRM) &&
              n_init_rx == i7b && hal.stats.rekeys == rk0 && n_keepalive == ka7b &&
              hal.stats.keepalive_rx == kr0 + (uint32_t)sent_ka && hal.stats.drop_replay == dr0 + 1 &&
              hal.ck[e7].recv_cnt == (uint64_t)(sent_ka - 1) && hal.ck[e7].recv_win == want_win,
              "firmware initiation (entry %d); the peer sends only keepalives (%d in 25 s, the LAN "
              "%u packets to it, %u lost): the first confirms the session, all count as received (no "
              "new handshake, rekeys %u), no keepalive back; one replayed: dropped (replays %u -> %u); "
              "recv_cnt %llu, recv_win 0x%llx", e7, sent_ka, lseq - l7, lost, hal.stats.rekeys - rk0,
              dr0, hal.stats.drop_replay, (unsigned long long)hal.ck[e7].recv_cnt,
              (unsigned long long)hal.ck[e7].recv_win);
    }

    // ---- 6: a cookie reply under load (wg load on, over the console) ----
    a = cli("wg load on");
    int ck0 = n_cookie, r0 = n_resp;
    peer_initiate();
    ok = run_until(ms(20000), [&] { return n_cookie == ck0 + 1; });
    // the cookie: XChaCha20-Poly1305 under HASH("cookie--" || its public key),
    // the AAD our mac1; then mac2 = MAC(cookie, message up to mac2)
    uint8_t ckey[32], cookie[16];
    blake2s_ctx bc;
    blake2s_init(&bc, 32, NULL, 0);
    blake2s_update(&bc, "cookie--", 8);
    blake2s_update(&bc, fw_pub, 32);
    blake2s_final(&bc, ckey);
    bool opened = ok && get32(cookie_msg + 4) == (0xA0000000u | k_index) &&
                  xchacha20poly1305_decrypt(cookie, ckey, cookie_msg + 8, cookie_msg + 32, 16, cookie_msg + 48,
                                            last_init + WG_MSG_INIT_LEN - 32, 16) == 0;
    bool resp = false;
    if (opened) {
        peer_initiate(cookie);
        resp = run_until(ms(20000), [&] { return n_resp == r0 + 1; });
    }
    snap();
    check("6-cookie", ok && opened && resp && hal.stats.cookie_tx >= 1 && n_resp == r0 + 1,
          "under load (wg load on) an initiation without mac2 gets a cookie reply, the peer opens it, "
          "and its next initiation with mac2 is answered (cookie_tx %u)", hal.stats.cookie_tx);
    cli("wg load auto");

    // ---- 8: a keepalive confirms a responder session (#92) ----
    // The session of 6, the peer's: pending in the firmware (the routes stay
    // on the old entry) until the first packet on it, here a keepalive
    snap();
    int      e8 = (int)(s_cur.them & 63);
    bool     pending = resp && hal.peer.next.entry == e8 && hal.peer.next.state == WG_KP_PENDING;
    uint32_t sw8 = hal.stats.switches;
    peer_send_data(s_cur, -1);
    run(ms(1000));
    snap();
    check("8-keepalive-confirms", pending && hal.peer.cur.entry == e8 && hal.peer.next.entry == 0 &&
          (int)hal.route_peer_idx[0] == e8 && hal.stats.switches == sw8 + 1,
          "the peer's new session (entry %d) pending in the firmware; its keepalive alone confirms it: "
          "the routes switch to it (switches %u)", e8, hal.stats.switches);

    // ---- 9: input lost (#102): "help", then at once, unpaced, a burst of
    // 100 bytes, more than the RX FIFO's 64, while the firmware prints the
    // help (about 1.5 KB) and reads nothing: bytes lost. The firmware drops
    // what it holds, says "input lost" with a new prompt; the next command
    // works ----
    std::string burst = "help\r" + std::string(100, 'x');
    uint32_t    from9 = cli_count();
    for (size_t i = 0; i < burst.size(); i++) WriteRamByte(CLI_TX_ADDR + 4 + i, (uint8_t)burst[i], MEM_NODE);
    WriteRamWord(CLI_TX_ADDR, (uint32_t)burst.size() | CLI_UNPACED, 1, MEM_NODE);
    bool        prompt9 = cli_wait_prompt(from9 + 1000);
    std::string out9 = cli_text(from9);
    const std::string lost9 = "\r\ninput lost\r\n(wireguard-fpga)# ";  // how out9 ends
    a = cli("show drops");
    check("9-input-lost", prompt9 && has(out9, "Available commands:") && count(out9, "input lost") == 1 &&
          out9.size() >= lost9.size() && out9.compare(out9.size() - lost9.size(), lost9.size(), lost9) == 0 &&
          !has(out9, "xx") && has(a, "Frames the data plane dropped:") && !has(a, "Unknown command") &&
          !has(a, "input lost"),
          "a 100-byte burst while the firmware prints the help overflows its 64-byte RX FIFO: "
          "\"input lost\" once, the burst dropped, a new prompt; the next command (show drops) works");

    // ---- 10: config network moves a live session's local end (#88): the
    // WireGuard address, its UDP port and the MAC (a new one); set_wg_addr()
    // rewrites the installed sessions' local MAC, address and port, their
    // peer tag kept. Last: the other checks keep the old addresses ----
    // a fresh session first (the one of 6 nears REJECT_AFTER_TIME)
    int r10 = n_resp;
    peer_initiate();
    bool hs10 = run_until(ms(20000), [&] { return n_resp == r10 + 1; });
    peer_send_data(s_cur, pseq++);  // confirms it
    run(ms(500));
    int e10 = (int)(s_cur.them & 63);
    hal.ck_also = e10;
    snap();
    bool live10 = hs10 && hal.peer.cur.entry == e10 && tag_of(e10) == e10;
    const char *net10[] = {"192.168.1.99", "", "", "", "", "", "", "", "y", "", "51821"};
    int         garp0 = peer_garp, lgarp0 = lan_garp;
    cli("config network");
    for (const char *l : net10) a = cli(l);
    uint8_t mac1[6], mac2[6], mac3[6];
    bool    shown = has(a, "Network configuration updated.") && shown_mac(a, 1, mac1) &&
                 shown_mac(a, 2, mac2) && shown_mac(a, 3, mac3) && memcmp(mac1, FW_MAC, 6) != 0;
    run(ms(500));
    bool garps = peer_garp == garp0 + 1 && memcmp(peer_garp_mac, mac1, 6) == 0 &&
                 peer_garp_ip[3] == 99 && lan_garp == lgarp0 + 1 &&
                 memcmp(lan_garp_mac, mac2, 6) == 0 && memcmp(lan_gw_mac, mac2, 6) == 0;
    // the peer sends to the new endpoint (its MAC from the gratuitous ARP)
    memcpy(FW_MAC, mac1, 6);
    memcpy(FW_MAC2, mac2, 6);
    memcpy(FW_MAC3, mac3, 6);
    FW_IP[3] = 99;
    FW_PORT  = 51821;
    uint32_t p10 = pseq, l10 = lseq;
    int      other10 = n_other, src10 = peer_src_bad, bad10 = n_bad, macbad10 = lan_mac_bad;
    for (int i = 0; i < 3; i++) {
        peer_send_data(s_cur, pseq++);
        lan_tx.push_back(lseq++);
        run(ms(100));
    }
    run(ms(500));
    snap();
    uint32_t lost_p10 = 0, lost_l10 = 0;
    ok = all_once(lan_rx, p10, pseq, &lost_l10) && all_once(peer_rx, l10, lseq, &lost_p10);
    for (uint32_t s = l10; s < lseq && ok; s++) ok = peer_rx_sess[s] == s_cur.me;
    ck_entry_t *k10 = &hal.ck[e10];
    // the MAC: bits 15:0 of word 0 (bit 24 is the valid bit, #105)
    uint64_t    lmac = ((uint64_t)(k10->local_mac_hi & 0xFFFF) << 32) | k10->local_mac_lo, nmac = 0;
    for (int i = 0; i < 6; i++) nmac = (nmac << 8) | mac1[i];
    bool entry10 = lmac == nmac && valid_of(e10) && k10->local_ip == 0xC0A80163u &&
                   (k10->local_port & 0xFFFF) == 51821 && tag_of(e10) == e10 &&
                   hal.peer.cur.entry == e10 && (int)hal.route_peer_idx[0] == e10;
    check("10-net-change", live10 && shown && garps && ok && entry10 && n_other == other10 &&
          peer_src_bad == src10 && n_bad == bad10 && lan_mac_bad == macbad10,
          "config network on a live session (entry %d): eth1 192.168.1.99, UDP port 51821, a new "
          "MAC (%012llx), a gratuitous ARP each out of eth1 and eth2; the peer's data to the new "
          "endpoint decrypts to the LAN (%u lost), the LAN's reaches the peer from the new MAC, "
          "address and port (%u lost); the entry holds the new local MAC, address and port, tag %d",
          e10, (unsigned long long)nmac, lost_l10, lost_p10, tag_of(e10));

    // ---- 11: erase config (#4): asked, then both copies erased; the
    // running configuration stays (the session too) ----
    a = cli("erase config");
    bool asked11 = has(a, "(y/n)");
    a = cli("y");
    std::string sc11 = cli("show config");
    hal.cfg = 2;
    snap(ms(4000000));  // 16 KiB at the flash's real speed (10 MHz SPI)
    check("11-erase", asked11 && has(a, "Erased: no saved configuration") && has(sc11, "Copy A: empty") &&
          has(sc11, "Copy B: empty") && has(sc11, "Unsaved changes: yes") && hal.cfg_ff &&
          hal.copies[0].state == CFG_COPY_EMPTY && hal.copies[1].state == CFG_COPY_EMPTY &&
          hal.peer.used,
          "erase config (y): both copies read 0xFF (16 KiB), show config: both empty, unsaved "
          "changes; the running configuration stays (peer 1)");

    // ---- 2t: TTL (#93), last, so the other checks' counters stay as they
    // were: what the device routes leaves with its TTL 1 lower (checked all
    // along); TTL 0 or 1, expired ----
    {
        auto num = [](const std::string &t, const char *label) -> long {
            size_t i = t.rfind(label);
            return i == std::string::npos ? -1 : strtol(t.c_str() + i + strlen(label), nullptr, 10);
        };
        cli("clear drops");
        // a fresh session first (the one of 10 timed out during 11)
        int  rt = n_resp;
        peer_initiate();
        bool hs = run_until(ms(20000), [&] { return n_resp == rt + 1; });
        peer_send_data(s_cur, pseq++);  // confirms it
        run(ms(500));
        // through the tunnel: the LAN's packet with TTL 2 reaches the peer
        // with inner TTL 1; the peer's with inner TTL 1 is dropped (counted),
        // never to the CPU in the clear
        uint32_t lt = SEQ_TTL2 | lseq++, pt = SEQ_TTL1 | pseq++;
        lan_tx.push_back(lt);
        bool ok_d = run_until(ms(20000), [&] { return peer_rx.count(lt) == 1; });
        int  te2 = n3_te_ok + n3_te_bad, other2 = lan_other, bad2 = n_bad;
        peer_send_data(s_cur, pt);
        run(ms(2000));
        a = cli("show drops");
        bool ok_e = hs && num(a, "TTL expired:") == 1 && num(a, "Time Exceeded sent:") == 0 &&
                    lan_rx.count(pt) == 0 && n3_te_ok + n3_te_bad == te2 && lan_other == other2 &&
                    n_bad == bad2;
        // node 3 to the LAN host with TTL 2: it arrives with 1
        int n3a = n3_rx;
        n3_tx.push_back(N3_TTL2 | 1);
        bool ok_a = run_until(ms(20000), [&] { return n3_rx == n3a + 1; }) && n3_ttl_bad == 0;
        // with TTL 1: dropped; node 3 gets an ICMP Time Exceeded from eth3's
        // address quoting it, nothing reaches the LAN host
        int te0 = n3_te_ok;
        n3_tx.push_back(N3_TTL1 | 2);
        bool ok_b = run_until(ms(20000), [&] { return n3_te_ok + n3_te_bad == te0 + 1; });
        run(ms(1000));
        ok_b = ok_b && n3_te_ok == te0 + 1 && n3_te_bad == 0 && n3_rx == n3a + 1;
        // 20 at once: the data plane hands the CPU at most its bucket's 16
        // (lkup_pkg TTL_RATE_BURST), the rest dropped (ttl); the CPU answers at
        // most its own 10 (NET_ICMP_TE_BURST), the rest counted
        a = cli("show drops");
        long ttl0 = num(a, "TTL expired:"), sent0 = num(a, "Time Exceeded sent:"),
             lim0 = num(a, "Time Exceeded not sent:");
        int  te1 = n3_te_ok;
        for (uint32_t i = 0; i < 20; i++) n3_tx.push_back(N3_TTL1 | (0x10 + i));
        long d_ttl = 0, d_sent = 0, d_lim = 0;
        for (int i = 0; i < 20 && d_ttl + d_sent + d_lim < 20; i++) {
            run(ms(5000));
            a = cli("show drops");
            d_ttl  = num(a, "TTL expired:") - ttl0;
            d_sent = num(a, "Time Exceeded sent:") - sent0;
            d_lim  = num(a, "Time Exceeded not sent:") - lim0;
        }
        run(ms(1000));
        bool ok_c = ttl0 == 1 && sent0 == 1 && lim0 == 0 && d_ttl + d_sent + d_lim == 20 &&
                    d_sent + d_lim <= 16 && d_ttl >= 4 && d_sent >= 1 && d_sent <= 10 &&
                    n3_te_ok == te1 + d_sent && n3_te_bad == 0 && n3_rx == n3a + 1;
        check("2t-ttl", ok_a && ok_b && ok_c && ok_d && ok_e,
              "node 3 to the LAN host with TTL 2: arrives with 1 (%d); with TTL 1: dropped, an ICMP "
              "Time Exceeded from eth3's address quoting it (%d); 20 at once: %ld dropped in the data "
              "plane (its bucket), %ld answered, %ld over the CPU's budget (%d); the LAN's TTL 2 "
              "reaches the peer with inner TTL 1 (%d); the peer's inner TTL 1 dropped and counted (%d)",
              ok_a, ok_b, d_ttl, d_sent, d_lim, ok_c, ok_d, ok_e);
    }

    // ---- 2w: pings through the tunnel (#97): the peer pings eth2's address;
    // the data plane hands the decrypted echo request to the CPU with its
    // peer (tid), the reply goes back encrypted to it (the egress lookup
    // sends it only through an encrypt route to that peer). Anything else to
    // us through the tunnel stays dropped and counted ----
    {
        auto num = [](const std::string &t, const char *label) -> long {
            size_t i = t.rfind(label);
            return i == std::string::npos ? -1 : strtol(t.c_str() + i + strlen(label), nullptr, 10);
        };
        cli("clear drops");
        int     other0 = n_other, lother0 = lan_other, bad0 = n_bad;
        uint8_t pkt[INNER_LEN];
        peer_ping_ip = FW_IP2;
        for (uint16_t q = 1; q <= 2; q++) {
            ping_packet(pkt, FW_IP2, 8, q);
            peer_send_inner(s_cur, pkt, 36);
            run(ms(200));
        }
        bool pong = run_until(ms(20000), [] { return peer_pong_ok + peer_pong_bad >= 2; });
        run(ms(500));
        // an echo reply and a UDP packet to eth2's address: dropped (own)
        ping_packet(pkt, FW_IP2, 0, 3);
        peer_send_inner(s_cur, pkt, 36);
        uint32_t pw = pseq++;
        inner_packet(pkt, true, pw);
        memcpy(pkt + 16, FW_IP2, 4);  // to us (its checksums no longer right: dropped all the same)
        peer_send_inner(s_cur, pkt, INNER_LEN);
        run(ms(2000));
        std::string a2 = cli("show drops");
        check("2w-ping", pong && peer_pong_ok == 2 && peer_pong_bad == 0 &&
              num(a2, "Through the tunnel to us:") == 2 && n_other == other0 &&
              lan_other == lother0 && n_bad == bad0 && lan_rx.count(pw) == 0,
              "the peer pings eth2's address twice through the tunnel: two echo replies, encrypted "
              "to it, from that address (%d right, %d bad); nothing in the clear; an echo reply and "
              "a UDP packet to that address through the tunnel: dropped and counted (%ld)",
              peer_pong_ok, peer_pong_bad, num(a2, "Through the tunnel to us:"));
    }

    // ---- 2h: the IPv4 header checksum (#106): node 3's packet to the LAN
    // host and the peer's to the LAN, each with its header checksum wrong,
    // are dropped in the data plane and counted (show drops reads
    // csr.dpe_drops.csum); nothing reaches the LAN host or the CPU. Then a
    // right one from node 3 arrives ----
    {
        auto num = [](const std::string &t, const char *label) -> long {
            size_t i = t.rfind(label);
            return i == std::string::npos ? -1 : strtol(t.c_str() + i + strlen(label), nullptr, 10);
        };
        cli("clear drops");
        int     n3a = n3_rx, lother0 = lan_other, bad0 = n_bad, te0 = n3_te_ok + n3_te_bad;
        uint8_t pkt[INNER_LEN];
        n3_tx.push_back(N3_BADCS | 1);
        uint32_t pc = pseq++;
        inner_packet(pkt, true, pc);
        pkt[11] ^= 0x01;  // its IPv4 header checksum
        peer_send_inner(s_cur, pkt, INNER_LEN);
        run(ms(2000));
        std::string a3 = cli("show drops");
        long        cs = num(a3, "Bad IPv4 header checksum:");
        bool        none = n3_rx == n3a && lan_rx.count(pc) == 0 && lan_other == lother0 &&
                    n_bad == bad0 && n3_te_ok + n3_te_bad == te0;
        n3_tx.push_back(5);
        bool good = run_until(ms(20000), [&] { return n3_rx == n3a + 1; }) && n3_ttl_bad == 0;
        check("2h-csum", cs == 2 && none && good,
              "node 3's packet to the LAN host and the peer's through the tunnel, each with a bad "
              "IPv4 header checksum: dropped and counted (%ld, want 2), nothing delivered (%d); a "
              "right one from node 3 arrives (%d)",
              cs, none, good);
    }

    // ---- 2g: a gateway needs an address (#96): config routes refuses a
    // route to a gateway out of eth4 (no address); out of eth2 it is taken,
    // then freed again ----
    {
        const char *rt4[] = {"20", "10.20.0.0", "255.255.0.0", "0", "0", "4", "10.20.0.1", ""};
        const char *rt2[] = {"20", "10.20.0.0", "255.255.0.0", "0", "0", "2", "192.168.152.1", ""};
        const char *rt0[] = {"20", "10.20.0.0", "255.255.0.0", "0", "0", "2", "192.168.152.1", "0"};
        std::string g4, g2, g0;
        cli("config routes");
        for (const char *l : rt4) g4 = cli(l);
        std::string sr4 = cli("show routes");
        cli("config routes");
        for (const char *l : rt2) g2 = cli(l);
        cli("config routes");
        for (const char *l : rt0) g0 = cli(l);
        std::string sr0 = cli("show routes");
        check("2g-gateway", has(g4, "Routing table entry not updated: eth4 has no IP address") &&
              !has(sr4, "(20)") && has(g2, "Routing table entry updated.") &&
              has(g0, "Routing table entry updated.") && !has(sr0, "(20)"),
              "config routes: a gateway out of eth4, which has no address, refused (not in show "
              "routes); out of eth2 taken; freed again");
    }

    // ---- 2o: the first match must be the longest prefix (#118): config
    // routes refuses a route inside route 0 (10.0.0.0/24) after it, the LAN
    // route's prefix again, and 10.0.0.0/8 before a /16 inside it (route 30,
    // taken for this); then route 30 freed with 10.0.0.0/8 typed in: freeing
    // is always allowed ----
    {
        const char *in0[] = {"20", "10.0.0.128", "255.255.255.128", "0", "0", "2", "0.0.0.0", ""};
        const char *dup[] = {"20", "192.168.152.0", "255.255.255.0", "0", "0", "2", "0.0.0.0", ""};
        const char *r30[] = {"30", "10.30.0.0", "255.255.0.0", "0", "0", "2", "0.0.0.0", ""};
        const char *r8[]  = {"20", "10.0.0.0", "255.0.0.0", "0", "0", "2", "0.0.0.0", ""};
        const char *f30[] = {"30", "10.0.0.0", "255.0.0.0", "", "", "", "", "0"};
        std::string o1, o2, o3, o4, o5;
        cli("config routes");
        for (const char *l : in0) o1 = cli(l);
        cli("config routes");
        for (const char *l : dup) o2 = cli(l);
        cli("config routes");
        for (const char *l : r30) o3 = cli(l);
        cli("config routes");
        for (const char *l : r8) o4 = cli(l);
        cli("config routes");
        for (const char *l : f30) o5 = cli(l);
        std::string sr = cli("show routes");
        check("2o-order", has(o1, "not updated: entry 0 (10.0.0.0/24) comes first") &&
              has(o1, "No entry is in order") && has(o2, "not updated: entry 1 has the same") &&
              has(o3, "Routing table entry updated.") &&
              has(o4, "not updated: entry 30 (10.30.0.0/16) comes after") &&
              has(o4, "In order: entry 31 to 62 ") && has(o5, "Routing table entry updated.") &&
              !has(sr, "(20)") && !has(sr, "(30)"),
              "config routes refuses 10.0.0.128/25 after route 0 (10.0.0.0/24), the LAN route's "
              "prefix again, 10.0.0.0/8 before route 30 (10.30.0.0/16: entries 31 to 62 named); "
              "route 30 freed with that /8 typed in");
    }

    // ---- 2o-auto: config routes without an index (#118): the CPU picks a
    // free entry in order. With routes 0 (10.0.0.0/24), 1 (the LAN) and 63
    // (the default route): 10.40.0.0/16 (Enter) at 32, 10.40.1.0/24 (auto)
    // before it at 9, 10.0.0.0/8 after both and route 0 at 54, 10.40.1.7/32
    // before the /24 at 2; 10.0.0.128/25 inside route 0 has no place before
    // it: refused, entry 0 named; an index not 0-63 and auto with Valid 0
    // refused. Then the four freed by index ----
    {
        const char *add[4][8] = {
            {"", "10.40.0.0", "255.255.0.0", "0", "0", "2", "0.0.0.0", ""},
            {"auto", "10.40.1.0", "255.255.255.0", "0", "0", "2", "0.0.0.0", ""},
            {"", "10.0.0.0", "255.0.0.0", "0", "0", "2", "0.0.0.0", ""},
            {"", "10.40.1.7", "255.255.255.255", "0", "0", "2", "0.0.0.0", ""}};
        const char *in0[]  = {"", "10.0.0.128", "255.255.255.128", "0", "0", "2", "0.0.0.0", ""};
        const char *free0[] = {"", "10.1.0.0", "255.255.0.0", "", "", "", "", "0"};
        const char *at[4]  = {"Entry 32 picked", "Entry 9 picked", "Entry 54 picked", "Entry 2 picked"};
        bool        ok     = true;
        std::string o;
        for (int r = 0; r < 4; r++) {
            cli("config routes");
            for (const char *l : add[r]) o = cli(l);
            ok = ok && has(o, at[r]) && has(o, "Routing table entry updated.");
        }
        std::string sr = cli("show routes");
        cli("config routes");
        for (const char *l : in0) o = cli(l);
        bool full = has(o, "no free entry is in order for 10.0.0.128/25") &&
                    has(o, "before entry 0 (10.0.0.0/24), which holds it");
        cli("config routes");
        std::string ob = cli("64");
        cli("config routes");
        for (const char *l : free0) o = cli(l);
        bool refused = has(ob, "the entry index is 0 to 63, or auto") && has(o, "give its index");
        const char *fr[] = {"2", "9", "32", "54"};
        for (const char *e : fr) {
            const char *f[] = {e, "", "", "", "", "", "", "0"};
            cli("config routes");
            for (const char *l : f) o = cli(l);
            ok = ok && has(o, "Routing table entry updated.");
        }
        std::string sr2 = cli("show routes");
        check("2o-auto",
              ok && full && refused && has(sr, "(2) IP: 10.40.1.7,") && has(sr, "(9) IP: 10.40.1.0,") &&
                  has(sr, "(32) IP: 10.40.0.0,") && has(sr, "(54) IP: 10.0.0.0,") &&
                  !has(sr2, "(2) IP:") && !has(sr2, "(9) IP:") && !has(sr2, "(32) IP:") &&
                  !has(sr2, "(54) IP:") && has(sr2, "(63) IP: 0.0.0.0,"),
              "config routes without an index: 10.40.0.0/16 at 32, 10.40.1.0/24 at 9, 10.0.0.0/8 at "
              "54, 10.40.1.7/32 at 2 (in show routes); 10.0.0.128/25 refused (before entry 0, "
              "no free entry); index 64 and auto with Valid 0 refused; the four freed");
    }

    // ---- 12: wg peer remove (closure): its entries cleared over the HAL
    // (keys, local_id, the tag and valid bit zero), its route on the keyless
    // entry 0 (encrypt kept: never a plain route); the LAN's traffic to its
    // network is dropped and counted (to a peer without session), none in
    // clear on the peer's wire (sniffed); the peer's data on its old keys
    // no longer decrypts. Last: the peer is gone ----
    {
        auto num = [](const std::string &t, const char *label) -> long {
            size_t i = t.rfind(label);
            return i == std::string::npos ? -1 : strtol(t.c_str() + i + strlen(label), nullptr, 10);
        };
        // two fresh sessions: a current and an old entry with keys
        int  r12 = n_resp;
        bool hs  = true;
        for (int k = 1; k <= 2 && hs; k++) {
            peer_initiate();
            hs = run_until(ms(20000), [&] { return n_resp == r12 + k; });
            peer_send_data(s_cur, pseq++);  // confirms it
            run(ms(500));
        }
        uint32_t l12 = lseq;
        lan_tx.push_back(lseq++);
        bool before = run_until(ms(20000), [&] { return peer_rx.count(l12) == 1; });
        hal.ck_all = 1;
        snap();
        int  ec = hal.peer.cur.entry, ep = hal.peer.prev.entry;
        bool keyed = hs && before && hal.peer.live && ec && ep && valid_of(ec) && valid_of(ep) &&
                     (int)hal.route_peer_idx[0] == ec && hal.route_encrypt[0];
        std::string d0 = cli("show drops");
        cli("wg peer remove");
        std::string rm = cli("1");
        int clear0 = peer_clear, rx0 = (int)peer_rx.size();
        uint32_t l12b = lseq;
        for (int i = 0; i < 3; i++) {
            lan_tx.push_back(lseq++);
            run(ms(100));
        }
        uint32_t p12 = pseq;
        peer_send_data(s_cur, pseq++);  // on its old keys
        run(ms(1000));
        std::string d1 = cli("show drops");
        snap();
        auto zeroed = [](int e) {
            const ck_entry_t &k = hal.ck[e];
            // every word read back (all but the remote MAC), the valid bit and counters too
            return e > 0 && k.local_mac_hi == 0 && k.local_mac_lo == 0 && k.local_ip == 0 &&
                   k.local_id == 0 && k.remote_id == 0 && k.local_port == 0 && k.remote_ip == 0 &&
                   k.remote_port == 0 && key_is(k.enc, nullptr) && key_is(k.dec, nullptr) &&
                   k.send_cnt == 0 && k.recv_cnt == 0 && k.recv_win == 0;
        };
        long nos = num(d1, "To a peer without session:") - num(d0, "To a peer without session:");
        bool none = peer_clear == clear0 && (int)peer_rx.size() == rx0 && peer_rx.count(l12b) == 0 &&
                    lan_rx.count(p12) == 0;
        check("12-peer-remove", keyed && has(rm, "Removed.") && !hal.peer.used && zeroed(ec) &&
              zeroed(ep) && hal.route_peer_idx[0] == 0 && hal.route_encrypt[0] && nos == 3 && none &&
              hal.pool_free == 63,
              "wg peer remove with a current (%d) and an old (%d) entry: both cleared over the HAL "
              "(valid, keys, indices, tag zero), route 0 on entry 0, still encrypt; 3 LAN packets "
              "to its network dropped and counted (%ld), none on the peer's wire in clear (%d) or "
              "encrypted; its data on the old keys not decrypted; the pool full (%d)",
              ec, ep, nos, peer_clear - clear0, hal.pool_free);
    }
}

// ----------------------------------------------------------------------------------------
extern "C" void VUserMain1(void) {
    wgNode n(1);
    peer = &n;
    VPrint("Node1: the WireGuard peer (eth1)\n");
    test();
    VPrint("E2E: %s (%d checks passed, %d failed)\n", n_fail ? "FAILED" : "ALL PASS", n_pass, n_fail);
    VPrint("E2E: peer saw %d bad, %d other frames; the LAN %d other frames\n", n_bad, n_other, lan_other);
    n.UdpVpSetHalt(1);
    while (true) n.idle(1000);
}

extern "C" void VUserMain2(void) {
    wgNode n(2);
    VPrint("Node2: the LAN host (eth2)\n");
    while (true) {
        n.idle(20);
        while (!n.rx.empty()) {
            std::vector<uint8_t> f = n.rx.front();
            n.rx.pop_front();
            static const uint8_t bcast[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
            // an ARP request for us, either address: answered with its MAC
            bool for1 = f.size() >= 42 && memcmp(&f[38], LAN_IP, 4) == 0;
            bool for2 = f.size() >= 42 && memcmp(&f[38], LAN_IP2, 4) == 0;
            if (f.size() >= 42 && f[12] == 0x08 && f[13] == 0x06 && f[21] == 1 && (for1 || for2)) {
                (for1 ? lan_arp_req : lan_arp_req2)++;
                // from eth2's MAC and address
                if (memcmp(&f[0], bcast, 6) != 0 || memcmp(&f[6], FW_MAC2, 6) != 0 ||
                    memcmp(&f[22], FW_MAC2, 6) != 0 || memcmp(&f[28], FW_IP2, 4) != 0) {
                    lan_arp_bad++;
                }
                const uint8_t *mac = for1 ? LAN_MAC : LAN_MAC2;
                uint8_t r[42];
                memcpy(r, &f[6], 6);
                memcpy(r + 6, mac, 6);
                memcpy(r + 12, &f[12], 8);  // EtherType, htype .. plen, oper (set below)
                r[21] = 2;
                memcpy(r + 22, mac, 6);
                memcpy(r + 28, for1 ? LAN_IP : LAN_IP2, 4);
                memcpy(r + 32, &f[22], 10);  // their MAC and IP
                n.send(r, sizeof(r));
                VPrint("E2E: LAN: ARP request for us (%s), answered\n", for1 ? ".1" : ".65");
                continue;
            }
            if (f.size() >= 42 && f[12] == 0x08 && f[13] == 0x06) {
                if (f[21] == 2 && memcmp(&f[38], LAN_IP, 4) == 0) {  // the answer to ours
                    lan_arp_ans++;
                    if (memcmp(&f[0], LAN_MAC, 6) != 0 || memcmp(&f[6], FW_MAC2, 6) != 0 ||
                        memcmp(&f[22], FW_MAC2, 6) != 0 || memcmp(&f[28], FW_IP2, 4) != 0 ||
                        memcmp(&f[32], LAN_MAC, 6) != 0) {
                        lan_arp_ans_bad++;
                    }
                    memcpy(lan_gw_mac, &f[22], 6);
                    VPrint("E2E: LAN: ARP answer from %d.%d.%d.%d\n", f[28], f[29], f[30], f[31]);
                } else if (f[21] == 1 && memcmp(&f[6], &f[22], 6) == 0 &&
                           memcmp(&f[28], FW_IP2, 4) == 0 && memcmp(&f[38], FW_IP2, 4) == 0) {
                    lan_garp++;  // eth2's gratuitous ARP: its MAC kept, and taken
                    memcpy(lan_garp_mac, &f[22], 6);  // for the gateway's, once known
                    static const uint8_t none[6] = {0};
                    if (memcmp(lan_gw_mac, none, 6) != 0) memcpy(lan_gw_mac, &f[22], 6);
                } else {
                    lan_arp_other++;
                }
                continue;
            }
            // the answer to our ping of the gateway: from eth2's address and MAC
            if (f.size() >= 42 && f[12] == 0x08 && f[13] == 0x00 && f[23] == 1 && f[34] == 0) {
                bool ok = memcmp(&f[0], LAN_MAC, 6) == 0 && memcmp(&f[6], FW_MAC2, 6) == 0 &&
                          memcmp(&f[26], lan_ping_ip, 4) == 0 && memcmp(&f[30], LAN_IP, 4) == 0 &&
                          csum(&f[14], 20) == 0 && f[38] == 0x4C && f[39] == 0x41;
                (ok ? lan_ping_ok : lan_ping_bad)++;
                continue;
            }
            // a frame routed to us: our MAC its destination, eth2's its source
            // (to our second address, #94: its own MAC)
            bool mac_ok = memcmp(&f[0], LAN_MAC, 6) == 0 && memcmp(&f[6], FW_MAC2, 6) == 0;
            if (f.size() >= 34 && f[12] == 0x08 && f[13] == 0x00 && memcmp(&f[26], N3_IP, 4) == 0) {
                if (memcmp(&f[30], LAN_IP2, 4) == 0) {
                    n3_rx2++;
                    mac_ok = memcmp(&f[0], LAN_MAC2, 6) == 0 && memcmp(&f[6], FW_MAC2, 6) == 0;
                } else {
                    n3_rx++;
                }
                if (!mac_ok) lan_mac_bad++;
                // routed once: TTL 63 (1 when sent with 2), the checksum right
                uint32_t seq = f.size() >= 50 ? get32(&f[46]) : 0;
                if (f[22] != ((seq & N3_TTL2) ? 1 : 63) || csum(&f[14], 20) != 0) n3_ttl_bad++;
                continue;
            }
            long seq = f.size() >= 14 + INNER_LEN && f[12] == 0x08 && f[13] == 0x00
                     ? inner_seq(&f[14], f.size() - 14, true) : -1;
            if (seq < 0) {
                lan_other++;
                VPrint("E2E: LAN: a frame that is not the peer's plaintext (%zu bytes)\n", f.size());
            } else {
                lan_rx[(uint32_t)seq]++;
                if (!mac_ok) {
                    lan_mac_bad++;
                    VPrint("E2E: LAN: the peer's plaintext, not to our MAC from the device's\n");
                }
            }
        }
        if (!lan_ask.empty()) {  // an ARP request of ours
            uint32_t a = lan_ask.front();
            lan_ask.pop_front();
            uint8_t r[42] = {0};
            memset(r, 0xFF, 6);
            memcpy(r + 6, LAN_MAC, 6);
            r[12] = 0x08; r[13] = 0x06; r[15] = 1; r[16] = 0x08; r[18] = 6; r[19] = 4; r[21] = 1;
            memcpy(r + 22, LAN_MAC, 6);
            memcpy(r + 28, LAN_IP, 4);
            for (int i = 0; i < 4; i++) r[38 + i] = (uint8_t)(a >> (24 - 8 * i));
            n.send(r, sizeof(r));
        }
        if (lan_ping > 0) {  // an ICMP echo to the gateway, at the MAC learnt
            lan_ping--;
            uint8_t e[14 + 28 + 8] = {0};
            memcpy(e, lan_gw_mac, 6);
            memcpy(e + 6, LAN_MAC, 6);
            e[12] = 0x08; e[13] = 0x00;
            uint8_t *ip = e + 14;
            ip[0] = 0x45; ip[3] = 36; ip[8] = 64; ip[9] = 1;
            memcpy(ip + 12, LAN_IP, 4);
            memcpy(ip + 16, lan_ping_ip, 4);
            uint16_t c = csum(ip, 20);
            ip[10] = (uint8_t)(c >> 8); ip[11] = (uint8_t)c;
            uint8_t *icmp = ip + 20;
            icmp[0] = 8; icmp[4] = 0x4C; icmp[5] = 0x41;  // id "LA"
            for (int i = 8; i < 16; i++) icmp[i] = (uint8_t)i;
            c = csum(icmp, 16);
            icmp[2] = (uint8_t)(c >> 8); icmp[3] = (uint8_t)c;
            n.send(e, sizeof(e));
        }
        if (!lan_tx.empty()) {
            uint8_t pkt[INNER_LEN], f[14 + INNER_LEN];
            inner_packet(pkt, false, lan_tx.front());
            lan_tx.pop_front();
            memcpy(f, lan_gw_mac, 6);  // its gateway's, as learnt
            memcpy(f + 6, LAN_MAC, 6);
            f[12] = 0x08; f[13] = 0x00;
            memcpy(f + 14, pkt, INNER_LEN);
            n.send(f, sizeof(f));
        }
    }
}

// node 3: plain IPv4 to the LAN host, through the device (eth3's MAC); and
// what comes back: an ICMP Time Exceeded for one sent with TTL 1 (#93)
static size_t n3_frame(uint8_t f[64], uint32_t seq) {
    uint8_t data[8] = {'N', '3'};
    put32(data + 4, seq);
    size_t n = udp_frame(f, (seq & N3_OTHER) ? N3_OTHER_MAC : FW_MAC3, N3_MAC, N3_IP,
                         (seq & N3_TO2) ? LAN_IP2 : LAN_IP, 7000, 7000,
                         data, sizeof(data), true, (seq & N3_TTL2) ? 2 : (seq & N3_TTL1) ? 1 : 64);
    if (seq & N3_BADCS) f[25] ^= 0x01;
    return n;
}

// a Time Exceeded to node 3, from eth3's address and MAC, TTL 64; type 11,
// code 0, both checksums right; quoting the IPv4 header and the UDP header
// of a packet sent with TTL 1 (all alike but for the payload, and so the UDP
// checksum: not compared)
static bool n3_time_exceeded(const std::vector<uint8_t> &f) {
    uint8_t x[64];
    n3_frame(x, N3_TTL1);
    return f.size() >= 70 && memcmp(&f[0], N3_MAC, 6) == 0 && memcmp(&f[6], FW_MAC3, 6) == 0 &&
           f[12] == 0x08 && f[13] == 0x00 && f[14] == 0x45 && f[16] == 0 && f[17] == 56 &&
           f[22] == 64 && f[23] == 1 && memcmp(&f[26], FW_IP3, 4) == 0 && memcmp(&f[30], N3_IP, 4) == 0 &&
           csum(&f[14], 20) == 0 && f[34] == 11 && f[35] == 0 && get32(&f[38]) == 0 &&
           csum(&f[34], 36) == 0 && memcmp(&f[42], x + 14, 26) == 0;
}

extern "C" void VUserMain3(void) {
    wgNode n(3);
    while (true) {
        n.idle(20);
        while (!n.rx.empty()) {
            std::vector<uint8_t> f = n.rx.front();
            n.rx.pop_front();
            if (f.size() >= 35 && f[12] == 0x08 && f[13] == 0x00 && f[23] == 1 && f[34] == 11) {
                (n3_time_exceeded(f) ? n3_te_ok : n3_te_bad)++;
            }
        }
        if (!n3_tx.empty()) {
            uint8_t f[64];
            size_t  len = n3_frame(f, n3_tx.front());
            n3_tx.pop_front();
            n.send(f, len);
        }
    }
}

extern "C" void VUserMain4(void) {
    wgNode n(4);
    while (true) n.idle(1000);
}

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
