// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// Host test of 2.sw/app/config.c (#4): the configuration in the flash.
//
// The flash is an in-memory NOR array of the top 24 KiB (the two
// configuration copies, the clock's two sectors): erase sets 0xFF, program
// only clears bits, busy for a set number of status polls (then it answers
// only the status read), with a stuck (timed-out) erase, a write-protected
// flash (erases and programs ignored, no error), bits stuck at 1, a flash
// busy from before a reboot, no flash, and power lost at any erase or
// program (it ends the save: longjmp). The data plane's routing table is
// an array (cfg_hw_route_*), wg_session.c and rtc.c run as they are, the
// clock advances per status read when a test needs time to pass.
//
// Usage: config_host            the checks; "PASS n checks"
//        config_host ref        the records and CRCs for cfg_ref.py (diffed)
//        config_host preload typical|full FILE
//                               a $readmemh image (@address, a byte a line)
//                               of copy A for the RTL bench's flash model
//                               (4.sim, UART_PRELOAD_TEST)
//==========================================================================

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include "config.h"
#include "flash.h"
#include "rtc.h"
#include "wg_session.h"
#include "csr_regs.h"

static int fails, checks;
static void check(const char *what, int ok) {
    checks++;
    if (!ok) {
        fails++;
        printf("FAIL %s\n", what);
    }
}

// ---- the flash -----------------------------------------------------------------
#define LO   0xFFA000u
#define SIZE 0x6000u
static uint8_t  mem[SIZE];
static int      present = 1;
static int      wp;             // erases and programs ignored, no error
static int      stuck_erase;    // erases busy past the driver's timeout, erasing nothing
static uint32_t stuck_lo, stuck_hi;  // bytes there stay 0xFF (a program cannot clear them)
static int      busy_n = 2;     // status polls an erase or program stays busy
static int      late_n = 3;     // ... past its timeout (stuck), then idle
static int      stuck_prog_once;  // the next program stuck (past the driver's timeout)
static int      op_left, op_age, op_tmo, op_kind;  // the operation in flight; kind 1 erase, 2 program
static uint32_t op_addr, op_n;
static uint8_t  op_buf[FLASH_PAGE];
static int      erases[SIZE / FLASH_SECTOR], progs, ops;
static int      cut_at;         // > 0: power lost at that erase or program (ops counts them)
static jmp_buf  cut_jmp;
static uint32_t prog_at[2][64];  // each copy's programs, by offset in the copy
static int      prog_n[2];
static uint32_t tick_ns;        // per status read: the clock runs (BUSY_MS waits end)

static uint8_t *at(uint32_t a) {
    if (a >= LO && a < LO + SIZE) return &mem[a - LO];
    printf("FAIL access outside the top 24 KiB: 0x%06x\n", a);
    fails++;
    static uint8_t junk[FLASH_SECTOR];
    return junk;
}
static void land(void) {
    if (op_kind == 1) memset(at(op_addr), 0xFF, FLASH_SECTOR);
    for (uint32_t i = 0; op_kind == 2 && i < op_n; i++) {
        uint32_t a = op_addr + i;
        uint8_t  keep = (a >= stuck_lo && a < stuck_hi) ? 0xFF : 0x00;  // stuck at 0xFF
        *at(a) &= op_buf[i] | keep;
    }
    op_kind = 0;
}

fake_csr_t fake_csr;
uint32_t   fake_nsec_read(void) {
    if (fake_csr.rtc.ctrl & CSR__RTC__CTRL__LOAD_bm) {
        fake_csr.rtc.sec_lo = fake_csr.rtc.set_sec_lo;
        fake_csr.rtc.sec_hi = fake_csr.rtc.set_sec_hi;
        fake_csr.rtc.nsec   = fake_csr.rtc.set_nsec;
        fake_csr.rtc.ctrl   = 0;
    }
    return fake_csr.rtc.nsec;
}
static void tick(void) {
    if (!tick_ns) return;
    uint64_t s = ((uint64_t)fake_csr.rtc.sec_hi << 32) | fake_csr.rtc.sec_lo;
    uint64_t n = (uint64_t)fake_csr.rtc.nsec + tick_ns;
    s += n / 1000000000u;
    fake_csr.rtc.nsec   = (uint32_t)(n % 1000000000u);
    fake_csr.rtc.sec_lo = (uint32_t)s;
    fake_csr.rtc.sec_hi = (uint32_t)(s >> 32);
}

static uint32_t id;
int             flash_init(void) {
    id = 0;
    if (op_left || !present) return -1;
    id = 0x20BA18u;
    return 0;
}
uint32_t flash_id(void) { return id; }
int      flash_busy(void) {
    tick();
    if (op_left == 0) return 0;
    if (--op_left == 0) land();
    return 1;
}
int flash_poll(void) {
    tick();
    if (op_left == 0) return 0;
    int r = (++op_age > op_tmo) ? -1 : 1;
    if (--op_left == 0) land();
    return r;
}
void flash_read(uint32_t a, uint8_t *buf, uint32_t n) {
    if (op_left || !present) {
        memset(buf, 0xFF, n);
        return;
    }
    for (uint32_t i = 0; i < n; i++) buf[i] = *at(a + i);
}
// power lost now: half of what the operation would do lands, then the save ends
static void cut(int kind, uint32_t a, const uint8_t *buf, uint32_t n) {
    if (kind == 1) {
        uint8_t *p = at(a & ~(FLASH_SECTOR - 1));
        for (uint32_t i = 0; i < FLASH_SECTOR; i++) {
            p[i] |= (i < FLASH_SECTOR / 2) ? 0xFF : (uint8_t)(1u << (rand() % 8));
        }
    } else {
        for (uint32_t i = 0; i < n / 2; i++) *at(a + i) &= buf[i];
    }
    op_left = 0;
    op_kind = 0;
    longjmp(cut_jmp, 1);
}
static void op_start(int kind, uint32_t a, const uint8_t *buf, uint32_t n, int stuck) {
    op_kind = (wp || stuck) ? 0 : kind;
    op_addr = a;
    op_n    = n;
    if (buf) memcpy(op_buf, buf, n);
    op_age  = 0;
    op_tmo  = stuck ? busy_n : 1 << 30;
    op_left = stuck ? busy_n + 1 + late_n : busy_n;
    if (op_left == 0) land();
}
int flash_erase_start(uint32_t a) {
    if (!id) return -1;
    if (op_left) return 0;  // busy: ignored
    if (++ops == cut_at) cut(1, a, NULL, 0);
    erases[(a - LO) / FLASH_SECTOR]++;
    op_start(1, a & ~(FLASH_SECTOR - 1), NULL, 0, stuck_erase);
    return 0;
}
int flash_program_start(uint32_t a, const uint8_t *buf, uint32_t n) {
    if (!id || n == 0 || n > FLASH_PAGE || (a % FLASH_PAGE) + n > FLASH_PAGE) return -1;
    if (op_left) return 0;
    if (++ops == cut_at) cut(2, a, buf, n);
    progs++;
    // the programs into a copy, in order (header page last: test_order)
    if (a >= CFG_FLASH_A && a < CFG_FLASH_A + 2 * CFG_COPY_BYTES) {
        int k = (a - CFG_FLASH_A) / CFG_COPY_BYTES;
        if (prog_n[k] < 64) prog_at[k][prog_n[k]] = a - (CFG_FLASH_A + (uint32_t)k * CFG_COPY_BYTES);
        prog_n[k]++;
    }
    op_start(2, a, buf, n, stuck_prog_once);
    stuck_prog_once = 0;
    return 0;
}
// a reboot: the flash finishes what it was at (cold), or not (warm)
static void flash_done(void) {
    if (op_left && op_kind) land();
    op_left = 0;
}

// ---- the platform: the routing table, the session layer's hardware -------------------
static cfg_route_t hw_rt[WG_ROUTES];  // peer: the raw peer index
int cfg_hw_route_get(int r, cfg_route_t *rt) {
    *rt = hw_rt[r];
    return rt->valid;
}
static int paused, puts_unpaused;  // cfg_hw_routes_begin .. _end; route writes outside it
int cfg_hw_routes_begin(void) {
    paused = 1;
    for (int r = 0; r < WG_ROUTES; r++) {
        hw_rt[r].valid = 0;
        wg_route_set(r, 0);
    }
    return 0;
}
void cfg_hw_routes_end(void) { paused = 0; }
// as main.cpp: an encrypt route to no WireGuard peer (0, or not there) is
// a drop route (entry 0)
int cfg_hw_route_put(int r, const cfg_route_t *rt) {
    const wg_peer_t *p = rt->encrypt ? wg_peer(rt->peer) : NULL;
    puts_unpaused += !paused;
    hw_rt[r] = *rt;
    if (rt->encrypt) hw_rt[r].peer = p ? p->cur.entry : 0;
    wg_route_set(r, p ? rt->peer : 0);
    return rt->encrypt && rt->peer && !p ? -1 : 0;
}
void random_32bytes(uint8_t *out) { for (int i = 0; i < 32; i++) out[i] = (uint8_t)rand(); }
void wg_hw_random(uint8_t out[32]) {
    for (int i = 0; i < 32; i++) out[i] = (uint8_t)rand();
}
int  wg_hw_install(int e, const wg_install_t *in) { (void)e; (void)in; return 0; }
int  wg_hw_clear(uint64_t routes, uint64_t entries) {
    (void)entries;
    for (int r = 0; r < WG_ROUTES; r++) {
        if ((routes >> r) & 1) hw_rt[r].peer = 0;
    }
    return 0;
}
void wg_hw_counters(int e, uint64_t *s, uint64_t *r, uint64_t *w) { (void)e; *s = *r = *w = 0; }
int  wg_hw_take_send_cnt(int e, uint64_t *c) { (void)e; *c = 0; return 0; }
int  wg_hw_routes(uint64_t routes, uint64_t entries, int e) {
    (void)entries;
    for (int r = 0; r < WG_ROUTES; r++) {
        if ((routes >> r) & 1) hw_rt[r].peer = (uint8_t)e;
    }
    return 0;
}
void wg_hw_send(const wg_endpoint_t *d, const uint8_t *m, size_t n) { (void)d; (void)m; (void)n; }
int  wg_hw_recv_update(int e, uint64_t c, uint64_t *cnt, uint64_t *win) {
    (void)e; (void)c; *cnt = *win = 0; return 1;
}
int net_hw_nbr_write(int e, uint32_t ip, const uint8_t mac[6], int valid) {
    (void)e; (void)ip; (void)mac; (void)valid; return 0;
}
int      net_hw_route(uint32_t dst, uint32_t *nh, uint8_t *port) { (void)dst; (void)nh; (void)port; return 0; }
int      net_hw_gateway(uint32_t ip) { (void)ip; return 0; }
int      net_hw_route_on(uint32_t dst) { (void)dst; return 0; }
uint32_t eth_send_packet(eth_raw_packet_t *p) { (void)p; return 0; }
uint32_t eth_receive_packet(eth_raw_packet_t *p) { (void)p; return 0; }

// ---- states ------------------------------------------------------------------------
static void key_of(uint8_t k[32], int base) {
    for (int i = 0; i < 32; i++) k[i] = (uint8_t)(base + i);
}
static net_config_t net_default(void) {
    net_config_t n;
    memset(&n, 0, sizeof(n));
    const uint8_t ip[4] = {192, 168, 1, 98}, mask[4] = {255, 255, 255, 0};
    const uint8_t mac[6] = {0xCC, 0xBA, 0xCA, 0xCA, 0x00, 0x01};
    memcpy(n.ifc[0].ip, ip, 4);
    memcpy(n.ifc[0].sub_mask, mask, 4);
    memcpy(n.mac, mac, 6);
    n.wg_ifc  = 1;
    n.wg_port = 51820;
    return n;
}
static uint32_t ipw(int a, int b, int c, int d) {
    return ((uint32_t)a << 24) | ((uint32_t)b << 16) | ((uint32_t)c << 8) | (uint32_t)d;
}
// a fresh boot's state: no key, no peers, no routes
static void reset_state(void) {
    wg_session_init();
    memset(hw_rt, 0, sizeof(hw_rt));
}
static void route_set(int r, uint32_t ip, uint32_t mask, uint32_t gw, int dst, int enc, int peer) {
    cfg_route_t rt = {ip, mask, gw, (uint8_t)dst, (uint8_t)enc, (uint8_t)peer, 1};
    if (enc && wg_peer(peer)) {
        paused = 1;  // as config routes: its own pause
        cfg_hw_route_put(r, &rt);
        paused = 0;
    } else {
        hw_rt[r] = rt;  // plain, or a hand-made encrypt route (config cryptokeys)
        wg_route_set(r, 0);
    }
}

// the scenarios cfg_ref.py builds too: "empty" (defaults), "key" (a key
// only), "max" (key, a network of its own, 63 peers, 64 routes)
static void max_peer(int n, uint8_t pub[32], uint8_t psk[32], wg_endpoint_t *ep, int *has_psk,
                     int *has_ep, uint16_t *ka) {
    for (int i = 0; i < 32; i++) {
        pub[i] = (uint8_t)(n * 7 + i);
        psk[i] = (uint8_t)(n + i * 3);
    }
    *has_psk = n % 2;
    *has_ep  = n % 3 == 0;
    *ka      = (uint16_t)(n % 4 == 0 ? n * 5 : 0);
    memset(ep, 0, sizeof(*ep));
    const uint8_t mac[6] = {0x02, 0, 0, 0, 0, (uint8_t)n}, ip[4] = {10, 0, (uint8_t)n, 1};
    memcpy(ep->mac, mac, 6);
    memcpy(ep->ip, ip, 4);
    ep->port = (uint16_t)(50000 + n);
    ep->ifc  = (uint8_t)(1 + n % 4);
}
static net_config_t net_max(void) {
    net_config_t n = net_default();
    const uint8_t ip2[4] = {192, 168, 152, 254}, ip3[4] = {10, 3, 0, 1}, m16[4] = {255, 255, 0, 0};
    const uint8_t m24[4] = {255, 255, 255, 0}, mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x50};
    memcpy(n.ifc[1].ip, ip2, 4);
    memcpy(n.ifc[1].sub_mask, m24, 4);
    memcpy(n.ifc[2].ip, ip3, 4);
    memcpy(n.ifc[2].sub_mask, m16, 4);
    memcpy(n.mac, mac, 6);
    n.wg_ifc  = 3;
    n.wg_port = 51999;
    return n;
}
static void build(const char *name, net_config_t *net) {
    uint8_t k[32];
    reset_state();
    *net = net_default();
    if (!strcmp(name, "empty")) return;
    key_of(k, 0x20);
    wg_set_private(k);
    if (!strcmp(name, "key")) return;
    *net = net_max();
    for (int n = 1; n < WG_PEERS; n++) {
        uint8_t       pub[32], psk[32];
        wg_endpoint_t ep;
        int           hp, he;
        uint16_t      ka;
        max_peer(n, pub, psk, &ep, &hp, &he, &ka);
        wg_peer_add_at(n, pub, hp ? psk : NULL, he ? &ep : NULL);
        if (ka) wg_peer_set_keepalive(n, ka);
    }
    for (int r = 0; r < WG_ROUTES; r++) {
        if (r < 32) {
            route_set(r, ipw(10, r, 0, 0), ipw(255, 255, 0, 0), 0, 1 + r % 4, 1, r % 63 + 1);
        } else {
            route_set(r, ipw(172, 16, r, 0), ipw(255, 255, 255, 0), r % 2 ? ipw(192, 168, 1, r) : 0, r % 8, 0, r % 64);
        }
    }
}

// the running state as one number: our keys, the network, each peer (key,
// psk, configured endpoint, keepalive), each route (the WireGuard peer of
// an encrypt route, not its entry: that comes from the pool)
static uint32_t digest(const net_config_t *net) {
    uint32_t c = 0;
    uint8_t  b[16];
    int      k = wg_has_private();
    c = cfg_crc32(c, (const uint8_t *)&k, sizeof(k));
    if (k) c = cfg_crc32(c, wg_identity()->priv, 64);
    c = cfg_crc32(c, (const uint8_t *)net, sizeof(*net));
    for (int n = 1; n < WG_PEERS; n++) {
        const wg_peer_t *p = wg_peer(n);
        b[0] = (uint8_t)n;
        b[1] = p != NULL;
        c    = cfg_crc32(c, b, 2);
        if (!p) continue;
        c = cfg_crc32(c, p->pub, 32);
        c = cfg_crc32(c, p->psk, 32);
        c = cfg_crc32(c, &p->cfg_has_ep, 1);
        if (p->cfg_has_ep) c = cfg_crc32(c, (const uint8_t *)&p->cfg_ep, sizeof(p->cfg_ep));
        c = cfg_crc32(c, (const uint8_t *)&p->keepalive, 2);
    }
    for (int r = 0; r < WG_ROUTES; r++) {
        cfg_route_t rt = hw_rt[r];
        if (!rt.valid) memset(&rt, 0, sizeof(rt));
        if (rt.valid && rt.encrypt) rt.peer = (uint8_t)wg_route_peer(r);
        c = cfg_crc32(c, (const uint8_t *)&rt, sizeof(rt));
    }
    return c;
}

// a reboot: the CPU's state gone (the routing table stays, as on the
// hardware), the boot's order (main.cpp): wg_session_init, cfg_boot,
// init_network's defaults when the network was not set
static void reboot(net_config_t *net) {
    flash_done();
    wg_session_init();
    memset(net, 0, sizeof(*net));
    rtc_boot();
    cfg_boot(net);
    if (!net->mac[0] && !net->mac[5]) *net = net_default();
}

// ---- records written by hand (the format's corner cases) ------------------------------
static uint8_t  pay[CFG_COPY_BYTES];
static uint32_t pay_n;
static void item(uint32_t tag, const uint8_t *v, uint32_t len) {
    pay[pay_n++] = (uint8_t)tag;
    pay[pay_n++] = 0;
    pay[pay_n++] = (uint8_t)len;
    pay[pay_n++] = (uint8_t)(len >> 8);
    memcpy(pay + pay_n, v, len);
    pay_n += len;
}
static void put32(uint8_t *p, uint32_t v) {
    for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i));
}
// copy k: header (seq, major, minor, flags) and pay; bad_hcrc: a wrong header CRC
static void write_copy(int k, uint32_t seq, uint32_t major, uint32_t minor, uint32_t flags,
                       uint32_t len, int bad_pcrc, int bad_hcrc) {
    uint8_t *c = &mem[k * CFG_COPY_BYTES];
    memset(c, 0xFF, CFG_COPY_BYTES);
    put32(c, CFG_MAGIC);
    c[4] = (uint8_t)major; c[5] = (uint8_t)(major >> 8);
    c[6] = (uint8_t)minor; c[7] = (uint8_t)(minor >> 8);
    put32(c + 8, seq);
    put32(c + 12, len);
    put32(c + 16, cfg_crc32(0, pay, pay_n) ^ (uint32_t)bad_pcrc);
    put32(c + 20, flags);
    put32(c + 24, 0);
    put32(c + 28, cfg_crc32(0, c, 28) ^ (uint32_t)bad_hcrc);
    memcpy(c + 32, pay, pay_n < CFG_MAX_PAYLOAD ? pay_n : CFG_MAX_PAYLOAD);
}
static void v_net(uint8_t v[CFG_L_NETWORK]) {
    net_config_t n = net_max();
    memset(v, 0, CFG_L_NETWORK);
    for (int k = 0; k < 4; k++) {
        memcpy(v + 8 * k, n.ifc[k].ip, 4);
        memcpy(v + 8 * k + 4, n.ifc[k].sub_mask, 4);
    }
    memcpy(v + 32, n.mac, 6);
    v[38] = n.wg_ifc;
    v[39] = (uint8_t)n.wg_port;
    v[40] = (uint8_t)(n.wg_port >> 8);
}
static void v_peer(uint8_t v[CFG_L_PEER], int n) {
    memset(v, 0, CFG_L_PEER);
    v[0] = (uint8_t)n;
    for (int i = 0; i < 32; i++) v[4 + i] = (uint8_t)(n * 7 + i);
}
static void v_route(uint8_t v[CFG_L_ROUTE], int r, int enc, int peer) {
    memset(v, 0, CFG_L_ROUTE);
    v[0]  = (uint8_t)r;
    v[1]  = 10; v[2] = (uint8_t)r;
    v[5]  = 255; v[6] = 255;
    v[13] = 1;
    v[14] = (uint8_t)enc;
    v[15] = (uint8_t)peer;
    v[16] = 1;
}
static int boot_source(void) {
    net_config_t net;
    reboot(&net);
    return cfg_state()->source;
}
static int copy_state(int k) {
    cfg_copy_t c[2];
    cfg_copies(c);
    return c[k].state;
}

// ---- the tests --------------------------------------------------------------------------
static void blank(void) {
    memset(mem, 0xFF, sizeof(mem));
    memset(erases, 0, sizeof(erases));
    wp = stuck_erase = 0;
    stuck_lo = stuck_hi = 0;
    present = 1;
    cut_at  = 0;
    op_left = 0;
}

static void test_crc(void) {
    check("CRC-32 of \"123456789\" = 0xCBF43926 (zlib)", cfg_crc32(0, (const uint8_t *)"123456789", 9) == 0xCBF43926u);
    check("CRC-32 of nothing = 0", cfg_crc32(0, NULL, 0) == 0);
    uint8_t b[100];
    for (int i = 0; i < 100; i++) b[i] = (uint8_t)(i * 37 + 5);
    check("CRC-32 in two parts = in one", cfg_crc32(cfg_crc32(0, b, 41), b + 41, 59) == cfg_crc32(0, b, 100));
}

// save, then boot: the same state back, exactly
static void test_roundtrip(const char *name, int want_dropped) {
    net_config_t net, back;
    cfg_saved_t  s;
    char         what[96];
    blank();
    build(name, &net);
    uint32_t d = digest(&net);
    int      r = cfg_save(&net, &s);
    snprintf(what, sizeof(what), "%s: saved to copy A, sequence 1", name);
    check(what, r == CFG_OK && s.copy == 0 && s.seq == 1 && s.dropped == want_dropped);
    memset(hw_rt, 0xA5, sizeof(hw_rt));  // the routes before: none survives a valid copy
    for (int i = 0; i < WG_ROUTES; i++) hw_rt[i].valid = 1, hw_rt[i].encrypt = 0, hw_rt[i].dst = 7;
    reboot(&back);
    snprintf(what, sizeof(what), "%s: loaded back exactly (copy A, nothing skipped)", name);
    check(what, cfg_state()->source == CFG_SRC_FLASH && cfg_state()->copy == 0 && cfg_state()->seq == 1 &&
                    cfg_state()->skipped == 0 && !cfg_state()->net_bad && digest(&back) == d &&
                    cfg_state()->key_saved == wg_has_private() && !cfg_state()->unsaved);
}

static void test_max(void) {
    net_config_t net;
    cfg_saved_t  s;
    blank();
    build("max", &net);
    check("max: saved", cfg_save(&net, &s) == CFG_OK);
    uint32_t want = (4 + CFG_L_IDENTITY) + (4 + CFG_L_NETWORK) + 63 * (4 + CFG_L_PEER) + 64 * (4 + CFG_L_ROUTE);
    check("max: 63 peers and 64 routes fit a copy (6,812 bytes)", s.len == want && want == 6812 &&
                                                                     CFG_HDR_LEN + want <= CFG_COPY_BYTES);
    check("max: only copy A's sectors erased", erases[0] == 1 && erases[1] == 1 && erases[2] == 0 &&
                                                 erases[3] == 0);
    // the X25519s at boot: none (the stored public key, the static-static on first use)
    net_config_t back;
    reboot(&back);
    check("max: the peers' static-static not computed at boot", !wg_peer(1)->ss_ok && !wg_peer(63)->ss_ok);
    check("max: nor their cookie keys (a BLAKE2s each)", !wg_peer(1)->cookie_ok && !wg_peer(63)->cookie_ok);
    check("max: encrypt routes on their peer's current entry", hw_rt[5].encrypt && hw_rt[5].valid &&
                                                                 hw_rt[5].peer == wg_peer(6)->cur.entry &&
                                                                 wg_route_peer(5) == 6);
    check("max: the configured endpoint saved, not the roamed one", wg_peer(3)->cfg_has_ep &&
                                                                       wg_peer(3)->cfg_ep.port == 50003);
}

static void test_selection(void) {
    uint8_t v[CFG_L_PEER];
    // no copy
    blank();
    check("both copies erased: no saved configuration (defaults)", boot_source() == CFG_SRC_EMPTY);
    // A, B, both, a wrap
    pay_n = 0;
    v_net(v);
    item(CFG_T_NETWORK, v, CFG_L_NETWORK);
    write_copy(0, 4, 1, 0, 0, pay_n, 0, 0);
    check("A alone: A", boot_source() == CFG_SRC_FLASH && cfg_state()->copy == 0 && cfg_state()->seq == 4);
    blank();
    write_copy(1, 9, 1, 0, 0, pay_n, 0, 0);
    check("B alone: B", boot_source() == CFG_SRC_FLASH && cfg_state()->copy == 1);
    write_copy(0, 10, 1, 0, 0, pay_n, 0, 0);
    check("both: the higher sequence (A 10, B 9)", boot_source() == CFG_SRC_FLASH && cfg_state()->copy == 0);
    write_copy(0, 0xFFFFFFFFu, 1, 0, 0, pay_n, 0, 0);
    write_copy(1, 0, 1, 0, 0, pay_n, 0, 0);
    check("sequence wraps: B 0 is after A 0xFFFFFFFF", boot_source() == CFG_SRC_FLASH && cfg_state()->copy == 1);
    // the newer one bad
    write_copy(0, 7, 1, 0, 0, pay_n, 0, 0);
    write_copy(1, 8, 1, 0, 0, pay_n, 1, 0);
    check("newer payload CRC bad: the older copy loads", boot_source() == CFG_SRC_FLASH && cfg_state()->copy == 0 &&
                                                          copy_state(1) == CFG_COPY_BADPAY);
    write_copy(1, 8, 1, 0, 0, pay_n, 0, 1);
    check("newer header CRC bad: the older copy loads", boot_source() == CFG_SRC_FLASH && cfg_state()->copy == 0 &&
                                                         copy_state(1) == CFG_COPY_BADHDR);
    mem[CFG_COPY_BYTES] = 'X';
    check("bad magic: not a copy", copy_state(1) == CFG_COPY_BADHDR);
    write_copy(0, 7, 1, 0, 0, pay_n, 1, 0);
    check("both bad: damaged, defaults", boot_source() == CFG_SRC_DAMAGED && !wg_has_private());
    // versions
    write_copy(0, 7, 1, 0, 0, pay_n, 0, 0);
    write_copy(1, 8, 2, 0, 0, pay_n, 0, 0);
    check("newest of a newer major: refused, nothing loaded (not the older copy)",
          boot_source() == CFG_SRC_NEWER && copy_state(1) == CFG_COPY_NEWER);
    write_copy(1, 6, 2, 0, 0, pay_n, 0, 0);
    check("an older copy of a newer major: ours (newer) loads", boot_source() == CFG_SRC_FLASH && cfg_state()->copy == 0);
    {
        uint32_t keep = pay_n;
        uint8_t  x[5] = {1, 2, 3, 4, 5};
        item(9, x, 5);
        write_copy(1, 8, 1, 1, 0, pay_n, 0, 0);
        check("newer minor with an unknown item: loads, item skipped",
              boot_source() == CFG_SRC_FLASH && cfg_state()->copy == 1);
        pay_n = keep;
    }
    blank();
    write_copy(0, 3, 1, 0, 0, CFG_MAX_PAYLOAD + 1, 0, 0);
    check("length past the copy: not a header", copy_state(0) == CFG_COPY_BADHDR);
    // items
    struct { const char *what; int k; } bad[] = {
        {"a known item of the wrong length", 0}, {"an item past the payload", 1},
        {"a peer number twice", 2},             {"peer number 0", 3},
        {"route entry 64", 4},                  {"an encrypt route to a peer not in the copy", 5},
        {"the identity twice", 6},              {"key flag without the identity", 7},
        {"an endpoint on port 5", 8},           {"an item's second byte not 0", 9}};
    for (unsigned t = 0; t < sizeof(bad) / sizeof(bad[0]); t++) {
        uint8_t  w[CFG_L_PEER];
        uint32_t flags = 0;
        blank();
        pay_n = 0;
        switch (bad[t].k) {
            case 0: v_net(w); item(CFG_T_NETWORK, w, CFG_L_NETWORK - 1); break;
            case 1: v_net(w); item(CFG_T_NETWORK, w, CFG_L_NETWORK); pay_n -= 3; break;
            case 2: v_peer(w, 5); item(CFG_T_PEER, w, CFG_L_PEER); item(CFG_T_PEER, w, CFG_L_PEER); break;
            case 3: v_peer(w, 0); item(CFG_T_PEER, w, CFG_L_PEER); break;
            case 4: v_route(w, 64, 0, 0); item(CFG_T_ROUTE, w, CFG_L_ROUTE); break;
            case 5: v_route(w, 3, 1, 9); item(CFG_T_ROUTE, w, CFG_L_ROUTE); break;
            case 6: key_of(w, 1); item(CFG_T_IDENTITY, w, 64); item(CFG_T_IDENTITY, w, 64); flags = 1; break;
            case 7: v_net(w); item(CFG_T_NETWORK, w, CFG_L_NETWORK); flags = 1; break;
            case 8: v_peer(w, 5); w[1] = CFG_PF_EP; w[80] = 5; item(CFG_T_PEER, w, CFG_L_PEER); break;
            case 9: v_net(w); item(CFG_T_NETWORK, w, CFG_L_NETWORK); pay[1] = 1; break;
        }
        write_copy(0, 2, 1, 0, flags, pay_n, 0, 0);
        char what[96];
        snprintf(what, sizeof(what), "%s: the copy refused", bad[t].what);
        check(what, copy_state(0) == CFG_COPY_BADPAY && boot_source() == CFG_SRC_DAMAGED);
    }
    // a whole good one with gaps: peers 3, 17, 63; encrypt routes to them
    blank();
    pay_n = 0;
    key_of(v, 0x31);
    {
        uint8_t idv[64];
        for (int i = 0; i < 64; i++) idv[i] = (uint8_t)(0x31 + i);
        item(CFG_T_IDENTITY, idv, 64);
    }
    int nn[3] = {3, 17, 63};
    for (int i = 0; i < 3; i++) {
        v_peer(v, nn[i]);
        item(CFG_T_PEER, v, CFG_L_PEER);
    }
    for (int i = 0; i < 3; i++) {
        v_route(v, 20 + i, 1, nn[i]);
        item(CFG_T_ROUTE, v, CFG_L_ROUTE);
    }
    v_route(v, 40, 0, 7);
    item(CFG_T_ROUTE, v, CFG_L_ROUTE);
    write_copy(0, 1, 1, 0, CFG_F_KEY, pay_n, 0, 0);
    memset(hw_rt, 0, sizeof(hw_rt));
    hw_rt[50].valid = 1;  // a plain route of before: gone
    check("peer numbers with gaps: loaded", boot_source() == CFG_SRC_FLASH && cfg_state()->skipped == 0);
    check("... peers 3, 17, 63 at their numbers, nothing else",
          wg_peer(3) && wg_peer(17) && wg_peer(63) && !wg_peer(1) && !wg_peer(4) && wg_pool_free() == 60);
    check("... encrypt routes to their peers' current entries",
          hw_rt[21].valid && hw_rt[21].encrypt && hw_rt[21].peer == wg_peer(17)->cur.entry &&
              wg_route_peer(21) == 17 && wg_route_peer(22) == 63);
    check("... the plain route as saved, its raw peer index", hw_rt[40].valid && hw_rt[40].peer == 7 &&
                                                               !hw_rt[40].encrypt && wg_route_peer(40) == 0);
    check("... the routes exactly the saved ones (the one of before invalid)", !hw_rt[50].valid);
    check("... our key pair as stored, no X25519 (the stored public key)",
          wg_has_private() && wg_identity()->pub[0] == 0x51 && cfg_state()->key_saved);
    // a network not valid: the defaults, the rest loaded
    {
        uint8_t w[CFG_L_NETWORK];
        pay_n = 0;
        v_net(w);
        w[4 + 2] = 0x0F;  // eth1 mask 255.255.15.0: not contiguous
        item(CFG_T_NETWORK, w, CFG_L_NETWORK);
        v_peer(v, 2);
        item(CFG_T_PEER, v, CFG_L_PEER);
        write_copy(0, 1, 1, 0, 0, pay_n, 0, 0);
        net_config_t net;
        reboot(&net);
        net_config_t def = net_default();
        check("a network not valid (mask): the defaults, the rest loaded",
              cfg_state()->source == CFG_SRC_FLASH && cfg_state()->net_bad && wg_peer(2) &&
                  memcmp(&net, &def, sizeof(net)) == 0);
        v_net(w);
        w[32] = 0x03;  // a group MAC
        pay_n = 0;
        item(CFG_T_NETWORK, w, CFG_L_NETWORK);
        write_copy(0, 1, 1, 0, 0, pay_n, 0, 0);
        reboot(&net);
        check("a group MAC: the defaults", cfg_state()->net_bad && memcmp(&net, &def, sizeof(net)) == 0);
    }
    // a peer with our own key (never saved so): skipped with its routes
    {
        uint8_t idv[64];
        for (int i = 0; i < 64; i++) idv[i] = (uint8_t)(0x31 + i);
        pay_n = 0;
        item(CFG_T_IDENTITY, idv, 64);
        v_peer(v, 4);
        memcpy(v + 4, idv + 32, 32);
        item(CFG_T_PEER, v, CFG_L_PEER);
        v_route(v, 1, 1, 4);
        item(CFG_T_ROUTE, v, CFG_L_ROUTE);
        write_copy(0, 1, 1, 0, CFG_F_KEY, pay_n, 0, 0);
        check("a peer with our own key: skipped (2 items), its encrypt route a drop route (entry 0)",
              boot_source() == CFG_SRC_FLASH && cfg_state()->skipped == 2 && !wg_peer(4) && hw_rt[1].valid &&
                  hw_rt[1].encrypt && hw_rt[1].peer == 0 && wg_route_peer(1) == 0);
        check("... the configuration then unsaved (show config, the next save)", cfg_state()->unsaved);
        // the same with the identity after the peer
        pay_n = 0;
        item(CFG_T_PEER, v, CFG_L_PEER);
        item(CFG_T_IDENTITY, idv, 64);
        v_peer(v, 4);
        memcpy(v + 4, idv + 32, 32);
        pay_n = 0;
        item(CFG_T_PEER, v, CFG_L_PEER);
        item(CFG_T_IDENTITY, idv, 64);
        write_copy(0, 1, 1, 0, CFG_F_KEY, pay_n, 0, 0);
        check("... also when the identity comes after the peer", boot_source() == CFG_SRC_FLASH &&
                                                                    cfg_state()->skipped == 1 && !wg_peer(4) &&
                                                                    wg_has_private());
        check("routes written only under the boot's one pause", puts_unpaused == 0 && !paused);
    }
}

// the item reader (the e2e bench's check)
static int vis_peers, vis_routes, vis_id, vis_net;
static void vi(void *c, const uint8_t a[32], const uint8_t b[32]) { (void)c; (void)a; (void)b; vis_id++; }
static void vn(void *c, const net_config_t *n) { (void)c; (void)n; vis_net++; }
static void vp(void *c, int n, int f, uint16_t k, const uint8_t *a, const uint8_t *b, const uint8_t *m,
               const uint8_t *i, uint16_t p, uint8_t e) {
    (void)c; (void)n; (void)f; (void)k; (void)a; (void)b; (void)m; (void)i; (void)p; (void)e;
    vis_peers++;
}
static void vr(void *c, int r, const cfg_route_t *rt) { (void)c; (void)r; (void)rt; vis_routes++; }

static void test_save_rules(void) {
    net_config_t net, back;
    cfg_saved_t  s;
    blank();
    build("max", &net);
    check("save 1: copy A", cfg_save(&net, &s) == CFG_OK && s.copy == 0 && s.seq == 1);
    check("save 2: copy B (A holds the newest)", cfg_save(&net, &s) == CFG_OK && s.copy == 1 && s.seq == 2);
    check("save 3: copy A again", cfg_save(&net, &s) == CFG_OK && s.copy == 0 && s.seq == 3);
    check("each sector erased once a save of its copy", erases[0] == 2 && erases[1] == 2 && erases[2] == 1 &&
                                                         erases[3] == 1);
    {
        const cfg_visit_t v = {NULL, vi, vn, vp, vr};
        vis_peers = vis_routes = vis_id = vis_net = 0;
        check("cfg_read: copy A's items", cfg_read(0, &v) == CFG_COPY_VALID && vis_id == 1 && vis_net == 1 &&
                                              vis_peers == 63 && vis_routes == 64);
    }
    // a hand-made encrypt route (to a config cryptokeys entry, no WireGuard
    // peer): saved as a drop route, never left out (its traffic would then
    // take a route in clear); the configuration stays unsaved
    route_set(7, ipw(10, 7, 0, 0), ipw(255, 255, 0, 0), 0, 1, 1, 0);  // to no WireGuard peer
    wg_route_set(7, 0);
    hw_rt[7].peer = 9;
    check("a hand-made encrypt route: saved as a drop route (counted), still unsaved",
          cfg_save(&net, &s) == CFG_OK && s.dropped == 1 && cfg_state()->unsaved);
    // a removed peer's route (entry 0, as wg peer remove leaves it): saved as
    // a drop route as it is, not counted (what runs is what is saved)
    check("a removed peer's route: saved as a drop route, not counted", wg_peer_remove(20) == 0 &&
          hw_rt[19].peer == 0 && cfg_save(&net, &s) == CFG_OK && s.dropped == 1);
    reboot(&back);
    check("... after the boot both valid, encrypt, entry 0: no route in clear",
          hw_rt[7].valid && hw_rt[7].encrypt && hw_rt[7].peer == 0 && hw_rt[19].valid &&
              hw_rt[19].encrypt && hw_rt[19].peer == 0 && !wg_peer(20) && hw_rt[8].valid &&
              cfg_state()->skipped == 0);
    check("... a save then: no drop routes counted, nothing unsaved",
          cfg_save(&back, &s) == CFG_OK && s.dropped == 0 && !cfg_state()->unsaved);
    reboot(&back);
    // write-protected: the save fails, the old copy stays and loads; the next save the same copy
    wp = 1;
    uint32_t seq_before = cfg_state()->seq;
    check("write-protected: save fails (read-back)", cfg_save(&back, &s) == CFG_E_PROGRAM);
    wp = 0;
    reboot(&back);
    check("... the previous copy loads", cfg_state()->source == CFG_SRC_FLASH && cfg_state()->seq == seq_before);
    int bad_copy = 1 - cfg_state()->copy;
    check("... the next save goes to the same copy", cfg_save(&back, &s) == CFG_OK && s.copy == bad_copy);
    // a stuck erase: fails, the flash waited for after it
    stuck_erase = 1;
    tick_ns     = 100000000;  // 0.1 s a status read
    reboot(&back);
    int k0 = cfg_state()->copy;
    check("an erase that times out: save fails (a timeout)", cfg_save(&back, &s) == CFG_E_TIMEOUT);
    stuck_erase = 0;
    tick_ns     = 0;
    reboot(&back);
    check("... the previous copy loads", cfg_state()->source == CFG_SRC_FLASH && cfg_state()->copy == k0);
    // bits stuck at 1 in the other copy
    stuck_lo = LO + (uint32_t)(1 - k0) * CFG_COPY_BYTES + 700;
    stuck_hi = stuck_lo + 1;
    check("a bit stuck at 1: save fails (read-back)", cfg_save(&back, &s) == CFG_E_PROGRAM);
    stuck_lo = stuck_hi = 0;
    reboot(&back);
    check("... the previous copy loads", cfg_state()->source == CFG_SRC_FLASH && cfg_state()->copy == k0);
    // no flash
    present = 0;
    check("no flash: save refused", cfg_save(&back, &s) == CFG_E_NOFLASH);
    check("no flash: boot with the defaults", boot_source() == CFG_SRC_NOFLASH && !wg_has_private());
    present = 1;
    // erase config, then boot
    reboot(&back);
    check("erase config: both copies erased, read back", cfg_erase() == CFG_OK && cfg_state()->unsaved &&
                                                             !cfg_state()->key_saved);
    int ff = 1;
    for (uint32_t i = 0; i < 2 * CFG_COPY_BYTES; i++) ff &= mem[i] == 0xFF;
    check("... all 0xFF", ff && copy_state(0) == CFG_COPY_EMPTY && copy_state(1) == CFG_COPY_EMPTY);
    check("... the running configuration stays", wg_has_private() && wg_peer(63));
    check("... the next boot: no saved configuration", boot_source() == CFG_SRC_EMPTY && !wg_has_private() &&
                                                           !wg_peer(1));
    build("key", &back);
    cfg_save(&back, &s);
    wp = 1;
    check("erase config, write-protected: fails (read back), the copy stays",
          cfg_erase() == CFG_E_ERASE && boot_source() == CFG_SRC_FLASH);
    wp = 0;
}

// a route names its WireGuard peer's NUMBER, not its entry (which comes
// from the pool and differs after a reboot): peer 5 added first (entry
// 1), then peer 2 (entry 2); after the boot (in number order) peer 2 holds
// entry 1, peer 5 entry 2
static int vr_peer[64];
static void vr_take(void *c, int r, const cfg_route_t *rt) { (void)c; vr_peer[r] = rt->peer; }
static void test_numbers(void) {
    net_config_t net, back;
    cfg_saved_t  s;
    uint8_t      pub[32];
    blank();
    build("key", &net);
    for (int i = 0; i < 32; i++) pub[i] = (uint8_t)(0x55 + i);
    wg_peer_add_at(5, pub, NULL, NULL);
    for (int i = 0; i < 32; i++) pub[i] = (uint8_t)(0x22 + i);
    wg_peer_add_at(2, pub, NULL, NULL);
    route_set(3, ipw(10, 3, 0, 0), ipw(255, 255, 0, 0), 0, 1, 1, 5);
    route_set(4, ipw(10, 4, 0, 0), ipw(255, 255, 0, 0), 0, 1, 1, 2);
    check("numbers vs entries: peer 5 in entry 1, peer 2 in entry 2",
          wg_peer(5)->cur.entry == 1 && wg_peer(2)->cur.entry == 2 && hw_rt[3].peer == 1);
    check("... saved", cfg_save(&net, &s) == CFG_OK);
    const cfg_visit_t v = {NULL, NULL, NULL, NULL, vr_take};
    check("... the record names peers 5 and 2, not entries 1 and 2",
          cfg_read(0, &v) == CFG_COPY_VALID && vr_peer[3] == 5 && vr_peer[4] == 2);
    reboot(&back);
    check("... after the boot each route on its peer's entry (5: 2, 2: 1)",
          wg_peer(5)->cur.entry == 2 && wg_peer(2)->cur.entry == 1 && hw_rt[3].peer == 2 &&
              hw_rt[4].peer == 1 && wg_route_peer(3) == 5 && wg_route_peer(4) == 2);
}

// The header page goes last, and only once: until it lands, the copy has
// no valid header. A page of the payload programmed before it that does not
// read back (a stuck bit) leaves that copy without a header
static void test_order(void) {
    net_config_t net;
    cfg_saved_t  s;
    blank();
    build("max", &net);
    memset(prog_n, 0, sizeof(prog_n));
    check("order: saved", cfg_save(&net, &s) == CFG_OK && s.copy == 0);
    int heads = 0;
    for (int i = 0; i < prog_n[0] && i < 64; i++) heads += prog_at[0][i] == 0;
    check("... the header page programmed once, the last of the copy's programs",
          prog_n[0] >= 27 && heads == 1 && prog_at[0][prog_n[0] - 1] == 0);
    stuck_lo = CFG_FLASH_B + 3 * FLASH_PAGE + 5;  // the next save (B): its 4th page fails
    stuck_hi = stuck_lo + 1;
    check("... a payload page that fails: save fails", cfg_save(&net, &s) == CFG_E_PROGRAM);
    stuck_lo = stuck_hi = 0;
    check("... and the copy has no header (A still loads)", copy_state(1) == CFG_COPY_EMPTY &&
                                                               boot_source() == CFG_SRC_FLASH &&
                                                               cfg_state()->copy == 0);
}

// a valid copy this boot did not load: save must ask (cfg_unloaded)
static void test_unloaded(void) {
    net_config_t net;
    cfg_saved_t  s;
    blank();
    build("key", &net);
    check("no copy: nothing unloaded", boot_source() == CFG_SRC_EMPTY && !cfg_unloaded());
    build("key", &net);
    cfg_save(&net, &s);
    check("a copy loaded: nothing unloaded", boot_source() == CFG_SRC_FLASH && !cfg_unloaded());
    tick_ns = 10000000;
    op_left = 1000; op_kind = 0;
    wg_session_init();
    rtc_boot();
    cfg_boot(&net);
    op_left = 0;
    tick_ns = 0;
    check("busy at boot, a valid copy there: unloaded (save asks)", cfg_state()->source == CFG_SRC_BUSY &&
                                                                       cfg_unloaded());
    check("... a save (the user said yes), then no more question", cfg_save(&net, &s) == CFG_OK &&
                                                                     !cfg_unloaded());
    check("... nor after a second save", cfg_save(&net, &s) == CFG_OK && !cfg_unloaded());
    // a program that times out with the flash busy past the 2 s wait: the
    // clock's flash work must not start until the flash is done
    // (rtc_flash_late): rtc_flash_wait says busy
    rtc_ensure();
    tick_ns = 100000000;  // 0.1 s a status read
    busy_n  = 2;
    late_n  = 100;        // busy 10 s past the driver's timeout
    stuck_prog_once = 1;
    check("a program that times out: save fails (a timeout)", cfg_save(&net, &s) == CFG_E_TIMEOUT);
    check("... the clock's flash work waits for the flash (rtc_flash_late)", op_left > 0 && !rtc_flash_wait());
    op_left = 0;
    late_n  = 3;
    tick_ns = 0;
    check("... once it is done, the clock's flash work goes on", rtc_flash_wait());
}

// unsaved and key flags
static void test_flags(void) {
    net_config_t net;
    cfg_saved_t  s;
    blank();
    build("key", &net);
    reboot(&net);
    check("boot, no copy: nothing unsaved", !cfg_state()->unsaved);
    cfg_changed(0);
    check("a change: unsaved", cfg_state()->unsaved);
    uint8_t k[32];
    key_of(k, 3);
    wg_set_private(k);
    cfg_changed(1);
    check("save: nothing unsaved, the key saved", cfg_save(&net, &s) == CFG_OK && !cfg_state()->unsaved &&
                                                      cfg_state()->key_saved);
    cfg_changed(1);
    check("a new key: not saved", !cfg_state()->key_saved && cfg_state()->unsaved);
}

// Power lost at every erase and program of a save: the boot then gets the
// old copy or the new one, whole; the copy that loaded before is never
// erased; the next save works
static void test_power_loss(void) {
    net_config_t s0, s1, s2, back;
    cfg_saved_t  s;
    static uint8_t snap[SIZE];
    blank();
    build("key", &s0);
    cfg_save(&s0, &s);
    build("max", &s1);
    cfg_save(&s1, &s);  // B, seq 2: loads
    reboot(&back);
    uint32_t d1 = digest(&back);
    // the new state: max with one peer less, another network
    s2 = back;
    s2.wg_port = 40000;
    wg_peer_remove(40);
    uint32_t d2 = digest(&s2);
    memcpy(snap, mem, SIZE);
    // count the operations of a whole save
    ops = 0;
    check("the new state saved (A)", cfg_save(&s2, &s) == CFG_OK && s.copy == 0);
    int nops = ops, all_ok = 1, b_kept = 1, next_ok = 1;
    reboot(&back);
    check("... and loads", digest(&back) == d2);
    for (int c = 1; c <= nops; c++) {
        memcpy(mem, snap, SIZE);
        reboot(&back);  // the state of s1, then made s2 as above
        back.wg_port = 40000;
        wg_peer_remove(40);
        memset(erases, 0, sizeof(erases));
        ops    = 0;
        cut_at = c;
        if (!setjmp(cut_jmp)) cfg_save(&back, &s);
        cut_at = 0;
        b_kept = b_kept && erases[2] == 0 && erases[3] == 0;
        reboot(&back);
        uint32_t d = digest(&back);
        int      want_new = 0;
        if (d != d1 && d != d2) all_ok = 0;
        if (cfg_state()->source != CFG_SRC_FLASH) all_ok = 0;
        (void)want_new;
        // the next save works and loads
        int r = cfg_save(&back, &s);
        uint32_t dn = digest(&back);
        reboot(&back);
        next_ok = next_ok && r == CFG_OK && digest(&back) == dn;
    }
    char what[96];
    snprintf(what, sizeof(what), "power lost at each of the %d erases and programs: old or new copy, whole", nops);
    check(what, all_ok && nops >= 25);
    check("... the copy that loaded never erased during the save", b_kept);
    check("... the next save works and loads", next_ok);
}

// a boot with the flash busy from before (a warm reboot)
static void test_busy_boot(void) {
    net_config_t net;
    cfg_saved_t  s;
    blank();
    build("key", &net);
    cfg_save(&net, &s);
    tick_ns = 10000000;  // 10 ms a status read
    // busy 0.5 s: waited for, then loaded
    op_left = 50; op_kind = 0;
    wg_session_init();
    rtc_boot();
    cfg_boot(&net);
    check("flash busy 0.5 s at boot: waited for, the copy loads", cfg_state()->source == CFG_SRC_FLASH);
    // busy past 2 s: not loaded
    op_left = 1000; op_kind = 0;
    wg_session_init();
    rtc_boot();
    cfg_boot(&net);
    check("flash busy past 2 s: not loaded (defaults)", cfg_state()->source == CFG_SRC_BUSY && !wg_has_private());
    op_left = 0;
    tick_ns = 0;
}

// save while the clock's mark write is in flight: it finishes first, both land
static void test_with_clock(void) {
    net_config_t net;
    cfg_saved_t  s;
    blank();
    busy_n = 20;
    rtc_boot();
    for (int i = 0; i < 3; i++) rtc_poll();  // the scan, the erase started: in flight
    check("a clock record write in flight", !rtc_ready() || rtc_state()->writing || op_left);
    build("key", &net);
    int r = cfg_save(&net, &s);
    check("save while the clock writes: both done", r == CFG_OK && rtc_ready() && rtc_state()->flash_ok);
    reboot(&net);
    check("... the configuration loads, the clock's mark too", cfg_state()->source == CFG_SRC_FLASH &&
                                                                  rtc_state()->boots == 2);
    busy_n = 2;
}

// a saved route to a gateway out of a port without an address (#96): skipped
// at boot, by the network the boot runs (the copy's, else the defaults)
static void v_route_out(uint8_t v[CFG_L_ROUTE], int r, int dst, uint32_t gw, int enc, int peer) {
    v_route(v, r, enc, peer);
    for (int i = 0; i < 4; i++) v[9 + i] = (uint8_t)(gw >> (24 - 8 * i));
    v[13] = (uint8_t)dst;
}
static void test_unnumbered(void) {
    uint8_t      v[CFG_L_PEER], w[CFG_L_NETWORK];
    net_config_t net;
    const uint32_t GW1 = ipw(192, 168, 1, 1), GW4 = ipw(172, 30, 0, 1);
    blank();
    reset_state();
    pay_n = 0;
    v_net(w);  // net_max: eth1 to eth3 with an address, eth4 none
    item(CFG_T_NETWORK, w, CFG_L_NETWORK);
    v_peer(v, 3);
    item(CFG_T_PEER, v, CFG_L_PEER);
    v_route_out(v, 4, 4, GW4, 0, 0);  // plain, to a gateway out of eth4: skipped
    item(CFG_T_ROUTE, v, CFG_L_ROUTE);
    v_route_out(v, 5, 4, 0, 0, 0);  // directly connected out of eth4: kept
    item(CFG_T_ROUTE, v, CFG_L_ROUTE);
    v_route_out(v, 6, 4, GW4, 1, 3);  // encrypt (no neighbor step): kept
    item(CFG_T_ROUTE, v, CFG_L_ROUTE);
    v_route_out(v, 7, 1, GW1, 0, 0);  // to a gateway out of eth1 (an address): kept
    item(CFG_T_ROUTE, v, CFG_L_ROUTE);
    v_route_out(v, 8, 7, GW4, 0, 0);  // to every port (no neighbor step): kept
    item(CFG_T_ROUTE, v, CFG_L_ROUTE);
    write_copy(0, 1, 1, 0, 0, pay_n, 0, 0);
    puts_unpaused = 0;
    reboot(&net);
    const cfg_state_t *s = cfg_state();
    check("#96: a gateway route out of a port without an address: skipped, counted",
          s->source == CFG_SRC_FLASH && !hw_rt[4].valid && s->unnumbered == (1ull << 4) &&
              s->skipped == 1 && s->unsaved);
    check("... directly connected out of it, encrypt, out of a port with one, to all: kept",
          hw_rt[5].valid && hw_rt[6].valid && hw_rt[6].encrypt && hw_rt[7].valid && hw_rt[8].valid &&
              hw_rt[7].gw == GW1);
    check("... freed under the boot's one pause", puts_unpaused == 0 && !paused);
    // the network after the route: it decides all the same (eth4 with an address)
    pay_n = 0;
    v_route_out(v, 4, 4, GW4, 0, 0);
    item(CFG_T_ROUTE, v, CFG_L_ROUTE);
    v_net(w);
    w[24] = 172; w[25] = 30; w[26] = 0; w[27] = 2;          // eth4 172.30.0.2
    w[28] = 255; w[29] = 255; w[30] = 255; w[31] = 0;      // /24
    item(CFG_T_NETWORK, w, CFG_L_NETWORK);
    write_copy(0, 1, 1, 0, 0, pay_n, 0, 0);
    reboot(&net);
    check("... a network after the route that gives eth4 an address: kept",
          cfg_state()->source == CFG_SRC_FLASH && hw_rt[4].valid && cfg_state()->unnumbered == 0 &&
              cfg_state()->skipped == 0);
    // no network saved: the defaults (eth1 only)
    pay_n = 0;
    v_route_out(v, 9, 2, GW4, 0, 0);
    item(CFG_T_ROUTE, v, CFG_L_ROUTE);
    v_route_out(v, 10, 1, GW1, 0, 0);
    item(CFG_T_ROUTE, v, CFG_L_ROUTE);
    write_copy(0, 1, 1, 0, 0, pay_n, 0, 0);
    reboot(&net);
    check("... no network saved: by the defaults, out of eth2 skipped, out of eth1 kept",
          cfg_state()->source == CFG_SRC_FLASH && !hw_rt[9].valid && hw_rt[10].valid &&
              cfg_state()->unnumbered == (1ull << 9));
    check("net_route_unnumbered: the port, or 0",
          net_route_unnumbered(&net, 2, 0, GW4, 1) == 2 && net_route_unnumbered(&net, 2, 0, 0, 1) == 0 &&
              net_route_unnumbered(&net, 2, 1, GW4, 1) == 0 && net_route_unnumbered(&net, 2, 0, GW4, 0) == 0 &&
              net_route_unnumbered(&net, 1, 0, GW1, 1) == 0 && net_route_unnumbered(&net, 6, 0, GW4, 1) == 0 &&
              net_route_unnumbered(&net, 0, 0, GW4, 1) == 0);
}

// saved routes out of order (#118, from a firmware before the check): in
// entry order, one that an earlier kept route holds, or with its prefix, is
// skipped (the later of two: it never matched anyway); nothing is moved. A
// mask not contiguous (the older CLI took one) is kept, held by its set
static void v_route_pm(uint8_t v[CFG_L_ROUTE], int r, uint32_t ip, uint32_t mask, int enc, int peer) {
    v_route(v, r, enc, peer);
    for (int i = 0; i < 4; i++) {
        v[1 + i] = (uint8_t)(ip >> (24 - 8 * i));
        v[5 + i] = (uint8_t)(mask >> (24 - 8 * i));
    }
}
static void test_route_order(void) {
    uint8_t        v[CFG_L_PEER];
    net_config_t   net;
    const uint32_t M16 = ipw(255, 255, 0, 0), M24 = ipw(255, 255, 255, 0);
    blank();
    reset_state();
    pay_n = 0;
    v_peer(v, 3);
    item(CFG_T_PEER, v, CFG_L_PEER);
    v_route_pm(v, 0, ipw(10, 1, 1, 0), M24, 0, 0);  // kept
    item(CFG_T_ROUTE, v, CFG_L_ROUTE);
    v_route_pm(v, 1, ipw(10, 1, 0, 0), M16, 0, 0);  // after the /24 inside it: kept
    item(CFG_T_ROUTE, v, CFG_L_ROUTE);
    v_route_pm(v, 2, ipw(10, 1, 2, 0), M24, 0, 0);  // inside route 1: skipped
    item(CFG_T_ROUTE, v, CFG_L_ROUTE);
    v_route_pm(v, 3, ipw(10, 1, 0, 0), M16, 0, 0);  // route 1's prefix: skipped
    item(CFG_T_ROUTE, v, CFG_L_ROUTE);
    v_route_pm(v, 4, ipw(10, 9, 0, 0), ipw(255, 0, 255, 0), 0, 0);  // not contiguous: kept
    item(CFG_T_ROUTE, v, CFG_L_ROUTE);
    v_route_pm(v, 5, ipw(10, 1, 3, 0), M24, 1, 3);  // encrypt, inside route 1: skipped
    item(CFG_T_ROUTE, v, CFG_L_ROUTE);
    v_route_pm(v, 6, ipw(172, 16, 0, 0), M16, 0, 0);  // disjoint: kept
    item(CFG_T_ROUTE, v, CFG_L_ROUTE);
    // before route 7 in the copy: the boot checks in entry order all the same
    v_route_pm(v, 8, ipw(10, 1, 2, 128), ipw(255, 255, 255, 128), 0, 0);  // inside route 1: skipped
    item(CFG_T_ROUTE, v, CFG_L_ROUTE);
    v_route_pm(v, 7, ipw(10, 9, 0, 0), M24, 0, 0);  // inside route 4: skipped
    item(CFG_T_ROUTE, v, CFG_L_ROUTE);
    v_route_pm(v, 62, 0, 0, 0, 0);  // the default route: kept
    item(CFG_T_ROUTE, v, CFG_L_ROUTE);
    v_route_pm(v, 63, ipw(192, 168, 0, 0), M16, 0, 0);  // after the default route: skipped
    item(CFG_T_ROUTE, v, CFG_L_ROUTE);
    write_copy(0, 1, 1, 0, 0, pay_n, 0, 0);
    puts_unpaused = 0;
    reboot(&net);
    const cfg_state_t *s = cfg_state();
    const uint64_t     out = (1ull << 2) | (1ull << 3) | (1ull << 5) | (1ull << 7) | (1ull << 8) |
                                   (1ull << 63);
    check("#118: saved routes out of order: the later one skipped, counted, unsaved",
          s->source == CFG_SRC_FLASH && s->misordered == out && s->skipped == 6 && s->unnumbered == 0 &&
              s->unsaved);
    check("... the routes in order kept at their entries, as saved (the mask not contiguous too)",
          hw_rt[0].valid && hw_rt[0].ip == ipw(10, 1, 1, 0) && hw_rt[1].valid && hw_rt[1].mask == M16 &&
              hw_rt[4].valid && hw_rt[4].mask == ipw(255, 0, 255, 0) && hw_rt[6].valid && hw_rt[62].valid &&
              hw_rt[62].mask == 0);
    check("... the skipped ones free, the encrypt one no peer's route",
          !hw_rt[2].valid && !hw_rt[3].valid && !hw_rt[5].valid && !hw_rt[7].valid && !hw_rt[8].valid &&
              !hw_rt[63].valid && !hw_rt[5].encrypt && wg_route_peer(5) == 0 && wg_peer(3));
    check("... freed under the boot's one pause", puts_unpaused == 0 && !paused);
    // a save then writes what runs: the next boot skips nothing
    cfg_saved_t sv;
    check("... saved again: the next boot in order, nothing skipped",
          cfg_save(&net, &sv) == CFG_OK && boot_source() == CFG_SRC_FLASH && cfg_state()->skipped == 0 &&
              cfg_state()->misordered == 0 && hw_rt[1].valid && !hw_rt[2].valid && hw_rt[62].valid);
    // the "max" record (64 disjoint routes) and the RTL bench's: nothing skipped
    build("max", &net);
    check("... the max record's 64 routes: in order", cfg_save(&net, &sv) == CFG_OK &&
                                                         boot_source() == CFG_SRC_FLASH &&
                                                         cfg_state()->misordered == 0);
}

// ---- the reference records (cfg_ref.py) and the RTL bench's image --------------------------
static void dump_ref(void) {
    static const char *names[] = {"empty", "key", "max"};
    for (int k = 0; k <= 300; k += 7) {
        uint8_t b[300];
        for (int i = 0; i < k; i++) b[i] = (uint8_t)(i * 37 + k);
        printf("crc %d %08x\n", k, cfg_crc32(0, b, (uint32_t)k));
    }
    for (int t = 0; t < 3; t++) {
        net_config_t net;
        cfg_saved_t  s;
        blank();
        build(names[t], &net);
        cfg_save(&net, &s);
        printf("record %s ", names[t]);
        for (uint32_t i = 0; i < CFG_HDR_LEN + s.len; i++) printf("%02x", mem[i]);
        printf("\n");
    }
}

// the RTL bench's record (4.sim, UART_PRELOAD_TEST): key 0xA0.., peer 1
// (key 0xB0.., psk 0xC0.., keepalive 25), the UDP test's routes 0, 1 and 63,
// an encrypt route 10 to peer 1, a plain route 11, eth3 192.168.30.1/24
// with WireGuard on it, UDP port 51999. full: 63 peers, routes 3 .. 62
// encrypt to peers 3 .. 62 (the boot time with the most to restore; the
// default route 63 last, #118)
static int preload(const char *what, const char *file) {
    net_config_t net = net_default();
    cfg_saved_t  s;
    uint8_t      k[32], pub[32], psk[32];
    const uint8_t ip3[4] = {192, 168, 30, 1}, m24[4] = {255, 255, 255, 0};
    blank();
    reset_state();
    key_of(k, 0xA0);
    wg_set_private(k);
    memcpy(net.ifc[2].ip, ip3, 4);
    memcpy(net.ifc[2].sub_mask, m24, 4);
    net.wg_ifc  = 3;
    net.wg_port = 51999;
    key_of(pub, 0xB0);
    key_of(psk, 0xC0);
    wg_peer_add_at(5, pub, psk, NULL);  // its number not its entry after the boot (2)
    wg_peer_set_keepalive(5, 25);
    route_set(0, ipw(192, 168, 152, 1), 0xFFFFFFFFu, 0, 2, 0, 0);
    route_set(1, ipw(192, 168, 1, 4), 0xFFFFFFFFu, 0, 4, 0, 0);
    route_set(63, 0, 0, 0, 0, 0, 0);  // the default route: last (#118)
    if (!strcmp(what, "full")) {
        for (int n = 1; n < WG_PEERS; n++) {  // 5 is there: refused
            for (int i = 0; i < 32; i++) pub[i] = (uint8_t)(0x41 + n * 7 + i);  // never peer 5's 0xB0 ..
            wg_peer_add_at(n, pub, psk, NULL);
        }
        for (int r = 3; r < WG_ROUTES - 1; r++) route_set(r, ipw(10, r, 0, 0), ipw(255, 255, 0, 0), 0, 1, 1, r);
    } else {
        key_of(pub, 0xD0);
        wg_peer_add_at(2, pub, NULL, NULL);  // entry 1 after the boot
        route_set(10, ipw(10, 7, 0, 0), ipw(255, 255, 0, 0), 0, 3, 1, 5);
        route_set(11, ipw(10, 9, 9, 0), ipw(255, 255, 255, 0), ipw(192, 168, 30, 2), 3, 0, 0);
        route_set(12, ipw(10, 12, 0, 0), ipw(255, 255, 0, 0), 0, 3, 1, 2);
        route_set(13, ipw(10, 13, 0, 0), ipw(255, 255, 0, 0), 0, 3, 1, 0);  // hand-made: a drop route
    }
    if (cfg_save(&net, &s) != CFG_OK || s.copy != 0) return 1;
    FILE *f = fopen(file, "w");
    if (!f) return 1;
    // the flash model wraps its address at 32 KiB (tb.sv ADDR_BITS 15)
    fprintf(f, "@%x\n", CFG_FLASH_A & 0x7FFFu);
    for (uint32_t i = 0; i < CFG_HDR_LEN + s.len; i++) fprintf(f, "%02x\n", mem[i]);
    fclose(f);
    fprintf(stderr, "preload %s: %u bytes, %s\n", what, CFG_HDR_LEN + s.len, file);
    return 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    srand(1);
    if (argc == 2 && !strcmp(argv[1], "ref")) {
        dump_ref();
        return 0;
    }
    if (argc == 4 && !strcmp(argv[1], "preload")) return preload(argv[2], argv[3]);
    test_crc();
    test_roundtrip("empty", 0);
    test_roundtrip("key", 0);
    test_roundtrip("max", 0);
    test_max();
    test_selection();
    test_save_rules();
    test_numbers();
    test_order();
    test_unloaded();
    test_flags();
    test_power_loss();
    test_busy_boot();
    test_with_clock();
    test_unnumbered();
    test_route_order();
    printf("%s %d checks, %d failed\n", fails ? "FAIL" : "PASS", checks, fails);
    return fails != 0;
}

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
