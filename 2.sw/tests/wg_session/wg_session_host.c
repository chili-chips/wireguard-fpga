// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

// Host test of 2.sw/app/wg_session.c (the device), against a peer driven
// directly with noise.c. The platform (wg_hw_*) is faked: the cryptokey
// table entries it would write are kept here and checked.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "wg_session.h"
#include "rtc.h"
#include "chacha20poly1305.h"

static int fails, checks;
static void check(const char *what, int ok) {
    checks++;
    if (!ok) { fprintf(stderr, "FAIL %s\n", what); fails++; }
}

static void key(uint8_t k[32], int b) { for (int i = 0; i < 32; i++) k[i] = (uint8_t)(b + i); }

// ---- the fake platform ----
static uint32_t     rng_ctr;
static wg_install_t table[WG_ENTRIES];
static int          table_set[WG_ENTRIES], installs, hw_busy;
// the peer tags (local_port.tag): written at install, moved with the routes
static int          hw_tag[WG_ENTRIES], tag_bad;

void wg_hw_random(uint8_t out[32]) {
    for (int i = 0; i < 32; i++) out[i] = (uint8_t)(rng_ctr * 37 + i * 11 + 1);
    rng_ctr++;
}
void random_32bytes(uint8_t *out) { wg_hw_random(out); }  // cookie.c's secrets
// the entries' counters (the timers, #80), as the data plane would move them
static uint64_t hw_send_cnt[WG_ENTRIES], hw_recv_cnt[WG_ENTRIES], hw_recv_win[WG_ENTRIES];
int wg_hw_install(int n, const wg_install_t *in) {
    if (hw_busy) return -1;
    installs++;
    table[n]       = *in;
    table_set[n]   = 1;
    hw_tag[n]      = in->tag;
    hw_send_cnt[n] = hw_recv_cnt[n] = hw_recv_win[n] = 0;
    return 0;
}
// the routes' peer_idx (the session pool, #85)
static int hw_route[WG_ROUTES], route_moves;
// keys out (wg_hw_clear): never refused; with hw_busy, forced (counted).
// Each entry cleared counts as a table write (installs), as before it
static int clears_forced;
int wg_hw_clear(uint64_t routes, uint64_t entries) {
    for (int r = 0; r < WG_ROUTES; r++) {
        if ((routes >> r) & 1) hw_route[r] = 0;
    }
    for (int n = 0; n < WG_ENTRIES; n++) {
        if (!((entries >> n) & 1)) continue;
        installs++;
        memset(&table[n], 0, sizeof(table[n]));
        table_set[n]   = 0;
        hw_tag[n]      = 0;
        hw_send_cnt[n] = hw_recv_cnt[n] = hw_recv_win[n] = 0;
    }
    clears_forced += hw_busy != 0;
    return hw_busy != 0;
}
void wg_hw_counters(int n, uint64_t *s, uint64_t *r, uint64_t *w) {
    *s = hw_send_cnt[n]; *r = hw_recv_cnt[n]; *w = hw_recv_win[n];
}
static int take_busy;  // only wg_hw_take_send_cnt does not drain
int wg_hw_take_send_cnt(int n, uint64_t *c) {
    if (hw_busy || take_busy) return -1;
    *c = hw_send_cnt[n]++;
    return 0;
}
// a keepalive to us (#92): its counter into the entry's window, as main.cpp
// (counts its pauses); recv_race: the decryptor took c before the pause
static int recv_busy, recv_pauses, recv_race;  // recv_busy: only it does not drain
int wg_hw_recv_update(int n, uint64_t c, uint64_t *cnt, uint64_t *win) {
    recv_pauses++;
    if (hw_busy || recv_busy) return -1;
    if (recv_race) wg_replay_update(&hw_recv_cnt[n], &hw_recv_win[n], c);
    *cnt = hw_recv_cnt[n];
    *win = hw_recv_win[n];
    return wg_replay_update(&hw_recv_cnt[n], &hw_recv_win[n], c);
}
// the routes moved, the entries' tags with them, and the pauses that moved
// them; and the tries (also those that did not drain)
static int route_tries;
int wg_hw_routes(uint64_t routes, uint64_t entries, int e) {
    route_tries++;
    if (hw_busy) return -1;
    route_moves++;
    for (int r = 0; r < WG_ROUTES; r++) {
        if ((routes >> r) & 1) hw_route[r] = e;
    }
    for (int x = 0; x < WG_ENTRIES; x++) {
        if ((entries >> x) & 1) hw_tag[x] = e;
    }
    return 0;
}
// the messages the timers send: the last few, with their times
#define TX_MAX 64
static uint8_t       tx_msg[TX_MAX][WG_MSG_INIT_LEN];
static size_t        tx_len[TX_MAX];
static uint32_t      tx_at[TX_MAX];
static wg_endpoint_t tx_dst;
static int           tx_n;
void wg_hw_send(const wg_endpoint_t *dst, const uint8_t *msg, size_t len) {
    if (tx_n < TX_MAX && len <= WG_MSG_INIT_LEN) {
        memcpy(tx_msg[tx_n], msg, len);
        tx_len[tx_n] = len;
        tx_at[tx_n]  = wg_timer_ms();
    }
    tx_dst = *dst;
    tx_n++;
}
void rtc_host_advance_ms(uint64_t ms);  // rtc_host.c
void rtc_host_jump(uint64_t s);         // rtc_host.c
extern int rtc_host_wall_reads;         // rtc_host.c

// the X25519 calls, counted (the Makefile links them with --wrap)
#include "curve25519.h"
static int x_dh, x_pub;
int __real_curve25519_compute_shared_secret(uint8_t s[32], const uint8_t priv[32], const uint8_t pub[32]);
int __real_curve25519_generate_public_key(uint8_t pub[32], const uint8_t priv[32]);
int __wrap_curve25519_compute_shared_secret(uint8_t s[32], const uint8_t priv[32], const uint8_t pub[32]) {
    x_dh++;
    return __real_curve25519_compute_shared_secret(s, priv, pub);
}
int __wrap_curve25519_generate_public_key(uint8_t pub[32], const uint8_t priv[32]) {
    x_pub++;
    return __real_curve25519_generate_public_key(pub, priv);
}

static uint32_t le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

// the timer tests (#80): ms pass in polls of 250 ms; each poll the data
// plane sends to and receives from peer tm_peer, when asked to, on the
// entry its routes point at (its current one)
// the peer tags follow the routes (lkup_egress's AllowedIPs check compares
// them): an entry with keys has its peer's current entry as its tag, also
// as that peer's next or old entry; a cleared one 0
static int tags_ok(void) {
    for (int x = 1; x < WG_ENTRIES; x++) {
        int want = 0;
        for (int n = 1; n < WG_PEERS && table_set[x]; n++) {
            const wg_peer_t *p = wg_peer(n);
            if (p && (p->cur.entry == x || p->next.entry == x || p->prev.entry == x)) want = p->cur.entry;
        }
        if (hw_tag[x] != want) return 0;
    }
    return 1;
}

static int tm_peer;
static void run_ms(uint32_t ms, int send, int recv) {
    for (uint32_t t = 0; t < ms; t += 250) {
        int e = wg_peer(tm_peer)->cur.entry;
        if (send) hw_send_cnt[e]++;
        if (recv) hw_recv_cnt[e]++;
        rtc_host_advance_ms(250);
        wg_session_timers();
        tag_bad += !tags_ok();
    }
}
static uint32_t age_ms(void) { return wg_timer_ms() - wg_peer(tm_peer)->cur.t_start; }
// one poll of the timers, a poll interval later
static uint32_t poll_ms;  // the clock as the last poll began
static void poll(void) {
    rtc_host_advance_ms(WG_TIMER_POLL_MS);
    poll_ms = wg_timer_ms();
    wg_session_timers();
    tag_bad += !tags_ok();
}
// t was set in the last poll: from poll_ms to now (the host clock is real
// time, so it may tick between the poll and this check)
static int in_last_poll(uint32_t t) { return t - poll_ms <= wg_timer_ms() - poll_ms; }
static int cur_of(int n) { return wg_peer(n)->cur.entry; }
static int next_of(int n) { return wg_peer(n)->next.entry; }
static int is_init(int i) { return i < tx_n && tx_len[i] == WG_MSG_INIT_LEN && tx_msg[i][0] == WG_MSG_INIT; }
// the last message 1 the timers sent from entry e (its index), from tx_msg[from]: or -1
static int last_init(int e, int from) {
    int last = -1;
    for (int i = from; i < tx_n && i < TX_MAX; i++) {
        if (is_init(i) && (le32(tx_msg[i] + 4) & 63) == (uint32_t)e) last = i;
    }
    return last;
}
// the message 1s the timers sent from tx_msg[from] on
static int inits_from(int from) {
    int k = 0;
    for (int i = from; i < tx_n && i < TX_MAX; i++) k += is_init(i);
    return k;
}
// a keepalive (#92) to receiver index rcv, counter c, under key: the tag over nothing
static void make_keepalive(uint8_t m[WG_MSG_KEEPALIVE_LEN], const uint8_t key[32], uint32_t rcv,
                           uint64_t c) {
    uint8_t nn[12] = {0};
    memset(m, 0, 16);
    m[0] = WG_MSG_DATA;
    for (int i = 0; i < 4; i++) m[4 + i] = (uint8_t)(rcv >> (8 * i));
    for (int i = 0; i < 8; i++) m[8 + i] = nn[4 + i] = (uint8_t)(c >> (8 * i));
    chacha20poly1305_encrypt(m + 16, m + 16, key, nn, NULL, 0, NULL, 0);
}

// 12 .. 14: a fresh device (key dev_priv) and fake table
static void fresh(const uint8_t dev_priv[32]) {
    wg_session_init();
    wg_set_private(dev_priv);
    wg_set_load_mode(WG_LOAD_OFF);
    memset(table, 0, sizeof(table));
    memset(table_set, 0, sizeof(table_set));
    memset(hw_tag, 0, sizeof(hw_tag));
    memset(hw_route, 0, sizeof(hw_route));
    memset(hw_send_cnt, 0, sizeof(hw_send_cnt));
    memset(hw_recv_cnt, 0, sizeof(hw_recv_cnt));
    memset(hw_recv_win, 0, sizeof(hw_recv_win));
    tx_n = 0;
}
// we initiate to peer n (pid: its identity), it answers with index ridx:
// 1 when we took its message 2. r: the peer's side of the session
static int our_handshake(int n, const wg_identity_t *pid, const uint8_t *psk, uint32_t ridx,
                         wg_handshake_t *r) {
    uint8_t       m1[WG_MSG_INIT_LEN], m2[WG_MSG_RESP_LEN], is[32], ts[12], e2[32], out[WG_MSG_INIT_LEN];
    size_t        ol;
    wg_endpoint_t to, back;
    key(e2, (int)(ridx & 0x7F));
    memset(r, 0, sizeof(*r));
    if (wg_session_initiate(n, m1, &to) != 0 || wg_consume_initiation(pid, r, m1, is, ts) != 0) return 0;
    if (psk) memcpy(r->psk, psk, 32);
    return wg_create_response(r, ridx, e2, m2) == 0 && wg_session_rx(m2, sizeof(m2), &to, out, &ol, &back) == 0;
}
// the peer (pid) initiates with index idx, we answer: 1 when it took our
// message 2. ph: its side of the session. Each call a newer timestamp
static int their_handshake(const wg_identity_t *pid, const uint8_t *psk, const wg_endpoint_t *from,
                           uint32_t idx, wg_handshake_t *ph) {
    static uint8_t tsb = 0x10;
    uint8_t        ts[12] = {0x40, 0, 0, 0, 0x6b, 0, 0, 0, 0, 0, 0, 0}, e1[32], m1[WG_MSG_INIT_LEN];
    uint8_t        out[WG_MSG_INIT_LEN];
    size_t         ol;
    wg_endpoint_t  back;
    ts[7] = tsb++;
    key(e1, (int)(idx & 0x7F));
    memset(ph, 0, sizeof(*ph));
    memcpy(ph->remote_static, wg_identity()->pub, 32);
    if (psk) memcpy(ph->psk, psk, 32);
    return wg_create_initiation(pid, ph, idx, e1, ts, m1) == 0 &&
           wg_session_rx(m1, sizeof(m1), from, out, &ol, &back) == 0 && ol == WG_MSG_RESP_LEN &&
           wg_consume_response(pid, ph, out) == 0;
}
static int zero32(const uint8_t *k) {
    int z = 1;
    for (int i = 0; i < 32; i++) z &= k[i] == 0;
    return z;
}

int main(void) {
    uint8_t dev_priv[32], peer_priv[32], other_priv[32], psk[32], e[32];
    key(dev_priv, 0x10); key(peer_priv, 0x30); key(other_priv, 0x70); key(psk, 0x90); key(e, 0x50);
    wg_identity_t peer, other;
    wg_identity_init(&peer, peer_priv);
    wg_identity_init(&other, other_priv);

    const wg_endpoint_t src = {{0x02, 0, 0, 0, 0, 0x22}, {10, 0, 0, 1}, 51820, 2};
    uint8_t out[WG_MSG_INIT_LEN], m1[WG_MSG_INIT_LEN], m2[WG_MSG_RESP_LEN], is[32], ts[12];
    size_t out_len;
    wg_endpoint_t dst;

    // set-up
    wg_session_init();
    uint8_t ts1[12] = {0x40, 0, 0, 0, 0x6a, 0, 0, 1, 0, 0, 0, 0};
    memset(m1, 0, sizeof(m1)); m1[0] = WG_MSG_INIT;
    check("no key: message 1 dropped", wg_session_rx(m1, sizeof(m1), &src, out, &out_len, &dst) == -1);
    wg_set_private(dev_priv);
    const uint8_t *dev_pub = wg_identity()->pub;
    check("our own key is no peer", wg_peer_add(dev_pub, NULL, NULL) == -1);
    int n = wg_peer_add(peer.pub, psk, NULL);
    check("peer 1 added, its current entry 1 from the pool (no keys)",
          n == 1 && cur_of(1) == 1 && !wg_peer(1)->live && wg_pool_free() == 62 && installs == 0);
    check("a route to peer 1 names its current entry", wg_route_set(0, 1) == 1 && wg_route_peer(0) == 1);
    hw_route[0] = 1;  // as config routes writes it
    check("a route to no peer is not ours", wg_route_set(1, 5) == -1 && wg_route_peer(1) == 0);
    check("added twice refused", wg_peer_add(peer.pub, NULL, NULL) == -1);
    check("no endpoint yet: no initiation", wg_session_initiate(n, m1, &dst) == -1);
    check("load detection on by default", wg_load_mode() == WG_LOAD_AUTO && !wg_under_load());
    wg_set_load_mode(WG_LOAD_OFF);  // 1 .. 4b send faster than WG_LOAD_MAX a second: 4c tests it

    // 1. the peer initiates; we respond and install the keys
    wg_handshake_t ph; memset(&ph, 0, sizeof(ph));
    memcpy(ph.remote_static, dev_pub, 32); memcpy(ph.psk, psk, 32);
    check("peer builds message 1", wg_create_initiation(&peer, &ph, 0x1111, e, ts1, m1) == 0);
    check("we answer message 1", wg_session_rx(m1, sizeof(m1), &src, out, &out_len, &dst) == 0);
    check("answer: 92 bytes to the source", out_len == WG_MSG_RESP_LEN && memcmp(&dst, &src, sizeof(src)) == 0);
    check("peer accepts our answer", wg_consume_response(&peer, &ph, out) == 0);
    int ne = next_of(1);
    check("the session in a new entry (2), the next one, waiting for confirmation",
          ne == 2 && table_set[2] && installs == 1 && wg_peer(1)->next.state == WG_KP_PENDING
          && wg_pool_free() == 61);
    check("encrypt key = peer's receive key", memcmp(table[ne].send_key, ph.recv_key, 32) == 0);
    check("decrypt key = peer's send key", memcmp(table[ne].recv_key, ph.send_key, 32) == 0);
    check("remote_id = the peer's index", table[ne].remote_id == 0x1111);
    check("local_id: entry in the low 6 bits, = message 2 sender",
          (table[ne].local_id & 63) == (uint32_t)ne && table[ne].local_id == le32(out + 4));
    check("remote address = the source", memcmp(&table[ne].remote, &src, sizeof(src)) == 0);
    check("its peer tag: the current entry (1), where the routes still point", hw_tag[ne] == 1);
    check("endpoint learnt; not live: nothing sent before confirmation",
          !wg_peer(1)->live && wg_peer(1)->has_ep && !table_set[1]);

    // 1b. the responder's first session (#85): the routes stay on the
    // current entry (no keys: the data plane drops and counts) until the
    // first data on the new one; data to the peer starts no handshake
    {
        int tx0 = tx_n;
        hw_send_cnt[1] += 3;  // the routes send to entry 1: dropped, counted
        poll();
        poll();
        check("responder, unconfirmed: route on the keyless entry, nothing sent",
              hw_route[0] == 1 && tx_n == tx0 && !wg_peer(1)->live && route_moves == 0);
        hw_recv_cnt[ne] = 0; hw_recv_win[ne] = 1;  // the initiator's first data (counter 0)
        poll();
        check("first data on the new entry: confirmed, the route moves to it",
              hw_route[0] == ne && cur_of(1) == ne && wg_peer(1)->live && next_of(1) == 0
              && route_moves == 1 && wg_stats()->switches == 1);
        check("... the keyless entry 1 back in the pool (no old session to keep)",
              wg_peer(1)->prev.entry == 0 && wg_pool_free() == 62 && installs == 1);
        check("... its tag moved with the route", hw_tag[ne] == ne && tags_ok());
        check("... our keepalive key = the entry's", memcmp(wg_peer(1)->cur.send_key, table[ne].send_key, 32) == 0
              && !(wg_peer(1)->tm & WG_TM_INITIATOR));
    }

    // 2. replay and an older timestamp
    check("replayed message 1 dropped", wg_session_rx(m1, sizeof(m1), &src, out, &out_len, &dst) == -1);
    check("... counted as replay, nothing written", wg_stats()->drop_replay == 1 && installs == 1 && out_len == 0);
    {
        uint8_t old[12]; memcpy(old, ts1, 12); old[7] = 0;
        wg_handshake_t t; memset(&t, 0, sizeof(t));
        memcpy(t.remote_static, dev_pub, 32); memcpy(t.psk, psk, 32);
        wg_create_initiation(&peer, &t, 0x3333, e, old, m1);
        check("older timestamp dropped", wg_session_rx(m1, sizeof(m1), &src, out, &out_len, &dst) == -1
              && wg_stats()->drop_replay == 2);
    }

    // 3. an unknown peer, a busy data plane
    {
        wg_handshake_t t; memset(&t, 0, sizeof(t));
        memcpy(t.remote_static, dev_pub, 32);
        wg_create_initiation(&other, &t, 0x4444, e, ts1, m1);
        check("unknown peer dropped", wg_session_rx(m1, sizeof(m1), &src, out, &out_len, &dst) == -1
              && wg_stats()->drop_unknown == 1);
    }
    uint8_t ts2[12]; memcpy(ts2, ts1, 12); ts2[7] = 2;
    memset(&ph, 0, sizeof(ph));
    memcpy(ph.remote_static, dev_pub, 32); memcpy(ph.psk, psk, 32);
    wg_create_initiation(&peer, &ph, 0x5555, e, ts2, m1);
    hw_busy = 1;
    check("data plane busy: no answer", wg_session_rx(m1, sizeof(m1), &src, out, &out_len, &dst) == -1
          && out_len == 0 && wg_stats()->drop_hw == 1);
    check("... the entry it took back in the pool", wg_pool_free() == 62 && next_of(1) == 0);
    hw_busy = 0;
    check("... the retry (same timestamp) is answered",
          wg_session_rx(m1, sizeof(m1), &src, out, &out_len, &dst) == 0 && next_of(1) == 1
          && table[1].remote_id == 0x5555);

    // 3b. a responder rekey (#85): we keep sending on the old entry until
    // the first data on the new one, then the routes switch; the old entry
    // still decrypts until the next switch (4) or its REJECT_AFTER_TIME (9)
    {
        int old = cur_of(1), nw = next_of(1);
        poll();
        check("rekey as responder: still sending on the old entry", hw_route[0] == old && cur_of(1) == old
              && wg_peer(1)->live && wg_peer(1)->next.state == WG_KP_PENDING);
        hw_recv_cnt[nw] = 1;
        poll();
        check("first data on the new entry: the route switches to it",
              hw_route[0] == nw && cur_of(1) == nw && wg_peer(1)->prev.entry == old && wg_stats()->switches == 2);
        check("... the old entry keeps its keys (still decrypts)", table_set[old] && table[old].remote_id == 0x1111);
        check("... both entries tagged with the new one: data on the old passes AllowedIPs",
              hw_tag[nw] == nw && hw_tag[old] == nw);
        hw_recv_cnt[old] = 5;  // a late packet on the old keys
        poll();
        rtc_host_advance_ms(2 * REKEY_TIMEOUT_MS);  // then 10 s without data on it
        wg_session_timers();
        check("the old entry kept 10 s without data (Linux's previous keypair), its keys there",
              wg_peer(1)->prev.entry == old && table_set[old] && table[old].remote_id == 0x1111
              && wg_stats()->retired == 0 && wg_pool_free() == 61);
        hw_recv_cnt[old] = 6;  // the peer still on the old keys
        poll();
        check("... data on it still decrypts: seen as received", in_last_poll(wg_peer(1)->t_recv)
              && wg_peer(1)->prev.entry == old && tags_ok());
        // F4: two late packets in one poll, recv_cnt unchanged, one window bit
        // in each half (the same position): still a receive event
        hw_recv_cnt[nw] = 40; hw_recv_win[nw] = 1;
        poll();
        uint32_t t_in = wg_peer(1)->t_recv;
        poll();
        hw_recv_win[nw] |= (1ull << 3) | (1ull << 35);  // counters 37 and 5
        poll();
        check("two late packets, one bit in each window half: a receive event",
              t_in != wg_timer_ms() && in_last_poll(wg_peer(1)->t_recv));
    }

    // 4. we initiate; the peer answers
    check("we build message 1", wg_session_initiate(1, m1, &dst) == 0 && memcmp(&dst, &src, sizeof(src)) == 0);
    {
        wg_handshake_t r; memset(&r, 0, sizeof(r));
        uint8_t e2[32]; key(e2, 0x60);
        check("peer accepts our message 1", wg_consume_initiation(&peer, &r, m1, is, ts) == 0
              && memcmp(is, dev_pub, 32) == 0);
        uint8_t t0[12]; wg_now_tai64n(t0);
        check("our timestamp is now-ish (TAI64N label)", ts[0] == 0x40 && memcmp(ts, t0, 12) <= 0);
        memcpy(r.psk, psk, 32);
        check("peer builds message 2", wg_create_response(&r, 0x6666, e2, m2) == 0);
        uint8_t bad[WG_MSG_RESP_LEN]; memcpy(bad, m2, sizeof(bad)); bad[8] ^= 0x40;  // receiver index
        check("message 2 to another index dropped", wg_session_rx(bad, sizeof(bad), &src, out, &out_len, &dst) == -1);
        int before = installs, old = cur_of(1), nw = next_of(1), tx0 = tx_n, older = wg_peer(1)->prev.entry;
        check("our initiation holds a next entry (3: 2 is still the old one), named in its index",
              nw == 3 && older == 2 && wg_peer(1)->next.state == WG_KP_RESERVED
              && (le32(m1 + 4) & 63) == (uint32_t)nw);
        check("we accept message 2", wg_session_rx(m2, sizeof(m2), &src, out, &out_len, &dst) == 0 && out_len == 0);
        check("initiator rekey: the new keys in the next entry (and 3b's old one cleared)",
              installs == before + 2 && table[nw].remote_id == 0x6666
              && memcmp(table[nw].send_key, r.recv_key, 32) == 0 && memcmp(table[nw].recv_key, r.send_key, 32) == 0);
        check("... message 2 confirms: the route switches at once",
              hw_route[0] == nw && cur_of(1) == nw && wg_peer(1)->prev.entry == old
              && (wg_peer(1)->tm & WG_TM_INITIATOR));
        check("... the old entry keeps its keys (still decrypts)", table_set[old] && table[old].remote_id == 0x5555);
        check("... the one before it (3b's) retired at this switch, back in the pool",
              !table_set[older] && hw_tag[older] == 0 && wg_stats()->retired == 1 && wg_pool_free() == 61);
        check("... installed tagged with the old entry, both on the new one after the switch",
              hw_tag[nw] == nw && hw_tag[old] == nw && tags_ok());
        {
            uint8_t nn[12] = {0}, pt[1];
            check("... a keepalive confirms the session to the responder (counter 0, new keys)",
                  tx_n == tx0 + 1 && tx_len[tx0] == WG_MSG_KEEPALIVE_LEN && le32(tx_msg[tx0] + 4) == 0x6666
                  && le32(tx_msg[tx0] + 8) == 0 && hw_send_cnt[nw] == 1
                  && chacha20poly1305_decrypt(pt, r.recv_key, nn, tx_msg[tx0] + 16, 0, tx_msg[tx0] + 16, NULL, 0) == 0);
        }
        check("pending handshake: its slot wiped and free",
              !wg_peer(1)->hs && !wg_peer_hs(1) && wg_hs_free() == WG_HS_SLOTS);
        // F1: the keepalive lost. The responder still sends on the old keys:
        // the keepalive again (REKEY_TIMEOUT after the first), until data
        // comes on the new entry
        rtc_host_advance_ms(2 * REKEY_TIMEOUT_MS);
        wg_session_timers();
        check("idle 10 s after the switch: the old entry kept, no keepalive again (nothing on the old keys)",
              wg_peer(1)->prev.entry == old && table_set[old] && tx_n == tx0 + 1
              && (wg_peer(1)->tm & WG_TM_CONFIRM));
        hw_recv_cnt[old]++;  // the responder sends on the old keys: our keepalive was lost
        poll();
        {
            uint8_t nn[12] = {0}, pt[1];
            nn[4] = 1;
            check("... data on the old keys: the confirmation keepalive again (counter 1, new keys)",
                  tx_n == tx0 + 2 && tx_len[tx0 + 1] == WG_MSG_KEEPALIVE_LEN
                  && le32(tx_msg[tx0 + 1] + 4) == 0x6666 && le32(tx_msg[tx0 + 1] + 8) == 1
                  && chacha20poly1305_decrypt(pt, r.recv_key, nn, tx_msg[tx0 + 1] + 16, 0,
                                              tx_msg[tx0 + 1] + 16, NULL, 0) == 0);
        }
        hw_recv_cnt[old]++;
        poll();
        check("... not again before REKEY_TIMEOUT", tx_n == tx0 + 2);
        rtc_host_advance_ms(REKEY_TIMEOUT_MS);
        hw_recv_cnt[old]++;
        wg_session_timers();
        check("... lost again, the responder still on the old keys: again after REKEY_TIMEOUT",
              tx_n == tx0 + 3 && le32(tx_msg[tx0 + 2] + 8) == 2);
        hw_recv_cnt[nw] = 0; hw_recv_win[nw] = 1;  // it got that one: its data on the new entry
        poll();
        check("... data on the new entry: confirmed, no more retries", !(wg_peer(1)->tm & WG_TM_CONFIRM));
        hw_recv_cnt[old]++;  // late on the old keys
        rtc_host_advance_ms(REKEY_TIMEOUT_MS);
        wg_session_timers();
        check("... late data on the old keys then sends nothing", tx_n == tx0 + 3 && wg_peer(1)->prev.entry == old);
        check("replayed message 2 dropped", wg_session_rx(m2, sizeof(m2), &src, out, &out_len, &dst) == -1);
    }

    // 4b. cookies (cookie.c): we are under load, then the peer is
    {
        wg_cookie_t pc;  // the peer's cookie state for us
        wg_cookie_init(&pc, dev_pub);
        uint8_t ts3[12]; memcpy(ts3, ts1, 12); ts3[7] = 3;
        wg_handshake_t t; memset(&t, 0, sizeof(t));
        memcpy(t.remote_static, dev_pub, 32); memcpy(t.psk, psk, 32);
        wg_create_initiation(&peer, &t, 0x7777, e, ts3, m1);
        check("peer has no cookie: mac2 zeros", wg_cookie_add_mac2(&pc, m1, sizeof(m1)) == 0);
        wg_set_under_load(1);
        int before = installs;
        check("under load, no mac2: a cookie reply instead",
              wg_session_rx(m1, sizeof(m1), &src, out, &out_len, &dst) == 0 && out_len == WG_MSG_COOKIE_LEN
              && out[0] == WG_MSG_COOKIE && wg_stats()->cookie_tx == 1 && installs == before);
        check("peer takes the cookie", wg_cookie_consume_reply(&pc, out, WG_MSG_COOKIE_LEN) == 0);
        check("peer's retransmit carries mac2", wg_cookie_add_mac2(&pc, m1, sizeof(m1)) == 1);
        check("under load, valid mac2: answered", wg_session_rx(m1, sizeof(m1), &src, out, &out_len, &dst) == 0
              && out_len == WG_MSG_RESP_LEN && installs == before + 1 && table[next_of(1)].remote_id == 0x7777);
        wg_endpoint_t other_src = src; other_src.port = 40000;
        wg_create_initiation(&peer, &t, 0x7778, e, ts3, m1);
        wg_cookie_add_mac2(&pc, m1, sizeof(m1));
        check("mac2 from another port: a cookie reply again",
              wg_session_rx(m1, sizeof(m1), &other_src, out, &out_len, &dst) == 0 && out_len == WG_MSG_COOKIE_LEN);
        wg_set_under_load(0);

        // the peer is under load: our initiation gets its cookie reply
        wg_cookie_checker_t pchk;
        wg_cookie_checker_init(&pchk, peer.pub);
        const uint8_t dev_ip[4] = {10, 0, 0, 2};
        check("an unconfirmed responder session blocks our initiation for REKEY_TIMEOUT",
              wg_session_initiate(1, m1, &dst) == -1 && wg_peer(1)->next.state == WG_KP_PENDING);
        rtc_host_advance_ms(REKEY_TIMEOUT_MS);
        check("... then we initiate, in its entry (reserved for ours now)", wg_session_initiate(1, m1, &dst) == 0
              && wg_peer(1)->next.state == WG_KP_RESERVED && (le32(m1 + 4) & 63) == (uint32_t)next_of(1));
        check("peer under load wants a cookie",
              wg_cookie_validate(&pchk, m1, sizeof(m1), dev_ip, 51820, 1) == WG_COOKIE_SEND_REPLY);
        uint8_t c3[WG_MSG_COOKIE_LEN];
        wg_cookie_create_reply(&pchk, c3, m1, sizeof(m1), dev_ip, 51820);
        check("we take the peer's cookie reply, send nothing",
              wg_session_rx(c3, sizeof(c3), &src, out, &out_len, &dst) == 0 && out_len == 0
              && wg_stats()->cookie_rx == 1);
        check("a second copy of it is refused", wg_session_rx(c3, sizeof(c3), &src, out, &out_len, &dst) == -1);
        check("our next initiation carries a mac2 the peer accepts", wg_session_initiate(1, m1, &dst) == 0
              && wg_cookie_validate(&pchk, m1, sizeof(m1), dev_ip, 51820, 1) == WG_COOKIE_OK);

        // F2: the responder session our initiation took over still has its
        // keys; the peer's data on it confirms it (and ends our attempt)
        int cv = next_of(1), old = cur_of(1);
        check("the taken-over entry keeps the peer's session", wg_peer(1)->next.state == WG_KP_RESERVED
              && table_set[cv] && table[cv].remote_id == 0x7777 && wg_peer(1)->hs);
        hw_recv_cnt[cv] = 0; hw_recv_win[cv] = 1;  // the peer's first data on it
        poll();
        check("... data on it: confirmed, not cleared; the routes switch to it",
              cur_of(1) == cv && hw_route[0] == cv && table_set[cv] && table[cv].remote_id == 0x7777
              && wg_peer(1)->prev.entry == old && wg_peer(1)->next.entry == 0 && wg_peer(1)->live
              && !(wg_peer(1)->tm & WG_TM_INITIATOR) && tags_ok());
        check("... our attempt over, its slot free", !wg_peer(1)->hs && !(wg_peer(1)->tm & WG_TM_ATTEMPT)
              && wg_hs_free() == WG_HS_SLOTS);
    }

    // 4c. load detection (#81): more than WG_LOAD_MAX messages with a valid
    // mac1 in a second put us under load, for 1 s after the last such one
    {
        uint8_t tsn[12]; memcpy(tsn, ts1, 12); tsn[7] = 10;  // newer than any above
        wg_handshake_t t;
        wg_cookie_t pc;  // the peer's cookie state for us, none yet
        wg_cookie_init(&pc, dev_pub);
#define PEER_INIT(index)                                                         \
        do {                                                                     \
            memset(&t, 0, sizeof(t));                                            \
            memcpy(t.remote_static, dev_pub, 32); memcpy(t.psk, psk, 32);        \
            tsn[7]++;                                                            \
            wg_create_initiation(&peer, &t, (index), e, tsn, m1);                \
        } while (0)
#define RX(m) wg_session_rx((m), sizeof(m), &src, out, &out_len, &dst)
        check("WG_LOAD_MAX from the handshake cost: 2 a second", WG_LOAD_MAX == 2);
        rtc_host_advance_ms(2000);  // 1 .. 4b long ago
        wg_set_load_mode(WG_LOAD_AUTO);
        check("auto, idle: not under load", !wg_under_load());
        uint32_t hits = wg_stats()->load_hits;
        PEER_INIT(0x8001);
        check("1st initiation answered", RX(m1) == 0 && out_len == WG_MSG_RESP_LEN);
        PEER_INIT(0x8002);
        check("2nd initiation answered, not under load",
              RX(m1) == 0 && out_len == WG_MSG_RESP_LEN && !wg_under_load());
        PEER_INIT(0x8003);
        wg_cookie_add_mac2(&pc, m1, sizeof(m1));  // no cookie: mac2 zeros, mac1 kept
        check("3rd in a second: under load, a cookie reply",
              RX(m1) == 0 && out_len == WG_MSG_COOKIE_LEN && wg_under_load()
              && wg_stats()->load_hits == hits + 1);
        check("peer takes the cookie", wg_cookie_consume_reply(&pc, out, WG_MSG_COOKIE_LEN) == 0);
        PEER_INIT(0x8004);
        check("under load, no mac2: a cookie reply", RX(m1) == 0 && out_len == WG_MSG_COOKIE_LEN);
        PEER_INIT(0x8005);
        check("... with a valid mac2", wg_cookie_add_mac2(&pc, m1, sizeof(m1)) == 1);
        check("under load, valid mac2: answered", RX(m1) == 0 && out_len == WG_MSG_RESP_LEN
              && table[next_of(1)].remote_id == 0x8005);
        check("still under load", wg_under_load());
        {
            uint64_t ws;
            uint32_t wn;
            rtc_get(&ws, &wn);
            check("a clock set (an hour on) does not end it", wg_set_time(ws + 3600) == 0 && wg_under_load());
        }
        rtc_host_advance_ms(1000);  // the flood stops: 1 s later
        check("1 s after the flood: not under load", !wg_under_load());
        PEER_INIT(0x8006);
        check("... no mac2 answered again", RX(m1) == 0 && out_len == WG_MSG_RESP_LEN);

        // wg load off: the rate is still counted, but no cookies
        wg_set_load_mode(WG_LOAD_OFF);
        hits = wg_stats()->load_hits;
        int answered = 0;
        for (int i = 0; i < 4; i++) {
            PEER_INIT(0x8010 + i);
            answered += RX(m1) == 0 && out_len == WG_MSG_RESP_LEN;
        }
        check("wg load off: a flood without mac2 is answered, no cookie replies",
              answered == 4 && !wg_under_load() && wg_stats()->load_hits > hits);
        wg_set_load_mode(WG_LOAD_AUTO);
        check("... back to auto: under load (the flood)", wg_under_load());
        wg_set_load_mode(WG_LOAD_ON);
        rtc_host_advance_ms(2000);
        PEER_INIT(0x8020);
        check("wg load on, idle: a cookie reply", wg_under_load() && RX(m1) == 0
              && out_len == WG_MSG_COOKIE_LEN);
        wg_set_load_mode(WG_LOAD_OFF);

        // the X25519 calls: an unknown static key costs one, not two
        memset(&t, 0, sizeof(t));
        memcpy(t.remote_static, dev_pub, 32);
        tsn[7]++;
        wg_create_initiation(&other, &t, 0x8030, e, tsn, m1);
        int dh0 = x_dh, pub0 = x_pub;
        uint32_t unk = wg_stats()->drop_unknown;
        check("unknown static key refused", RX(m1) == -1 && wg_stats()->drop_unknown == unk + 1);
        check("... after one X25519 (no DH(s_i, s_r))", x_dh - dh0 == 1 && x_pub - pub0 == 0);
        PEER_INIT(0x8031);
        dh0 = x_dh; pub0 = x_pub;
        check("a peer's initiation answered", RX(m1) == 0 && out_len == WG_MSG_RESP_LEN);
        check("... with 4 X25519, not 5 (static-static cached)", x_dh - dh0 == 3 && x_pub - pub0 == 1);
        rtc_host_advance_ms(REKEY_TIMEOUT_MS);  // the last answer unconfirmed: ours replaces it
        dh0 = x_dh; pub0 = x_pub;
        check("our initiation: 2 X25519, not 3", wg_session_initiate(1, m1, &dst) == 0
              && x_dh - dh0 == 1 && x_pub - pub0 == 1);
        {
            wg_handshake_t r; memset(&r, 0, sizeof(r));
            check("... the peer accepts it (the cached DH is the right one)",
                  wg_consume_initiation(&peer, &r, m1, is, ts) == 0 && memcmp(is, dev_pub, 32) == 0);
            wg_handshake_wipe(&r);
        }
        uint8_t ss[32];
        check("static-static = the peer's DH", wg_static_static(&peer, dev_pub, ss) == 0
              && memcmp(ss, wg_peer(1)->ss, 32) == 0);
        uint8_t zero_pub[32] = {0};
        check("a low-order key: static-static refused, zeros",
              wg_static_static(&peer, zero_pub, ss) == -1 && ss[0] == 0 && ss[31] == 0);

        // #4: the static-static on first use, not at wg key or wg peer add
        // (a boot restoring 63 peers does no X25519)
        uint8_t k2[32];
        key(k2, 0x11);
        dh0 = x_dh; pub0 = x_pub;
        wg_set_private(k2);
        check("wg key: one X25519 (our public key), no static-static",
              x_dh == dh0 && x_pub - pub0 == 1 && !wg_peer(1)->ss_ok);
        wg_set_private(dev_priv);
        dh0 = x_dh; pub0 = x_pub;
        int n9 = wg_peer_add_at(9, other.pub, NULL, &src);
        check("wg_peer_add_at: at its number, no X25519, no cookie key yet (BLAKE2s), the configured endpoint kept",
              n9 == 9 && wg_peer(9) && x_dh == dh0 && x_pub == pub0 && !wg_peer(9)->ss_ok && !wg_peer(9)->cookie_ok &&
              wg_peer(9)->cfg_has_ep && memcmp(&wg_peer(9)->cfg_ep, &src, sizeof(src)) == 0);
        check("wg_peer_add_at: a taken number, 0, 64, a key twice refused",
              wg_peer_add_at(9, peer.pub, NULL, NULL) == -1 && wg_peer_add_at(0, peer.pub, NULL, NULL) == -1 &&
              wg_peer_add_at(64, peer.pub, NULL, NULL) == -1 && wg_peer_add_at(10, other.pub, NULL, NULL) == -1);
        PEER_INIT(0x8032);
        dh0 = x_dh; pub0 = x_pub;
        check("after wg key: the first initiation computes the static-static once (4 X25519 + 1)",
              RX(m1) == 0 && x_dh - dh0 == 4 && x_pub - pub0 == 1 && wg_peer(1)->ss_ok);
        // wg_set_identity: the saved key pair, no X25519; a handshake to it works
        dh0 = x_dh; pub0 = x_pub;
        uint8_t pub_saved[32];
        memcpy(pub_saved, dev_pub, 32);
        wg_set_identity(dev_priv, pub_saved);
        check("wg_set_identity: no X25519, the public key as given",
              x_dh == dh0 && x_pub == pub0 && memcmp(wg_identity()->pub, pub_saved, 32) == 0 &&
              wg_has_private() && !wg_peer(1)->ss_ok);
        rtc_host_advance_ms(REKEY_TIMEOUT_MS);
        PEER_INIT(0x8033);
        check("... a peer's initiation to it answered (mac1 key, static-static)", RX(m1) == 0 &&
              out_len == WG_MSG_RESP_LEN);
        check("... removed again", wg_peer_remove(9) == 0);
#undef PEER_INIT
#undef RX
    }

    // 5. the peer lookup (a search of the public keys), a peer is removed
    int n2 = wg_peer_add(other.pub, NULL, NULL);
    check("a second peer; both found by their keys (added again: refused)", n2 > 1
          && wg_peer_add(peer.pub, NULL, NULL) == -1 && wg_peer_add(other.pub, NULL, NULL) == -1);
    check("removed: its entries cleared and back in the pool, its route to entry 0",
          wg_peer_remove(1) == 0 && !wg_peer(1) && !table_set[1] && !table_set[2] && hw_route[0] == 0
          && wg_route_peer(0) == 0 && wg_pool_free() == 62);  // 8 adds its key again
    check("no such peer: not removed", wg_peer_remove(1) == -1 && wg_peer_remove(0) == -1
          && wg_peer_remove(WG_PEERS) == -1);
    check("... its tags 0", hw_tag[1] == 0 && hw_tag[2] == 0 && tags_ok());

    // 6. junk
    check("short message dropped", wg_session_rx(m1, 3, &src, out, &out_len, &dst) == -1);
    check("message 1 of the wrong length dropped", wg_session_rx(m1, 147, &src, out, &out_len, &dst) == -1);
    m1[0] = WG_MSG_DATA;
    check("a data message is not ours", wg_session_rx(m1, sizeof(m1), &src, out, &out_len, &dst) == -1);

    // 7. the clock (rtc_host.c: starts at RTC_EPOCH_DEFAULT, 2026-01-01)
    const uint64_t t_set = RTC_EPOCH_DEFAULT + 400ULL * 86400;
    check("set time forward", wg_set_time(t_set) == 0);
    uint8_t a[12], b[12], want[12];
    wg_now_tai64n(a); wg_now_tai64n(b);
    wg_tai64n(want, t_set, 0);
    check("set time: seconds as set", memcmp(a, want, 8) == 0 || a[7] == (uint8_t)(want[7] + 1));
    check("the clock strictly grows", memcmp(a, b, 12) < 0);
    check("set time back refused", wg_set_time(t_set - 10) != 0);
    wg_now_tai64n(b);
    check("... the clock did not go back", memcmp(a, b, 12) < 0);

    // 8. the timers (#80), on the fake clock and the fake counters
    {
        tm_peer = wg_peer_add(peer.pub, psk, &src);
        int tn  = tm_peer, te = tn > 0 ? cur_of(tn) : 0;  // its keyless current entry
        check("timers: the peer again, with its endpoint", tn > 0);
        const wg_peer_t *p = wg_peer(tn);
        wg_handshake_t r; memset(&r, 0, sizeof(r));
        uint8_t e2[32]; key(e2, 0x61);
        check("we initiate", wg_session_initiate(tn, m1, &dst) == 0 && (p->tm & WG_TM_ATTEMPT));
        check("... the peer answers", wg_consume_initiation(&peer, &r, m1, is, ts) == 0
              && (memcpy(r.psk, psk, 32), wg_create_response(&r, 0x9001, e2, m2) == 0));
        check("... we take it: live, we initiated, no attempt",
              wg_session_rx(m2, sizeof(m2), &src, out, &out_len, &dst) == 0 && p->live
              && (p->tm & WG_TM_INITIATOR) && !(p->tm & WG_TM_ATTEMPT));
        check("... our copy of the send key = the entry's", memcmp(p->cur.send_key, table[cur_of(tn)].send_key, 32) == 0
              && cur_of(tn) == te && next_of(tn) == 0 && tx_len[tx_n - 1] == WG_MSG_KEEPALIVE_LEN);

        int tx0 = tx_n, wr0 = rtc_host_wall_reads;
        run_ms(30000, 0, 0);
        check("idle both ways 30 s: nothing sent, no keepalive due", tx_n == tx0 && !(p->tm & WG_TM_KA));
        check("... the timers never read the clock (rtc_get): they run before its flash work is done",
              rtc_host_wall_reads == wr0);

        // keepalive: data received, nothing sent for KEEPALIVE_TIMEOUT
        hw_send_cnt[cur_of(tn)] = 7;  // 7 packets out earlier
        run_ms(250, 0, 0);
        hw_recv_cnt[cur_of(tn)] = 3; hw_recv_win[cur_of(tn)] = 0xF;
        run_ms(250, 0, 0);
        check("data in: keepalive timer armed", (p->tm & WG_TM_KA) && (p->tm & WG_TM_RECV));
        tx0 = tx_n;
        uint32_t ka0 = wg_stats()->keepalive_tx;
        run_ms(9500, 0, 0);
        check("no keepalive before 10 s", tx_n == tx0);
        run_ms(750, 0, 0);
        check("keepalive after 10 s of receive-only", tx_n == tx0 + 1 && tx_len[tx0] == WG_MSG_KEEPALIVE_LEN
              && tx_msg[tx0][0] == WG_MSG_DATA && le32(tx_msg[tx0] + 4) == 0x9001
              && memcmp(&tx_dst, &src, sizeof(src)) == 0);
        {
            uint64_t c = 0;
            for (int i = 0; i < 8; i++) c |= (uint64_t)tx_msg[tx0][8 + i] << (8 * i);
            check("... its counter from send_cnt (7), send_cnt now 8", c == 7 && hw_send_cnt[cur_of(tn)] == 8);
            uint8_t nn[12] = {0}, pt[1];
            for (int i = 0; i < 8; i++) nn[4 + i] = (uint8_t)(c >> (8 * i));
            check("... the peer's receive key opens it (empty payload)",
                  chacha20poly1305_decrypt(pt, r.recv_key, nn, tx_msg[tx0] + 16, 0, tx_msg[tx0] + 16, NULL, 0) == 0);
        }
        run_ms(15000, 0, 0);
        check("one keepalive only, and no handshake after it", tx_n == tx0 + 1 && wg_stats()->keepalive_tx == ka0 + 1);
        run_ms(250, 1, 1);
        run_ms(11000, 0, 0);
        check("in and out in one poll: no keepalive", tx_n == tx0 + 1);

        // a clock jump not through clock set (rtc.c: the boot's retry after a
        // busy flash, to the stored mark months on): no timer sees it
        uint32_t age0 = age_ms(), rj0 = wg_stats()->rejected, rk0 = wg_stats()->rekeys;
        rtc_host_jump(200ull * 86400);
        run_ms(1000, 1, 1);
        check("a clock jump of months (a busy boot's retry): the session lives, no timer fires",
              p->live && table_set[cur_of(tn)] && age_ms() - age0 >= 1000 && age_ms() - age0 < 1100
              && wg_stats()->rejected == rj0 && wg_stats()->rekeys == rk0 && tx_n == tx0 + 1);

        // rekey: the initiator sends and the session is REKEY_AFTER_TIME old
        run_ms(REKEY_AFTER_TIME_MS - 1000 - age_ms(), 1, 1);
        check("traffic both ways to 119 s: no rekey", tx_n == tx0 + 1 && wg_stats()->rekeys == 0);
        run_ms(1500, 1, 1);
        int i0 = tx0 + 1;
        check("sending at 120 s: a rekey, message 1", tx_n == i0 + 1 && is_init(i0) && wg_stats()->rekeys == 1
              && (p->tm & WG_TM_ATTEMPT) && p->live);
        uint32_t t_att = p->t_attempt;

        // no answer: retransmits after REKEY_TIMEOUT + jitter; reject at 180 s
        run_ms(REJECT_AFTER_TIME_MS - 500 - age_ms(), 0, 0);
        check("179.5 s: the keys still in the data plane", table_set[cur_of(tn)] && p->live);
        run_ms(1000, 0, 0);
        check("180 s: keys rejected, the entry cleared in place", !table_set[cur_of(tn)] && !p->live && cur_of(tn) == te
              && (p->tm & WG_TM_REJECTED) && wg_stats()->rejected == 1);
        {
            uint8_t z[32] = {0};
            check("... our copy of the send key wiped", memcmp(p->cur.send_key, z, 32) == 0);
        }
        run_ms(REKEY_ATTEMPT_TIME_MS - 500 - (wg_timer_ms() - t_att), 0, 0);
        check("89.5 s into the attempt: still trying", (p->tm & WG_TM_ATTEMPT) != 0);
        int ok = 1, retx = tx_n - i0 - 1;
        for (int i = i0 + 1; i < tx_n; i++) {
            uint32_t d = tx_at[i] - tx_at[i - 1];
            ok &= is_init(i) && d >= REKEY_TIMEOUT_MS && d <= REKEY_TIMEOUT_MS + REKEY_JITTER_MS + 300;
            ok &= memcmp(tx_msg[i] + 4, tx_msg[i - 1] + 4, 4) != 0;  // a new initiation each time
        }
        check("retransmits every 5 s + 0 .. 333 ms, each a new message 1", ok && retx >= 15 && retx <= 18
              && wg_stats()->retransmits == (uint32_t)retx && p->retries == retx);
        run_ms(1000, 0, 0);
        check("90 s: gave up", !(p->tm & WG_TM_ATTEMPT) && (p->tm & WG_TM_GAVE_UP)
              && wg_stats()->gave_up == 1 && !p->hs && wg_hs_free() == WG_HS_SLOTS);
        tx0 = tx_n;
        run_ms(20000, 0, 0);
        check("... then nothing sent; the entry reserved for the attempt back in the pool",
              tx_n == tx0 && next_of(tn) == 0 && wg_pool_free() == 61);

        // data to it with no keys: a handshake; the peer, under load, sends
        // a cookie reply; the retransmit carries mac2
        uint32_t ip0 = wg_stats()->in_place;
        hw_send_cnt[cur_of(tn)] = 1;
        run_ms(250, 0, 0);
        check("data with no keys: a new attempt", tx_n == tx0 + 1 && is_init(tx0)
              && (p->tm & WG_TM_ATTEMPT) && !(p->tm & WG_TM_GAVE_UP));
        wg_cookie_checker_t pchk;
        wg_cookie_checker_init(&pchk, peer.pub);
        const uint8_t dev_ip[4] = {10, 0, 0, 2};
        check("peer under load wants a cookie",
              wg_cookie_validate(&pchk, tx_msg[tx0], WG_MSG_INIT_LEN, dev_ip, 51820, 1) == WG_COOKIE_SEND_REPLY);
        uint8_t c3[WG_MSG_COOKIE_LEN];
        wg_cookie_create_reply(&pchk, c3, tx_msg[tx0], WG_MSG_INIT_LEN, dev_ip, 51820);
        check("we take its cookie reply, send nothing now",
              wg_session_rx(c3, sizeof(c3), &src, out, &out_len, &dst) == 0 && out_len == 0 && tx_n == tx0 + 1);
        run_ms(REKEY_TIMEOUT_MS + REKEY_JITTER_MS + 250, 0, 0);
        check("the retransmit after 5 s + jitter carries a mac2 the peer accepts", tx_n == tx0 + 2
              && is_init(tx0 + 1) && tx_at[tx0 + 1] - tx_at[tx0] >= REKEY_TIMEOUT_MS
              && wg_cookie_validate(&pchk, tx_msg[tx0 + 1], WG_MSG_INIT_LEN, dev_ip, 51820, 1) == WG_COOKIE_OK);
        memset(&r, 0, sizeof(r));
        take_busy = 1;  // F1: the confirmation keepalive's counter does not drain
        check("... the peer answers it",
              wg_consume_initiation(&peer, &r, tx_msg[tx0 + 1], is, ts) == 0
              && (memcpy(r.psk, psk, 32), wg_create_response(&r, 0x9002, e2, m2) == 0)
              && wg_session_rx(m2, sizeof(m2), &src, out, &out_len, &dst) == 0);
        take_busy = 0;
        check("... the confirmation keepalive did not go out (no drain)", tx_n == tx0 + 2
              && (p->tm & WG_TM_CONF_DUE));
        run_ms(1500, 0, 0);
        check("... sent at the poll after WG_HW_RETRY_MS", tx_n == tx0 + 3
              && tx_len[tx0 + 2] == WG_MSG_KEEPALIVE_LEN && le32(tx_msg[tx0 + 2] + 4) == 0x9002
              && !(p->tm & WG_TM_CONF_DUE));
        check("... live again in place (no keys to keep: no switch), the attempt over", p->live && table_set[cur_of(tn)]
              && table[cur_of(tn)].remote_id == 0x9002 && !(p->tm & (WG_TM_ATTEMPT | WG_TM_REJECTED))
              && wg_stats()->in_place == ip0);
        tx0 = tx_n;
        run_ms(REJECT_AFTER_TIME_MS - 17000 - age_ms(), 0, 0);
        check("a new session idle to 163 s: nothing sent, keys kept", tx_n == tx0 && table_set[cur_of(tn)]);

        // F3: the receive rekey at 165 s, refused (the peer's initiation
        // just answered waits for confirmation): retried, not lost
        {
            wg_handshake_t q; memset(&q, 0, sizeof(q));
            uint8_t tsq[12]; memcpy(tsq, ts1, 12); tsq[7] = 0x70;
            memcpy(q.remote_static, dev_pub, 32); memcpy(q.psk, psk, 32);
            wg_create_initiation(&peer, &q, 0x9004, e, tsq, m1);
            run_ms(REJECT_AFTER_TIME_MS - 15000 - 250 - age_ms(), 0, 0);
            check("at 164.75 s the peer initiates: answered, pending",
                  wg_session_rx(m1, sizeof(m1), &src, out, &out_len, &dst) == 0
                  && p->next.state == WG_KP_PENDING && p->live);
            wg_handshake_wipe(&q);
            uint32_t rk = wg_stats()->rekeys;
            tx0 = tx_n;
            run_ms(500, 0, 1);  // data in at 165 s
            check("data in at 165 s: the receive rekey refused (a session under 5 s pending)",
                  age_ms() >= REJECT_AFTER_TIME_MS - 15000 && last_init(p->next.entry, tx0) < 0
                  && !(p->tm & WG_TM_RXREKEY) && wg_stats()->rekeys == rk);
            run_ms(REKEY_TIMEOUT_MS + 500, 0, 1);
            check("... retried on data in after it: message 1, the event done",
                  last_init(p->next.entry, tx0) >= 0 && (p->tm & WG_TM_RXREKEY) && (p->tm & WG_TM_ATTEMPT)
                  && wg_stats()->rekeys == rk + 1);
            check("... in the pending session's entry, its keys kept (F2)",
                  p->next.state == WG_KP_RESERVED && table_set[p->next.entry]
                  && table[p->next.entry].remote_id == 0x9004);
        }

        // the responder never rekeys on time; a persistent keepalive
        wg_peer_set_keepalive(tn, 25);
        run_ms(REJECT_AFTER_TIME_MS + 1000 - age_ms(), 0, 0);  // 180 s: rejected
        memset(&r, 0, sizeof(r));
        uint8_t tsr[12]; memcpy(tsr, ts1, 12); tsr[7] = 0x7F;  // newer than any above
        memcpy(r.remote_static, dev_pub, 32); memcpy(r.psk, psk, 32);
        wg_create_initiation(&peer, &r, 0x9003, e, tsr, m1);
        tx0 = tx_n;
        check("the peer initiates: we answer, the session waits for confirmation",
              wg_session_rx(m1, sizeof(m1), &src, out, &out_len, &dst) == 0
              && out_len == WG_MSG_RESP_LEN && !p->live && p->next.state == WG_KP_PENDING);
        int rej = cur_of(tn);
        hw_recv_win[next_of(tn)] = 1;
        run_ms(250, 0, 0);
        check("... its first data confirms it: live, we did not initiate, the rejected entry freed",
              p->live && !(p->tm & WG_TM_INITIATOR) && cur_of(tn) != rej && wg_pool_free() == 61);
        run_ms(REKEY_AFTER_TIME_MS + 5000, 1, 1);
        check("responder sending at 125 s: no rekey", wg_stats()->rekeys == 2 && tx_n == tx0);
        uint32_t ka = wg_stats()->keepalive_tx;
        run_ms(24000, 0, 0);
        check("persistent keepalive: none before 25 s", wg_stats()->keepalive_tx == ka);
        run_ms(1500, 0, 0);
        check("... one at 25 s without a packet", wg_stats()->keepalive_tx == ka + 1
              && tx_len[tx_n - 1] == WG_MSG_KEEPALIVE_LEN);
        wg_handshake_wipe(&r);
    }

    // 8b. a session with no data either way, only persistent keepalives: the
    // initiator rekeys on its first keepalive at REKEY_AFTER_TIME or later,
    // as after data (Linux: keep_key_fresh runs after every packet sent)
    {
        fresh(dev_priv);
        int kn  = wg_peer_add(peer.pub, psk, &src);
        tm_peer = kn;
        const wg_peer_t *p = wg_peer(kn);
        wg_handshake_t   r;
        check("keepalive only: we initiate, the session live",
              kn > 0 && our_handshake(kn, &peer, psk, 0x9201, &r) && p->live && (p->tm & WG_TM_INITIATOR));
        wg_peer_set_keepalive(kn, 25);
        uint32_t rk0 = wg_stats()->rekeys, ka0 = wg_stats()->keepalive_tx;
        int      tx0 = tx_n;
        run_ms(REKEY_AFTER_TIME_MS - 1000 - age_ms(), 0, 0);
        check("... to 119 s: a keepalive every 25 s, no rekey",
              wg_stats()->keepalive_tx == ka0 + 4 && wg_stats()->rekeys == rk0 && inits_from(tx0) == 0);
        run_ms(REKEY_AFTER_TIME_MS + 6000 - age_ms(), 0, 0);  // the next keepalive at 125 s
        int i = tx_n - 1;
        check("... the keepalive at 125 s: a rekey, message 1 in the same poll",
              wg_stats()->keepalive_tx == ka0 + 5 && wg_stats()->rekeys == rk0 + 1 && inits_from(tx0) == 1
              && i > tx0 && is_init(i) && tx_len[i - 1] == WG_MSG_KEEPALIVE_LEN
              && tx_at[i] - tx_at[i - 1] < WG_TIMER_POLL_MS  // one poll (the host clock also runs in real time)
              && (p->tm & WG_TM_ATTEMPT) && p->live);
        wg_handshake_wipe(&r);
    }

    // 8c. an entry written by hand (config cryptokeys) is out of the pool:
    // no session gets it, and no session's entry is written by hand
    {
        fresh(dev_priv);
        int f0 = wg_pool_free();
        check("by hand: a free entry (1) claimed, out of the pool",
              wg_entry_claim(1) == 1 && wg_entry_manual(1) && wg_pool_free() == f0 - 1);
        check("... claimed again: the CLI's already", wg_entry_claim(1) == 0 && wg_pool_free() == f0 - 1);
        int kn = wg_peer_add(peer.pub, psk, &src);
        tm_peer = kn;
        check("a peer added: its current entry is another (2)", kn > 0 && cur_of(kn) == 2);
        check("... a claim of the peer's entry: refused, the peer named",
              wg_entry_claim(2) == -kn && !wg_entry_manual(2) && cur_of(kn) == 2);
        wg_handshake_t r;
        int ok = our_handshake(kn, &peer, psk, 0x9301, &r);
        wg_handshake_wipe(&r);
        check("... a session in place in it", ok && wg_peer(kn)->live && cur_of(kn) == 2);
        ok = our_handshake(kn, &peer, psk, 0x9302, &r);
        wg_handshake_wipe(&r);
        check("... a rekey: its new entry from the pool, not the CLI's (3)",
              ok && cur_of(kn) == 3 && wg_peer(kn)->prev.entry == 2 && !table_set[1]);
        wg_entry_release(2);
        check("release of an entry that is not the CLI's: nothing", wg_peer(kn)->prev.entry == 2
              && !wg_entry_manual(2) && wg_entry_claim(2) == -kn);
        wg_entry_release(1);
        int fr = wg_pool_free();
        check("the CLI's entry released: back in the pool", !wg_entry_manual(1) && fr == f0 - 3 + 1);
        ok = our_handshake(kn, &peer, psk, 0x9303, &r);
        wg_handshake_wipe(&r);
        check("... the next rekey may take it (the lowest free)", ok && cur_of(kn) == 1);
    }

    // 9. the session pool full (#85): 63 peers, all with sessions; a rekey
    // then goes in place (counted); a free entry makes it overlap again
    {
        static wg_identity_t pi[WG_PEERS];
        uint8_t k[32], e2[32];
        key(e2, 0x62);
        wg_session_init();
        wg_set_private(dev_priv);
        wg_set_load_mode(WG_LOAD_OFF);  // 63 handshakes at once
        memset(table_set, 0, sizeof(table_set));
        memset(hw_tag, 0, sizeof(hw_tag));
        memset(hw_route, 0, sizeof(hw_route));
        int ok = 1;
        for (int i = 1; i < WG_PEERS; i++) {
            key(k, 0x40 + i);
            wg_identity_init(&pi[i], k);
            ok &= wg_peer_add(pi[i].pub, NULL, &src) == i && cur_of(i) == i;
            ok &= wg_route_set(i - 1, i) == i;
            hw_route[i - 1] = i;
        }
        key(k, 0x20);
        wg_identity_t x;
        wg_identity_init(&x, k);
        check("63 peers, each with its current entry; the pool empty, a 64th refused",
              ok && wg_pool_free() == 0 && wg_peer_add(x.pub, NULL, NULL) == -1);
        // we initiate to 1 .. 62 (no keys yet: into the current entry, not
        // a fallback); 63 initiates to us (the pool empty: in place, counted)
        int live = 0;
        for (int i = 1; i < WG_PEERS - 1; i++) {
            wg_handshake_t r; memset(&r, 0, sizeof(r));
            live += wg_session_initiate(i, m1, &dst) == 0 && (le32(m1 + 4) & 63) == (uint32_t)i
                    && wg_consume_initiation(&pi[i], &r, m1, is, ts) == 0
                    && wg_create_response(&r, 0xA000 + i, e2, m2) == 0
                    && wg_session_rx(m2, sizeof(m2), &src, out, &out_len, &dst) == 0
                    && wg_peer(i)->live && table[i].remote_id == 0xA000u + i;
            wg_handshake_wipe(&r);
        }
        {
            wg_handshake_t r; memset(&r, 0, sizeof(r));
            memcpy(r.remote_static, dev_pub, 32);
            wg_create_initiation(&pi[63], &r, 0xA03F, e, ts1, m1);
            live += wg_session_rx(m1, sizeof(m1), &src, out, &out_len, &dst) == 0 && wg_peer(63)->live
                    && cur_of(63) == 63 && (le32(out + 4) & 63) == 63;
            wg_handshake_wipe(&r);
        }
        ok = 1;
        for (int i = 1; i < WG_PEERS; i++) ok &= hw_route[i - 1] == i && table_set[i];
        check("all 63 peers live, each in its own entry, its route on it", live == 63 && ok);
        check("... 63 as responder with the pool empty: in place, counted", wg_stats()->in_place == 1);

        // a rekey with the pool full: in place over the live entry
        wg_handshake_t r; memset(&r, 0, sizeof(r));
        uint32_t sw = wg_stats()->switches;
        check("rekey of peer 1, pool full: message 1 names its current entry",
              wg_session_initiate(1, m1, &dst) == 0 && (le32(m1 + 4) & 63) == 1 && next_of(1) == 0);
        check("... message 2: the keys over entry 1, counted, no switch",
              wg_consume_initiation(&pi[1], &r, m1, is, ts) == 0 && wg_create_response(&r, 0xB001, e2, m2) == 0
              && wg_session_rx(m2, sizeof(m2), &src, out, &out_len, &dst) == 0 && table[1].remote_id == 0xB001
              && hw_route[0] == 1 && wg_stats()->in_place == 2 && wg_stats()->switches == sw);
        check("... its tag stays 1", hw_tag[1] == 1 && tags_ok());
        wg_handshake_wipe(&r);

        // one peer removed: the next rekey overlaps again
        check("peer 63 removed: its entry free", wg_peer_remove(63) == 0 && wg_pool_free() == 1
              && hw_route[62] == 0 && !table_set[63]);
        memset(&r, 0, sizeof(r));
        check("rekey of peer 1: a next entry (63), the switch on message 2",
              wg_session_initiate(1, m1, &dst) == 0 && next_of(1) == 63
              && wg_consume_initiation(&pi[1], &r, m1, is, ts) == 0 && wg_create_response(&r, 0xB002, e2, m2) == 0
              && wg_session_rx(m2, sizeof(m2), &src, out, &out_len, &dst) == 0
              && hw_route[0] == 63 && cur_of(1) == 63 && wg_peer(1)->prev.entry == 1 && table_set[1]
              && wg_pool_free() == 0 && wg_stats()->in_place == 2);
        check("... both entries tagged 63 (the routes' entry)", hw_tag[63] == 63 && hw_tag[1] == 63 && tags_ok());
        wg_handshake_wipe(&r);
        rtc_host_advance_ms(2 * REKEY_TIMEOUT_MS);
        wg_session_timers();
        check("... the old entry kept 10 s without data: the pool still empty",
              wg_peer(1)->prev.entry == 1 && table_set[1] && wg_pool_free() == 0);
        memset(&r, 0, sizeof(r));
        uint32_t rt = wg_stats()->retired;
        check("rekey of peer 2, the pool empty: peer 1's old entry (1) reclaimed, an overlap, not in place",
              wg_session_initiate(2, m1, &dst) == 0 && next_of(2) == 1 && (le32(m1 + 4) & 63) == 1
              && wg_peer(1)->prev.entry == 0 && wg_stats()->retired == rt + 1
              && wg_consume_initiation(&pi[2], &r, m1, is, ts) == 0 && wg_create_response(&r, 0xB003, e2, m2) == 0
              && wg_session_rx(m2, sizeof(m2), &src, out, &out_len, &dst) == 0
              && cur_of(2) == 1 && wg_peer(2)->prev.entry == 2 && hw_route[1] == 1
              && wg_stats()->in_place == 2 && tags_ok());
        wg_handshake_wipe(&r);
        // the old entry at its REJECT_AFTER_TIME (the session of 9's start)
        tm_peer = 2;
        run_ms(REJECT_AFTER_TIME_MS + 500 - (wg_timer_ms() - wg_peer(2)->prev.t_start), 0, 0);
        check("peer 2's old entry retired at its REJECT_AFTER_TIME, its new session still live",
              wg_peer(2)->prev.entry == 0 && !table_set[2] && wg_peer(2)->live && table_set[1]);
        check("... after 65 handshakes all handshake slots free again", wg_hs_free() == WG_HS_SLOTS);
    }

    // 10. the handshake pool (WG_HS_SLOTS): each initiation of ours in
    // flight holds a slot. All busy: a new one waits for its retransmit
    // timer (counted); one to us is still answered (the responder needs no
    // slot). Every way out of an attempt frees its slot, wiped
    {
        enum { NP = WG_HS_SLOTS + 2 };  // 1 .. 8 take the slots, 9 waits, 10 initiates to us
        static wg_identity_t hp[NP + 1];
        uint8_t k[32], e2[32];
        key(e2, 0x63);
        wg_session_init();
        wg_set_private(dev_priv);
        wg_set_load_mode(WG_LOAD_OFF);
        memset(table_set, 0, sizeof(table_set));
        memset(hw_tag, 0, sizeof(hw_tag));
        memset(hw_route, 0, sizeof(hw_route));
        memset(hw_send_cnt, 0, sizeof(hw_send_cnt));
        memset(hw_recv_cnt, 0, sizeof(hw_recv_cnt));
        memset(hw_recv_win, 0, sizeof(hw_recv_win));
        tx_n = 0;
        int ok = 1;
        for (int i = 1; i <= NP; i++) {
            key(k, 0xA0 + i);
            wg_identity_init(&hp[i], k);
            ok &= wg_peer_add(hp[i].pub, NULL, &src) == i;
        }
        check("pool: 10 peers, all 8 handshake slots free", ok && wg_hs_free() == WG_HS_SLOTS);
        ok = 1;
        for (int i = 1; i <= WG_HS_SLOTS; i++) {
            ok &= wg_session_initiate(i, m1, &dst) == 0 && wg_peer_hs(i)
                  && wg_peer_hs(i)->state == WG_HS_INITIATED;
        }
        check("pool: 8 initiations in flight, one slot each, none free", ok && wg_hs_free() == 0);
        const int        w  = WG_HS_SLOTS + 1;
        const wg_peer_t *pw = wg_peer(w);
        uint32_t ti = wg_stats()->tx_init, busy = wg_stats()->hs_busy;
        check("pool full: a 9th initiation deferred (no message 1, counted), its attempt started",
              wg_session_initiate(w, m1, &dst) == -1 && !pw->hs && !wg_peer_hs(w)
              && wg_stats()->tx_init == ti && wg_stats()->hs_busy == busy + 1
              && (pw->tm & WG_TM_ATTEMPT) && next_of(w) == 0);
        {
            wg_handshake_t r; memset(&r, 0, sizeof(r));
            memcpy(r.remote_static, dev_pub, 32);
            wg_create_initiation(&hp[NP], &r, 0xC00A, e, ts1, m1);
            check("pool full: an initiation to us still answered (no slot needed)",
                  wg_session_rx(m1, sizeof(m1), &src, out, &out_len, &dst) == 0
                  && out_len == WG_MSG_RESP_LEN && wg_consume_response(&hp[NP], &r, out) == 0
                  && wg_peer(NP)->next.state == WG_KP_PENDING && !wg_peer(NP)->hs && wg_hs_free() == 0);
            wg_handshake_wipe(&r);
        }
        tm_peer = 1;
        run_ms(REKEY_TIMEOUT_MS + REKEY_JITTER_MS + 250, 0, 0);
        check("pool full at the retransmit: 8 resend, 9 waits again (counted), nothing to it",
              last_init(1, 0) >= 0 && last_init(8, 0) >= 0 && last_init(w, 0) < 0 && !pw->hs
              && wg_stats()->hs_busy == busy + 2 && (pw->tm & WG_TM_ATTEMPT));
        {
            wg_handshake_t r; memset(&r, 0, sizeof(r));
            int i1 = last_init(1, 0);
            check("peer 1 answers its retransmit: live, its slot freed",
                  i1 >= 0 && wg_consume_initiation(&hp[1], &r, tx_msg[i1], is, ts) == 0
                  && wg_create_response(&r, 0xC001, e2, m2) == 0
                  && wg_session_rx(m2, sizeof(m2), &src, out, &out_len, &dst) == 0
                  && wg_peer(1)->live && !wg_peer(1)->hs && wg_hs_free() == 1);
            wg_handshake_wipe(&r);
            memset(&r, 0, sizeof(r));
            memcpy(r.remote_static, dev_pub, 32);
            wg_create_initiation(&hp[2], &r, 0xC002, e, ts1, m1);
            check("peer 2 initiates to us mid-attempt: answered, our slot for it freed",
                  wg_session_rx(m1, sizeof(m1), &src, out, &out_len, &dst) == 0
                  && !wg_peer(2)->hs && !(wg_peer(2)->tm & WG_TM_ATTEMPT) && wg_hs_free() == 2);
            wg_handshake_wipe(&r);
        }
        {
            const uint8_t *s3 = (const uint8_t *)wg_peer_hs(3);
            ok = s3 && wg_peer_remove(3) == 0 && wg_hs_free() == 3;
            for (size_t i = 0; s3 && i < sizeof(wg_handshake_t); i++) ok &= s3[i] == 0;
            check("peer 3 removed mid-attempt: its slot freed and wiped", ok);
        }
        {
            wg_handshake_t r; memset(&r, 0, sizeof(r));
            int i4 = last_init(4, 0);
            ok = i4 >= 0 && wg_consume_initiation(&hp[4], &r, tx_msg[i4], is, ts) == 0
                 && wg_create_response(&r, 0xC004, e2, m2) == 0;
            uint8_t bad[WG_MSG_RESP_LEN]; memcpy(bad, m2, sizeof(bad)); bad[50] ^= 1;
            check("a corrupted message 2 to peer 4: dropped, its slot kept",
                  ok && wg_session_rx(bad, sizeof(bad), &src, out, &out_len, &dst) == -1
                  && wg_peer_hs(4) && wg_hs_free() == 3);
            wg_handshake_wipe(&r);
        }
        int tx0 = tx_n;
        run_ms(REKEY_TIMEOUT_MS + REKEY_JITTER_MS + 250, 0, 0);
        check("a slot free at its next retransmit: 9 takes it and sends message 1",
              last_init(w, tx0) >= 0 && wg_peer_hs(w) && wg_hs_free() == 2);
        uint32_t gu = wg_stats()->gave_up;
        run_ms(REKEY_ATTEMPT_TIME_MS, 0, 0);
        ok = 1;
        for (int i = 1; i <= NP; i++) ok &= !wg_peer(i) || (!wg_peer(i)->hs && !(wg_peer(i)->tm & WG_TM_ATTEMPT));
        check("REKEY_ATTEMPT_TIME: 4 .. 9 gave up, every slot free again",
              ok && wg_stats()->gave_up == gu + 6 && wg_hs_free() == WG_HS_SLOTS);
        uint32_t du = wg_stats()->drop_unknown;
        check("... a late message 2 to peer 4 finds no slot (dropped: unknown)",
              wg_session_rx(m2, sizeof(m2), &src, out, &out_len, &dst) == -1
              && wg_stats()->drop_unknown == du + 1);
    }

    // 11. keepalives to us (#92): the data plane hands them to the CPU. The
    // tag is checked with our copy of the session's receive key, the counter
    // in its entry's replay window (moved as the decryptor would). One counts
    // as received (it confirms a session, stops the new-handshake timer), not
    // as data (no keepalive of ours for it)
    {
#define KRX(m) wg_session_rx((m), sizeof(m), &src, out, &out_len, &dst)
        wg_session_init();
        wg_set_private(dev_priv);
        wg_set_load_mode(WG_LOAD_OFF);
        memset(table_set, 0, sizeof(table_set));
        memset(hw_tag, 0, sizeof(hw_tag));
        memset(hw_route, 0, sizeof(hw_route));
        memset(hw_send_cnt, 0, sizeof(hw_send_cnt));
        memset(hw_recv_cnt, 0, sizeof(hw_recv_cnt));
        memset(hw_recv_win, 0, sizeof(hw_recv_win));
        tx_n = 0;
        int kn = wg_peer_add(peer.pub, psk, &src);
        tm_peer = kn;
        hw_route[0] = wg_route_set(0, kn);
        const wg_peer_t  *p = wg_peer(kn);
        const wg_stats_t *s = wg_stats();
        uint8_t ka[WG_MSG_KEEPALIVE_LEN], k3[WG_MSG_KEEPALIVE_LEN], e2[32];
        key(e2, 0x64);
        wg_handshake_t ph; memset(&ph, 0, sizeof(ph));
        memcpy(ph.remote_static, dev_pub, 32); memcpy(ph.psk, psk, 32);
        wg_create_initiation(&peer, &ph, 0xD001, e, ts1, m1);
        check("keepalive: the peer initiates, we answer: pending",
              KRX(m1) == 0 && wg_consume_response(&peer, &ph, out) == 0 && p->next.state == WG_KP_PENDING);
        int      ne = next_of(kn), c0 = cur_of(kn);
        uint32_t me = ph.remote_index;  // our index: its receiver
        uint32_t kr = s->keepalive_rx, dr = s->drop_replay, db = s->drop_bad;
        uint32_t du = s->drop_unknown, dh = s->drop_hw;
        make_keepalive(ka, ph.send_key, me, 0);
        check("a keepalive on the pending responder session: taken, nothing sent back, counter 0 in its window",
              KRX(ka) == 0 && out_len == 0 && s->keepalive_rx == kr + 1 && hw_recv_cnt[ne] == 0
              && hw_recv_win[ne] == 1 && p->next.state == WG_KP_CONFIRMED);
        poll();
        check("... it confirms the session: the routes switch to it",
              cur_of(kn) == ne && hw_route[0] == ne && p->live && s->switches == 1 && tags_ok());
        check("... received (t_recv), but not data: no keepalive of ours armed",
              in_last_poll(p->t_recv) && (p->tm & WG_TM_RECV) && !(p->tm & WG_TM_KA));
        check("the same keepalive again: a replay, dropped and counted, the window kept",
              KRX(ka) == -1 && s->drop_replay == dr + 1 && hw_recv_cnt[ne] == 0 && hw_recv_win[ne] == 1
              && s->keepalive_rx == kr + 1);
        make_keepalive(ka, ph.send_key, me, 5);
        ka[20] ^= 1;
        check("a bad tag: dropped and counted (invalid), the window kept",
              KRX(ka) == -1 && s->drop_bad == db + 1 && hw_recv_cnt[ne] == 0 && hw_recv_win[ne] == 1);
        make_keepalive(ka, ph.send_key, me, 5);
        make_keepalive(k3, ph.send_key, me, 3);
        check("counters 5, then 3 (late, in the window): both taken, the window moved as the decryptor's",
              KRX(ka) == 0 && hw_recv_cnt[ne] == 5 && hw_recv_win[ne] == 0x21
              && KRX(k3) == 0 && hw_recv_cnt[ne] == 5 && hw_recv_win[ne] == 0x25);
        check("... 3 again: a replay", KRX(k3) == -1 && s->drop_replay == dr + 2 && hw_recv_win[ne] == 0x25);
        make_keepalive(ka, ph.send_key, me ^ 0x100, 6);
        check("another index on the entry: unknown", KRX(ka) == -1 && s->drop_unknown == du + 1);
        make_keepalive(ka, ph.send_key, (me & ~63u) | (uint32_t)c0, 6);
        check("an entry without a session (the old keyless one, in the pool): unknown",
              c0 != ne && KRX(ka) == -1 && s->drop_unknown == du + 2);
        make_keepalive(ka, ph.send_key, me, REJECT_AFTER_MESSAGES);
        check("counter REJECT_AFTER_MESSAGES: dropped as a replay, the window kept",
              KRX(ka) == -1 && s->drop_replay == dr + 3 && hw_recv_cnt[ne] == 5);
        make_keepalive(ka, ph.send_key, me, 6);
        recv_busy = 1;
        check("the data plane busy: dropped (counted), the window kept",
              KRX(ka) == -1 && s->drop_hw == dh + 1 && hw_recv_cnt[ne] == 5);
        recv_busy = 0;
        check("... taken once it drains", KRX(ka) == 0 && hw_recv_cnt[ne] == 6 && s->keepalive_rx == kr + 4);
        poll();
        check("keepalives only since the last poll: no keepalive of ours armed", !(p->tm & WG_TM_KA));
        wg_replay_update(&hw_recv_cnt[ne], &hw_recv_win[ne], 7);  // data from the peer (the decryptor)
        make_keepalive(ka, ph.send_key, me, 8);
        check("data, then a keepalive, in one poll: the keepalive taken", KRX(ka) == 0 && hw_recv_cnt[ne] == 8);
        poll();
        check("... the poll still sees the data: our keepalive timer armed", (p->tm & WG_TM_KA) != 0);

        // we send, the peer answers only with keepalives: received, so no
        // new handshake ("sent, nothing back" at 15 s); without them, one
        uint64_t kc = 9;
        int      tx0 = tx_n, ok = 1;
        for (uint32_t t = 0; t < 30000; t += 250) {
            hw_send_cnt[ne]++;
            if (t % 2000 == 0) {
                make_keepalive(ka, ph.send_key, me, kc++);
                ok &= KRX(ka) == 0;
            }
            rtc_host_advance_ms(250);
            wg_session_timers();
            tag_bad += !tags_ok();
        }
        check("sending 30 s, the peer answers only with keepalives (every 2 s): no new handshake",
              ok && inits_from(tx0) == 0 && !(p->tm & WG_TM_ATTEMPT) && s->rekeys == 0);
        run_ms(16000, 1, 0);
        int i1 = last_init(next_of(kn), tx0);
        check("... the keepalives stop: a new handshake 15 s later (sent, nothing back)",
              inits_from(tx0) == 1 && i1 >= 0 && s->rekeys == 1);

        // our initiation: the switch on message 2, our keepalive confirms it to
        // the responder; its keepalive on the new entry confirms it to us
        wg_handshake_t r; memset(&r, 0, sizeof(r));
        check("the peer answers our initiation: we switch on message 2, wait for its confirmation",
              i1 >= 0 && wg_consume_initiation(&peer, &r, tx_msg[i1], is, ts) == 0
              && (memcpy(r.psk, psk, 32), wg_create_response(&r, 0xD002, e2, m2) == 0)
              && KRX(m2) == 0 && cur_of(kn) != ne && p->prev.entry == ne && (p->tm & WG_TM_CONFIRM));
        int nw = cur_of(kn);
        make_keepalive(ka, ph.send_key, me, kc++);
        check("a keepalive on the old entry: taken, our confirmation keepalive due again",
              KRX(ka) == 0 && (p->tm & WG_TM_CONF_DUE));
        int txc = tx_n;
        rtc_host_advance_ms(REKEY_TIMEOUT_MS);
        wg_session_timers();
        check("... sent again after REKEY_TIMEOUT (F1)", tx_n == txc + 1 && tx_len[txc] == WG_MSG_KEEPALIVE_LEN
              && le32(tx_msg[txc] + 4) == 0xD002);
        make_keepalive(ka, r.send_key, r.remote_index, 0);
        check("the responder's keepalive on the new entry: confirmed, no more confirmation keepalives",
              KRX(ka) == 0 && !(p->tm & (WG_TM_CONFIRM | WG_TM_CONF_DUE)) && hw_recv_cnt[nw] == 0
              && hw_recv_win[nw] == 1);
        make_keepalive(ka, ph.send_key, me, kc++);
        txc = tx_n;
        rtc_host_advance_ms(REKEY_TIMEOUT_MS);
        ok = KRX(ka) == 0;
        wg_session_timers();
        check("... a late one on the old keys then sends nothing", ok && tx_n == txc && !(p->tm & WG_TM_CONF_DUE));
        // a replay is dropped before any pause: a captured keepalive sent
        // again (at line rate) must not pause the data plane each time
        uint32_t dr2 = s->drop_replay;
        int      rp  = recv_pauses;
        make_keepalive(ka, r.send_key, r.remote_index, 100);
        ok = KRX(ka) == 0;
        check("a keepalive replayed (counter 100 twice): taken once, one pause only",
              ok && KRX(ka) == -1 && recv_pauses == rp + 1 && s->drop_replay == dr2 + 1
              && hw_recv_cnt[nw] == 100);
        make_keepalive(ka, r.send_key, r.remote_index, 30);
        check("... one older than the window (30 under 100): a replay, no pause",
              KRX(ka) == -1 && recv_pauses == rp + 1 && s->drop_replay == dr2 + 2 && hw_recv_cnt[nw] == 100);
        make_keepalive(ka, r.send_key, r.remote_index, 101);
        recv_race = 1;
        check("... the decryptor took its counter before the pause: a replay under the pause",
              KRX(ka) == -1 && recv_pauses == rp + 2 && s->drop_replay == dr2 + 3 && hw_recv_cnt[nw] == 101);
        recv_race = 0;
        uint8_t *k4 = malloc(4);  // a short type-4 message: nothing read past its 4 bytes (ASan)
        memcpy(k4, (const uint8_t[]){WG_MSG_DATA, 0, 0, 0}, 4);
        uint32_t db2 = s->drop_bad;
        check("a type-4 message of 4 bytes: dropped (invalid), no pause",
              wg_session_rx(k4, 4, &src, out, &out_len, &dst) == -1 && s->drop_bad == db2 + 1
              && recv_pauses == rp + 2);
        free(k4);
        check("peer removed: its keepalives find no session (our key copies wiped)",
              wg_peer_remove(kn) == 0 && (make_keepalive(ka, r.send_key, r.remote_index, 1), KRX(ka) == -1)
              && s->drop_unknown == du + 3);
        wg_handshake_wipe(&r);
        wg_handshake_wipe(&ph);
#undef KRX
    }

#define KRX(m) wg_session_rx((m), sizeof(m), &src, out, &out_len, &dst)
    // 12. a data plane that does not drain (S2: a port that takes no frame
    // back-pressures it): keys still leave at their REJECT_AFTER_TIME and on
    // removal, once each (wg_hw_clear, forced), with no endless retries; a
    // switch it blocks ends at the next session's REJECT_AFTER_TIME
    {
        fresh(dev_priv);
        int fn = wg_peer_add(peer.pub, psk, &src);
        tm_peer     = fn;
        hw_route[0] = wg_route_set(0, fn);
        const wg_peer_t  *p = wg_peer(fn);
        const wg_stats_t *s = wg_stats();
        wg_handshake_t a, b, c, d, f;
        uint8_t        ka[WG_MSG_KEEPALIVE_LEN];
        check("S2: our session A live", our_handshake(fn, &peer, psk, 0xE001, &a) && p->live);
        int ea = cur_of(fn);
        run_ms(REKEY_TIMEOUT_MS + 250, 0, 0);
        check("S2: our rekey, session B; A the old entry", our_handshake(fn, &peer, psk, 0xE002, &b)
              && p->live && p->prev.entry == ea && cur_of(fn) != ea && table_set[ea]);
        int      eb = cur_of(fn), cf0 = clears_forced;
        uint32_t f0 = s->hw_forced, rt0 = s->retired, rj0 = s->rejected;
        run_ms(REJECT_AFTER_TIME_MS - 500 - (wg_timer_ms() - p->prev.t_start), 0, 0);
        check("... 179.5 s: A still decrypts", p->prev.entry == ea && table_set[ea]);
        hw_busy = 1;
        run_ms(1000, 0, 0);
        check("not draining at A's REJECT_AFTER_TIME: its keys cleared all the same (forced, counted), "
              "back in the pool", p->prev.entry == 0 && !table_set[ea] && hw_tag[ea] == 0
              && s->retired == rt0 + 1 && s->hw_forced == f0 + 1 && clears_forced == cf0 + 1
              && p->live && table_set[eb]);
        run_ms(REJECT_AFTER_TIME_MS + 500 - age_ms(), 0, 0);
        make_keepalive(ka, b.send_key, b.remote_index, 1);
        check("... and at B's: rejected all the same, in place (the route stays on it), our key copies wiped",
              !p->live && !table_set[eb] && cur_of(fn) == eb && hw_route[0] == eb
              && s->rejected == rj0 + 1 && s->hw_forced == f0 + 2 && zero32(p->cur.send_key) && KRX(ka) == -1);
        int w0 = installs;
        run_ms(5000, 0, 0);
        check("... once each: no retries while it stays stuck", installs == w0 && s->hw_forced == f0 + 2);

        // a switch the stuck data plane blocks
        hw_busy = 0;
        check("the peer initiates: session C pending in a next entry",
              their_handshake(&peer, psk, &src, 0xE003, &c) && p->next.state == WG_KP_PENDING);
        int ec = next_of(fn), rt = route_tries;
        hw_busy = 1;
        hw_recv_win[ec] = 1;  // its first data: confirmed
        run_ms(10000, 0, 0);
        check("not draining: C confirmed, the switch retried every WG_HW_RETRY_MS (not more), its keys kept",
              p->next.state == WG_KP_CONFIRMED && next_of(fn) == ec && table_set[ec] && hw_route[0] == eb
              && route_tries - rt >= 5 && route_tries - rt <= 11);
        run_ms(REJECT_AFTER_TIME_MS - 500 - (wg_timer_ms() - p->next.t_start), 0, 0);
        check("... 179.5 s: C's keys still there", next_of(fn) == ec && table_set[ec]);
        run_ms(1000, 0, 0);
        check("... at C's REJECT_AFTER_TIME, never switched to: its keys cleared all the same, back in the pool",
              p->next.entry == 0 && !table_set[ec] && hw_route[0] == eb && s->hw_forced == f0 + 3
              && wg_pool_free() == 62);

        // wg peer remove while it does not drain
        hw_busy = 0;
        int ok = their_handshake(&peer, psk, &src, 0xE004, &d);
        int ed = next_of(fn);
        hw_recv_win[ed] = 1;
        poll();
        check("session D live (confirmed); E pending next to it",
              ok && p->live && cur_of(fn) == ed && hw_route[0] == ed
              && their_handshake(&peer, psk, &src, 0xE005, &f) && p->next.state == WG_KP_PENDING);
        int ee = next_of(fn);
        hw_busy = 1;
        uint32_t f1 = s->hw_forced;
        make_keepalive(ka, d.send_key, d.remote_index, 5);
        check("not draining: wg peer remove goes through (one forced pause): its route to entry 0, "
              "its entries cleared and back in the pool",
              wg_peer_remove(fn) == 0 && !wg_peer(fn) && hw_route[0] == 0 && wg_route_peer(0) == 0
              && !table_set[ed] && !table_set[ee] && wg_pool_free() == 63 && s->hw_forced == f1 + 1);
        check("... its keepalives find no session", KRX(ka) == -1);
        hw_busy = 0;
        wg_handshake_wipe(&a); wg_handshake_wipe(&b); wg_handshake_wipe(&c);
        wg_handshake_wipe(&d); wg_handshake_wipe(&f);
    }

    // 13. wg key (S3): a new private key ends every session made with the old
    // one (Linux: wg_noise_expire_current_peer_keypairs) and frees the
    // handshake slots; data to a peer then starts a handshake under the new key
    {
        fresh(dev_priv);
        int pa = wg_peer_add(peer.pub, psk, &src), pb = wg_peer_add(other.pub, NULL, &src);
        tm_peer     = pa;
        hw_route[0] = wg_route_set(0, pa);
        const wg_peer_t  *p = wg_peer(pa), *q = wg_peer(pb);
        const wg_stats_t *s = wg_stats();
        wg_handshake_t a, b, c, r;
        uint8_t        ka[WG_MSG_KEEPALIVE_LEN], mb[WG_MSG_INIT_LEN];
        int ok = our_handshake(pa, &peer, psk, 0xF001, &a);
        int ea = cur_of(pa);
        run_ms(REKEY_TIMEOUT_MS + 250, 0, 0);
        ok = ok && our_handshake(pa, &peer, psk, 0xF002, &b);
        int eb = cur_of(pa);
        ok = ok && their_handshake(&peer, psk, &src, 0xF003, &c);
        int ec = next_of(pa);
        ok = ok && wg_session_initiate(pb, mb, &dst) == 0;
        int eq = next_of(pb) ? next_of(pb) : cur_of(pb);
        const uint8_t *slot = (const uint8_t *)wg_peer_hs(pb);
        check("wg key: peer A with a current, an old and a pending session; peer B's initiation in flight",
              ok && p->live && p->prev.entry == ea && table_set[ea] && table_set[eb] && table_set[ec]
              && p->next.state == WG_KP_PENDING && slot && wg_hs_free() == WG_HS_SLOTS - 1);
        uint32_t f0 = s->hw_forced;
        int      free0 = wg_pool_free();
        uint8_t  k2[32], pub_new[32];
        key(k2, 0x21);
        hw_busy = 1;  // also when the data plane does not drain
        wg_set_private(k2);
        hw_busy = 0;
        memcpy(pub_new, wg_identity()->pub, 32);
        ok = slot != NULL;
        for (size_t i = 0; slot && i < sizeof(wg_handshake_t); i++) ok &= slot[i] == 0;
        check("wg key: A's three sessions out of the data plane, cur in place (the route stays on it)",
              !p->live && cur_of(pa) == eb && hw_route[0] == eb && !table_set[ea] && !table_set[eb]
              && !table_set[ec] && p->prev.entry == 0 && p->next.entry == 0 && zero32(p->cur.send_key)
              && !(p->tm & (WG_TM_INITIATOR | WG_TM_CONFIRM)));
        check("... B's handshake slot wiped and freed (a reserved entry back in the pool); one pause for all",
              ok && !wg_peer_hs(pb) && wg_hs_free() == WG_HS_SLOTS && q->next.entry == 0
              && wg_pool_free() == free0 + 2 + (eq != cur_of(pb)) && s->hw_forced == f0 + 1);
        make_keepalive(ka, b.send_key, b.remote_index, 9);
        check("... a keepalive under the old session finds none", KRX(ka) == -1);
        {
            uint8_t is[32], ts[12], e2[32], m2[WG_MSG_RESP_LEN];
            key(e2, 0x66);
            memset(&r, 0, sizeof(r));
            int      w0 = installs;
            uint32_t du = s->drop_unknown;
            // its mac1 under our new key (it passes that check): only the slot can refuse it
            ok = wg_consume_initiation(&other, &r, mb, is, ts) == 0;
            memcpy(r.remote_static, pub_new, 32);
            check("... B's answer to its old initiation finds no slot: dropped (unknown)",
                  ok && wg_create_response(&r, 0xF0B0, e2, m2) == 0
                  && wg_session_rx(m2, sizeof(m2), &src, out, &out_len, &dst) == -1
                  && s->drop_unknown == du + 1 && !q->live && installs == w0);
            wg_handshake_wipe(&r);
            int tx0 = tx_n;
            run_ms(REKEY_TIMEOUT_MS + REKEY_JITTER_MS + 250, 0, 0);  // past the initiation rate limit
            hw_send_cnt[eb] = 1;  // data to A: dropped (no keys), counted
            run_ms(500, 0, 0);
            int ia = last_init(eb, tx0), ib = last_init(cur_of(pb), tx0);
            memset(&r, 0, sizeof(r));
            ok = ia >= 0 && wg_consume_initiation(&peer, &r, tx_msg[ia], is, ts) == 0
                 && memcmp(is, pub_new, 32) == 0;
            wg_handshake_wipe(&r);
            memset(&r, 0, sizeof(r));
            check("... data to A: message 1 under the new key; B's attempt retransmits under it too",
                  ok && ib >= 0 && wg_consume_initiation(&other, &r, tx_msg[ib], is, ts) == 0
                  && memcmp(is, pub_new, 32) == 0);
            wg_handshake_wipe(&r);
        }
        {
            const wg_handshake_t *h  = wg_peer_hs(pb);
            int                   w1 = installs, x1 = x_pub;
            wg_set_private(k2);
            check("wg key with the same key: nothing changes (as Linux), B's initiation still in flight",
                  h && wg_peer_hs(pb) == h && h->state == WG_HS_INITIATED && installs == w1 && x_pub == x1);
        }
        wg_handshake_wipe(&a); wg_handshake_wipe(&b); wg_handshake_wipe(&c);
    }

    // 14. the message limits on the entry's counters, set near them by hand
    // (2^60 packets take 25,000 years at 1.5 Mpps): send_cnt at
    // REKEY_AFTER_MESSAGES wants a rekey on either side (here the
    // responder's); either counter at REJECT_AFTER_MESSAGES rejects the keys
    {
        fresh(dev_priv);
        int mn = wg_peer_add(peer.pub, psk, &src);
        tm_peer     = mn;
        hw_route[0] = wg_route_set(0, mn);
        const wg_peer_t  *p = wg_peer(mn);
        const wg_stats_t *s = wg_stats();
        wg_handshake_t a, r;
        int ok = their_handshake(&peer, psk, &src, 0x9101, &a);
        int ea = next_of(mn);
        hw_recv_win[ea] = 1;
        poll();
        check("limits: a responder session live", ok && p->live && cur_of(mn) == ea
              && !(p->tm & WG_TM_INITIATOR));
        uint32_t rk0 = s->rekeys, rj0 = s->rejected;
        int      tx0 = tx_n;
        hw_send_cnt[ea] = REKEY_AFTER_MESSAGES - 3;
        poll();
        check("send_cnt 3 under REKEY_AFTER_MESSAGES: no rekey", p->live && s->rekeys == rk0 && inits_from(tx0) == 0);
        hw_send_cnt[ea] = REKEY_AFTER_MESSAGES;
        poll();
        check("... at REKEY_AFTER_MESSAGES: a rekey (message 1), also as the responder",
              p->live && s->rekeys == rk0 + 1 && inits_from(tx0) == 1 && (p->tm & WG_TM_ATTEMPT));
        int i1 = last_init(next_of(mn), tx0);
        hw_send_cnt[ea] = REJECT_AFTER_MESSAGES - 1;
        poll();
        check("send_cnt 1 under REJECT_AFTER_MESSAGES: still live", p->live && table_set[ea]);
        hw_send_cnt[ea] = REJECT_AFTER_MESSAGES;
        poll();
        check("... at REJECT_AFTER_MESSAGES: rejected, the keys cleared",
              !p->live && !table_set[ea] && s->rejected == rj0 + 1 && zero32(p->cur.send_key));
        {
            uint8_t is[32], ts[12], e2[32], m2[WG_MSG_RESP_LEN];
            key(e2, 0x67);
            memset(&r, 0, sizeof(r));
            ok = i1 >= 0 && wg_consume_initiation(&peer, &r, tx_msg[i1], is, ts) == 0;
            memcpy(r.psk, psk, 32);
            ok = ok && wg_create_response(&r, 0x9102, e2, m2) == 0
                 && wg_session_rx(m2, sizeof(m2), &src, out, &out_len, &dst) == 0;
        }
        int eb = cur_of(mn);
        check("the rekey answered: a new session live", ok && p->live && eb != ea && table_set[eb]);
        hw_recv_cnt[eb] = REJECT_AFTER_MESSAGES - 1;
        hw_recv_win[eb] = 1;
        poll();
        check("recv_cnt 1 under REJECT_AFTER_MESSAGES: still live", p->live && table_set[eb]);
        hw_recv_cnt[eb] = REJECT_AFTER_MESSAGES;
        poll();
        check("... at REJECT_AFTER_MESSAGES: rejected", !p->live && !table_set[eb] && s->rejected == rj0 + 2);
        wg_handshake_wipe(&a); wg_handshake_wipe(&r);
    }
#undef KRX

    check("the tags followed every install and route switch (each poll)", tag_bad == 0 && tags_ok());

    fprintf(stderr, "%s %d checks, %d failed\n", fails ? "FAIL" : "PASS", checks, fails);
    return fails;
}

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
