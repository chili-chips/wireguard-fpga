// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// WireGuard sessions (wg_session.h): the responder and initiator around
// noise.c, the replay check on the initiation's timestamp, the hand-over
// of the transport keys to the data plane (wg_hw_install), and the session
// pool: which cryptokey table entry holds which session, where the routes
// point (#85).
//==========================================================================

#include "wg_session.h"
#include "rtc.h"
#include "string_bare.h"
#include "chacha20poly1305.h"

static wg_identity_t       id;
static wg_cookie_checker_t chk;   // our cookie keys and secret (responder side)
static int                 have_key;
static wg_peer_t     peers[WG_PEERS];
static wg_stats_t    st;

// the handshake pool (WG_HS_SLOTS, wg_session.h): slot i is peer
// hs_owner[i]'s initiation in flight (0: free, its state wiped)
static wg_handshake_t hs_slot[WG_HS_SLOTS];
static uint8_t        hs_owner[WG_HS_SLOTS];

// the session pool (#85): the free entries (bit e: entry e), whose peer
// each other entry is, and the peer each route leads to (0: not ours).
// manual: the entries the CLI took for itself (wg_entry_claim), in no
// peer's hands and not in the pool
static uint64_t pool, manual;
static uint8_t  owner[WG_ENTRIES];
static uint8_t  route_peer[WG_ROUTES];

// the session in each entry, for its keepalives (#92): its local_id (0: no
// session) and our copy of its receive key (decrypt_key), set at install,
// wiped when the entry is cleared, as the send key for our keepalives
static struct {
    uint32_t local_id;
    uint8_t  key[WG_KEY_LEN];
} rk[WG_ENTRIES];

// the load detector (wg_under_load): the arrival times, ms, of the last
// WG_LOAD_MAX handshake messages with a valid mac1 (a ring), and when the
// rate was last exceeded
static int      load_mode;           // WG_LOAD_*
static uint64_t load_t[WG_LOAD_MAX];
static uint32_t load_n, load_i;      // messages in the ring, the oldest's slot
static uint64_t load_hit;
static int      load_hit_set;

// the timers (#80): the last poll
static uint32_t tm_last;
static int      tm_started;

// the last pause of ours did not drain: no optional table work (reclaiming
// another session's old entry) until one drains again
static int hw_stuck;

static uint32_t get32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void put64_le(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}

static uint64_t get64_le(const uint8_t *p) {
    return (uint64_t)get32_le(p) | ((uint64_t)get32_le(p + 4) << 32);
}

// a pause's result (0: drained) noted in hw_stuck; rc as it came
static int hw_note(int rc) {
    hw_stuck = rc != 0;
    return rc;
}

// wg_hw_install, and our copy of the entry's receive key with it (#92): its
// local_id (never 0) marks the entry as holding keys (keys_of)
static int hw_install(int e, const wg_install_t *in) {
    if (hw_note(wg_hw_install(e, in)) != 0) return -1;
    rk[e].local_id = in->local_id;
    memcpy(rk[e].key, in->recv_key, WG_KEY_LEN);
    return 0;
}

// the entries of m that hold keys (installed, not cleared since)
static uint64_t keys_of(uint64_t m) {
    uint64_t k = 0;
    for (int e = 1; e < WG_ENTRIES; e++) {
        if (((m >> e) & 1) && rk[e].local_id) k |= 1ull << e;
    }
    return k;
}

// keys out of the data plane (wg_hw_clear: never refused), and our copies
// of the entries' receive keys with them; nothing to write: no pause
static void hw_clear(uint64_t routes, uint64_t entries) {
    if (!routes && !entries) return;
    if (hw_note(wg_hw_clear(routes, entries)) != 0) st.hw_forced++;
    for (int e = 1; e < WG_ENTRIES; e++) {
        if ((entries >> e) & 1) bare_wipe(&rk[e], sizeof(rk[e]));
    }
}

static int send_keepalive(wg_peer_t *p, uint32_t now);
static void retire_prev(wg_peer_t *p);
static uint64_t peer_close(wg_peer_t *p);

static int drop(uint32_t *counter) {
    (*counter)++;
    return -1;
}

// ---- the handshake pool -------------------------------------------------------

// peer n's slot (its own when it holds one, else a free one, wiped), or
// NULL when all are busy
static wg_handshake_t *hs_alloc(int n) {
    wg_peer_t *p = &peers[n];
    if (p->hs) return &hs_slot[p->hs - 1];
    for (int i = 0; i < WG_HS_SLOTS; i++) {
        if (!hs_owner[i]) {
            hs_owner[i] = (uint8_t)n;
            p->hs       = (uint8_t)(i + 1);
            return &hs_slot[i];
        }
    }
    return NULL;
}

// peer p's slot, if any, wiped and back to the pool
static void hs_free(wg_peer_t *p) {
    if (!p->hs) return;
    bare_wipe(&hs_slot[p->hs - 1], sizeof(wg_handshake_t));
    hs_owner[p->hs - 1] = 0;
    p->hs               = 0;
}

int wg_hs_free(void) {
    int f = 0;
    for (int i = 0; i < WG_HS_SLOTS; i++) f += !hs_owner[i];
    return f;
}

const wg_handshake_t *wg_peer_hs(int n) {
    return (n >= 1 && n < WG_PEERS && peers[n].used && peers[n].hs) ? &hs_slot[peers[n].hs - 1]
                                                                   : NULL;
}

// peer of public key pub, or 0. A plain search: 63 compares of 32 bytes,
// ~25 us, next to the 295 ms of a handshake (the keys are public: memcmp)
static int peer_find(const uint8_t pub[WG_KEY_LEN]) {
    for (int n = 1; n < WG_PEERS; n++) {
        if (peers[n].used && memcmp(peers[n].pub, pub, WG_KEY_LEN) == 0) return n;
    }
    return 0;
}

// ---- the session pool (#85) ---------------------------------------------------
// An entry is in the pool (its keys zero), or owned by one peer as its cur,
// next or prev. Entry 0 is never handed out: receiver index 0 never
// matches, its keys stay zero, so a route to it drops (a removed peer's)

// a free entry for peer n, the lowest first; 0 when the pool is empty
static int entry_alloc(int n) {
    for (int e = 1; e < WG_ENTRIES; e++) {
        if ((pool >> e) & 1) {
            pool &= ~(1ull << e);
            owner[e] = (uint8_t)n;
            return e;
        }
    }
    return 0;
}

// entry e back to the pool, its keys cleared first (zero: it may have some)
static void entry_free(int e, int zero) {
    if (zero) hw_clear(0, keys_of(1ull << e));
    bare_wipe(&rk[e], sizeof(rk[e]));
    pool |= 1ull << e;
    owner[e] = 0;
}

// a free entry for a new session of peer n. With the pool empty, an old
// entry (prev) is reclaimed first: peer n's own (its next switch would
// retire it anyway), else the one whose session is oldest; what is still in
// flight on it drops. 0 when there is none, or the data plane does not
// drain (the new session's install would fail: no old session ended for it)
static int entry_get(int n) {
    int e = entry_alloc(n);
    if (e || hw_stuck) return e;
    uint32_t now = wg_timer_ms();
    int      m   = peers[n].prev.entry ? n : 0;
    for (int k = 1; !peers[n].prev.entry && k < WG_PEERS; k++) {
        if (peers[k].used && peers[k].prev.entry &&
            (!m || now - peers[k].prev.t_start > now - peers[m].prev.t_start)) {
            m = k;
        }
    }
    if (!m) return 0;
    retire_prev(&peers[m]);
    return entry_alloc(n);
}

int wg_pool_free(void) {
    int f = 0;
    for (int e = 1; e < WG_ENTRIES; e++) f += (int)((pool >> e) & 1);
    return f;
}

int wg_entry_claim(int e) {
    if (e < 1 || e >= WG_ENTRIES) return 0;
    uint64_t b = 1ull << e;
    if (manual & b) return 0;
    if (!(pool & b)) return -(int)owner[e];
    pool &= ~b;
    manual |= b;
    return 1;
}

void wg_entry_release(int e) {
    if (e < 1 || e >= WG_ENTRIES || !((manual >> e) & 1)) return;
    manual &= ~(1ull << e);
    entry_free(e, 0);  // its keys zero: nothing of ours to clear (rk is wiped)
}

int wg_entry_manual(int e) { return e >= 1 && e < WG_ENTRIES && ((manual >> e) & 1); }

// peer n's routes to entry e, and the peer tag of the entries in tags with
// them, all under one pause: 0, or -1 (none moved). The tag is what the
// AllowedIPs check after decryption compares with the source route's
// entry, so data on the peer's next or old entry passes too
static int routes_to(int n, int e, uint64_t t) {
    uint64_t m = 0;
    for (int r = 0; r < WG_ROUTES; r++) {
        if (route_peer[r] == n) m |= 1ull << r;
    }
    return (m | t) ? hw_note(wg_hw_routes(m, t, e)) : 0;
}

int wg_route_set(int r, int n) {
    if (r < 0 || r >= WG_ROUTES) return -1;
    if (n < 1 || n >= WG_PEERS || !peers[n].used) {
        route_peer[r] = 0;
        return -1;
    }
    route_peer[r] = (uint8_t)n;
    return peers[n].cur.entry;
}

int wg_route_peer(int r) { return (r >= 0 && r < WG_ROUTES) ? route_peer[r] : 0; }

// ---- set-up -----------------------------------------------------------------

void wg_session_init(void) {
    bare_wipe(&id, sizeof(id));
    bare_wipe(&chk, sizeof(chk));
    bare_wipe(peers, sizeof(peers));
    bare_wipe(hs_slot, sizeof(hs_slot));
    memset(hs_owner, 0, sizeof(hs_owner));
    memset(&st, 0, sizeof(st));
    memset(owner, 0, sizeof(owner));
    memset(route_peer, 0, sizeof(route_peer));
    bare_wipe(rk, sizeof(rk));
    pool         = ~1ull;  // 1 .. 63
    manual       = 0;
    have_key     = 0;
    load_mode    = WG_LOAD_AUTO;
    load_n       = 0;
    load_i       = 0;
    load_hit_set = 0;
    tm_started   = 0;
    hw_stuck     = 0;
}

// the new key pair's cookie keys (a new cookie secret too), every peer's
// static-static DH to compute again, on its first use (peer_ss), and every
// session, made with the old key, ended (peer_close): all their keys out
// of the data plane under one pause
static void identity_changed(void) {
    uint64_t m = 0;
    wg_cookie_checker_init(&chk, id.pub);
    have_key = 1;
    for (int n = 1; n < WG_PEERS; n++) {
        bare_wipe(peers[n].ss, WG_KEY_LEN);
        peers[n].ss_ok = 0;
        if (peers[n].used) m |= peer_close(&peers[n]);
    }
    hw_clear(0, m);
}

// the same key again (as Linux): nothing changes, the sessions stay. A
// compare in constant time: the key is secret
void wg_set_private(const uint8_t priv[WG_KEY_LEN]) {
    uint8_t d = 0;
    for (int i = 0; i < WG_KEY_LEN; i++) d |= (uint8_t)(priv[i] ^ id.priv[i]);
    if (have_key && d == 0) return;
    wg_identity_init(&id, priv);
    identity_changed();
}

void wg_set_identity(const uint8_t priv[WG_KEY_LEN], const uint8_t pub[WG_KEY_LEN]) {
    wg_identity_set(&id, priv, pub);
    identity_changed();
}

// peer p's cookie state (cookie.c): set up on its first use (our message 1
// or 2 to it, its cookie reply), not at wg peer add: its key costs a
// BLAKE2s, and a boot that restores 63 peers (#4) does none
static wg_cookie_t *peer_cookie(wg_peer_t *p) {
    if (!p->cookie_ok) {
        wg_cookie_init(&p->cookie, p->pub);
        p->cookie_ok = 1;
    }
    return &p->cookie;
}

// peer p's static-static DH with our key, DH(s_i, S_r): one X25519 on its
// first use (a handshake either way), then cached, one less in every
// handshake later. Not at wg key or wg peer add: a boot that restores 63
// peers (#4) does no X25519. A low-order key gives zeros (the handshake
// then fails, as it would without the cache)
static const uint8_t *peer_ss(wg_peer_t *p) {
    if (!p->ss_ok) {
        wg_static_static(&id, p->pub, p->ss);
        p->ss_ok = 1;
    }
    return p->ss;
}

int wg_has_private(void) { return have_key; }

const wg_identity_t *wg_identity(void) { return &id; }

int wg_peer_add_at(int n, const uint8_t pub[WG_KEY_LEN], const uint8_t *psk, const wg_endpoint_t *ep) {
    if (n < 1 || n >= WG_PEERS || peers[n].used) return -1;
    if (have_key && memcmp(pub, id.pub, WG_KEY_LEN) == 0) return -1;  // ourselves
    if (peer_find(pub)) return -1;
    wg_peer_t *p = &peers[n];
    int        e = entry_alloc(n);  // its current entry: no keys yet
    if (!e) return -1;
    bare_wipe(p, sizeof(*p));
    p->used      = 1;
    p->cur.entry = (uint8_t)e;
    memcpy(p->pub, pub, WG_KEY_LEN);
    if (psk) memcpy(p->psk, psk, WG_KEY_LEN);
    if (ep) {
        p->ep         = *ep;
        p->has_ep     = 1;
        p->cfg_ep     = *ep;
        p->cfg_has_ep = 1;
    }
    return n;
}

int wg_peer_add(const uint8_t pub[WG_KEY_LEN], const uint8_t *psk, const wg_endpoint_t *ep) {
    for (int n = 1; n < WG_PEERS; n++) {
        if (!peers[n].used) return wg_peer_add_at(n, pub, psk, ep);
    }
    return -1;
}

// Its routes to entry 0 and its entries cleared, under one pause, never
// refused (wg_hw_clear: also when the data plane does not drain): an entry
// of its back in the pool may become another peer's, so no route of its
// may still name one
int wg_peer_remove(int n) {
    if (n < 1 || n >= WG_PEERS || !peers[n].used) return -1;
    wg_peer_t *p = &peers[n];
    uint64_t   r = 0, e = 1ull << p->cur.entry;
    for (int x = 0; x < WG_ROUTES; x++) {
        if (route_peer[x] == n) {
            r |= 1ull << x;
            route_peer[x] = 0;
        }
    }
    if (p->next.entry) e |= 1ull << p->next.entry;
    if (p->prev.entry) e |= 1ull << p->prev.entry;
    hw_clear(r, keys_of(e));
    for (int x = 1; x < WG_ENTRIES; x++) {
        if ((e >> x) & 1) entry_free(x, 0);
    }
    hs_free(p);
    bare_wipe(p, sizeof(*p));
    return 0;
}

const wg_peer_t *wg_peer(int n) {
    return (n >= 1 && n < WG_PEERS && peers[n].used) ? &peers[n] : NULL;
}

const wg_stats_t *wg_stats(void) { return &st; }

// ---- the clock ----------------------------------------------------------------
// The real-time clock (rtc.c, #30): it starts at boot from a high-water mark
// in the configuration flash, and is only set forward, so our timestamps grow
// also across a reboot and a peer's replay check never refuses them.

// The timers (#80), the load detection and the cookie ages (cookie.h) run on
// rtc.c's monotonic clock (rtc_mono): the clock less all its jumps (clock
// set, the boot's retry after a busy flash), so none ages a session, fires
// a timer, ends a load or expires a cookie

int wg_set_time(uint64_t unix_seconds) { return rtc_set_time(unix_seconds); }

// WG_TIME_SCALE: the co-simulation's end-to-end test (4.sim, WG_E2E=1) runs
// the timers and the load detection that many times faster (proto_ms), so
// REKEY_AFTER_TIME and the rest fit in simulated time; the timestamps and
// the cookie ages keep the real rate. Hardware builds: 1
#ifndef WG_TIME_SCALE
#define WG_TIME_SCALE 1
#endif
static uint64_t proto_ms(void) {
#if WG_TIME_SCALE == 1
    return rtc_mono_ms();
#else
    uint64_t sec;
    uint32_t nsec;
    rtc_mono(&sec, &nsec);
    return sec * 1000u * WG_TIME_SCALE + (uint64_t)nsec * WG_TIME_SCALE / 1000000u;
#endif
}
uint32_t wg_timer_ms(void) { return (uint32_t)proto_ms(); }
void wg_now_tai64n(uint8_t ts[WG_TAI64N_LEN]) { rtc_now_tai64n(ts); }
uint32_t wg_now_seconds(void) {
    uint64_t sec;
    uint32_t nsec;
    rtc_mono(&sec, &nsec);
    return (uint32_t)sec;
}

// ---- messages -------------------------------------------------------------------

// Under load, a handshake message must carry a valid mac2 (a cookie from our
// cookie reply), else it gets a cookie reply instead of an answer. Load
// (#81, wg_session.h): more than WG_LOAD_MAX messages with a valid mac1 in
// WG_LOAD_WINDOW_MS, and WG_LOAD_AFTER_MS after the last time that was so.
// The cookie replies count too: a flood that gets them is still a flood. The
// clock is the monotonic one (proto_ms: ms, 64 bits, no wrap)

// one more handshake message with a valid mac1
static void load_count(void) {
    uint64_t now = proto_ms();
    // the ring full: its oldest entry and now are WG_LOAD_MAX + 1 messages
    if (load_n == WG_LOAD_MAX && now - load_t[load_i] < WG_LOAD_WINDOW_MS) {
        load_hit     = now;
        load_hit_set = 1;
        st.load_hits++;
    }
    load_t[load_i] = now;
    load_i         = (load_i + 1) % WG_LOAD_MAX;
    if (load_n < WG_LOAD_MAX) load_n++;
}

int wg_under_load(void) {
    if (load_mode != WG_LOAD_AUTO) return load_mode == WG_LOAD_ON;
    return load_hit_set && proto_ms() - load_hit < WG_LOAD_AFTER_MS;
}

void wg_set_load_mode(int mode) {
    load_mode = (mode == WG_LOAD_ON || mode == WG_LOAD_OFF) ? mode : WG_LOAD_AUTO;
}

int  wg_load_mode(void) { return load_mode; }
void wg_set_under_load(int on) { wg_set_load_mode(on ? WG_LOAD_ON : WG_LOAD_OFF); }

// a new receiver index for a session in entry e: random upper bits, e in
// the low 6, and not one of the indices still in use there
static uint32_t new_index(int e, uint32_t avoid1, uint32_t avoid2) {
    uint8_t  r[WG_KEY_LEN];
    uint32_t idx;
    do {
        wg_hw_random(r);
        idx = (get32_le(r) & ~(uint32_t)(WG_ENTRIES - 1)) | (uint32_t)e;
    } while (idx == avoid1 || idx == avoid2);
    bare_wipe(r, sizeof(r));
    return idx;
}

static void install_fill(wg_install_t *in, const wg_handshake_t *hs, const wg_endpoint_t *ep) {
    in->local_id  = hs->local_index;
    in->remote_id = hs->remote_index;
    memcpy(in->send_key, hs->send_key, WG_KEY_LEN);
    memcpy(in->recv_key, hs->recv_key, WG_KEY_LEN);
    in->remote = *ep;
}

// a handshake finished: the peer's address (roaming), and no attempt of
// ours waits any more
static void handshake_done(wg_peer_t *p, const wg_endpoint_t *ep) {
    p->ep      = *ep;
    p->has_ep  = 1;
    p->t_hs    = wg_timer_ms();
    p->tm      = (uint16_t)((p->tm & ~(WG_TM_ATTEMPT | WG_TM_GAVE_UP)) | WG_TM_HS);
    p->retries = 0;
    st.sessions++;
}

// the session just installed in entry e (its counters are 0)
static void keypair_set(wg_keypair_t *k, int e, const wg_install_t *in, int state, int initiator) {
    bare_wipe(k, sizeof(*k));
    k->entry     = (uint8_t)e;
    k->state     = (uint8_t)state;
    k->initiator = (uint8_t)initiator;
    k->local_id  = in->local_id;
    k->remote_id = in->remote_id;
    memcpy(k->send_key, in->send_key, WG_KEY_LEN);  // the keepalives'
    k->t_start   = wg_timer_ms();
}

// cur is a new session: the routes send through it, its timers start
static void make_current(wg_peer_t *p, int initiator) {
    p->live = 1;
    p->tm   = (uint16_t)((p->tm & ~(WG_TM_KA | WG_TM_NH | WG_TM_REJECTED | WG_TM_RXREKEY |
                                    WG_TM_INITIATOR | WG_TM_CONFIRM | WG_TM_CONF_DUE)) |
                       (initiator ? WG_TM_INITIATOR : 0));
}

// a pause that did not drain: no table write for this peer for WG_HW_RETRY_MS
static int hw_waiting(const wg_peer_t *p, uint32_t now) {
    return (p->tm & WG_TM_HWFAIL) && now - p->t_hwfail < WG_HW_RETRY_MS;
}

static void hw_failed(wg_peer_t *p, uint32_t now) {
    p->t_hwfail = now;
    p->tm       = (uint16_t)(p->tm | WG_TM_HWFAIL);
}

// we initiated cur: a keepalive confirms it to the responder. Retried
// (WG_TM_CONF_DUE, peer_timers) while no data came on cur: when this one
// does not go out, or when the responder still sends on the old keys
static int confirm_start(wg_peer_t *p, uint32_t now) {
    p->tm     = (uint16_t)(p->tm | WG_TM_CONFIRM | WG_TM_CONF_DUE);
    p->t_conf = now - REKEY_TIMEOUT_MS;  // due at once
    return send_keepalive(p, now);       // it clears WG_TM_CONF_DUE
}

// the old entry: keys zero, local_id 0, back to the pool
static void retire_prev(wg_peer_t *p) {
    entry_free(p->prev.entry, 1);
    memset(&p->prev, 0, sizeof(p->prev));
    st.retired++;
}

// the next entry dropped (an attempt over, a session never confirmed or
// never switched to)
static void drop_next(wg_peer_t *p) {
    entry_free(p->next.entry, 1);
    bare_wipe(&p->next, sizeof(p->next));
}

// wg key (identity_changed): peer p's sessions end now, as Linux's
// wg_noise_expire_current_peer_keypairs. The entries whose keys must leave
// the data plane are returned, for the caller's one wg_hw_clear; the next
// and old entries go back to the pool, cur is cleared in place (its routes
// stay on it: data to the peer is dropped, counted, and starts a handshake
// under the new key). Its handshake slot is wiped and freed; an attempt in
// flight goes on, its retransmit with a new message 1
static uint64_t peer_close(wg_peer_t *p) {
    uint64_t m = keys_of((1ull << p->cur.entry) | (p->next.entry ? 1ull << p->next.entry : 0) |
                         (p->prev.entry ? 1ull << p->prev.entry : 0));
    hs_free(p);
    if (p->next.entry) entry_free(p->next.entry, 0);
    if (p->prev.entry) entry_free(p->prev.entry, 0);
    uint8_t e = p->cur.entry;
    bare_wipe(&p->cur, sizeof(p->cur));
    bare_wipe(&p->next, sizeof(p->next));
    memset(&p->prev, 0, sizeof(p->prev));
    p->cur.entry = e;
    p->live      = 0;
    p->tm        = (uint16_t)(p->tm & ~(WG_TM_KA | WG_TM_NH | WG_TM_RXREKEY | WG_TM_INITIATOR |
                                        WG_TM_CONFIRM | WG_TM_CONF_DUE));
    return m;
}

// the responder's session in the next entry (PENDING, or RESERVED with its
// keys: taken over by our initiation) confirmed by a packet on it (#85):
// data, or a keepalive (#92). It also ends our attempt (the peer uses its
// session); the switch follows at the next poll
static void next_confirmed(wg_peer_t *p) {
    if (p->next.state == WG_KP_RESERVED) {
        hs_free(p);  // a late message 2 finds nothing
        p->tm = (uint16_t)(p->tm & ~WG_TM_ATTEMPT);
    }
    p->next.state = WG_KP_CONFIRMED;
}

// The switch: peer n's routes move to the confirmed next entry, which
// becomes cur; the old cur, if it had keys, becomes prev (a prev still there
// goes first: three sessions are one too many), else goes back to the pool.
// 0, or -1 when the data plane did not drain (the timers retry, until the
// next session's REJECT_AFTER_TIME)
static int switch_next(int n, wg_peer_t *p, uint32_t now) {
    if (hw_waiting(p, now)) return -1;
    // the tags of its entries with keys: next, and cur if live (prev goes first)
    // the routes first: an old entry is retired only once that drained
    uint64_t tags = (1ull << p->next.entry) | (p->live ? 1ull << p->cur.entry : 0);
    if (routes_to(n, p->next.entry, tags) != 0) {
        hw_failed(p, now);
        return -1;
    }
    if (p->prev.entry) retire_prev(p);
    if (p->live) {
        p->prev.entry   = p->cur.entry;
        p->prev.t_start = p->cur.t_start;
        p->prev.snap    = p->cur.snap;
    } else {
        entry_free(p->cur.entry, 0);  // no keys: cleared at reject, or never had any
    }
    bare_wipe(&p->cur, sizeof(p->cur));
    p->cur       = p->next;
    p->cur.state = WG_KP_NONE;
    bare_wipe(&p->next, sizeof(p->next));
    make_current(p, p->cur.initiator);
    st.switches++;
    if (p->cur.initiator) confirm_start(p, now);  // key confirmation for the responder
    return 0;
}

// the responder's peer lookup (wg_consume_initiation_peer): *ctx = its number
static const uint8_t *find_peer(void *ctx, const uint8_t is[WG_KEY_LEN]) {
    int n = peer_find(is);
    if (!n) return NULL;
    *(int *)ctx = n;
    return peer_ss(&peers[n]);
}

// Message 1: answer with message 2 and hand the keys to the data plane. The
// new session goes to the next entry (a free one, or the one our own
// initiation holds): it decrypts at once, so the initiator's first data
// confirms it, but the routes stay on cur until then (#85): we send nothing
// under keys the initiator may not have. No free entry (entry_get): over cur
// (in place: what is in flight under the old keys drops, and we send before
// confirmation). No handshake slot: message 1 to message 2 is this one call,
// on the scratch state s, so a full handshake pool never refuses an answer
static int rx_init(const uint8_t *msg, const wg_endpoint_t *src,
                   uint8_t *out, size_t *out_len, wg_endpoint_t *dst) {
    wg_handshake_t s;            // scratch: a peer's state changes only below
    wg_install_t   in;
    uint8_t        is[WG_KEY_LEN], ts[WG_TAI64N_LEN], e[WG_KEY_LEN];
    int            rc = -1, n = 0, ent, fresh = 0;
    uint32_t       idx;
    wg_peer_t     *p;

    memset(&s, 0, sizeof(s));
    memset(&in, 0, sizeof(in));
    memset(e, 0, sizeof(e));
    // the peer is found after the first X25519, before the second (its
    // cached static-static): an unknown static key costs one
    switch (wg_consume_initiation_peer(&id, &s, msg, find_peer, &n, is, ts)) {
        case 0:
            break;
        case -2:
            return drop(&st.drop_unknown);  // s not written
        default:
            return drop(&st.drop_bad);
    }
    p = &peers[n];
    // replay: TAI64N is big-endian, so a byte compare orders it
    if (memcmp(ts, p->last_ts, WG_TAI64N_LEN) <= 0) {
        drop(&st.drop_replay);
        goto out;
    }
    ent = p->next.entry;
    if (!ent && (ent = entry_get(n)) != 0) fresh = 1;
    if (!ent) ent = p->cur.entry;
    memcpy(s.psk, p->psk, WG_KEY_LEN);
    wg_hw_random(e);
    idx = new_index(ent, ent == p->cur.entry ? p->cur.local_id : p->next.local_id,
                    p->hs ? hs_slot[p->hs - 1].local_index : 0);
    if (wg_create_response(&s, idx, e, out) != 0) {
        drop(&st.drop_bad);
        goto out;
    }
    wg_cookie_add_mac2(peer_cookie(p), out, WG_MSG_RESP_LEN);
    install_fill(&in, &s, src);
    in.tag = p->cur.entry;  // the routes stay on cur until the switch
    if (hw_install(ent, &in) != 0) {  // no answer: the initiator retries
        drop(&st.drop_hw);
        goto out;
    }
    fresh = 0;
    memcpy(p->last_ts, ts, WG_TAI64N_LEN);
    handshake_done(p, src);
    hs_free(p);  // our own initiation, if any: answered by this one
    if (ent == p->cur.entry) {
        keypair_set(&p->cur, ent, &in, WG_KP_NONE, 0);
        make_current(p, 0);
        st.in_place++;
    } else {
        keypair_set(&p->next, ent, &in, WG_KP_PENDING, 0);
    }
    st.rx_init++;
    st.tx_resp++;
    *out_len = WG_MSG_RESP_LEN;
    *dst     = *src;
    rc       = 0;
out:
    if (fresh) entry_free(ent, 0);  // nothing written to it
    wg_handshake_wipe(&s);
    bare_wipe(&in, sizeof(in));
    bare_wipe(e, sizeof(e));
    return rc;
}

// Message 2, the answer to our initiation: it confirms the keys, so the
// routes move to the new entry at once (the old one still decrypts), and a
// keepalive confirms them to the responder
static int rx_resp(const uint8_t *msg, const wg_endpoint_t *src) {
    wg_install_t in;
    uint32_t     r = get32_le(msg + 8);
    int          e = (int)(r & (WG_ENTRIES - 1)), n = owner[e];
    wg_peer_t   *p = &peers[n];

    wg_handshake_t *hs = (n != 0 && p->used && p->hs) ? &hs_slot[p->hs - 1] : NULL;

    if (!hs || hs->state != WG_HS_INITIATED || hs->local_index != r) {
        return drop(&st.drop_unknown);
    }
    if (wg_consume_response(&id, hs, msg) != 0) return drop(&st.drop_bad);  // slot kept

    install_fill(&in, hs, src);
    in.tag = p->cur.entry;  // switch_next moves the routes and the tags
    int rc = hw_install(e, &in);
    if (rc == 0) {
        uint32_t now = wg_timer_ms();
        handshake_done(p, src);
        if (e == p->cur.entry) {  // no next entry: cur had no keys, or the pool was empty
            if (p->live) st.in_place++;
            keypair_set(&p->cur, e, &in, WG_KP_NONE, 1);
            make_current(p, 1);
            confirm_start(p, now);
        } else {
            keypair_set(&p->next, e, &in, WG_KP_CONFIRMED, 1);
            switch_next(n, p, now);  // with the keepalive; else the timers retry
        }
        st.rx_resp++;
    } else {
        drop(&st.drop_hw);  // the handshake is used up: the retransmit timer initiates again
    }
    hs_free(p);
    bare_wipe(&in, sizeof(in));
    return rc;
}

int wg_replay_update(uint64_t *cnt, uint64_t *win, uint64_t c) {
    uint64_t h = *cnt, w = *win;
    if (c >= REJECT_AFTER_MESSAGES) return 0;
    if (c > h) {  // the window shifts up to c (64 or more: cleared), c seen
        *win = (c - h >= 64 ? 0 : w << (c - h)) | 1;
        *cnt = c;
        return 1;
    }
    if (h - c >= 64 || ((w >> (h - c)) & 1)) return 0;  // too old, or seen
    *win = w | (1ull << (h - c));
    return 1;
}

// A keepalive (#92): a transport message with an empty payload, the tag
// alone. The data plane hands it to the CPU when its receiver index names an
// entry (the disassembler's match); it never reaches the core. Its session:
// the entry's (cur, next or prev of its peer), with keys. A replay is
// rejected before any pause: the counter against the entry's window as read
// without one (wg_hw_counters, twice, so a torn read is not trusted); the
// window only moves forward, so a counter already seen or older than it is a
// replay for good. Only a counter that looks new gets the tag check (over
// nothing, under our copy of the session's receive key, nonce 4 zero bytes
// and the counter), and then goes into the window under one pause
// (wg_hw_recv_update), checked again there (the decryptor may have moved
// it), as the decryptor does for data. Like any authenticated packet it
// confirms a session: the responder's next one (switched at the next poll),
// or ours to the responder (cur: no more confirmation keepalives); one on
// the old entry while we wait for that means the responder did not get ours.
// The poll counts it as received (WG_TM_KA_IN: t_recv, the new-handshake
// timer stopped) but not as data: it arms no keepalive of ours. No roaming,
// as for data: the endpoint changes only with a handshake
static int rx_keepalive(const uint8_t *msg, size_t len) {
    if (len != WG_MSG_KEEPALIVE_LEN) return drop(&st.drop_bad);  // before msg + 4 .. 15
    uint8_t    nonce[CHACHA20POLY1305_NONCE_SIZE], pt[1];
    uint64_t   cnt, win, sc, cnt2, win2;
    uint32_t   r = get32_le(msg + 4);
    uint64_t   c = get64_le(msg + 8);
    int        e = (int)(r & (WG_ENTRIES - 1)), n = owner[e];
    wg_peer_t *p = &peers[n];
    if (!n || !p->used || !rk[e].local_id || rk[e].local_id != r) return drop(&st.drop_unknown);
    wg_snap_t *s = e == p->cur.entry    ? &p->cur.snap
                 : e == p->next.entry   ? &p->next.snap
                 : e == p->prev.entry   ? &p->prev.snap : NULL;
    if (!s) return drop(&st.drop_unknown);
    if (c >= REJECT_AFTER_MESSAGES) return drop(&st.drop_replay);
    wg_hw_counters(e, &sc, &cnt, &win);
    wg_hw_counters(e, &sc, &cnt2, &win2);
    if (cnt == cnt2 && win == win2 && !wg_replay_update(&cnt, &win, c)) {
        return drop(&st.drop_replay);  // seen or too old: no pause
    }
    memset(nonce, 0, 4);
    put64_le(nonce + 4, c);
    if (chacha20poly1305_decrypt(pt, rk[e].key, nonce, msg + 16, 0, msg + 16, NULL, 0) != 0) {
        return drop(&st.drop_bad);
    }
    int rc = wg_hw_recv_update(e, c, &cnt, &win);
    hw_stuck = rc < 0;
    if (rc < 0) return drop(&st.drop_hw);
    if (rc == 0) return drop(&st.drop_replay);
    // the window as found is the poll's last view (no data since): this
    // keepalive alone moved it, so the poll must not take that for data
    if ((uint32_t)cnt == s->recv && win == s->win) {
        wg_replay_update(&cnt, &win, c);
        s->recv = (uint32_t)cnt;
        s->win  = win;
    }
    if (e == p->cur.entry) {
        p->tm = (uint16_t)(p->tm & ~(WG_TM_CONFIRM | WG_TM_CONF_DUE));
    } else if (e == p->next.entry) {
        if (p->next.state == WG_KP_PENDING || p->next.state == WG_KP_RESERVED) next_confirmed(p);
    } else if (p->tm & WG_TM_CONFIRM) {
        p->tm = (uint16_t)(p->tm | WG_TM_CONF_DUE);
    }
    p->tm = (uint16_t)(p->tm | WG_TM_KA_IN);
    st.keepalive_rx++;
    return 0;
}

int wg_session_rx(const uint8_t *msg, size_t len, const wg_endpoint_t *src,
                  uint8_t *out, size_t *out_len, wg_endpoint_t *dst) {
    *out_len = 0;
    if (!have_key || len < 4 || (msg[1] | msg[2] | msg[3]) != 0) return drop(&st.drop_bad);
    if (msg[0] == WG_MSG_DATA) return rx_keepalive(msg, len);  // other data: the data plane's
    if (msg[0] == WG_MSG_COOKIE) {
        // a cookie reply to our last message 1/2 to that peer: keep the
        // cookie for the next one (the retransmit), send nothing now
        if (len != WG_MSG_COOKIE_LEN) return drop(&st.drop_bad);
        int n = owner[wg_cookie_reply_receiver(msg) & (WG_ENTRIES - 1)];
        if (n == 0 || !peers[n].used) return drop(&st.drop_unknown);
        if (wg_cookie_consume_reply(peer_cookie(&peers[n]), msg, len) != 0) return drop(&st.drop_bad);
        st.cookie_rx++;
        return 0;
    }
    if (msg[0] != WG_MSG_INIT && msg[0] != WG_MSG_RESP) {
        return drop(&st.drop_bad);
    }
    // mac1 always, and under load mac2 before any DH work (cookie.c, as
    // wg_cookie_validate); a valid mac1 counts towards the load
    if (!wg_cookie_check_mac1(&chk, msg, len)) {
        return drop(&st.drop_bad);  // not message 1/2, or mac1 wrong
    }
    load_count();
    if (wg_under_load() && !wg_cookie_check_mac2(&chk, msg, len, src->ip, src->port)) {
        if (wg_cookie_create_reply(&chk, out, msg, len, src->ip, src->port) != 0) {
            return drop(&st.drop_bad);
        }
        *out_len = WG_MSG_COOKIE_LEN;
        *dst     = *src;
        st.cookie_tx++;
        return 0;
    }
    return msg[0] == WG_MSG_INIT ? rx_init(msg, src, out, out_len, dst) : rx_resp(msg, src);
}

// Message 1 to peer n; retry: a retransmit of the attempt in flight, else a
// new attempt (REKEY_ATTEMPT_TIME from now). The new session's entry, which
// its index names: the next one (a free entry); cur while it has no keys
// and there is no next one, or when no entry is free (entry_get: in place).
// A responder session waiting for confirmation is kept for REKEY_TIMEOUT
// (its initiator confirms at once); after that our initiation takes its
// entry (RESERVED), but its keys stay until message 2: data on it still
// confirms it (peer_timers), and it is never cleared for our attempt
static int initiate(int n, uint8_t msg[WG_MSG_INIT_LEN], wg_endpoint_t *dst, int retry) {
    uint8_t e[WG_KEY_LEN], ts[WG_TAI64N_LEN];

    if (!have_key || n < 1 || n >= WG_PEERS || !peers[n].used || !peers[n].has_ep) return -1;
    wg_peer_t *p   = &peers[n];
    uint32_t   now = wg_timer_ms();
    if (p->next.state == WG_KP_CONFIRMED ||
        (p->next.state == WG_KP_PENDING && now - p->next.t_start < REKEY_TIMEOUT_MS)) {
        return -1;
    }
    // its handshake slot; all busy: the attempt goes on without message 1,
    // and its retransmit timer tries again (1)
    wg_handshake_t *hs = hs_alloc(n);
    if (!hs) st.hs_busy++;
    if (hs) {
        if (p->next.state == WG_KP_PENDING) p->next.state = WG_KP_RESERVED;
        int ent = (p->live || p->next.entry) ? p->next.entry : p->cur.entry;
        if (!ent && (ent = entry_get(n)) != 0) {
            p->next.entry = (uint8_t)ent;
            p->next.state = WG_KP_RESERVED;
        }
        if (!ent) ent = p->cur.entry;
        bare_wipe(hs, sizeof(*hs));
        memcpy(hs->remote_static, p->pub, WG_KEY_LEN);
        memcpy(hs->psk, p->psk, WG_KEY_LEN);
        uint32_t idx = new_index(ent, ent == p->cur.entry ? p->cur.local_id : p->next.local_id, 0);
        wg_hw_random(e);
        wg_now_tai64n(ts);
        int rc = wg_create_initiation_ss(&id, hs, idx, e, ts, peer_ss(p), msg);  // cached DH(s_i, S_r)
        bare_wipe(e, sizeof(e));
        if (rc != 0) {
            hs_free(p);
            return -1;  // a reserved next entry goes back at the next poll (no attempt)
        }
        wg_cookie_add_mac2(peer_cookie(p), msg, WG_MSG_INIT_LEN);  // a cookie under 115 s old
        *dst = p->ep;
        st.tx_init++;
        p->t_any = now;  // a packet sent: no keepalive needed
        p->tm    = (uint16_t)(p->tm & ~WG_TM_KA);
    }
    // the retransmit timer: REKEY_TIMEOUT + a new jitter from now
    wg_hw_random(e);
    p->jitter = (uint16_t)(get32_le(e) % REKEY_JITTER_MS);
    bare_wipe(e, sizeof(e));
    p->t_init = now;
    p->tm     = (uint16_t)(p->tm | WG_TM_INIT | WG_TM_ATTEMPT);
    if (!retry) {
        p->t_attempt = now;
        p->retries   = 0;
        p->tm        = (uint16_t)(p->tm & ~WG_TM_GAVE_UP);
    }
    return hs ? 0 : 1;
}

int wg_session_initiate(int n, uint8_t msg[WG_MSG_INIT_LEN], wg_endpoint_t *dst) {
    return initiate(n, msg, dst, 0) == 0 ? 0 : -1;
}

// ---- timers (#80, wg_session.h) -------------------------------------------------

int wg_peer_set_keepalive(int n, uint16_t seconds) {
    if (n < 1 || n >= WG_PEERS || !peers[n].used) return -1;
    peers[n].keepalive = seconds;
    return 0;
}

// a handshake the timers want: a new attempt, unless one is in flight or
// the last initiation is under REKEY_TIMEOUT old (the protocol's rate
// limit). 1: message 1 sent; 0: a handshake is under way without one (an
// attempt in flight, or one started with no handshake slot free); -1:
// refused (the rate limit, an unconfirmed responder session under
// REKEY_TIMEOUT old): the caller keeps its event for a later poll
static int want_handshake(int n, wg_peer_t *p, uint32_t now, int rekey) {
    uint8_t       msg[WG_MSG_INIT_LEN];
    wg_endpoint_t dst;
    if (p->tm & WG_TM_ATTEMPT) return 0;
    if ((p->tm & WG_TM_INIT) && now - p->t_init < REKEY_TIMEOUT_MS) return -1;
    int rc = initiate(n, msg, &dst, 0);
    if (rc != 0) return rc > 0 ? 0 : -1;
    wg_hw_send(&dst, msg, sizeof(msg));
    if (rekey) st.rekeys++;
    return 1;
}

// the retransmit of the attempt in flight, or the end of it
static int retransmit(int n, wg_peer_t *p, uint32_t now) {
    uint8_t       msg[WG_MSG_INIT_LEN];
    wg_endpoint_t dst;
    if (!(p->tm & WG_TM_ATTEMPT)) return 0;
    if (now - p->t_attempt >= REKEY_ATTEMPT_TIME_MS) {
        hs_free(p);  // a late answer finds nothing
        p->tm = (uint16_t)((p->tm & ~WG_TM_ATTEMPT) | WG_TM_GAVE_UP);
        st.gave_up++;
        return 0;
    }
    if (now - p->t_init < REKEY_TIMEOUT_MS + p->jitter) return 0;
    if (initiate(n, msg, &dst, 1) != 0) return 0;  // with mac2 after a cookie reply
    wg_hw_send(&dst, msg, sizeof(msg));
    if (p->retries < 0xFF) p->retries++;
    st.retransmits++;
    return 1;
}

// After a packet sent on the current keys, data or keepalive (Linux:
// keep_key_fresh, called for both): a rekey is due when the session has
// sent REKEY_AFTER_MESSAGES (sc: its send counter now), or we initiated it
// and it is REKEY_AFTER_TIME old. A session that only sends keepalives
// (persistent keepalive, no data) is rekeyed so too
static int rekey_due(const wg_peer_t *p, uint64_t sc, uint32_t now) {
    return sc >= REKEY_AFTER_MESSAGES ||
           ((p->tm & WG_TM_INITIATOR) && now - p->cur.t_start >= REKEY_AFTER_TIME_MS);
}

// A keepalive: a transport data message with an empty payload, built here,
// since the data plane only encrypts what it forwards. Its counter comes
// from the current entry (wg_hw_take_send_cnt: the encryptor never reuses
// it), the key is our copy of the session's send key, the nonce 4 zero
// bytes and the counter, no AAD: the tag over nothing. Then the rekey
// check, as after data (rekey_due); its message 1 counts in the result
static int send_keepalive(wg_peer_t *p, uint32_t now) {
    uint8_t  msg[WG_MSG_KEEPALIVE_LEN], nonce[CHACHA20POLY1305_NONCE_SIZE];
    uint64_t c;
    if (hw_waiting(p, now)) return 0;
    if (hw_note(wg_hw_take_send_cnt(p->cur.entry, &c)) != 0) {
        hw_failed(p, now);
        return 0;
    }
    memset(msg, 0, 16);
    msg[0] = WG_MSG_DATA;
    for (int i = 0; i < 4; i++) msg[4 + i] = (uint8_t)(p->cur.remote_id >> (8 * i));
    put64_le(msg + 8, c);
    memset(nonce, 0, 4);
    put64_le(nonce + 4, c);
    chacha20poly1305_encrypt(msg + 16, msg + 16, p->cur.send_key, nonce, NULL, 0, NULL, 0);
    wg_hw_send(&p->ep, msg, sizeof(msg));
    p->cur.snap.send = (uint32_t)(c + 1);  // ours: not data sent
    p->t_any         = now;
    p->t_conf        = now;  // also a key confirmation (WG_TM_CONFIRM)
    p->tm            = (uint16_t)(p->tm & ~(WG_TM_KA | WG_TM_CONF_DUE));
    st.keepalive_tx++;
    return 1 + (rekey_due(p, c + 1, now) && want_handshake((int)(p - peers), p, now, 1) > 0);
}

// REJECT_AFTER_*: the keys leave the data plane: cur cleared in place
// (valid clear, keys zero, local_id 0, so no receiver index matches), with
// the DPE paused, never refused (wg_hw_clear). The routes stay on it: what
// they send is dropped and counted, which starts a handshake. Our copy of
// the send key goes too
static void reject(wg_peer_t *p) {
    hw_clear(0, keys_of(1ull << p->cur.entry));
    uint8_t e = p->cur.entry;
    bare_wipe(&p->cur, sizeof(p->cur));
    p->cur.entry = e;
    p->live      = 0;
    p->tm        = (uint16_t)((p->tm & ~(WG_TM_KA | WG_TM_NH | WG_TM_CONFIRM | WG_TM_CONF_DUE)) |
                              WG_TM_REJECTED);
    st.rejected++;
}

// entry e's counters against its snapshot (then updated): EV_SENT when
// send_cnt moved, EV_RECV when recv_cnt or recv_win did
#define EV_SENT 1
#define EV_RECV 2
static int poll_entry(int e, wg_snap_t *s, uint64_t *sc, uint64_t *rc) {
    uint64_t rw;
    wg_hw_counters(e, sc, rc, &rw);
    int ev = ((uint32_t)*sc != s->send ? EV_SENT : 0) |
             ((uint32_t)*rc != s->recv || rw != s->win ? EV_RECV : 0);
    s->send = (uint32_t)*sc;
    s->recv = (uint32_t)*rc;
    s->win  = rw;
    return ev;
}

// one peer's poll: its old and next entries (the session pool, #85), then
// the events from its current entry's counters and its timers
static int peer_timers(int n, wg_peer_t *p, uint32_t now) {
    uint64_t sc, rc;
    int      ev, sent, recv = 0, tx = 0;
    // a keepalive since the last poll (#92, rx_keepalive): received, not data
    int      ka_in = (p->tm & WG_TM_KA_IN) != 0;
    p->tm = (uint16_t)(p->tm & ~WG_TM_KA_IN);
    // the old session: what is still in flight to it decrypts, as Linux's
    // previous keypair, until the next switch or its REJECT_AFTER_TIME (or a
    // new session that finds the pool empty: entry_get). Data on it while
    // we wait for key confirmation: the responder did not get our keepalive
    if (p->prev.entry) {
        if (poll_entry(p->prev.entry, &p->prev.snap, &sc, &rc) & EV_RECV) {
            recv = 1;
            if (p->tm & WG_TM_CONFIRM) p->tm = (uint16_t)(p->tm | WG_TM_CONF_DUE);
        }
        if (now - p->prev.t_start >= REJECT_AFTER_TIME_MS) retire_prev(p);
    }
    // a next session with keys, the responder's (PENDING, or RESERVED with
    // a local_id: taken over by our initiation, its keys still there):
    // confirmed by the first data on it (#85), which also ends our attempt
    // (the peer uses its session). Any next session with keys goes at its
    // REJECT_AFTER_TIME: never confirmed, or confirmed but never switched to
    // (the switch's pause did not drain). An entry reserved for an
    // initiation goes when the attempt is over; one with keys goes back to
    // PENDING instead
    if (p->next.state == WG_KP_PENDING || (p->next.state == WG_KP_RESERVED && p->next.local_id)) {
        if (poll_entry(p->next.entry, &p->next.snap, &sc, &rc) & EV_RECV) {
            recv = 1;
            next_confirmed(p);
        }
    }
    if (p->next.local_id && now - p->next.t_start >= REJECT_AFTER_TIME_MS) {
        if (p->next.state == WG_KP_RESERVED) hs_free(p);  // our attempt's index names it
        drop_next(p);
    }
    if (p->next.state == WG_KP_CONFIRMED) {
        switch_next(n, p, now);
    } else if (p->next.state == WG_KP_RESERVED && !(p->tm & WG_TM_ATTEMPT)) {
        if (p->next.local_id) {
            p->next.state = WG_KP_PENDING;  // the peer's session: kept, never cleared for ours
        } else {
            drop_next(p);
        }
    }

    ev   = poll_entry(p->cur.entry, &p->cur.snap, &sc, &rc);
    sent = ev & EV_SENT;
    recv |= (ev & EV_RECV) != 0;
    if (ev & EV_RECV) {  // the responder sends on cur: it has confirmed
        p->tm = (uint16_t)(p->tm & ~(WG_TM_CONFIRM | WG_TM_CONF_DUE));
    }
    if (sent) {  // data out: no keepalive (nor confirmation) due; a handshake if nothing comes back
        p->t_sent = now;
        p->t_any  = now;
        p->t_conf = now;
        if (!(p->tm & WG_TM_NH)) p->t_nh = now;
        p->tm = (uint16_t)((p->tm | WG_TM_SENT | WG_TM_NH) & ~(WG_TM_KA | WG_TM_CONF_DUE));
    }
    if (recv || ka_in) {  // data in: a keepalive unless we send (both in one poll: we did)
        p->t_recv = now;
        p->t_any  = now;
        if (recv && !sent && !(p->tm & WG_TM_KA)) {
            p->t_ka = now;
            p->tm   = (uint16_t)(p->tm | WG_TM_KA);
        }
        p->tm = (uint16_t)((p->tm | WG_TM_RECV) & ~WG_TM_NH);
    }
    tx += retransmit(n, p, now);

    int pk = p->keepalive && now - p->t_any >= (uint32_t)p->keepalive * 1000u;
    if (!p->live) {
        // no keys: data to it (dropped, but counted in send_cnt), or the
        // persistent keepalive, wants a handshake
        if (sent || pk) tx += want_handshake(n, p, now, 0) > 0;
        return tx;
    }
    uint32_t age = now - p->cur.t_start;
    if (age >= REJECT_AFTER_TIME_MS || sc >= REJECT_AFTER_MESSAGES || rc >= REJECT_AFTER_MESSAGES) {
        reject(p);
        return tx;
    }
    if (sent && rekey_due(p, sc, now)) {
        tx += want_handshake(n, p, now, 1) > 0;
    }
    // the one-shot events end only when a handshake is under way; refused
    // (the rate limit, an unconfirmed responder session), they stay for a
    // later poll: the receive rekey for the next data in, the new-handshake
    // timer for the next poll
    if ((recv || ka_in) && (p->tm & WG_TM_INITIATOR) && !(p->tm & WG_TM_RXREKEY) &&
        age >= REJECT_AFTER_TIME_MS - KEEPALIVE_TIMEOUT_MS - REKEY_TIMEOUT_MS) {
        int hs = want_handshake(n, p, now, 1);
        if (hs >= 0) p->tm = (uint16_t)(p->tm | WG_TM_RXREKEY);
        tx += hs > 0;
    }
    if ((p->tm & WG_TM_NH) && now - p->t_nh >= KEEPALIVE_TIMEOUT_MS + REKEY_TIMEOUT_MS) {
        int hs = want_handshake(n, p, now, 1);  // sent, nothing back: a new handshake
        if (hs >= 0) p->tm = (uint16_t)(p->tm & ~WG_TM_NH);
        tx += hs > 0;
    }
    // the key confirmation again (confirm_start), at most every REKEY_TIMEOUT;
    // else the keepalive timer, the persistent keepalive
    int ka = (p->tm & WG_TM_CONF_DUE) && now - p->t_conf >= REKEY_TIMEOUT_MS &&
             send_keepalive(p, now);
    if (!ka && (((p->tm & WG_TM_KA) && now - p->t_ka >= KEEPALIVE_TIMEOUT_MS) || pk)) {
        ka = send_keepalive(p, now);
    }
    tx += ka;
    return tx;
}

int wg_session_timers(void) {
    uint32_t now = wg_timer_ms();
    if (tm_started && now - tm_last < WG_TIMER_POLL_MS) return 0;
    tm_started = 1;
    tm_last    = now;
    if (!have_key) return 0;
    for (int n = 1; n < WG_PEERS; n++) {
        if (peers[n].used) peer_timers(n, &peers[n], now);
    }
    return 1;
}

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
