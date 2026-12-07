// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// The configuration in the SPI flash (config.h, #4).
//
// Two copies, A and B, 8 KiB each. A copy: the header (32 bytes), then the
// payload, items one after the other. Every field is written out
// explicitly, little-endian, never a struct's memory: a new compiler or a
// new field in a struct does not change the format.
//
// Boot: both headers read; the one with the higher sequence number is
// tried first, taken only when its payload checks out (CRC, every item),
// else the other. The payload is streamed from the flash in 64-byte
// chunks, twice: checked whole first, applied only then, so a bad copy
// changes nothing (there is no room for a 7 KB buffer in DMEM).
//
// Save: never both copies at risk. The copy written is the one that does
// not load now; its two sectors erased, the payload's pages programmed from
// the second on, each read back, and the first page (the header, the first
// 224 payload bytes) last: until that lands, the copy has no valid header
// and the other one loads. The payload is generated from the running state
// three times (its CRC and length, the pages after the first, the first),
// so no buffer holds it; they must agree, or the save fails.
//==========================================================================

#include "config.h"
#include "flash.h"
#include "rtc.h"
#include "wg_session.h"
#include "string_bare.h"

#ifndef __cplusplus
#define static_assert _Static_assert  // C11; the firmware builds this as C++
#endif

#define PAGE      256u   // FLASH_PAGE
#define CHUNK     64u    // flash reads of the payload
#define BUSY_MS   2000u  // a flash still at an erase or program: waited for this long
#define ITEM_MAX  CFG_L_PEER

// the largest payload: the key pair, the network, 63 peers, 64 routes
#define CFG_PAYLOAD_MAX \
    ((4u + CFG_L_IDENTITY) + (4u + CFG_L_NETWORK) + 63u * (4u + CFG_L_PEER) + 64u * (4u + CFG_L_ROUTE))
static_assert(CFG_PAYLOAD_MAX <= CFG_MAX_PAYLOAD, "the largest configuration fits a copy");
static_assert(CFG_FLASH_B + CFG_COPY_BYTES <= RTC_FLASH_A, "the copies below the clock's sectors");
static_assert(CFG_FLASH_A + CFG_COPY_BYTES == CFG_FLASH_B, "copy B right after A");
static_assert(CFG_COPY_BYTES % FLASH_SECTOR == 0 && CFG_FLASH_A % FLASH_SECTOR == 0, "whole sectors");
static_assert(PAGE == FLASH_PAGE && CFG_HDR_LEN < PAGE, "the header in the first page");

static cfg_state_t st;

static const uint32_t copy_base[2] = {CFG_FLASH_A, CFG_FLASH_B};

// ---- CRC-32 -------------------------------------------------------------------
// reflected 0xEDB88320, a byte a step: a 256-word table (1 KiB of IMEM). The
// boot checks a copy whole before it applies it, so it reads (and CRCs)
// each byte twice; a nibble table (16 words) took twice the cycles a byte
static const uint32_t crc_tab[256] = {
    0x00000000u, 0x77073096u, 0xEE0E612Cu, 0x990951BAu, 0x076DC419u, 0x706AF48Fu,
    0xE963A535u, 0x9E6495A3u, 0x0EDB8832u, 0x79DCB8A4u, 0xE0D5E91Eu, 0x97D2D988u,
    0x09B64C2Bu, 0x7EB17CBDu, 0xE7B82D07u, 0x90BF1D91u, 0x1DB71064u, 0x6AB020F2u,
    0xF3B97148u, 0x84BE41DEu, 0x1ADAD47Du, 0x6DDDE4EBu, 0xF4D4B551u, 0x83D385C7u,
    0x136C9856u, 0x646BA8C0u, 0xFD62F97Au, 0x8A65C9ECu, 0x14015C4Fu, 0x63066CD9u,
    0xFA0F3D63u, 0x8D080DF5u, 0x3B6E20C8u, 0x4C69105Eu, 0xD56041E4u, 0xA2677172u,
    0x3C03E4D1u, 0x4B04D447u, 0xD20D85FDu, 0xA50AB56Bu, 0x35B5A8FAu, 0x42B2986Cu,
    0xDBBBC9D6u, 0xACBCF940u, 0x32D86CE3u, 0x45DF5C75u, 0xDCD60DCFu, 0xABD13D59u,
    0x26D930ACu, 0x51DE003Au, 0xC8D75180u, 0xBFD06116u, 0x21B4F4B5u, 0x56B3C423u,
    0xCFBA9599u, 0xB8BDA50Fu, 0x2802B89Eu, 0x5F058808u, 0xC60CD9B2u, 0xB10BE924u,
    0x2F6F7C87u, 0x58684C11u, 0xC1611DABu, 0xB6662D3Du, 0x76DC4190u, 0x01DB7106u,
    0x98D220BCu, 0xEFD5102Au, 0x71B18589u, 0x06B6B51Fu, 0x9FBFE4A5u, 0xE8B8D433u,
    0x7807C9A2u, 0x0F00F934u, 0x9609A88Eu, 0xE10E9818u, 0x7F6A0DBBu, 0x086D3D2Du,
    0x91646C97u, 0xE6635C01u, 0x6B6B51F4u, 0x1C6C6162u, 0x856530D8u, 0xF262004Eu,
    0x6C0695EDu, 0x1B01A57Bu, 0x8208F4C1u, 0xF50FC457u, 0x65B0D9C6u, 0x12B7E950u,
    0x8BBEB8EAu, 0xFCB9887Cu, 0x62DD1DDFu, 0x15DA2D49u, 0x8CD37CF3u, 0xFBD44C65u,
    0x4DB26158u, 0x3AB551CEu, 0xA3BC0074u, 0xD4BB30E2u, 0x4ADFA541u, 0x3DD895D7u,
    0xA4D1C46Du, 0xD3D6F4FBu, 0x4369E96Au, 0x346ED9FCu, 0xAD678846u, 0xDA60B8D0u,
    0x44042D73u, 0x33031DE5u, 0xAA0A4C5Fu, 0xDD0D7CC9u, 0x5005713Cu, 0x270241AAu,
    0xBE0B1010u, 0xC90C2086u, 0x5768B525u, 0x206F85B3u, 0xB966D409u, 0xCE61E49Fu,
    0x5EDEF90Eu, 0x29D9C998u, 0xB0D09822u, 0xC7D7A8B4u, 0x59B33D17u, 0x2EB40D81u,
    0xB7BD5C3Bu, 0xC0BA6CADu, 0xEDB88320u, 0x9ABFB3B6u, 0x03B6E20Cu, 0x74B1D29Au,
    0xEAD54739u, 0x9DD277AFu, 0x04DB2615u, 0x73DC1683u, 0xE3630B12u, 0x94643B84u,
    0x0D6D6A3Eu, 0x7A6A5AA8u, 0xE40ECF0Bu, 0x9309FF9Du, 0x0A00AE27u, 0x7D079EB1u,
    0xF00F9344u, 0x8708A3D2u, 0x1E01F268u, 0x6906C2FEu, 0xF762575Du, 0x806567CBu,
    0x196C3671u, 0x6E6B06E7u, 0xFED41B76u, 0x89D32BE0u, 0x10DA7A5Au, 0x67DD4ACCu,
    0xF9B9DF6Fu, 0x8EBEEFF9u, 0x17B7BE43u, 0x60B08ED5u, 0xD6D6A3E8u, 0xA1D1937Eu,
    0x38D8C2C4u, 0x4FDFF252u, 0xD1BB67F1u, 0xA6BC5767u, 0x3FB506DDu, 0x48B2364Bu,
    0xD80D2BDAu, 0xAF0A1B4Cu, 0x36034AF6u, 0x41047A60u, 0xDF60EFC3u, 0xA867DF55u,
    0x316E8EEFu, 0x4669BE79u, 0xCB61B38Cu, 0xBC66831Au, 0x256FD2A0u, 0x5268E236u,
    0xCC0C7795u, 0xBB0B4703u, 0x220216B9u, 0x5505262Fu, 0xC5BA3BBEu, 0xB2BD0B28u,
    0x2BB45A92u, 0x5CB36A04u, 0xC2D7FFA7u, 0xB5D0CF31u, 0x2CD99E8Bu, 0x5BDEAE1Du,
    0x9B64C2B0u, 0xEC63F226u, 0x756AA39Cu, 0x026D930Au, 0x9C0906A9u, 0xEB0E363Fu,
    0x72076785u, 0x05005713u, 0x95BF4A82u, 0xE2B87A14u, 0x7BB12BAEu, 0x0CB61B38u,
    0x92D28E9Bu, 0xE5D5BE0Du, 0x7CDCEFB7u, 0x0BDBDF21u, 0x86D3D2D4u, 0xF1D4E242u,
    0x68DDB3F8u, 0x1FDA836Eu, 0x81BE16CDu, 0xF6B9265Bu, 0x6FB077E1u, 0x18B74777u,
    0x88085AE6u, 0xFF0F6A70u, 0x66063BCAu, 0x11010B5Cu, 0x8F659EFFu, 0xF862AE69u,
    0x616BFFD3u, 0x166CCF45u, 0xA00AE278u, 0xD70DD2EEu, 0x4E048354u, 0x3903B3C2u,
    0xA7672661u, 0xD06016F7u, 0x4969474Du, 0x3E6E77DBu, 0xAED16A4Au, 0xD9D65ADCu,
    0x40DF0B66u, 0x37D83BF0u, 0xA9BCAE53u, 0xDEBB9EC5u, 0x47B2CF7Fu, 0x30B5FFE9u,
    0xBDBDF21Cu, 0xCABAC28Au, 0x53B39330u, 0x24B4A3A6u, 0xBAD03605u, 0xCDD70693u,
    0x54DE5729u, 0x23D967BFu, 0xB3667A2Eu, 0xC4614AB8u, 0x5D681B02u, 0x2A6F2B94u,
    0xB40BBE37u, 0xC30C8EA1u, 0x5A05DF1Bu, 0x2D02EF8Du};

uint32_t cfg_crc32(uint32_t crc, const uint8_t *p, uint32_t n) {
    crc = ~crc;
    while (n--) crc = (crc >> 8) ^ crc_tab[(crc ^ *p++) & 0xFFu];
    return ~crc;
}

// ---- little-endian fields -----------------------------------------------------
static uint32_t get16(const uint8_t *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8); }
static uint32_t get32(const uint8_t *p) { return get16(p) | (get16(p + 2) << 16); }
static void     put16(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}
static void put32(uint8_t *p, uint32_t v) {
    put16(p, v);
    put16(p + 2, v >> 16);
}

// ---- the header -----------------------------------------------------------------
typedef struct {
    uint32_t seq, len, pcrc, flags;
    uint16_t major, minor;
    int      state;  // CFG_COPY_EMPTY, _BADHDR, _NEWER; _VALID: the header only
    int      hok;    // a valid header (any major, whatever the payload): its seq counts
} hdr_t;

static void hdr_read(int k, hdr_t *h) {
    uint8_t b[CFG_HDR_LEN];
    int     erased = 1;
    flash_read(copy_base[k], b, CFG_HDR_LEN);
    for (uint32_t i = 0; i < CFG_HDR_LEN; i++) erased &= b[i] == 0xFF;
    h->seq   = get32(b + 8);
    h->len   = get32(b + 12);
    h->pcrc  = get32(b + 16);
    h->flags = get32(b + 20);
    h->major = (uint16_t)get16(b + 4);
    h->minor = (uint16_t)get16(b + 6);
    if (erased) {
        h->state = CFG_COPY_EMPTY;
    } else if (get32(b) != CFG_MAGIC || get32(b + 28) != cfg_crc32(0, b, 28) ||
               h->len > CFG_MAX_PAYLOAD) {
        h->state = CFG_COPY_BADHDR;
    } else {
        h->state = h->major == CFG_MAJOR ? CFG_COPY_VALID : CFG_COPY_NEWER;
    }
    h->hok = h->state == CFG_COPY_VALID || h->state == CFG_COPY_NEWER;
}

// ---- reading the payload ----------------------------------------------------------
typedef struct {
    uint32_t addr, left;  // the next flash address, the payload bytes not read yet
    uint32_t crc;
    uint32_t bpos, blen;
    uint8_t  buf[CHUNK];
} rd_t;

// n bytes of the payload into dst (NULL: skipped), the CRC over them
static void rd_get(rd_t *r, uint8_t *dst, uint32_t n) {
    while (n) {
        if (r->bpos == r->blen) {
            r->blen = r->left < CHUNK ? r->left : CHUNK;
            flash_read(r->addr, r->buf, r->blen);
            r->crc = cfg_crc32(r->crc, r->buf, r->blen);
            r->addr += r->blen;
            r->left -= r->blen;
            r->bpos = 0;
        }
        uint32_t k = r->blen - r->bpos < n ? r->blen - r->bpos : n;
        if (dst) {
            memcpy(dst, r->buf + r->bpos, k);
            dst += k;
        }
        r->bpos += k;
        n -= k;
    }
}

static int item_len(uint32_t tag) {
    switch (tag) {
        case CFG_T_IDENTITY: return CFG_L_IDENTITY;
        case CFG_T_NETWORK: return CFG_L_NETWORK;
        case CFG_T_PEER: return CFG_L_PEER;
        case CFG_T_ROUTE: return CFG_L_ROUTE;
        default: return -1;  // a newer minor's: skipped
    }
}

static void net_decode(const uint8_t *v, net_config_t *net) {
    memset(net, 0, sizeof(*net));
    for (int k = 0; k < NET_PORTS; k++) {
        memcpy(net->ifc[k].ip, v + 8 * k, 4);
        memcpy(net->ifc[k].sub_mask, v + 8 * k + 4, 4);
    }
    memcpy(net->mac, v + 32, 6);
    net->wg_ifc  = v[38];
    net->wg_port = (uint16_t)get16(v + 39);
}

static uint32_t ip4(const uint8_t *p) {  // address order: the first byte in bits 31:24
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static void route_decode(const uint8_t *v, cfg_route_t *rt) {
    rt->ip      = ip4(v + 1);
    rt->mask    = ip4(v + 5);
    rt->gw      = ip4(v + 9);
    rt->dst     = v[13];
    rt->encrypt = v[14];
    rt->peer    = v[15];
    rt->valid   = v[16];
}

// Copy k's payload (header h, valid), item by item. v NULL: only checked:
// the CRC, every known item's length and fields in range, a peer number or
// route entry once, the identity and the network once, an encrypt route to
// a peer of the copy (the peers come first) or to peer 0 (a drop route),
// the flags. 0, or -1 (the copy
// is not taken). v: the same checks, and each item to v (call it only on a
// copy checked before: an error found late would come after some items)
static int parse(int k, const hdr_t *h, const cfg_visit_t *v) {
    rd_t     r;
    uint8_t  it[4], val[ITEM_MAX];
    uint64_t peers = 0, routes = 0;
    int      ids = 0, nets = 0, bad = 0;
    memset(&r, 0, sizeof(r));
    r.addr = copy_base[k] + CFG_HDR_LEN;
    r.left = h->len;
    uint32_t left = h->len;
    while (left && !bad) {
        if (left < 4) {
            bad = 1;
            break;
        }
        rd_get(&r, it, 4);
        uint32_t tag = it[0], len = get16(it + 2);
        left -= 4;
        if (len > left || it[1] != 0) {
            bad = 1;
            break;
        }
        left -= len;
        int want = item_len(tag);
        if (want < 0) {  // a newer minor's item
            rd_get(&r, NULL, len);
            continue;
        }
        if ((uint32_t)want != len) {
            bad = 1;
            break;
        }
        rd_get(&r, val, len);
        if (tag == CFG_T_IDENTITY) {
            bad = ids++ != 0;
            if (!bad && v && v->identity) v->identity(v->ctx, val, val + 32);
        } else if (tag == CFG_T_NETWORK) {
            bad = nets++ != 0;
            if (!bad && v && v->network) {
                net_config_t net;
                net_decode(val, &net);
                v->network(v->ctx, &net);
            }
        } else if (tag == CFG_T_PEER) {
            uint32_t n = val[0];
            bad = n < 1 || n > 63 || ((peers >> n) & 1) ||
                  ((val[1] & CFG_PF_EP) && (val[80] < 1 || val[80] > 4));
            peers |= 1ull << (n & 63);
            if (!bad && v && v->peer) {
                v->peer(v->ctx, (int)n, val[1], (uint16_t)get16(val + 2), val + 4, val + 36,
                        val + 68, val + 74, (uint16_t)get16(val + 78), val[80]);
            }
        } else {  // CFG_T_ROUTE
            cfg_route_t rt;
            route_decode(val, &rt);
            uint32_t e = val[0];
            bad = e > 63 || ((routes >> e) & 1) || rt.dst > 7 || rt.encrypt > 1 || rt.valid > 1 ||
                  rt.peer > 63 || (rt.encrypt && rt.peer && !((peers >> rt.peer) & 1));
            routes |= 1ull << (e & 63);
            if (!bad && v && v->route) v->route(v->ctx, (int)e, &rt);
        }
    }
    // every byte read (whole chunks: the CRC covers the payload)
    bad = bad || r.left != 0 || r.crc != h->pcrc || ((h->flags & CFG_F_KEY) != 0) != (ids != 0);
    bare_wipe(&r, sizeof(r));
    bare_wipe(val, sizeof(val));
    return bad ? -1 : 0;
}

// copy k: its header in h, and its state (the payload checked if the
// header is ours)
static int copy_check(int k, hdr_t *h) {
    hdr_read(k, h);
    if (h->state == CFG_COPY_VALID && parse(k, h, NULL) != 0) h->state = CFG_COPY_BADPAY;
    return h->state;
}

// the check pass's visitor: the identity's public key (boot_peer compares
// the peers with it, whatever the items' order)
static void take_pub(void *ctx, const uint8_t priv[32], const uint8_t pub[32]) {
    (void)priv;
    memcpy(ctx, pub, 32);
}

// newer: a's seq is after b's (it wraps)
static int newer(uint32_t a, uint32_t b) { return (int32_t)(a - b) > 0; }

// Which copy loads: 0, 1; -1 none; -2 the newest header is a newer major's
// (its configuration is not ours to read; an older copy of ours would be
// stale, so nothing loads). Lazy: a payload is checked only when it may
// load (both headers read first, the newest tried first). pub: the
// identity's public key out (stays as it was without one), or NULL
static int pick(hdr_t h[2], uint8_t *pub) {
    const cfg_visit_t v = {pub, take_pub, NULL, NULL, NULL};
    hdr_read(0, &h[0]);
    hdr_read(1, &h[1]);
    int a = h[0].hok, b = h[1].hok;
    if (!a && !b) return -1;
    int first = (!a || (b && newer(h[1].seq, h[0].seq))) ? 1 : 0;
    if (h[first].state == CFG_COPY_NEWER) return -2;
    for (int i = 0; i < 2; i++) {
        int k = i ? 1 - first : first;
        if (h[k].state != CFG_COPY_VALID) continue;
        if (pub) memset(pub, 0xFF, 32);  // none (yet) from this copy
        if (parse(k, &h[k], pub ? &v : NULL) == 0) return k;
        h[k].state = CFG_COPY_BADPAY;
    }
    return -1;
}

void cfg_copies(cfg_copy_t c[2]) {
    for (int k = 0; k < 2; k++) {
        hdr_t h;
        c[k].state = copy_check(k, &h);
        c[k].seq   = h.seq;
        c[k].len   = h.len;
        c[k].major = h.major;
        c[k].minor = h.minor;
    }
}

int cfg_read(int k, const cfg_visit_t *v) {
    hdr_t h;
    if (k < 0 || k > 1) return CFG_COPY_EMPTY;
    if (copy_check(k, &h) != CFG_COPY_VALID) return h.state;
    if (parse(k, &h, v) != 0) return CFG_COPY_BADPAY;  // changed between the reads
    return CFG_COPY_VALID;
}

// ---- boot ---------------------------------------------------------------------------

// the flash idle, BUSY_MS at most (an erase or program from before a warm
// reboot, or one of ours that timed out): 1, else 0
static int wait_idle(void) {
    uint64_t t0 = rtc_mono_ms();
    while (flash_busy()) {
        if (rtc_mono_ms() - t0 >= BUSY_MS) return 0;
    }
    return 1;
}

// a network as saved, checked as config network checks it (net_ifc_check),
// with a unicast MAC that is not zero and WireGuard on a port
static int net_valid(const net_config_t *n) {
    for (int k = 0; k < NET_PORTS; k++) {
        if (net_ifc_check(net_ip_word(n->ifc[k].ip), net_ip_word(n->ifc[k].sub_mask)) != 0) return 0;
    }
    int mac = 0;
    for (int i = 0; i < 6; i++) mac |= n->mac[i];
    return mac != 0 && !(n->mac[0] & 1) && n->wg_ifc >= DPE_ADDR_ETH_1 && n->wg_ifc <= DPE_ADDR_ETH_4 &&
           n->wg_port != 0;
}

// the boot's apply pass: the copy's public key (pick, before any item)
typedef struct {
    net_config_t *net;
    uint8_t       pub[32];
    int           has_pub;
} boot_t;

static void boot_identity(void *ctx, const uint8_t priv[32], const uint8_t pub[32]) {
    (void)ctx;
    wg_set_identity(priv, pub);
    st.key_saved = 1;
}

static void boot_network(void *ctx, const net_config_t *n) {
    if (net_valid(n)) {
        *((boot_t *)ctx)->net = *n;
    } else {
        st.net_bad = 1;
    }
}

static void boot_peer(void *ctx, int n, int flags, uint16_t keepalive, const uint8_t pub[32],
                      const uint8_t psk[32], const uint8_t mac[6], const uint8_t ip[4], uint16_t port,
                      uint8_t ifc) {
    wg_endpoint_t ep;
    const boot_t *b = (const boot_t *)ctx;
    memset(&ep, 0, sizeof(ep));
    memcpy(ep.mac, mac, 6);
    memcpy(ep.ip, ip, 4);
    ep.port = port;
    ep.ifc  = ifc;
    // our own key (whatever the items' order) or one twice (never saved so):
    // skipped, and its routes are drop routes
    if ((b->has_pub && memcmp(pub, b->pub, 32) == 0) ||
        wg_peer_add_at(n, pub, (flags & CFG_PF_PSK) ? psk : NULL, (flags & CFG_PF_EP) ? &ep : NULL) != n) {
        st.skipped++;
    } else if (keepalive) {
        wg_peer_set_keepalive(n, keepalive);
    }
    bare_wipe(&ep, sizeof(ep));
}

// an encrypt route whose peer was skipped: a drop route all the same
// (cfg_hw_route_put), counted
static void boot_route(void *ctx, int r, const cfg_route_t *rt) {
    (void)ctx;
    if (cfg_hw_route_put(r, rt) != 0) st.skipped++;
}

void cfg_boot(net_config_t *net) {
    hdr_t  h[2];
    boot_t b;
    memset(&st, 0, sizeof(st));
    memset(&b, 0, sizeof(b));
    b.net = net;
    // a warm reboot (reboot, the reset button) restarts the CPU, not the
    // flash: it may still be at an erase or a program
    if (!wait_idle()) {
        st.source = CFG_SRC_BUSY;
        return;
    }
    if (flash_init() != 0) {
        st.source = CFG_SRC_NOFLASH;
        return;
    }
    // 0xFF.. (pick): no identity; never a public key (X25519's are < 2^255)
    int k = pick(h, b.pub);
    for (int i = 0; i < 32; i++) b.has_pub |= b.pub[i] != 0xFF;
    if (k < 0) {
        st.source = k == -2                                              ? CFG_SRC_NEWER
                  : h[0].state == CFG_COPY_EMPTY && h[1].state == CFG_COPY_EMPTY ? CFG_SRC_EMPTY
                                                                         : CFG_SRC_DAMAGED;
        return;
    }
    st.source = CFG_SRC_FLASH;
    st.copy   = k;
    st.seq    = h[k].seq;
    st.len    = h[k].len;
    // the routes exactly as saved, all under one pause: every one invalid
    // first (the plain ones of the firmware before too), then the saved
    // ones. The pause is held while the copy is applied (the data plane is
    // not up yet): a route write never waits for a drain of its own
    st.nodrain = cfg_hw_routes_begin() != 0;
    const cfg_visit_t v = {&b, boot_identity, boot_network, boot_peer, boot_route};
    if (parse(k, &h[k], &v) != 0) st.skipped++;  // read differently the second time (never expected)
    // a route to a gateway out of a port without an address in the network
    // the boot runs (the copy's, else the defaults; whatever the items'
    // order) is skipped (#96): freed before the pause ends, so the data
    // plane never routes by it
    net_config_t run = *net;
    net_config_defaults(&run);
    for (int r = 0; r < WG_ROUTES; r++) {
        cfg_route_t rt;
        if (!cfg_hw_route_get(r, &rt) || !net_route_unnumbered(&run, rt.dst, rt.encrypt, rt.gw, 1)) continue;
        rt.valid = 0;
        cfg_hw_route_put(r, &rt);
        st.unnumbered |= 1ull << r;
        st.skipped++;
    }
    // the first match must be the longest prefix (#118): in entry order, a
    // route that one kept before it holds (or has its prefix) is skipped, the
    // later of the two: it never matched, so its traffic goes as it did. Never
    // moved. Holds is by the set of addresses, so a mask not contiguous (an
    // older firmware took one) is kept and checked as it is. Freed under the
    // same pause
    net_prefix_t pre[WG_ROUTES];
    uint64_t     kept = 0;
    for (int r = 0; r < WG_ROUTES; r++) {
        cfg_route_t rt;
        net_place_t p;
        if (!cfg_hw_route_get(r, &rt)) continue;
        pre[r].ip   = rt.ip;
        pre[r].mask = rt.mask;
        if (net_route_place(pre, kept, r, r, rt.ip, rt.mask, &p) == NET_RT_OK) {
            kept |= 1ull << r;
            continue;
        }
        rt.valid   = 0;
        rt.encrypt = 0;  // free, no peer's route (its raw peer index kept)
        cfg_hw_route_put(r, &rt);
        st.misordered |= 1ull << r;
        st.skipped++;
    }
    cfg_hw_routes_end();
    // not all of it applied: what runs is not what is saved (a save keeps
    // the rest, show config tells)
    if (st.skipped || st.net_bad) st.unsaved = 1;
}

int cfg_unloaded(void) {
    cfg_copy_t c[2];
    if (st.source == CFG_SRC_FLASH || st.saved || !rtc_flash_wait() || !wait_idle() || flash_init() != 0) return 0;
    cfg_copies(c);
    for (int k = 0; k < 2; k++) {
        if (c[k].state == CFG_COPY_VALID || c[k].state == CFG_COPY_NEWER) return 1;
    }
    return 0;
}

const cfg_state_t *cfg_state(void) { return &st; }

void cfg_changed(int key) {
    st.unsaved = 1;
    if (key) st.key_saved = 0;
}

// ---- save ------------------------------------------------------------------------------

// The payload as it is generated: its length and CRC, and, when page is
// set, the bytes in [lo, hi) of the payload into page (at their offset in
// the copy, modulo the page), each full page programmed (prog)
typedef struct {
    uint32_t pos, crc;
    uint32_t lo, hi;       // the payload bytes written: [lo, hi)
    uint8_t *page;         // NULL: only counted
    uint32_t base;         // the copy's flash address
    int      err;          // CFG_E_*: a page failed (the rest only counted)
    int      dropped;      // encrypt routes to no WireGuard peer: saved as drop routes
} sink_t;

// after a timeout: the flash may still be at the erase or program, and
// takes no command but the status read. Waited for (2 s at most); still
// busy, the clock's flash work waits too (rtc_flash_late: it starts
// nothing until a status read says done)
static void late(void) {
    if (!wait_idle()) rtc_flash_late();
}

// a page program, polled, then read back: CFG_OK or CFG_E_*
static int prog_page(uint32_t addr, const uint8_t *p, uint32_t n) {
    uint8_t back[32];
    int     r = flash_program_start(addr, p, n);
    if (r != 0) return CFG_E_PROGRAM;
    while ((r = flash_poll()) == 1) {
    }
    if (r != 0) {
        late();  // timed out: the flash may still be at it
        return CFG_E_TIMEOUT;
    }
    for (uint32_t i = 0; i < n; i += sizeof(back)) {
        uint32_t k = n - i < sizeof(back) ? n - i : sizeof(back);
        flash_read(addr + i, back, k);
        if (memcmp(back, p + i, k) != 0) r = CFG_E_PROGRAM;
    }
    bare_wipe(back, sizeof(back));
    return r;
}

static void put(sink_t *s, const uint8_t *p, uint32_t n) {
    s->crc = cfg_crc32(s->crc, p, n);
    for (uint32_t i = 0; i < n; i++, s->pos++) {
        if (!s->page || s->pos < s->lo || s->pos >= s->hi) continue;
        uint32_t at = CFG_HDR_LEN + s->pos;  // in the copy
        s->page[at % PAGE] = p[i];
        // a full page (not the first: the caller writes it, header and all)
        if (at % PAGE == PAGE - 1 && at >= PAGE && !s->err) {
            s->err = prog_page(s->base + at - (PAGE - 1), s->page, PAGE);
        }
    }
}

static void put_item(sink_t *s, uint32_t tag, const uint8_t *v, uint32_t len) {
    uint8_t it[4] = {(uint8_t)tag, 0, (uint8_t)len, (uint8_t)(len >> 8)};
    put(s, it, 4);
    put(s, v, len);
}

static void put_ip(uint8_t *p, uint32_t w) {  // address order (ip4)
    for (int i = 0; i < 4; i++) p[i] = (uint8_t)(w >> (24 - 8 * i));
}

// The payload, from the running state: the key pair, the network, the
// peers (the endpoint as configured), the routes taken (an encrypt route
// to a WireGuard peer names the peer, a hand-made one is not saved)
static void gen(sink_t *s, const net_config_t *net) {
    uint8_t v[ITEM_MAX];
    if (wg_has_private()) {
        memcpy(v, wg_identity()->priv, 32);
        memcpy(v + 32, wg_identity()->pub, 32);
        put_item(s, CFG_T_IDENTITY, v, CFG_L_IDENTITY);
    }
    for (int k = 0; k < NET_PORTS; k++) {
        memcpy(v + 8 * k, net->ifc[k].ip, 4);
        memcpy(v + 8 * k + 4, net->ifc[k].sub_mask, 4);
    }
    memcpy(v + 32, net->mac, 6);
    v[38] = net->wg_ifc;
    put16(v + 39, net->wg_port);
    put_item(s, CFG_T_NETWORK, v, CFG_L_NETWORK);
    for (int n = 1; n < WG_PEERS; n++) {
        const wg_peer_t *p = wg_peer(n);
        if (!p) continue;
        memset(v, 0, CFG_L_PEER);
        v[0] = (uint8_t)n;
        uint8_t psk = 0;  // a preshared key: not zeros (zeros: none, as WireGuard)
        for (int i = 0; i < 32; i++) psk |= p->psk[i];
        v[1] = (uint8_t)((psk ? CFG_PF_PSK : 0) | (p->cfg_has_ep ? CFG_PF_EP : 0));
        put16(v + 2, p->keepalive);
        memcpy(v + 4, p->pub, 32);
        memcpy(v + 36, p->psk, 32);
        if (p->cfg_has_ep) {
            memcpy(v + 68, p->cfg_ep.mac, 6);
            memcpy(v + 74, p->cfg_ep.ip, 4);
            put16(v + 78, p->cfg_ep.port);
            v[80] = p->cfg_ep.ifc;
        }
        put_item(s, CFG_T_PEER, v, CFG_L_PEER);
    }
    for (int r = 0; r < WG_ROUTES; r++) {
        cfg_route_t rt;
        if (!cfg_hw_route_get(r, &rt)) continue;
        if (rt.encrypt) {  // its WireGuard peer's number, not the entry (it changes)
            uint8_t entry = rt.peer;
            rt.peer       = (uint8_t)wg_route_peer(r);
            // to no WireGuard peer: a drop route (peer 0), never left out (its
            // traffic would then take a route in clear after the reboot).
            // Counted when it pointed at an entry (hand-made: what runs then
            // differs); one on entry 0 already (a removed peer's, a drop
            // route) is saved as it is
            if (!rt.peer && entry) s->dropped++;
        }
        v[0] = (uint8_t)r;
        put_ip(v + 1, rt.ip);
        put_ip(v + 5, rt.mask);
        put_ip(v + 9, rt.gw);
        v[13] = rt.dst;
        v[14] = rt.encrypt;
        v[15] = rt.peer;
        v[16] = 1;
        put_item(s, CFG_T_ROUTE, v, CFG_L_ROUTE);
    }
    bare_wipe(v, sizeof(v));
}

// erase copy k's sectors: CFG_OK, CFG_E_ERASE or CFG_E_TIMEOUT
static int erase_copy(int k) {
    for (uint32_t a = 0; a < CFG_COPY_BYTES; a += FLASH_SECTOR) {
        int r = flash_erase_start(copy_base[k] + a);
        if (r != 0) return CFG_E_ERASE;
        while ((r = flash_poll()) == 1) {
        }
        if (r != 0) {
            late();  // timed out: the flash may still be at it
            return CFG_E_TIMEOUT;
        }
    }
    return CFG_OK;
}

// before writing: the clock's mark write done (rtc.c), the flash idle and there
static int flash_ready(void) {
    if (!rtc_flash_wait() || !wait_idle()) return CFG_E_BUSY;
    return flash_init() == 0 ? CFG_OK : CFG_E_NOFLASH;
}

int cfg_save(const net_config_t *net, cfg_saved_t *out) {
    hdr_t   h[2];
    uint8_t page[PAGE];
    sink_t  s;
    int     r = flash_ready();
    memset(out, 0, sizeof(*out));
    if (r != CFG_OK) return r;
    // the copy kept: the one that loads; else one of a newer major, else
    // the newer of two valid headers (both damaged: the older is written)
    int keep = pick(h, NULL);
    // the newest valid header (any major, any payload), -1: none
    int top  = h[0].hok ? (h[1].hok && newer(h[1].seq, h[0].seq) ? 1 : 0) : h[1].hok ? 1 : -1;
    if (keep < 0) keep = top >= 0 ? top : 1;  // nothing at all: A is written
    int      k   = 1 - keep;
    uint32_t seq = top >= 0 ? h[top].seq + 1 : 1;  // after every sequence number there

    // 1: the length and CRC
    memset(&s, 0, sizeof(s));
    gen(&s, net);
    uint32_t len = s.pos, crc = s.crc;
    // 2: the pages after the first; 3: the first (the header, payload 0 .. 223)
    if ((r = erase_copy(k)) == CFG_OK) {
        memset(&s, 0, sizeof(s));
        memset(page, 0xFF, sizeof(page));
        s.page = page;
        s.base = copy_base[k];
        s.lo   = PAGE - CFG_HDR_LEN;
        s.hi   = len;
        gen(&s, net);
        uint32_t end = CFG_HDR_LEN + len;  // the last page, part filled
        r = s.err;
        if (r == CFG_OK && s.crc != crc) r = CFG_E_CHANGED;
        if (r == CFG_OK && end > PAGE && end % PAGE) {
            r = prog_page(s.base + end - end % PAGE, page, end % PAGE);
        }
    }
    if (r == CFG_OK) {
        memset(&s, 0, sizeof(s));
        memset(page, 0xFF, sizeof(page));
        s.page = page;
        s.lo   = 0;
        s.hi   = PAGE - CFG_HDR_LEN;
        gen(&s, net);
        out->dropped = s.dropped;
        put32(page + 0, CFG_MAGIC);
        put16(page + 4, CFG_MAJOR);
        put16(page + 6, CFG_MINOR);
        put32(page + 8, seq);
        put32(page + 12, len);
        put32(page + 16, crc);
        put32(page + 20, wg_has_private() ? CFG_F_KEY : 0);
        put32(page + 24, 0);
        put32(page + 28, cfg_crc32(0, page, 28));
        if (s.crc != crc) {
            r = CFG_E_CHANGED;
        } else {
            uint32_t n = CFG_HDR_LEN + len;
            r = prog_page(copy_base[k], page, n < PAGE ? n : PAGE);
        }
    }
    bare_wipe(page, sizeof(page));
    if (r != CFG_OK) return r;
    out->copy     = k;
    out->seq      = seq;
    out->len      = len;
    st.unsaved    = out->dropped != 0;  // drop routes: what runs differs from what is saved
    st.key_saved  = wg_has_private();
    st.saved      = 1;  // the newest copy is ours now: no question at the next save
    return CFG_OK;
}

int cfg_erase(void) {
    uint8_t b[CHUNK];
    int     r = flash_ready();
    for (int k = 0; k < 2 && r == CFG_OK; k++) r = erase_copy(k);
    for (uint32_t a = 0; a < 2 * CFG_COPY_BYTES && r == CFG_OK; a += CHUNK) {
        flash_read(CFG_FLASH_A + a, b, CHUNK);
        for (uint32_t i = 0; i < CHUNK; i++) {
            if (b[i] != 0xFF) r = CFG_E_ERASE;
        }
    }
    bare_wipe(b, sizeof(b));
    if (r == CFG_OK) {
        st.unsaved   = 1;  // what runs is in no copy now
        st.key_saved = 0;
    }
    return r;
}

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
