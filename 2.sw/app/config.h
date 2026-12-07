// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// The configuration in the SPI flash (#4): our key pair, the network, the
// WireGuard peers and the routes, saved by the CLI's "save" and loaded at
// boot. Two copies, A and B, each a header and a payload of tagged items;
// a save writes the copy that is not the newest valid one, so a power loss
// in the middle leaves the other whole. The scheme: 2.sw/README.md,
// "Configuration in flash".
//
// No secret is in the firmware image: the private key comes over the
// console (wg key) and is kept here, in the flash, in plain text. Who can
// read it: 2.sw/README.md.
//==========================================================================

#ifndef CONFIG_H
#define CONFIG_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include "network.h"

// Where (N25Q128, 16 MiB, 4 KiB sectors): two sectors a copy, below the
// clock's two (rtc.h), far above the bitstream (to 0x947A5C)
#define CFG_FLASH_A     0xFFA000u
#define CFG_FLASH_B     0xFFC000u
#define CFG_COPY_BYTES  0x2000u

// The record: a 32-byte header, little-endian
//    0 magic "WGCF"        4 u16 major, 6 u16 minor   8 u32 sequence
//   12 u32 payload length 16 u32 payload CRC-32       20 u32 flags (CFG_F_*)
//   24 u32 0              28 u32 CRC-32 of bytes 0 .. 27
// then the payload: items {tag u8, 0 u8, length u16, value}. A newer minor
// may add tags (skipped); a newer major is not read
#define CFG_MAGIC       0x46434757u  // "WGCF"
#define CFG_MAJOR       1u
#define CFG_MINOR       0u
#define CFG_HDR_LEN     32u
#define CFG_MAX_PAYLOAD (CFG_COPY_BYTES - CFG_HDR_LEN)
#define CFG_F_KEY       1u           // flags: the identity item is there

// the items, and their value lengths
#define CFG_T_IDENTITY  1u  // private key 32, public key 32
#define CFG_T_NETWORK   2u  // 4 x (address 4, mask 4), MAC 6, WireGuard's port 1, UDP port 2
#define CFG_T_PEER      3u  // number 1, flags 1, keepalive 2, public key 32, psk 32,
                            // endpoint: MAC 6, IP 4, port 2, Ethernet port 1
#define CFG_T_ROUTE     4u  // entry 1, IP 4, mask 4, gateway 4, interface 1, encrypt 1, peer 1, valid 1
#define CFG_L_IDENTITY  64u
#define CFG_L_NETWORK   41u
#define CFG_L_PEER      81u
#define CFG_L_ROUTE     17u
#define CFG_PF_PSK      1u  // peer flags: a preshared key
#define CFG_PF_EP       2u  //             an endpoint (as configured, not as roamed)

// CRC-32, IEEE 802.3 reflected (zlib's crc32): crc the value so far (0 to
// start), the new value back
uint32_t cfg_crc32(uint32_t crc, const uint8_t *p, uint32_t n);

// where the running configuration came from at boot
enum {
    CFG_SRC_NONE    = 0,  // cfg_boot not run
    CFG_SRC_FLASH   = 1,  // a saved copy
    CFG_SRC_EMPTY   = 2,  // defaults: no copy saved (erased)
    CFG_SRC_DAMAGED = 3,  // defaults: copies there, none valid
    CFG_SRC_NEWER   = 4,  // defaults: saved by a newer firmware (a major we do not read)
    CFG_SRC_NOFLASH = 5,  // defaults: no flash answers
    CFG_SRC_BUSY    = 6   // defaults: the flash still busy after 2 s (a warm reboot)
};

// a copy as found in the flash (cfg_copies)
enum {
    CFG_COPY_EMPTY  = 0,  // the header erased
    CFG_COPY_VALID  = 1,  // header and payload check out: it loads
    CFG_COPY_BADHDR = 2,  // not erased, but no valid header (power lost while saving)
    CFG_COPY_BADPAY = 3,  // a valid header, the payload not (CRC, an item)
    CFG_COPY_NEWER  = 4   // a valid header of a newer major
};

typedef struct {
    int      state;       // CFG_COPY_*
    uint32_t seq, len;    // from a valid header
    uint16_t major, minor;
} cfg_copy_t;

typedef struct {
    int      source;      // CFG_SRC_*
    int      copy;        // CFG_SRC_FLASH: 0 (A) or 1 (B)
    uint32_t seq, len;    // ... its sequence number and payload length
    int      net_bad;     // ... its network not taken (net_ifc_check, MAC): the defaults
    int      skipped;     // ... peers or routes not applied (an encrypt route of a peer
                          //     not applied: a drop route); the configuration then unsaved
    int      nodrain;     // ... the data plane did not drain for the routes (written all the same)
    uint64_t unnumbered;  // ... routes skipped (bit r: route r, in skipped too): to a gateway
                          //     out of a port without an address (#96, net_route_unnumbered)
    uint64_t misordered;  // ... routes skipped (bit r, in skipped too): an earlier route holds
                          //     it or has its prefix (#118, net_route_place)
    int      saved;       // a save of this boot's worked: the newest copy is what it wrote
    int      unsaved;     // the running configuration changed since (cfg_changed)
    int      key_saved;   // our key pair is the one saved (wg show)
} cfg_state_t;

// a route as cfg_hw_route_* see it: the data plane's fields; peer: the
// WireGuard peer's number for an encrypt route to one (0: to none, a drop
// route: entry 0 has no keys, the encryptor drops), else the routing
// table's raw peer index
typedef struct {
    uint32_t ip, mask, gw;
    uint8_t  dst, encrypt, peer, valid;
} cfg_route_t;

// ---- the platform (main.cpp, or a test) ----
// route r as the routing table holds it, its raw peer index in peer: 1 when
// it is valid (taken), else 0
int cfg_hw_route_get(int r, cfg_route_t *rt);
// the data plane paused (PAUSE held until cfg_hw_routes_end; also when it
// does not drain, as ck_reset) and every route invalid: 0, or -1 (it did
// not drain; cleared all the same)
int  cfg_hw_routes_begin(void);
// route r := rt, under that pause. An encrypt route to WireGuard peer
// rt->peer follows that peer's sessions (its current entry, wg_route_set);
// to peer 0, or to a peer that is not there, it is a drop route (entry 0,
// no keys): never a route in clear. 0, or -1 (its peer not there)
int  cfg_hw_route_put(int r, const cfg_route_t *rt);
void cfg_hw_routes_end(void);  // PAUSE off

// ---- boot ----
// Before the network is set up and after wg_session_init(): a flash busy
// from before a warm reboot is waited for, 2 s at most; then both copies
// are read and the newest valid one applied: the identity (no X25519),
// the peers at their numbers, the network into *net (left as it was when
// not valid: init_network's defaults), and the routes: all 64 invalid,
// then the saved ones, all under one pause; one to a gateway out of a port
// without an address in the network the boot runs is skipped (#96:
// unnumbered), then, in entry order, one that a route kept before it holds
// or has the prefix of (#118: misordered): the later of the two, which
// never matched, so its traffic goes as it did. Nothing is reordered. No
// valid copy: nothing changes (the routes stay).
// The state (cfg_state) says what happened
void cfg_boot(net_config_t *net);
const cfg_state_t *cfg_state(void);

// ---- the CLI ----
// the running configuration changed (config network, config routes, wg key,
// wg peer add/remove, wg keepalive); key: our key pair changed
void cfg_changed(int key);
// both copies, read and checked (show config)
void cfg_copies(cfg_copy_t c[2]);
// a valid copy is in the flash that this boot did not load (the flash was
// busy, a newer format) nor wrote (a save since): save would write over the
// copy kept so far. 1 or 0
int  cfg_unloaded(void);

// save errors
enum {
    CFG_OK          = 0,
    CFG_E_NOFLASH   = -1,  // no flash answers
    CFG_E_BUSY      = -2,  // the flash busy (a write of the clock's timed out)
    CFG_E_ERASE     = -3,  // an erase did not take (write-protected)
    CFG_E_PROGRAM   = -4,  // a page did not read back as written (write-protected, stuck bits)
    CFG_E_CHANGED   = -5,  // the configuration changed while it was written (never expected)
    CFG_E_TIMEOUT   = -6   // an erase or program did not end in time (the flash may stay busy)
};

typedef struct {
    int      copy;        // 0 (A) or 1 (B)
    uint32_t seq, len;
    int      dropped;     // hand-made encrypt routes (to a config cryptokeys entry, no
                          // WireGuard peer), saved as drop routes (peer 0); the
                          // configuration stays unsaved: it differs from what runs. A
                          // route already on entry 0 (a removed peer's, a drop route)
                          // is saved as it is, not counted
} cfg_saved_t;

// Save the running configuration (net: the network) to the copy that is
// not the newest valid one: its sectors erased, the pages after the first
// programmed and read back, then the first (header) last. Waits for the
// flash (the clock's mark first: rtc_flash_wait), so it blocks the main
// loop (0.5 s, 1.8 s at most). CFG_OK, or CFG_E_* (the other copy stays)
int cfg_save(const net_config_t *net, cfg_saved_t *out);
// Erase both copies (4 sectors) and read them back erased: CFG_OK or CFG_E_*.
// The running configuration stays until a reboot
int cfg_erase(void);

// ---- reading a copy, item by item (the bench's check, the tests) ----
typedef struct {
    void *ctx;
    void (*identity)(void *ctx, const uint8_t priv[32], const uint8_t pub[32]);
    void (*network)(void *ctx, const net_config_t *net);  // as saved, not checked
    void (*peer)(void *ctx, int n, int flags, uint16_t keepalive, const uint8_t pub[32],
                 const uint8_t psk[32], const uint8_t mac[6], const uint8_t ip[4], uint16_t port,
                 uint8_t ifc);
    void (*route)(void *ctx, int r, const cfg_route_t *rt);
} cfg_visit_t;
// copy (0 A, 1 B): CFG_COPY_VALID and its items to v (NULL members are
// skipped), else its CFG_COPY_* and nothing called
int cfg_read(int copy, const cfg_visit_t *v);

#ifdef __cplusplus
}
#endif

#endif  // CONFIG_H

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
