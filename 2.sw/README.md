<!--
SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba

SPDX-License-Identifier: BSD-3-Clause
-->

# Software Architecture and Theory of Operation
![SWArchitecture](../0.doc/Wireguard/wireguard-fpga-muxed-Architecture-SW.png)

The conceptual class diagram provides an overview of the components in the software part of the system without delving into implementation details. The focus is on the WireGuard Agent, which implements the protocol's handshake procedures, along with the following supplementary components:
- [Curve25519](http://cr.yp.to/ecdh.html) - an ECDH algorithm implementation for establishing a shared secret using a public-private key pair between two remote parties connected via an insecure channel, such as the Internet
- ChaCha20-Poly1305 - an AEAD algorithm implementation for encryption and authentication of static keys and nonce values to prevent replay attacks
- XChaCha20-Poly1305 - the XAEAD that encrypts and authenticates the cookie in cookie reply messages, against DoS (see [Cookies](#cookies))
- [BLAKE2s](https://www.blake2.net) - an implementation of the BLAKE2s hash function for MAC authentication and keyed hashing, per [RFC7693](https://datatracker.ietf.org/doc/html/rfc7693)
- [RNG](#random-number-generator-lib) - a ChaCha20 DRBG, seeded from the ring-oscillator TRNG; it supplies the ephemeral keys, receiver indices and secrets
- Timer - cycle-counter timer; the WireGuard timers (rekey, retransmit, reject, keepalive) are in `wg_session.c` ([#80](https://github.com/chili-chips/wireguard-fpga/issues/80), [Timers](#timers))
- [HKDF](https://eprint.iacr.org/2010/264) - an implementation of the algorithm for expanding the ECDH result
- [Noise handshake](#noise-handshake) - WireGuard's Noise_IKpsk2 initiation and response, and the transport keys; tested against Linux WireGuard
- [RTC](#timestamps-across-a-reboot) - a real-time clock for the TAI64N timestamp, kept increasing across a reboot by a mark in flash
- [Peer lookup](#peer-lookup) - finds a peer by its decrypted static public key (a search of the 63 peers)
- Routing DB Updater - a subsystem for maintaining the cryptokey routing table content and deploying it to the data plane via the HAL/CSR interface
- ICMP - implementing basic ICMP protocol functions (echo request/reply, TTL exceeded, etc.)
- CLI - a USB/UART-based command-line interface for configuring the WireGuard node (setting the local IP address, remote peer IP addresses, network addresses, keys, etc.)
- HAL/CSR Driver - a CSR-based abstraction for DPE components with an interface for reading/writing the corresponding registers

### Status (2026-11)
The firmware now runs WireGuard's handshake end to end, and talks to Linux WireGuard:

| Area | What is new | Tested |
|---|---|---|
| [Sessions](#sessions-from-a-handshake-to-the-data-plane) ([#28](https://github.com/chili-chips/wireguard-fpga/issues/28)) | `wg_session.c`: handshake over UDP, replay check, keys written to the cryptokey table under pause/drain, the [session pool](#session-pool) ([#85](https://github.com/chili-chips/wireguard-fpga/issues/85)), CLI `wg ...` | 254 checks; Linux kernel interop, also a rekey |
| [Cookies](#cookies) ([#29](https://github.com/chili-chips/wireguard-fpga/issues/29)) | `cookie.c`, `xchacha20poly1305.c`: mac2 and cookie replies (message 3) | 271 checks; kernel interop under load |
| [Timestamps](#timestamps-across-a-reboot) ([#30](https://github.com/chili-chips/wireguard-fpga/issues/30)) | `rtc.c`, `flash.c`: RTC plus a high-water mark in SPI flash; CLI `clock`, `flash id` | host tests: `tests/rtc` 109 checks, `tests/flash` 25; RTL bench with a flash model |
| [Random numbers](#random-number-generator-lib) ([#2](https://github.com/chili-chips/wireguard-fpga/issues/2)) | `random.c`: BLAKE2s seed from `csr.trng`, ChaCha20 DRBG; refuses on a failed health test | Python reference; RTL bench of the TRNG |
| [Ports and ARP](#ports-arp-and-the-neighbor-table) ([#82](https://github.com/chili-chips/wireguard-fpga/issues/82)) | `network.c`: each port an interface (address, subnet, MAC); the ARP cache is the data plane's neighbor table, the next hops' MACs; ARP requests on a miss, ages; route gateways; the routing table's order ([#118](https://github.com/chili-chips/wireguard-fpga/issues/118)); the data plane's drop counters; ICMP Time Exceeded ([#93](https://github.com/chili-chips/wireguard-fpga/issues/93)); pings through the tunnel ([#97](https://github.com/chili-chips/wireguard-fpga/issues/97)); CLI `config network`, `show ports`, `show neighbors`, `neighbor clear`, `show drops` | 160 checks; end-to-end co-sim |
| [Noise](#noise-handshake) | Explicit handshake states; a rejected message leaves the state untouched; secrets wiped with `bare_wipe` (volatile stores, which the compiler cannot drop) | 236 checks |
| [Configuration in flash](#configuration-in-flash) ([#4](https://github.com/chili-chips/wireguard-fpga/issues/4)) | `config.c`: key pair, network, peers and routes saved to the SPI flash (two copies, CRC-32), loaded at boot; CLI `save`, `show config`, `erase config`; no key in the image | `tests/config` 116 checks and records = `cfg_ref.py`; `3.build/check-image-secrets.sh`; RTL co-sims (reboot, preload), end-to-end co-sim |

Still open:
- the TRNG's entropy, measured on hardware
- firmware state bugs ([#85](https://github.com/chili-chips/wireguard-fpga/issues/85)-[#89](https://github.com/chili-chips/wireguard-fpga/issues/89))

Image: `-march=rv32im`, the unwind tables (`.eh_frame`) dropped in `link_map.lds`. IMEM 89,712 of 96 KiB (91%), DMEM 41,976 of 48 KiB with the 4 KiB stack (85%); see [Memory](#memory). The CLI shows and edits the network configuration and the routing and cryptokey tables from one field list each (`main.cpp`: `show_fields`, `edit_fields`).

## curve25519 (x25519) lib
This component provides a minimal Curve25519 (X25519) implementation used for
Elliptic Curve Diffie–Hellman (ECDH) key exchange within the Noise protocol
as used by WireGuard.

`x25519.c` follows [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748) (the function, the Montgomery ladder) and the field arithmetic of ref10 ([SUPERCOP](https://bench.cr.yp.to/supercop.html), public domain). `curve25519.c` wraps it for public key generation and shared secret computation.

It replaced TweetNaCl's X25519, which is written to be short, not fast: 81.3 M cycles per call on the RTL eduBOS5 even with the hardware multiplier (1.02 s at 80 MHz), so a handshake side (about 5 calls) would take about 5 s, WireGuard's `REKEY_TIMEOUT`.

### Provided Functionality
- X25519 scalar multiplication
- Public key generation from a private scalar
- Shared secret computation for ECDH

### Implementation Notes
- Field elements: 10 signed 32-bit limbs, 26 and 25 bits wide in turn (radix 2^25.5). A limb product is one `mul` + `mulh`: 100 per field multiply, 55 per square, unrolled. TweetNaCl took 256 64x64 multiplies for either.
- Inversion: ref10's addition chain, 254 squares and 11 multiplies (TweetNaCl: 254 + 252).
- Constant time: no branch or memory index depends on a secret; the ladder swaps with a mask, and eduBOS5's `mul`/`mulh` take a fixed cycle count.
- The limb bounds keep every 32-bit factor below 2^31 and every 64-bit sum below 2^62 (comment in `x25519.c`).
- No dynamic memory allocation, no libgcc calls.

### API Overview
- `curve25519_generate_public_key(uint8_t public_key[32], const uint8_t private_key[32])`  
  Computes the public key using scalar multiplication with the Curve25519 base point.

- `curve25519_compute_shared_secret(uint8_t shared_secret[32], const uint8_t private_key[32], const uint8_t public_key[32])`  
  Computes the shared secret using scalar multiplication with a peer’s public key.

### Testing and Validation
- The TweetNaCl version, before ref10, was [**tested**](https://github.com/chili-chips/wireguard-fpga/tree/main/99.warmup/7.curve25519) with known-good key pairs and
  shared secret comparisons.
- `x25519.c` passes the RFC 7748 vectors (5.2, including the 1000-iteration one, and 6.1), and matches TweetNaCl on 20,000 random and 500 edge-case inputs (u = 0, 1, p-1, p, p+1, 2^255-1, an order-8 point), on the host, under UBSan and ASan.

## ChaCha20-Poly1305 lib
This component implements the ChaCha20–Poly1305 authenticated encryption
algorithm (AEAD) as specified in RFC 8439.

It combines a standalone ChaCha20 stream cipher implementation with a
Poly1305 message authentication code to provide confidentiality, integrity,
and authenticity. The library is intended for use within the Noise protocol
as used by WireGuard and is suitable for bare-metal embedded systems.

All cryptographic operations are implemented in portable C using explicit
bit manipulation and integer arithmetic, without relying on platform-specific
accelerations.

### Provided Functionality
- ChaCha20 stream cipher
- Poly1305 message authentication code
- ChaCha20–Poly1305 AEAD encryption and decryption
- Support for Additional Authenticated Data (AAD)

### Component Overview
#### ChaCha20
- 256-bit key, 96-bit nonce
- 64-byte block size
- Counter-based stream cipher
- Same function used for encryption and decryption

#### Poly1305
- One-time message authentication code
- 128-bit authentication tag
- Key derived from ChaCha20 keystream as per RFC 8439
- Five 26-bit limbs: 32x32->64 multiplies only (hardware `mul`/`mulhu` on eduBOS5's RV32M; it also builds for RV32I)
- Incremental API (`poly1305_init`/`update`/`finish`), any length and alignment
- Constant-time tag compare (`poly1305_verify`)

#### ChaCha20–Poly1305 AEAD
- Encrypt-then-MAC construction
- Produces a 16-byte authentication tag
- Feeds Poly1305 piece by piece (AAD, pad, ciphertext, pad, lengths): no copy, no length limit
- Verifies integrity before accepting decrypted data
- `test chacha20poly1305` (CLI) checks the RFC 8439 2.5.2 and 2.8.2 vectors

### Implementation Notes
- RFC 8439, portable C, no heap.
- [**Successfully tested on real hardware.**](https://github.com/chili-chips/wireguard-fpga/tree/main/99.warmup/6.chacha20poly1305_picoRV32)

## BLAKE2s lib
This component provides a compact and self-contained reference implementation of the
BLAKE2s cryptographic hash function.

The implementation is written in portable C and is designed to run on both x86 and
32-bit RISC-V (RV32) architectures without relying on platform-specific intrinsics.
All core operations are implemented using explicit bit manipulation and integer
arithmetic, ensuring predictable behavior across different targets.

This library is used as a fundamental cryptographic primitive within the Noise protocol
implementation for WireGuard, including hashing, key derivation, and HMAC construction.

### Provided Functionality
- BLAKE2s hash (incremental API: init / update / final)
- One-shot hash helper function
- HMAC based on BLAKE2s

### Implementation Notes
- Implements the official BLAKE2s compression function and permutation (based on: "A clean & simple implementation of BLAKE2b and [BLAKE2s](https://github.com/mjosaarinen/blake2_mjosref) hash functions -- written while writing the RFC.")
- Uses explicit bitwise operations (XOR, shifts, rotations) and 32-bit arithmetic.
- Little-endian data handling is implemented manually for portability.
- No dynamic memory allocation.
- Suitable for bare-metal and hosted environments.
- Compatible with x86 and RV32 architectures.
- [**Successfully tested on real hardware.**](https://github.com/chili-chips/wireguard-fpga/tree/main/99.warmup/8.BLAKE2s)

## Random number generator lib
`random.c` turns raw hardware entropy into random numbers ([#2](https://github.com/chili-chips/wireguard-fpga/issues/2)). Hardware, entropy claim and health tests: [`1.hw/ip.infra/trng`](../1.hw/ip.infra/trng/README.md).

### Provided Functions
- `random_bytes(uint8_t *out, size_t n)`: up to 1024 bytes; 0, or an error (`RANDOM_ERR_*`) with `out` zeroed.
- `random_32bytes(uint8_t *out)`: 32 bytes; on an error it halts with a message.
- `random_range(uint32_t min, uint32_t max)`: uniform in `[min, max]` by rejection sampling: draws below 2^32 mod span are drawn again, so there is no modulo bias. Halts on an error.

### Implementation Notes
- **Source:** `csr.trng`, two ring-oscillator banks with the SP 800-90B Repetition Count and Adaptive Proportion tests in hardware. Claim: 0.5 bit of min-entropy per raw sample, to be measured on hardware.
- **Seed:** the source runs only while a seed is taken: enable, startup test, 64 words, 6 more words, status, disable. Seed = BLAKE2s-256("wireguard-fpga random v1" || old key || 64 words): 1024 samples of each bank, 512 claimed bits from either bank alone, 2x the 256-bit seed. BLAKE2s is not an SP 800-90B vetted conditioner; the 2x margin stands in for that.
- **DRBG:** ChaCha20 with fast key erasure: per request, ChaCha20 under the key (nonce 0); the first 32 bytes are the next key, the rest the output. A new seed every 256 requests.
- **Refusal:** no source, a failed health test (during or right after a seed) or no data in time: no seed, the key is wiped, no output. The next request tries a new seed, so a lasting fault refuses every time.
- **Simulation:** `csr.trng` with `SIM_ONLY` is a seeded PRNG (`status.impl` = 2): `random.c` says so on the UART and uses it, not random. A `csr.h` without `csr.trng` (`CSR__TRNG__STATUS__READY_bm`) gets no source on hardware (it halts at the first random number) and a fixed stand-in in the VProc co-simulation.
- **Tests** (`2.sw/tests/rng`, `make test` in WSL): known answers against an independent Python reference (hashlib BLAKE2s, pyca ChaCha20) on a fixed word stream, the refusals, and `random_range` uniformity (chi-square on [0, 5]; 1/3, not 1/2, below 2^30 on a span of 3 x 2^30).

## Timer lib
This component provides simple delay utilities based on the `csr.cycle` counter.  
It implements millisecond and microsecond delays without relying on interrupts or external timers.

### Provided Functions
- `delay_us(uint32_t us)`  
  Busy-wait delay based on the current `csr.cycle` count.

- `delay_ms(uint32_t ms)`  
  Millisecond delay implemented as a wrapper around the microsecond delay.

### Implementation Notes
- Reads the `csr.cycle` counter, not `rdcycle` (eduBOS5 halts on SYSTEM instructions, so no `rdcycle`).
- Delay accuracy depends on the configured CPU clock frequency.
- Designed for bare-metal environments without an operating system.
- Blocking implementation (busy-wait).
- [**Tested on the hardware**](https://github.com/chili-chips/wireguard-fpga/tree/main/99.warmup/10.timer) (the `rdcycle` version, on PicoRV32).

## Timestamps across a reboot
A handshake initiation carries a TAI64N timestamp. The responder drops one that is not newer than the last it took from us. So our timestamps must only grow, also across a reboot, and the board has no battery-backed clock ([#30](https://github.com/chili-chips/wireguard-fpga/issues/30)).

- **Clock:** `csr.rtc` ([`rtc.sv`](../1.hw/ip.infra/rtc.sv)), 64-bit seconds and nanoseconds on the 80 MHz system clock. `rtc.c` reads it atomically (`nsec` first latches the seconds).
- **Flash:** the configuration flash (N25Q128, 16 MiB) over `csr.flash` ([`flash_spi.sv`](../1.hw/ip.infra/flash_spi.sv), x1 SPI, CCLK through STARTUPE2), driver `flash.c`.
- **Where:** the top two 4 KiB sectors, `0xFFE000` and `0xFFF000`, above the saved configuration's copies ([Configuration in flash](#configuration-in-flash)). The xc7a200t bitstream is 9,730,652 bytes uncompressed (UG470), so it ends at `0x947A5C`: 6.7 MiB below.
- **What:** 32-byte records (magic, sequence number, boot count, high-water mark, FNV-1a check), appended. A full sector continues in the other one, erased first. The valid record with the highest sequence number wins. This firmware's records are version 1, and its used slots are a prefix (a failed program that left its slot erased reuses it), so a binary search finds the newest record: about 20 reads, not 256. Older firmware (version 0) left an erased hole per failed program, and a run of holes can hide records from the search. So when the newest record found is not version 1 (a new board, the first boot after an update), every slot is read once. No downgrade to version-0 firmware: its holes after version-1 records would hide them again.
- **Boot:** the clock starts at the stored mark `M`. Every earlier timestamp was below `M`. Before the clock runs, a record goes to the flash: the boot count + 1, the mark `M` + 1 hour.
- **In the background:** `rtc_boot()` only arms that work; the main loop's `rtc_poll()` runs it after the network is up and the prompt is out: the scan in one step (about 1 ms; reading every slot, a few ms), then the erase (a full sector) and the program, each polled (`flash_poll`), never waited for; the erase's read-back 8 slots a call (0.3 ms, 4 KiB in 16 calls). Anything that needs the time first finishes it (`rtc_ensure`, waiting for the flash): `rtc_get`, `rtc_now_tai64n`, `rtc_set_time`, `rtc_state` (CLI `clock`). The WireGuard timers run from boot on `rtc_mono`: only an initiation (its timestamp) waits for it. Only `rtc.c` touches `csr.rtc` (`2.sw/tests/rtc`: `make test` checks), so nothing reads the clock before it starts at `M`.
- **Run (`rtc_poll`, also inside `rtc_now_tai64n`):** when the clock comes within 60 s of the mark, write a new mark 1 hour ahead. Also in the background: the write started, then one status read per call (an erase too, on a sector switch); the main loop never waits for the flash. While the flash works, a timestamp is never at or above the stored mark.
- **Monotonic clock (`rtc_mono`):** the clock less each jump `rtc.c` makes it take (the boot's start at the mark, the retry after a busy flash, `clock set`). The WireGuard timers, the load detection, the cookie ages and the neighbor ages run on it: no jump fires a timer, drops a session or expires a cookie.
- **Waiting for the flash:** only where the answer needs it. `clock set` (`rtc_set_time`), `flash id` and `reboot` (`rtc_flash_wait`) first finish a write in flight; `clock set` then writes its own mark, waiting. `flash id` on a flash still busy after 2 s answers "Busy" and leaves it alone.
- **Setting the time (`rtc_set_time`):** only forward, the new mark written first. If the flash does not take it within 2 s in all, `clock set` is refused and the clock stays. A refused mark may still land later: that only moves the mark forward, where the next boot starts.
- **A warm reboot** (`reboot`, the reset button, a UART IMEM reload) restarts the CPU, not the flash or its SPI controller. Chip select may still be on in the middle of a command (`02 FF E1 ...`): `flash.c` deselects first (after the byte in flight) for 1 µs, so its first command starts anew and none of its bytes is taken as address or data (`2.sw/tests/flash`). A flash busy with an erase or program answers only the status read (ID FF FF FF, data FF). So the boot reads the status first and waits while it is busy, one status read per `rtc_poll`, 2 s at most (an erase takes 0.8 s at most). Only an ID read while the status says idle means "no flash". Busy after 2 s (a broken flash): nothing is read or written, the clock starts at 2026-01-01 with the timestamps held below it (every boot starts at or above it), `clock set` is refused, and the boot is tried again every 10 s (an ID read that then fails keeps it so, not "no flash"); then the clock moves forward to the mark. Status 0xFF counts as no answer, not busy: a flash reading 0xFF has every block protected, so none of our erases or programs keep it busy.
- **A failing flash** ([#89](https://github.com/chili-chips/wireguard-fpga/issues/89)): no timestamp passes the last mark written, so no reboot starts below one. Written means read back: a program counts only when its slot reads back as the record written, an erase only when the sector reads back erased, so a flash that ignores them (write-protected) is not taken as done. A failed write keeps the old mark and is tried again every 10 s (`RTC_RETRY_S`); a clock that passes the stored mark meanwhile holds the timestamps just below it (CLI `clock`: "timestamps held below it"). The sector with the newest written (read-back) record is never erased before the other sector holds a newer written one: a failed erase, or a sector where every program failed, is erased again when full, not left. A failed erase is tried again after 10 s, then 20, 40 s and so on, at most every 10 minutes (`RTC_ERASE_MAX_S`), so a sector that never reads back erased is not worn out (100,000 cycles at 10 s: 12 days). After a timeout the flash may still be busy and ignore commands: nothing starts until its status says done, and the slot is read again, since the old program may have landed. The one exception: a boot whose record fails still starts at the old mark (above every earlier timestamp), says so on the console, and tries again at once (after a failed erase, after its back-off): until a write works, the next boot may repeat its timestamps.
- **Wear:** one record per boot and per hour of uptime; an erase every 128 records, alternating between the two sectors. At 100,000 erase cycles a sector, that is centuries.
- **Without a flash** (no JEDEC ID, status idle or 0xFF): the clock starts at 2026-01-01 on every boot. Timestamps then grow only within one boot.

The clock runs fast or slow with the board oscillator, and after a reboot it jumps up to an hour ahead. That is harmless: the peer only compares our timestamps with each other.

`main.cpp` calls `rtc_boot()` once at boot and `rtc_poll()` in its main loop; `wg_session.c` takes its timestamps (`rtc_now_tai64n`) and cookie ages (`rtc_mono`) from it. CLI: `clock` (time, mark, boots, flash ID, last record written), `clock set <unix>` (only forward), `flash id` (reads the JEDEC ID again). The co-simulation has the flash model (`4.sim/models/spi_flash_model.sv`, the top 24 KiB: the configuration's copies and the two record sectors).

## Configuration in flash
The running configuration survives a reboot only when saved ([#4](https://github.com/chili-chips/wireguard-fpga/issues/4)). `config.c` keeps it in the configuration flash; `main.cpp` has the CLI. No key is in the firmware image: keys come over the console (`wg key`, `wg peer add`), and `3.build/check-image-secrets.sh` (run by `4.sim/run-sanity.sh`) checks that `.data` is empty, that no 32-byte object but public constants is in the image, and that none of the benches' keys is in `main.bin` or `imem.INIT.vh` (raw, as CSR words, in base64).

- **What is saved:** our key pair (private and public key), the network (`config network`), the WireGuard peers at their numbers (public key, preshared key, the endpoint as configured, not as roamed, the persistent keepalive) and the valid routes. An encrypt route to a WireGuard peer names the peer's number, not its entry (which comes from the pool). An encrypt route to no WireGuard peer is saved as a drop route, peer 0: after a reboot it points at entry 0, which has no keys, so the encryptor drops its traffic; it never becomes a route in clear. One already on entry 0 (a removed peer's, a drop route loaded) is saved as it is; a hand-made one (to a `config cryptokeys` entry) is counted: `save` says so, and the configuration stays "unsaved" (what runs differs). After a boot that loaded no copy, the first `save` that finds one asks before it writes; once a save worked, no more questions. Not saved: the load mode, hand-made cryptokey entries, sessions, neighbors, counters, the cookie secret, the clock (it has its own records).
- **Where:** two copies of two 4 KiB sectors each, A at `0xFFA000` and B at `0xFFC000`, below the clock's records (`config.h`, checked at compile time).
- **Format:** a 32-byte header, little-endian: magic `WGCF`, major 1, minor 0, sequence number, payload length, payload CRC-32, flags (bit 0: the key is there), 0, header CRC-32. CRC-32 is IEEE 802.3, reflected (zlib's), a byte a step from a 256-word table (1 KiB of IMEM: the boot CRCs each byte twice). Then the payload, items of tag, 0, length (16 bits), value: identity (64 bytes), network (41), peer (81), route (17). Every field is written out, never a struct's memory. IPv4 addresses in address order. The largest, 63 peers and 64 routes, is 6,812 bytes.
- **Versions:** a newer minor may add items (skipped); a known item of the wrong length, one past the payload, a peer number or route entry twice, a value out of range, an encrypt route to a peer not in the copy: the copy is refused. The newest copy of a newer major: nothing loads (an older copy would be stale).
- **Boot** (`cfg_boot`, after `ck_reset` and `wg_session_init`, before the network): both headers read; the newer one (sequence numbers compared as they wrap) is taken if its payload checks out, else the other. The payload is streamed from the flash in 64-byte chunks (one READ command each, four bytes per CPU access: `csr.flash.tx4`, SCK running on between them), checked whole, then applied: no buffer for it, and a bad copy changes nothing. The key pair is taken as stored (no X25519; the cookie keys from it); peers at their numbers (their static-static DH on first use: no X25519 either); the network, checked as `config network` checks it (subnet masks, a unicast MAC), else the defaults; the routes: all 64 invalid, then the saved ones, all under one pause held while the copy is applied (the data plane is not up yet; one console line if it did not drain), an encrypt route on its peer's current entry; a route to a gateway out of a port without an address in the network the boot runs is skipped, a console line each ([#96](https://github.com/chili-chips/wireguard-fpga/issues/96)); then, in entry order, a route that one kept before it holds or has the prefix of is skipped, a console line each ([#118](https://github.com/chili-chips/wireguard-fpga/issues/118)): the later one of the pair, which never matched, so its traffic goes as it did; nothing is moved. A mask that is not contiguous (an older firmware took one) is kept and checked by the addresses it covers. A peer that cannot be added (our own key, whatever the items' order; a key twice: never saved so) is skipped; its encrypt routes become drop routes, and the configuration is marked unsaved (`show config` says what was not applied). One console line says where the configuration came from. No valid copy: the defaults (no key: every handshake refused; no peers; the routes as the boot left them: plain ones as they were, encrypt ones drop routes), "No saved configuration: defaults (show config, save)". A flash still busy from before a warm reboot is waited for, 2 s at most; after that, not loaded.
- **Save** (`save`): the copy that does not load now is written, so a power loss never leaves both at risk. Its sequence number is the highest there + 1. Its two sectors erased, then the payload's pages from the second on, each read back, then the first page (the header and the first 224 bytes) last: until it lands, that copy has no valid header and the other loads. The payload is generated from the running state three times (length and CRC, the pages, the first page); no buffer holds it. A failure (write-protected, a stuck bit, an erase or program that times out: "Save failed: ... (the previous copy stays)") leaves the other copy as it was, and the next save writes the same copy again. After a timeout the flash may still be busy: the clock's flash work then waits for a status read that says done (`rtc_flash_late`). A boot that did not load a valid copy (the flash was busy, a newer format) asks before `save` writes: "A saved configuration exists that was not loaded; overwrite?". The clock's mark write in flight finishes first (`rtc_flash_wait`). `save` blocks the main loop, as `clock set`: about 0.5 s typical on the N25Q128 (two erases, 27 pages at most), 1.8 s at most.
- **Erase** (`erase config`, asked y/n): both copies erased and read back. The running configuration stays until a reboot.
- **`show config`:** where the configuration came from (a copy, its sequence number and size, or why the defaults), unsaved changes (`config network`, `config routes`, `wg key`, `wg peer add`/`remove`, `wg keepalive`; not `config cryptokeys`), and both copies as they are now. `wg show` says whether our key is saved; `reboot` with unsaved changes says they are lost.
- **Wear:** only `save` writes: an erase of each of a copy's two sectors per save, alternating copies, 200,000 saves at 100,000 erase cycles.
- **Who can read the private key:** it is in the flash in plain text. Anyone with JTAG, a flash programmer on the board, or the UART bus master (it reads DMEM and drives `csr.flash`; an R&D tool, removed for the final product) can read it. A new key (`wg key`) and one `save` leave the previous key in the other copy until the next save: a key rotation needs two saves, or `erase config` and then `save`. A programming tool that erases the whole flash wipes the configuration and the clock's mark too.
- **Boot time** (LED1, the data plane up, RTL CPU in the co-simulation): see [4.sim](../4.sim/README.md#preload-test-uart_preload_test).

**Testing.** [`tests/config`](tests/config), on the host, with ASan and UBSan, a fake NOR flash (busy, timeouts, write protection, stuck bits, power loss) and the real `rtc.c` and `wg_session.c`: `make test` checks the CRC (zlib's known answer), save and boot round trips (no key; a key; 63 peers and 64 routes), which copy loads (none, A, B, both, a sequence wrap, the newer damaged, a newer major, a newer minor's item, a length too large), each kind of bad item, peers with gaps and their routes, a route naming its peer's number, not its entry (peers 5 and 2 in entries 1 and 2, swapped after the boot), hand-made and removed peers' encrypt routes saved and restored as drop routes, a peer with our own key before or after the identity, routes written only under the boot's one pause, a route to a gateway out of a port without an address skipped by the network the boot runs (the copy's, before or after the route, or the defaults; [#96](https://github.com/chili-chips/wireguard-fpga/issues/96)), a network not valid, the header page programmed last and once (a payload page that fails leaves the copy without a header), a valid copy not loaded (save asks), power lost at each erase and program of a save (the boot gets the old or the new copy whole, the copy that loaded is never erased, the next save works), write protection, a stuck erase, a stuck bit, no flash, a busy flash at boot (waited for, given up after 2 s), `erase config`, a save while the clock writes, a save then no question, a timed-out program that the clock's flash work waits for, saved routes out of order skipped, the later one of each pair ([#118](https://github.com/chili-chips/wireguard-fpga/issues/118)): 116 checks; then the records of three configurations byte for byte against [`cfg_ref.py`](tests/config/cfg_ref.py), written from the format on Python's zlib. `make preload` makes the RTL bench's flash image. In the RTL co-simulation: [reboot test](../4.sim/README.md#reboot-test-uart_reboot_test), [preload test](../4.sim/README.md#preload-test-uart_preload_test); end to end: `0s-save`, `11-erase` ([4.sim](../4.sim/README.md#end-to-end-wireguard-test)).

## HKDF (Noise KDF) lib
This component implements the HKDF-style key derivation function used by the
Noise protocol, as specified and used in WireGuard.

The implementation combines the existing BLAKE2s hash function with HMAC and
the Noise KDF construction to derive up to three 32-byte keys from a chaining
key and input data. The code is written in portable C and is intended for use
in bare-metal environments.

The HMAC and KDF logic is derived from the WireGuard Linux implementation and
adapted to use the local BLAKE2s component.

### Provided Functionality
- Noise-compatible HKDF (KDF) using BLAKE2s
- Derivation of up to three output keys in a single call
- Optional outputs (any output buffer may be omitted)

### Implementation Notes
- Uses BLAKE2s-256 as the underlying hash function (`NOISE_HASH_LEN = 32`).
- Implements the Noise-specific HKDF expansion (up to three outputs).
- Based on the HMAC and KDF logic used in the WireGuard Linux kernel.
- Relies on explicit memory handling suitable for bare-metal systems.
- No dynamic memory allocation.

### Testing and Validation
- This component has [**not been tested in isolation**](https://github.com/chili-chips/wireguard-fpga/tree/main/99.warmup/11.hkdf) using dedicated HKDF test vectors.
- No official Noise KDF test vectors were available at the time of implementation.
- Validated end to end since 2026-11-24: the Noise handshake built on it (`noise.c`) interoperates with Linux WireGuard (see [Noise handshake](#noise-handshake)).
- BLAKE2s is tested on hardware, and the HMAC and KDF logic follows WireGuard's.

## Noise handshake
`noise.c` is WireGuard's handshake, Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s, as in the WireGuard paper, section 5.4 [[SW1]](#sw-references): the initiation (message 1, 148 bytes), the response (message 2, 92 bytes) and the transport keys both sides derive. It builds on the libraries above: BLAKE2s for HASH and MAC, HKDF for the KDFs, X25519, ChaCha20-Poly1305.

- No I/O, no RNG: the caller passes the ephemeral key, finds the peer from the decrypted static key ([Peer lookup](#peer-lookup)) and checks the TAI64N timestamp.
- An all-zero X25519 result (a low-order public key) is refused, mac1 is compared in constant time, and the secrets are wiped.
- A bad response leaves the initiation usable: the initiator works on copies.
- mac2 and cookie replies are `cookie.c`'s ([Cookies](#cookies)); `wg_session.c` calls both. The timestamps grow also across a reboot ([Timestamps across a reboot](#timestamps-across-a-reboot)).

### Sessions: from a handshake to the data plane
`wg_session.c` runs the handshake for the firmware: the peers, the replay check, and the hand-over of the keys to the data plane. `main.cpp` gives it the UDP frames and the hardware (`wg_hw_*`: RNG, cryptokey table); the clock is `rtc.c`'s.

- **Receive.** A UDP frame to our IP and WireGuard port is a handshake message (the data plane keeps the data messages). Message 1 is checked on a scratch state. The peer is found from its static key ([Peer lookup](#peer-lookup)) right after the first X25519 decrypts it, so an unknown key costs one X25519, not two; the second, `DH(s_i, S_r)`, is cached per peer (`wg_static_static()`, 32 bytes), which also saves one in our initiation. It is computed on first use, the peer's first handshake either way, not at `wg peer add` or `wg key`: a boot that restores 63 peers does no X25519 ([#4](https://github.com/chili-chips/wireguard-fpga/issues/4)). The peer's cookie state (its cookie key: a BLAKE2s) is set up on first use too. Its TAI64N must be newer than the last one accepted from it. Only then does the peer's state change: we answer with message 2 to the source address. Message 2 must answer our pending initiation (its receiver index). Anything else is dropped and counted.
- **Handshake slots.** Our initiation in flight keeps its Noise state (268 B) in one of `WG_HS_SLOTS` = 8 shared slots, not in the peer (saves 16 KB of DMEM). A peer holds its slot from message 1 until message 2, the end of the attempt (`REKEY_ATTEMPT_TIME`), an initiation from that peer, or `wg peer remove`; the slot is then wiped. The responder needs no slot: message 1 to message 2 is one call on a scratch state. The CPU answers about 3 handshakes a second, so 8 in flight is plenty. With all 8 busy, a new attempt of ours starts without message 1 and its retransmit timer tries again (`wg show`: "initiations deferred"); initiations to us are still answered.
- **Hand-over.** A finished handshake writes a cryptokey table entry of the peer ([Session pool](#session-pool)), with the DPE paused (pause/drain): encrypt key = send key, decrypt key = receive key (one little-endian 256-bit number, as `csr.rdl`), `local_id` = our index, `remote_id` = the peer's, counters 0, and the remote MAC, IP and port the handshake came from (roaming). The entry's valid bit ([#105](https://github.com/chili-chips/wireguard-fpga/issues/105), word 0 bit 24, a byte store of its own: `ck_valid`) is cleared first and set last, so no packet ever meets half a key; a cleared entry stays invalid. The handshake's secrets are then wiped. If the DPE does not drain, nothing is written and nothing answered: the initiator retries.
- **Boot** ([#86](https://github.com/chili-chips/wireguard-fpga/issues/86)). The cryptokey table has no reset: a `reboot` or a reset of the CPU alone leaves the old sessions in it, which the new firmware does not know and would never expire. So the boot first clears every entry, all 32 words, under pause/drain (`ck_reset`), before the network is set up: 2,048 word stores, 0.17 ms of the boot with the routes below (LED1, booted, at 1.09 ms instead of 0.92 ms on the RTL CPU in the co-simulation; 2.23 ms since #4, which put `wg_session_init` and the saved configuration before it: [4.sim](../4.sim/README.md#preload-test-uart_preload_test)). In the same pause, first, it points every encrypt route at entry 0 (a drop route: no keys, the encryptor drops): such a route would outlive its session, and once a new session of another peer took its entry, that peer would get the route's traffic. It stays valid: made invalid, its traffic would take a plain or default route in clear when no saved configuration loads. Plain routes stay; a saved configuration then sets the routes exactly as saved ([Configuration in flash](#configuration-in-flash)). A DPE that does not drain after three tries (a port that takes no frame) is cleared all the same, with PAUSE held, and the console says so in one line. Every entry's valid bit is cleared first (64 byte stores, [#105](https://github.com/chili-chips/wireguard-fpga/issues/105)), then the words: a packet in flight that meets an entry being cleared is dropped (counted, `tx_nosession`), never sent under a partly cleared key. The RTL co-simulation checks it (`cosim-reboot`, [4.sim](../4.sim/README.md#reboot-test-uart_reboot_test)).
- **Indices.** Random upper bits and the entry in the low 6 bits, as the disassembler expects; never one the peer still uses.
- **Clock.** The timestamp is `rtc_now_tai64n()` ([#30](https://github.com/chili-chips/wireguard-fpga/issues/30)): strictly increasing, also across a reboot while the flash works. `wg_set_time()` (`clock set`) only moves it forward.
- **Cookies.** Every message 1/2 is checked before any DH work: mac1 always; under load, mac2 too, and without a valid one the sender gets a cookie reply (message 3) instead. A cookie reply to our message 1/2 is kept for our next one to that peer, not answered at once. Every message 1/2 we send gets `wg_cookie_add_mac2()`. **Load** ([#81](https://github.com/chili-chips/wireguard-fpga/issues/81)), as the Linux driver: under load while handshake messages come faster than the CPU answers them, and for 1 s after. Linux measures its queue; we have none, so a rate: more than `WG_LOAD_MAX` = 2 messages with a valid mac1 within 1 s (cookie replies included). One answered initiation costs 23.6 M cycles, 295 ms at 80 MHz (rv32 ISS with the measured eduBOS5 timing, mul 8 cycles), so the CPU answers 3 a second at most; 2 keeps handshakes under two thirds of it. `wg load on|off` forces it, `wg load auto` (the default) detects it. `wg_now_seconds()` (the cookie ages) is the monotonic clock's seconds (`rtc_mono`): no clock jump moves it, so a cookie cannot look newer than it is.
- **Not done yet.** The endpoint MAC is entered by hand or learnt from its handshake, not looked up in the [neighbor table](#ports-arp-and-the-neighbor-table).

CLI:

| Command | What |
|---|---|
| `wg key` | set our private key (base64), or make one from the on-chip TRNG (its entropy not yet measured on hardware: for production, import a key from `wg genkey`); prints the public key. Ends every session, as Linux: their keys leave the data plane, the handshake slots are wiped; data to a peer then starts a handshake under the new key. The same key again changes nothing |
| `wg peer add` | a peer: public key, preshared key (optional), endpoint IP, port, MAC and Ethernet port (optional: else learnt from its first handshake; the port prompt offers WireGuard's own, `WireGuard on eth`) |
| `wg peer remove` | a peer: its entries cleared, its routes to entry 0 (dropped); also when the data plane does not drain |
| `wg initiate` | send message 1 to a peer (the retransmit timer resends it) |
| `wg keepalive` | a peer's persistent keepalive interval, s (0 = off, the default) |
| `clock` | the time, the mark, the boot count, the flash ID and the last record written |
| `clock set <unix>` | the handshake clock, Unix seconds, only forward ([Timestamps across a reboot](#timestamps-across-a-reboot)) |
| `flash id` | read the flash's JEDEC ID again |
| `save`, `show config`, `erase config` | the configuration in the flash ([Configuration in flash](#configuration-in-flash)) |
| `wg show` | our public key (saved or not), the peers (current, next and old entry, session age, last handshake, send and receive, the timer state), the pool (free of 63, switches, retired, in place), the handshake slots (free of 8, initiations deferred), the handshake, timer (keepalives sent and received), cookie, load and drop counters |
| `wg load [on\|off\|auto]` | under load (mac2 required): forced on or off, or detected from the rate (auto, the default); no argument: show it |
| `version` | the hardware version and build options |
| `debug` | toggles a console line for each frame the CPU sends or receives (protocol and length) |

**Testing.** [`tests/wg_session`](tests/wg_session), on the host:
- `make test` drives a peer with `noise.c` against `wg_session.c`: answers, replays and older timestamps, unknown peers, a busy data plane, our initiation, a replayed or misdirected message 2, cookie replies both ways (under load, mac2 from the right and the wrong port), and the table entry written (keys, indices, addresses), the clock only set forward (`rtc_host.c` stands in for `rtc.c`), load detection (on above the rate, off 1 s after, `wg load off|on`), the X25519 calls (counted with `--wrap`: one for an unknown key), and the timers on a fake clock (`rtc_host_advance_ms`) and fake counters: nothing when idle, a keepalive after 10 s of receive-only (its counter from `send_cnt`, `send_cnt` + 1, the peer opens it), a rekey when sending at 120 s, retransmits at 5 s + jitter, the keys rejected at 180 s, giving up at 90 s, a cookie reply then a retransmit with mac2, no rekey as responder, the persistent keepalive, a session with only persistent keepalives rekeyed by its first keepalive after 120 s (message 1 in the same poll), a clock jump of months (a busy boot's retry) that no timer sees, timers that never read the clock (they run before its flash work is done), a clock set that does not end a load. The [session pool](#session-pool) on fake routes: the responder's first session sends nothing before confirmation; a responder rekey keeps sending on the old entry until the first data on the new one; an initiator rekey switches on message 2 and sends a keepalive; the old entry decrypts until retired, a late packet keeps it; a full pool goes in place and counts it; 63 peers, all with sessions. The handshake slots: 8 initiations in flight, a 9th deferred until a slot frees at its retransmit, an initiation to us answered with all busy, every slot freed (and wiped) on message 2, an initiation from the peer, removal and giving up. Keepalives to us ([below](#keepalives)): one confirms a pending responder session, its counter goes into the window (in order and late), a replay, a bad tag, an unknown index, an entry without a session, `REJECT_AFTER_MESSAGES` and a busy data plane are dropped and counted; a replayed keepalive pauses once (the copy none), one older than the window none, one the decryptor took first is dropped under the pause, a 4-byte type-4 message is dropped; it arms no keepalive of ours, but data in the same poll does; a peer that answers only with keepalives gets no new handshake at 15 s (one once they stop); on our initiation the responder's keepalive on the old keys makes us confirm again, one on the new keys stops that; a removed peer's keepalives find no session. The static-static DH on first use (none at `wg key`, `wg peer add`, `wg_peer_add_at`; one at the first handshake), `wg_peer_add_at` and `wg_set_identity` (no X25519; a handshake to it works). A data plane that does not drain: the old entry, the current one and a next one never switched to still lose their keys at their `REJECT_AFTER_TIME`, once each, no retries; `wg peer remove` goes through. `wg key`: the current, old and pending sessions cleared, a handshake slot wiped, a late message 2 dropped (no slot), then message 1 under the new key; the same key again changes nothing. The message limits on hand-set counters: `send_cnt` at `REKEY_AFTER_MESSAGES` rekeys (also as responder), `send_cnt` or `recv_cnt` at `REJECT_AFTER_MESSAGES` rejects, one under them does not. Entries by hand (`wg_entry_claim`): a claimed entry leaves the pool, a rekey takes another, a peer's entry is refused and named, a released one is back in the pool. 254 checks.
- `make interop` runs both parts of the kernel test above, through `wg_session.c`: the keys it writes to the table decrypt the kernel's data packets, and encrypt ours. Part A: the kernel's ping confirms our responder session. Part B: the kernel takes our keepalive after message 2, a rekey switches to a new entry and the kernel's next echo reply decrypts with it, and it takes a keepalive the timers build. Both pass (2026-11-27).

### Timers
The WireGuard timers (paper section 6, [#80](https://github.com/chili-chips/wireguard-fpga/issues/80)) run in `wg_session_timers()`, which the main loop calls; every 200 ms it polls each peer and never waits. No new hardware: the data plane encrypts and decrypts, and the firmware sees the traffic in the counters of the peer's cryptokey table entry. `send_cnt` moved: data sent. `recv_cnt` or `recv_win` moved: data received. Keepalives come to the CPU ([below](#keepalives)): received, but not data. The constants, named as in the protocol, are in `wg_session.h`.

- **Rekey.** The initiator of the session starts a new handshake when it sends and the session is `REKEY_AFTER_TIME` (120 s) old, and once on receive at 165 s (`REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT - REKEY_TIMEOUT`). Either side does after `REKEY_AFTER_MESSAGES`, and when it sent data and got nothing back for 15 s.
- **Retransmit.** An unanswered initiation goes again after `REKEY_TIMEOUT` (5 s) plus 0 to 333 ms of jitter, a new message 1 each time, with mac2 once a cookie reply came. After `REKEY_ATTEMPT_TIME` (90 s) it gives up; data to the peer starts a new attempt.
- **Reject.** At `REJECT_AFTER_TIME` (180 s), or a counter at `REJECT_AFTER_MESSAGES`, the keys leave the data plane: the entry is cleared under the pause/drain handshake (valid clear, keys zero, `local_id` 0, so no receiver index matches). This is never refused (`wg_hw_clear`; also for an old or next entry, `wg peer remove` and `wg key`): when the DPE does not drain (a port that takes no frame), the entry is cleared all the same with PAUSE held, as at boot, valid bit first, so a packet in flight is dropped, never sent in clear. `wg show` counts these (`Keys removed without a drain`), and the console says once that the data plane does not drain, and once when a later pause drains again (not inside a prompt). The background's pauses (the sessions', the neighbor table's) share that note and say nothing else; while the data plane does not drain, they try a drain at most every 5 s and fail at once between, so the CLI does not stall. The CLI's own writes say their error once. Since a port without link drops what it cannot send ([1.hw](../1.hw/README.md#ethernet-port-without-link)), the data plane should always drain; the note is a fail on the board. A next session that never got switched to (the switch's pause did not drain) also goes at its own `REJECT_AFTER_TIME`. Data from the peer is dropped until a new handshake. What the routes still send to that entry the encryptor drops (no session), but counts in `send_cnt`: data to the peer then starts a handshake, as for a peer that never had a session.
- **Keepalive.** Data received and nothing sent for `KEEPALIVE_TIMEOUT` (10 s): the CPU sends a transport message with an empty payload. Under the pause/drain handshake it takes the counter from `send_cnt` and writes `send_cnt + 1` back, so the encryptor never reuses it; it encrypts with its copy of the session's send key (wiped with the session) and sends through the CPU TX path, as the handshake messages. `wg keepalive` sets a persistent keepalive per peer (0 = off): a keepalive after that many seconds without a packet either way. The initiator also sends one right after message 2, so the responder can switch at once ([Session pool](#session-pool)). Until data comes on the new session, it sends it again, at most every `REKEY_TIMEOUT`: when the first did not go out (the DPE did not drain), or when the responder still sends on the old keys (the keepalive was lost). After each keepalive the rekey rule runs as after data (Linux's `keep_key_fresh`): as initiator at `REKEY_AFTER_TIME`, so a session that carries only persistent keepalives is rekeyed every 2 minutes, not rejected at 3.
- **Per peer, on its current session.** The session age and the counters are the current entry's; data on its next or old entry counts as received.
- **Keepalives in.** A keepalive from the peer counts as received, as in Linux: it stops the 15 s new-handshake timer and the confirmation keepalives, and confirms a responder session. It is not data: it arms no keepalive of ours, so two peers never answer each other's keepalives.
- **Clock.** `wg_timer_ms()`: `rtc_mono`, the clock less all its jumps (`clock set`, a busy boot's retry to the mark), so no jump fires a timer.

### Keepalives
A keepalive is a transport message with an empty payload: the tag alone ([#92](https://github.com/chili-chips/wireguard-fpga/issues/92)). The core gives no plaintext for it, so the data plane hands it to the CPU, with the outer headers, when its receiver index matches an entry ([1.hw](../1.hw/README.md#receiver-index-from-a-wireguard-packet-to-its-peer)). `wg_session_rx()` takes it:
1. **Session.** The entry from the index's low 6 bits; its `local_id` must match, and the entry must hold a session of a peer (cur, next or old). Else: dropped, unknown.
2. **Replay.** The counter against the entry's window as read without a pause (`wg_hw_counters`, twice; a torn read is not trusted): `REJECT_AFTER_MESSAGES`, seen, or older than 64. The window only moves forward, so that is final: dropped, replayed, with no pause and no tag check.
3. **Tag.** ChaCha20-Poly1305 over nothing, under the session's receive key, nonce 4 zero bytes and the counter. The firmware keeps a copy of each entry's receive key (32 bytes per entry, 2.3 KB in all), set at install and wiped when the entry is cleared, as it keeps the send key for its own keepalives. A bad tag: dropped, invalid.
4. **Counter.** Checked again under one pause/drain (`wg_hw_recv_update`), as the decryptor does (the data plane may have moved the window since), and written back with the same bit meaning ([#79](https://github.com/chili-chips/wireguard-fpga/issues/79)). Now a replay: dropped, replayed. Not drained: dropped, data plane busy.
5. **Received.** On the next entry it confirms the responder's session (the switch at the next poll); on the current one the responder's confirmation of ours (no more confirmation keepalives); on the old one, while we wait for that, our keepalive was lost (sent again). The next poll counts it as received ([Timers](#timers)). No roaming: the endpoint changes only with a handshake, as for data.

`wg show` counts keepalives sent and received, and the drops. Only an authenticated keepalive with a new counter costs a pause: a replayed one costs two counter reads, a forged one also a ChaCha20 block and a Poly1305 of 16 bytes. The CPU FIFO bounds how many reach the CPU. A peer with the key could still slow the data plane down with a flood of keepalives, each a pause; as the handshakes, they go through the CPU.

### Session pool
A cryptokey table entry holds one session, not one peer ([#85](https://github.com/chili-chips/wireguard-fpga/issues/85)). The firmware's peers (up to 63: keys, endpoint, timers) are separate from the 63 usable entries (entry 0 is never used). Each peer has a current entry, at most one next and one old entry. The free entries form the pool.

**Why.** A rekey needs two sessions at once. The old keys must still decrypt what is in flight. The responder must not send under the new keys before the initiator has shown it has them (key confirmation). With one entry per peer, the new keys replaced the old ones: packets in flight were dropped, and the responder sent before confirmation.

**Lifecycle.**
1. **Allocate.** `wg peer add` takes the peer's current entry from the pool, with zero keys. A new session takes a free entry; its `local_id` is random upper bits with the entry in the low 6.
2. **Install.** Keys, indices, endpoint and zero counters, under pause/drain. Its peer tag (`local_port.tag`) is the peer's current entry, where the routes point; a cleared entry's is 0. The new entry decrypts at once.
3. **Confirm.** Initiator: message 2. Responder: the first transport packet on the new entry, seen as its `recv_cnt` or `recv_win` moving (the 200 ms timer poll), or a keepalive on it ([Keepalives](#keepalives)).
4. **Switch.** The peer's routes are repointed to the new entry (`peer_idx`), all under one pause. Every entry of the peer gets the new entry as its peer tag in the same pause, so data on the next or old entry passes the AllowedIPs check after decryption. The initiator then sends a keepalive, which confirms the session to the responder.
5. **Retire.** The old entry still decrypts, as Linux keeps the previous keypair: a responder whose confirmation was lost still sends on the old keys. At the next switch or at its `REJECT_AFTER_TIME`, its keys and `local_id` are zeroed and it goes back to the pool. A new session that finds the pool empty reclaims an old entry first: the peer's own, else the one with the oldest session (what is still in flight on it drops).

**Initiator and responder.** WireGuard has the initiator send first. Until confirmation, the responder sends on its old entry. A responder with no session sends nothing: the peer's routes stay on its keyless current entry, where the data plane drops and counts. An initiator with no session installs into that entry directly: there is nothing to keep.

**No session.** A peer's routes always point at its current entry. With no session there (valid clear: never a session, or `REJECT_AFTER_TIME`), the encryptor drops but counts in `send_cnt`, and that starts a handshake ([Timers](#timers)).

**Routes.** `config routes` with Encrypt 1 and a WireGuard peer's number as the peer index: the route becomes that peer's, and its `peer_idx` follows the peer's current entry. Other routes keep the value entered (hand-made entries). `show routes` shows both. `wg peer remove` points the peer's routes at entry 0, which has no keys. The data plane takes the first valid entry that matches, so the order is the operator's: more specific routes first, a default route last. `config routes` keeps it ([#118](https://github.com/chili-chips/wireguard-fpga/issues/118), `net_route_place`): it refuses a route that an earlier valid entry holds (it would never match), one that holds a later valid entry (that one would never match), a duplicate prefix, and a mask that is not contiguous, and names the entries where the route would fit. It sorts nothing: every index the firmware and the saved configuration use stays as entered. Freeing an entry (Valid 0) is always allowed.

**Auto-place.** The entry index may be left empty (or `auto`): after the fields, the CPU picks a free entry in order for the route and prints it ("Entry 32 picked (in order).", `net_route_auto`). Entries never move; a typed index is checked as above. It takes the longest run of free entries in the in-order range, and in it the place of the prefix length: a /32 at the run's start, a /0 at its end, a /16 half-way. So room stays before the route for more specific ones and after it for less specific ones. On an empty table: 10.0.0.0/16 goes to 31; then 0.0.0.0/0 to 63 (after 31); 10.0.1.0/24 to 7 (before 31); 10.0.0.0/8 to 54 (between 31 and 63). Taking the first free entry instead puts the /16 at 0, and no /24 inside it fits any more. No free entry in the range: refused, naming the entries it must come after and before, and the range all taken. Measured on the host: 32 routes of a tree in random order are all placed in 199 of 200 orders; a full 64 (a tree, or random prefixes) about 59 of 64 (`tests/network` prints both).

**Full pool.** With no free entry and no old entry to reclaim, a new session goes over the current entry, as before the pool: packets in flight are dropped, and for that rekey the responder sends before confirmation. `wg show` counts these ("in place").

**Limits.**
- Every peer holds a current entry, so the pool has 63 - peers - (next and old entries) free. With 63 peers, every rekey is in place.
- An unconfirmed responder session blocks our own initiation for `REKEY_TIMEOUT`; after that ours takes its entry, but its keys stay until our message 2. Data on it still confirms it (and ends our attempt); if our attempt ends without message 2, it waits again. Never confirmed, it goes at `REJECT_AFTER_TIME`.
- `config cryptokeys` writes entries by hand, each with itself as its peer tag. It takes the entry out of the pool first (`wg_entry_claim`), so no session gets it; an entry a peer's session holds is refused ("Entry held by WireGuard peer N's session"). Written with no key, the entry goes back to the pool. It clears the entry's valid bit for the writes and sets it when the entry has a key (encrypt or decrypt not all zero); `show cryptokeys` shows it.
- Cost: about 6 KB of DMEM (two more sessions per peer) and 3.3 KB of IMEM.

### Testing with Linux wireguard-tools
[`tests/noise`](tests/noise) runs on the host (Linux or WSL), with ASan and UBSan:

```
cd 2.sw/tests/noise
make test       # noise.c against noise_ref.py, byte for byte
make interop    # noise.c against the Linux kernel's WireGuard
```

**`make test`** builds both messages and the transport keys from fixed keys, and compares them byte for byte with [`noise_ref.py`](tests/noise/noise_ref.py). That is a second implementation, written separately from the paper on Python's `hashlib` and pyca/cryptography [[SW3]](#sw-references). It also flips each bit position of both messages, and tries a wrong preshared key and a wrong responder: all are refused. With a valid mac1 it tries a bad AEAD, all-zero (low-order) keys, a replayed response and calls out of order: all are refused, and a rejected initiation leaves the handshake state and its outputs untouched. It prints `PASS <n> checks, <m> failed`.

**`make interop`** checks the handshake against the Linux kernel's WireGuard [[SW2]](#sw-references). A shared misreading of the spec would pass `make test`, but not this. It needs `wireguard-tools` and the `wireguard` module loaded, once:

```
sudo apt install wireguard-tools && sudo modprobe wireguard
```

After that, no root is needed: [`run_interop.sh`](tests/noise/run_interop.sh) runs in its own user and network namespace (`unshare -rn`). There it sets up `wg0` (10.0.0.1, UDP 51820) with a fresh key and our public key and preshared key as its peer. [`wg_interop.c`](tests/noise/wg_interop.c) is the other end, 10.0.0.2 on UDP 40000:

| Part | Who starts | What is checked |
|---|---|---|
| A | the kernel, by `ping 10.0.0.2` | our responder accepts the kernel's initiation and answers; the kernel's ping then decrypts with our receive key |
| B | us | the kernel accepts our initiation and answers; our ping through the tunnel gets the kernel's echo reply, which decrypts with our receive key |

Both parts pass (2026-11-24, kernel 6.18 in WSL2, wireguard-tools 1.0.20210914).

## Cookies
`cookie.c` is WireGuard's DoS defence for the handshake (WireGuard paper, section 5.4.7 [[SW1]](#sw-references)). A responder under load does no DH work for a message 1 or 2 without a valid mac2. It sends a cookie reply (message 3, 64 bytes) instead. The cookie is `MAC(secret, ip || port)`, so only a sender that receives at that address can use it. The secret is redrawn every 2 minutes.

- **Responder** (one `wg_cookie_checker_t`): `wg_cookie_validate()` checks mac1, then mac2 when under load (the caller's bool, [#81](https://github.com/chili-chips/wireguard-fpga/issues/81)). On `WG_COOKIE_SEND_REPLY`, `wg_cookie_create_reply()` builds message 3: the cookie encrypted with XChaCha20-Poly1305 under `HASH("cookie--" || our public key)`, a random 24-byte nonce, AAD = the message's mac1.
- **Initiator** (one `wg_cookie_t` per peer): `wg_cookie_add_mac2()` on every message 1/2 sent, after mac1. `wg_cookie_consume_reply()` takes a cookie that answers the last mac1 sent, once. The cookie is used for 115 s: 120 s less 5 s for latency, as in Linux.
- `xchacha20poly1305.c`: HChaCha20 plus the ChaCha20-Poly1305 lib, per draft-irtf-cfrg-xchacha [[SW4]](#sw-references).
- Time comes from `wg_now_seconds()`, in `wg_session.c` (the monotonic clock's seconds, `rtc_mono`, [#30](https://github.com/chili-chips/wireguard-fpga/issues/30)). Random bytes come from `random_32bytes()`, one call site ([#2](https://github.com/chili-chips/wireguard-fpga/issues/2)). Compares are constant-time, and the secrets are wiped.

**Testing.** [`tests/cookie`](tests/cookie), on the host, with ASan and UBSan:
- `make test` checks the draft's HChaCha20 and AEAD vectors, and compares XAEAD outputs, a cookie reply and mac2 on messages 1 and 2 byte for byte with [`cookie_ref.py`](tests/cookie/cookie_ref.py) (from the specs, on `hashlib` and pyca/cryptography). It also covers tampered replies, a reply to an older mac1, the wrong IP or port, the time limits on both sides (120 s secret, 115 s cookie) and a clock wrap. 271 checks.
- `make interop` runs against the Linux kernel's WireGuard, as in `tests/noise`. Part C floods the kernel with initiations (one sender per CPU) until it is under load. Our initiator opens the kernel's cookie reply, and our next initiation with mac2 gets a response while the kernel is still under load. In part D we play the responder under load: the kernel takes our cookie reply, and its retransmit 5 s later has a valid mac2. Both pass (2026-11-25, kernel 6.18 in WSL2).

## Console
The CLI reads the UART without waiting ([#102](https://github.com/chili-chips/wireguard-fpga/issues/102)). `uart_recv()` (`uart.c`) takes what the RX FIFO holds, at most its depth a call (`csr.hw_cfg.uart_rx_awidth`, from `top`), echoes it, and returns a line once it ends; the main loop runs between the calls. A command's prompt (`ask()`) runs the main loop's work while it waits (`uart_ask`, `main_work`), so the commands stay sequential code. The WireGuard timers, the clock's flash work, the neighbors' ages and the CPU's frames go on while a line is half typed or a prompt stays open.

- **Editing:** CR, LF or CR LF ends a line (echoed as CR LF). BS or DEL takes back a character. A line holds at most 46 characters (a base64 key is 44); more are dropped. Other control bytes (SOP `0x12`, a UART bus session; TAB, NUL) and ESC sequences (arrow and function keys: `ESC [ ... final`, `ESC O x`) are dropped, not echoed.
- **Lost input:** a byte into the full RX FIFO is lost and sets `csr.uart.rx.oflow`, which stays until the next read of `csr.uart.rx`. Every read checks it. The line is dropped and `input lost` printed; then all input is dropped until none came for 1200 byte times (104 ms at 115200; the time base from `csr.hw_cfg.uart_tick_clks`), so the rest of a paste does not run as commands or answers, also one a terminal sends in chunks (a per-line delay, USB-serial buffering). Then the prompt again, on a line of its own: type the line again.
- **Other output** (a debug line, a note), inside a line or at an empty one: the prompt's whole line (a field's name too) and the line so far are shown again below it. The clock's boot notes wait for an empty line at the main prompt.
- **Secrets:** the editor's line buffer is wiped once the line is handed over or dropped, so a typed key does not stay in DMEM; the echo is not kept either. What was sent (kept for the prompt's line) is wiped at its line end, and the recorded prompt once answered: a key read back or a key's hex words in a prompt (`[xxxxxxxx]`) do not stay either.
- **A table entry can change during a prompt:** `config cryptokeys` reads its entry again and writes nothing if it changed (a session installed in it, its keys rejected): "Entry changed during the prompts; not written." `config routes` takes the peer's current entry as it writes.
- **The RX FIFO** holds 64 bytes, 5.6 ms at 115200 baud: more than a flash step or a slot scan. A handshake (200-300 ms), `clock set` (up to 2 s), `save` (0.5 s, 1.8 s at most) or `erase config` still blocks the main loop: a paste then may lose bytes, and the console says so.
- **Tests:** `tests/console` (host, `make test`): partial lines, backspace, CR / LF / CR LF, the line limit, SOP, control bytes and ESC sequences, overflow and the quiet wait (also a paste in chunks), the wipes, the prompt line shown again, `uart_ask` running the work. The end-to-end co-simulation keeps `config cryptokeys` prompts open while `REJECT_AFTER_TIME` clears the entry (`5d-prompt-guard`), and overflows the FIFO on purpose (`9-input-lost`, [4.sim](../4.sim/README.md#end-to-end-wireguard-test)).

## Memory
The CPU runs from block RAM: IMEM (code and constants, the initial `.data`) and DMEM (data, the 4 KiB stack at its top). Their sizes are set in one place, [`soc_pkg.sv`](../1.hw/ip.infra/soc_pkg.sv) (`IMEM_BYTES`, `DMEM_BYTES`): `top.sv` builds the memories from it, `MakefileSW` gives it to the linker script, `MakefileCSR` to the memory map, and `imem.INIT.py`, `imem.UART.py` check the image against it. The linker stops on either overflow ("IMEM overflow", "Stack overflow").

| | Size | RAMB36 | Used (2026-12) |
|---|---|---|---|
| IMEM | 96 KiB | 24 | 89,712 B (91%) |
| DMEM | 48 KiB | 12 | 41,976 B with the stack (85%) |

The two were 64 KiB each until the code outgrew its half (#82 took it to 94%), then 72 and 56 KiB, then 80 and 48 KiB, then 96 and 48 KiB for #4 (the configuration in flash, about 10 KB of code with its CLI): 144 KiB, 36 RAMB36. Code is the tighter one.

The deepest call path takes 2,736 B of the 4 KiB stack (each function's frame along its calls, from the disassembly): a `config cryptokeys` prompt waiting in `ask()` while `main_work` answers a handshake (X25519). Before `ask()` ran the main loop's work ([Console](#console)): 2,144 B. `save` takes about 0.9 KB (its 256-byte page buffer included), `show config` 0.7 KB. Measured on the RTL CPU in the co-simulation (the lowest `sp`, 2026-12): 1,088 B in the reboot test (the boots, `config cryptokeys`, `config routes`, `config network`, `save`, `erase config`), 1,008 B with the full saved configuration (its boot, `wg show` of 63 peers); the handshake paths above do not run there (no X25519 on the RTL CPU). DMEM has 7,176 B free beside the 4 KiB stack.

**CI** ([`firmware.yml`](../.github/workflows/firmware.yml)): builds the firmware as shipped (xPack `riscv-none-elf-gcc` 15.2.0-1, `-Os`) and fails if `main.bin` or `imem.INIT.vh` differ from the committed ones (the build is reproducible, so a difference means a stale image); runs `check-image-secrets.sh`. [`fw-lite.yml`](../.github/workflows/fw-lite.yml) runs [`run-fw-qa.sh`](../3.build/sw_build/run-fw-qa.sh) (qa-kit) once: it builds at `-Os`, `-O1` and `-O2` (`IMEM_BYTES=1048576` for `-O1` and `-O2`: sizes only) and runs the host suites in `tests/*` without sanitizers and with ASan + UBSan, every finding fatal (each suite's Makefile takes `OPT`, default `-O1`); its static checks (cppcheck, clang-tidy, clang-format) report only until the findings are cleared (`FW_GATE_STEPS`).

## Ports, ARP and the neighbor table
Each Ethernet port is an interface of its own, as on a router: its own IPv4 address and subnet, and its own MAC (`config network`; `net_config_t`).

- **Addresses.** A port answers ARP only for its own address, and sends from it: its ARP requests and replies, a ping's answer. It learns a neighbor only from its own subnet. A port with address 0.0.0.0 has none: it neither answers nor asks nor learns, so give every port that routes an address. The defaults: eth1 192.168.1.98/24, the others none.
- **MACs.** Port 1's is the configured MAC, port k's that MAC with its last byte + (k - 1) (`net_port_mac`): `csr.ethernet[k-1].mac`, the destination the data plane routes (a frame to another MAC is dropped) and the source of what it routes out of that port. A boot that cannot write them says so on the UART. The addresses go to the data plane too (`csr.eth_ip`): IPv4 to any of them reaches the CPU, whatever the routes.
- **Changes.** `config network` refuses a subnet mask that is not contiguous, and 0.0.0.0 with an address (every address would be on that link). When the MAC, the WireGuard address or its UDP port change, the installed sessions get them in the same pause (cryptokey words 0 to 3, the peer tag kept), so their packets do not leave from a MAC the ingress filter no longer takes. A peer that has our old MAC or port still sends to it until its next handshake.
- **`show ports`**: each port's link speed (`csr.ethernet[k].status.speed`: the MAC measures it on the RX clock, so no link reads 10 Mb/s), whether its TX clock runs (`status.tx_clk`) and its TX drops since `clear drops`.
- **WireGuard** listens on one port's address (`WireGuard on eth`; `csr.dpe.wg_ip`): the address peers reach, the source of every handshake message and keepalive, which go out of the port each peer's endpoint is on, from that port's MAC.
- **Pings** to any of the device's addresses are answered from that address, out of the port the ping came in on; through the tunnel, back into it ([below](#pings-through-the-tunnel)).
- **Gratuitous ARPs.** At boot, and for each port whose address or MAC `config network` changes, an ARP for the port's own address goes out of it, so its neighbors learn the MAC. Neighbors no longer on their port's subnet are forgotten.
- **A default route** is a routing table entry (0.0.0.0/0 and a gateway), not a setting of its own. It holds every route, so it goes last, after them ([#118](https://github.com/chili-chips/wireguard-fpga/issues/118)), e.g. entry 63 (auto-place puts it there on an empty table). A routing entry takes part only when valid (`config routes` asks last; a free entry is taken unless 0 is entered); after reset all are free, and `show routes` lists the taken ones.
- **A gateway needs an address** ([#96](https://github.com/chili-chips/wireguard-fpga/issues/96)). A port without one sends no ARP, so a route to a gateway out of it would never find the gateway's MAC. `config routes` refuses such a route (plain, valid, a gateway, out of one port with address 0.0.0.0: `net_route_unnumbered`) and says to give the port an address first. A saved one is skipped at boot, by the network the boot runs (the copy's, else the defaults): freed again under the boot's pause, so the data plane never routes by it, one console line per route, counted in `show config` ([Configuration in flash](#configuration-in-flash)). `config network` that takes an address away from a port such a route uses keeps the route running and lists it: saved, the next boot skips it. A directly connected route (gateway 0.0.0.0) out of such a port is allowed: its neighbors' entries can be written over the CSR (the benches do, a UART `BUSW` can), which ARP cannot; its misses are counted (`no_link`). Encrypt routes and routes to several ports take no neighbor step, so no address is needed. Unnumbered interfaces (RFC 1812 2.2.7, ARP from another port's address) were not taken: an address per routing port is simpler and what the rest assumes.

### The neighbor table
A packet the data plane routes goes to the MAC of its next hop: the route's gateway, or for a directly connected route (gateway 0.0.0.0) the packet's destination. The data plane looks the MAC up in its neighbor table ([Neighbor Table](../1.hw/README.md#neighbor-table-from-a-route-to-a-mac), [#82](https://github.com/chili-chips/wireguard-fpga/issues/82)). `network.c` fills it: the ARP cache is that table, 64 entries, 2-way set associative ([#94](https://github.com/chili-chips/wireguard-fpga/issues/94)): the neighbor with address `a` in set `a[4:0]`, either of its two ways, plus a copy in DMEM with what the table does not hold (port, times). `main.cpp` gives it the hardware (`net_hw_nbr_write`, `net_hw_route`, `net_hw_gateway`).

- **Learn.** The sender of an ARP to the port's address, request or reply, goes into the table; so does a new MAC of a neighbor it holds (a gratuitous ARP). Only a neighbor: its address must be on the subnet of the port the ARP came in on, so a host elsewhere cannot take the entry of one of ours or make the DPE pause for it. Not a probe (sender 0.0.0.0), a multicast MAC, one of our addresses, or a frame from the CPU port. Each change is one pause/drain; a refresh with the same MAC only restarts its age.
- **Miss.** The data plane sends a frame whose next hop has no entry to the CPU as it is. An IPv4 frame not to one of our addresses is one: `main.cpp` drops it, finds its route in the routing table (read on the CPU's port) and sends an ARP request for the next hop out of the route's port, from that port's address, at most one a second per next hop (`NET_NBR_REQ_MS`). A way of its set turns pending (the one the answer will take, below), so the data plane drops the next frames to that address instead of sending them here; with no answer in 3 s (`NET_NBR_PEND_MS`) it is cleared. The answer fills the entry; the next packet goes through. No request for a group (an Ethernet group destination; IPv4 224/4 and up; a port subnet's broadcast) or for one of our addresses. A next hop off its port's subnet (or out of a port without an address) gets no request, nobody would answer, and the request budget can be spent: a way turns pending all the same, so the frames stop at the data plane, and the firmware counts those off its subnet (`show drops`). Only neighbors in use in both ways of its set keep the frames coming: each is counted as held ([#98](https://github.com/chili-chips/wireguard-fpga/issues/98), `held`; one off its subnet only as that), shown by `show drops` and `show neighbors`.
- **Budgets.** Table writes that frames cause (learning, pending) take a token: 8 a second, 8 at once (`NET_NBR_WR_*`), so a host sending ARPs cannot keep the DPE paused. ARP requests take one too, as many (`NET_ARP_TX_*`), so a scan of many addresses sends at most 8 a second.
- **Age.** A neighbor not heard from in 4 min is asked again, every 20 s; after 5 min it is forgotten (entry invalid). Up to 4 are asked in one pass, a second apart. The clock is `rtc_mono`: not moved by `clock set` or the boot, not scaled in the co-simulation.
- **Ways ([#94](https://github.com/chili-chips/wireguard-fpga/issues/94)).** Two neighbors with the same address bits 4:0 share a set, one in each way; the data plane compares both at once. A new neighbor takes the way that holds its address, else the one that gives way most readily: a free one, a stale one (not heard from in 4 min), a pending one (another next hop's request), then of two in use the one that is no route's gateway, of two alike the older. Neighbors in use in both ways keep them against an unasked ARP: only the answer to our own request takes one, and never a route's gateway's way unless the new one is a gateway too. A third next hop of a set in use goes to the CPU (`held`), as a collision did before the table had two ways; the requests that misses send through a way in use share one interval (`NET_NBR_REQ_MS`), whatever their next hop, and a next hop that is no gateway gets none while both ways hold route gateways in use (its answer could not take one).
- **Boot.** The firmware clears all valid bits: a reboot of the CPU alone leaves no neighbor it does not know.
- **Clock.** The neighbors' times are `rtc_mono_ms` (`net_ms`), a hardware clock: it runs on while a CLI prompt waits, so nothing has to keep it up.
- **No bridge.** Frames the CPU does not consume end there; the firmware no longer copies them between eth1 and eth2.
- **Drops.** The data plane counts the frames it drops by reason (`csr.dpe_drops`, free-running, wrapping): sent to another host's MAC (or decrypted with a group or foreign outer destination), to a pending next hop, decrypted with an inner source its peer may not use (AllowedIPs) or not IPv4, decrypted to one of our own addresses, TTL expired ([below](#time-exceeded)), to or from an entry without a session ([#105](https://github.com/chili-chips/wireguard-fpga/issues/105)), IPv4 options longer than the data plane checks (IHL 9 to 15), and routed on with a bad IPv4 header checksum or total length ([#106](https://github.com/chili-chips/wireguard-fpga/issues/106)). `show drops` prints them since the last `clear drops`, with the firmware's counts of next hops off their subnet, of misses whose entry another neighbor in use held ([#98](https://github.com/chili-chips/wireguard-fpga/issues/98)), and of Time Exceeded sent and not sent; and per port the frames its TX dropped (`csr.eth_drops`: the TX FIFO full, no TX clock, or wiped by a TX reset at a link up or speed change). `clear drops` starts them all from 0, `held` in `show neighbors` and the TX drops in `show ports` too.

### Time Exceeded
The data plane routes IPv4 with its TTL 1 lower ([#93](https://github.com/chili-chips/wireguard-fpga/issues/93), [1.hw](../1.hw/README.md#neighbor-table-from-a-route-to-a-mac)). A packet it would route on (out of one Ethernet port or into the tunnel) with TTL 0 or 1 comes to the CPU as it is instead, at most 1000 a second (a token bucket in the data plane); one decrypted is dropped there. `net_ttl_exceeded()` (`network.c`), in the receive path before the neighbor miss, takes such a frame: IPv4 (IHL 5 to 8; more: dropped, no answer, as the data plane drops it), TTL 0 or 1, not to one of our addresses or a group, in from an Ethernet port, and a route that sends it on (`net_hw_route_on`). It is dropped; the sender gets an ICMP Time Exceeded (type 11, code 0) out of the port it came in on, to its MAC, from that port's address, TTL 64, quoting its IPv4 header and the first 8 bytes after it (RFC 792). None for a source of 0.0.0.0 or a group (a group MAC too), a later fragment, an ICMP error (types 3, 4, 5, 11, 12), a port without an address, or a datagram shorter than its header says; and at most 10 a second, 10 at once (`NET_ICMP_TE_*`): the rest are counted, not sent (`show drops`). A next hop without a MAC comes to the CPU with its TTL as it was, so the miss path never sees an expired one.

**Header checksum ([#106](https://github.com/chili-chips/wireguard-fpga/issues/106)).** The data plane drops the packets it would route on with a bad IPv4 header checksum or a total length under the header's (`show drops`: "Bad IPv4 header checksum"), and IPv4 with options longer than it checks (IHL 9 to 15, in from a port, also to us: "IPv4 options over 12 bytes"); it hands the CPU the rest unchecked (to us, a group, no route). Every CPU path that acts on a received IPv4 header checks it first (RFC 1812 5.2.2): the echo reply (`icmp_echo`, also through the tunnel) and the WireGuard receive (`wg_udp_rx`) already did; `net_ttl_exceeded` sends no Time Exceeded for a bad one (over the whole header, options too; a total length under the header's), and `net_nbr_miss` asks no ARP for one (`ipv4_hdr_ok`). Both drop it, and IHL 9 to 15 as well (`NET_IHL_MAX`).

### Pings through the tunnel
A peer can ping the device's addresses through the tunnel ([#97](https://github.com/chili-chips/wireguard-fpga/issues/97)). Decrypted traffic reaches the CPU only in two cases, each marked with its peer in `tid`, and is never answered in the clear:

- **In.** The data plane hands the CPU a decrypted ICMP echo request (IPv4 IHL 5, not a fragment, type 8 code 0) to one of our addresses, past its AllowedIPs check, with `tid` = the peer's tag (`csr.cpu_fifo.tx.control.tid`), at most 1000 a second (a token bucket of its own in `lkup_egress`, 16 at once); over it, and anything else decrypted for us, it drops and counts (`own`). A decrypted frame whose next hop has no MAC yet comes with its `tid` too. Every other frame that is neither `bypass_all` nor encrypted comes with `tid` 0, so `tid` says the frame was decrypted, and for whom (entry 0 is never a peer).
- **The reply.** `main.cpp` gives a frame with a `tid` (not `bypass_all`) to `net_tunnel_echo()` (`network.c`), and when it is not the echo to us, to `net_nbr_miss()` (an ARP request for the next hop; the frame is dropped). No ARP, ICMP, Time Exceeded or WireGuard path sees it, so nothing answers it in the clear. The echo reply (from the address pinged, TTL 255, as `net_process_icmp` builds it) goes into the data plane with that `tid` (`csr.cpu_fifo.rx.control.tid`), not `bypass_all`. The egress lookup sends a CPU frame with a `tid` on only through an encrypt route to that peer, else drops it (`src`): the reply goes back encrypted to the peer that sent the ping, never out in the clear, also if a route changed meanwhile. The `tid` is the cryptokey entry the peer's routes point at: a reply sent after a rekey moved them is dropped (`src`); the peer's next ping gets the new entry.
- **Every other frame the CPU sends** has `tid` 0: each builder sets it (`eth_raw_packet_t.tid`).

CLI: `config network` asks for each port's address and mask, the MAC, WireGuard's port and UDP port; `show network` adds each port's MAC. `config routes` asks for the entry (Enter or `auto`: the CPU picks one in order, [#118](https://github.com/chili-chips/wireguard-fpga/issues/118)), the fields, the gateway, then whether the entry is valid, and refuses a gateway out of a port without an address ([#96](https://github.com/chili-chips/wireguard-fpga/issues/96)) and a route out of order ([#118](https://github.com/chili-chips/wireguard-fpga/issues/118)); `show neighbors` lists the valid and pending entries (IP, MAC, valid word: 1 valid, 2 pending; port; age of a valid one), each with its set and way, then the misses held by neighbors in use (both ways) since `clear drops` ([#98](https://github.com/chili-chips/wireguard-fpga/issues/98)); `neighbor clear <ip>` forgets one (the way of its set that holds it in the data plane).

**Testing.** [`tests/network`](tests/network), on the host, with ASan and UBSan, the hardware faked: the ports (ARP per port, a port without an address, pings answered from the address asked, gratuitous ARPs, the MACs, a subnet change), learning and what is not learnt (also a sender off the port's subnet), misses and the request rate, pending and its timeout, a frame that was on its way, the ways ([#94](https://github.com/chili-chips/wireguard-fpga/issues/94): two neighbors of one set both held, a third: the free way, the older, a stale one, the one not a gateway, two gateways kept against a host and no request for it, requests through a way in use one a second; the misses a full set holds counted, [#98](https://github.com/chili-chips/wireguard-fpga/issues/98)), the write and request budgets (pending past the request budget, and for a next hop off its subnet), group destinations and next hops, ages, a DPE that does not drain, the address and mask checks of `config network`; the routing table's order ([#118](https://github.com/chili-chips/wireguard-fpga/issues/118): a route inside an earlier one, one before a route inside it, a duplicate, a default route before others and after them, disjoint routes in any order, a free entry, a mask not contiguous, the entries named; auto-place: the place of each prefix length on an empty table, nested routes in both orders, a duplicate, a default route with entry 63 taken, a full range, no range, and 64 routes in 200 random orders (a tree, random prefixes) and 32 of the tree's: always in order, no entry moved, a refusal only when no free entry is in order, 32 routes all placed in 95% of the orders); Time Exceeded: the answer byte for byte (from the ingress port's address, the quote with options and of a short datagram, TTL 0 and 1, into the tunnel), what is not one (TTL 2, to us, no route, a group, from the CPU, version 6, IHL 4), what is dropped unanswered (a port without an address, source 0 or a group, a later fragment, ICMP errors, a bad length), and the budget on a fake clock; pings through the tunnel ([#97](https://github.com/chili-chips/wireguard-fpga/issues/97)): never answered in the clear, the reply into the tunnel byte for byte with its `tid`, not one with `tid` 0 or 64, encrypted, `bypass_all`, to another address, an echo reply, a fragment; the next frame sent with `tid` 0. 160 checks. The end-to-end co-simulation runs it against the RTL ([End-to-end WireGuard test](../4.sim/README.md#end-to-end-wireguard-test)): `0-net` sets the ports' addresses, `2p-port` the LAN host finds and pings its gateway (eth2's address), `2d-default` it pings eth3's address, which only a default route through it covers: answered, not routed back, `2n-neighbor` a miss, the ARP request, the answer, then the packet to the LAN host's MAC; `2x-ingress` a frame to another host's MAC is dropped; `2c-collide` a second next hop in the LAN host's set: one ARP request, then packets to both go out, each to its own MAC; `2t-ttl` TTL 2 arrives with 1, TTL 1 gets a Time Exceeded, a burst meets both budgets, and through the tunnel; `2w-ping` the peer pings eth2's address through the tunnel and gets encrypted echo replies, an echo reply and a UDP packet to it through the tunnel are dropped and counted. `2g-gateway`: `config routes` refuses a gateway out of a port without an address; `2o-order` a route out of order ([#118](https://github.com/chili-chips/wireguard-fpga/issues/118)); `2o-auto` routes placed by the CPU.

## Peer lookup
The handshake responder decrypts the initiator's static public key and must find that peer. `wg_session.c` searches the peers' public keys: at most 63 compares of 32 bytes, about 25 us, next to the 295 ms of an answered handshake. `wg peer add` uses the same search to refuse a key twice.

No hash table: the SipHash-keyed `peer_map.c` it replaces (as in Linux, against hash flooding) cost 4.3 KB of DMEM plus its code to speed up a lookup that is not the bottleneck. A plain search cannot be flooded. Public keys are not secret, so `memcmp` is fine.

## Multiply timing
**The leak (fixed).** RV32I has no multiply instruction, so gcc calls libgcc's `__mulsi3`, which loops over one operand's bits up to its highest 1 bit and adds only for the 1 bits. Its time depends on the operand values. In X25519 and Poly1305 those values come from the private key, the session key and the Poly1305 key. So the response time varied with the key: an attacker who measures it over many handshakes or packets could reverse-engineer the key (a timing side-channel attack).

**The fix.** The firmware is now built for `rv32im`, so X25519 and Poly1305 multiply in eduBOS5's hardware (`PLUS_HW_MUL=1`), in a fixed number of cycles. Measured on the RTL core (`CPU=rtl`, `csr.cycle`):
- `mul`, `mulh`, `mulhsu`, `mulhu`: 8 cycles; `div`, `divu`, `rem`, `remu`: 36 cycles. The same for every operand pair tried, including 0, all ones, divide by zero and `0x80000000 / -1`.
- `poly1305_mac`, 64-byte message: 5222 cycles, the same for all 4 keys tried. Built for `rv32i` (libgcc `__muldi3`), the same call takes 36790 to 73334 cycles, depending on the key.
- The image has no libgcc multiply or divide call. `div`/`rem` appear only outside the crypto code (`main`, `uart_send_dec`).

# Software Control Flow
## Sending and receiving packets
The DPE and CPU are connected through Rx and Tx FIFOs. Here, the Tx and Rx labels are relative to the DPE, not the CPU, meaning CPU → Rx FIFO → DPE and DPE → Tx FIFO → CPU. To ensure efficient communication, we maintained the same data bus width (128 bits) on both sides of the FIFO. The Rx and Tx FIFOs are mapped to the CPU by directly mapping AXIS signals to CSR. Since the CPU operates on a 32-bit data bus, all CSR registers had to be organized as 32-bit registers. Additionally, to prevent the CPU from entering Read-Modify-Write (RMW) cycles, which would reduce the interface throughput, all register fields had to be aligned to 8 bits.

It is important to note that triggering a data transfer cycle on the AXIS interface is achieved using [single-pulse](https://peakrdl-regblock.readthedocs.io/en/latest/props/field.html#singlepulse) TVALID/TREADY signals. This frees the CPU from the requirement to synchronize the AXIS clock cycle with its instruction cycle. 

Here is the process of sending a packet from the CPU to the ETH interface (`eth_send_packet()` in `ethernet.c`). Once per packet, the CPU:
1. Reads `csr.cpu_fifo.rx.status.tready`; if it equals 1, it proceeds (since the FIFO is set to _drop-on-full_ mode, tready will always be 1).
2. Writes `csr.cpu_fifo.rx.control.tuser_dst` (1 - _eth1_, 2 - _eth2_, 3 - _eth3_, 4 - _eth4_, 7 - _broadcast_), `tuser_bypass_stage`, `tuser_bypass_all` and `tid` (0, or the peer an echo reply may leave by only, encrypted: [Pings through the tunnel](#pings-through-the-tunnel)). There is no `tuser_src`: the DPE gives a frame from the CPU the CPU's address.

Then it divides the packet into 16-byte segments, and for each segment:
1. The CPU writes `csr.cpu_fifo.rx.data_31_0.tdata`.
2. The CPU writes `csr.cpu_fifo.rx.data_63_32.tdata`.
3. The CPU writes `csr.cpu_fifo.rx.data_95_64.tdata`.
4. The CPU writes `csr.cpu_fifo.rx.data_127_96.tdata`.
5. The CPU writes `csr.cpu_fifo.rx.control.tkeep` (all ones, except in the last transfer).
6. The CPU writes `csr.cpu_fifo.rx.control.tlast` (0, except in the last transfer).
7. The CPU writes `csr.cpu_fifo.rx.trigger.tvalid = 1`.
8. If `tlast == 0`, return to step (1).

A similar process applies to receiving packets from the ETH interface (`eth_receive_packet()`). The CPU reads `csr.cpu_fifo.tx.status.tvalid`; if it is 0, it stops (the FIFO is set to _store-and-forward_ mode). Otherwise it reads `csr.cpu_fifo.tx.control` once (`tuser_src`, `tuser_bypass_stage`, `tuser_bypass_all`, and `tid`: on a frame neither `bypass_all` nor encrypted, the peer of a decrypted echo request, else 0) and then reads 16-byte segments from the Tx FIFO:
1. The CPU reads `csr.cpu_fifo.tx.data_31_0.tdata`.
2. The CPU reads `csr.cpu_fifo.tx.data_63_32.tdata`.
3. The CPU reads `csr.cpu_fifo.tx.data_95_64.tdata`.
4. The CPU reads `csr.cpu_fifo.tx.data_127_96.tdata`.
5. The CPU reads `csr.cpu_fifo.tx.control.tlast`; if it is 1, it also reads `csr.cpu_fifo.tx.control.tkeep`.
6. The CPU writes `csr.cpu_fifo.tx.trigger.tready = 1`.
7. If `tlast == 0`, return to step (1).

If we assume that each step takes 1-2 instructions (1.5 on average) and that each instruction requires 4 clock cycles, we can estimate the throughput per 16-byte segment, leaving out the once-per-packet steps: sending, 80 MHz × 128 bits ÷ (8 steps × 1.5 instructions × 4 cycles per instruction) ≈ 213 Mbps; receiving, with a cycle more for each of its 5 CSR reads (a read answers a clock after a write, [`--rt-read-response`](../3.build/README.md#csr-hal-compilation)), 80 MHz × 128 bits ÷ (7 × 1.5 × 4 + 5) ≈ 218 Mbps. Clearly, this CSR-based FIFO interface cannot be used to implement a 1G datapath through the CPU, but since the CPU will only process WireGuard handshake messages, this will be more than sufficient.

## Updating DPE registers and tables
During the initial WireGuard handshake and subsequent periodic key rotations,  the control plane must update the cryptokey routing table implemented in register memory within the CSR. Since the CSR manages the operation of the DPE, such changes must be made atomically to prevent unpredictable behavior in the DPE. One way to achieve this is by using [Write-Buffered Registers](https://peakrdl-regblock.readthedocs.io/en/latest/udps/write_buffering.html) (WBR). However, implementing 1 bit of WBR  memory requires three flip-flops: one to store the current value, one to hold the future value, and one for the write-enable signal. Therefore, we consider an alternative mechanism for atomic CSR updates based on flow control between the CPU and the DPE. Suppose the CPU needs to update the contents of a routing table implemented using many registers. Before starting the update, the CPU must pause packet processing within the DPE. However, such a pause cannot be implemented using the inherent stall mechanism supported by the AXI protocol (by deactivating the TREADY signal at the end of the pipeline), as a packet that has already entered the DPE must be processed according to the rules in effect at the time of its entry. We introduce a graceful flow control mechanism coordinated through a dedicated Flow Control Register (FCR) to address this.

![CSR flow control](../0.doc/Wireguard/wireguard-fpga-muxed-CSR-Flow-Control.webp)

The atomic CSR update mechanism works as follows:
1. When the CPU needs to update the routing table, it asserts the PAUSE signal by writing to the FCR register (i.e. `csr.dpe.fcr.pause = 1`).
2. The active `csr.dpe.fcr.pause` signal instructs the input multiplexer to transition into the PAUSED state after completing the servicing of the current queue. The CPU periodically checks the ready bits in the FCR register.
3. Once the first component finishes processing its packet and clears its datapath, it deactivates the TVALID signal and transitions to the IDLE state. The CPU continues to check the ready bits in the FCR register.
4. The processing of remaining packets and datapath clearing continues until all components transition to the IDLE state. The CPU monitors the ready bits in the FCR register, which now indicates that the DPE has been successfully paused (i.e. `csr.dpe.fcr.idle == 1`).
5. The CPU updates the necessary registers (e.g., the routing table) over multiple cycles.
6. Upon completing the updates, the CPU deactivates the PAUSE signal (i.e. `csr.dpe.fcr.pause = 0`).
7. The multiplexer returns to its default operation mode and begins accepting packets from the next queue in a round-robin fashion.
8. As packets start arriving, all components within the DPE gradually transition back to their active states.

![CSR flow control (animated)](../0.doc/Wireguard/wireguard-fpga-muxed-CSR-Flow-Control-Animated.gif)

# SW references
- **[SW1]** J. A. Donenfeld, [WireGuard: Next Generation Kernel Network Tunnel](https://www.wireguard.com/papers/wireguard.pdf), section 5.4 (the handshake); [Protocol & Cryptography](https://www.wireguard.com/protocol/); T. Perrin, [The Noise Protocol Framework](https://noiseprotocol.org/noise.html) (rev. 34)
- **[SW2]** Linux kernel [WireGuard](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/drivers/net/wireguard) and [wireguard-tools](https://git.zx2c4.com/wireguard-tools/) (`wg`): the other end of `make interop`
- **[SW3]** Python [`hashlib`](https://docs.python.org/3/library/hashlib.html) (BLAKE2s, HMAC) and [pyca/cryptography](https://cryptography.io) 50.0 (X25519, ChaCha20-Poly1305): the primitives under [`noise_ref.py`](tests/noise/noise_ref.py)
- **[SW4]** S. Arciszewski, [XChaCha: eXtended-nonce ChaCha and AEAD_XChaCha20_Poly1305](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03), draft-irtf-cfrg-xchacha-03 (test vectors: section 2.2.1, appendix A.3.1)

--------------------
#### End of Document
