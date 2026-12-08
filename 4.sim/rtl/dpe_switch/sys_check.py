# SPDX-FileCopyrightText: 2026 Chili.CHIPS
#
# SPDX-License-Identifier: BSD-3-Clause

"""dpe_switch system bench: its input frames and the output it must give,
built here from the plaintext (../wg_check.py's RFC 8439 reference),
independent of the RTL.

  sys_check.py gen PLAIN.pcap IN.pcap   the bench's input
  sys_check.py check PLAIN.pcap OUT.pcap META.txt DROPS.txt [flow]   the
      output (flow: dpe_switch PASS_AHEAD, see flow_order): each frame
      byte for byte, in order, its tuser (dst, bypass_all) and, where a
      case gives one, its tid from META
  sys_check.py perf PLAIN.pcap CASE N IN.pcap WANT.pcap   throughput input
      (make perf): N frames of CASE (enc1420, dec1420, mix1420, enc20, ...;
      alt and rpl: the core's per-packet key and nonce, see perf_frames)
  sys_check.py same OUT.pcap WANT.pcap   the output, byte for byte

The tables and addresses are tb.sv's. Two peers (entries 1, 2; 4 and 5 their
next sessions, #85); each case a frame in:
  enc    LAN plaintext to a peer's network: WireGuard to that peer, its
         send_cnt counting up (peer 1 from 2^32 - 2: across the word)
  plain  LAN to LAN: out as it came
  dec    WireGuard from a peer, inner source its own: the outer Ethernet
         header, then the inner IPv4 packet, routed by the inner destination
  hairpin  from peer 1 to peer 2's network: decrypted, then encrypted again
  hairmax  the same with a 2032-byte IPv4 packet, the most the core takes
  spoof  from peer 2, inner source peer 1's: dropped
  index  a receiver index whose upper bits do not match: dropped
  tag    a corrupted tag: dropped
  hs     a handshake: to the CPU as it came (bypass_all)
  transit  WireGuard to another host: routed as it came
  port   WireGuard to this device's address, another port: routed as it came
  arp    a WireGuard frame to us, but EtherType ARP: to the CPU as it came
  The replay window (#79): each frame from a peer has its own counter,
  counting up from 9, except in these, at the end:
  replay   a dec1 frame twice: the second dropped
  ooo      counters out of order inside the window (c+2, c, c+1): all
           through; then c once more: dropped
  old      a jump of 70 (X), then X-63 (the window's last bit): through;
           X-64, older than the window: dropped
  badtag   a bad tag at a new counter k, then a good frame at k: through
           (a failed tag marks nothing); the same at k-1, inside the window
  limit    peer 2 at REJECT_AFTER_MESSAGES (2^64 - 2^13 - 1): dropped; one
           below: through
  nokey    LAN plaintext routed to entry 3, which has no session (all-zero
           keys): dropped, twice back to back, then enc1, then once more;
           tb.sv checks entry 3's send_cnt counted all 3 (NOKEY_FRAMES)
  zerokey  on entry 6 (a local_id, all-zero keys), encrypted under the zero key,
           inner source peer 1's (tag 1): dropped, twice; tb.sv checks entry
           6's window did not move
  The rekey overlap (#85): entry 4 is peer 1's next session, entry 5 peer
  2's; each entry's peer tag is the entry its peer's routes point at (1, 2):
  next     on entry 4, inner source peer 1's: through (tag 1 = the route's)
  nexthair on entry 4, to peer 2's network: decrypted, encrypted to peer 2
  nextspoof  on entry 5 (tag 2), inner source peer 1's: dropped
  next2    on entry 5, inner source peer 2's: through
The keepalives (#92): a transport message with an empty payload, the tag
alone (outer IPv4 length 60, 74 bytes):
  ka       from peer 1: to the CPU as it came (bypass_all), tid its entry (1)
  kanext   on entry 4 (peer 1's next session): to the CPU, tid 4
  kaindex  a receiver index whose upper bits do not match: dropped
  kacut    its last 4 bytes missing, the IPv4 length still 60: dropped
  kalong   16 bytes more after the tag, the IPv4 length still 60: dropped
  kalen    the tag alone, but an IPv4 length of 76: dropped (the decryptor)
  then a dec1 frame: through
The neighbor table (#82): a frame routed out of a port as it is (plain,
dec, transit) leaves with its next hop's MAC as destination, the port's as
source (tb.sv writes NBRS and PORT_MAC); no entry for the next hop: to the
CPU as it came:
  port     to wg_ip, another port: to the CPU (one of this device's own
           addresses, csr.eth_ip: tb.sv PORT_IP)
  nbmiss   LAN to 172.16.0.74: other neighbors (172.16.0.42, .10) in both
           ways of its set (#94)
  nbway    LAN to 172.16.0.42: set 10, way 0 (the LAN host .10 in way 1)
  gw       LAN to 198.51.100.7: through the gateway 172.16.0.1 (route 5)
  decgw    from peer 1 to 198.51.100.8: decrypted, through the gateway
Ingress: every frame comes in on eth2 to eth2's MAC (PORT_MAC[2]), except:
  notus    plain, to eth3's MAC: dropped (not sent to this port)
  bcast    plain, to ff:ff:ff:ff:ff:ff: to the CPU as it came
  decnotus from peer 1, its outer header to another host's MAC: dropped
  decbcast from peer 1, its outer header to broadcast: dropped (not to the CPU)
           after the decryptor
Local: IPv4 to this device's own address (US, eth1's) goes to the CPU:
  lanus    LAN to 192.168.1.98: to the CPU (route 3 would send it to eth2)
  decus    from peer 1, its source, to 192.168.1.98: dropped (own: the device
           serves nothing through the tunnel)
  decping  from peer 1, its source, an ICMP echo request to 192.168.1.98 (#97):
           to the CPU decrypted (the outer Ethernet header, the inner
           packet as it came, TTL kept), tid 1: its peer, for the reply
  decpong  the same as an echo reply (type 0): dropped (own)
TTL (#93): every frame in carries a right IPv4 header checksum (readdr), and
every one routed on (out of one Ethernet port, or encrypted) leaves with its
TTL 1 lower and the checksum computed again here in full (ttl_dec): plain,
dec, enc (the inner packet; the outer header has its own TTL, 64), hairpin
and nexthair (once), transit, gw. Not: to the CPU (hs, arp, port, bcast,
nbmiss, lanus, ka).
  ttl1     LAN, TTL 1, to the LAN: to the CPU as it came
  ttl1enc  LAN, TTL 1, to peer 1's network: to the CPU as it came, not
           encrypted (no send counter taken)
  ttl1dec  from peer 1, inner TTL 1: dropped (ttl), never to the CPU
  ttl2enc  LAN, TTL 2, to peer 1's network: the peer gets inner TTL 1
The IPv4 header checksum (#106): a frame routed on with a bad one is dropped
(csum), before its TTL counts; one to the CPU goes as it came (the firmware
checks it):
  csum     LAN to the LAN, its checksum wrong: dropped
  csumenc  LAN to peer 1's network: dropped, not encrypted (no send counter)
  csumdec  from peer 1, its source, the inner checksum wrong: dropped
  csumttl  LAN to the LAN, TTL 1: dropped, not to the CPU
  csumus   LAN to this device's address: to the CPU as it came
  csumlen  LAN to the LAN, a total length (19) under its header's: dropped
  opts8    LAN to the LAN, IHL 8 (NOP options): routed, TTL 1 lower
  opts8dec from peer 1, inner IHL 8: routed, TTL 1 lower
  opts     LAN to the LAN, IHL 9: dropped (opts: options longer than the
           egress lookup checks)
  optsdec  from peer 1, inner IHL 9: dropped (opts)
The valid bit (#105): entries 1, 2, 4, 5, 6 and 8 valid, 3 (nokey) and 7
not:
  halfkey  entry 7: a whole decrypt key and local_id, an encrypt key all zero
           but one word, valid clear: LAN frames to it (10.4/16) dropped,
           counted in its send_cnt and tx_nosession (tb.sv checks it);
           WireGuard from it dropped (no receiver index matches), its window
           kept
  clearrace  RACE_FRAMES LAN frames to entry 8 (10.5/16), a whole session;
           tb.sv clears entry 8 as the firmware's ck_reset does without a
           drain (its valid byte, then all 32 words) while they come in
           (from the RACE_AT-th one on): the first ones out are encrypted
           under entry 8's whole key at its counters, then none (dropped,
           tx_nosession). The checker takes any such prefix
Entry 0 (#97): made valid over the CSR with a local_id, keys and a route
(10.6/16) to it; never a peer:
  entry0   WireGuard to its receiver index: dropped (no index matches)
  entry0tx LAN plaintext routed to it: dropped (tx_nosession)
tb.sv counts the drop pulses (sys_drops.txt): l2 pending src own ttl
tx_nosession rx_nosession csum opts (zerokey's frames: rx_nosession).
Exit 0 when the output is as it should be."""
import importlib.util
import os
import sys

sys.dont_write_bytecode = True  # no __pycache__ next to wg_check.py
_spec = importlib.util.spec_from_file_location(
    'wg_check', os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'wg_check.py'))
wg = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(wg)

ETH_1, ETH_2, ETH_3, ETH_4, CPU = 1, 2, 3, 4, 0
MAX_PT = 2032  # net_pkg AEAD_MAX_PT_BYTES: the longest IPv4 packet the core takes
REJECT = 2**64 - 2**13 - 1  # net_pkg REJECT_AFTER_MESSAGES: no counter from it on
RCV_CNT = 9  # the first counter of each peer's frames to us


def ip(a, b, c, d):
    return bytes([a, b, c, d])


def key(hex64):  # tb.sv's 256-bit key: the core takes byte 0 from [7:0]
    return int(hex64, 16).to_bytes(32, 'little')


US = dict(mac=bytes.fromhex('CCBACACA0001'), ip=ip(192, 168, 1, 98), port=51820)
PEERS = {  # the cryptokey table entries (tb.sv)
    # entry 0, a whole session written over the CSR: never a peer (#97)
    0: dict(mac=bytes.fromhex('020000000066'), ip=ip(192, 168, 1, 102), port=51826,
            local_id=0x5EED0080, remote_id=0xAABB0000, send_cnt=0,
            enc=key('6666555544443333' * 4), dec=key('3333444455556666' * 4)),
    1: dict(mac=bytes.fromhex('020000000099'), ip=ip(192, 168, 1, 99), port=51821,
            local_id=0x5EED0041, remote_id=0xAABBCCDD, send_cnt=0xFFFFFFFE,
            enc=key('0123456789ABCDEF' * 4), dec=key('FEDCBA9876543210' * 4)),
    2: dict(mac=bytes.fromhex('020000000077'), ip=ip(192, 168, 1, 77), port=51822,
            local_id=0x7A110042, remote_id=0x11223344, send_cnt=5,
            enc=key('00112233445566778899AABBCCDDEEFF' * 2),
            dec=key('A5A5A5A55A5A5A5A0F0F0F0FF0F0F0F0' * 2)),
    # the next sessions (#85): entry 4 of peer 1, entry 5 of peer 2
    4: dict(mac=bytes.fromhex('020000000099'), ip=ip(192, 168, 1, 99), port=51821,
            local_id=0x5EED0084, remote_id=0xAABB0004, send_cnt=0,
            enc=key('11112222333344445555666677778888' * 2), dec=key('13579BDF2468ACE0' * 4)),
    5: dict(mac=bytes.fromhex('020000000077'), ip=ip(192, 168, 1, 77), port=51822,
            local_id=0x7A110085, remote_id=0x11220005, send_cnt=0,
            enc=key('99990000AAAABBBBCCCCDDDDEEEEFFFF' * 2), dec=key('0F1E2D3C4B5A6978' * 4)),
    # entry 6: a local_id but no keys (written by hand, no session): peer 1's
    # address, tagged with peer 1's routed entry (tb.sv ZEROKEY_E); valid set:
    # the zero-key backstop
    6: dict(mac=bytes.fromhex('020000000099'), ip=ip(192, 168, 1, 99), port=51821,
            local_id=0x5EED0086, remote_id=0xAABB0006, send_cnt=0,
            enc=bytes(32), dec=bytes(32)),
    # entry 7: half written (#105): a whole decrypt key and local_id, the
    # encrypt key all zero but one word, valid clear (tb.sv HALFKEY_E)
    7: dict(mac=bytes.fromhex('020000000055'), ip=ip(192, 168, 1, 55), port=51825,
            local_id=0x5EED0087, remote_id=0xAABB0007, send_cnt=11,
            enc=key('00000000' * 7 + '00C0FFEE'), dec=key('2468ACE013579BDF' * 4)),
    # entry 8: a whole session, cleared while frames come (tb.sv RACE_E)
    8: dict(mac=bytes.fromhex('020000000088'), ip=ip(192, 168, 1, 88), port=51828,
            local_id=0x5EED0088, remote_id=0xAABB0008, send_cnt=100,
            enc=key('8877665544332211' * 4), dec=key('1122334455667788' * 4)),
}
LAN = ip(172, 16, 0, 10)  # a host behind this device (172.16.0.0/12, ETH_3)
GW_NET = ip(198, 51, 100, 7)  # behind the LAN router 172.16.0.1 (route 5, ETH_3)
GW = ip(172, 16, 0, 1)
# the neighbor table (tb.sv): next hop -> MAC, in set address[4:0] (#94)
NBRS = {LAN: bytes.fromhex('02AA0000100A'), ip(172, 16, 5, 5): bytes.fromhex('02AA00000505'),
        ip(172, 16, 0, 42): bytes.fromhex('02AA0000102A'),
        ip(192, 168, 1, 77): bytes.fromhex('02AA0000014D'), GW: bytes.fromhex('02AA00000001')}
PORT_MAC = {k: bytes.fromhex('02005E1000') + bytes([k]) for k in (1, 2, 3, 4)}  # csr.ethernet
GW_ROUTES = {GW_NET[:3]: GW}  # 198.51.100.0/24 via 172.16.0.1
NET = {1: ip(10, 1, 0, 5), 2: ip(10, 2, 0, 7)}  # in each peer's network
NOKEY_NET = ip(10, 3, 0, 9)  # routed to entry 3, no session (tb.sv NOKEY_E)
HALFKEY_NET = ip(10, 4, 0, 9)  # routed to entry 7, half written, invalid
RACE_NET = ip(10, 5, 0, 9)  # routed to entry 8, cleared under the frames
E0_NET = ip(10, 6, 0, 9)  # routed to entry 0 (never a peer)
RACE_FRAMES = 8  # tb.sv: the clear starts as the RACE_AT-th (3rd) comes in


def ipv4_fix(f):  # the IPv4 header checksum made right (over its IHL words)
    f[24:26] = b'\0\0'
    f[24:26] = wg.ipv4_checksum(bytes(f[14:14 + 4 * (f[14] & 15)])).to_bytes(2, 'big')


def with_opts(frame, ihl):  # IHL ihl: NOP options after the header, the lengths to match
    n = 4 * ihl - 20
    f = bytearray(frame[:34] + bytes([1]) * n + frame[34:])
    f[14] = 0x40 | ihl
    f[16:18] = (int.from_bytes(f[16:18], 'big') + n).to_bytes(2, 'big')
    ipv4_fix(f)
    return bytes(f)


def readdr(frame, src, dst, ttl=None):  # another IPv4 source, destination (and TTL)
    f = bytearray(frame)
    f[26:30], f[30:34] = src, dst
    if ttl is not None:
        f[22] = ttl
    ipv4_fix(f)
    return bytes(f)


def icmp(frame, itype):  # an ICMP message of type itype (code 0), not a fragment
    f = bytearray(frame)
    f[20:22], f[23], f[34], f[35] = bytes([0x40, 0]), 1, itype, 0  # DF, ICMP
    ipv4_fix(f)
    return bytes(f)


def bad_csum(frame):  # its IPv4 header checksum wrong (#106)
    f = bytearray(frame)
    f[25] ^= 0x01
    return bytes(f)


def ttl_dec(frame):  # routed on (#93): TTL 1 lower, the checksum computed in full
    f = bytearray(frame)
    f[22] -= 1
    ipv4_fix(f)
    return bytes(f)


def at_port(frame, port=2):  # sent to port's MAC (tb.sv: every frame in on eth2)
    return PORT_MAC[port] + frame[6:]


def to_nbr(frame, port):  # out of port to its next hop: its MAC, the port's
    nh = GW_ROUTES.get(frame[30:33], frame[30:34])
    return NBRS[nh] + PORT_MAC[port] + frame[12:]


def to_peer(n, cnt):  # wg_check's peer dict: this device to peer n
    p = PEERS[n]
    return dict(local_mac=US['mac'], local_ip=US['ip'], local_port=US['port'].to_bytes(2, 'big'),
                remote_mac=p['mac'], remote_ip=p['ip'], remote_port=p['port'].to_bytes(2, 'big'),
                remote_id=p['remote_id'], key=p['enc'], send_cnt=cnt)


def from_peer(n, rcv=None, dst_ip=None, port=None, ctr=RCV_CNT):  # peer n to this device
    p = PEERS[n]
    return dict(local_mac=p['mac'], local_ip=p['ip'], local_port=p['port'].to_bytes(2, 'big'),
                remote_mac=US['mac'], remote_ip=dst_ip or US['ip'],
                remote_port=(port or US['port']).to_bytes(2, 'big'),
                remote_id=p['local_id'] if rcv is None else rcv, key=p['dec'], send_cnt=ctr)


def wg_in(inner, p):  # a WireGuard data frame around an IPv4 packet
    pkt = wg.ip_packet(inner)
    return wg.wg_from_pt(pkt + bytes(wg.padded_len(len(pkt)) - len(pkt)), p)


# the frames the data plane drops, by reason (csr.dpe_drops), as scenario()
# makes them; tb.sv counts its drop pulses. clearrace's dropped ones are added
# to tx_nosession when checked (how many depends on the race)
DROP_KEYS = ('l2', 'pending', 'src', 'own', 'ttl', 'tx_nosession', 'rx_nosession', 'csum',
             'opts')
EGRESS_DROPS = {k: 0 for k in DROP_KEYS}


def scenario(plain_path):
    """[(frame in, frame out or None (dropped), dst, bypass_all)]"""
    plain = [f for f in wg.packets(plain_path) if wg.plausible(f)]
    cnt = {n: p['send_cnt'] for n, p in PEERS.items()}
    rcnt = {n: RCV_CNT for n in PEERS}  # the counter of each peer's next frame to us
    k = 0

    def pick():  # the next plaintext frame, round robin
        nonlocal k
        k += 1
        return plain[(k - 1) % len(plain)]

    def enc(n, frame):  # its WireGuard frame to peer n, at n's next count; TTL - 1
        out = wg.wg_frame(ttl_dec(frame), to_peer(n, cnt[n]))
        cnt[n] += 1
        return out

    def rcv(n):  # the counter of peer n's next frame to us
        rcnt[n] += 1
        return rcnt[n] - 1

    def dec(n, ctr, bad=False):  # a frame from peer n at counter ctr; bad: its tag
        f = readdr(pick(), NET[n], LAN)
        fi = bytearray(wg_in(f, from_peer(n, ctr=ctr)))
        if bad:
            fi[-1] ^= 0x80
            return (bytes(fi), None, 0, 0)
        return (bytes(fi), to_nbr(ttl_dec(bytes(fi[:14]) + wg.ip_packet(f)), ETH_3), ETH_3, 0)

    def dec_on(e, ctr):  # dec() on entry e, inner source peer 1's
        f = readdr(pick(), NET[1], LAN)
        fi = wg_in(f, from_peer(e, ctr=ctr))
        return (fi, to_nbr(ttl_dec(fi[:14] + wg.ip_packet(f)), ETH_3), ETH_3, 0)

    def dropped(c):  # the same frame in, nothing out
        return (c[0], None, 0, 0)

    def keepalive(e, rcv_id=None):  # an empty payload from entry e's peer
        return wg.wg_from_pt(b'', from_peer(e, rcv_id, ctr=rcv(e)))

    cases = []
    # back to back to one peer (enc1 enc1, hairpin enc2): the next packet
    # must read the count the last one wrote back. The plaintext's 1506-byte
    # frame (round robin, every 11th) lands on dec1 and on enc1
    # Then the largest hairpin (hairmax: IPv4 2032, AEAD_MAX_PT_BYTES), twice,
    # while tb.sv holds outp long: decryption waits on the encryptor, both
    # on the one core
    for kind in ('enc1', 'dec1', 'enc1', 'enc1', 'plain', 'hs', 'spoof', 'enc2', 'dec1',
                 'hairpin', 'enc2', 'index', 'transit', 'tag', 'arp', 'port', 'enc1', 'dec2',
                 'enc2', 'enc1', 'enc1', 'hairmax', 'enc1', 'hairmax', 'dec2', 'enc2'):
        f = pick()
        if kind == 'hairmax':
            big = bytearray(plain[0][:34] + bytes(range(256)) * 8)[:14 + MAX_PT]
            big[16:18] = MAX_PT.to_bytes(2, 'big')
            inner = readdr(bytes(big), NET[1], NET[2])
            cases.append((wg_in(inner, from_peer(1, ctr=rcv(1))), enc(2, inner), ETH_4, 0))
        elif kind in ('enc1', 'enc2'):
            n = int(kind[-1])
            fi = readdr(f, LAN, NET[n])
            cases.append((fi, enc(n, fi), ETH_1 if n == 1 else ETH_4, 0))
        elif kind == 'plain':
            fi = readdr(f, LAN, ip(172, 16, 5, 5))
            cases.append((fi, to_nbr(ttl_dec(fi), ETH_3), ETH_3, 0))
        elif kind in ('dec1', 'dec2'):
            n = int(kind[-1])
            fi = wg_in(readdr(f, NET[n], LAN), from_peer(n, ctr=rcv(n)))
            cases.append((fi, to_nbr(ttl_dec(fi[:14] + wg.ip_packet(readdr(f, NET[n], LAN))), ETH_3),
                          ETH_3, 0))
        elif kind == 'hairpin':
            inner = readdr(f, NET[1], NET[2])
            cases.append((wg_in(inner, from_peer(1, ctr=rcv(1))), enc(2, inner), ETH_4, 0))
        elif kind == 'spoof':
            EGRESS_DROPS['src'] += 1
            cases.append((wg_in(readdr(f, NET[1], LAN), from_peer(2, ctr=rcv(2))), None, 0, 0))
        elif kind == 'index':
            other = PEERS[1]['local_id'] ^ 0x100  # entry 1, other upper bits
            cases.append((wg_in(readdr(f, NET[1], LAN), from_peer(1, other, ctr=rcv(1))), None,
                          0, 0))
        elif kind == 'tag':
            fi = bytearray(wg_in(readdr(f, NET[1], LAN), from_peer(1, ctr=rcv(1))))
            fi[-1] ^= 0x80
            cases.append((bytes(fi), None, 0, 0))
        elif kind == 'hs':  # a handshake initiation: type 1
            fi = bytearray(wg_in(readdr(f, NET[1], LAN), from_peer(1, ctr=rcv(1))))
            fi[42:46] = (1).to_bytes(4, 'little')
            cases.append((bytes(fi), bytes(fi), CPU, 1))
        elif kind == 'transit':  # to peer 2's address, through this device
            fi = wg_in(readdr(f, NET[1], LAN), from_peer(1, dst_ip=PEERS[2]['ip'], ctr=rcv(1)))
            cases.append((fi, to_nbr(ttl_dec(fi), ETH_2), ETH_2, 0))
        elif kind == 'arp':  # WireGuard to us but for its EtherType: to the CPU
            fi = bytearray(wg_in(readdr(f, NET[1], LAN), from_peer(1, ctr=rcv(1))))
            fi[12:14] = b'\x08\x06'
            cases.append((bytes(fi), bytes(fi), CPU, 0))
        elif kind == 'port':  # to wg_ip, another port: not WireGuard; this
            # device's own address (csr.eth_ip): to the CPU
            fi = wg_in(readdr(f, NET[1], LAN), from_peer(1, port=US['port'] + 1, ctr=rcv(1)))
            cases.append((fi, fi, CPU, 0))

    # The replay window (#79), after the others (their frames stay the same)
    for kind in ('replay', 'ooo', 'old', 'badtag', 'limit'):
        if kind == 'replay':  # a dec1 frame twice
            c = dec(1, rcv(1))
            cases += [c, dropped(c)]
        elif kind == 'ooo':  # c+2, c, c+1: all through; then c again
            c = rcv(1)
            rcnt[1] += 2
            first = dec(1, c)
            cases += [dec(1, c + 2), first, dec(1, c + 1), dropped(first)]
        elif kind == 'old':  # X, X-63: through; X-64: dropped
            x = rcnt[1] + 70
            rcnt[1] = x + 1
            cases += [dec(1, x), dec(1, x - 63), dropped(dec(1, x - 64))]
        elif kind == 'badtag':  # k bad then good; k-1 (in the window) the same
            k = rcnt[1] + 1
            rcnt[1] = k + 1
            cases += [dec(1, k, bad=True), dec(1, k), dec(1, k - 1, bad=True), dec(1, k - 1)]
        elif kind == 'limit':  # peer 2: REJECT dropped, REJECT - 1 through
            cases += [dropped(dec(2, REJECT)), dec(2, REJECT - 1)]

    # No session (entry 3, all-zero keys): dropped, but counted (tb.sv)
    for kind in ('nokey', 'nokey', 'enc1', 'nokey'):
        if kind == 'nokey':
            EGRESS_DROPS['tx_nosession'] += 1
            cases.append((readdr(pick(), LAN, NOKEY_NET), None, 0, 0))
        else:
            fi = readdr(pick(), LAN, NET[1])
            cases.append((fi, enc(1, fi), ETH_1, 0))

    # No decrypt key (entry 6, valid set): a frame forged under the public
    # zero key, its inner source passing the AllowedIPs check, is dropped
    # before the core (the zero-key backstop: rx_nosession)
    for _ in range(2):
        EGRESS_DROPS['rx_nosession'] += 1
        cases.append(dropped(dec_on(6, rcv(6))))

    # The rekey overlap (#85): decrypted on a next entry, tagged with the
    # peer's routed entry, so the AllowedIPs check passes it
    for kind in ('next', 'nexthair', 'nextspoof', 'next2', 'next'):
        f = pick()
        if kind == 'next':
            inner = readdr(f, NET[1], LAN)
            fi = wg_in(inner, from_peer(4, ctr=rcv(4)))
            cases.append((fi, to_nbr(ttl_dec(fi[:14] + wg.ip_packet(inner)), ETH_3), ETH_3, 0))
        elif kind == 'nexthair':
            inner = readdr(f, NET[1], NET[2])
            cases.append((wg_in(inner, from_peer(4, ctr=rcv(4))), enc(2, inner), ETH_4, 0))
        elif kind == 'nextspoof':
            EGRESS_DROPS['src'] += 1
            cases.append((wg_in(readdr(f, NET[1], LAN), from_peer(5, ctr=rcv(5))), None, 0, 0))
        elif kind == 'next2':
            inner = readdr(f, NET[2], LAN)
            fi = wg_in(inner, from_peer(5, ctr=rcv(5)))
            cases.append((fi, to_nbr(ttl_dec(fi[:14] + wg.ip_packet(inner)), ETH_3), ETH_3, 0))

    # The keepalives (#92): to the CPU with their entry in tid, the firmware
    # checks them; malformed ones are dropped in the data plane
    for kind in ('ka', 'kanext', 'kaindex', 'kacut', 'kalong', 'kalen', 'ka', 'dec1'):
        if kind in ('ka', 'kanext'):
            e = 1 if kind == 'ka' else 4
            fi = keepalive(e)
            cases.append((fi, fi, CPU, 1, e))
        elif kind == 'kaindex':
            cases.append((keepalive(1, PEERS[1]['local_id'] ^ 0x100), None, 0, 0))
        elif kind == 'kacut':
            cases.append((keepalive(1)[:-4], None, 0, 0))
        elif kind == 'kalong':
            cases.append((keepalive(1) + bytes(range(16)), None, 0, 0))
        elif kind == 'kalen':
            fi = bytearray(keepalive(1))
            fi[16:18] = (76).to_bytes(2, 'big')
            cases.append((bytes(fi), None, 0, 0))
        else:
            cases.append(dec(1, rcv(1)))

    # The neighbor table (#82): a miss to the CPU as it came, the other way
    # of the LAN host's set (#94), a gateway route
    for kind in ('nbmiss', 'nbway', 'gw', 'decgw', 'plain'):
        f = pick()
        if kind == 'nbmiss':
            fi = readdr(f, LAN, ip(172, 16, 0, 74))
            cases.append((fi, fi, CPU, 0, 0))
        elif kind == 'nbway':
            fi = readdr(f, LAN, ip(172, 16, 0, 42))
            cases.append((fi, to_nbr(ttl_dec(fi), ETH_3), ETH_3, 0))
        elif kind == 'gw':
            fi = readdr(f, LAN, GW_NET)
            cases.append((fi, to_nbr(ttl_dec(fi), ETH_3), ETH_3, 0))
        elif kind == 'decgw':
            inner = readdr(f, NET[1], GW_NET[:3] + bytes([8]))
            fi = wg_in(inner, from_peer(1, ctr=rcv(1)))
            cases.append((fi, to_nbr(ttl_dec(fi[:14] + wg.ip_packet(inner)), ETH_3), ETH_3, 0))
        else:
            fi = readdr(f, LAN, ip(172, 16, 5, 5))
            cases.append((fi, to_nbr(ttl_dec(fi), ETH_3), ETH_3, 0))

    # Every frame so far to eth2's MAC: one that leaves as it came, too
    def to_eth2(c):
        fi = at_port(c[0])
        return (fi, fi if c[1] == c[0] else c[1]) + tuple(c[2:])
    cases = [to_eth2(c) for c in cases]

    # Ingress (#82): to another port's MAC, broadcast, a decrypted frame to
    # another host's MAC or to broadcast (dropped: never to the CPU in the
    # clear, past its source check)
    for kind in ('notus', 'bcast', 'decnotus', 'decbcast', 'plain'):
        f = pick()
        if kind == 'notus':
            EGRESS_DROPS['l2'] += 1
            cases.append((at_port(readdr(f, LAN, ip(172, 16, 5, 5)), 3), None, 0, 0))
        elif kind == 'bcast':
            fi = b'\xff' * 6 + readdr(f, LAN, ip(172, 16, 5, 5))[6:]
            cases.append((fi, fi, CPU, 0, 0))
        elif kind in ('decnotus', 'decbcast'):
            fi = wg_in(readdr(f, NET[1], LAN), from_peer(1, ctr=rcv(1)))
            dmac = bytes.fromhex('001122334455') if kind == 'decnotus' else b'\xff' * 6
            EGRESS_DROPS['l2'] += 1
            cases.append((dmac + fi[6:], None, 0, 0))
        else:
            fi = at_port(readdr(f, LAN, ip(172, 16, 5, 5)))
            cases.append((fi, to_nbr(ttl_dec(fi), ETH_3), ETH_3, 0))

    # Local (review of #82): IPv4 to one of this device's own addresses; a
    # ping through the tunnel (#97) to the CPU with its peer, decrypted
    for kind in ('lanus', 'decus', 'decping', 'decpong', 'plain'):
        f = pick()
        if kind == 'lanus':
            fi = at_port(readdr(f, LAN, US['ip']))
            cases.append((fi, fi, CPU, 0, 0))
        elif kind == 'decus':
            fi = at_port(wg_in(readdr(f, NET[1], US['ip']), from_peer(1, ctr=rcv(1))))
            EGRESS_DROPS['own'] += 1
            cases.append((fi, None, 0, 0))
        elif kind in ('decping', 'decpong'):
            inner = icmp(readdr(f, NET[1], US['ip']), 8 if kind == 'decping' else 0)
            fi = at_port(wg_in(inner, from_peer(1, ctr=rcv(1))))
            if kind == 'decping':
                cases.append((fi, fi[:14] + wg.ip_packet(inner), CPU, 0, 1))
            else:
                EGRESS_DROPS['own'] += 1
                cases.append((fi, None, 0, 0))
        else:
            fi = at_port(readdr(f, LAN, ip(172, 16, 5, 5)))
            cases.append((fi, to_nbr(ttl_dec(fi), ETH_3), ETH_3, 0))

    # TTL (#93): expired, routed on: to the CPU as it came (plain, into the
    # tunnel), dropped (decrypted); TTL 2 into the tunnel: the peer gets 1
    for kind in ('ttl1', 'ttl1enc', 'ttl1dec', 'ttl2enc', 'plain'):
        f = pick()
        if kind == 'ttl1':
            fi = at_port(readdr(f, LAN, ip(172, 16, 5, 5), ttl=1))
            cases.append((fi, fi, CPU, 0, 0))
        elif kind == 'ttl1enc':
            fi = at_port(readdr(f, LAN, NET[1], ttl=1))
            cases.append((fi, fi, CPU, 0, 0))
        elif kind == 'ttl1dec':
            EGRESS_DROPS['ttl'] += 1
            fi = at_port(wg_in(readdr(f, NET[1], LAN, ttl=1), from_peer(1, ctr=rcv(1))))
            cases.append((fi, None, 0, 0))
        elif kind == 'ttl2enc':
            fi = at_port(readdr(f, LAN, NET[1], ttl=2))
            cases.append((fi, enc(1, fi), ETH_1, 0))
        else:
            fi = at_port(readdr(f, LAN, ip(172, 16, 5, 5)))
            cases.append((fi, to_nbr(ttl_dec(fi), ETH_3), ETH_3, 0))

    # The IPv4 header checksum (#106): routed on with a bad one, dropped
    # (plain, into the tunnel, decrypted, TTL 1); to us: to the CPU as it came
    for kind in ('csum', 'csumenc', 'csumdec', 'csumttl', 'csumus', 'plain'):
        f = pick()
        if kind == 'csum':
            fi = at_port(bad_csum(readdr(f, LAN, ip(172, 16, 5, 5))))
        elif kind == 'csumenc':
            fi = at_port(bad_csum(readdr(f, LAN, NET[1])))
        elif kind == 'csumdec':
            fi = at_port(wg_in(bad_csum(readdr(f, NET[1], LAN)), from_peer(1, ctr=rcv(1))))
        elif kind == 'csumttl':
            fi = at_port(bad_csum(readdr(f, LAN, ip(172, 16, 5, 5), ttl=1)))
        elif kind == 'csumus':
            fi = at_port(bad_csum(readdr(f, LAN, US['ip'])))
            cases.append((fi, fi, CPU, 0, 0))
            continue
        else:
            fi = at_port(readdr(f, LAN, ip(172, 16, 5, 5)))
            cases.append((fi, to_nbr(ttl_dec(fi), ETH_3), ETH_3, 0))
            continue
        EGRESS_DROPS['csum'] += 1
        cases.append((fi, None, 0, 0))

    # The header's lengths (#106): a total length under the header's: dropped
    # (csum); options: IHL 8 routed, IHL 9 dropped (opts), plain or decrypted
    for kind in ('csumlen', 'opts8', 'opts8dec', 'opts', 'optsdec', 'plain'):
        f = pick()
        while kind.endswith('dec') and len(f) > 1500:  # with its options, within the core's
            f = pick()
        if kind == 'csumlen':
            g = bytearray(readdr(f, LAN, ip(172, 16, 5, 5)))
            g[16:18] = (19).to_bytes(2, 'big')
            ipv4_fix(g)
            EGRESS_DROPS['csum'] += 1
            cases.append((at_port(bytes(g)), None, 0, 0))
        elif kind == 'opts8':
            fi = at_port(with_opts(readdr(f, LAN, ip(172, 16, 5, 5)), 8))
            cases.append((fi, to_nbr(ttl_dec(fi), ETH_3), ETH_3, 0))
        elif kind == 'opts8dec':
            inner = with_opts(readdr(f, NET[1], LAN), 8)
            fi = at_port(wg_in(inner, from_peer(1, ctr=rcv(1))))
            cases.append((fi, to_nbr(ttl_dec(fi[:14] + wg.ip_packet(inner)), ETH_3), ETH_3, 0))
        elif kind == 'opts':
            EGRESS_DROPS['opts'] += 1
            cases.append((at_port(with_opts(readdr(f, LAN, ip(172, 16, 5, 5)), 9)), None, 0, 0))
        elif kind == 'optsdec':
            EGRESS_DROPS['opts'] += 1
            inner = with_opts(readdr(f, NET[1], LAN), 9)
            cases.append((at_port(wg_in(inner, from_peer(1, ctr=rcv(1)))), None, 0, 0))
        else:
            fi = at_port(readdr(f, LAN, ip(172, 16, 5, 5)))
            cases.append((fi, to_nbr(ttl_dec(fi), ETH_3), ETH_3, 0))

    # The valid bit (#105): entry 7, half written and invalid: nothing goes
    # through it either way (tb.sv: its send_cnt counted the 2 LAN frames,
    # its window kept)
    for kind in ('halfkey', 'halfwg', 'halfkey', 'halfwg', 'plain'):
        f = pick()
        if kind == 'halfkey':
            EGRESS_DROPS['tx_nosession'] += 1
            cases.append((at_port(readdr(f, LAN, HALFKEY_NET)), None, 0, 0))
        elif kind == 'halfwg':
            cases.append((at_port(wg_in(readdr(f, HALFKEY_NET, LAN), from_peer(7, ctr=rcv(7)))),
                          None, 0, 0))
        else:
            fi = at_port(readdr(f, LAN, ip(172, 16, 5, 5)))
            cases.append((fi, to_nbr(ttl_dec(fi), ETH_3), ETH_3, 0))

    # Entry 0 (#97): valid, keyed, routed to: nothing through it either way
    for kind in ('entry0', 'entry0tx', 'plain'):
        f = pick()
        if kind == 'entry0':
            cases.append((at_port(wg_in(readdr(f, NET[1], LAN), from_peer(0, ctr=rcv(0)))), None, 0, 0))
        elif kind == 'entry0tx':
            EGRESS_DROPS['tx_nosession'] += 1
            cases.append((at_port(readdr(f, LAN, E0_NET)), None, 0, 0))
        else:
            fi = at_port(readdr(f, LAN, ip(172, 16, 5, 5)))
            cases.append((fi, to_nbr(ttl_dec(fi), ETH_3), ETH_3, 0))

    # The race (#105, last): entry 8 cleared while its frames come in; the
    # ones out, a prefix, under its whole key (the 6th element: may be dropped)
    for _ in range(RACE_FRAMES):
        fi = at_port(readdr(pick(), LAN, RACE_NET))
        cases.append((fi, enc(8, fi), ETH_2, 0, None, 'race'))
    return cases


def perf_frames(plain_path, case, n):
    """Throughput (make perf): n frames of one case, [(in, out)], out None
    for a frame dropped. CASE is the kind and the inner IPv4 length, e.g.
    dec1420; all to or from peer 1, but ena, dea and alt:
      enc, dec  every frame encrypted, decrypted
      mix       encrypt and decrypt alternating
      ena, dea  the core's per-packet key and nonce (#32), with packets
                overlapping in it: enc1 enc2 enc1 ... (dec1 dec2 ...), so
                back-to-back packets have other keys, each its own counter;
                the lengths cycle through the given one, 20, a third of it
                and 64
      alt       both directions interleaved, enc1 dec1 enc2 dec2 ..., the
                lengths as ena's per direction (a bypass frame waits for the
                packets in its block's core: no overlap in a direction)
      rpl       decrypt, every frame twice (the same counter): the second
                is a replay, in the core with the first, and dropped (#79)
      byp       decrypt from peer 1 and plain frames routed to the LAN (one
                flow, its IPv4 id counting), alternating: the plain frames
                pass the decrypt packets in the core, each flow in order
      bye       the same with encrypt to peer 1: the plain frames pass the
                encrypt packets in the core (the encryptor's PASS_AHEAD)"""
    kind, size, n = case[:3], int(case[3:]), int(n)
    base = wg.packets(plain_path)[0][:34]  # Ethernet and IPv4 headers

    def inner(src, dst, length):
        f = bytearray(base + bytes((i * 7 + 3) & 0xff for i in range(length - 20)))
        f[16:18] = length.to_bytes(2, 'big')
        f = readdr(bytes(f), src, dst)
        return f + bytes(max(0, 60 - len(f)))  # Ethernet padding

    cnt = {p: PEERS[p]['send_cnt'] for p in (1, 2)}
    rcnt = {p: RCV_CNT for p in (1, 2)}
    frames = []

    def dec(peer, length):
        pkt = inner(NET[peer], LAN, length)
        f = wg_in(pkt, from_peer(peer, ctr=rcnt[peer]))  # each its own counter
        rcnt[peer] += 1
        # outer Ethernet (to the LAN host's MAC), inner IPv4
        frames.append((at_port(f), to_nbr(ttl_dec(f[:14] + wg.ip_packet(pkt)), ETH_3)))

    def enc(peer, length):
        pkt = inner(LAN, NET[peer], length)
        frames.append((at_port(pkt), wg.wg_frame(ttl_dec(pkt), to_peer(peer, cnt[peer]))))
        cnt[peer] += 1

    for k in range(n):
        lengths = (size, 20, max(20, size // 3), 64)
        if kind in ('ena', 'dea'):
            (enc if kind == 'ena' else dec)(1 + k % 2, lengths[k % 4])
        elif kind == 'alt':
            (enc if k % 2 == 0 else dec)(1 + (k // 2) % 2, lengths[(k // 2) % 4])
        elif kind in ('byp', 'bye') and k % 2 == 1:
            f = bytearray(inner(ip(192, 168, 1, 77), LAN, 64))
            f[18:20] = k.to_bytes(2, 'big')  # the IPv4 id: the frame's place in its flow
            ipv4_fix(f)
            frames.append((at_port(bytes(f)), to_nbr(ttl_dec(bytes(f)), ETH_3)))
        elif kind == 'rpl' and k % 2 == 1:
            frames.append((frames[-1][0], None))  # the frame before, once more
        elif kind in ('dec', 'rpl', 'byp') or (kind == 'mix' and k % 2 == 1):
            dec(1, size)
        else:
            enc(1, size)
    return frames


def wg_open(frame):
    """A WireGuard data frame from this device to an entry's peer: (entry,
    counter, the plaintext: the padded inner IPv4 packet), else None."""
    if (len(frame) < 58 + 32 or frame[12:14] != b'\x08\x00' or frame[23] != 17
            or int.from_bytes(frame[34:36], 'big') != US['port']
            or int.from_bytes(frame[42:46], 'little') != 4):
        return None
    rid = int.from_bytes(frame[46:50], 'little')
    n = next((n for n, q in PEERS.items() if q['remote_id'] == rid), None)
    if n is None:
        return None
    ctr = int.from_bytes(frame[50:58], 'little')
    nonce = bytes(4) + ctr.to_bytes(8, 'little')
    return n, ctr, wg.chacha20(PEERS[n]['enc'], nonce, frame[58:-16])


def wg_reseal(frame, ctr):
    """The same WireGuard data frame at another counter."""
    n, _, pt = wg_open(frame)
    nonce = bytes(4) + ctr.to_bytes(8, 'little')
    ct = wg.chacha20(PEERS[n]['enc'], nonce, pt)
    return frame[:50] + ctr.to_bytes(8, 'little') + ct + wg.aead_tag(PEERS[n]['enc'], nonce, ct)


def flow(frame):
    """A frame's flow: an IPv4 frame's 5-tuple (protocol, source and
    destination address, and the 4 bytes after the header: the UDP or TCP
    ports), else its Ethernet header; a WireGuard frame to a peer, that of
    the packet inside, per entry. dpe_switch keeps the order of the frames
    of one flow; frames of different flows may pass each other (a bypass
    frame ahead of packets in the core, dpe_wg_encryptor PASS_AHEAD)."""
    sealed = wg_open(frame)
    if sealed:
        return b'wg' + bytes([sealed[0]]) + flow(bytes(12) + b'\x08\x00' + sealed[2])
    if frame[12:14] == b'\x08\x00' and len(frame) >= 34:
        ihl = 4 * (frame[14] & 15)
        return b'ip' + frame[23:24] + frame[26:34] + frame[14 + ihl:18 + ihl]
    return b'eth' + frame[:14]


def flow_order(want, got, in_order=True):
    """Match each frame of got with the next unmatched frame of its flow in
    want; they must be equal, byte for byte. The encryptor gives each packet
    the next counter of its entry as it encrypts it: in_order, that is
    want's (frames in arrival order); else, with frames of other flows
    passing each other (a hairpin still decrypted while plaintext to the
    same peer goes ahead), the k-th frame out to an entry has the k-th
    counter want has for it (strictly rising, no gap, none twice), and its
    want frame is taken at that counter. Returns (the want index of each got
    frame, None) or (None, what is wrong)."""
    left, ctrs = {}, {}
    for i, w in enumerate(want):
        left.setdefault(flow(w), []).append(i)
        sealed = wg_open(w)
        if sealed:
            ctrs.setdefault(sealed[0], []).append(sealed[1])
    nth = {n: 0 for n in ctrs}
    order = []
    for j, g in enumerate(got):
        q = left.get(flow(g))
        if not q:
            return None, f'frame {j}: no frame of its flow left to come'
        i = q.pop(0)
        w = want[i]
        sealed = wg_open(g)
        if sealed and not in_order:
            n, ctr = sealed[0], sealed[1]
            k = nth[n]
            if k >= len(ctrs[n]) or ctr != sorted(ctrs[n])[k]:
                return None, f'frame {j}: entry {n} counter {ctr}, not its next'
            nth[n] += 1
            w = wg_reseal(w, ctr)
        if w != g:
            n = next((k for k in range(min(len(w), len(g))) if w[k] != g[k]), min(len(w), len(g)))
            return None, (f'frame {j}: its flow\'s next is frame {i}; differs at byte {n} '
                          f'(length {len(g)}, want {len(w)})')
        order.append(i)
    return order, None


def overtaken(order):  # frames that came out after a frame that came in after them
    late, first = 0, -1
    for i in order:
        late += i < first
        first = max(first, i)
    return late


def main(mode, plain_path, *paths):
    if mode == 'perf':  # perf PLAIN.pcap CASE N IN.pcap WANT.pcap
        frames = perf_frames(plain_path, paths[0], paths[1])
        wg.write_pcap(paths[2], [f[0] for f in frames])
        wg.write_pcap(paths[3], [f[1] for f in frames if f[1] is not None])
        return 0
    if mode == 'same':  # same OUT.pcap WANT.pcap [flow|overtake]: byte for byte
        # in order; flow: each flow in order; overtake: and some frame passed
        # another flow's (dpe_switch PASS_AHEAD)
        got, want = wg.packets(plain_path), wg.packets(paths[0])
        how = paths[1] if len(paths) > 1 else ''
        order, err = flow_order(want, got, how not in ('flow', 'overtake'))
        if err or len(got) != len(want):
            print(f'{len(got)} frames out, want {len(want)}: {err or "frames missing"}')
            return 1
        n = overtaken(order)
        if how == 'overtake' and n == 0:
            print(f'{len(got)} frames, each flow in order, but none passed another flow\'s')
            return 1
        if how not in ('flow', 'overtake') and n:
            print(f'{len(got)} frames, each flow in order, but {n} out of order')
            return 1
        print(f'{len(got)} frames, as they should be, each flow in order; {n} passed by '
              f'another flow\'s')
        return 0
    cases = scenario(plain_path)
    if mode == 'gen':
        wg.write_pcap(paths[0], [c[0] for c in cases])
        return 0
    want = [c for c in cases if c[1] is not None]
    race = [c for c in want if len(c) > 5 and c[5] == 'race']  # the last ones: a prefix
    got = wg.packets(paths[0])
    with open(paths[1]) as f:
        meta = [tuple(int(x) for x in line.split()) for line in f if line.strip()]
    fixed = len(want) - len(race)
    if not fixed <= len(got) < len(want) or len(meta) != len(got):
        print(f'{len(got)} frames ({len(meta)} in META), want {fixed} and fewer than '
              f'{len(race)} of the race')
        return 1
    raced = len(got) - fixed  # entry 8's frames out before its clear
    # each flow in order (frames of other flows may pass each other); the
    # frames not out are the race's last ones
    in_order = not (len(paths) > 3 and paths[3] == 'flow')  # dpe_switch PASS_AHEAD 0
    order, err = flow_order([c[1] for c in want], got, in_order)
    if err:
        print(err)
        return 1
    if in_order and overtaken(order):
        print(f'{overtaken(order)} frames out of order')
        return 1
    out = set(order)
    if any(i not in out and not (len(c) > 5 and c[5] == 'race') for i, c in enumerate(want)):
        print('a frame not out, not of the race')
        return 1
    race_at = [i for i, c in enumerate(want) if len(c) > 5 and c[5] == 'race']
    if sorted(i for i in order if i in race_at) != race_at[:raced]:
        print('the race\'s frames out are not its first ones')
        return 1
    for i, (j, g, m) in enumerate(zip(order, got, meta)):
        c = want[j]
        _, w, dst, ba = c[:4]
        if m[:2] != (dst, ba):
            print(f'frame {i}: dst {m[0]} bypass_all {m[1]}, want {dst} {ba}')
            return 1
        if len(c) > 4 and c[4] is not None and m[2] != c[4]:
            print(f'frame {i}: tid {m[2]}, want {c[4]}')
            return 1
    if len(paths) > 2:  # the drops by reason (tb.sv: sys_drops.txt)
        EGRESS_DROPS['tx_nosession'] += len(race) - raced
        with open(paths[2]) as f:
            n = [int(x) for x in f.read().split()]
        w = [EGRESS_DROPS[k] for k in DROP_KEYS]
        if n != w:
            print(f'drops ({" ".join(DROP_KEYS)}) {n}, want {w}')
            return 1
    print(f'{len(got)} frames, as they should be ({len(cases) - len(got)} dropped, '
          f'{raced} of {len(race)} out before the clear race; drops counted: {EGRESS_DROPS}; '
          f'{overtaken(order)} passed by another flow\'s)')
    return 0


if __name__ == '__main__':
    sys.exit(main(*sys.argv[1:]))

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
