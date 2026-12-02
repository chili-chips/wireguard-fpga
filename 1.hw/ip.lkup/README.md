<!--
SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba

SPDX-License-Identifier: BSD-3-Clause
-->

# Egress IP Lookup Engine

The Egress IP Lookup Engine is part of the data-plane pipeline. Its primary function is to perform routing table lookups based on the destination IPv4 address and to augment packet metadata before forwarding the packet to the next pipeline stage. The routing table is configured and updated by the control-plane CPU through a CSR interface.

## TCAM-Based Forwarding Table Lookup

The forwarding table is implemented using a TCAM-like structure to support longest prefix match (LPM) routing for IPv4 addresses. Tree-based lookup tables typically require multiple clock cycles to compare a packet’s destination IP address against all entries. While such approaches scale well to large routing tables, they introduce additional latency and control complexity.

In the target deployment environments for this WireGuard implementation, the routing table is expected to contain at most 64 entries. This makes a parallel CAM-based approach practical and efficient. All routing entries are compared in parallel during a lookup operation, and the first matching entry is selected. Although TCAM-style designs tend to have higher power consumption and longer critical paths than tree-based lookups, these trade-offs are acceptable at this scale.

To implement LPM correctly, routing entries must be ordered by prefix length in descending order. This ordering is performed by the control-plane CPU during routing table updates via the CSR interface, ensuring that the first match corresponds to the longest prefix.

### Route Memory Implementation

The module `lkup_route_mem.sv` implements the TCAM table. For each entry `k`, a hit signal `hit_vec[k]` is asserted when:
```
valid[k] && (req_ip & routes[k].mask) == (routes[k].prefix & routes[k].mask)
```
A free entry (`valid` clear: after reset, or freed by the CPU) matches nothing; 0/0 would match every address.
The entries are scanned in ascending index order, and the first matching index is selected as `best_idx`. The compares are registered (`hit_q`), so the answer comes a clock after `req_ip`: `lkup_egress` starts the lookups from the beats as they arrive (the inner source with beat 1, kept as `src_peer`, `src_enc`; the destination with beat 2), so nothing waits for it. Because the table is pre-sorted by prefix length in descending order, this selection logic yields the correct longest prefix match.

### Top-Level Module: lkup_egress

The top-level module `lkup_egress` instantiates `lkup_route_mem` and coordinates control-plane configuration with data-plane packet processing. Its responsibilities include:
- CSR Interface (Control Plane): decodes incoming transactions (`csr_cfg`) to determine which routing table entry is being accessed (entry `addr[10:5]`, field `addr[4:2]`). Read responses and acknowledgements are returned on `csr_sta`. The neighbor table has a port of its own (`nb_cfg`, `nb_sta`: entry `addr[9:4]`, that is set `addr[9:5]` and way `addr[4]`, field `addr[3:2]`).
- Packet Buffering: Incoming packets arrive on an AXI-Stream interface (`inp`). The IPv4 destination address spans the second and third 128-bit beats of the packet header. The module buffers the first beats in a small circular buffer until the address is in; the input stalls while the routing table is read (DECIDE) and the buffered beats go out (FLUSH).
- Metadata Assignment: On the outgoing AXI-Stream interface (`outp`), the module sets `outp.tuser.dst` and `outp.tid` from the routing table lookup result, and `outp.tuser.bypass_stage` from the route's `encrypt` flag (set: the encryptor after this stage encrypts the packet for that peer; clear: it passes it). A frame too short to hold its IPv4 destination goes to the CPU, peer 0, not encrypted; a `bypass_all` frame keeps its own `tuser` and `tid`. This ensures that the selected forwarding path and peer association are applied consistently to all beats of the packet.
- Neighbor Step ([#82](https://github.com/chili-chips/wireguard-fpga/issues/82)): a frame its route sends out of an Ethernet port as it is (not encrypted, IPv4, not `bypass_all`) goes to the MAC of its next hop: the route's gateway, or (gateway 0) its IPv4 destination. The neighbor table gives the MAC: 64 entries, 2-way set associative ([#94](https://github.com/chili-chips/wireguard-fpga/issues/94)): the neighbor with address `a` in set `a[4:0]`, in either way (the CPU picks which), its address the tag; both ways of the next hop's set are compared at once (`way_hit`, `way_wait`; a valid hit in the lower way wins, though the CPU never writes one address twice). On a hit, the module writes the neighbor's MAC and the port's (`port_mac`, from `csr.ethernet`) into bytes 0 to 11 of the buffered first beat; on a miss the frame goes to the CPU as it is, which sends an ARP request; an entry pending for that address (the CPU asked) drops it instead. The step takes one clock (NBR) after DECIDE, or shares SRC for a decrypted frame. See [Neighbor Table](../README.md#neighbor-table-from-a-route-to-a-mac).
- Ingress: for a frame in from an Ethernet port (`tuser.src` 1 to 4, not `bypass_all`) the first beat's destination MAC is compared with that port's: a group address (bit 0 of byte 0) sends it to the CPU, another host's MAC drops it (DECIDE to DROP). A decrypted frame is checked first: a group or another host's MAC in its outer header drops it, before its source check, so it cannot reach the CPU in the clear.
- Local: IPv4 whose destination is one of the ports' own addresses (`port_ip`, from `csr.eth_ip`; 0 is none) goes to the CPU, past the route and the neighbor step. The compare is registered with beat 2, as the address comes in (`to_us`). A decrypted one is dropped after its source check (`own`), but an ICMP echo request (below).
- Pings through the tunnel ([#97](https://github.com/chili-chips/wireguard-fpga/issues/97)): an ICMP echo request (`echo_req`: IHL 5 from beat 0, protocol 1 and no fragment from beat 1, type 8 code 0 from beat 2) that is decrypted, passes its source check and goes to one of our addresses leaves in `SRC` for the CPU with `tid` = its peer (`from_peer`), while its token bucket has a token (`ECHO_BURST`, one more every `ECHO_TOKEN_CLKS`: `lkup_pkg::ECHO_RATE_*`, 16 and 1 ms); else dropped (`own`). A decrypted frame whose next hop has no MAC goes to the CPU with `tid` = its peer as well: every decrypted frame to the CPU (`dec_cpu`: dst the CPU or broadcast) carries it, every other plain frame (not `bypass_all`, not for the encryptor) leaves with `tid` 0. Tag 0 is no peer: a decrypted frame tagged 0 is dropped (`src`); a `bypass_all` CPU frame with a `tid` too. The `tid` is the cryptokey entry the peer's routes point at: a reply sent after a rekey moved them is dropped (`src`), and the peer's next ping gets the new entry. A CPU frame with a `tid` (`pinned`: `src` CPU, not `bypass_all`, `bypass_stage` set) is the CPU's reply for that peer: DECIDE sends it to `SRC`, where its destination's route (`decided`, registered) must be encrypted to that peer, else it is dropped (`src`), as are one with no IPv4 destination or to us. The TTL bucket and the echo bucket are one `g_bucket` generate, two instances.
- TTL ([#93](https://github.com/chili-chips/wireguard-fpga/issues/93)): IPv4 routed on (one Ethernet port, or into the tunnel), not the CPU's own, leaves with its TTL 1 lower and the header checksum updated (`net_pkg::ipv4_csum_ttl_dec`, RFC 1624). Both are computed as beat 1 comes in (COLLECT) and written into the buffered beat 1 in FLUSH while beat 0 leaves, when the decision is final (a next hop without a MAC goes to the CPU unchanged): no clock added. With TTL 0 or 1 a plain frame goes to the CPU as it is (DECIDE, before the neighbor step) while a token bucket has a token (`TTL_BURST`, one more every `TTL_TOKEN_CLKS`: parameters, `lkup_pkg::TTL_RATE_*` by default, 16 and 1 ms), else it is dropped; a decrypted one is dropped (SRC). IPv4 means version 4 and IHL 5 or more too: anything else takes the default route, decrypted it is dropped (`src`). See [Neighbor Table](../README.md#neighbor-table-from-a-route-to-a-mac).
- Drops: a clock's pulse on `drop` (`lkup_pkg::drop_t`) for each frame dropped, by reason: `l2` (ingress), `pending` (a pending next hop), `src` (the source check, or decrypted not IPv4; a pinned CPU frame whose route is not to its peer), `own` (decrypted, to us: not an echo request, or over its bucket), `ttl` (TTL 0 or 1: decrypted, or no token); `dpe_switch` adds the encryptor's and the decryptor's no-session drops (`switch_drop_t`), `dpe` turns them into the `csr.dpe_drops` counters.

### Lookup Table Format:
The lookup table contains ENTRY_COUNT entries (default: 64), each a `route_t` (`lkup_pkg`):
- Valid: 1 bit (in the `dst` register, bit 8; clear after reset)
- Prefix: 32 bits
- Mask: 32 bits
- Its action, a `route_act_t`: peer ID (8 bits), encrypt (1 bit: through the tunnel to that peer), destination port (3 bits)
- Gateway: 32 bits, the next hop (0: directly connected). It takes no part in the match, so it is LUTRAM read at the entry the match picks, not flops behind a 64-way multiplexer. Whether it is set (not 0) is a flop per entry, written with it, so the next-hop select needs no 32-bit compare after the LUTRAM read. The neighbor step costs `lkup_egress` about 0.7k LUTs and 0.2k flops (Yosys `synth_xilinx`); with the gateways in flops it was 2.8k LUTs and 2.2k flops

The neighbor table: 64 entries of IPv4 address (32 bits) and MAC (48 bits) in LUTRAM, 32 sets of 2 ways (`g_way`: one 32-entry RAM per way, `lkup_pkg::NB_WAYS`, `NB_SETS`), and a valid and a pending bit each in flops (clear after reset; the valid word, bits 0 and 1). Yosys maps the ways to 40 `RAM32M` (160 LUTs, as the 80 `RAM64X1D` of the direct-mapped table before [#94](https://github.com/chili-chips/wireguard-fpga/issues/94)).

Previously explained concepts are depicted in the image:
<img width="1193" height="203" alt="image" src="https://github.com/user-attachments/assets/f559e3b9-e642-424d-a66c-2d44e0d010b7" />
