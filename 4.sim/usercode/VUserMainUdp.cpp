// SPDX-License-Identifier: GPL-3.0-or-later

// =============================================================
//
// VProc user code for WireGuard test bench udpPgIp BFM nodes
//
// Copyright (c) 2025 Simon Southwell. Confidential
//
// This file is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The file is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this file. If not, see <http://www.gnu.org/licenses/>.
//
// =============================================================

#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include "VProcClass.h"
#include "udpIpPg.h"

extern "C" {
#include "mem.h"
}

// ----------------------------------------------------------------------------
// Node definitions: MAC/IP/UDP ports
// ----------------------------------------------------------------------------
#define NODE1_MAC_ADDR   0xd89ef3887ec3ULL  // D8:9E:F3:88:7E:C3
#define NODE1_IPV4_ADDR  0xc0a81908        // 192.168.25.8
#define NODE1_UDP_PORT   0x0400            // UDP port 1024

#define NODE2_MAC_ADDR   0x90324b070bd1ULL  // 90:32:4B:07:0B:D1
#define NODE2_IPV4_ADDR  0xc0a89801        // 192.168.152.1
#define NODE2_UDP_PORT   0x0401            // UDP port 1025

#define NODE3_MAC_ADDR   0xAABBCCDDEEFFULL  // example MAC for Node3
#define NODE3_IPV4_ADDR  0xc0a80103        // 192.168.1.3
#define NODE3_UDP_PORT   0x0500            // UDP port 1280

#define NODE4_MAC_ADDR   0x112233445566ULL  // example MAC for Node4
#define NODE4_IPV4_ADDR  0xc0a80104        // 192.168.1.4
#define NODE4_UDP_PORT   0x0501            // UDP port 1281

// The device: the senders' destination MAC, the MAC of the port each sends
// to (the data plane routes only frames sent to it; models/bfm_uart.sv
// writes them, as the firmware does: eth1's, then + 1 a port). Node N is on
// eth N: a routed frame leaves with its port's MAC as the source
#define DEV_MAC_ETH1     0xCCBACACA0001ULL  // CC:BA:CA:CA:00:01
#define DEV_MAC_ETH2     0xCCBACACA0002ULL
#define DEV_MAC_ETH3     0xCCBACACA0003ULL
#define DEV_MAC_ETH4     0xCCBACACA0004ULL

#define PKT_BUF_SIZE     (2*1024)

// The payload lengths (0: Node1, 1: Node3): one odd, so a lost or extra
// last byte shows
static const uint32_t payloadLen[2] = {64, 93};

// One buffer per sender (0: Node1, 1: Node3): both build their frame at
// the same time, once the routes are in. genUdpIpPkt takes one byte per
// uint32_t entry
static uint32_t payload[2][PKT_BUF_SIZE];
static uint32_t frmBuf[2][PKT_BUF_SIZE];
static uint32_t frmLen[2];  // the frame sent, with preamble; 0: not yet

// The test is done when both receivers (nodes 2 and 4) have their own frame
// (bit 0: node 2, bit 1: node 4), each as sent, but for what the data plane
// rewrites. Any difference, or another IPv4 frame, is an error
static unsigned rx_seen   = 0;
static unsigned rx_errors = 0;
static bool     rx_done   = false;

// Set to 1 in the shared mem_model memory by models/bfm_uart.sv once its
// UART bus writes have filled the routing table (its ROUTES_DONE_ADDR). The
// HDL's MemModelWrite goes to node 0's space, the one the models share
#define ROUTES_DONE_ADDR 0x50001000ULL
#define SHARED_MEM_NODE  0

// Idle until the routes are in, whatever the UART speed (tb UART_TICK_CLKS)
static void waitRoutes(udpIpPg& pUdp, uint32_t node) {
    VPrint("Node%u: waiting for the routes (models/bfm_uart.sv)...\n", node);
    while (ReadRamWord(ROUTES_DONE_ADDR, 1, SHARED_MEM_NODE) == 0) pUdp.UdpVpSendIdle(100);
    VPrint("Node%u: routes in\n", node);
}

// The payload of sender k: a pseudo-random pattern from the run's SEED
// (MakefileVProc.mk exports it; off or none: 0) and k, so each frame and
// each run differs
static void fillPayload(unsigned k) {
    const char* s    = getenv("SEED");
    uint32_t    seed = (s && strcmp(s, "off") != 0) ? (uint32_t)strtoul(s, nullptr, 10) : 0;
    uint32_t    x    = seed * 2654435761u + 0x9E3779B9u * (k + 1);
    if (x == 0) x = 1;
    for (uint32_t i = 0; i < payloadLen[k]; ++i) {
        x ^= x << 13;  // xorshift32
        x ^= x >> 17;
        x ^= x << 5;
        payload[k][i] = x & 0xFF;
    }
    VPrint("Node%u: %u-byte payload, pattern of SEED %u\n", 2 * k + 1, payloadLen[k], seed);
}

// Ethernet CRC32 of n bytes, one per entry
static uint32_t ethCrc(const uint32_t* b, uint32_t n) {
    uint32_t c = 0xFFFFFFFF;
    while (n--) {
        uint32_t v = (c ^ *b++) & 0xFF;
        for (int i = 0; i < 8; i++) v = (v & 1) ? (v >> 1) ^ 0xEDB88320 : v >> 1;
        c = v ^ (c >> 8);
    }
    return c ^ 0xFFFFFFFF;
}

// What byte i of a frame (from the destination MAC) is
static void fieldName(uint32_t i, char* s, size_t n) {
    static const struct { uint32_t end; const char* name; } f[] = {
        {6, "dst MAC"},       {12, "src MAC"},     {14, "EtherType"},  {22, "IPv4 header"},
        {23, "TTL"},          {24, "IP protocol"}, {26, "IPv4 checksum"},
        {30, "IPv4 src"},     {34, "IPv4 dst"},    {36, "UDP src port"}, {38, "UDP dst port"},
        {40, "UDP length"},   {42, "UDP checksum"}};
    for (const auto& e : f) {
        if (i < e.end) { snprintf(s, n, "%s", e.name); return; }
    }
    snprintf(s, n, "payload byte %u", i - 42);
}

// ----------------------------------------------------------------------------
// A receiving node: checks every frame it gets against the frame its sender
// sent, as the data plane routes it (lkup_egress.sv): to this node's MAC
// (the neighbor table), from the MAC of its port, TTL 1 lower with the IPv4
// header checksum updated; all else, the UDP header and payload too, as
// sent. Frames that are not IPv4 (the firmware's gratuitous ARPs) are left
// out. The last frame asks tb.sv to end the run (udpIpPg halt).
// ----------------------------------------------------------------------------
class udpRxNode : public udpIpPg {
public:
    udpRxNode(uint32_t nodeIn, uint32_t ipv4, uint64_t mac, uint32_t port, unsigned bitIn,
              unsigned srcIn, uint64_t portMacIn) :
        udpIpPg(nodeIn, ipv4, mac, port), myMac(mac), portMac(portMacIn), bit(bitIn), src(srcIn) {}

protected:
    uint32_t processFrame(uint32_t* d, uint32_t len) override;

private:
    void     error(const char* what);
    uint64_t myMac, portMac;
    unsigned bit;  // its bit in rx_seen
    unsigned src;  // its sender's buffers (frmBuf, payload)
};

void udpRxNode::error(const char* what) {
    rx_errors++;
    VPrint("UDP_TEST: FAIL: node %d: %s\n", node, what);
}

uint32_t udpRxNode::processFrame(uint32_t* d, uint32_t len) {
    char msg[160], fld[32];

    // a runt (txen without a frame at power-up): left out, as udpIpPg does
    if (len < 64) {
        VPrint("Node%d: %u-byte frame left out (too short)\n", node, len);
        return 0;
    }
    if (ethCrc(d, len - 4) != (d[len - 4] | (d[len - 3] << 8) | (d[len - 2] << 16) | (d[len - 1] << 24))) {
        snprintf(msg, sizeof msg, "%u-byte frame with a bad CRC", len);
        error(msg);
        return 1;
    }
    uint32_t type = (d[12] << 8) | d[13];
    if (type != 0x0800) {
        VPrint("Node%d: frame of EtherType %04X left out (not IPv4)\n", node, type);
        return 0;
    }

    uint64_t macSrc = 0;
    for (int i = 6; i < 12; i++) macSrc = (macSrc << 8) | d[i];
    VPrint("\n=== Received packet on node %d ===\n", node);
    VPrint("  MAC src      = %012lX\n", (unsigned long)macSrc);
    VPrint("  IPv4 src     = %02X%02X%02X%02X, TTL %u\n", d[26], d[27], d[28], d[29], d[22]);
    VPrint("  UDP src port = %02X%02X\n", d[34], d[35]);
    VPrint("  UDP dst port = %02X%02X\n", d[36], d[37]);
    uint32_t plen = len >= 46 ? len - 46 : 0;  // past the headers, before the CRC
    VPrint("  Payload (%u bytes):\n", plen);
    for (uint32_t i = 0; i < plen; ++i) {
        VPrint(" %02X", d[42 + i]);
        if ((i & 0xF) == 0xF) VPrint("\n");
    }
    VPrint("\n=== End receive ===\n");

    if (frmLen[src] == 0) {
        error("an IPv4 frame before its sender sent one");
        return 1;
    }
    if (rx_seen & bit) error("a second IPv4 frame");

    // the frame sent, from its destination MAC, as the data plane routes it
    const uint32_t* s = frmBuf[src];
    uint32_t        n = frmLen[src];
    while (n && (*s == PREAMBLE || *s == SFD)) { s++; n--; }
    uint32_t want[PKT_BUF_SIZE];
    for (uint32_t i = 0; i < n - 4; i++) want[i] = s[i];
    for (int i = 0; i < 6; i++) {
        want[i]     = (myMac >> (40 - 8 * i)) & 0xFF;
        want[6 + i] = (portMac >> (40 - 8 * i)) & 0xFF;
    }
    want[22] = (want[22] - 1) & 0xFF;

    unsigned errs0 = rx_errors;
    if (len != n) {
        snprintf(msg, sizeof msg, "frame of %u bytes, sent %u (payload %u, sent %u)", len, n, plen,
                 payloadLen[src]);
        error(msg);
    }
    unsigned shown = 0;
    for (uint32_t i = 0; i < (len < n ? len : n) - 4; i++) {
        if (i == 24 || i == 25 || d[i] == want[i]) continue;  // the checksum: below
        if (++shown <= 8) {
            fieldName(i, fld, sizeof fld);
            snprintf(msg, sizeof msg, "%s (byte %u): %02X, expected %02X", fld, i, d[i], want[i]);
            error(msg);
        } else {
            rx_errors++;
        }
    }
    if (shown > 8) VPrint("UDP_TEST: FAIL: node %d: %u more bytes differ\n", node, shown - 8);
    uint32_t sum = 0;
    for (int i = 14; i < 34; i += 2) sum += (d[i] << 8) | d[i + 1];
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    if (sum != 0xFFFF) {
        snprintf(msg, sizeof msg, "IPv4 header checksum %02X%02X wrong", d[24], d[25]);
        error(msg);
    }
    if (rx_errors == errs0) VPrint("Node%d: frame as sent (headers as routed, payload)\n", node);

    rx_seen |= bit;
    if (rx_seen == 3u && !rx_done) {
        rx_done = true;
        if (rx_errors == 0) {
            VPrint("\n=== All frames received, as sent: UDP_TEST PASS ===\n");
        } else {
            VPrint("\n=== UDP_TEST: FAIL, %u error(s) ===\n", rx_errors);
        }
        UdpVpSetHalt(1);
    }
    return 0;
}

// A sender: node 2k + 1, its frame to dst (the device's port) for ip, port
static void sendFrame(udpIpPg& pUdp, unsigned k, uint64_t dst, uint32_t ip, uint32_t port,
                      const char* to) {
    fillPayload(k);

    udpIpPg::udpConfig_t cfg;
    cfg.mac_dst_addr = dst;  // routed by the device
    cfg.ip_dst_addr  = ip;
    cfg.dst_port     = port;

    uint32_t frameLen = pUdp.genUdpIpPkt(cfg, frmBuf[k], payload[k], payloadLen[k]);
    VPrint("Node%u: frameLen = %u bytes\n", 2 * k + 1, frameLen);
    frmLen[k] = frameLen;
    pUdp.UdpVpSendRawEthFrame(frmBuf[k], frameLen);
    VPrint("Node%u: frame sent to %s\n", 2 * k + 1, to);
}

// ----------------------------------------------------------------------------
// VUserMain1: Node1 sends to Node2
// ----------------------------------------------------------------------------
extern "C" void VUserMain1(void) {
    VPrint("Node1: initializing packet generator\n");
    udpIpPg pUdp(1, NODE1_IPV4_ADDR, NODE1_MAC_ADDR, NODE1_UDP_PORT);

    waitRoutes(pUdp, 1);
    sendFrame(pUdp, 0, DEV_MAC_ETH1, NODE2_IPV4_ADDR, NODE2_UDP_PORT, "Node2");

    while (true) pUdp.UdpVpSendIdle(1);
}

// ----------------------------------------------------------------------------
// VUserMain2: Node2 receives (eth2)
// ----------------------------------------------------------------------------
extern "C" void VUserMain2(void) {
    VPrint("Node2: initializing receiver\n");
    udpRxNode pUdp(2, NODE2_IPV4_ADDR, NODE2_MAC_ADDR, NODE2_UDP_PORT, 1u, 0, DEV_MAC_ETH2);
    while (true) pUdp.UdpVpSendIdle(1);
}

// ----------------------------------------------------------------------------
// VUserMain3: Node3 sends to Node4
// ----------------------------------------------------------------------------
extern "C" void VUserMain3(void) {
    VPrint("Node3: initializing packet generator\n");
    udpIpPg pUdp(3, NODE3_IPV4_ADDR, NODE3_MAC_ADDR, NODE3_UDP_PORT);

    waitRoutes(pUdp, 3);
    sendFrame(pUdp, 1, DEV_MAC_ETH3, NODE4_IPV4_ADDR, NODE4_UDP_PORT, "Node4");

    while (true) pUdp.UdpVpSendIdle(1);
}

// ----------------------------------------------------------------------------
// VUserMain4: Node4 receives (eth4)
// ----------------------------------------------------------------------------
extern "C" void VUserMain4(void) {
    VPrint("Node4: initializing receiver\n");
    udpRxNode pUdp(4, NODE4_IPV4_ADDR, NODE4_MAC_ADDR, NODE4_UDP_PORT, 2u, 1, DEV_MAC_ETH4);
    while (true) pUdp.UdpVpSendIdle(1);
}
