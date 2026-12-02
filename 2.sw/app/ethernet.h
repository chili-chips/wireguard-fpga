// SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba
//
// SPDX-License-Identifier: BSD-3-Clause

#ifndef ETHERNET_H
#define ETHERNET_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include "csr_regs.h"

#define ETH_MAX_FRAME_LENGTH 1536

typedef struct {
   uint8_t  dst;
   uint8_t  src;
   uint8_t  bypass_stage;
   uint8_t  bypass_all;
   // tid (#97). In: on a frame neither bypass_all nor encrypted (bypass_stage
   // set), the peer tag (cryptokey entry, 1 to 63) of a frame that came
   // through the tunnel, decrypted (an ICMP echo request to us, or a next
   // hop without a MAC); else 0. Out: 0, or the peer tag a
   // frame (not bypass_all) may leave by only, encrypted (an echo reply)
   uint8_t  tid;
   uint32_t len;
   uint8_t  payload[ETH_MAX_FRAME_LENGTH];
} eth_raw_packet_t;

#define DPE_ADDR_CPU         0
#define DPE_ADDR_ETH_1       1
#define DPE_ADDR_ETH_2       2
#define DPE_ADDR_ETH_3       3
#define DPE_ADDR_ETH_4       4
#define DPE_ADDR_MCAST_13    5
#define DPE_ADDR_MCAST_24    6
#define DPE_ADDR_BCAST       7

uint32_t eth_send_packet     (eth_raw_packet_t* packet);
uint32_t eth_receive_packet  (eth_raw_packet_t* packet);

#ifdef __cplusplus
}
#endif

#endif // ETHERNET_H

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
