// SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// Wireguard-1GE FPGA * NLnet-sponsored open-source implementation
//--------------------------------------------------------------------------
//                   Copyright (C) 2026 Chili.CHIPS*ba
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
//
// 1. Redistributions of source code must retain the above copyright
// notice, this list of conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright
// notice, this list of conditions and the following disclaimer in the
// documentation and/or other materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its
// contributors may be used to endorse or promote products derived
// from this software without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
// IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
// TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
// PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
// HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
// LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
// DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
// THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
// (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
// OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
//
//              https://opensource.org/license/bsd-3-clause
//--------------------------------------------------------------------------
// Description:
//   Package with declaration commonly used across the entire DPE
//==========================================================================

`ifndef _DPE_PKG
`define _DPE_PKG
package dpe_pkg;
  // The widths of the DPE stream (axis_if), in one place: its interfaces, the
  // blocks that use them and the AXI-Stream modules they instantiate
  localparam int DPE_DATA_BYTES = 16;  // a beat: 16 bytes
  localparam int DPE_DATA_W = 8 * DPE_DATA_BYTES;  // tdata, 128 bits
  localparam int DPE_KEEP_W = DPE_DATA_BYTES;  // tkeep, a bit per byte
  localparam int DPE_PEERS = 64;  // WireGuard peers: cryptokey entries
  localparam int DPE_ID_W = $clog2(DPE_PEERS);  // tid, the peer index: 6 bits
  localparam int DPE_PORTS = 5;  // the CPU (address 0) and Ethernet 1 to 4

  // Build option of the WireGuard data path (dpe_switch, dpe_wg_encryptor,
  // dpe_wg_decryptor): a frame that passes (bypass) may leave before packets
  // still in the crypto core (1), or waits for them (0).
  // 1 (default): mixed traffic overlaps too, 100 clocks a frame at 1420 B and
  //    8.4 at 20 B, against 184 and 41; each IPv4 flow keeps its order, and a
  //    peer's counters stay unique and rising in the order sent (the two
  //    blocks' declarations have the details).
  // 0: every frame leaves in the order it came.
  localparam bit DPE_PASS_AHEAD = 1'b1;

  // Build option, the same two blocks: packets in the crypto core at once, per
  // direction. 1: one at a time, the least area, about 2x slower for full-size
  // packets. 4: the core's own rate at 1420 B. 8 (default): also at 20 B
  // (10.3 and 10.1 clocks a packet, against 18 with 4; #119). One LUT-RAM
  // queue entry each (about 320 bits in the encryptor, 210 in the decryptor).
  // At most 8: the decryptor checks it (the core's verify FIFO, VERIFY_BEATS).
  localparam int DPE_OVERLAP = 8;

  // The crypto core's decrypt verify FIFO, in beats: the netlist's
  // verify_fifo_depth, 8 packets of the most plaintext (VERIFY_HELD_PACKETS
  // in 3.build/pypeline_build/src/aead_types.py). The decryptor bounds
  // DPE_OVERLAP by it; top_pkg's core profile names it (CORE_VERIFY_BEATS),
  // run-lint checks it against the netlist.
  localparam int DPE_VERIFY_BEATS = 1024;

  // Each port's FIFO, in bytes (Ethernet TX and RX: eth_mac; the CPU's:
  // cpu_fifo): 512 words of 16 bytes, all the depth of the RAMB18s their
  // width takes (4 KB would leave half of each empty). A frame needs under
  // 2 KB; the rest rides out longer pauses (tready low) without dropping
  // frames, at no cost.
  localparam int DPE_PORT_FIFO_BYTES = 8192;

  typedef logic [7:0] byte_t;

  typedef logic [DPE_DATA_W-1:0] dpe_data_t;  // a beat

  typedef logic [DPE_KEEP_W-1:0] dpe_keep_t;

  typedef logic [DPE_ID_W-1:0] dpe_peer_idx_t;  // a WireGuard peer (tid)

  // A DPE port, or a group of them: where a packet comes from or goes
  typedef enum logic [2:0] {
    DPE_ADDR_CPU      = 3'h0,
    DPE_ADDR_ETH_1    = 3'h1,
    DPE_ADDR_ETH_2    = 3'h2,
    DPE_ADDR_ETH_3    = 3'h3,
    DPE_ADDR_ETH_4    = 3'h4,
    DPE_ADDR_MCAST_13 = 3'h5,  // ETH 1 and 3
    DPE_ADDR_MCAST_24 = 3'h6,  // ETH 2 and 4
    DPE_ADDR_BCAST    = 3'h7   // every port
  } dpe_addr_t;

  // The output ports (dpe_demux), one bit each by port address: [0] the CPU,
  // [1] to [4] Ethernet 1 to 4
  typedef logic [DPE_PORTS-1:0] dpe_ports_t;

  // the port of a unicast address (the CPU or one Ethernet port)
  function automatic dpe_ports_t dpe_port_bit(dpe_addr_t a);
    return DPE_PORTS'(1) << a;
  endfunction

  // the ports a destination address selects: unicast, a multicast pair or
  // broadcast. The demux sends by it, the benches check by it
  function automatic dpe_ports_t dpe_dst_ports(dpe_addr_t dst);
    unique case (dst)
      DPE_ADDR_MCAST_13: return dpe_port_bit(DPE_ADDR_ETH_1) | dpe_port_bit(DPE_ADDR_ETH_3);
      DPE_ADDR_MCAST_24: return dpe_port_bit(DPE_ADDR_ETH_2) | dpe_port_bit(DPE_ADDR_ETH_4);
      DPE_ADDR_BCAST:    return '1;
      default:           return dpe_port_bit(dst);  // the CPU or one Ethernet port
    endcase
  endfunction

  // AXI-Stream TUSER of the DPE: TUSER[8] bad, [7] bypass_all, [6]
  // bypass_stage, [5:3] src, [2:0] dst (the order of the fields).
  // bad counts only with tlast: the frame is bad, drop it (a frame FIFO does:
  // the Ethernet TX FIFO, the CPU's FIFO; a MAC that streams would end it with
  // a bad FCS). Only the decryptor sets it, with streaming decrypt (top_pkg
  // STREAM_DECRYPT), on a frame whose tag did not check out; 0 everywhere else
  typedef struct packed {
    logic      bad;           // [8]   with tlast: the frame is bad, drop it
    logic      bypass_all;    // [7]   skip the whole DPE
    logic      bypass_stage;  // [6]   skip the next DPE stage
    dpe_addr_t src;           // [5:3] where the packet came from
    dpe_addr_t dst;           // [2:0] where it goes
  } dpe_tuser_t;

  // tuser.bad alone, the rest 0: a frame FIFO's bad-frame value and mask
  // (axis_fifo USER_BAD_FRAME_VALUE, _MASK)
  function automatic logic [31:0] dpe_tuser_bad_mask();
    dpe_tuser_t u;
    u     = '0;
    u.bad = 1'b1;
    return 32'(u);
  endfunction
endpackage : dpe_pkg
`endif

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
