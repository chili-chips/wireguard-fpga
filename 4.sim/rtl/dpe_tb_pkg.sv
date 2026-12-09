// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// Block-level DPE benches: the test packet, shared by dpe_tb_src (sends
// one) and dpe_tb_sink (receives and checks them). The outputs a
// destination selects: dpe_pkg's dpe_dst_ports, as the demux.
// Packed throughout: Icarus has no unpacked structs.
//==========================================================================

package dpe_tb_pkg;
  import dpe_pkg::*;

  localparam int MAX_BYTES = 6;
  typedef logic [$clog2(MAX_BYTES+1)-1:0] len_t;  // a packet length, 0 to MAX_BYTES

  // One packet: one byte per beat, in tdata[7:0]
  typedef struct packed {
    dpe_addr_t                     dst;   // tuser_dst
    len_t                          len;   // bytes used, 1 to MAX_BYTES
    // verilator lint_off ASCRANGE
    byte_t [0:MAX_BYTES-1]         data;  // data[0] goes first
    // verilator lint_on ASCRANGE
  } test_pkt_t;

endpackage

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
