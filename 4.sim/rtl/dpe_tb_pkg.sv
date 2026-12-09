// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// Block-level DPE benches: the test packet and the DPE port map, shared by
// dpe_tb_src (sends one) and dpe_tb_sink (receives and checks them).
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

  // Output ports: bit 0 the CPU, bits 1 to 4 ETH 1 to 4
  typedef logic [4:0] ports_t;

  // The outputs a destination selects, written from the spec (tuser.dst:
  // 0 the CPU, 1 to 4 ETH 1 to 4, 5 ETH 1 and 3, 6 ETH 2 and 4, 7 all),
  // not from dpe_pkg's dpe_dst_ports, which the demux uses: the benches
  // check the demux against this, and the dpe_demux bench checks that the
  // two agree on all 8 codes
  function automatic ports_t ports_of(dpe_addr_t dst);
    ports_of[0] = (dst == DPE_ADDR_CPU)   || (dst == DPE_ADDR_BCAST);
    ports_of[1] = (dst == DPE_ADDR_ETH_1) || (dst == DPE_ADDR_MCAST_13) || (dst == DPE_ADDR_BCAST);
    ports_of[2] = (dst == DPE_ADDR_ETH_2) || (dst == DPE_ADDR_MCAST_24) || (dst == DPE_ADDR_BCAST);
    ports_of[3] = (dst == DPE_ADDR_ETH_3) || (dst == DPE_ADDR_MCAST_13) || (dst == DPE_ADDR_BCAST);
    ports_of[4] = (dst == DPE_ADDR_ETH_4) || (dst == DPE_ADDR_MCAST_24) || (dst == DPE_ADDR_BCAST);
  endfunction

endpackage

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
