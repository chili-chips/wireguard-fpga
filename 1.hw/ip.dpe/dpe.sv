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
//   Data Plane Engine
//==========================================================================

module dpe
  import csr_pkg::*;
  import dpe_pkg::*;
  import lkup_pkg::*;
#(
    // dpe_switch's: streaming decrypt (top_pkg TOP_STREAM_DECRYPT)
    parameter bit STREAM_DECRYPT = 1'b0
) (
    input  csr__out_t           from_csr,
    output csr__dpe__in_t       to_csr_dpe,
    output rt_sta_t             to_csr_routing_table,
    output nb_sta_t             to_csr_neighbor_table,
    output csr__dpe_drops__in_t to_csr_dpe_drops,                   // the drop counters' increments
    output ck_sta_t             to_csr_cryptokey_table,
    axis_if.s_axis              from_port             [DPE_PORTS],  // CPU, Ethernet 1 to 4
    axis_if.m_axis              to_port               [DPE_PORTS]   // CPU, Ethernet 1 to 4
);

  axis_if #(
      .DATA_W (DPE_DATA_W),
      .ID_W   (DPE_ID_W),
      .user_t (dpe_tuser_t)
  ) muxed_1 (
      .clk   (from_port[0].clk),
      .rst_n (from_port[0].rst_n)
  );
  axis_if #(
      .DATA_W (DPE_DATA_W),
      .ID_W   (DPE_ID_W),
      .user_t (dpe_tuser_t)
  ) muxed_2 (
      .clk   (from_port[0].clk),
      .rst_n (from_port[0].rst_n)
  );

  // fcr.idle: the multiplexer stopped (pause) and the switch holds no packet
  logic  mux_idle, switch_idle;
  assign to_csr_dpe.fcr.idle.next = mux_idle & switch_idle;

  // DPE multiplexer
  dpe_mux u_dpe_mux (
      .pause     (from_csr.dpe.fcr.pause.value),
      .idle      (mux_idle),
      .from_port (from_port),
      .to_dpe    (muxed_1)
  );

  // the Ethernet ports' MACs: the source of a packet sent to a neighbor
  port_mac_t    port_mac;
  port_ip_t     port_ip;  // and their IPv4 addresses
  switch_drop_t drop;  // the switch dropped a frame, and why
  for (genvar k = 0; k < ETH_PORTS; k++) begin : g_port_mac
    assign port_mac[k] = {
      from_csr.ethernet[k].mac_47_32.mac.value, from_csr.ethernet[k].mac_31_0.mac.value
    };
    assign port_ip[k] = from_csr.eth_ip[k].ip.ip.value;
  end

  // DPE switch: the fixed crossbar (dpe_switch.DUMMY.sv) or the WireGuard
  // data path (dpe_switch.sv), as top.filelist lists; each owns the tables
  dpe_switch #(
      .STREAM_DECRYPT (STREAM_DECRYPT)
  ) u_dpe_switch (
      .inp      (muxed_1),
      .outp     (muxed_2),
      .idle     (switch_idle),
      .wg_ip    (from_csr.dpe.wg_ip.ip.value),
      .wg_port  (from_csr.dpe.wg_port.port.value),
      .rt_cfg   (from_csr.routing_table),
      .rt_sta   (to_csr_routing_table),
      .nb_cfg   (from_csr.neighbor_table),
      .nb_sta   (to_csr_neighbor_table),
      .ck_cfg   (from_csr.cryptokey_table),
      .ck_sta   (to_csr_cryptokey_table),
      .port_mac (port_mac),
      .port_ip  (port_ip),
      .drop     (drop)
  );

  // csr.dpe_drops: a counter per reason
  assign to_csr_dpe_drops.l2.count.incr           = drop.lkup.l2;
  assign to_csr_dpe_drops.pending.count.incr      = drop.lkup.pending;
  assign to_csr_dpe_drops.src.count.incr          = drop.lkup.src;
  assign to_csr_dpe_drops.own.count.incr          = drop.lkup.own;
  assign to_csr_dpe_drops.ttl.count.incr          = drop.lkup.ttl;
  assign to_csr_dpe_drops.csum.count.incr         = drop.lkup.csum;
  assign to_csr_dpe_drops.opts.count.incr         = drop.lkup.opts;
  assign to_csr_dpe_drops.tx_nosession.count.incr = drop.tx_nosession;
  assign to_csr_dpe_drops.rx_nosession.count.incr = drop.rx_nosession;

  // DPE demultiplexer
  dpe_demux u_dpe_demux (
      .from_dpe (muxed_2),
      .to_port  (to_port)
  );

endmodule

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
