// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// Wireguard-1GE FPGA * NLnet-sponsored open-source implementation
//--------------------------------------------------------------------------
// Description: lkup_egress as a top of its own, for lint (run-lint.sh) and LEQ
//  (run-leq.sh): BLOCK_TOPS in sources.sh. A tool makes the interface of a
//  top's interface port with its default parameters (an 8-bit axis_if), so
//  this wrapper makes the block's axis_if with the DPE's parameters and
//  turns their signals into ports. Not part of the design (top.filelist)
//==========================================================================

module lkup_egress_top
  import dpe_pkg::*;
  import lkup_pkg::*;
(
    input  logic          clk,
    input  logic          rst_n,
    output logic          inp_tready,
    input  logic          inp_tvalid,
    input  dpe_data_t     inp_tdata,
    input  logic          inp_tlast,
    input  dpe_keep_t     inp_tkeep,
    input  dpe_tuser_t    inp_tuser,
    input  dpe_peer_idx_t inp_tid,
    input  logic          outp_tready,
    output logic          outp_tvalid,
    output dpe_data_t     outp_tdata,
    output logic          outp_tlast,
    output dpe_keep_t     outp_tkeep,
    output dpe_tuser_t    outp_tuser,
    output dpe_peer_idx_t outp_tid,
    output logic          idle,
    input  rt_cfg_t       csr_cfg,
    output rt_sta_t       csr_sta,
    input  nb_cfg_t       nb_cfg,
    output nb_sta_t       nb_sta,
    input  port_mac_t     port_mac,
    input  port_ip_t      port_ip,
    output drop_t         drop
);
  axis_if #(
      .DATA_W (DPE_DATA_W),
      .ID_W   (DPE_ID_W),
      .user_t (dpe_tuser_t)
  ) inp (
      .clk   (clk),
      .rst_n (rst_n)
  );
  axis_if #(
      .DATA_W (DPE_DATA_W),
      .ID_W   (DPE_ID_W),
      .user_t (dpe_tuser_t)
  ) outp (
      .clk   (clk),
      .rst_n (rst_n)
  );

  assign inp_tready  = inp.tready;
  assign inp.tvalid  = inp_tvalid;
  assign inp.tdata   = inp_tdata;
  assign inp.tlast   = inp_tlast;
  assign inp.tkeep   = inp_tkeep;
  assign inp.tuser   = inp_tuser;
  assign inp.tid     = inp_tid;
  assign outp.tready = outp_tready;
  assign outp_tvalid = outp.tvalid;
  assign outp_tdata  = outp.tdata;
  assign outp_tlast  = outp.tlast;
  assign outp_tkeep  = outp.tkeep;
  assign outp_tuser  = outp.tuser;
  assign outp_tid    = outp.tid;

  lkup_egress u_blk (
      .inp      (inp),
      .outp     (outp),
      .idle     (idle),
      .csr_cfg  (csr_cfg),
      .csr_sta  (csr_sta),
      .nb_cfg   (nb_cfg),
      .nb_sta   (nb_sta),
      .port_mac (port_mac),
      .port_ip  (port_ip),
      .drop     (drop)
  );
endmodule

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
