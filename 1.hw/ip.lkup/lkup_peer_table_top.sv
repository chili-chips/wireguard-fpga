// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// Wireguard-1GE FPGA * NLnet-sponsored open-source implementation
//--------------------------------------------------------------------------
// Description: lkup_peer_table as a top of its own, for lint (run-lint.sh)
//  and LEQ (run-leq.sh): BLOCK_TOPS in sources.sh. A tool makes the
//  interface of a top's interface port with its default parameters (lkup_if
//  of logic), so this wrapper makes the table's three lkup_if with their
//  types and turns their signals into ports. Not part of the design
//  (top.filelist)
//==========================================================================

module lkup_peer_table_top
  import dpe_pkg::*;
  import net_pkg::*;
  import lkup_pkg::*;
(
    input  logic         clk,
    input  logic         rst_n,
    input  ck_cfg_t      csr_cfg,
    output ck_sta_t      csr_sta,
    input  peer_req_t    enc_req,
    output wg_peer_cfg_t enc_peer,
    input  wg_dec_req_t  dec_req,
    output wg_dec_peer_t dec_peer,
    input  wg_receiver_t rcv,
    output rcv_rsp_t     rcv_rsp
);
  lkup_if #(
      .req_t (peer_req_t),
      .rsp_t (wg_peer_cfg_t)
  ) enc_lkup ();
  lkup_if #(
      .req_t (wg_dec_req_t),
      .rsp_t (wg_dec_peer_t)
  ) dec_lkup ();
  lkup_if #(
      .req_t (wg_receiver_t),
      .rsp_t (rcv_rsp_t)
  ) rcv_lkup ();

  assign enc_lkup.req = enc_req;
  assign enc_peer     = enc_lkup.rsp;
  assign dec_lkup.req = dec_req;
  assign dec_peer     = dec_lkup.rsp;
  assign rcv_lkup.req = rcv;
  assign rcv_rsp      = rcv_lkup.rsp;

  lkup_peer_table u_blk (
      .clk      (clk),
      .rst_n    (rst_n),
      .csr_cfg  (csr_cfg),
      .csr_sta  (csr_sta),
      .enc_lkup (enc_lkup),
      .dec_lkup (dec_lkup),
      .rcv_lkup (rcv_lkup)
  );
endmodule

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
