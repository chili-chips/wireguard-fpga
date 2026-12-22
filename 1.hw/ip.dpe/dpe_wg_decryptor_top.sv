// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// Wireguard-1GE FPGA * NLnet-sponsored open-source implementation
//--------------------------------------------------------------------------
// Description: dpe_wg_decryptor as a top of its own, for lint (run-lint.sh) and LEQ
//  (run-leq.sh): BLOCK_TOPS in sources.sh. A tool makes the interface of a
//  top's interface port with its default parameters (an 8-bit axis_if), so
//  this wrapper makes the block's axis_if with the DPE's parameters, and
//  its lkup_if to the peer table, and turns their signals into ports. Not
//  part of the design (top.filelist)
//==========================================================================

module dpe_wg_decryptor_top
  import dpe_pkg::*;
  import net_pkg::*;
(
    input  logic                  clk,
    input  logic                  rst_n,
    output logic                  inp_tready,
    input  logic                  inp_tvalid,
    input  dpe_data_t             inp_tdata,
    input  logic                  inp_tlast,
    input  dpe_keep_t             inp_tkeep,
    input  dpe_tuser_t            inp_tuser,
    input  dpe_peer_idx_t         inp_tid,
    input  logic                  outp_tready,
    output logic                  outp_tvalid,
    output dpe_data_t             outp_tdata,
    output logic                  outp_tlast,
    output dpe_keep_t             outp_tkeep,
    output dpe_tuser_t            outp_tuser,
    output dpe_peer_idx_t         outp_tid,
    input  logic                  to_decrypt_tready,
    output logic                  to_decrypt_tvalid,
    output dpe_data_t             to_decrypt_tdata,
    output logic                  to_decrypt_tlast,
    output dpe_keep_t             to_decrypt_tkeep,
    output dpe_tuser_t            to_decrypt_tuser,
    output dpe_peer_idx_t         to_decrypt_tid,
    output logic                  from_decrypt_tready,
    input  logic                  from_decrypt_tvalid,
    input  dpe_data_t             from_decrypt_tdata,
    input  logic                  from_decrypt_tlast,
    input  dpe_keep_t             from_decrypt_tkeep,
    input  dpe_tuser_t            from_decrypt_tuser,
    input  dpe_peer_idx_t         from_decrypt_tid,
    output logic                  idle,
    output logic                  drop_nosession,
    output wg_dec_req_t           peer_req,
    input  wg_dec_peer_t          peer_rsp,
    output logic          [255:0] core_key,
    output logic          [ 95:0] core_nonce,
    input  logic                  core_verified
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
  axis_if #(
      .DATA_W (DPE_DATA_W),
      .ID_W   (DPE_ID_W),
      .user_t (dpe_tuser_t)
  ) to_decrypt (
      .clk   (clk),
      .rst_n (rst_n)
  );
  axis_if #(
      .DATA_W (DPE_DATA_W),
      .ID_W   (DPE_ID_W),
      .user_t (dpe_tuser_t)
  ) from_decrypt (
      .clk   (clk),
      .rst_n (rst_n)
  );

  assign inp_tready          = inp.tready;
  assign inp.tvalid          = inp_tvalid;
  assign inp.tdata           = inp_tdata;
  assign inp.tlast           = inp_tlast;
  assign inp.tkeep           = inp_tkeep;
  assign inp.tuser           = inp_tuser;
  assign inp.tid             = inp_tid;
  assign outp.tready         = outp_tready;
  assign outp_tvalid         = outp.tvalid;
  assign outp_tdata          = outp.tdata;
  assign outp_tlast          = outp.tlast;
  assign outp_tkeep          = outp.tkeep;
  assign outp_tuser          = outp.tuser;
  assign outp_tid            = outp.tid;
  assign to_decrypt.tready   = to_decrypt_tready;
  assign to_decrypt_tvalid   = to_decrypt.tvalid;
  assign to_decrypt_tdata    = to_decrypt.tdata;
  assign to_decrypt_tlast    = to_decrypt.tlast;
  assign to_decrypt_tkeep    = to_decrypt.tkeep;
  assign to_decrypt_tuser    = to_decrypt.tuser;
  assign to_decrypt_tid      = to_decrypt.tid;
  assign from_decrypt_tready = from_decrypt.tready;
  assign from_decrypt.tvalid = from_decrypt_tvalid;
  assign from_decrypt.tdata  = from_decrypt_tdata;
  assign from_decrypt.tlast  = from_decrypt_tlast;
  assign from_decrypt.tkeep  = from_decrypt_tkeep;
  assign from_decrypt.tuser  = from_decrypt_tuser;
  assign from_decrypt.tid    = from_decrypt_tid;

  lkup_if #(
      .req_t (wg_dec_req_t),
      .rsp_t (wg_dec_peer_t)
  ) peer_lkup ();
  assign peer_req      = peer_lkup.req;
  assign peer_lkup.rsp = peer_rsp;

  dpe_wg_decryptor u_blk (
      .inp            (inp),
      .outp           (outp),
      .to_decrypt     (to_decrypt),
      .from_decrypt   (from_decrypt),
      .idle           (idle),
      .drop_nosession (drop_nosession),
      .peer_lkup      (peer_lkup),
      .core_key       (core_key),
      .core_nonce     (core_nonce),
      .core_verified  (core_verified)
  );
endmodule

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
