// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// Wireguard-1GE FPGA * NLnet-sponsored open-source implementation
//--------------------------------------------------------------------------
// Description: dpe_wg_encryptor as a top of its own, for lint (run-lint.sh) and LEQ
//  (run-leq.sh): BLOCK_TOPS in sources.sh. A tool makes the interface of a
//  top's interface port with its default parameters (an 8-bit axis_if), so
//  this wrapper makes the block's axis_if with the DPE's parameters, and
//  its lkup_if to the peer table, and turns their signals into ports. Not
//  part of the design (top.filelist)
//==========================================================================

module dpe_wg_encryptor_top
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
    input  logic                  to_encrypt_tready,
    output logic                  to_encrypt_tvalid,
    output dpe_data_t             to_encrypt_tdata,
    output logic                  to_encrypt_tlast,
    output dpe_keep_t             to_encrypt_tkeep,
    output dpe_tuser_t            to_encrypt_tuser,
    output dpe_peer_idx_t         to_encrypt_tid,
    output logic                  from_encrypt_tready,
    input  logic                  from_encrypt_tvalid,
    input  dpe_data_t             from_encrypt_tdata,
    input  logic                  from_encrypt_tlast,
    input  dpe_keep_t             from_encrypt_tkeep,
    input  dpe_tuser_t            from_encrypt_tuser,
    input  dpe_peer_idx_t         from_encrypt_tid,
    output logic                  idle,
    output logic                  drop_nosession,
    output peer_req_t             peer_req,
    input  wg_peer_cfg_t          peer_rsp,
    output logic          [255:0] core_key,
    output logic          [ 95:0] core_nonce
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
  ) to_encrypt (
      .clk   (clk),
      .rst_n (rst_n)
  );
  axis_if #(
      .DATA_W (DPE_DATA_W),
      .ID_W   (DPE_ID_W),
      .user_t (dpe_tuser_t)
  ) from_encrypt (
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
  assign to_encrypt.tready   = to_encrypt_tready;
  assign to_encrypt_tvalid   = to_encrypt.tvalid;
  assign to_encrypt_tdata    = to_encrypt.tdata;
  assign to_encrypt_tlast    = to_encrypt.tlast;
  assign to_encrypt_tkeep    = to_encrypt.tkeep;
  assign to_encrypt_tuser    = to_encrypt.tuser;
  assign to_encrypt_tid      = to_encrypt.tid;
  assign from_encrypt_tready = from_encrypt.tready;
  assign from_encrypt.tvalid = from_encrypt_tvalid;
  assign from_encrypt.tdata  = from_encrypt_tdata;
  assign from_encrypt.tlast  = from_encrypt_tlast;
  assign from_encrypt.tkeep  = from_encrypt_tkeep;
  assign from_encrypt.tuser  = from_encrypt_tuser;
  assign from_encrypt.tid    = from_encrypt_tid;

  lkup_if #(
      .req_t (peer_req_t),
      .rsp_t (wg_peer_cfg_t)
  ) peer_lkup ();
  assign peer_req      = peer_lkup.req;
  assign peer_lkup.rsp = peer_rsp;

  dpe_wg_encryptor u_blk (
      .inp            (inp),
      .outp           (outp),
      .to_encrypt     (to_encrypt),
      .from_encrypt   (from_encrypt),
      .idle           (idle),
      .drop_nosession (drop_nosession),
      .peer_lkup      (peer_lkup),
      .core_key       (core_key),
      .core_nonce     (core_nonce)
  );
endmodule

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
