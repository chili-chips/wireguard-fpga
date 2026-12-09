// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// Wireguard-1GE FPGA * NLnet-sponsored open-source implementation
//--------------------------------------------------------------------------
// Description: a lookup's request and its answer, one for each reader of the
//  peer table (lkup_peer_table): the disassembler, the decryptor and the
//  encryptor. The instance sets the two types (net_pkg): the request (the
//  entry, and any write-back with it) and the answer. When the answer comes
//  (combinationally, or a clock or two after the request) is the table's,
//  given at its port
//==========================================================================

interface lkup_if #(
    parameter type req_t = logic,  // the request
    parameter type rsp_t = logic   // the answer
);
  req_t req;
  rsp_t rsp;

  modport m_lkup(  // the block that asks
      output req,
      input rsp
  );

  modport s_lkup(  // the table that answers
      input req,
      output rsp
  );
endinterface

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
