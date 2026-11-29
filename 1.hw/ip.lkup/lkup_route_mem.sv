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
//   Data Plane Engine (DPE) Routing Memory (TCAM & RAM).
//   Stores IPv4 routing rules (Prefix, Mask) and actions (Destination, Peer,
//   Encrypt), and each route's gateway: one route_t (lkup_pkg) per entry.
//
//   Architecture:
//   - Implements a TCAM-like structure for parallel IP lookup.
//   - Uses a Priority Encoder logic (First Match Wins).
//   - Relies on software/driver to sort entries by Longest Prefix Match (LPM),
//     where the most specific route is at Index 0.
//   - The gateways take no part in the match: LUTRAM (no reset), read at the
//     entry the match picks, not 2k flops behind a 64-way multiplexer.
//   - A free entry (valid clear: after reset, or freed by the CPU) matches
//     nothing; no prefix and mask can say that (0/0 matches every address).
//==========================================================================

module lkup_route_mem
  import dpe_pkg::*;
  import net_pkg::*;
  import lkup_pkg::*;
#(
    parameter int         ENTRY_COUNT = 64,
    parameter int         ROUTE_IDX_W = $clog2(ENTRY_COUNT),
    parameter route_act_t DEFAULT     = ROUTE_DEFAULT         // no entry matches
) (
    input  logic                         clk,
    input  logic                         rst,            // hit_q, the valid and has_gw flags
    // Write Interface: the fields of entry waddr that we selects
    input  logic       [ROUTE_IDX_W-1:0] waddr,
    input  route_we_t                    we,
    input  route_t                       wdata,

    // Read Interface: entry raddr, a clock later
    input  logic       [ROUTE_IDX_W-1:0] raddr,
    output route_t                       rdata,

    // Lookup Interface: the first entry that matches req_ip
    input  logic       [           31:0] req_ip,
    output logic                         rsp_hit,
    output logic       [ROUTE_IDX_W-1:0] rsp_route_idx,
    output route_act_t                   rsp,            // what it does
    output logic                         rsp_has_gw,     // it has a gateway (no match: 0)
    output ipv4_addr_t                   rsp_gateway     // which (with rsp_has_gw)
);

  // the match and the action in flops, the gateways in LUTRAM
  typedef struct packed {
    logic [31:0] prefix;  // [75:44]
    logic [31:0] mask;    // [43:12]
    route_act_t  act;     // [11:0]
  } match_t;

  match_t     routes  [ENTRY_COUNT];
  logic       valid   [ENTRY_COUNT];  // flops, clear after reset
  ipv4_addr_t gateways[ENTRY_COUNT];
  // the gateway is not 0: a flop each (clear after reset), set when the
  // gateway is written, so the lookup does not OR 32 bits after the LUTRAM read
  logic       has_gw  [ENTRY_COUNT];

  // ---------------------------
  // WRITE LOGIC
  // ---------------------------
  always_ff @(posedge clk) begin
    if (we.gateway) begin
      gateways[waddr] <= wdata.gateway;
    end
  end

  // valid and has_gw: control flags, clear after reset
  always_ff @(posedge clk) begin
    if (rst) begin
      for (int i = 0; i < ENTRY_COUNT; i++) begin
        valid[i]  <= 1'b0;
        has_gw[i] <= 1'b0;
      end
    end
    else begin
      if (we.valid) begin
        valid[waddr] <= wdata.valid;
      end
      if (we.gateway) begin
        has_gw[waddr] <= wdata.gateway != '0;
      end
    end
  end

  always_ff @(posedge clk) begin
    if (we.prefix) begin
      routes[waddr].prefix <= wdata.prefix;
    end
    if (we.mask) begin
      routes[waddr].mask <= wdata.mask;
    end
    if (we.peer_idx) begin
      routes[waddr].act.peer_idx <= wdata.act.peer_idx;
    end
    if (we.encrypt) begin
      routes[waddr].act.encrypt <= wdata.act.encrypt;
    end
    if (we.dst) begin
      routes[waddr].act.dst <= wdata.act.dst;
    end
  end

  // ---------------------------
  // READ LOGIC
  // ---------------------------
  always_ff @(posedge clk) begin
    rdata <= '{
        valid: valid[raddr],
        prefix: routes[raddr].prefix,
        mask: routes[raddr].mask,
        gateway: gateways[raddr],
        act: routes[raddr].act
    };
  end

  // ---------------------------
  // LOOKUP LOGIC (Priority Encoder)
  // ---------------------------
  // The 64 compares, registered (hit_q): the answer comes a clock after
  // req_ip. The compares and the first-match select after them did not fit
  // one 80 MHz clock with the egress lookup's decisions (Vivado: -3 ns)
  logic [ENTRY_COUNT-1:0] hit_vec, hit_q;

  for (genvar k = 0; k < ENTRY_COUNT; k++) begin : g_cam_match
    assign hit_vec[k] = valid[k]
                      & ((req_ip & routes[k].mask) == (routes[k].prefix & routes[k].mask));
  end

  always_ff @(posedge clk) begin
    if (rst) begin
      hit_q <= '0;
    end
    else begin
      hit_q <= hit_vec;
    end
  end

  logic [ROUTE_IDX_W-1:0] best_idx;
  logic                   hit_found;

  always_comb begin
    best_idx  = '0;
    hit_found = 1'b0;

    for (int i = 0; i < ENTRY_COUNT; i++) begin
      if (hit_q[i]) begin
        if (!hit_found) begin
          hit_found = 1'b1;
          best_idx  = i[ROUTE_IDX_W-1:0];
        end
      end
    end
  end

  assign rsp_hit       = hit_found;
  assign rsp_route_idx = hit_found ? best_idx             : '0;
  assign rsp           = hit_found ? routes[best_idx].act : DEFAULT;
  assign rsp_has_gw    = hit_found & has_gw[best_idx];
  assign rsp_gateway   = gateways[best_idx];

endmodule

/*
-----------------------------------------------------------------------------
Version History:
-----------------------------------------------------------------------------
 2025/12/7 IV: original creation
*/

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
