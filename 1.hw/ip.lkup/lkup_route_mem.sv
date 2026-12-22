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
//   - Longest prefix match (LPM) by order: the firmware refuses a route that
//     a valid entry before it holds, one that holds a later valid entry, and
//     a duplicate (#118), so the first match is the longest. A UART bus
//     write (BUSW) bypasses that check.
//   - The gateways take no part in the match: LUTRAM (no reset), read at the
//     entry the match picks, not 2k flops behind a 64-way multiplexer.
//   - A free entry (valid clear: after reset, or freed by the CPU) matches
//     nothing; no prefix and mask can say that (0/0 matches every address).
//   - The address in two halves a clock apart (req_hi, req_lo), as an IPv4
//     destination comes in over two beats: the upper halves' compares are
//     registered (hi_q), then the first match's action and index (rsp*),
//     the gateway read at that index.
//==========================================================================

module lkup_route_mem
  import dpe_pkg::*;
  import net_pkg::*;
  import lkup_pkg::*;
#(
    parameter int         ENTRY_COUNT = RT_ENTRIES,
    parameter int         ROUTE_IDX_W = $clog2(ENTRY_COUNT),
    parameter route_act_t DEFAULT     = ROUTE_DEFAULT         // no entry matches
) (
    input  logic                         clk,
    input  logic                         rst_n,          // hi_q, rsp, the valid and has_gw flags
    // Write Interface: the fields of entry waddr that we selects
    input  logic       [ROUTE_IDX_W-1:0] waddr,
    input  route_we_t                    we,
    input  route_t                       wdata,

    // Read Interface: entry raddr, a clock later
    input  logic       [ROUTE_IDX_W-1:0] raddr,
    output route_t                       rdata,

    // Lookup Interface: the first entry that matches an IPv4 address given in
    // two halves, req_hi, then req_lo a clock later; the answer a clock after
    // req_lo. One address a clock, overlapped (req_hi of the next with req_lo)
    input  logic       [           15:0] req_hi,
    input  logic       [           15:0] req_lo,
    output logic                         rsp_hit,
    output logic       [ROUTE_IDX_W-1:0] rsp_route_idx,
    output route_act_t                   rsp,            // what it does
    output logic                         rsp_has_gw,     // it has a gateway (no match: 0)
    output ipv4_addr_t                   rsp_gateway     // which (with rsp_has_gw)
);

  // the match and the action in flops, the gateways in LUTRAM
  typedef struct packed {
    ipv4_addr_t prefix;  // [73:42]
    ipv4_addr_t mask;    // [41:10]
    route_act_t act;     // [9:0]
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
  always_ff @(negedge rst_n or posedge clk) begin
    if (rst_n == 1'b0) begin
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
  // Two registered steps, as an IPv4 destination comes in over two beats:
  // the upper halves of the 64 compares (hi_q, from req_hi), then with
  // req_lo the lower halves, the first match, its action and index (rsp*).
  // So the egress lookup decides from flops. With the whole compares
  // registered and the select after them, select and decisions in one clock
  // were up to 25 LUT levels, the worst bus_cpu.clk path (#99)
  logic [ENTRY_COUNT-1:0] hi_vec, hi_q, hit_vec;

  for (genvar k = 0; k < ENTRY_COUNT; k++) begin : g_cam_match
    assign hi_vec[k]  = valid[k]
                      & ((req_hi & routes[k].mask[31:16]) ==
                         (routes[k].prefix[31:16] & routes[k].mask[31:16]));
    assign hit_vec[k] = hi_q[k]
                      & ((req_lo & routes[k].mask[15:0]) ==
                         (routes[k].prefix[15:0] & routes[k].mask[15:0]));
  end

  always_ff @(negedge rst_n or posedge clk) begin
    if (rst_n == 1'b0) begin
      hi_q <= '0;
    end
    else begin
      hi_q <= hi_vec;
    end
  end

  // The first match: a balanced tree of 2-way picks (log2 ENTRY_COUNT
  // levels), not a 64-long priority chain. Node n picks its lower child
  // (2n+1, the lower entries) when that has a hit, else its upper one
  // (2n+2); the leaves, ENTRY_COUNT-1 to 2*ENTRY_COUNT-2, are the entries
  // in order, each with what it does, so no 64:1 multiplexer follows
  if ((1 << ROUTE_IDX_W) != ENTRY_COUNT) begin : g_param_check
    $error("lkup_route_mem: ENTRY_COUNT must be a power of 2");
  end

  typedef struct packed {
    logic                   hit;
    logic [ROUTE_IDX_W-1:0] idx;
    route_act_t             act;
    logic                   has_gw;
  } pick_t;

  pick_t pick[2*ENTRY_COUNT-1];

  for (genvar k = 0; k < ENTRY_COUNT; k++) begin : g_leaf
    assign pick[ENTRY_COUNT-1+k] = '{
            hit: hit_vec[k],
            idx: ROUTE_IDX_W'(k),
            act: routes[k].act,
            has_gw: has_gw[k]
        };
  end

  for (genvar n = 0; n < ENTRY_COUNT - 1; n++) begin : g_pick
    assign pick[n] = pick[2*n+1].hit ? pick[2*n+1] : pick[2*n+2];
  end

  // the first match, registered (rsp*): what it does, its index and whether it
  // has a gateway (control, reset)
  always_ff @(negedge rst_n or posedge clk) begin
    if (rst_n == 1'b0) begin
      rsp_hit       <= 1'b0;
      rsp_route_idx <= '0;
      rsp           <= DEFAULT;
      rsp_has_gw    <= 1'b0;
    end
    else begin
      rsp_hit       <= pick[0].hit;
      rsp_route_idx <= pick[0].hit ? pick[0].idx : '0;
      rsp           <= pick[0].hit ? pick[0].act : DEFAULT;
      rsp_has_gw    <= pick[0].hit & pick[0].has_gw;
    end
  end

  // the gateway: a LUTRAM read at the registered index, in the clock of rsp.
  // Not a RAM address off the pick tree: at full fill that was the worst
  // egress path (Vivado: -3.1 ns)
  assign rsp_gateway = gateways[rsp_route_idx];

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
