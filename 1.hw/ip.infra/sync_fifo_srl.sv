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
//   Shallow synchronous FIFO made with technology-specific shift registers.
//
//   Compared to implementation with standard dual-port RAM based FIFO storage,
//   this design is smaller in size, as it does not need to maintain explicit
//   WritePointer. Its ReadPointer can also serve as occupancy counter, which
//   further reduces flop and logic utilization.
//
//   This is an interesting, thought provoking approach, hence good for teaching
//
//   The storage is a shift register: a write shifts every entry up by one,
//   the newest in entry 0; the oldest is in entry rd_addr, read without a
//   clock (dout_comb, fall-through) or a clock later (dout). On Xilinx
//   7-series an entry bit is an SRL: 16 or 32 deep in one LUT6 (SRL16E,
//   SRLC32E), 64 deep in two and a MUXF7, 128 and 256 in 4 and 8. AWIDTH 4
//   to 8; deeper: sync_fifo_ram. A write to a full FIFO is dropped (full
//   tells it), even with a read in the same clock
//==========================================================================

module sync_fifo_srl #(
    parameter int DWIDTH = 16,
    parameter int AWIDTH = 4    // 2**AWIDTH entries: 4 to 8
) (
    input  logic              arst_n,
    input  logic              clk,

    //-------------------------------------------------
    input  logic [DWIDTH-1:0] din,        // input data into FIFO
    input  logic              we,         // FIFO write enable
    input  logic              re,         // FIFO read enable

    //----------------------------------------------
    output logic [  AWIDTH:0] dcount,     // fullness (occupancy) of FIFO in DWIDTH words
    output logic              empty,      // 1 when FIFO is empty
    output logic              full,       // 1 when FIFO is full
                                          //
    output logic [DWIDTH-1:0] dout_comb,  // "look-ahead" output data from FIFO
    output logic [DWIDTH-1:0] dout        // standard, one clock latency output from FIFO
);

  if ((AWIDTH < 4) || (AWIDTH > 8)) begin : g_bad_awidth
    $error("sync_fifo_srl: AWIDTH = %0d, 4 to 8 (deeper: sync_fifo_ram)", AWIDTH);
  end

  localparam int DEPTH = 2 ** AWIDTH;

  typedef logic [AWIDTH-1:0] addr_t;
  typedef logic [AWIDTH : 0] dcount_t;

  logic we_protected, re_protected;

  // {empty, rd_addr}: the occupancy - 1, so rd_addr is the oldest entry;
  // empty: all ones (-1)
  addr_t rd_addr;

  assign dcount       = dcount_t'({empty, rd_addr} + dcount_t'(1));
  assign full         = dcount[AWIDTH];

  assign we_protected = we & ~full;  //-\ logic for prevention of overflow
  assign re_protected = re & ~empty;  //-/  and underflow


  always_ff @(negedge arst_n or posedge clk) begin : _fifo_ctrl

    if (arst_n == 1'b0) begin
      rd_addr <= '1;
      empty   <= 1'b1;
    end
    else begin
      unique case ({
        we_protected, re_protected
      })

        // reading without writing: Decrement data occupancy count
        //  (*) we can to this only when 'empty=0'
        2'b01: begin
          {empty, rd_addr} <= dcount_t'({empty, rd_addr} - dcount_t'(1));
        end

        // writing without reading: Increment data occupancy count
        //  (*) we can to this only when 'full=0'
        2'b10: begin
          {empty, rd_addr} <= dcount_t'({empty, rd_addr} + dcount_t'(1));
        end

        // leave alone if (neither reading nor writing)
        //  or (simultaneously reading and writing)
        default: begin
        end
      endcase

    end
  end : _fifo_ctrl


  //------------------------------------------------------------
  // storage element: a shift register per data bit, read at rd_addr
  // (an SRL: data only, no reset)
  //------------------------------------------------------------
  for (genvar b = 0; b < DWIDTH; b++) begin : g_srl
    logic [DEPTH-1:0] srl;

    always_ff @(posedge clk) begin
      if (we_protected == 1'b1) begin
        srl <= {srl[DEPTH-2:0], din[b]};
      end
    end

    // a part-select: Yosys read_slang makes a $shiftx of it, which
    // xilinx_srl maps to SRLs (of a bit-select it makes a $bmux, left in
    // flops; #103)
    assign dout_comb[b] = srl[rd_addr+:1];
  end

  always_ff @(posedge clk) begin
    if (re_protected == 1'b1) begin
      dout <= dout_comb;
    end
  end

endmodule : sync_fifo_srl

/*
-----------------------------------------------------------------------------
Version History:
-----------------------------------------------------------------------------
 2023/1/2 JI: original creation
*/

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
