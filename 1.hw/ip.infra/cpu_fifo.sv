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
//   CPU FIFOs
//==========================================================================
module cpu_fifo
  import csr_pkg::*;
  import dpe_pkg::*;
(
    input  csr__out_t          from_csr,
    output csr__cpu_fifo__in_t to_csr,
    axis_if.s_axis             to_cpu,
    axis_if.m_axis             from_cpu
);
  // The FIFOs keep only what varies: their words are 512 x 36 bits in
  // RAMB18s, so each bit over a multiple of 36 costs a RAMB18.
  //
  // tid (#97) is a peer index, a cryptokey entry: DPE_ID_W = 6 bits, as the
  // CSR fields.
  //
  // tuser out of the CPU: the multiplexer makes src the port's address
  // (dpe_mux: DPE_ADDR_CPU for the CPU), so rx_fifo keeps bypass_all,
  // bypass_stage and dst (cpu_rx_user_t, 5 bits) and its output sets src to
  // the CPU. tuser into the CPU stays whole: src is the port the frame came
  // from, and dst is the CPU or a broadcast (dpe_demux sends a DPE_ADDR_BCAST
  // frame to the CPU too), so neither is constant.
  typedef struct packed {
    logic      bypass_all;    // [4]
    logic      bypass_stage;  // [3]
    dpe_addr_t dst;           // [2:0]
  } cpu_rx_user_t;

  // to_cpu -> tx_fifo -> csr_tx -> CSR, CSR -> csr_rx -> rx_fifo -> rx_out
  // -> from_cpu
  axis_if #(
      .DATA_W (DPE_DATA_W),
      .ID_W   (DPE_ID_W),
      .user_t (dpe_tuser_t)
  ) csr_tx (
      .clk   (to_cpu.clk),
      .rst_n (to_cpu.rst_n)
  );
  axis_if #(
      .DATA_W (DPE_DATA_W),
      .ID_W   (DPE_ID_W),
      .user_t (cpu_rx_user_t)
  ) csr_rx (
      .clk   (to_cpu.clk),
      .rst_n (to_cpu.rst_n)
  );
  axis_if #(
      .DATA_W (DPE_DATA_W),
      .ID_W   (DPE_ID_W),
      .user_t (cpu_rx_user_t)
  ) rx_out (
      .clk   (to_cpu.clk),
      .rst_n (to_cpu.rst_n)
  );

  //------------------------------------------------------------------
  // Into the CPU
  assign {
    to_csr.tx.data_127_96.tdata.next,
    to_csr.tx.data_95_64.tdata.next,
    to_csr.tx.data_63_32.tdata.next,
    to_csr.tx.data_31_0.tdata.next
  } = csr_tx.tdata;
  assign to_csr.tx.control.tkeep.next = csr_tx.tkeep;
  assign to_csr.tx.status.tvalid.next = csr_tx.tvalid;
  assign csr_tx.tready = from_csr.cpu_fifo.tx.trigger.tready.value;
  assign to_csr.tx.control.tlast.next = csr_tx.tlast;
  assign to_csr.tx.control.tuser_bypass_all.next = csr_tx.tuser.bypass_all;
  assign to_csr.tx.control.tuser_bypass_stage.next = csr_tx.tuser.bypass_stage;
  assign to_csr.tx.control.tuser_src.next = csr_tx.tuser.src;
  assign to_csr.tx.control.tuser_dst.next = csr_tx.tuser.dst;
  // tid (#97): the peer of a frame decrypted for the CPU (an echo request
  // through the tunnel, a next hop without a MAC), else 0
  assign to_csr.tx.control.tid.next = csr_tx.tid;

  //------------------------------------------------------------------
  // Out of the CPU: src restored
  assign csr_rx.tdata = {
    from_csr.cpu_fifo.rx.data_127_96.tdata.value,
    from_csr.cpu_fifo.rx.data_95_64.tdata.value,
    from_csr.cpu_fifo.rx.data_63_32.tdata.value,
    from_csr.cpu_fifo.rx.data_31_0.tdata.value
  };
  assign csr_rx.tkeep = from_csr.cpu_fifo.rx.control.tkeep.value;
  assign csr_rx.tvalid = from_csr.cpu_fifo.rx.trigger.tvalid.value;
  assign to_csr.rx.status.tready.next = csr_rx.tready;
  assign csr_rx.tlast = from_csr.cpu_fifo.rx.control.tlast.value;
  // no tuser_src from the CSR: the multiplexer sets src
  assign csr_rx.tuser = '{
          bypass_all: from_csr.cpu_fifo.rx.control.tuser_bypass_all.value,
          bypass_stage: from_csr.cpu_fifo.rx.control.tuser_bypass_stage.value,
          dst: dpe_addr_t'(from_csr.cpu_fifo.rx.control.tuser_dst.value)
      };
  // tid (#97): 0, or the peer the CPU's frame may leave by only (an echo
  // reply into the tunnel: the egress lookup checks its route)
  assign csr_rx.tid = from_csr.cpu_fifo.rx.control.tid.value;

  assign from_cpu.tdata = rx_out.tdata;
  assign from_cpu.tkeep = rx_out.tkeep;
  assign from_cpu.tvalid = rx_out.tvalid;
  assign rx_out.tready = from_cpu.tready;
  assign from_cpu.tlast = rx_out.tlast;
  assign from_cpu.tuser = '{
          bad: 1'b0,  // the CPU's frames are whole
          bypass_all: rx_out.tuser.bypass_all,
          bypass_stage: rx_out.tuser.bypass_stage,
          src: DPE_ADDR_CPU,
          dst: rx_out.tuser.dst
      };
  assign from_cpu.tid = rx_out.tid;

  //------------------------------------------------------------------
  // FIFOs of DPE_PORT_FIFO_BYTES (dpe_pkg: 8 KB, why). A word, bit by bit:
  //   tdata                       128
  //   tkeep, as a byte count        4  (KEEP_AS_COUNT; 0 is a full beat)
  //   tlast                         1
  //   tuser: rx_fifo 5, tx_fifo 9      (cpu_rx_user_t; dpe_tuser_t)
  //   tid, a cryptokey entry        6
  // rx_fifo: 144 bits, 4 RAMB18 of 36; tx_fifo: 148 bits, 5 RAMB18
  //
  // Into the CPU, a frame marked bad at its tlast (tuser.bad: streaming
  // decrypt, a tag that did not check out) is dropped whole: tx_fifo is a
  // frame FIFO, so none of it reaches the CPU. Never set without streaming
  // decrypt
  axis_fifo #(
      .DEPTH (DPE_PORT_FIFO_BYTES),
      .FRAME_FIFO (1),
      .DROP_WHEN_FULL (1),
      .DROP_BAD_FRAME (1),  // tuser.bad
      .USER_BAD_FRAME_VALUE (dpe_tuser_bad_mask()),
      .USER_BAD_FRAME_MASK (dpe_tuser_bad_mask()),
      .KEEP_AS_COUNT (1),  // frames: tkeep contiguous (firmware: 0xFFFF >> empty)
      .ID_ENABLE (1)  // tid: the peer of a decrypted echo request (#97)
  ) tx_fifo (
      .s_axis (to_cpu),
      .m_axis (csr_tx)
  );

  axis_fifo #(
      .DEPTH          (DPE_PORT_FIFO_BYTES),
      .FRAME_FIFO     (1),
      .DROP_WHEN_FULL (1),
      // frames: tkeep contiguous (firmware: 0xFFFF >> empty)
      .KEEP_AS_COUNT  (1),
      .ID_ENABLE      (1)                     // tid: the peer an echo reply is for (#97)
  ) rx_fifo (
      .s_axis (csr_rx),
      .m_axis (rx_out)
  );

endmodule

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
