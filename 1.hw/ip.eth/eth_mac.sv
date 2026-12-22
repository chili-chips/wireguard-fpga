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
//   Triple-Speed Ethernet Wrapper
//==========================================================================

module eth_mac
  import dpe_pkg::*;
  import net_pkg::*;
(
    input  logic       gtx_clk,
    input  logic       gtx_rst,
    gmii_if.MST        gmii,
    output logic [1:0] speed,
    output logic       tx_clk_ok,  // the TX clock runs (tx_fifo's clock)
    output logic [1:0] tx_drop,    // frames to the port dropped this clock (tx_fifo's clock)
    axis_if.s_axis     tx_fifo,
    axis_if.m_axis     rx_fifo
);
  // into the TX FIFO: tuser its bad-frame flag (1 bit), the DPE's tuser.bad
  // (streaming decrypt: a tag that did not check out). The TX FIFO is a
  // frame FIFO that drops a frame marked bad (axis_async_fifo: its only
  // mode), so none of it goes out (4.sim/rtl/gmii2gmii_test checks it)
  axis_if #(
      .DATA_W ($bits(tx_fifo.tdata)),
      .ID_W   (1)
  ) tx_mac (
      .clk   (tx_fifo.clk),
      .rst_n (tx_fifo.rst_n)
  );

  // A port never holds the data plane. Its TX FIFO takes every beat at once
  // (tready high): it drops a frame that finds it full or its write side in
  // the TX clock's reset, which a stopped TX clock holds (a frame cut by
  // that reset too: its start never leaves the FIFO). A frame that starts
  // while the TX clock is stopped (tx_clk_ok 0: no link) is dropped here,
  // whole: the FIFO, not in a reset, would keep it and send it stale once a
  // link comes up. A frame that has started goes on into the FIFO: cutting
  // it here would leave the FIFO without its end. A TX reset (the TX clock
  // switch at a link up or speed change) wipes the frames in the FIFO and the
  // one the MAC sends: the FIFO counts them (tx_fifo_flush). tx_drop counts
  // every drop
  logic  tx_in_frame;  // a frame has started and not ended
  logic  tx_drop_frame;  // the frame that has started is dropped
  logic  tx_drop_now;  // this beat is dropped
  assign tx_drop_now = tx_in_frame ? tx_drop_frame : ~tx_clk_ok;
  logic  tx_beat;
  assign tx_beat     = tx_fifo.tvalid & tx_fifo.tready;
  logic  tx_fifo_overflow;  // a frame the TX FIFO dropped (full), a clock after its last beat
  logic  tx_stop_drop;  // a frame dropped here, a clock after its last beat
  logic  tx_fifo_flush;  // a frame a TX reset wiped from the TX FIFO, or cut on the pins

  // tx_drop: the pulses a clock later. tx_stop_drop and tx_fifo_overflow
  // come a clock after their frame's last beat, and two frames never end in
  // one clock, so they never come together; tx_fifo_flush may come with
  // either: 2 bits
  always_ff @(negedge tx_fifo.rst_n or posedge tx_fifo.clk) begin
    if (tx_fifo.rst_n == 1'b0) begin
      tx_in_frame   <= 1'b0;
      tx_drop_frame <= 1'b0;
      tx_stop_drop  <= 1'b0;
      tx_drop       <= 2'd0;
    end
    else begin
      if (tx_beat) begin
        tx_in_frame   <= ~tx_fifo.tlast;
        tx_drop_frame <= tx_drop_now;
      end
      tx_stop_drop <= tx_beat & tx_fifo.tlast & tx_drop_now;
      tx_drop      <= {1'b0, tx_stop_drop | tx_fifo_overflow} + {1'b0, tx_fifo_flush};
    end
  end

  assign tx_mac.tdata   = tx_fifo.tdata;
  assign tx_mac.tkeep   = tx_fifo.tkeep;
  assign tx_mac.tvalid  = tx_fifo.tvalid & ~tx_drop_now;
  assign tx_fifo.tready = tx_mac.tready | tx_drop_now;
  assign tx_mac.tlast   = tx_fifo.tlast;
  assign tx_mac.tuser   = tx_fifo.tuser.bad;
  assign tx_mac.tid     = '0;

  // the inter-frame gap, in bytes
  localparam logic [7:0] CFG_IFG = 8'(ETH_IFG_BYTES);

  // FIFOs of DPE_PORT_FIFO_BYTES (dpe_pkg: 8 KB, why)
  eth_mac_1g_gmii_fifo #(
      .ENABLE_PADDING   (1),
      .MIN_FRAME_LENGTH (ETH_MIN_FRAME_LEN),
      .TX_FIFO_DEPTH    (DPE_PORT_FIFO_BYTES),
      .RX_FIFO_DEPTH    (DPE_PORT_FIFO_BYTES)
  ) eth (
      .gtx_clk (gtx_clk),
      .gtx_rst (gtx_rst),

      .tx_axis (tx_mac),
      .rx_axis (rx_fifo),

      .gmii_rx_clk (gmii.rx_clk),
      .gmii_rxd    (gmii.rxd),
      .gmii_rx_dv  (gmii.rxdv),
      .gmii_rx_er  (gmii.rxer),
      .mii_tx_clk  (gmii.mii_tx_clk),
      .gmii_tx_clk (gmii.gtx_clk),
      .gmii_txd    (gmii.txd),
      .gmii_tx_en  (gmii.txen),
      .gmii_tx_er  (gmii.txer),

      .speed            (speed),
      .tx_fifo_overflow (tx_fifo_overflow),
      .tx_fifo_flush    (tx_fifo_flush),
      .tx_clk_ok        (tx_clk_ok),

      .cfg_ifg       (CFG_IFG),
      .cfg_tx_enable (1'b1),
      .cfg_rx_enable (1'b1)
  );
endmodule

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
