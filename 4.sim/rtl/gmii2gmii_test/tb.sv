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
//   GMII-to-GMII loopback testbench
//==========================================================================


module tb
   import dpe_pkg::*;
();
   glbl glbl ();  // the GSR the Xilinx primitive models read

   // Constants

   // Clock and reset signals
   logic clk;
   logic clk25;
   logic rst;

   // Interfaces
   axis_if #(.DATA_W(DPE_DATA_W), .ID_W(DPE_ID_W), .user_t(dpe_tuser_t)) inp  (.clk(clk), .rst_n(~rst));
   axis_if #(.DATA_W(DPE_DATA_W), .ID_W(DPE_ID_W), .user_t(dpe_tuser_t)) outp (.clk(clk), .rst_n(~rst));
   // into the MAC, as eth_mac makes it: tuser the bad-frame flag (1 bit), tuser.bad
   axis_if #(.DATA_W(DPE_DATA_W), .ID_W(1)) mac_in (.clk(clk), .rst_n(~rst));
   assign mac_in.tdata  = inp.tdata;
   assign mac_in.tkeep  = inp.tkeep;
   assign mac_in.tvalid = inp.tvalid;
   assign inp.tready    = mac_in.tready;
   assign mac_in.tlast  = inp.tlast;
   assign mac_in.tuser  = inp.tuser.bad;
   assign mac_in.tid    = '0;
   logic       gmii_rx_clk;
   logic [7:0] gmii_rxd;
   logic       gmii_rx_dv;
   logic       gmii_rx_er;
   // verilator lint_off UNUSED
   logic       gmii_tx_clk;
   // verilator lint_on UNUSED
   logic [7:0] gmii_txd;
   logic       gmii_tx_en;
   logic       gmii_tx_er;

   // Test data type and constants
   typedef logic [127:0] test_data_t [11];
   typedef test_data_t packet_data_t [4];

   const packet_data_t packet_data = '{
      '{128'h00050008F85ABFE5363A83B59434E6A2,
        128'h090A0100090A26631140000017039C00,
        128'hF40600000001AE1488006CCAC6A90200,
        128'hCF2C3786BC020000000000000002AB7D,
        128'hD2302D3D2334C570347A3263B7398A20,
        128'h989CF26AF51C16BD8C5466DC08A9DB53,
        128'h85E58342D52EAB3CABF4B5FF0AF991C3,
        128'h08A437F52A662C69698CAA1B663078ED,
        128'h70BBF2FAB15757F16B1983B4E1E38051,
        128'h3319107F4160B4F8E66A004C3BBE7331,
        128'h0000000000005430B61799C89613B7E3},
      '{128'h00450008F85ABFE5363A83B59434E6A2,
        128'h090A0100090A26631140000017039C00,
        128'hF40600000004AE1488006CCAC6A90200,
        128'hCF2C3786BC020000000000000002AB7D,
        128'hD2302D3D2334C570347A3263B7398A20,
        128'h989CF26AF51C16BD8C5466DC08A9DB53,
        128'h85E58342D52EAB3CABF4B5FF0AF991C3,
        128'h08A437F52A662C69698CAA1B663078ED,
        128'h70BBF2FAB15757F16B1983B4E1E38051,
        128'h3319107F4160B4F8E66A004C3BBE7331,
        128'h0000000000005430B61799C89613B7E3},
      '{128'h00450008F85ABFE5363A83B59434E6A2,
        128'h090A0100090A26631140000017039C00,
        128'hF40600000001AE1488006CCAC6A90200,
        128'hCF2C3786BC020000000000000002AB7D,
        128'hD2302D3D2334C570347A3263B7398A20,
        128'h989CF26AF51C16BD8C5466DC08A9DB53,
        128'h85E58342D52EAB3CABF4B5FF0AF991C3,
        128'h08A437F52A662C69698CAA1B663078ED,
        128'h70BBF2FAB15757F16B1983B4E1E38051,
        128'h3319107F4160B4F8E66A004C3BBE7331,
        128'h0000000000005430B61799C89613B7E3},
      '{128'h00450008F85ABFE5363A83B59434E6A2,
        128'h090A0100090A275D1140000076093C00,
        128'hF406000000044E1428006CCAC6A90200,
        128'h1D65B6E256190000000000000003AB7D,
        128'h0000000000007196D0A09230B29CF5D4,
        '0,
        '0,
        '0,
        '0,
        '0,
        '0}
   };

   // Clock generation
   initial begin
      clk   = 1'b0;
      clk25 = 1'b0;
   end
   always #4ns clk = ~clk;  // 125 MHz
   always #20ns clk25 = ~clk25;  // 25 MHz

   // DUT instantiation
   eth_mac_1g_gmii_fifo #(
      .ENABLE_PADDING(1),
      .MIN_FRAME_LENGTH(64),
      .TX_FIFO_DEPTH(4096),
      .RX_FIFO_DEPTH(4096)
   ) DUT (
      .gtx_clk(clk),
      .gtx_rst(rst),
      .tx_axis(mac_in),
      .rx_axis(outp),

      .gmii_rx_clk(gmii_rx_clk),
      .gmii_rxd(gmii_rxd),
      .gmii_rx_dv(gmii_rx_dv),
      .gmii_rx_er(gmii_rx_er),
      .mii_tx_clk(clk25),
      .gmii_tx_clk(gmii_tx_clk),
      .gmii_txd(gmii_txd),
      .gmii_tx_en(gmii_tx_en),
      .gmii_tx_er(gmii_tx_er),

      .speed(),
      .tx_fifo_overflow(),
      .tx_fifo_flush(),
      .tx_clk_ok(),

      .cfg_ifg(8'd12),
      .cfg_tx_enable(1'b1),
      .cfg_rx_enable(1'b1)
   );

   assign gmii_rx_clk = clk25;
   assign gmii_rxd = gmii_txd;
   assign gmii_rx_dv = gmii_tx_en;
   assign gmii_rx_er = gmii_tx_er;

   // what the MAC sends (gmii_tx_en rising edges, clocks of gmii_tx_er) and
   // what comes back (frames out of the RX FIFO)
   int   tx_frames, tx_er_clks, rx_frames, rx_beat;
   logic [4:0] rx_seen;  // the frames received, by their number
   logic [7:0] rx_id;  // the number in a received beat 4
   assign rx_id = outp.tdata[7:0] ^ packet_data[0][4][7:0];
   logic tx_en_q;
   always_ff @(posedge clk25) begin
      if (rst) begin
         tx_en_q    <= 1'b0;
         tx_frames  <= 0;
         tx_er_clks <= 0;
      end
      else begin
         tx_en_q <= gmii_tx_en;
         if (gmii_tx_en && !tx_en_q) begin
            tx_frames <= tx_frames + 1;
            $display("%t frame %0d sent", $time, tx_frames + 1);
         end
         if (gmii_tx_er) tx_er_clks <= tx_er_clks + 1;
      end
   end
   always_ff @(posedge clk) begin
      if (rst) begin
         rx_frames <= 0;
         rx_beat   <= 0;
         rx_seen   <= '0;
      end
      else if (outp.tvalid && outp.tready) begin
         rx_beat <= outp.tlast ? 0 : rx_beat + 1;
         if (rx_beat == 4) begin
            if (rx_id < 8'd5) rx_seen[rx_id[2:0]] <= 1'b1;
            $display("%t frame %0d received", $time, rx_id);
         end
         if (outp.tlast) rx_frames <= rx_frames + 1;
      end
   end

   // Main stimulus process
   initial begin
      // Initialize input interface
      inp.tvalid = 0;
      inp.tlast = 0;
      inp.tkeep = '0;
      inp.tdata = '0;
      inp.tuser = '0;

      // Reset assertion; its edge, not only its level: the MAC's and the
      // FIFOs' resets are asynchronous, and with two states a reset that is
      // high from the start has no edge
      rst = 0;
      #1ns rst = 1;
      repeat (4) @(negedge clk);
      @(posedge clk);
      @(negedge clk);
      rst = 0;
      // the speed detect finds 100 Mb/s first (it starts at 1000): the switch
      // of the TX clock that follows holds the TX side in reset and empties
      // its FIFO (gmii_phy_if), so the frames go once it has settled
      repeat (2500) @(negedge clk);

      // Input stimulus: packet 0 five times, each with its number in byte 0
      // of beat 4, the third (2) marked bad at its tlast (tuser.bad:
      // streaming decrypt's mark)
      for (int f = 0; f < 5; f++) begin
         @(negedge clk);
         inp.tvalid = 1;
         for (int i = 0; i < 11; i++) begin
            inp.tdata = packet_data[0][i] ^ ((i == 4) ? 128'(f) : '0);
            inp.tkeep = (i == 10)?16'h03FF:16'hFFFF;
            inp.tlast = (i == 10);
            inp.tuser.bad = (f == 2) && (i == 10);
            @(posedge clk);
            // the TX FIFO (DROP_WHEN_FULL) keeps tready high: a frame it
            // cannot take it drops. Kept so the bench stays AXI-Stream
            /* verilator lint_off UNUSEDLOOP */
            while (!inp.tready) @(posedge clk);
            /* verilator lint_on UNUSEDLOOP */
            @(negedge clk);
         end
         inp.tvalid = 0;
         inp.tlast = 0;
         inp.tkeep = '0;
         inp.tdata = '0;
         inp.tuser = '0;
      end

      repeat (200000) @(negedge clk);  // the frames at 100 Mb/s (MII, mii_tx_clk 25 MHz)
      // frame FIFO: the bad frame never leaves (no gmii_tx_er); streaming:
      // it leaves with gmii_tx_er, and the receiver drops it. Either way the
      // good frames come back, the bad one not
      // frames 0, 1, 3 and 4 back, 2 never. The TX FIFO is a frame
      // FIFO: the frame marked bad never leaves it (no gmii_tx_er)
      if (rx_seen != 5'b11011 || tx_frames != 4 || tx_er_clks != 0) begin
         $display("RESULT: FAIL (%0d frames sent, %0d clocks of gmii_tx_er, received %b)",
                  tx_frames, tx_er_clks, rx_seen);
      end
      else begin
         $display("RESULT: PASS (the frame marked bad dropped in the TX FIFO; %0d sent, %0d received)",
                  tx_frames, rx_frames);
      end
      $display("Stimulus completed successfully at %t", $time);
   $finish(2);
   end

   // Output ready control process
   initial begin
      @(posedge clk);
      @(negedge clk);
      outp.tready = 1;
      /*repeat (10) @(negedge clk);
      outp.tready = 0;
      @(negedge clk);
      outp.tready = 1;
      repeat (16) @(negedge clk);
      outp.tready = 0;
      repeat (2) @(negedge clk);
      outp.tready = 1;
      */
   end

   // Monitor process
   int expected_data_count;

   always @(posedge clk) begin
      if (rst) begin
         expected_data_count <= 0;
      end else begin
         if (outp.tvalid && outp.tready) begin
            expected_data_count <= expected_data_count + 1;

            if (outp.tlast) begin
               $display("Packet received with %0d words", expected_data_count);
               expected_data_count <= 0;
            end
         end
      end
   end
endmodule

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
