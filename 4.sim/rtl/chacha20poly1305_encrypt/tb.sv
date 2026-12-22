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
//   ChaCha20Poly1305 encryption core testbench, self-checking.
//   The old PipelineC C core (3.build/pipelinec_build) gets two packets
//   (56 and 71 bytes) under the RFC 8439 section 2.8.2 key and nonce, with a
//   29-byte AAD. Checked: exactly two packets out within TIMEOUT clocks, each
//   its ciphertext beats (as many as in, the same tkeep) and then one 16-byte
//   tag beat with tlast; the ciphertext equals RFC 8439 ChaCha20 (counter
//   from 1); the tag equals the C core's own (known non-RFC) tag, a
//   regression pin. Prints RESULT: PASS or RESULT: FAIL.
//==========================================================================


module tb;
   import dpe_pkg::*;

   // Constants
   localparam int NPKT    = 2;
   localparam int NBEAT   = 9;     // input beats of both packets
   localparam int TIMEOUT = 2000;  // clocks after the input for both packets out

   // Clock and reset signals
   logic clk;
   logic rst;

   // Interfaces
   axis_if #(.DATA_W(DPE_DATA_W), .ID_W(DPE_ID_W), .user_t(dpe_tuser_t)) inp(.clk(clk), .rst_n(~rst));
   axis_if #(.DATA_W(DPE_DATA_W), .ID_W(DPE_ID_W), .user_t(dpe_tuser_t)) outp(.clk(clk), .rst_n(~rst));

   // Test data: the beats of both packets one after the other, byte 0 in
   // bits [7:0]. Packet 0: "Hello CHILIChips - Wireguard team, let's test
   // this aead!" (56 bytes), packet 1: "PipelineC is the best HDL around :)
   // Let's go CHILIChips Wireguard team!" (71 bytes); the last beat of each
   // partial, its tkeep the true byte count
   const int          pkt_beats [NPKT] = '{4, 5};
   const logic [15:0] last_keep [NPKT] = '{16'h00FF, 16'h007F};

   const logic [127:0] plaintext [NBEAT] = '{
      128'h7370696843494C494843206F6C6C6548,
      128'h61657420647261756765726957202D20,
      128'h6874207473657420732774656C202C6D,
      128'h00000000000000002164616561207369,
      128'h6568742073692043656E696C65706950,
      128'h646E756F7261204C4448207473656220,
      128'h494843206F6720732774654C20293A20,
      128'h7261756765726957207370696843494C,
      128'h000000000000000000216D6165742064
   };

   // RFC 8439 ChaCha20 of the plaintext above, block counter from 1, with the
   // key and nonce given the DUT below (bytes past tkeep 0, not compared).
   // Made offline with a pure-Python RFC 8439 ChaCha20-Poly1305 (checked
   // against the section 2.8.2 test vector), not by the core
   const logic [127:0] ciphertext [NBEAT] = '{
      128'hDD7AE85EB8C6AE5CF203DD6E31851ED7,
      128'hC466F675E3A2EBA8B90B736068A8EDE1,
      128'h8026FB8E7CD7AE985879FAC954EBB223,
      128'h00000000000000006E0908DB0F92771C,
      128'hCB62F51688E6C256DF2E946D389912CF,
      128'hC16DF73AF5B1AA919A26217D4CEDA2E1,
      128'hA11A98DA60D5FACB0C2AEBE018E2A46E,
      128'h2B7ACD76AAF7CD376F1E19D706F14D39,
      128'h000000000000000000CF74233AB09198
   };

   // The tag: the C core's known non-RFC tag, NOT RFC 8439 (its Poly1305
   // math is wrong and stays so, 3.build/pipelinec_build/README.md). A
   // regression pin, taken from the core's own output (2026-12-11): it fails
   // when the core's behaviour changes. The RFC 8439 tags would be
   // 128'h659A7FB074DABBD31DA89536D5297DA4 and
   // 128'h2473F7DF0E045382A46E62F9DDC86DA6
   const logic [127:0] core_tag [NPKT] = '{
      128'h7CBA3DECA891CBA76C03152D6A7DA85D,
      128'h791B8005E5B2B8F7689A090F1FE3C707
   };

   // Clock generation
   // 80 MHz at 1 ns precision: halves of 6, 6, 7, 6 ns, 12.5 ns on average
   initial begin
      clk = 1'b0;
      forever begin
         #6ns clk = 1'b1;
         #6ns clk = 1'b0;
         #7ns clk = 1'b1;
         #6ns clk = 1'b0;
      end
   end

   // DUT instantiation
   chacha20poly1305_encrypt DUT (
      .clk_80p0(clk),
      .encrypt_key(256'h9F9E9D9C9B9A999897969594939291908F8E8D8C8B8A89888786858483828180),
      .encrypt_nonce(96'h474645444342414000000007),
      // "Additional authenticated data", 29 bytes
      .encrypt_aad(256'h0000006174616420646574616369746E6568747561206C616E6F697469646441),
      .encrypt_aad_len(8'd29),
      .encrypt_s_axis_tdata(inp.tdata),
      .encrypt_s_axis_tkeep(inp.tkeep),
      .encrypt_s_axis_tlast(inp.tlast),
      .encrypt_s_axis_tvalid(inp.tvalid),
      .encrypt_m_axis_tready(outp.tready),
      .encrypt_s_axis_tready(inp.tready),
      .encrypt_m_axis_tdata(outp.tdata),
      .encrypt_m_axis_tkeep(outp.tkeep),
      .encrypt_m_axis_tlast(outp.tlast),
      .encrypt_m_axis_tvalid(outp.tvalid)
   );

   // Monitor and checker state
   int errors;
   int pkts_out;  // packets out (tlast seen)
   int beat;      // beat of the current output packet
   int first;     // index in plaintext/ciphertext of its first beat

   // keep as a bit mask of tdata
   function automatic logic [127:0] keep_mask(logic [15:0] keep);
      for (int i = 0; i < 16; i++) keep_mask[8*i +: 8] = {8{keep[i]}};
   endfunction

   // A stalled DUT fails instead of ending quietly
   initial begin
      #100us;
      $display("RESULT: FAIL (watchdog: the run did not end)");
      $finish(2);
   end

   // Main stimulus process
   initial begin
      int idx;
      errors = 0;
      rst = 1;
      // Initialize input interface
      inp.tvalid = 0;
      inp.tlast = 0;
      inp.tkeep = '0;
      inp.tdata = '0;
      inp.tuser.bypass_all = 0;
      inp.tuser.bypass_stage = 0;
      inp.tuser.src = DPE_ADDR_ETH_1;
      inp.tuser.dst = DPE_ADDR_ETH_2;
      outp.tready = 1;

      // Reset assertion
      repeat (4) @(negedge clk);
      @(posedge clk);
      @(negedge clk);
      rst = 0;
      @(negedge clk);

      // Input stimulus: the packets back to back
      @(posedge clk);
      @(negedge clk);
      idx = 0;
      for (int p = 0; p < NPKT; p++) begin
         for (int i = 0; i < pkt_beats[p]; i++) begin
            inp.tvalid = 1;
            inp.tdata = plaintext[idx];
            inp.tlast = (i == pkt_beats[p] - 1);
            inp.tkeep = inp.tlast ? last_keep[p] : 16'hFFFF;
            @(posedge clk);
            while (!inp.tready) @(posedge clk);
            @(negedge clk);
            idx++;
         end
      end
      inp.tvalid = 0;
      inp.tlast = 0;
      inp.tkeep = '0;
      inp.tdata = '0;
      $display("Stimulus completed");

      // Both packets out within TIMEOUT clocks, then nothing more
      for (int t = 0; t < TIMEOUT && pkts_out < NPKT; t++) @(negedge clk);
      repeat (100) @(negedge clk);
      if (pkts_out != NPKT) begin
         $display("ERROR: %0d packets out, want %0d", pkts_out, NPKT);
         errors++;
      end
      if (errors == 0) $display("RESULT: PASS");
      else             $display("RESULT: FAIL (%0d errors)", errors);
      $finish(2);
   end

   // Output ready control process
   initial begin
      @(posedge clk);
      @(negedge clk);
      outp.tready = 1;
   end

   // Monitor process: each output beat against the reference
   always @(posedge clk) begin
      if (rst) begin
         beat     <= 0;
         first    <= 0;
         pkts_out <= 0;
      end else if (outp.tvalid && outp.tready) begin
         if (pkts_out >= NPKT) begin
            $display("ERROR: beat %h after the last packet", outp.tdata);
            errors++;
         end else if (!outp.tlast) begin : ct_beat
            // a ciphertext beat
            logic [15:0] keep;
            keep = (beat == pkt_beats[pkts_out] - 1) ? last_keep[pkts_out] : 16'hFFFF;
            if (beat >= pkt_beats[pkts_out]) begin
               $display("ERROR: packet %0d: ciphertext beat %0d, it has %0d", pkts_out, beat,
                        pkt_beats[pkts_out]);
               errors++;
            end else if (outp.tkeep != keep) begin
               $display("ERROR: packet %0d beat %0d: tkeep %h, want %h", pkts_out, beat,
                        outp.tkeep, keep);
               errors++;
            end else if ((outp.tdata & keep_mask(keep)) != ciphertext[first + beat]) begin
               $display("ERROR: packet %0d beat %0d: ciphertext %h, want %h", pkts_out, beat,
                        outp.tdata & keep_mask(keep), ciphertext[first + beat]);
               errors++;
            end
            beat <= beat + 1;
         end else begin
            // the tag beat
            $display("Packet %0d out: %0d ciphertext beats, tag %h", pkts_out, beat, outp.tdata);
            if (beat != pkt_beats[pkts_out]) begin
               $display("ERROR: packet %0d: %0d ciphertext beats, want %0d", pkts_out, beat,
                        pkt_beats[pkts_out]);
               errors++;
            end
            if (outp.tkeep != 16'hFFFF) begin
               $display("ERROR: packet %0d tag: tkeep %h, want ffff", pkts_out, outp.tkeep);
               errors++;
            end
            if (outp.tdata != core_tag[pkts_out]) begin
               $display("ERROR: packet %0d: tag %h, want the core's known %h", pkts_out,
                        outp.tdata, core_tag[pkts_out]);
               errors++;
            end
            first    <= first + pkt_beats[pkts_out];
            beat     <= 0;
            pkts_out <= pkts_out + 1;
         end
      end
   end
endmodule

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
