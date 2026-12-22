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
//   DPE top-level module testbench
//==========================================================================


module tb;
   import dpe_pkg::*;
   import dpe_tb_pkg::*;

   logic clk;
   logic rst;
   logic out_ready;  // tready of every output

   csr_pkg::csr__out_t from_csr;
   csr_pkg::csr__routing_table__external__in_t   rt_sta;
   csr_pkg::csr__neighbor_table__external__in_t  nb_sta;
   csr_pkg::csr__cryptokey_table__external__in_t ck_sta;
   axis_if #(.DATA_W(DPE_DATA_W), .ID_W(DPE_ID_W), .user_t(dpe_tuser_t)) from_port[DPE_PORTS] (.clk(clk), .rst_n(~rst));  // CPU, Ethernet 1 to 4
   axis_if #(.DATA_W(DPE_DATA_W), .ID_W(DPE_ID_W), .user_t(dpe_tuser_t)) to_port[DPE_PORTS] (.clk(clk), .rst_n(~rst));  // CPU, Ethernet 1 to 4

   // One test packet per input port. dst is where the DPE delivers it: its
   // dpe_switch.DUMMY.sv picks the output from the source port (CPU to ETH 1,
   // ETH 1 and ETH 2 to the CPU, ETH 3 and ETH 4 to each other).
   typedef struct packed {
      test_pkt_t cpu;
      test_pkt_t eth_1;
      test_pkt_t eth_2;
      test_pkt_t eth_3;
      test_pkt_t eth_4;
   } packet_data_t;

   const packet_data_t packet_data = '{
      cpu:   '{dst: DPE_ADDR_ETH_1, len: 6, data: '{8'h01, 8'h02, 8'h03, 8'h04, 8'h05, 8'h06}},
      eth_1: '{dst: DPE_ADDR_CPU,   len: 4, data: '{8'h0B, 8'h0C, 8'h0D, 8'h0E, 8'h00, 8'h00}},
      eth_2: '{dst: DPE_ADDR_CPU,   len: 5, data: '{8'h15, 8'h16, 8'h17, 8'h18, 8'h19, 8'h00}},
      eth_3: '{dst: DPE_ADDR_ETH_4, len: 4, data: '{8'h1F, 8'h20, 8'h21, 8'h22, 8'h00, 8'h00}},
      eth_4: '{dst: DPE_ADDR_ETH_3, len: 4, data: '{8'h29, 8'h2A, 8'h2B, 8'h2C, 8'h00, 8'h00}}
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
   dpe DUT (
      .from_csr(from_csr),
      .to_csr_dpe(),
      .to_csr_routing_table(rt_sta),
      .to_csr_neighbor_table(nb_sta),
      .to_csr_dpe_drops(),
      .to_csr_cryptokey_table(ck_sta),
      .from_port(from_port),
      .to_port(to_port)
   );

   // Sources and sinks
   dpe_tb_src #(.SRC(DPE_ADDR_CPU))   src_cpu   (.outp(from_port[0]));
   dpe_tb_src #(.SRC(DPE_ADDR_ETH_1)) src_eth_1 (.outp(from_port[1]));
   dpe_tb_src #(.SRC(DPE_ADDR_ETH_2)) src_eth_2 (.outp(from_port[2]));
   dpe_tb_src #(.SRC(DPE_ADDR_ETH_3)) src_eth_3 (.outp(from_port[3]));
   dpe_tb_src #(.SRC(DPE_ADDR_ETH_4)) src_eth_4 (.outp(from_port[4]));

   dpe_tb_sink #(.NAME("to_cpu"))   snk_cpu   (.ready(out_ready), .inp(to_port[0]));
   dpe_tb_sink #(.NAME("to_eth_1")) snk_eth_1 (.ready(out_ready), .inp(to_port[1]));
   dpe_tb_sink #(.NAME("to_eth_2")) snk_eth_2 (.ready(out_ready), .inp(to_port[2]));
   dpe_tb_sink #(.NAME("to_eth_3")) snk_eth_3 (.ready(out_ready), .inp(to_port[3]));
   dpe_tb_sink #(.NAME("to_eth_4")) snk_eth_4 (.ready(out_ready), .inp(to_port[4]));

   // Each output must receive p (from src) when p's dst selects it
   task automatic expect_on(input test_pkt_t p, input dpe_addr_t src);
      ports_t ports;
      ports = ports_of(p.dst);
      if (ports[0]) snk_cpu.expect_pkt(p, src);
      if (ports[1]) snk_eth_1.expect_pkt(p, src);
      if (ports[2]) snk_eth_2.expect_pkt(p, src);
      if (ports[3]) snk_eth_3.expect_pkt(p, src);
      if (ports[4]) snk_eth_4.expect_pkt(p, src);
   endtask

   // One CSR request to table t (0: routing, 1: neighbor, 2: cryptokey) for
   // a clock: a write with byte enables be (bit b: byte b, as soc_csr
   // expands them into wr_biten), or a read. wr_ack: the write acknowledge
   // in that clock
   task automatic tbl_req(input int t, input logic wr, input logic [12:0] addr,
                          input logic [31:0] data, input logic [3:0] be,
                          output logic wr_ack);
      logic [31:0] biten;
      for (int b = 0; b < 4; b++) biten[8*b+:8] = {8{be[b]}};
      case (t)
         0: begin
            from_csr.routing_table.req       = 1'b1;
            from_csr.routing_table.addr      = addr[10:0];
            from_csr.routing_table.req_is_wr = wr;
            from_csr.routing_table.wr_data   = data;
            from_csr.routing_table.wr_biten  = biten;
         end
         1: begin
            from_csr.neighbor_table.req       = 1'b1;
            from_csr.neighbor_table.addr      = addr[9:0];
            from_csr.neighbor_table.req_is_wr = wr;
            from_csr.neighbor_table.wr_data   = data;
            from_csr.neighbor_table.wr_biten  = biten;
         end
         default: begin
            from_csr.cryptokey_table.req       = 1'b1;
            from_csr.cryptokey_table.addr      = addr;
            from_csr.cryptokey_table.req_is_wr = wr;
            from_csr.cryptokey_table.wr_data   = data;
            from_csr.cryptokey_table.wr_biten  = biten;
         end
      endcase
      @(posedge clk);
      case (t)
         0:       wr_ack = rt_sta.wr_ack;
         1:       wr_ack = nb_sta.wr_ack;
         default: wr_ack = ck_sta.wr_ack;
      endcase
      @(negedge clk);
      from_csr.routing_table.req   = 1'b0;
      from_csr.neighbor_table.req  = 1'b0;
      from_csr.cryptokey_table.req = 1'b0;
   endtask

   // Byte stores into table t (the firmware's CSR_SET): a word, then one
   // byte with its value on every lane (as a RISC-V sb drives the bus), then
   // the upper half; read back, the bytes not written keep their value
   task automatic check_byte_writes(input int t, input string name, inout int errors);
      logic [31:0] rd;
      logic        ack, wr_ack[3], rd_wr_ack;
      tbl_req(t, 1'b1, 13'h10, 32'h11223344, 4'b1111, wr_ack[0]);
      tbl_req(t, 1'b1, 13'h10, 32'hAAAAAAAA, 4'b0010, wr_ack[1]);
      tbl_req(t, 1'b1, 13'h10, 32'hBBCCBBCC, 4'b1100, wr_ack[2]);
      tbl_req(t, 1'b0, 13'h10, 32'h0, 4'b0000, rd_wr_ack);
      case (t)
         0:       {ack, rd} = {rt_sta.rd_ack, rt_sta.rd_data};
         1:       {ack, rd} = {nb_sta.rd_ack, nb_sta.rd_data};
         default: {ack, rd} = {ck_sta.rd_ack, ck_sta.rd_data};
      endcase
      if (!wr_ack[0] || !wr_ack[1] || !wr_ack[2] || rd_wr_ack || !ack || rd !== 32'hBBCCAA44) begin
         $display("ERROR: %s table byte writes: read %08x (wr_ack %b%b%b%b, rd_ack %b), expected BBCCAA44 (wr_ack 1110, rd_ack 1)",
                  name, rd, wr_ack[0], wr_ack[1], wr_ack[2], rd_wr_ack, ack);
         errors++;
      end
      else $display("%s table byte writes: read %08x, OK", name, rd);
   endtask

   // Main stimulus process
   initial begin
      int errors;
      int tbl_errors;
      rst = 1;
      // all 0: no pause, empty tables (left X, the table RAMs' write
      // enables are X on 4-state simulators); wg_port too, which resets to
      // 51820 in hardware but takes no part in the routing checked here
      from_csr = '{default: '0};

      repeat (5) @(negedge clk);
      rst = 0;
      @(negedge clk);

      // The tables honour the CSR byte enables
      tbl_errors = 0;
      check_byte_writes(0, "routing", tbl_errors);
      check_byte_writes(1, "neighbor", tbl_errors);
      check_byte_writes(2, "cryptokey", tbl_errors);

      // All inputs at once
      fork
         src_cpu.send(packet_data.cpu);
         src_eth_1.send(packet_data.eth_1);
         src_eth_2.send(packet_data.eth_2);
         src_eth_3.send(packet_data.eth_3);
         src_eth_4.send(packet_data.eth_4);
      join

      repeat (20) @(negedge clk);  // drain

      expect_on(packet_data.cpu,   DPE_ADDR_CPU);
      expect_on(packet_data.eth_1, DPE_ADDR_ETH_1);
      expect_on(packet_data.eth_2, DPE_ADDR_ETH_2);
      expect_on(packet_data.eth_3, DPE_ADDR_ETH_3);
      expect_on(packet_data.eth_4, DPE_ADDR_ETH_4);
      snk_cpu.report();
      snk_eth_1.report();
      snk_eth_2.report();
      snk_eth_3.report();
      snk_eth_4.report();
      errors = snk_cpu.errors + snk_eth_1.errors + snk_eth_2.errors + snk_eth_3.errors
             + snk_eth_4.errors + tbl_errors;
      if (errors == 0) $display("RESULT: PASS");
      else             $display("RESULT: FAIL (%0d errors)", errors);
      $finish(2);
   end

   // Output back-pressure: tready low now and then
   initial begin
      out_ready = 0;
      @(negedge clk);
      out_ready = 1;
      repeat (7) @(negedge clk);
      out_ready = 0;
      @(negedge clk);
      out_ready = 1;
      repeat (4) @(negedge clk);
      out_ready = 0;
      repeat (3) @(negedge clk);
      out_ready = 1;
      repeat (4) @(negedge clk);
      out_ready = 0;
      repeat (2) @(negedge clk);
      out_ready = 1;
      repeat (6) @(negedge clk);
      out_ready = 0;
      repeat (2) @(negedge clk);
      out_ready = 1;
   end
endmodule

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
