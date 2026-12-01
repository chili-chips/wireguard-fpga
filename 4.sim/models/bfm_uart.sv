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
//   Minimal UART BFM, with all serial parameters fixed to:
//     - 115.2kbps (i.e. one bit period is 8.68usec)
//     - 8 Data bits
//     - 1 Stop bit
//     - 0 Parity
//
//  It provides the following Tx tasks:
//     - send_char  (<byte>);
//     - send_string(<string>);
//
//  along with always-on monitoring of Rx wire.
//
//  Run with +UART_BFM_DEBUG=1 for its debug messages (+UART_DEBUG=1: uart.sv's).
//
//  The bit time follows the UART's time base (TICK_CLKS, top UART_TICK_CLKS):
//  8.68us in hardware, shorter when the bench sets a lower one: 108.5 ns
//  (8.68 clocks) at TICK_CLKS 0, the co-simulation default.
//==========================================================================

module bfm_uart #(
   parameter bit SOP_TEST     = 1'b0,  // run sop_timeout() after the routes
   parameter int TIMEOUT_LOG2 = 21,    // the DUT's UART timeout (top UART_TIMEOUT_LOG2)
   parameter int TICK_CLKS    = soc_pkg::NUM_1US_CLKS,  // the DUT's UART time base (top UART_TICK_CLKS)
   parameter int BUS_STRESS_N = 0,     // #61: bus_stress() writes before the routes; 0 = off
   parameter bit CLI_MAILBOX  = 1'b0,  // the console for the user code (cli_mailbox), no routes
   // the console paced (cli_mailbox): each byte at most CLI_AHEAD ahead of
   // the firmware's echo. 0: full speed (the firmware's RX FIFO may then
   // overflow: "input lost"); a line the user code marks unpaced goes at
   // full speed either way
   parameter bit CLI_PACE     = 1'b1,
   parameter bit REBOOT_TEST  = 1'b0,  // #86: reboot_ck() after the neighbors
   parameter int FW_READY_US  = 30_000 // not booted by then: the neighbors anyway
) (
   input  logic  uart_rx,
   output logic  uart_tx
);

   // time for one bit in ns: 8.68us at the hardware's 1us tick
   byte unsigned rx_q[$];  // received bytes, for the session tests' replies
   int debug;  // +UART_BFM_DEBUG=1 on the simulator command line
   initial if (!$value$plusargs("UART_BFM_DEBUG=%d", debug)) debug = 0;

   localparam real BITIME_NS = 8_680.0 * (TICK_CLKS + 1)
                                       / (soc_pkg::NUM_1US_CLKS + 1);

//--------------------------------------
// Send
//--------------------------------------
   task send_char (input byte char);
     //START
      uart_tx = 1'b0;
      #(BITIME_NS * 1ns);

     //D0..7, LSB goes out first
      for (int i=0; i<8; i++) begin
         uart_tx = char[i];
         #(BITIME_NS * 1ns);
      end

     //STOP
      uart_tx = 1'b1;
      #(BITIME_NS * 1ns);
   endtask: send_char

//- - - - - - - - - - - - - - - - - - -
   task send_cmd (input string cmd);
   if (debug) begin
      $display("\n%t --START-- %m '$%s'\n", $time, cmd);
   end

     // Send Start-of-Command character
      send_char (.char("$"));

     // Send Command itself
      for (int i=0; i<cmd.len; i++) begin
         send_char (.char(cmd[i]));
      end

     // Send End-of-Command characters
      send_char (.char("\r"));
      send_char (.char("\n"));

   if (debug) begin
      $display("\n%t -- END -- %m '$%s'\n", $time, cmd);
   end
   endtask: send_cmd


//- - - - - - - - - - - - - - - - - - -
   task send_string (input string text);
   if (debug) begin
      $display("\n%t --START-- %m '%s'\n", $time, text);
   end

      for (int i=0; i<text.len; i++) begin
         send_char (.char(text[i]));
      end

     // Send 'C' End-of-String character
      send_char (.char(8'h0));

   if (debug) begin
      $display("\n%t -- END -- %m '%s'\n", $time, text);
   end
   endtask: send_string

//- - - - - - - - - - - - - - - - - - -
// UART bus master: write one DMEM/CSR word (protocol of 5.test/busw.UART.py)
   task automatic bus_write (input logic [31:0] addr, input logic [31:0] data);
      send_char (.char(8'h12)); // SOP
      send_char (.char(8'h0E)); // BUSW
      for (int i=0; i<4; i++) send_char (.char(addr[i*8 +: 8]));
      for (int i=0; i<4; i++) send_char (.char(data[i*8 +: 8]));
      send_char (.char(8'h0F)); // WE: all bytes
      #(12 * BITIME_NS * 1ns);  // the checksum comes back
      send_char (.char(8'h14)); // EOP
   endtask: bus_write

   // routing_table entry e (csr.rdl: @ 0x800, 32 bytes each): first match wins
   localparam logic [31:0] ROUTING_TABLE = soc_pkg::CSR_BASE + 32'h800;

   task automatic route (input int e, input logic [31:0] prefix, input logic [31:0] mask,
                         input logic [5:0] peer, input logic encrypt, input logic [2:0] dst,
                         input logic [31:0] gateway = '0);
      bus_write (ROUTING_TABLE + 32'(32*e) + 32'h00, prefix);
      bus_write (ROUTING_TABLE + 32'(32*e) + 32'h04, mask);
      bus_write (ROUTING_TABLE + 32'(32*e) + 32'h08, {23'b0, encrypt, 2'b0, peer});
      bus_write (ROUTING_TABLE + 32'(32*e) + 32'h10, gateway);
      // last, as the firmware (config_routes): the entry goes valid complete
      bus_write (ROUTING_TABLE + 32'(32*e) + 32'h0C, {23'b0, 1'b1, 5'b0, dst});  // valid: bit 8
   endtask: route

   // neighbor_table (csr.rdl: @ 0x1000, 16 bytes each): neighbor ip in entry
   // ip[5:0], its MAC the destination of the packets routed to it
   localparam logic [31:0] NEIGHBOR_TABLE = soc_pkg::CSR_BASE + 32'h1000;

   task automatic neighbor (input logic [31:0] ip, input logic [47:0] mac);
      bus_write (NEIGHBOR_TABLE + 32'(16*ip[5:0]) + 32'h0, ip);
      bus_write (NEIGHBOR_TABLE + 32'(16*ip[5:0]) + 32'h4, {16'b0, mac[47:32]});
      bus_write (NEIGHBOR_TABLE + 32'(16*ip[5:0]) + 32'h8, mac[31:0]);
      bus_write (NEIGHBOR_TABLE + 32'(16*ip[5:0]) + 32'hC, 32'd1);
   endtask: neighbor

   // csr.ethernet[k] (@ 0x4C, 12 bytes each: status, mac_47_32, mac_31_0):
   // port k + 1's MAC. The data plane routes only frames sent to it
   localparam logic [31:0] ETHERNET = soc_pkg::CSR_BASE + 32'h4C;

   task automatic port_mac (input int k, input logic [47:0] mac);
      bus_write (ETHERNET + 32'(12*k) + 32'h4, {16'b0, mac[47:32]});
      bus_write (ETHERNET + 32'(12*k) + 32'h8, mac[31:0]);
   endtask: port_mac

   // "Routes done" for the UDP senders: a word in the shared mem_model memory
   // (VUserMainUdp.cpp: ROUTES_DONE_ADDR, polled), past the MDIO buffers
   // (tb.sv: MDIO_BUFF_ADDR)
   import "DPI-C" function void MemModelWrite (input int address, input int data, input int be);
   localparam int ROUTES_DONE_ADDR = 32'h5000_1000;

   initial MemModelWrite (ROUTES_DONE_ADDR, 0, 4'hF);

   // The firmware clears the neighbor table as it boots (main.cpp: nbr_reset),
   // then sets csr.gpio.led1, its booted bit: the neighbors go in after that,
   // whatever the CPU (CPU=rtl, vproc, BUILD=ISS) and however long its boot
   // takes. A firmware that never sets it (2.sw/tests/store_stress): after
   // FW_READY_US, with a note
   task automatic wait_fw_ready ();  // polled, no fork: nothing of _init is killed
      int us;
      for (us = 0; us < FW_READY_US && tb.dut.from_csr.gpio.led1.value !== 1'b1; us++) #1us;
      if (us < FW_READY_US) $display("%t UART: firmware booted (csr.gpio.led1)", $time);
      else $display("%t UART: firmware not booted after %0d us, neighbors set anyway",
                    $time, FW_READY_US);
   endtask: wait_fw_ready

   // The routes of the UDP test (usercode/VUserMainUdp.cpp: node N on eth N),
   // in plain text, by UART bus writes. The firmware's boot leaves the
   // routing table alone, so they go in at once, while it boots (the UART
   // tests after them); the neighbors and port MACs after its booted bit
   // (program_neighbors). The senders go when
   // _init sets ROUTES_DONE_ADDR, after both, whatever the UART speed
   task automatic program_routes ();
      route (0, 32'hC0A8_9801, '1, 0, 1'b0, 3'd2);  // 192.168.152.1, Node2: eth2
      route (1, 32'hC0A8_0104, '1, 0, 1'b0, 3'd4);  // 192.168.1.4, Node4: eth4
      route (2, '0, '0, 0, 1'b0, 3'd0);              // the rest: the CPU
      $display("%t UART: routing table set (3 routes)", $time);
   endtask: program_routes

   task automatic program_neighbors ();
      wait_fw_ready ();
      // the receivers' MACs (VUserMainUdp.cpp), the packets' destination
      neighbor (32'hC0A8_9801, 48'h9032_4B07_0BD1);  // Node2
      neighbor (32'hC0A8_0104, 48'h1122_3344_5566);  // Node4
      // each port's MAC (as the firmware's default, main.cpp: eth1's, its last
      // byte + 1 a port), the senders' destination (VUserMainUdp.cpp: DEV_MAC_ETH*)
      for (int k = 0; k < 4; k++) port_mac (k, 48'hCCBA_CACA_0001 + 48'(k));
      $display("%t UART: neighbor table set (2 neighbors, 4 port MACs)", $time);
   endtask: program_neighbors

//- - - - - - - - - - - - - - - - - - -
// #61: UART bus writes while the firmware runs (and stores); chk_uart_bus
// checks the bus, this checks the data landed in DMEM
   int stress_errors = 0;
   int stress_collisions = 0;  // clocks of a CPU store while these writes had the bus

   // The bus writes go to a DMEM window store_stress keeps clear
   // (2.sw/tests/store_stress: its stores start at DMEM_BASE + 0x9000); each
   // word is a tag and its write index
   localparam logic [31:0] BUSW_BASE = soc_pkg::DMEM_BASE + 32'h8000;
   localparam logic [31:0] BUSW_TAG  = 32'hC0DE_0000;

   task automatic bus_stress (input int n);
      logic [31:0] addr, data;
      int c0;
      // Start inside the firmware's store loop, whatever the UART speed
      // (TICK_CLKS): wait for the CPU's 64th store. Before any other
      // UART bus write (the routes come after), so these are the ones that
      // meet the stores
      repeat (64) @(posedge tb.dut.u_fabric.cpu.clk
                    iff (tb.dut.u_fabric.cpu.vld && tb.dut.u_fabric.cpu.we != '0));
      c0 = tb.chk_uart_bus.collisions;
      for (int k=0; k<n; k++) begin
         addr = BUSW_BASE + 32'(4*k);
         data = BUSW_TAG | 32'(k);
         bus_write (addr, data);
         if (tb.dut.u_dmem.mem[(addr - soc_pkg::DMEM_BASE) >> 2] !== data) begin
            stress_errors++;
            $display("%t UART_BUS_STRESS: DMEM[%h] = %h, expected %h", $time, addr,
                     tb.dut.u_dmem.mem[(addr - soc_pkg::DMEM_BASE) >> 2], data);
         end
      end
      stress_collisions = tb.chk_uart_bus.collisions - c0;
      $display("%t UART_BUS_STRESS: %0d bus writes, %0d data errors, %0d store collisions",
               $time, n, stress_errors, stress_collisions);
   endtask: bus_stress

//- - - - - - - - - - - - - - - - - - -
// A stray SOP (0x12, a Ctrl-R on the console), then nothing: uart.sv must
// end the session after its timeout (TIMEOUT_LOG2, set low for this test) and
// give the CPU the bus back; while it holds the bus, the CSR block must see
// no access (the address waits at the DMEM base: no read side effects)
   localparam logic [7:0] C_TOUT = 8'h07;  // uart.sv: the timeout reply

   task automatic sop_timeout ();
      int limit, least, waited, csr_hits;
      bit took, tout;
      limit    = 4 * (2 ** TIMEOUT_LOG2) * (TICK_CLKS + 1);
      least    = (2 ** TIMEOUT_LOG2) * (TICK_CLKS + 1) / 2;  // not before the timeout
      waited   = 0;
      csr_hits = 0;
      took     = 1'b0;
      rx_q.delete ();
      send_char (.char(8'h12));  // SOP, and no command
      // the UART takes the bus at SOP; give it a few bit times
      for (int i=0; i<20 * (TICK_CLKS + 1) * 87 && !took; i++) begin
         @(posedge tb.dut.u_fabric.cpu.clk);
         took = tb.dut.u_fabric.uart_busy;
      end
      while (took && tb.dut.u_fabric.uart_busy && waited < limit) begin
         @(posedge tb.dut.u_fabric.cpu.clk);
         if (tb.dut.u_fabric.csr.vld) csr_hits++;
         waited++;
      end
      #(12 * BITIME_NS * 1ns);  // the C_TOUT reply
      // anywhere in rx_q: boot text may come before or after it (C_TOUT is no text)
      tout = 1'b0;
      foreach (rx_q[i]) if (rx_q[i] == C_TOUT) tout = 1'b1;
      if (took && !tb.dut.u_fabric.uart_busy && waited >= least && tout && csr_hits == 0)
         $display("%t UART_SOP_TEST: PASS (bus back after %0d clocks, C_TOUT, no CSR access)",
                  $time, waited);
      else
         $display("%t UART_SOP_TEST: FAIL (took the bus: %0d, %s after %0d clocks (at least %0d), C_TOUT: %0d, %0d CSR accesses)",
                  $time, took, tb.dut.u_fabric.uart_busy ? "still held" : "back", waited, least,
                  tout, csr_hits);
   endtask: sop_timeout

//- - - - - - - - - - - - - - - - - - -
// One UART bus read of a CSR (protocol of 5.test/busr.UART.py): the CSR
// block must see exactly one read, or a register with a read side effect
// (uart.rx.data, trng.data) would lose a word. csr.gpio has none.
   localparam logic [31:0] CSR_GPIO = soc_pkg::CSR_BASE + 32'h48;

   task automatic csr_read_once ();
      int csr_hits;
      logic [31:0] rdat;   // what the CSR block answered
      logic [7:0]  sum;    // the reply's checksum: address and data bytes
      bit          reply;
      csr_hits = 0;
      rdat     = 'X;
      rx_q.delete ();
      fork
         begin : count
            forever begin
               @(posedge tb.dut.u_fabric.cpu.clk);
               if (tb.dut.u_fabric.uart_busy && tb.dut.u_fabric.csr.vld) csr_hits++;
               if (tb.dut.u_fabric.uart_busy && tb.dut.u_fabric.csr.vld &&
                   tb.dut.u_fabric.csr.rdy) rdat = tb.dut.u_fabric.csr.rdat;
            end
         end
         begin : read
            send_char (.char(8'h12));  // SOP
            send_char (.char(8'h0F));  // BUSR
            for (int i=0; i<4; i++) send_char (.char(CSR_GPIO[i*8 +: 8]));
            #(60 * BITIME_NS * 1ns);   // 4 data bytes and the checksum come back
            send_char (.char(8'h14));  // EOP
            #(10 * BITIME_NS * 1ns);
         end
      join_any
      disable fork;
      sum = '0;
      for (int i=0; i<4; i++) sum += CSR_GPIO[i*8 +: 8] + rdat[i*8 +: 8];
      // the 4 data bytes and the checksum, anywhere in rx_q: boot text may come
      // before or after them
      reply = 1'b0;
      for (int s = 0; s + 5 <= rx_q.size() && !reply && !$isunknown(rdat); s++) begin
         reply = (rx_q[s+4] == sum);
         for (int i=0; i<4 && reply; i++) reply = (rx_q[s+i] == rdat[i*8 +: 8]);
      end
      if (csr_hits == 1 && reply)
         $display("%t UART_SOP_TEST: CSR read PASS (1 CSR access, reply %h, checksum %h)",
                  $time, rdat, sum);
      else
         $display("%t UART_SOP_TEST: CSR read FAIL (%0d CSR accesses, want 1; %0d bytes in, no 4 + checksum of %h)",
                  $time, csr_hits, rx_q.size(), rdat);
   endtask: csr_read_once

//- - - - - - - - - - - - - - - - - - -
// #86: no cryptokey entry and no encrypt route may survive a reboot. At the
// firmware's prompt, an entry is set over the console (config cryptokeys:
// addresses, ports, ids, both keys), and two routes (config routes): one
// encrypt route to that entry, one plain; all read back over the UART bus.
// Then the console's "reboot". Once the new boot has cleared the table (its
// last write: entry 63, word 31), all 32 words of the entry must read back
// 0, the encrypt route invalid, the plain one still valid. LED1 cannot mark
// that boot: a restart of the CPU alone leaves it on. Set over the console,
// as a user would
   localparam logic [31:0] CK_TABLE = soc_pkg::CSR_BASE + 32'h2000;  // 128 bytes an entry
   localparam logic [31:0] CK_LAST  = CK_TABLE + 32'(128 * 63 + 4 * 31);
   localparam int          CK_E     = 5;  // the entry set
   localparam int          RT_ENC   = 10;  // its encrypt route
   localparam int          RT_PLAIN = 11;  // a plain route
   localparam int          CK_N     = 34;  // the words read: the entry's, then the routes' dst
   localparam string       PROMPT   = "(wireguard-fpga)# ";  // main.cpp

   int  prompts     = 0;  // the firmware's main prompts so far (receiver)
   int  asks        = 0;  // its output ending in ": " or "# " so far (receiver)
   time rx_t        = 0;  // the last byte's time (receiver)
   int  ck_cleared  = 0;  // the CPU's writes of CK_LAST: one a boot
   time ck_t        = 0;  // the last one's time
   bit  reboot_done = 1'b0;  // reboot_ck() ended (tb: the run ends after it)

   always @(posedge tb.dut.u_fabric.cpu.clk) begin
      if (REBOOT_TEST && tb.dut.u_fabric.cpu.vld && tb.dut.u_fabric.cpu.rdy &&
          tb.dut.u_fabric.cpu.we != '0 && tb.dut.u_fabric.cpu.addr == CK_LAST[31:2]) begin
         ck_cleared++;
         ck_t = $time;
      end
   end

   // one console line and CR, at full speed (at most 46 bytes: the RX FIFO
   // holds 64); then wait for the next prompt (main: the main one) and 30
   // quiet bit times
   task automatic cli_line (input string s, input bit main = 1'b0);
      int n0, p0, us;
      n0 = asks;
      p0 = prompts;
      for (int i = 0; i < s.len(); i++) send_char (.char(s[i]));
      send_char (.char("\r"));
      for (us = 0; us < 20_000; us++) begin
         if ((main ? prompts > p0 : asks > n0) && $time - rx_t > 30 * BITIME_NS * 1ns) break;
         #1us;
      end
   endtask: cli_line

   // the entry's 32 words and the two routes' dst words (valid: bit 8), read
   // in one UART bus session (5.test/busr.UART.py: commands follow each other
   // until EOP) into ck_rd; false: no answer. One session, one SOP: only that
   // byte reaches the console's RX FIFO. The answers (4 data bytes, then
   // their checksum with the address's) come in a row: the CPU, its bus
   // held, adds no text among them; text it sent before comes first, text
   // after the session after them
   logic [31:0] ck_rd [CK_N];

   function automatic logic [31:0] ck_addr (input int w);
      if (w == 32) return ROUTING_TABLE + 32'(32 * RT_ENC + 'h0C);
      if (w == 33) return ROUTING_TABLE + 32'(32 * RT_PLAIN + 'h0C);
      return CK_TABLE + 32'(128 * CK_E + 4 * w);
   endfunction: ck_addr

   // the CK_N answers at rx_q[s ..], their checksums right
   function automatic bit ck_answers (input int s);
      logic [31:0] a;
      logic [7:0]  sum;
      for (int w = 0; w < CK_N; w++) begin
         a   = ck_addr(w);
         sum = '0;
         for (int i = 0; i < 4; i++) sum += a[i*8 +: 8] + rx_q[s + 5*w + i];
         if (rx_q[s + 5*w + 4] != sum) return 1'b0;
      end
      return 1'b1;
   endfunction: ck_answers

   task automatic ck_read (output bit ok);
      logic [31:0] a;
      ok = 1'b0;
      rx_q.delete ();
      send_char (.char(8'h12));  // SOP
      for (int w = 0; w < CK_N; w++) begin
         a = ck_addr(w);
         send_char (.char(8'h0F));  // BUSR
         for (int i=0; i<4; i++) send_char (.char(a[i*8 +: 8]));
         #(60 * BITIME_NS * 1ns);   // the answer comes back meanwhile
      end
      send_char (.char(8'h14));  // EOP
      // the answers, after the text in the TX FIFO before them
      for (int t = 0; t < 1000 && !ok; t++) begin
         #(10 * BITIME_NS * 1ns);
         for (int s = 0; s + 5 * CK_N <= rx_q.size() && !ok; s++) begin
            if (ck_answers(s)) begin
               ok = 1'b1;
               for (int w = 0; w < CK_N; w++) begin
                  for (int i = 0; i < 4; i++) ck_rd[w][i*8 +: 8] = rx_q[s + 5*w + i];
               end
            end
         end
      end
   endtask: ck_read

   task automatic reboot_ck ();
      int    bad_clr, us;
      bit    set_ok, rd_ok;
      string cmd;
      time   t_cmd;
      // the entry, as config cryptokeys asks for it (Enter: kept, 0)
      string lines[$] = '{"config cryptokeys", $sformatf("%0d", CK_E), "", "10.1.2.3", "1234",
                          "12345678", "", "10.1.2.4", "4321", "9abcdef0",
                          "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=",  // bytes 1 .. 32
                          "ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0A=",  // 33 .. 64
                          "y"};
      // the routes, as config routes asks for them: IP, mask, peer index,
      // encrypt, interface, gateway (Enter: kept, 0), valid (Enter: 1)
      string enc[$]   = '{"config routes", $sformatf("%0d", RT_ENC), "10.8.8.0", "255.255.255.0",
                          $sformatf("%0d", CK_E), "1", "1", "", ""};
      string plain[$] = '{"config routes", $sformatf("%0d", RT_PLAIN), "10.9.9.0",
                          "255.255.255.0", "0", "0", "3", "", ""};
      bit    rt_ok;
      bad_clr = 0;
      for (us = 0; us < FW_READY_US && prompts == 0; us++) #1us;
      foreach (lines[i]) cli_line (lines[i], i == lines.size() - 1);
      foreach (enc[i]) cli_line (enc[i], i == enc.size() - 1);
      foreach (plain[i]) cli_line (plain[i], i == plain.size() - 1);
      ck_read (set_ok);
      set_ok = set_ok && ck_rd[32][8] === 1'b1 && ck_rd[33][8] === 1'b1;  // both routes valid
      // the words set (words 10 and 18: key bytes 32 .. 29 and 64 .. 61);
      // the MACs and counters stay 0
      set_ok = set_ok && ck_rd[2] === 32'h0A01_0203 && ck_rd[3] === {10'b0, 6'(CK_E), 16'd1234} &&
                       ck_rd[4] === 32'h1234_5678 && ck_rd[7] === 32'h0A01_0204 &&
                       ck_rd[8] === 32'd4321 && ck_rd[9] === 32'h9ABC_DEF0 &&
                       ck_rd[10] === 32'h201F_1E1D && ck_rd[18] === 32'h403F_3E3D;
      for (int w = 10; w < 26; w++) if (ck_rd[w] === '0 || $isunknown(ck_rd[w])) set_ok = 1'b0;
      if (!set_ok) begin
         for (int w = 0; w < CK_N; w++) $display("%t UART_REBOOT_TEST: word %0d = %h", $time, w, ck_rd[w]);
      end
      cmd   = "reboot\r";
      t_cmd = $time;
      for (int i = 0; i < cmd.len(); i++) send_char (.char(cmd[i]));
      // the new boot's clear (reboot() first waits for the flash)
      for (us = 0; us < FW_READY_US && ck_cleared < 2; us++) #1us;
      rd_ok = 1'b0;
      rt_ok = 1'b0;
      if (ck_cleared >= 2) begin
         ck_read (rd_ok);
         // the encrypt route freed, the plain one kept
         rt_ok = rd_ok && ck_rd[32][8] === 1'b0 && ck_rd[33][8] === 1'b1;
         if (!rt_ok) $display("%t UART_REBOOT_TEST: route %0d dst %h, route %0d dst %h", $time,
                              RT_ENC, ck_rd[32], RT_PLAIN, ck_rd[33]);
         for (int w = 0; w < 32 && rd_ok; w++) begin
            if (ck_rd[w] !== '0) begin
               bad_clr++;
               $display("%t UART_REBOOT_TEST: word %0d = %h after the reboot, not 0", $time, w,
                        ck_rd[w]);
            end
         end
      end
      if (set_ok && ck_cleared >= 2 && rd_ok && bad_clr == 0 && rt_ok)
         $display("%t UART_REBOOT_TEST: PASS (entry %0d, encrypt route %0d, plain route %0d set, reboot, the table cleared %0t after the command: the entry read back 0, the encrypt route invalid, the plain one valid)",
                  $time, CK_E, RT_ENC, RT_PLAIN, ck_t - t_cmd);
      else
         $display("%t UART_REBOOT_TEST: FAIL (entry and routes set and read back: %0d, table clears: %0d (want 2), read after: %0d, %0d words not 0, routes after: %0d)",
                  $time, set_ok, ck_cleared, rd_ok, bad_clr, rt_ok);
      reboot_done = 1'b1;
   endtask: reboot_ck


//- - - - - - - - - - - - - - - - - - -
// The console for the VProc user code (CLI_MAILBOX; tb WG_E2E,
// usercode/VUserMainWg.cpp), in the shared mem_model memory: the user code
// writes a line's bytes after the length word at CLI_TX_ADDR, then the
// length; this sends them and clears the length. What the firmware prints
// goes to CLI_RX_ADDR: a byte count, then the bytes (a ring of CLI_RX_SIZE).
// The firmware echoes each byte it reads, and the UART's RX FIFO holds 16:
// a line is sent at most CLI_AHEAD bytes ahead of its echo, so a firmware
// busy when it starts (its main loop: tens of us under VProc) loses none
// (a 17-byte line once lost its CR, and the firmware waited for it). No
// echo for CLI_WAIT_BITS bit times: the next byte goes anyway
   import "DPI-C" function void MemModelRead (input int address, output int data, input int be);
   localparam int CLI_TX_ADDR   = 32'h5001_0000;
   localparam int CLI_RX_ADDR   = 32'h5002_0000;
   localparam int CLI_RX_SIZE   = 65536;
   localparam int CLI_AHEAD     = 8;
   localparam int CLI_WAIT_BITS = 20_000;

   byte unsigned cli_echo_q[$];  // the firmware's output since the line began
   // the line being sent (or the last) went unpaced: the firmware may lose
   // some. Paced, it must lose none (receiver: an "input lost" fails the run)
   bit cli_unpaced = 1'b0;

   // CLI_TX_ADDR: the length, bit 31 set for a line at full speed (unpaced)
   task automatic cli_mailbox ();
      int  len, w, echoed;
      bit  pace;
      byte unsigned line[$];
      forever begin
         MemModelRead (CLI_TX_ADDR, len, 4'hF);
         if (len != 0) begin
            pace = CLI_PACE & ~len[31];
            len  = len & 32'h7FFF_FFFF;
            cli_unpaced = ~pace;  // a paced line: from here on nothing may be lost
            cli_echo_q.delete();
            line.delete();
            echoed = 0;
            for (int i = 0; i < len; i++) begin
               if (i % 4 == 0) MemModelRead (CLI_TX_ADDR + 4 + i, w, 4'hF);
               for (int t = 0; t < CLI_WAIT_BITS && pace && i - echoed >= CLI_AHEAD; t++) begin
                  #(BITIME_NS * 1ns);
                  while (cli_echo_q.size() > 0 && echoed < i) begin
                     if (cli_echo_q.pop_front() == line[echoed]) echoed++;
                  end
               end
               line.push_back(w[8*(i%4)+:8]);
               send_char (.char(w[8*(i%4)+:8]));
            end
            MemModelWrite (CLI_TX_ADDR, 0, 4'hF);
         end
         else begin
            #(BITIME_NS * 1ns);
         end
      end
   endtask: cli_mailbox

   int cli_rx_cnt = 0;
   initial if (CLI_MAILBOX) MemModelWrite (CLI_RX_ADDR, 0, 4'hF);

   task automatic cli_log (input byte char);
      int a;
      a = CLI_RX_ADDR + 4 + (cli_rx_cnt % CLI_RX_SIZE);
      MemModelWrite (a & ~3, {24'b0, char} << (8 * (a % 4)), 1 << (a % 4));
      cli_echo_q.push_back(char);
      cli_rx_cnt++;
      MemModelWrite (CLI_RX_ADDR, cli_rx_cnt, 4'hF);
   endtask: cli_log

//--------------------------------------
// Initial greeting
//--------------------------------------
   int recv_byte_cnt; // number of received bytes

   initial begin: _init
      recv_byte_cnt = 0;

      uart_tx = 1'b1; // drive STOP bit
      #(BITIME_NS * 1ns);

     if (CLI_MAILBOX) begin
        MemModelWrite (ROUTES_DONE_ADDR, 1, 4'hF);
        cli_mailbox ();  // the user code sets up the firmware itself
     end

     //__for UART test
     send_string ("FPGA raja\r\n");
     if (BUS_STRESS_N > 0) bus_stress (BUS_STRESS_N);  // #61 first: it needs no routes
     program_routes ();
     if (SOP_TEST) begin
        // after the routes: their last bus write left a CSR address (the routing
        // table) in the UART, which the old design kept reading while it hung;
        // while the firmware boots, as before #82 (once at its CLI, it reads the
        // UART and answers: its bytes would mix with the replies); before the
        // senders: the run ends soon after the last frame
        sop_timeout ();
        csr_read_once ();
     end
     program_neighbors ();  // after the firmware's boot
     MemModelWrite (ROUTES_DONE_ADDR, 1, 4'hF);  // the UDP senders go
     if (REBOOT_TEST) reboot_ck ();  // at the prompt, after the UDP test
     //send_string ("Mi nismo mehke koze\n");

     //__for Command parsing and dispatch test
      /* send_cmd ("2,1,1");
       send_cmd ("2 ");
       send_cmd ("2,1,0");
       send_cmd ("2");
       send_cmd ("2,1,1");
       //#(1 * 10us);
       send_cmd ("2,1,0");

       send_cmd ("3,10,5");   // DAC#1
       send_cmd ("4,23,73");  // DAC#2
       //
       //send_cmd ("1,0,0");    // ADC#1.Corner1
       //send_cmd ("2,1,0");    // ADC#2.Corner2
       //
       //send_cmd ("3,100,10"); // DAC#1
       //send_cmd ("4,3,11");   // DAC#2
       //
       send_cmd ("1,3,1");    // ADC#1
       send_cmd ("2,11,1");   // ADC#2*/
   end


//--------------------------------------
// Receive
//--------------------------------------
   byte   recv_data;
   string recv_line = "";

   initial forever begin: receiver

     //___START: Look for the first input negedge
      @(negedge uart_rx);

     // wait till the middle of START bit, then check if valid
      #(BITIME_NS / 2 * 1ns);
      if (uart_rx !== 1'b0) begin
         $display("%t %m RX_ERROR: START bit not 0", $time);
      end

     //___DATA0-7: Collect 8 data bits (LSB comes in first)
      for (int i=0; i<8; i++) begin
         #(BITIME_NS * 1ns);
         recv_data[i] = uart_rx;
      end

     //___STOP: Wait till the middle of STOP bit to check if valid
      #(BITIME_NS * 1ns);
      if (uart_rx !== 1'b1) begin
         $display("%t %m RX_ERROR: STOP bit not 1", $time);
      end

     // ... and report transaction
   if (debug) begin
      recv_byte_cnt++;
      $display("%t %m Char#%0d \t%0h (%s)", $time,
               recv_byte_cnt, recv_data, string'(recv_data));
   end
      rx_q.push_back (recv_data);  // for the session tests' replies
      if (CLI_MAILBOX) cli_log (recv_data);
      // the console: one log line per received text line (CR dropped)
      if (recv_data == 8'h0A) begin
         $display("UART: %s", recv_line);
         // the firmware lost input (its RX FIFO overflowed, #102): never
         // with the console paced
         if (recv_line == "input lost") begin
            if (!cli_unpaced) $error("UART: FAIL input lost with the console paced (CLI_PACE)");
            cli_unpaced = 1'b0;
         end
         recv_line = "";
      end
      else if (recv_data != 8'h0D) begin
         // a prompt: the main one, or any (": ", "# ")
         if (recv_data == " " && recv_line.len() > 0 &&
             (recv_line[recv_line.len()-1] == ":" || recv_line[recv_line.len()-1] == "#")) asks++;
         recv_line = {recv_line, string'(recv_data)};
         if (recv_line == PROMPT) prompts++;
      end
      rx_t = $time;
   if (debug) begin
      recv_data = 'X;
   end
   end: receiver

endmodule: bfm_uart


/*
-----------------------------------------------------------------------------
Version History:
-----------------------------------------------------------------------------
 2024/3/3 JI: original creation
*/
