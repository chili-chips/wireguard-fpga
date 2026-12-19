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
//  along with monitoring of the Rx wire, armed while rst_n is high (tie it
//  to the DUT's reset, low until that reset is released) and the line idle.
//  A frame whose START bit is not 0 at mid-bit is reported and dropped.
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
   parameter bit REBOOT_TEST  = 1'b0,  // #86, #4: reboot_ck() after the neighbors
   parameter int PRELOAD_TEST = 0,     // #4: preload_ck() after the neighbors (1 typical, 2 full)
   parameter int FW_READY_US  = 30_000 // not booted by then: the neighbors anyway
) (
   input  logic  rst_n,   // receiver off while low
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

   // neighbor_table (csr.rdl: @ 0x1000; 2-way set associative, #94: a set
   // of 2 ways, 32 bytes, a way 16): neighbor ip in set ip[4:0], here way 0,
   // its MAC the destination of the packets routed to it
   localparam logic [31:0] NEIGHBOR_TABLE = soc_pkg::CSR_BASE + 32'h1000;

   task automatic neighbor (input logic [31:0] ip, input logic [47:0] mac);
      bus_write (NEIGHBOR_TABLE + 32'(32*ip[4:0]) + 32'h0, ip);
      bus_write (NEIGHBOR_TABLE + 32'(32*ip[4:0]) + 32'h4, {16'b0, mac[47:32]});
      bus_write (NEIGHBOR_TABLE + 32'(32*ip[4:0]) + 32'h8, mac[31:0]);
      bus_write (NEIGHBOR_TABLE + 32'(32*ip[4:0]) + 32'hC, 32'd1);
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
      route (63, '0, '0, 0, 1'b0, 3'd0);             // the rest: the CPU, last (#118)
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
// A stray SOP (0x12, a Ctrl-R on the console): uart.sv takes the bus only
// at a command, so the CPU must keep it. (1) SOP, then nothing: the UART
// waits for a command until its timeout (TIMEOUT_LOG2, set low for this
// test), then ends the wait quietly (no C_TOUT: the console has the TX).
// (2) SOP, then a byte that is no command (typing on): the wait ends at once
   localparam logic [7:0] C_TOUT = 8'h07;  // uart.sv: the timeout reply

   task automatic sop_timeout ();
      int limit, least, waited, typed, con1, con2;
      bit took, tout, counting;
      limit  = 4 * (2 ** TIMEOUT_LOG2) * (TICK_CLKS + 1);
      least  = (2 ** TIMEOUT_LOG2) * (TICK_CLKS + 1) / 2;  // not before the timeout
      waited = 0;
      took   = 1'b0;
      con1   = 0;  // bytes into the console's RX FIFO: none for a SOP
      con2   = 0;  // one: the typed Ctrl-A
      rx_q.delete ();
      counting = 1'b1;
      fork
         while (counting) begin
            @(posedge tb.dut.u_fabric.cpu.clk);
            if (tb.dut.u_uart.rx_fifo_wr) begin
               if (tb.dut.u_uart.rx_shift == 8'h01) con2++;
               else con1++;
            end
         end
      join_none
      send_char (.char(8'h12));  // SOP, and no command
      // the UART waits for a command once it has the SOP: a few bit times
      for (int i=0; i<20 * (TICK_CLKS + 1) * 87 && tb.dut.u_uart.r.state == 0; i++)
         @(posedge tb.dut.u_fabric.cpu.clk);
      while (tb.dut.u_uart.r.state != 0 && waited < limit) begin
         @(posedge tb.dut.u_fabric.cpu.clk);
         if (tb.dut.u_fabric.uart_busy) took = 1'b1;
         waited++;
      end
      #(12 * BITIME_NS * 1ns);  // a C_TOUT reply, if any
      // anywhere in rx_q: boot text may come before or after it (C_TOUT is no text)
      tout = 1'b0;
      foreach (rx_q[i]) if (rx_q[i] == C_TOUT) tout = 1'b1;
      // (2) SOP, then Ctrl-A (no command; the firmware drops it): the wait ends at once
      // (r.state 0: T_STATES_WAIT_SOP, the first of uart.sv's states)
      send_char (.char(8'h12));
      send_char (.char(8'h01));
      typed = 0;
      while (tb.dut.u_uart.r.state != 0 && typed < limit) begin
         @(posedge tb.dut.u_fabric.cpu.clk);
         if (tb.dut.u_fabric.uart_busy) took = 1'b1;
         typed++;
      end
      #(12 * BITIME_NS * 1ns);
      counting = 1'b0;
      if (!took && waited >= least && waited < limit && !tout && typed < least && con1 == 0 &&
          con2 == 1)
         $display("%t UART_SOP_TEST: PASS (CPU kept the bus; the wait ended after %0d clocks, no C_TOUT; at once on a typed byte; the console got it, not the SOPs)",
                  $time, waited);
      else
         $display("%t UART_SOP_TEST: FAIL (took the bus: %0d, the wait ended after %0d clocks (at least %0d), C_TOUT: %0d, after a typed byte: %0d clocks; console bytes: %0d SOP, %0d typed (want 0, 1))",
                  $time, took, waited, least, tout, typed, con1, con2);
   endtask: sop_timeout

//- - - - - - - - - - - - - - - - - - -
// One UART bus read of a CSR (protocol of 5.test/busr.UART.py): the CSR
// block must see exactly one read, or a register with a read side effect
// (uart.rx.data, trng.data) would lose a word. csr.gpio has none. Counted
// are the requests the CSR block takes (soc_csr cpuif_req), not the clocks
// of vld: a read holds vld until its ack, a clock later (--rt-read-response)
// stray: a stray SOP first (a Ctrl-R typed shortly before a script runs),
// 3/4 of the UART's timeout before the session's SOP, and its command half
// a timeout after that: the second SOP must restart the wait, and the
// session must still work, no byte of it to the console
   localparam logic [31:0] CSR_GPIO = soc_pkg::CSR_BASE + 32'h48;

   task automatic csr_read_once (input bit stray = 1'b0);
      string what;
      int tout_clks;       // the UART's timeout, in clocks
      int csr_hits;
      int con;             // bytes into the console's RX FIFO: none of a session
      logic [31:0] rdat;   // what the CSR block answered
      logic [7:0]  sum;    // the reply's checksum: address and data bytes
      bit          reply;
      what      = stray ? "CSR read after a stray SOP" : "CSR read";
      tout_clks = (2 ** TIMEOUT_LOG2) * (TICK_CLKS + 1);
      csr_hits  = 0;
      con       = 0;
      rdat      = 'X;
      rx_q.delete ();
      fork
         begin : count
            forever begin
               @(posedge tb.dut.u_fabric.cpu.clk);
               if (tb.dut.u_fabric.uart_busy && tb.dut.u_soc_csr.cpuif_req) csr_hits++;
               if (tb.dut.u_fabric.uart_busy && tb.dut.u_fabric.csr.vld &&
                   tb.dut.u_fabric.csr.rdy) rdat = tb.dut.u_fabric.csr.rdat;
               if (tb.dut.u_uart.rx_fifo_wr) con++;
            end
         end
         begin : read
            if (stray) begin
               send_char (.char(8'h12));  // the stray SOP
               repeat (tout_clks * 3 / 4) @(posedge tb.dut.u_fabric.cpu.clk);
            end
            send_char (.char(8'h12));  // SOP
            if (stray) repeat (tout_clks / 2) @(posedge tb.dut.u_fabric.cpu.clk);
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
      if (csr_hits == 1 && reply && con == 0)
         $display("%t UART_SOP_TEST: %s PASS (1 CSR access, reply %h, checksum %h, no byte to the console)",
                  $time, what, rdat, sum);
      else
         $display("%t UART_SOP_TEST: %s FAIL (%0d CSR accesses, want 1; %0d bytes in, no 4 + checksum of %h; %0d bytes to the console, want 0)",
                  $time, what, csr_hits, rx_q.size(), rdat, con);
   endtask: csr_read_once

//- - - - - - - - - - - - - - - - - - -
// #86 and #4: no cryptokey entry survives a reboot, a hand-made encrypt
// route only as a drop route (never a route in clear); the saved
// configuration does. At the firmware's prompt, an entry
// is set over the console (config cryptokeys: addresses, ports, ids, both
// keys), two routes (config routes): route 10 encrypts to that entry (a
// hand-made one: no WireGuard peer), route 11 is plain; then the network
// (config network: eth2's address, a new MAC) and "save", which must say
// "Saved" and that the encrypt route is saved as a drop route. All read back over the
// UART bus. Then the console's "reboot". Once the new boot has cleared the
// table (its last write: entry 63, word 31) and prompted again, the entry
// must read back 0, route 10 a drop route (valid, encrypt, entry 0), the
// plain routes valid (11, and the
// UDP test's 0, 1 and 63, as saved), the MAC, eth2's address and WireGuard's
// address and port as saved. LED1 cannot mark that boot: a restart of the
// CPU alone leaves it on. Set over the console, as a user would. No
// WireGuard key: no X25519 on the RTL CPU
   localparam logic [31:0] CK_TABLE = soc_pkg::CSR_BASE + 32'h2000;  // 128 bytes an entry
   localparam logic [31:0] CK_LAST  = CK_TABLE + 32'(128 * 63 + 4 * 31);
   localparam logic [31:0] CSR_DPE  = soc_pkg::CSR_BASE + 32'h84;    // fcr, wg_port, wg_ip
   localparam logic [31:0] ETH_IP   = soc_pkg::CSR_BASE + 32'h170;   // 4 bytes a port
   localparam int          CK_E     = 5;  // the entry set
   localparam int          RT_ENC   = 10;  // its encrypt route
   localparam int          RT_PLAIN = 11;  // a plain route
   localparam string       PROMPT   = "(wireguard-fpga)# ";  // main.cpp

   int  prompts     = 0;  // the firmware's main prompts so far (receiver)
   int  asks        = 0;  // its output ending in ": " or "# " so far (receiver)
   time rx_t        = 0;  // the last byte's time (receiver)
   int  ck_cleared  = 0;  // the CPU's writes of CK_LAST: one a boot
   time ck_t        = 0;  // the last one's time
   bit  reboot_done = 1'b0;  // reboot_ck() ended (tb: the run ends after it)
   bit  preload_done = 1'b0;  // preload_ck() ended (tb: the run ends after it)
   string lines_q[$];     // the console's lines (REBOOT_TEST, PRELOAD_TEST: receiver)
   time led1_t      = 0;  // LED1 (csr.gpio.led1) first on: the data plane up

   always @(posedge tb.dut.u_fabric.cpu.clk) begin
      if (REBOOT_TEST && tb.dut.u_fabric.cpu.vld && tb.dut.u_fabric.cpu.rdy &&
          tb.dut.u_fabric.cpu.we != '0 && tb.dut.u_fabric.cpu.addr == CK_LAST[31:2]) begin
         ck_cleared++;
         ck_t = $time;
      end
      if (led1_t == 0 && tb.dut.from_csr.gpio.led1.value === 1'b1) led1_t = $time;
   end

   // a console line seen since line n (lines_q[n ..]) that holds s
   function automatic bit seen (input int n, input string s);
      for (int i = n; i < lines_q.size(); i++) begin
         for (int k = 0; k + s.len() <= lines_q[i].len(); k++) begin
            if (lines_q[i].substr(k, k + s.len() - 1) == s) return 1'b1;
         end
      end
      return 1'b0;
   endfunction: seen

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

   // CSR words read in one UART bus session (5.test/busr.UART.py: commands
   // follow each other until EOP): the addresses in rd_a, the answers into
   // rd_v; false: no answer. One session, one SOP: only that byte reaches the
   // console's RX FIFO. The answers (4 data bytes, then their checksum with
   // the address's) come in a row: the CPU, its bus held, adds no text among
   // them; text it sent before comes first, text after the session after them
   logic [31:0] rd_a [$];
   logic [31:0] rd_v [$];

   // the answers at rx_q[s ..], their checksums right
   function automatic bit rd_answers (input int s);
      logic [7:0] sum;
      for (int w = 0; w < rd_a.size(); w++) begin
         sum = '0;
         for (int i = 0; i < 4; i++) sum += rd_a[w][i*8 +: 8] + rx_q[s + 5*w + i];
         if (rx_q[s + 5*w + 4] != sum) return 1'b0;
      end
      return 1'b1;
   endfunction: rd_answers

   task automatic bus_read (output bit ok);
      int n;
      n  = rd_a.size();
      ok = 1'b0;
      rd_v.delete ();
      rx_q.delete ();
      send_char (.char(8'h12));  // SOP
      foreach (rd_a[w]) begin
         send_char (.char(8'h0F));  // BUSR
         for (int i=0; i<4; i++) send_char (.char(rd_a[w][i*8 +: 8]));
         #(60 * BITIME_NS * 1ns);   // the answer comes back meanwhile
      end
      send_char (.char(8'h14));  // EOP
      // the answers, after the text in the TX FIFO before them
      for (int t = 0; t < 1000 && !ok; t++) begin
         #(10 * BITIME_NS * 1ns);
         for (int s = 0; s + 5 * n <= rx_q.size() && !ok; s++) begin
            if (rd_answers(s)) begin
               ok = 1'b1;
               for (int w = 0; w < n; w++) begin
                  logic [31:0] v;
                  for (int i = 0; i < 4; i++) v[i*8 +: 8] = rx_q[s + 5*w + i];
                  rd_v.push_back (v);
               end
            end
         end
      end
   endtask: bus_read

   // the reboot test's words: the entry's 32, then these
   localparam int RB_ENC = 32, RB_PLAIN = 33, RB_MAC = 34, RB_IP2 = 36, RB_WGIP = 37,
                  RB_WGPORT = 38, RB_UDP = 39, RB_ENCP = 42, RB_N = 43;
   function automatic logic [31:0] rb_addr (input int w);
      if (w == RB_ENC) return ROUTING_TABLE + 32'(32 * RT_ENC + 'h0C);
      if (w == RB_ENCP) return ROUTING_TABLE + 32'(32 * RT_ENC + 'h08);  // peer_idx, encrypt
      if (w == RB_PLAIN) return ROUTING_TABLE + 32'(32 * RT_PLAIN + 'h0C);
      if (w == RB_MAC) return ETHERNET + 32'h4;       // eth1's MAC 47:32
      if (w == RB_MAC + 1) return ETHERNET + 32'h8;   // 31:0
      if (w == RB_IP2) return ETH_IP + 32'h4;         // eth2's address
      if (w == RB_WGIP) return CSR_DPE + 32'h8;
      if (w == RB_WGPORT) return CSR_DPE + 32'h4;
      if (w >= RB_UDP && w < RB_ENCP)  // routes 0, 1, 63
         return ROUTING_TABLE + 32'(32 * (w == RB_UDP + 2 ? 63 : w - RB_UDP) + 'h0C);
      return CK_TABLE + 32'(128 * CK_E + 4 * w);
   endfunction: rb_addr

   task automatic rb_read (output bit ok, output logic [31:0] v [RB_N]);
      rd_a.delete ();
      for (int w = 0; w < RB_N; w++) rd_a.push_back (rb_addr(w));
      bus_read (ok);
      for (int w = 0; w < RB_N; w++) v[w] = ok ? rd_v[w] : 'X;
   endtask: rb_read

   task automatic reboot_ck ();
      int    bad_clr, us, p0, l0;
      bit    set_ok, rd_ok, rt_ok, net_ok, save_ok;
      logic [31:0] b4 [RB_N], af [RB_N];
      string cmd;
      time   t_cmd, t_clr;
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
      // route 10 on entry 5 again (Enter: kept), for the boot without a configuration
      string rt5[$]   = '{"config routes", $sformatf("%0d", RT_ENC), "", "", $sformatf("%0d", CK_E), "1",
                          "", "", ""};
      bit    ck_ok;
      bit    ver_ok;  // a boot printed the hardware version
      // the network, as config network asks for it: eth1 .. eth4 address and
      // mask (Enter: kept), a new MAC (y), WireGuard's port and UDP port
      string net[$]   = '{"config network", "", "", "192.168.50.1", "255.255.255.0", "", "", "",
                          "", "y", "", ""};
      bad_clr = 0;
      for (us = 0; us < FW_READY_US && prompts == 0; us++) #1us;
      foreach (lines[i]) cli_line (lines[i], i == lines.size() - 1);
      foreach (enc[i]) cli_line (enc[i], i == enc.size() - 1);
      foreach (plain[i]) cli_line (plain[i], i == plain.size() - 1);
      foreach (net[i]) cli_line (net[i], i == net.size() - 1);
      l0 = lines_q.size();
      cli_line ("save", 1'b1);
      save_ok = seen(l0, "Saved: copy A, sequence 1, ") &&
                seen(l0, "Saved as drop routes (entry 0): 1 hand-made encrypt route(s): no WireGuard peer");
      rb_read (set_ok, b4);
      set_ok = set_ok && b4[RB_ENC][8] === 1'b1 && b4[RB_PLAIN][8] === 1'b1 &&  // both routes valid
               b4[RB_ENCP] === 32'h0000_0100 + 32'(CK_E);  // route 10: encrypt, entry 5
      // the words set (words 10 and 18: key bytes 32 .. 29 and 64 .. 61);
      // the MACs and counters stay 0; the valid bit (#105, word 0 bit 24) set
      // with the keys
      set_ok = set_ok && b4[0] === 32'h0100_0000 &&
                       b4[2] === 32'h0A01_0203 && b4[3] === {10'b0, 6'(CK_E), 16'd1234} &&
                       b4[4] === 32'h1234_5678 && b4[7] === 32'h0A01_0204 &&
                       b4[8] === 32'd4321 && b4[9] === 32'h9ABC_DEF0 &&
                       b4[10] === 32'h201F_1E1D && b4[18] === 32'h403F_3E3D;
      for (int w = 10; w < 26; w++) if (b4[w] === '0 || $isunknown(b4[w])) set_ok = 1'b0;
      // the network: eth2's address, a new MAC (made up: locally administered,
      // unicast; its last two bytes random)
      set_ok = set_ok && b4[RB_IP2] === 32'hC0A8_3201 && b4[RB_MAC] === 32'h0000_CEBA &&
                       b4[RB_MAC + 1][31:16] === 16'hCACA && b4[RB_WGPORT][15:0] === 16'd51820;
      if (!set_ok) begin
         for (int w = 0; w < RB_N; w++) $display("%t UART_REBOOT_TEST: word %0d = %h", $time, w, b4[w]);
      end
      cmd   = "reboot\r";
      t_cmd = $time;
      p0    = prompts;
      l0    = lines_q.size();
      for (int i = 0; i < cmd.len(); i++) send_char (.char(cmd[i]));
      // the new boot's clear (reboot() first waits for the flash), then its prompt
      for (us = 0; us < FW_READY_US && (ck_cleared < 2 || prompts <= p0); us++) #1us;
      rd_ok  = 1'b0;
      rt_ok  = 1'b0;
      net_ok = 1'b0;
      if (ck_cleared >= 2) begin
         rb_read (rd_ok, af);
         // the hand-made encrypt route a drop route (encrypt, entry 0: no
         // keys, the encryptor drops; never in clear), the plain ones as saved
         rt_ok = rd_ok && af[RB_ENC][8] === 1'b1 && af[RB_ENCP] === 32'h0000_0100 &&
                 af[RB_PLAIN][8] === 1'b1 &&
                 af[RB_UDP][8] === 1'b1 && af[RB_UDP + 1][8] === 1'b1 && af[RB_UDP + 2][8] === 1'b1;
         if (!rt_ok) $display("%t UART_REBOOT_TEST: route %0d dst %h peer_idx %h, route %0d dst %h", $time,
                              RT_ENC, af[RB_ENC], af[RB_ENCP], RT_PLAIN, af[RB_PLAIN]);
         net_ok = rd_ok && seen(l0, "Configuration: from the flash, copy A, sequence 1, ");
         for (int w = RB_MAC; w < RB_UDP; w++) net_ok = net_ok && af[w] === b4[w];
         if (!net_ok) begin
            for (int w = RB_MAC; w < RB_UDP; w++)
               $display("%t UART_REBOOT_TEST: word %0d = %h, saved %h", $time, w, af[w], b4[w]);
         end
         for (int w = 0; w < 32 && rd_ok; w++) begin
            if (af[w] !== '0) begin
               bad_clr++;
               $display("%t UART_REBOOT_TEST: word %0d = %h after the reboot, not 0", $time, w,
                        af[w]);
            end
         end
      end
      t_clr = ck_t - t_cmd;  // the first reboot's clear, after its command
      // 2: no saved configuration (erase config), route 10 on entry 5 again,
      // reboot: ck_reset alone must leave it a drop route (valid, encrypt,
      // entry 0), never invalid: its traffic would then take a route in clear
      // (plain route 11, or the default route 63 to the CPU)
      foreach (rt5[i]) cli_line (rt5[i], i == rt5.size() - 1);
      cli_line ("erase config");
      cli_line ("y", 1'b1);
      p0 = prompts;
      l0 = lines_q.size();
      for (int i = 0; i < cmd.len(); i++) send_char (.char(cmd[i]));
      for (us = 0; us < FW_READY_US && (ck_cleared < 3 || prompts <= p0); us++) #1us;
      rd_a.delete ();
      rd_a.push_back (ROUTING_TABLE + 32'(32 * RT_ENC + 'h08));    // route 10 peer_idx, encrypt
      rd_a.push_back (ROUTING_TABLE + 32'(32 * RT_ENC + 'h0C));    // its dst, valid
      rd_a.push_back (ROUTING_TABLE + 32'(32 * RT_PLAIN + 'h0C));  // route 11
      ck_ok = 1'b0;
      if (ck_cleared >= 3) bus_read (ck_ok);
      ck_ok = ck_ok && seen(l0, "No saved configuration: defaults") && rd_v[0] === 32'h0000_0100 &&
              rd_v[1][8] === 1'b1 && rd_v[2][8] === 1'b1;
      if (!ck_ok) $display("%t UART_REBOOT_TEST: no configuration: route %0d peer_idx %h dst %h, route %0d dst %h",
                           $time, RT_ENC, rd_v[0], rd_v[1], RT_PLAIN, rd_v[2]);
      // each boot prints the hardware version (csr.hw_version, 1.hw/top_pkg.sv)
      ver_ok = 1'b0;
      foreach (lines_q[i]) begin
         if (lines_q[i].len() > 10 && lines_q[i].substr(0, 9) == "Hardware v") begin
            if (!ver_ok) $display("%t UART_REBOOT_TEST: version line: %s", $time, lines_q[i]);
            ver_ok = 1'b1;
         end
      end
      if (!ver_ok) $display("%t UART_REBOOT_TEST: no version line (Hardware v...)", $time);
      if (set_ok && save_ok && ck_cleared >= 2 && rd_ok && bad_clr == 0 && rt_ok && net_ok && ck_ok &&
          ver_ok)
         $display("%t UART_REBOOT_TEST: PASS (entry %0d, encrypt route %0d, plain route %0d, network set, entry valid, saved, reboot, the table cleared %0t after the command: the entry read back 0 (valid clear, #105), the hand-made encrypt route a drop route (entry 0), the plain ones valid, the network as saved; then erase config, route %0d on entry %0d again, reboot: a drop route (ck_reset), route %0d valid)",
                  $time, CK_E, RT_ENC, RT_PLAIN, t_clr, RT_ENC, CK_E, RT_PLAIN);
      else
         $display("%t UART_REBOOT_TEST: FAIL (set and read back: %0d, saved: %0d, table clears: %0d (want 3), read after: %0d, %0d words not 0, routes after: %0d, network after: %0d, no configuration: %0d, version: %0d)",
                  $time, set_ok, save_ok, ck_cleared, rd_ok, bad_clr, rt_ok, net_ok, ck_ok, ver_ok);
      reboot_done = 1'b1;
   endtask: reboot_ck

//- - - - - - - - - - - - - - - - - - -
// #4: a saved configuration restored at boot. The flash holds a record from
// before (tb FLASH_INIT_FILE: 2.sw/tests/config "make preload"): our key
// pair (private key bytes 0xA0 ..), peers 5 (key 0xB0 .., a preshared key,
// keepalive 25 s) and 2 (key 0xD0 ..), saved from entries 1 and 2: at boot
// (in number order) peer 2 gets entry 1, peer 5 entry 2, so a route that
// named the entry, not the peer, would point at the wrong peer. The UDP
// test's routes 0, 1 and 63, encrypt routes 10 (to peer 5) and 12 (to peer 2),
// a plain route 11, a hand-made encrypt route 13 (saved as a drop route),
// eth3 192.168.30.1/24 with WireGuard on it, UDP port 51999. At the prompt:
// the routes (route 10's peer index entry 2, route 12's entry 1, route 13
// entry 0, encrypt set), eth3's address, WireGuard's address and port over
// the UART bus; "wg show": our public key, saved, both peers on their
// entries, peer 5's keepalive. PRELOAD_TEST 2, the full image
// (flash_full.hex): 63 peers (peer 5 saved from entry 1, peers 1 .. 4 from
// entries 2 .. 5), routes 3 .. 62 encrypt to peers 3 .. 62 (63: the default
// route, last, #118): after the boot peer n on entry n, so route 3's peer
// index is 3, not the 4 it was saved from. Prints when LED1 came (the data
// plane up)
   localparam string PRE_PUB  = "YFpyXSpK3+6xop4X7dYhwbdZPujNvESsbEq24vgF0jw=";  // of 0xA0 ..
   localparam string PRE_PEER = "sLGys7S1tre4ubq7vL2+v8DBwsPExcbHyMnKy8zNzs8=";  // 0xB0 ..
   localparam string PRE_PEER2 = "0NHS09TV1tfY2drb3N3e3+Dh4uPk5ebn6Onq6+zt7u8=";  // 0xD0 ..

   task automatic preload_ck ();
      int us, l0;
      bit rd_ok, rt_ok, net_ok, cli_ok;
      for (us = 0; us < FW_READY_US && prompts == 0; us++) #1us;
      rd_a.delete ();
      rd_a.push_back (ROUTING_TABLE + 32'(32 * RT_ENC + 'h08));    // 0: route 10 peer_idx, encrypt
      rd_a.push_back (ROUTING_TABLE + 32'(32 * RT_ENC + 'h0C));    // 1: its dst, valid
      rd_a.push_back (ROUTING_TABLE + 32'(32 * RT_PLAIN + 'h0C));  // 2: route 11
      rd_a.push_back (ROUTING_TABLE + 32'(32 * RT_PLAIN + 'h10));  // 3: its gateway
      for (int r = 0; r < 3; r++) rd_a.push_back (ROUTING_TABLE + 32'(32 * (r == 2 ? 63 : r) + 'h0C));  // 4 .. 6: routes 0, 1, 63
      rd_a.push_back (ETH_IP + 32'h8);   // 7: eth3's address
      rd_a.push_back (CSR_DPE + 32'h8);  // 8: wg_ip
      rd_a.push_back (CSR_DPE + 32'h4);  // 9: wg_port
      rd_a.push_back (ROUTING_TABLE + 32'(32 * 12 + 'h08));  // 10: route 12 peer_idx, encrypt
      rd_a.push_back (ROUTING_TABLE + 32'(32 * 13 + 'h08));  // 11: route 13
      rd_a.push_back (ROUTING_TABLE + 32'(32 * 13 + 'h0C));  // 12: its dst, valid
      rd_a.push_back (ROUTING_TABLE + 32'(32 * 3 + 'h08));   // 13: route 3 peer_idx (full)
      rd_a.push_back (ROUTING_TABLE + 32'(32 * 4 + 'h08));   // 14: route 4
      rd_a.push_back (ROUTING_TABLE + 32'(32 * 62 + 'h08));  // 15: route 62
      rd_a.push_back (ROUTING_TABLE + 32'(32 * 62 + 'h0C));  // 16: its dst, valid
      bus_read (rd_ok);
      rt_ok  = rd_ok && rd_v[4][8] === 1'b1 && rd_v[5][8] === 1'b1 && rd_v[6][8] === 1'b1;
      if (PRELOAD_TEST == 1)
         rt_ok = rt_ok && rd_v[0] === 32'h0000_0102 && rd_v[1] === 32'h0000_0103 &&
                 rd_v[10] === 32'h0000_0101 && rd_v[11] === 32'h0000_0100 && rd_v[12] === 32'h0000_0103 &&
                 rd_v[2] === 32'h0000_0103 && rd_v[3] === 32'hC0A8_1E02;
      else
         rt_ok = rt_ok && rd_v[13] === 32'h0000_0103 && rd_v[14] === 32'h0000_0104 &&
                 rd_v[15] === 32'h0000_013E && rd_v[16] === 32'h0000_0101;
      net_ok = rd_ok && rd_v[7] === 32'hC0A8_1E01 && rd_v[8] === 32'hC0A8_1E01 &&
               rd_v[9][15:0] === 16'd51999;
      if (!(rt_ok && net_ok)) begin
         foreach (rd_v[w]) $display("%t UART_PRELOAD_TEST: word %0d (%h) = %h", $time, w, rd_a[w], rd_v[w]);
      end
      l0 = 0;
      cli_ok = seen(0, "Configuration: from the flash, copy A, sequence 1, ");
      l0 = lines_q.size();
      cli_line ("wg show", 1'b1);
      // the prompt cli_line saw may be the answer to a line before (the
      // firmware reads the console between its flash steps): wait for wg
      // show's last line ("Dropped: ... data plane busy")
      for (us = 0; us < 100_000 && !seen(l0, " data plane busy"); us++) #1us;  // 63 peers: 20 ms
      cli_ok = cli_ok && seen(l0, {"Public key: ", PRE_PUB, " (saved)"}) &&
               seen(l0, "persistent keepalive 25 s");
      if (PRELOAD_TEST == 1)
         cli_ok = cli_ok && seen(l0, {"(5) ", PRE_PEER, ", no session, entry 2"}) &&
                  seen(l0, {"(2) ", PRE_PEER2, ", no session, entry 1"});
      else
         cli_ok = cli_ok && seen(l0, {"(5) ", PRE_PEER, ", no session, entry 5"}) &&
                  seen(l0, ", no session, entry 63 ") && seen(l0, "(63) ");
      if (rt_ok && net_ok && cli_ok)
         if (PRELOAD_TEST == 1)
            $display("%t UART_PRELOAD_TEST: PASS (typical image: the saved configuration restored, key pair, peers 5 and 2 (entries 2 and 1), routes 0, 1, 63, 10 and 12 on their peers' entries, 11, 13 a drop route, eth3 and WireGuard's address and port; LED1 at %0t)",
                     $time, led1_t);
         else
            $display("%t UART_PRELOAD_TEST: PASS (full image: the saved configuration restored, key pair, 63 peers each on the entry of its number, routes 0, 1, 3 .. 63, eth3 and WireGuard's address and port; LED1 at %0t)",
                     $time, led1_t);
      else
         $display("%t UART_PRELOAD_TEST: FAIL (bus read: %0d, routes: %0d, network: %0d, console: %0d; LED1 at %0t)",
                  $time, rd_ok, rt_ok, net_ok, cli_ok, led1_t);
      preload_done = 1'b1;
   endtask: preload_ck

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
        csr_read_once (.stray(1'b1));
        csr_read_once ();
     end
     program_neighbors ();  // after the firmware's boot
     MemModelWrite (ROUTES_DONE_ADDR, 1, 4'hF);  // the UDP senders go
     if (REBOOT_TEST) reboot_ck ();  // at the prompt, after the UDP test
     if (PRELOAD_TEST != 0) preload_ck ();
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

   // One frame. A false start (line not low at mid-START) is dropped, as a
   // real UART does.
   task automatic rx_frame ();

     //___START: Look for the first input negedge
      @(negedge uart_rx);

     // wait till the middle of START bit, then check if valid
      #(BITIME_NS / 2 * 1ns);
      if (uart_rx !== 1'b0) begin
         $display("%t %m RX_ERROR: START bit not 0, frame dropped", $time);
         return;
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
         if (REBOOT_TEST || (PRELOAD_TEST != 0)) lines_q.push_back (recv_line);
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
   endtask: rx_frame

   // Armed only out of reset and with the line idle: the DUT's Tx flops hold
   // random start values until their reset acts. A reset aborts the frame.
   initial forever begin: receiver
      wait (rst_n === 1'b1 && uart_rx === 1'b1);
      fork
         rx_frame ();
         wait (rst_n !== 1'b1);
      join_any
      disable fork;
   end: receiver

endmodule: bfm_uart


/*
-----------------------------------------------------------------------------
Version History:
-----------------------------------------------------------------------------
 2024/3/3 JI: original creation
*/
