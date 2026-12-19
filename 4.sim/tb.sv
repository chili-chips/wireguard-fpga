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
// Description: Simulation testbench for FPGA. It provides models of
//              external resources, as connected on the actual board
//==========================================================================


module tb #(
   parameter int RUN_SIM_US     = 10000,
   parameter int ETH_START_NODE = 1,
   parameter int MDIO_BUFF_ADDR = 32'h50000000,
   parameter int DISABLE_SIM_CTRL = 1,
   // the UART's bus-master timeout (top, uart.sv: 2**n ticks), and the stray
   // SOP test that checks it (bfm_uart.sv); set with Verilator -G, e.g.
   // USRSIMOPTS="-GUART_SOP_TEST=1 -GUART_TIMEOUT_LOG2=13"
   parameter int UART_TIMEOUT_LOG2 = 21,
   parameter bit UART_SOP_TEST     = 1'b0,
   // #86: a cryptokey entry must not survive "reboot" (bfm_uart reboot_ck,
   // needs the RTL CPU: VProc parks on reboot); the run ends after it
   parameter bit UART_REBOOT_TEST  = 1'b0,
   // #4: the saved configuration (the flash preloaded with FLASH_INIT_FILE,
   // 2.sw/tests/config "make preload") restored at boot (bfm_uart
   // preload_ck, needs the RTL CPU); the run ends after it. 1: the typical
   // image (flash_preload.hex), 2: the full one (flash_full.hex); 0: off
   parameter int UART_PRELOAD_TEST = 0,
   // the configuration flash's contents at time 0 (spi_flash_model
   // INIT_FILE, $readmemh): "" erased
   parameter string FLASH_INIT_FILE = "",
   // the UART's time base (top, uart.sv: clocks - 1 per tick; 79 = hardware),
   // which bfm_uart follows; MakefileVProc.mk sets 0, 80 times faster (a bit
   // in 8.68 clocks)
   parameter int UART_TICK_CLKS    = soc_pkg::NUM_1US_CLKS,
   // top's FLASH_HALF_CLKS, the flash's SCK (4: 10 MHz, the hardware's);
   // MakefileVProc.mk sets 2, 20 MHz (flash_spi's least), so a saved
   // configuration loads fast
   parameter int FLASH_HALF_CLKS   = 4,
   // top's SIM_BENCH, csr.hw_cfg.sim: the firmware skips its banner
   // (-GSIM_BENCH=0 shows it)
   parameter bit SIM_BENCH         = 1'b1,
   // #61: n UART bus writes while the firmware stores (bfm_uart, chk_uart_bus;
   // needs the store_stress firmware); 0 = off
   parameter int UART_BUS_STRESS_N = 0,
   // the end-to-end WireGuard test (MakefileVProc.mk WG_E2E=1,
   // usercode/VUserMainWg.cpp): bfm_uart is the user code's console
   parameter bit WG_E2E            = 1'b0,
   // bfm_uart's console pacing (CLI_PACE); -GUART_CLI_PACE=0: full speed
   parameter bit UART_CLI_PACE     = 1'b1,
   // the RTL eduBOS5's pipeline (top CPU_WAIT4REGS, top_pkg TOP_CPU_WAIT4REGS):
   // 0 2 stages, 1 3 stages; e.g. USRSIMOPTS="-GCPU_WAIT4REGS=1"
   parameter bit CPU_WAIT4REGS     = top_pkg::TOP_CPU_WAIT4REGS,
   // the RTL CPU's program (top, imem.sv), read at time 0 from this
   // $readmemh file (MakefileVProc.mk makes it from the main.bin it builds
   // from 2.sw, and passes its absolute path), not compiled in: a new firmware leaves
   // the Verilator build as it is. Missing: imem.sv stops. Unused with
   // CPU=vproc
   parameter string IMEM_INIT_FILE = "obj/imem.INIT.hex"
)();
   glbl glbl();

   //localparam DLY_PCB_PAD_PS    = 1_000;
   localparam NUM_ETH_PORTS     = 4;

//--------------------------------------------------------------
// Generate clocks and run sim until the test is done (halt_req), or
// for RUN_SIM_US at most
// Timescale 1ns/1ns. No 200 MHz board clock: in simulation the PLL models
// (fpga_pll_80M, fpga_pll_125M) make the system and Ethernet clocks
// themselves, so clk_p stays 0.
   localparam  HALF_GMII_PERIOD_NS   =  4;  // 125MHz
   localparam  HALF_PERIOD_ETH_TX_NS = 20;  // 25 MHz

   localparam  RST_NS         = 25;  // board reset
   localparam  GMII_RST_CYLES = 10;
   localparam  HALT_TAIL_US   = 10;  // run on after halt_req, for the waves

   logic       clk_p, clk_n;
   logic       rst_n;
   logic       gmiiclk;
   logic       gmiiarst_n;
   logic       eth_txc;
   logic [2:1] key;
   logic       halt_req;  // the UDP test code is done (udpIpPg halt)

   initial begin
      clk_p      = 1'b0;
      rst_n      = 1'b0;
      gmiiclk    = 1'b0;
      gmiiarst_n = 1'b0;
      eth_txc    = 1'b0;
      key        = 2'b0;

      fork
         begin : board_rst_n
            #(RST_NS * 1ns)
               rst_n = 1'b1;
         end

         forever begin: gmii_clock_gen
            #(HALF_GMII_PERIOD_NS * 1ns)
               gmiiclk = ~gmiiclk;
         end

         forever begin: eth_txc_gen
            #(HALF_PERIOD_ETH_TX_NS * 1ns)
               eth_txc = ~eth_txc;
         end

         begin : gmii_arst_n
            #(HALF_GMII_PERIOD_NS*2*GMII_RST_CYLES * 1ns)
               gmiiarst_n = 1'b1;
         end

         begin: run_sim
            fork
               begin : time_limit
                  #(RUN_SIM_US * 1us);
                  $display("\n%t  TB  *** simulation time limit reached ***", $time);
               end
               begin : test_done
                  @(posedge halt_req);
                  if (UART_REBOOT_TEST) wait (bfm_uart.reboot_done);
                  if (UART_PRELOAD_TEST != 0) wait (bfm_uart.preload_done);
                  $display("\n%t  TB  *** test done, run ends in %0d us ***", $time,
                           HALT_TAIL_US);
                  #(HALT_TAIL_US * 1us);
               end
            join_any
            $finish(2);
         end
      join
   end

   assign clk_n = ~clk_p;

//--------------------------------------------------------------

   logic e1_rxc, e2_rxc, e3_rxc, e4_rxc;
   logic e1_txc, e2_txc, e3_txc, e4_txc;

   assign e1_rxc = gmiiclk;
   assign e2_rxc = gmiiclk;
   assign e3_rxc = gmiiclk;
   assign e4_rxc = gmiiclk;

   assign e1_txc = eth_txc;
   assign e2_txc = eth_txc;
   assign e3_txc = eth_txc;
   assign e4_txc = eth_txc;

//--------------------------------------------------------------

   logic e1_rxdv, e1_rxer;
   logic [7:0] e1_rxd;
   logic e1_reset, e1_mdc;
   wire  e1_mdio;
   logic e1_gtxc, e1_txen, e1_txer;
   logic [7:0] e1_txd;

   logic e2_rxdv, e2_rxer;
   logic [7:0] e2_rxd;
   logic e2_reset, e2_mdc;
   wire  e2_mdio;
   logic e2_gtxc, e2_txen, e2_txer;
   logic [7:0] e2_txd;

   logic e3_rxdv, e3_rxer;
   logic [7:0] e3_rxd;
   logic e3_reset, e3_mdc;
   wire  e3_mdio;
   logic e3_gtxc, e3_txen, e3_txer;
   logic [7:0] e3_txd;

   logic e4_rxdv, e4_rxer;
   logic [7:0] e4_rxd;
   logic e4_reset, e4_mdc;
   wire  e4_mdio;
   logic e4_gtxc, e4_txen, e4_txer;
   logic [7:0] e4_txd;

   assign e1_rxdv = gmii[0].rxdv;
   assign e1_rxer = gmii[0].rxer;
   assign e1_rxd  = gmii[0].rxd;

   assign e2_rxdv = gmii[1].rxdv;;
   assign e2_rxer = gmii[1].rxer;
   assign e2_rxd  = gmii[1].rxd;

   assign e3_rxdv = gmii[2].rxdv;;
   assign e3_rxer = gmii[2].rxer;
   assign e3_rxd  = gmii[2].rxd;

   assign e4_rxdv = gmii[3].rxdv;;
   assign e4_rxer = gmii[3].rxer;
   assign e4_rxd  = gmii[3].rxd;

//--------------------------------------------------------------

   logic        uart_rx, uart_tx;
// verilator lint_off UNUSEDSIGNAL
   logic [3:2]  led;
   logic        qspi_d2, qspi_d3;  // W#, HOLD#: kept off by the design
// verilator lint_on UNUSEDSIGNAL
   logic        qspi_cs, qspi_d0, qspi_d1;

   top #(
      .UART_TIMEOUT_LOG2 (UART_TIMEOUT_LOG2),
      .UART_TICK_CLKS    (UART_TICK_CLKS),
      .FLASH_HALF_CLKS   (FLASH_HALF_CLKS),
      .SIM_BENCH         (SIM_BENCH),
      .IMEM_INIT_FILE    (IMEM_INIT_FILE),
      .CPU_WAIT4REGS     (CPU_WAIT4REGS)
   ) dut (
      .clk_p   (clk_p),
      .clk_n   (clk_n),
      .rst_n   (rst_n),

      // Ethernet 1
      .e1_reset(e1_reset),
      .e1_mdc  (e1_mdc),
      .e1_mdio (e1_mdio),
      .e1_rxc  (e1_rxc),
      .e1_rxdv (e1_rxdv),
      .e1_rxer (e1_rxer),
      .e1_rxd  (e1_rxd),
      .e1_txc  (e1_txc),
      .e1_gtxc (e1_gtxc),
      .e1_txen (e1_txen),
      .e1_txer (e1_txer),
      .e1_txd  (e1_txd),

      // Ethernet 2
      .e2_reset(e2_reset),
      .e2_mdc  (e2_mdc),
      .e2_mdio (e2_mdio),
      .e2_rxc  (e2_rxc),
      .e2_rxdv (e2_rxdv),
      .e2_rxer (e2_rxer),
      .e2_rxd  (e2_rxd),
      .e2_txc  (e2_txc),
      .e2_gtxc (e2_gtxc),
      .e2_txen (e2_txen),
      .e2_txer (e2_txer),
      .e2_txd  (e2_txd),

      // Ethernet 3
      .e3_reset(e3_reset),
      .e3_mdc  (e3_mdc),
      .e3_mdio (e3_mdio),
      .e3_rxc  (e3_rxc),
      .e3_rxdv (e3_rxdv),
      .e3_rxer (e3_rxer),
      .e3_rxd  (e3_rxd),
      .e3_txc  (e3_txc),
      .e3_gtxc (e3_gtxc),
      .e3_txen (e3_txen),
      .e3_txer (e3_txer),
      .e3_txd  (e3_txd),

      // Ethernet 4
      .e4_reset(e4_reset),
      .e4_mdc  (e4_mdc),
      .e4_mdio (e4_mdio),
      .e4_rxc  (e4_rxc),
      .e4_rxdv (e4_rxdv),
      .e4_rxer (e4_rxer),
      .e4_rxd  (e4_rxd),
      .e4_txc  (e4_txc),
      .e4_gtxc (e4_gtxc),
      .e4_txen (e4_txen),
      .e4_txer (e4_txer),
      .e4_txd  (e4_txd),

      // UART
      .uart_rx (uart_rx),
      .uart_tx (uart_tx),

      // Keys
      .key_in  (key),

      // LEDs
      .led     (led),

      // SPI configuration flash
      .qspi_cs (qspi_cs),
      .qspi_d0 (qspi_d0),
      .qspi_d1 (qspi_d1),
      .qspi_d2 (qspi_d2),
      .qspi_d3 (qspi_d3)
   );

//--------------------------------------------------------------
// The configuration flash: the firmware uses its top 24 KiB, the saved
// configuration's copies A and B (#4, config.h: 0xFFA000, 0xFFC000, 8 KiB
// each) and the clock's records (#30, rtc.h: 0xFFE000, 0xFFF000).
// ADDR_BITS = 15 holds them in 32 KiB: the model wraps the address, so
// they land at 0x2000, 0x4000, 0x6000, 0x7000. FLASH_INIT_FILE: an image
// the flash holds from before (MakefileVProc.mk FLASH_INIT)
//--------------------------------------------------------------

   spi_flash_model #(
      .ADDR_BITS (15),
      .INIT_FILE (FLASH_INIT_FILE)
   ) u_flash_mem (
      .sck  (dut.u_flash.u_startup.cclk),  // the CCLK pin
      .cs_n (qspi_cs),
      .mosi (qspi_d0),
      .miso (qspi_d1)
   );


// //--------------------------------------------------------------
// Instantiation of Verilator simulation control
// //--------------------------------------------------------------

  verilator_sim_ctrl
  #(
     .NODE                    (15),
     .CLK_PERIOD_PS           (12_500),  // 80 MHz on average
     .DISABLE_SIM_CTRL        (DISABLE_SIM_CTRL)
  ) simctrl
  (
    .clk                      (dut.sys_clk),  // the system clock, from the PLL model
    .cycle_count              ()
  );

//--------------------------------------------------------------
// Ethernet UDP/IPv4 BFM
//--------------------------------------------------------------

gmii_if                                   gmii [NUM_ETH_PORTS] () ;
wire    [NUM_ETH_PORTS-1:0]               mdio;
wire    [NUM_ETH_PORTS-1:0]               mdio_en;
wire    [NUM_ETH_PORTS-1:0]               mdio_out;


// Pullup on MDIO lines
assign (pull1, pull0) mdio = {NUM_ETH_PORTS{1'b1}};

genvar PORT;
generate
  for (PORT = 0; PORT < NUM_ETH_PORTS; PORT++)
  begin
`ifdef VERILATOR
    assign mdio[PORT]      =  mdio_en[PORT] ? mdio_out[PORT] : 1'bz;
`endif
    assign gmii[PORT].rx_clk     = gmiiclk;
    assign gmii[PORT].mii_tx_clk = eth_txc;
  end
endgenerate

assign gmii[0].gtx_clk = e1_gtxc;
assign gmii[0].txen = e1_txen;
assign gmii[0].txer = e1_txer;
assign gmii[0].txd  = e1_txd;

assign gmii[1].gtx_clk = e2_gtxc;
assign gmii[1].txen = e2_txen;
assign gmii[1].txer = e2_txer;
assign gmii[1].txd  = e2_txd;

assign gmii[2].gtx_clk = e3_gtxc;
assign gmii[2].txen = e3_txen;
assign gmii[2].txer = e3_txer;
assign gmii[2].txd  = e3_txd;

assign gmii[3].gtx_clk = e4_gtxc;
assign gmii[3].txen = e4_txen;
assign gmii[3].txer = e4_txer;
assign gmii[3].txd  = e4_txd;

// verilator lint_off PINCONNECTEMPTY
 bfm_ethernet
   #(.START_NODE                          (ETH_START_NODE),
     .NUM_PORTS                           (NUM_ETH_PORTS),
     .MDIO_BUFF_ADDR                      (MDIO_BUFF_ADDR)
   ) bfm_udp
   (
     .clk                                 (gmiiclk),
     .arst_n                              (gmiiarst_n),

     // GMII interface
     .gmii                                (gmii),

     // MDIO interface
     .mdioclk                             (mdioclk),
     .mdio                                (mdio),

`ifdef VERILATOR
     .mdio_en                             (mdio_en),
     .mdio_out                            (mdio_out),
`endif

     // Simulation halt request
     .halt_req                            (halt_req)
   );
// verilator lint_on PINCONNECTEMPTY

//--------------------------------------------------------------
// model of external UART
//--------------------------------------------------------------
   // The BFM listens once the power-up reset is over (sys_rst_n starts high
   // and falls at 1 ns, below), then follows sys_rst_n
   logic por_seen = 1'b0;
   initial begin
      wait (dut.sys_rst_n === 1'b0);
      por_seen = 1'b1;
   end
   wire bfm_rst_n = por_seen & dut.sys_rst_n;

   bfm_uart #(
      .SOP_TEST     (UART_SOP_TEST),
      .TIMEOUT_LOG2 (UART_TIMEOUT_LOG2),
      .TICK_CLKS    (UART_TICK_CLKS),
      .BUS_STRESS_N (UART_BUS_STRESS_N),
      .CLI_MAILBOX  (WG_E2E),
      .CLI_PACE     (UART_CLI_PACE),
      .REBOOT_TEST  (UART_REBOOT_TEST),
      .PRELOAD_TEST (UART_PRELOAD_TEST),
      .FW_READY_US  (RUN_SIM_US * 3 / 5)  // past the boot (about 1 ms), before the end
   ) bfm_uart (
      .rst_n    (bfm_rst_n), //i  receiver off while low
      .uart_rx  (uart_tx),   //i
      .uart_tx  (uart_rx)    //o
   );


// Registers may start at random values (SEED in MakefileVProc.mk): the
// assertions start off and go on once the reset has acted and the CPU has
// decoded its first instruction (its decode flops have no reset).
// $assertcontrol with all assertion types (the default, 255), as
// $assertoff/$asserton leave out unique, unique0, priority and expect
// (IEEE 1800-2023, the assertion control tasks). Verilator honours it for
// unique/priority; JanusHDL (0.30.0) still reports them while off.
   initial begin
      $assertcontrol(4);  // off
      @(negedge dut.sys_rst);
      repeat (16) @(posedge dut.sys_clk);
      $assertcontrol(3);  // on
   end

// Power-up, as the board's GSR does it: the resets get an edge after time 0.
// With LOCKED low from time 0, the reset synchronizers' input (~locked) has
// no edge, and their flops keep their random start values (SEED) until the
// first PLL clock: sys_rst_n may start low and never fall. So the
// synchronizers start out of reset, and their input rises at 1 ns: sys_rst
// and eth_gtx_rst rise, sys_rst_n falls, before the first clock.
   initial begin
      force dut.u_clk_rst_gen.sys_sync_reset_inst.sync_reg = '0;
      force dut.u_clk_rst_gen.eth_sync_reset_inst.sync_reg = '0;
      force dut.u_clk_rst_gen.sys_pll_unlocked             = 1'b0;
      force dut.u_clk_rst_gen.eth_pll_unlocked             = 1'b0;
      #1ns;
      release dut.u_clk_rst_gen.sys_sync_reset_inst.sync_reg;  // variables: stay 0 until assigned
      release dut.u_clk_rst_gen.eth_sync_reset_inst.sync_reg;
      release dut.u_clk_rst_gen.sys_pll_unlocked;
      release dut.u_clk_rst_gen.eth_pll_unlocked;
   end

// Simulation: filling the routing_table
/*
   logic dut_sys_clk;
   logic dut_sys_rst;
   csr_pkg::csr__dpe__routing_table__external__out_t bfm_req_data [64];
   csr_pkg::csr__dpe__routing_table__external__in_t  bfm_rsp_data [64];

//--------------------------------------------------------------
// model of EGRESS
//--------------------------------------------------------------
   bfm_egress #(
      .ENTRY_COUNT(64)
   ) u_bfm_egress (
      .clk     (dut_sys_clk),      
      .rst     (dut_sys_rst),
      .csr_req (bfm_req_data),
      .csr_rsp (bfm_rsp_data)
   );

*/

//--------------------------------------------------------------
// Error monitor
//--------------------------------------------------------------
/*    always @(dut.csr.misc.error) begin: error_mon
       $write("%t %m (%0d) - ", $time, dut.csr.misc.error);

       case (dut.csr.misc.error)
         4'd0   : $display("ERROR_CLEARED");

         4'd1   : $display("UART_RX_OVERFLOW");
         4'd2   : $display("ANOTHER_CMD_PENDING (drop new Cmd)");
         4'd3   : $display("ANOTHER_CMD_IN_RX (interrupt it and start new Cmd)");
         4'd4   : $display("UNEXPECTED_CHAR");
         4'd5   : $display("ILLEGAL_CMD_CHAR");
         4'd6   : $display("INVALID_ANUM (Cmd dropped)");
         4'd7   : $display("ADC1_CMD_DROPPED");
         4'd8   : $display("ADC2_CMD_DROPPED");
         4'd9   : $display("DAC1_CMD_DROPPED");
         4'd10  : $display("DAC2_CMD_DROPPED");
         4'd11  : $display("INVALID_CMD_ID");

         default: $display("UNKNOWN");
       endcase
    end
*/

//--------------------------------------------------------------
/* Assertions have to be done like this

    always_ff @(posedge clk) begin

       $display("a = %b, b = %b, c = %b, y = %b",a,b,c,y);

       if ($past(b) > 2'b0) begin
          if (y !== 1'b1) $fatal("Assertion failed for Test Case: b > 2'b0");
       end
       else begin
          if (y !== 1'b0) $fatal("Assertion failed for Test Case: b <= 2'b0");
       end
    end
*/

   chk_uart_bus #(.EN (UART_BUS_STRESS_N > 0)) chk_uart_bus ();

endmodule: tb

/*
------------------------------------------------------------------------------
Version History:
------------------------------------------------------------------------------
 2024/02/14 TI: initial creation
 2024/02/25 JI: adapted to Verilation limitations in handling HiZ and INOUT ports
 2024/03/28 JI: added DAC
 2024/10/31 SS: Made compatible with current dut ports and commented out
                non-compiling test components
*/

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
