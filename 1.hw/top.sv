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
//   WireGuard FPGA top-level module
//==========================================================================

module top
  import csr_pkg::*;
  import soc_pkg::*;
  import dpe_pkg::*;
  import top_pkg::*;
#(
    // uart.sv's bus-master timeout (2**n ticks); the co-simulation sets it
    // lower to test it in a short run (4.sim/tb.sv)
    parameter int    UART_TIMEOUT_LOG2   = TOP_UART_TIMEOUT_LOG2,
    // uart.sv's time base (clocks - 1, the 1us tick); the co-simulation runs
    // the UART faster with a lower one (0: a tick every clock, a bit in 8.68)
    parameter int    UART_TICK_CLKS      = NUM_1US_CLKS,
    // uart.sv's RX FIFO: 2**n bytes (sync_fifo_srl: 4 to 8; #102)
    parameter int    UART_RX_AWIDTH      = TOP_UART_RX_AWIDTH,
    // flash_spi's SCK: clocks per half period (4: 10 MHz, the hardware's);
    // the co-simulation runs the flash faster with a lower one (2: 20 MHz,
    // the least flash_spi takes)
    parameter int    FLASH_HALF_CLKS     = TOP_FLASH_HALF_CLKS,
    // 1: a simulation bench (4.sim/tb.sv), csr.hw_cfg.sim: the firmware
    // skips its banner. 0 in hardware
    parameter bit    SIM_BENCH           = 1'b0,
    // the program in IMEM at time 0 (imem.sv INIT_FILE): "" is
    // imem.INIT.vh, built in; the co-simulation reads a $readmemh file
    parameter string IMEM_INIT_FILE      = "",
    // the build choices (top_pkg has their pros and cons): streaming
    // decrypt (it needs the core netlist built for it, top.filelist), and
    // the CPU's options (eduBOS5's; PicoRV32 maps them)
    parameter bit    STREAM_DECRYPT      = TOP_STREAM_DECRYPT,
    parameter bit    CPU_USE_HW_MUL      = TOP_CPU_USE_HW_MUL,
    parameter bit    CPU_STORE_WAITS_RDY = TOP_CPU_STORE_WAITS_RDY,
    parameter bit    CPU_EN_COUNTERS     = TOP_CPU_EN_COUNTERS,
    parameter bit    CPU_WAIT4REGS       = TOP_CPU_WAIT4REGS
) (
    input        clk_p,     //board clock positive
    input        clk_n,     //board clock negative
    input        rst_n,     //reset, low active

    // Ethernet 1
    output       e1_reset,  //phy reset
    output       e1_mdc,    //phy emdio clock
    inout        e1_mdio,   //phy emdio data
    input        e1_rxc,    //125Mhz ethernet gmii rx clock
    input        e1_rxdv,   //GMII recieving data valid
    input        e1_rxer,   //GMII recieving data error
    input  [7:0] e1_rxd,    //GMII recieving data
    input        e1_txc,    //25Mhz ethernet mii tx clock
    output       e1_gtxc,   //125Mhz ethernet gmii tx clock
    output       e1_txen,   //GMII sending data valid
    output       e1_txer,   //GMII sending data error
    output [7:0] e1_txd,    //GMII sending data

    // Ethernet 2
    output       e2_reset,  //phy reset
    output       e2_mdc,    //phy emdio clock
    inout        e2_mdio,   //phy emdio data
    input        e2_rxc,    //125Mhz ethernet gmii rx clock
    input        e2_rxdv,   //GMII recieving data valid
    input        e2_rxer,   //GMII recieving data error
    input  [7:0] e2_rxd,    //GMII recieving data
    input        e2_txc,    //25Mhz ethernet mii tx clock
    output       e2_gtxc,   //125Mhz ethernet gmii tx clock
    output       e2_txen,   //GMII sending data valid
    output       e2_txer,   //GMII sending data error
    output [7:0] e2_txd,    //GMII sending data

    // Ethernet 3
    output       e3_reset,  //phy reset
    output       e3_mdc,    //phy emdio clock
    inout        e3_mdio,   //phy emdio data
    input        e3_rxc,    //125Mhz ethernet gmii rx clock
    input        e3_rxdv,   //GMII recieving data valid
    input        e3_rxer,   //GMII recieving data error
    input  [7:0] e3_rxd,    //GMII recieving data
    input        e3_txc,    //25Mhz ethernet mii tx clock
    output       e3_gtxc,   //125Mhz ethernet gmii tx clock
    output       e3_txen,   //GMII sending data valid
    output       e3_txer,   //GMII sending data error
    output [7:0] e3_txd,    //GMII sending data

    // Ethernet 4
    output       e4_reset,  //phy reset
    output       e4_mdc,    //phy emdio clock
    inout        e4_mdio,   //phy emdio data
    input        e4_rxc,    //125Mhz ethernet gmii rx clock
    input        e4_rxdv,   //GMII recieving data valid
    input        e4_rxer,   //GMII recieving data error
    input  [7:0] e4_rxd,    //GMII recieving data
    input        e4_txc,    //25Mhz ethernet mii tx clock
    output       e4_gtxc,   //125Mhz ethernet gmii tx clock
    output       e4_txen,   //GMII sending data valid
    output       e4_txer,   //GMII sending data error
    output [7:0] e4_txd,    //GMII sending data

    // UART
    input        uart_rx,
    output       uart_tx,

    // Keys
    input  [1:0] key_in,

    // LEDs
    output [1:0] led,

    // SPI configuration flash, after configuration (its clock: STARTUPE2)
    output       qspi_cs,   //FCS_B, low active
    output       qspi_d0,   //D00: MOSI
    input        qspi_d1,   //D01: MISO
    output       qspi_d2,   //D02: W#, kept off
    output       qspi_d3    //D03: HOLD#/RESET#, kept off
);

  //==========================================================================
  // Clock and reset generation
  //==========================================================================
  logic sys_clk;
  logic sys_rst_n;
  logic eth_gtx_clk;
  logic eth_gtx_rst;  // the Ethernet MACs' (external_lib): active high

  clk_rst_gen u_clk_rst_gen (
      .clk_p       (clk_p),
      .clk_n       (clk_n),
      .rst_n       (rst_n),
      .sys_clk     (sys_clk),
      .sys_rst_n   (sys_rst_n),
      .eth_gtx_clk (eth_gtx_clk),
      .eth_gtx_rst (eth_gtx_rst)
  );

  //==========================================================================
  // CPU<->DPE<->Ethernet Interconnect
  //==========================================================================
  // by port address: [0] the CPU (DPE_ADDR_CPU), [1] to [4] Ethernet 1 to 4
  axis_if #(
      .DATA_W (DPE_DATA_W),
      .ID_W   (DPE_ID_W),
      .user_t (dpe_tuser_t)
  ) from_port[DPE_PORTS] (
      .clk   (sys_clk),
      .rst_n (sys_rst_n)
  );
  axis_if #(
      .DATA_W (DPE_DATA_W),
      .ID_W   (DPE_ID_W),
      .user_t (dpe_tuser_t)
  ) to_port[DPE_PORTS] (
      .clk   (sys_clk),
      .rst_n (sys_rst_n)
  );
  csr__in_t  to_csr;
  csr__out_t from_csr;

  //=================================
  // CPU Subsystem
  //=================================
  // their sizes: soc_pkg (IMEM_BYTES, DMEM_BYTES)
  localparam int NUM_WORDS_IMEM = IMEM_WORDS;
  localparam int NUM_WORDS_DMEM = DMEM_WORDS;

  soc_if bus_cpu (
      .arst_n (sys_rst_n),
      .clk    (sys_clk)
  );
  soc_if bus_uart (
      .arst_n (sys_rst_n),
      .clk    (sys_clk)
  );
  soc_if bus_dmem (
      .arst_n (sys_rst_n),
      .clk    (sys_clk)
  );
  soc_if bus_csr (
      .arst_n (sys_rst_n),
      .clk    (sys_clk)
  );

  logic     imem_cpu_rst_n;
  imem_wr_t imem_wr;  // the UART loader writes the CPU's program memory

  //---------------------------------
  soc_cpu #(
      .ADDR_RESET      (32'h0000_0000),
      .NUM_WORDS_IMEM  (NUM_WORDS_IMEM),
      .IMEM_INIT_FILE  (IMEM_INIT_FILE),
      .USE_HW_MUL      (CPU_USE_HW_MUL),
      .STORE_WAITS_RDY (CPU_STORE_WAITS_RDY),
      .EN_COUNTERS     (CPU_EN_COUNTERS),
      .WAIT4REGS       (CPU_WAIT4REGS)
  ) u_cpu (
      .bus (bus_cpu),  //MST

      .imem_cpu_rst_n (imem_cpu_rst_n),  //-\ reloading CPU
      .imem_wr        (imem_wr)          //-/ program memory
  );

  //---------------------------------
  soc_fabric u_fabric (
      .cpu  (bus_cpu),  //SLV
      .uart (bus_uart), //SLV

      .dmem (bus_dmem),  //MST
      .csr  (bus_csr)    //MST
  );

  //---------------------------------
  soc_ram #(
      .NUM_WORDS (NUM_WORDS_DMEM)
  ) u_dmem (
      .bus (bus_dmem)  //SLV
  );

  //---------------------------------
  soc_csr u_soc_csr (
      .bus     (bus_csr),  //SLV
      .csr_sta (to_csr),   //i
      .csr_cfg (from_csr)  //o
  );

  //---------------------------------
  uart #(
      .TIMEOUT_LOG2 (UART_TIMEOUT_LOG2),
      .TICK_CLKS    (UART_TICK_CLKS),
      .RX_AWIDTH    (UART_RX_AWIDTH)
  ) u_uart (
      .arst_n (sys_rst_n),  //i
      .clk    (sys_clk),    //i

      .uart_rx (uart_rx),  //i
      .uart_tx (uart_tx),  //o

      .from_csr (from_csr),    //i
      .to_csr   (to_csr.uart), //o

      .imem_cpu_rst_n (imem_cpu_rst_n),  //o
      .imem_wr        (imem_wr),         //o

      .bus (bus_uart)  //MST
  );

  //---------------------------------
  cpu_fifo u_cpu_fifo (
      .from_csr (from_csr),         //i
      .to_csr   (to_csr.cpu_fifo),  //o
      .to_cpu   (to_port[0]),       //SLV
      .from_cpu (from_port[0])      //MST
  );

  //==========================================================================
  // GPIO
  //==========================================================================
  // the keys: asynchronous and bouncing, active low (1 at rest)
  logic [1:0] key;

  debounce #(
      .N    (2),
      .IDLE (2'b11)
  ) u_debounce_key (
      .arst_n (sys_rst_n),  //i
      .clk    (sys_clk),    //i
      .inp    (key_in),     //i
      .out    (key)         //o
  );

  // the LEDs, active low: a flop at the pin (IOB flop, #78); off in reset
  logic [1:0] led_q;
  always_ff @(negedge sys_rst_n or posedge sys_clk) begin
    if (sys_rst_n == 1'b0) begin
      led_q <= 2'b11;
    end
    else begin
      led_q <= ~{from_csr.gpio.led2.value, from_csr.gpio.led1.value};
    end
  end
  assign led                     = led_q;

  assign to_csr.gpio.key2.next   = ~key[1];
  assign to_csr.gpio.key1.next   = ~key[0];

  // free-running cycle counter (csr.cycle): the firmware's time base
  assign to_csr.cycle.count.incr = 1'b1;

  // the build configuration (csr.hw_cfg): the firmware's console reads the
  // UART's FIFO depth and time base from it (2.sw/app/uart.c)
  if (UART_TICK_CLKS > 255) begin : g_bad_tick
    $error("top: UART_TICK_CLKS = %0d, at most 255 (csr.hw_cfg.uart_tick_clks)", UART_TICK_CLKS);
  end
  assign to_csr.hw_cfg.sim.next            = SIM_BENCH;
  assign to_csr.hw_cfg.uart_rx_awidth.next = 4'(UART_RX_AWIDTH);
  assign to_csr.hw_cfg.uart_tick_clks.next = 8'(UART_TICK_CLKS);
  assign to_csr.hw_cfg.stream_decrypt.next = STREAM_DECRYPT;

  // the hardware version (csr.hw_version): top_pkg's
  if ((REV_MAJOR > 255) || (REV_MIDDLE > 255) || (REV_MINOR > 65535)) begin : g_bad_rev
    $error(
        "top: version %0d.%0d.%0d, at most 255.255.65535 (csr.hw_version)",
        REV_MAJOR,
        REV_MIDDLE,
        REV_MINOR
    );
  end
  assign to_csr.hw_version.MAJOR.next  = 8'(REV_MAJOR);
  assign to_csr.hw_version.MIDDLE.next = 8'(REV_MIDDLE);
  assign to_csr.hw_version.MINOR.next  = 16'(REV_MINOR);

  // the crypto core's profile (top_pkg) against this design: its beat and
  // its clock (the netlist's design and clock port are checked by name in
  // dpe_switch, the rest by run-lint and in simulation)
  if ((CORE_DATA_W != DPE_DATA_W) || (CORE_MHZ * PERIOD_PS != 1_000_000) ||
      (CORE_TAG_QUEUE < DPE_OVERLAP)) begin : g_bad_core
    $error(
        "top: core profile %0d bits, %0d MHz, %0d tags; %s %0d bits, %0d ps, %0d",
        CORE_DATA_W,
        CORE_MHZ,
        CORE_TAG_QUEUE,
        "the DPE's beat, clock, DPE_OVERLAP:",
        DPE_DATA_W,
        PERIOD_PS,
        DPE_OVERLAP
    );
  end

  // true random number generator (csr.trng, #2): ring oscillators, health tests
  trng u_trng (
      .arst_n   (sys_rst_n),   //i
      .clk      (sys_clk),     //i
      .from_csr (from_csr),    //i
      .to_csr   (to_csr.trng)  //o
  );

  //==========================================================================
  // Real-time clock and the configuration flash (#30)
  //==========================================================================
  rtc u_rtc (
      .arst_n   (sys_rst_n),  //i
      .clk      (sys_clk),    //i
      .from_csr (from_csr),   //i
      .to_csr   (to_csr.rtc)  //o
  );

  flash_spi #(
      .HALF_CLKS (FLASH_HALF_CLKS)
  ) u_flash (
      .arst_n   (sys_rst_n),     //i
      .clk      (sys_clk),       //i
      .from_csr (from_csr),      //i
      .to_csr   (to_csr.flash),  //o
      .cs_n     (qspi_cs),       //o
      .mosi     (qspi_d0),       //o
      .miso     (qspi_d1)        //i
  );

  // x1 SPI: D02 and D03 are W# and HOLD#/RESET#, both kept off
  assign qspi_d2 = 1'b1;
  assign qspi_d3 = 1'b1;

  //==========================================================================
  // DPE
  //==========================================================================
  dpe #(
      .STREAM_DECRYPT (STREAM_DECRYPT)
  ) u_dpe (
      .from_csr               (from_csr),                //i
      .to_csr_dpe             (to_csr.dpe),              //o
      .to_csr_routing_table   (to_csr.routing_table),    //o
      .to_csr_neighbor_table  (to_csr.neighbor_table),   //o
      .to_csr_dpe_drops       (to_csr.dpe_drops),        //o
      .to_csr_cryptokey_table (to_csr.cryptokey_table),  //o
      .from_port              (from_port),               //SLV
      .to_port                (to_port)                  //MST
  );

  //==========================================================================
  // Ethernet subsystems
  //==========================================================================
  // the PHYs' GMII pins, one gmii_if each
  gmii_if gmii_1 ();
  gmii_if gmii_2 ();
  gmii_if gmii_3 ();
  gmii_if gmii_4 ();

  // the frames each port's TX dropped this clock, up to 2 (eth_mac), into
  // csr.eth_drops: incrvalue
  logic [1:0] eth_tx_drop[4];

  for (genvar k = 0; k < 4; k++) begin : g_eth_drops
    assign to_csr.eth_drops[k].tx.count.incr      = |eth_tx_drop[k];
    assign to_csr.eth_drops[k].tx.count.incrvalue = eth_tx_drop[k];
  end

  assign gmii_1.rx_clk     = e1_rxc;
  assign gmii_1.rxd        = e1_rxd;
  assign gmii_1.rxdv       = e1_rxdv;
  assign gmii_1.rxer       = e1_rxer;
  assign gmii_1.mii_tx_clk = e1_txc;
  assign e1_gtxc           = gmii_1.gtx_clk;
  assign e1_txd            = gmii_1.txd;
  assign e1_txen           = gmii_1.txen;
  assign e1_txer           = gmii_1.txer;

  assign gmii_2.rx_clk     = e2_rxc;
  assign gmii_2.rxd        = e2_rxd;
  assign gmii_2.rxdv       = e2_rxdv;
  assign gmii_2.rxer       = e2_rxer;
  assign gmii_2.mii_tx_clk = e2_txc;
  assign e2_gtxc           = gmii_2.gtx_clk;
  assign e2_txd            = gmii_2.txd;
  assign e2_txen           = gmii_2.txen;
  assign e2_txer           = gmii_2.txer;

  assign gmii_3.rx_clk     = e3_rxc;
  assign gmii_3.rxd        = e3_rxd;
  assign gmii_3.rxdv       = e3_rxdv;
  assign gmii_3.rxer       = e3_rxer;
  assign gmii_3.mii_tx_clk = e3_txc;
  assign e3_gtxc           = gmii_3.gtx_clk;
  assign e3_txd            = gmii_3.txd;
  assign e3_txen           = gmii_3.txen;
  assign e3_txer           = gmii_3.txer;

  assign gmii_4.rx_clk     = e4_rxc;
  assign gmii_4.rxd        = e4_rxd;
  assign gmii_4.rxdv       = e4_rxdv;
  assign gmii_4.rxer       = e4_rxer;
  assign gmii_4.mii_tx_clk = e4_txc;
  assign e4_gtxc           = gmii_4.gtx_clk;
  assign e4_txd            = gmii_4.txd;
  assign e4_txen           = gmii_4.txen;
  assign e4_txer           = gmii_4.txer;

  eth_mac u_eth_1 (
      .gtx_clk   (eth_gtx_clk),
      .gtx_rst   (eth_gtx_rst),
      .gmii      (gmii_1),
      .speed     (to_csr.ethernet[0].status.speed.next),
      .tx_clk_ok (to_csr.ethernet[0].status.tx_clk.next),
      .tx_drop   (eth_tx_drop[0]),
      .rx_fifo   (from_port[1]),
      .tx_fifo   (to_port[1])
  );

  //--------------------------------------------------------------------------
  eth_mac u_eth_2 (
      .gtx_clk   (eth_gtx_clk),
      .gtx_rst   (eth_gtx_rst),
      .gmii      (gmii_2),
      .speed     (to_csr.ethernet[1].status.speed.next),
      .tx_clk_ok (to_csr.ethernet[1].status.tx_clk.next),
      .tx_drop   (eth_tx_drop[1]),
      .rx_fifo   (from_port[2]),
      .tx_fifo   (to_port[2])
  );

  //--------------------------------------------------------------------------
  eth_mac u_eth_3 (
      .gtx_clk   (eth_gtx_clk),
      .gtx_rst   (eth_gtx_rst),
      .gmii      (gmii_3),
      .speed     (to_csr.ethernet[2].status.speed.next),
      .tx_clk_ok (to_csr.ethernet[2].status.tx_clk.next),
      .tx_drop   (eth_tx_drop[2]),
      .rx_fifo   (from_port[3]),
      .tx_fifo   (to_port[3])
  );

  //--------------------------------------------------------------------------
  eth_mac u_eth_4 (
      .gtx_clk   (eth_gtx_clk),
      .gtx_rst   (eth_gtx_rst),
      .gmii      (gmii_4),
      .speed     (to_csr.ethernet[3].status.speed.next),
      .tx_clk_ok (to_csr.ethernet[3].status.tx_clk.next),
      .tx_drop   (eth_tx_drop[3]),
      .rx_fifo   (from_port[4]),
      .tx_fifo   (to_port[4])
  );

  //--------------------------------------------------------------------------
  // PHY management: none yet. Each PHY out of reset, MDC idle low, MDIO not
  // driven: the PHYs run on their power-up strapping
  assign e1_reset = 1'b1;
  assign e1_mdc   = 1'b0;
  assign e2_reset = 1'b1;
  assign e2_mdc   = 1'b0;
  assign e3_reset = 1'b1;
  assign e3_mdc   = 1'b0;
  assign e4_reset = 1'b1;
  assign e4_mdc   = 1'b0;
endmodule

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
