// SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// Wireguard-1GE FPGA * NLnet-sponsored open-source implementation
//--------------------------------------------------------------------------
// Description:
//   soc_cpu with the eduBOS5 core (cpu.EDUBOS5/, from the eduBOS5 repo). Same module
//   name and ports as soc_cpu.PICORV32.sv: top.filelist picks the core by
//   which soc_cpu file it lists. Same address map:
//
//    0x0000_0000 - 0x0FFF_FFFF - IMEM: code, and rodata + .data image that
//                                the firmware reads as data (main.lds)
//    0x1000_0000 - 0xFFFF_FFFF - BUS: DMEM, CSR (soc_fabric.sv)
//
//   eduBOS5 is Harvard. It fetches on the IMEM read port, which answers in
//   one cycle, as eduBOS5 expects. Its data loads from IMEM space go to IMEM
//   port B, which also takes the UART program writes; those come while the
//   CPU is held in reset (imem_cpu_rst_n), so the two do not meet. Stores to
//   IMEM space are dropped, as with PicoRV32 (IMEM has no CPU write path).
//
//   eduBOS5 stores are one-cycle requests that do not wait for ready. So
//   only the ready of a load reaches the core. A store issued while the UART
//   holds the bus (soc_fabric.sv) is lost: do not drive the bus from the
//   UART (busw/busr) while an eduBOS5 program runs.
//
//   eduBOS5 starts at address 0 (ADDR_RESET must be 0) and, unlike PicoRV32
//   (STACKADDR), does not set sp at reset: 2.sw/boot_crt.s does. It is pure
//   RV32I: any SYSTEM instruction (ecall, ebreak, csr*) halts it, so the
//   firmware reads csr.cycle instead of rdcycle; its ebreak error stops halt.
//
//   `define SOC_EDUBOS5_3STG selects the 3-stage pipeline (default 2-stage).
//==========================================================================

module soc_cpu
  import edubos5_pkg::*;
  import soc_pkg::*;
#(
    parameter logic  [31:0] ADDR_RESET      = 32'h0000_0000,
    parameter int           NUM_WORDS_IMEM  = IMEM_WORDS,
    parameter string        IMEM_INIT_FILE  = "",             // imem.sv INIT_FILE
    // the CPU's build options (top_pkg TOP_CPU_*, their pros and cons):
    // RV32M, a store waits for ready, the Zicntr counters
    parameter bit           USE_HW_MUL      = 1'b1,
    parameter bit           STORE_WAITS_RDY = 1'b1,
    parameter bit           EN_COUNTERS     = 1'b0
) (
    soc_if.MST       bus,

    // access point for reloading CPU program memory
    input  logic     imem_cpu_rst_n,
    input  imem_wr_t imem_wr          // the UART loader, CPU in reset
);

  if (ADDR_RESET != 32'h0000_0000) begin : g_addr_reset_check
    $error("soc_cpu.EDUBOS5: eduBOS5 starts at address 0, ADDR_RESET must be 0");
  end

`ifdef SOC_EDUBOS5_3STG
  localparam int EDUBOS5_WAIT4REGS = 1;  // 3-stage pipeline
`else
  localparam int EDUBOS5_WAIT4REGS = 0;  // 2-stage pipeline
`endif

  // RV32M (USE_HW_MUL): the firmware is built for rv32im (3.build/MakefileSW).
  // The build multiplies in one DSP48E1; a simulation in plain RTL, with the
  // same registers and timing (our simulators carry no DSP48E1 model)
`ifdef SYNTHESIS
  localparam bit EDUBOS5_DSP48E1 = 1'b1;
`else
  localparam bit EDUBOS5_DSP48E1 = 1'b0;
`endif

  // instruction port
  cpu_pc_t          imem_addr;
  logic             imem_vld;
  logic      [31:0] imem_rdat;

  // data port
  cpu_addr_t        dmem_addr;
  we_bs_t           dmem_we;
  logic      [31:0] dmem_wdat;
  logic      [31:0] dmem_rdat;
  logic             dmem_vld;
  logic             dmem_rdy;
  logic      [ 1:0] NC_dmem_addr;  // byte offset: dmem_we has it

  // IMEM space: data loads from IMEM port B
  logic             is_imem;
  logic             imem_load;
  logic             imem_load_rdy;
  logic      [31:0] imem_load_rdat;

  // BUS space: a load's ready, and a store's (STORE_WAITS_RDY: a store holds
  // its request until ready, e.g. while the UART has the bus)
  logic             bus_load;
  logic             bus_load_wait;
  logic             bus_load_rdy;
  logic             bus_store_rdy;
  logic             imem_store;  // IMEM is written only by the UART: dropped

  assign NC_dmem_addr = dmem_addr[1:0];

  always_comb begin : _decode
    is_imem       = dmem_addr[31:28] == '0;
    imem_load     = dmem_vld & is_imem & (dmem_we == '0);

    bus.vld       = dmem_vld & ~is_imem;
    bus.we        = dmem_we;
    bus.addr      = dmem_addr[31:2];
    bus.wdat      = dmem_wdat;

    bus_load      = bus.vld & (bus.we == '0);
    // a load gets its ready in the request cycle (comb) or later (flopped)
    bus_load_rdy  = bus.rdy & (bus_load | bus_load_wait);
    // a store gets its ready in the request cycle, as long as it holds it
    bus_store_rdy = bus.rdy & bus.vld & (bus.we != '0);
    imem_store    = dmem_vld & is_imem & (dmem_we != '0);

    dmem_rdy      = bus_load_rdy | imem_load_rdy | bus_store_rdy | imem_store;
    dmem_rdat     = imem_load_rdy ? imem_load_rdat : bus.rdat;
  end : _decode

  always_ff @(negedge bus.arst_n or posedge bus.clk) begin : _load_wait
    if (bus.arst_n == 1'b0) begin
      bus_load_wait <= 1'b0;
      imem_load_rdy <= 1'b0;
    end
    else begin
      bus_load_wait <= bus_load & ~bus.rdy;
      imem_load_rdy <= imem_load & ~imem_load_rdy;  // IMEM answers in one cycle
    end
  end : _load_wait

  //--------------------------------------------------------
  // eduBOS5 itself
  //--------------------------------------------------------
  // the bus reset, or the IMEM loader holding the CPU. A flop, not an AND:
  // logic on an async clear can glitch (Vivado LUTAR-1, #73). Asserts at
  // once with the bus reset, a clock after the loader; releases on the clock
  logic cpu_arst_n;
  always_ff @(negedge bus.arst_n or posedge bus.clk) begin
    if (bus.arst_n == 1'b0) begin
      cpu_arst_n <= 1'b0;
    end
    else begin
      cpu_arst_n <= imem_cpu_rst_n;
    end
  end

  edubos5 #(
      .EN_WAIT4REGS    (EDUBOS5_WAIT4REGS),
      .STORE_WAITS_RDY (STORE_WAITS_RDY),    // the UART can hold the bus (#61)
      .EN_COUNTERS     (EN_COUNTERS),        // Zicntr (rdcycle, ...)
      .USE_HW_MUL      (USE_HW_MUL),         // RV32M: mul, div, rem
      .USE_DSP48E1     (EDUBOS5_DSP48E1)
  ) u_cpu (
      .clk    (bus.clk),
      .arst_n (cpu_arst_n),

      .imem_addr (imem_addr),
      .imem_rdat (imem_rdat),
      .imem_rdy  (1'b1),       // IMEM answers in one cycle
      .imem_vld  (imem_vld),

      .dmem_addr   (dmem_addr),
      .dmem_we     (dmem_we),
      .dmem_strobe (  /*LINT:OK*/),  // dmem_vld is the request
      .dmem_wdat   (dmem_wdat),
      .dmem_rdat   (dmem_rdat),
      .dmem_rdy    (dmem_rdy),
      .dmem_vld    (dmem_vld),

      .halt   (1'b0),          // never requested: a program reload holds the CPU in reset
      .halted (  /*LINT:OK*/)  // halt is never requested
  );

  //----------------------------------------------------
  // Instruction (aka Program) memory for the CPU
  //----------------------------------------------------
  // IMEM port B address: program reload (CPU in reset), else CPU data loads
  logic [31:2] imem_b_addr;
  assign       imem_b_addr = imem_wr.we ? imem_wr.addr : dmem_addr[31:2];

  imem #(
      .NUM_WORDS (NUM_WORDS_IMEM),
      .INIT_FILE (IMEM_INIT_FILE)
  ) u_imem (
      .clk    (bus.clk),
      .arst_n (bus.arst_n),

      // instruction fetch
      .rvld  (imem_vld),
      .rrdy  (  /*LINT:OK*/),  // eduBOS5 takes the data one cycle after the address
      .raddr (imem_addr),
      .rdat  (imem_rdat),

      // port B: program reload (CPU in reset), else CPU data loads
      .we    (imem_wr.we),
      .waddr (imem_b_addr),
      .wdat  (imem_wr.data),
      .wrdat (imem_load_rdat)
  );

endmodule : soc_cpu

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
