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
//   Wrapper for any CPU to make it Plug-and-Play compatible with our SOC
//   infrastructure. We hereby instantiate the CPU itself, along with its
//   Instruction Memory (IMEM). See individual files for details...
//--------------------------------------------------------
// Address mapping is:
//  0x0000_0000 - 0xFFFF_FFFF - IMEM/PROGRAM space: ADDR_RESET = 0x0000_0000
//  0x1000_0000 - 0xFFFF_FFFF - BUS/DATA space, see 'soc_fabric.sv' for details
//
//  This is compatible with both HARVARD and VON-NEUMANN architecture (as the
//  Linker does not understand overlapping memory spaces). Even in the full
//  HARVARD architecture, to fool it, we would fictitiously specify that DATA
//  is starting from 0x1000_0000, leaving 256MB for CODE and 256MB for DATA.
//
// The memory map (soc_pkg: IMEM_BYTES, DMEM_BYTES, DMEM_BASE; csr.rdl):
//  0x0000_0000 - IMEM (96 KiB, its own port: up to 0x0001_7FFF)
//  0x1000_0000 - DMEM (48 KiB: up to 0x1000_BFFF), the stack at its top
//                (STACKADDR = DMEM_BASE + DMEM_BYTES = 0x1000_C000)
//  0x2000_0000 - CSR
// A memory decodes its address up to the next power of two of its size:
// past its end, below that (IMEM 0x0001_8000 - 0x0001_FFFF, DMEM
// 0x1000_C000 - 0x1000_FFFF), reads and writes are undefined (a write
// may be lost, or land anywhere in it); only addresses above that power of
// two alias into it.
//==========================================================================

module soc_cpu
  import soc_pkg::*;
#(
    parameter logic  [31:0] ADDR_RESET      = 32'h0000_0000,
    parameter int           NUM_WORDS_IMEM  = IMEM_WORDS,
    parameter string        IMEM_INIT_FILE  = "",             // imem.sv INIT_FILE
    // the CPU's build options (top_pkg TOP_CPU_*, their pros and cons):
    // RV32M, a store waits for ready, the Zicntr counters; eduBOS5's
    // pipeline (WAIT4REGS): PicoRV32 has its own, 1 is an error
    parameter bit           USE_HW_MUL      = 1'b1,
    parameter bit           STORE_WAITS_RDY = 1'b1,
    parameter bit           EN_COUNTERS     = 1'b0,
    parameter bit           WAIT4REGS       = 1'b0
) (
    soc_if.MST       bus,

    // access point for reloading CPU program memory
    input  logic     imem_cpu_rst_n,
    input  imem_wr_t imem_wr          // the UART loader, CPU in reset
);

  logic        cpu_valid;  //-\ CPU
  logic        cpu_instr;  // | memory
  logic        cpu_ready;  // | interface
  logic [31:2] cpu_addr;  // |
  logic [ 1:0] NC_cpu_addr;  // | (byte offset: wstrb has it)
  logic [31:0] cpu_wdata;  // |
  logic [ 3:0] cpu_wstrb;  // |
  logic [31:0] cpu_rdata;  //-/

  logic imem_vld, imem_rdy;
  logic [31:0] imem_rdat;

  always_comb begin : _decode

    // IMEM: 0x0000_0000 - 0xFFFF_FFFF - Instruction Space
    // BUS : 0x1000_0000 - 0xFFFF_FFFF - Data Space
    //
    // However, rather than using CPU-generated 'cpu_instr' for IMEM
    // selection, we generate it localy from address. In that way, the
    // CPU program can read from what is nominally instruction space
    cpu_instr = cpu_addr[31:28] == '0;
    imem_vld  = cpu_valid & cpu_instr;
    bus.vld   = cpu_valid & ~cpu_instr;

    bus.we    = cpu_wstrb;
    bus.addr  = cpu_addr;
    bus.wdat  = cpu_wdata;

    if (cpu_instr == 1'b1) begin
      cpu_ready = imem_rdy;
      cpu_rdata = imem_rdat;
    end
    else begin
      cpu_ready = bus.rdy;
      cpu_rdata = bus.rdat;
    end
  end : _decode


  //--------------------------------------------------------
  // PicoRV32 itself
  // RISC-V convention for the StackPointer is to point to the last word in
  // use, i.e. free memory is at the addresses below the current SP value.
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

  // PicoRV32 holds every store until mem_ready: what STORE_WAITS_RDY 1
  // asks for; it has no one-cycle store
  if (!STORE_WAITS_RDY) begin : g_store_check
    $error("soc_cpu.PICORV32: its stores always wait for ready, STORE_WAITS_RDY must be 1");
  end

  // WAIT4REGS 1 asks for eduBOS5's 3-stage pipeline: PicoRV32 has its own
  // (multi-cycle) pipeline, with no such choice
  if (WAIT4REGS) begin : g_wait4regs_check
    $error("soc_cpu.PICORV32: WAIT4REGS selects eduBOS5's 3-stage pipeline, it must be 0");
  end

  picorv32 #(
      .PROGADDR_RESET (ADDR_RESET),
      .STACKADDR      (DMEM_BASE + DMEM_BYTES), // the top of DMEM; boot_crt.s sets sp too

      .COMPRESSED_ISA (0),  // C:1200B; UN=1600B

      .TWO_STAGE_SHIFT   (1),
      .TWO_CYCLE_COMPARE (0),
      .TWO_CYCLE_ALU     (0),

      .LATCHED_MEM_RDATA (0),
      .BARREL_SHIFTER    (0),
      .ENABLE_MUL        (USE_HW_MUL),  // RV32M: the same firmware as eduBOS5
      .ENABLE_FAST_MUL   (0),
      .ENABLE_DIV        (USE_HW_MUL),

      .ENABLE_REGS_DUALPORT (1),
      .ENABLE_REGS_16_31    (1),
      .ENABLE_PCPI          (0),
      .ENABLE_COUNTERS      (EN_COUNTERS),  // the firmware reads csr.cycle, not rdcycle
      .ENABLE_COUNTERS64    (0),
`ifdef DEBUGTRACE
      .ENABLE_TRACE        (1),
`else
      .ENABLE_TRACE        (0),
`endif

      .ENABLE_IRQ       (0),
      .ENABLE_IRQ_QREGS (0),
      .ENABLE_IRQ_TIMER (0),
      .MASKED_IRQ       (32'h0000_0000),
      .LATCHED_IRQ      (32'hffff_ffff),
      .PROGADDR_IRQ     (32'h0000_0010),

      .CATCH_MISALIGN (1),
      .CATCH_ILLINSN  (1)
  ) u_cpu (
      .clk    (bus.clk),    //i
      .resetn (cpu_arst_n), //i

      .trap (  /*LINT:OK*/),  // not monitored

      .mem_valid (cpu_valid),      //o
      .mem_instr (  /*LINT:OK*/),  // IMEM is selected by address, not by mem_instr
      .mem_ready (cpu_ready),      //i

      .mem_addr  ({cpu_addr, NC_cpu_addr}),  //o[31:0]
      .mem_wdata (cpu_wdata),                //o[31:0]
      .mem_wstrb (cpu_wstrb),                //o[3:0]
      .mem_rdata (cpu_rdata),                //i[31:0]

      // NOT-USED: Look-Ahead Interface
      .mem_la_read  (  /*LINT:OK*/),  // look-ahead bus, the mem_* bus is used
      .mem_la_write (  /*LINT:OK*/),  // look-ahead bus, the mem_* bus is used
      .mem_la_addr  (  /*LINT:OK*/),  // look-ahead bus, the mem_* bus is used
      .mem_la_wdata (  /*LINT:OK*/),  // look-ahead bus, the mem_* bus is used
      .mem_la_wstrb (  /*LINT:OK*/),  // look-ahead bus, the mem_* bus is used

      // NOT-USED: Pico Co-Processor Interface (PCPI)
      .pcpi_valid (  /*LINT:OK*/),  // ENABLE_PCPI is 0
      .pcpi_insn  (  /*LINT:OK*/),  // ENABLE_PCPI is 0
      .pcpi_rsrc1 (  /*LINT:OK*/),  // ENABLE_PCPI is 0
      .pcpi_rsrc2 (  /*LINT:OK*/),  // ENABLE_PCPI is 0

      .pcpi_wr    ('0),  //i
      .pcpi_rdst  ('0),  //i[31:0]
      .pcpi_wait  ('0),  //i
      .pcpi_ready ('0),  //i

      // NOT-USED: IRQ Interface
      .irq ('0),            //i[31:0]
      .eoi (  /*LINT:OK*/), // ENABLE_IRQ is 0

      // NOT-USED: Trace Interface
      .trace_valid (  /*LINT:OK*/),  // ENABLE_TRACE is 0 (1 with `define DEBUGTRACE)
      .trace_data  (  /*LINT:OK*/)   // ENABLE_TRACE is 0 (1 with `define DEBUGTRACE)
  );

  //----------------------------------------------------
  // Instruction (aka Program) memory for the CPU
  //----------------------------------------------------
  imem #(
      .NUM_WORDS (NUM_WORDS_IMEM),
      .INIT_FILE (IMEM_INIT_FILE)
  ) u_imem (
      .clk    (bus.clk),
      .arst_n (bus.arst_n),

      // CPU Read-Only port
      .rvld  (imem_vld),
      .rrdy  (imem_rdy),
      .raddr (cpu_addr),
      .rdat  (imem_rdat),

      // Write port for reloading new CPU program
      .we    (imem_wr.we),
      .waddr (imem_wr.addr),
      .wdat  (imem_wr.data),
      .wrdat (  /*LINT:OK*/)  // port B reads: eduBOS5 data loads only
  );

endmodule : soc_cpu

/*
-----------------------------------------------------------------------------
Version History:
-----------------------------------------------------------------------------
 2024/01/01 JI: initial creation
 2024/02/16 JI: updated based on Verilator Linting reports
*/

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
