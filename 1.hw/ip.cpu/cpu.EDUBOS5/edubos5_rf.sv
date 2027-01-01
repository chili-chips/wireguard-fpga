// SPDX-FileCopyrightText: 2022 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// eduBOS5 register file, reset handled in software
// 2 read ports: combinational (LUT RAM), or registered (PLUS_RD_REG) in
// LUT RAM or block RAM (USE_BRAM); 1 synchronous write port
//==========================================================================
module edubos5_rf
  import edubos5_pkg::*;
#(
    parameter bit TARGET_IS_ASIC = 1'b0,  // 1: x0 forced to 0 by a read mux, not RAM init

    // 0: combinational reads, LUT RAM (2-state core). 1: registered reads,
    // loaded when rf_re (3-state core)
    parameter bit PLUS_RD_REG = 1'b0,

    // Looked at only with PLUS_RD_REG = 1. 1: block RAM, for an FPGA with
    // no LUT RAM (GateMate). 0: LUT RAM
    parameter bit USE_BRAM = 1'b0
) (
    input  logic            clk,
    input  logic      [4:0] rs1_addr,
    input  logic      [4:0] rs2_addr,
    input  logic            rs1_x0,    // rs1 reads as x0, whatever rs1_addr (PLUS_RVC)
    input  logic            rs2_x0,    // rs2 too
    input  logic            rf_re,     // PLUS_RD_REG: load rs1, rs2; else not used
    input  logic      [4:0] rd_addr,
    input  logic            rf_we,
    input  cpu_data_t       rf_wdat,

    output cpu_data_t       rs1,
    output cpu_data_t       rs2
);

  // An attribute's text, up to 15 characters, as bytes. Not a string:
  // Vivado reads a string localparam in an attribute as 2'b00 and drops it
  typedef bit [8*15-1:0] attr_text_t;

  // The RAM type, for each tool: ram_style (Vivado, Yosys), syn_ramstyle
  // (Gowin). Without it, Gowin and Vivado may put a LUT RAM with registered
  // reads in block RAM, which is slower (Vivado: 250 MHz missed by 1.4 ns).
  // Combinational reads: "auto", as only LUT RAM or flops can do them
  localparam attr_text_t RAM_STYLE = PLUS_RD_REG ? (USE_BRAM ? "block" : "distributed") : "auto";
  localparam attr_text_t GW_STYLE  = (PLUS_RD_REG & USE_BRAM) ? "block_ram" : "distributed_ram";

  (* ram_style = RAM_STYLE, syn_ramstyle = GW_STYLE *)
  cpu_data_t rf[32];

  // rf[0] is x0 and never written. FPGA: it reads 0 because the RAM starts at
  // 0, its INIT value. ASIC: no power-up value, so a read mux forces it.
  initial begin
    if (!TARGET_IS_ASIC) begin
      for (int i = 0; i < 32; i++) begin
        rf[i] = '0;
      end
    end
  end

  // A read that gives 0: x0 on an ASIC, or one the core says is x0 (rs1_x0,
  // rs2_x0). Those come beside the address, not in it: with PLUS_RD_REG they
  // clear the read register, after the RAM, off the address path
  logic  rs1_zero, rs2_zero;
  assign rs1_zero = rs1_x0 | (TARGET_IS_ASIC & rs1_addr == '0);
  assign rs2_zero = rs2_x0 | (TARGET_IS_ASIC & rs2_addr == '0);

  // A plain always, not always_ff, by design (the RAM rule, as in eduSOC's
  // imem.sv): IEEE 1800-2017 9.2.2.4 forbids any other
  // process to write a variable that an always_ff writes, and the initial
  // block that sets rf to 0 (the RAM's INIT) is such a process. Plain always
  // is the legal form, and the one in the Vivado and Yosys RAM templates, so
  // both still infer a RAM. Standalone slang and VCS reject the always_ff
  // form; read_slang and most simulators let it pass, so do not "fix" this back.
  generate
    if (PLUS_RD_REG) begin : g_rd_reg
      // The core never writes and reads in one clock (rf_we in FETCH_INSTR,
      // rf_re in WAIT4REGS). Block RAM: the read waits out a write anyway, or
      // it would be read-first, which GateMate block RAM lacks: Yosys would
      // build it in fabric (72 DFF, 76 LUT). LUT RAM: no such gate, it costs
      // Gowin 26 LUTs. No reset on rs1, rs2: WAIT4REGS loads them before use
      always @(posedge clk) begin : _rf_ports
        if (rf_we == HI) begin
          rf[rd_addr] <= rf_wdat;  // one write port
        end
        if (rf_re == HI && (rf_we == LO || !USE_BRAM)) begin
          rs1 <= rs1_zero ? '0 : rf[rs1_addr];
          rs2 <= rs2_zero ? '0 : rf[rs2_addr];
        end
      end : _rf_ports
    end
    else begin : g_comb_read
      logic  NC_rf_re;
      assign NC_rf_re = rf_re;

      assign rs1      = rs1_zero ? '0 : rf[rs1_addr];
      assign rs2      = rs2_zero ? '0 : rf[rs2_addr];

      always @(posedge clk) begin : _rf_writeback
        if (rf_we == HI) begin
          rf[rd_addr] <= rf_wdat;  // one write port
        end
      end : _rf_writeback
    end
  endgenerate

endmodule : edubos5_rf

// -----------------------------------------------------------------------------
// Project:     openPCIE
// Description: NLnet-sponsored open-source implementation
// Version:     1.0
// Date:        May 5, 2024
// -----------------------------------------------------------------------------
