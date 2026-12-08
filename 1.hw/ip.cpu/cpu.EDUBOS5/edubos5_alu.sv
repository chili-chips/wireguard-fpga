// SPDX-FileCopyrightText: 2022 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// eduBOS5 ALU: RV32I (ADD, SUB, COMPARISONS, SHIFTS)
// 1 cycle to output - outputs are flopped
//==========================================================================
module edubos5_alu
  import edubos5_pkg::*;
#(
    // 1: the shift is computed before its register, like add/sub (3-stage
    // pipeline: its inputs have 2 cycles). 0: after it, from registered inputs
    parameter bit SHIFT_PRE_REG = 1'b0
) (
    input  logic              clk,
    input  logic              arst_n,          // resets funct3_alu_reg (the result select)
    input  logic              ce,              // load enable for all ALU registers

    input  cpu_data_t         aluin_1,
    input  cpu_data_t         aluin_2,

    input  logic        [4:0] shamt,

    input  logic              aluimm_dec,
    input  logic              jalr_dec,        //uses alu_plus res
    input  logic              funct7_5,
    input  logic              funct7_5_instr,  // funct7_5 before its register, SHIFT_PRE_REG only
    input  funct3_alu_t       funct3,

    output cpu_data_t         alu_out,

    output logic              eq,
    output logic              ltu,
    output logic              lt
);
  //-----------------------------------------
  // Functions combo
  //-----------------------------------------
  logic [31:0] alu_xor, alu_or, alu_and;
  logic [31:0] shifter, shifter_in;

  always_comb begin : _alu_calc
    alu_xor = aluin_1 ^ aluin_2;
    alu_or  = aluin_1 | aluin_2;
    alu_and = aluin_1 & aluin_2;
  end : _alu_calc

  //------------------------------------------------------
  // flopping alu outputs, barrel roll inputs, and functs
  //------------------------------------------------------
  logic [31:0] alu_and_reg, alu_xor_reg, alu_or_reg;
  (* checkrtl_data *)
  logic aluin_1_31_reg, aluin_2_31_reg;

  funct3_alu_t funct3_alu_reg;

  always_ff @(posedge clk) begin : _alu_pipe
    if (ce) begin
      aluin_1_31_reg <= aluin_1[31];
      aluin_2_31_reg <= aluin_2[31];

      alu_and_reg    <= alu_and;
      alu_xor_reg    <= alu_xor;
      alu_or_reg     <= alu_or;
    end
  end : _alu_pipe

  always_ff @(negedge arst_n or posedge clk) begin : _alu_funct3
    if (arst_n == LO) begin
      funct3_alu_reg <= funct3_alu_t'(0);
    end
    else if (ce) begin
      funct3_alu_reg <= funct3;
    end
  end : _alu_funct3

  //----------------------------------------------------------------------
  // Addition / subtraction, registered: alu_minus_reg[32] is the borrow
  //----------------------------------------------------------------------
  logic [31:0] alu_plus_reg;
  (* checkrtl_data *)
  logic [32:0] alu_minus_reg;

  always_ff @(posedge clk) begin : _alu_add_sub
    if (ce) begin
      alu_plus_reg  <= aluin_1 + aluin_2;
      alu_minus_reg <= {1'b0, aluin_1} + {1'b1, ~aluin_2} + 33'd1;
    end
  end : _alu_add_sub

  //---------------------------------------------------------------
  // Barrel roll: SLL flips its input and its output, so one right shifter
  // serves all three shifts
  //---------------------------------------------------------------
  assign shifter_in = (funct3 == SLL) ? flip32(aluin_1) : aluin_1;

  if (SHIFT_PRE_REG) begin : g_shift_pre
    // registered result: the shift is no longer on the write-back path
    logic  NC_funct7_5;  // the registered copy: not used here
    assign NC_funct7_5 = funct7_5;

    always_ff @(posedge clk) begin : _alu_shift
      if (ce) begin
        shifter <= cpu_data_t'($signed({funct7_5_instr & aluin_1[31], shifter_in}) >>> shamt);
      end
    end : _alu_shift
  end : g_shift_pre
  else begin : g_shift_post
    logic [31:0] shifter_in_reg;
    logic [ 4:0] shamt_reg;
    logic        NC_funct7_5_instr;  // the shift reads the registered copy
    assign       NC_funct7_5_instr = funct7_5_instr;

    always_ff @(posedge clk) begin : _alu_shift_in
      if (ce) begin
        shifter_in_reg <= shifter_in;
        shamt_reg      <= shamt;
      end
    end : _alu_shift_in

    assign shifter = cpu_data_t'($signed(
        {funct7_5 & aluin_1_31_reg, shifter_in_reg}
    ) >>> shamt_reg);
  end : g_shift_post

  //---------------------------------------------------------------
  // Extracting comparisons outputs from calculations
  //---------------------------------------------------------------
  always_comb begin : _alu_outputs
    eq  = (alu_minus_reg[31:0] == '0);
    ltu = alu_minus_reg[32];
    lt  = (aluin_1_31_reg ^ aluin_2_31_reg) ? aluin_1_31_reg : alu_minus_reg[32];
  end : _alu_outputs

  //---------------
  // ALU output mux
  //---------------
  always_comb begin : _alu_output_mux
    alu_out = alu_plus_reg;
    unique case (funct3_alu_reg)
      ADD_SUB: begin
        if (aluimm_dec | (funct7_5 == 1'b0) | jalr_dec) begin
          alu_out = alu_plus_reg;
        end
        else begin
          alu_out = alu_minus_reg[31:0];
        end
      end
      //comparisons: Signed Less Than; Unsigned Less Than
      SLT:  alu_out = {31'b0, lt};
      SLTU: alu_out = {31'b0, ltu};

      //shifts: Logical Left; Logical Right/Arithmetic
      SLL:     alu_out = flip32(shifter);
      SRL_SRA: alu_out = shifter;

      //logic operations
      XOR:     alu_out = alu_xor_reg;
      OR:      alu_out = alu_or_reg;
      AND:     alu_out = alu_and_reg;
      default: ;
    endcase
  end : _alu_output_mux
endmodule : edubos5_alu

// -----------------------------------------------------------------------------
// Project:     openPCIE
// Description: NLnet-sponsored open-source implementation
// Version:     1.0
// Date:        May 7, 2024
// -----------------------------------------------------------------------------
