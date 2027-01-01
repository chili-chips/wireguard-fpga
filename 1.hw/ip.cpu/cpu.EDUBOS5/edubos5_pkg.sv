// SPDX-FileCopyrightText: 2022 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// Description:
//  Common declarations used within eduBos5 processor design
//==========================================================================

package edubos5_pkg;

  //bare essentials
  typedef enum logic {
    LO = 1'b0,
    HI = 1'b1
  } bin_t;

  typedef logic [31:0] cpu_data_t;

  typedef logic [31:2] cpu_pc_t;  // program counter for up to 4GByte code space in 4-byte words

  typedef logic [31:0] cpu_addr_t;  // data address for up to 4GByte, 2 LSBs select the byte

  //instruction opcode with corresponding decode
  typedef enum logic [6:0] {
    ALUREG = 7'b0110011,  //-\ ALU Data
    ALUIMM = 7'b0010011,  //-/ instructions

    BRNCH = 7'b1100011,  //-\ Code flow
    JALR  = 7'b1100111,  // | instructions
    JAL   = 7'b1101111,  // |
    AUIPC = 7'b0010111,  //-/

    LUI   = 7'b0110111,  //-\ Load/Store
    LOAD  = 7'b0000011,  // | instructions
    STORE = 7'b0100011,  //-/

    FENCE = 7'b0001111,  //- memory ordering, nop for now

    CUSTOM0 = 7'b0001011,  //- custom-0: the CFU (PLUS_CFU), else a halt

    SYSTEM = 7'b1110011  //- special
  } opcode_t;

  typedef struct packed {
    logic CFU;     //[14] PLUS_CFU: a custom-0 instruction, for the CFU
    logic MRET;    //[13] PLUS_RTOS: back from a trap, to mepc
    logic TRAP;    //[12] PLUS_RTOS: ecall, or an interrupt taken in place of the instruction
    logic CNT;     //[11] a CSR read: a counter (PLUS_COUNTERS) or machine CSR (PLUS_IRQ); no halt
    logic ALUREG;  //[10]
    logic ALUIMM;  //[9]

    logic BRNCH;  //[8]
    logic JALR;   //[7]
    logic JAL;    //[6]
    logic AUIPC;  //[5]

    logic LUI;    //[4]
    logic LOAD;   //[3]
    logic STORE;  //[2]

    logic FENCE;  //[1]

    logic SYSTEM;  //[0]
  } instr_decode_t;

  //funct3 types for ALUIMM, ALUREG instructions
  typedef enum logic [2:0] {
    ADD_SUB = 3'b000,
    SLL     = 3'b001,
    SLT     = 3'b010,
    SLTU    = 3'b011,
    XOR     = 3'b100,
    SRL_SRA = 3'b101,
    OR      = 3'b110,
    AND     = 3'b111
  } funct3_alu_t;

  //funct3 types for BRANCH instructions
  typedef enum logic [2:0] {
    BEQ  = 3'b000,
    BNE  = 3'b001,
    BLT  = 3'b100,
    BGE  = 3'b101,
    BLTU = 3'b110,
    BGEU = 3'b111
  } funct3_brnch_t;

  //funct3 types for LOAD instructions
  typedef enum logic [2:0] {
    LB  = 3'b000,
    LH  = 3'b001,
    LW  = 3'b010,
    LBU = 3'b100,
    LHU = 3'b101
  } funct3_load_t;

  //funct3 types for STORE instructions
  typedef enum logic [2:0] {
    SB = 3'b000,
    SH = 3'b001,
    SW = 3'b010
  } funct3_store_t;

  //Write-enable, byte select
  typedef enum logic [3:0] {
    NOWR      = 4'b0000,
    BYTE1     = 4'b0001,
    BYTE2     = 4'b0010,
    BYTE3     = 4'b0100,
    BYTE4     = 4'b1000,
    HALFWORD1 = 4'b0011,
    HALFWORD2 = 4'b1100,
    WORD      = 4'b1111
  } we_bs_t;

  //funct7 types
  typedef enum logic [6:0] {
    SEL_FIRST  = 7'b000_0000,  //default, or selects first (ADD_SUB ADD would be selected)
    SEL_SECOND = 7'b010_0000,
    SEL_MULDIV = 7'b000_0001   //RV32M, ALUREG only (PLUS_HW_MUL)
  } funct7_t;  //only ALUREG and ALUIMM instr

  //shared func3 fields differentiated in grp_imm_t
  // 6 instruction type groups (part that's selected by opcode)
  typedef struct packed {
    funct7_t     func7;  // [31:25]
    logic [4:0]  rs2;    // [24:20]
    logic [4:0]  rs1;    // [19:15]
    funct3_alu_t func3;  // [14:12]
    logic [4:0]  rd;     // [11:7]
  } grp_reg2reg_t;

  typedef struct packed {
    logic [11:0]  imm11_0;  // [31:20]
    logic [4:0]   rs1;      // [19:15]
    funct3_load_t func3;    // [14:12]
    logic [4:0]   rd;       // [11:7]
  } grp_imm_t;  // for LOAD instruction

  typedef struct packed {
    logic [11:0] imm11_0;  // [31:20] shifts: funct7 and shamt
    logic [4:0]  rs1;      // [19:15]
    funct3_alu_t func3;    // [14:12]
    logic [4:0]  rd;       // [11:7]
  } grp_alu_imm_t;  // for ALUIMM instructions, and JALR (funct3 0: the ALU adds)

  typedef struct packed {
    logic [31:12] imm31_12;  // [31:12]
    logic [4:0]   rd;        // [11:7]
  } grp_uimm_t;  // for LUI instruction

  typedef struct packed {
    logic [11:5]   imm11_5;  // [31:25]
    logic [4:0]    rs2;      // [24:20]
    logic [4:0]    rs1;      // [19:15]
    funct3_store_t func3;    // [14:12]
    logic [4:0]    imm4_0;   // [11:7]
  } grp_store_t;  // for STORE instruction

  typedef struct packed {
    logic          imm12;    // [31]
    logic [10:5]   imm10_5;  // [30:25]
    logic [4:0]    rs2;      // [24:20]
    logic [4:0]    rs1;      // [19:15]
    funct3_brnch_t func3;    // [14:12]
    logic [4:1]    imm4_1;   // [11:8]
    logic          imm11;    // [7]
  } grp_brnch_t;  // for BRANCH instruction

  typedef struct packed {
    logic         imm20;     // [31]
    logic [10:1]  imm10_1;   // [30:21]
    logic         imm11;     // [20]
    logic [19:12] imm19_12;  // [19:12]
    logic [4:0]   rd;        // [11:7]
  } grp_jump_t;  // for JUMP instruction

  //funct3 of a SYSTEM instruction (Zicsr): the CSR operation, and its source
  typedef enum logic [1:0] {
    CSR_PRIV = 2'b00,  // not a CSR access: ecall, ebreak, mret, wfi
    CSR_RW   = 2'b01,  // csrrw:  CSR = src
    CSR_RS   = 2'b10,  // csrrs:  CSR = CSR | src (a set)
    CSR_RC   = 2'b11   // csrrc:  CSR = CSR & ~src (a clear)
  } csr_op_t;

  typedef struct packed {
    logic    uimm;  //[14] 1: src is the 5-bit rs1 field itself (csrr*i)
    csr_op_t op;    //[13:12]
  } funct3_csr_t;

  //the CSRs PLUS_RTOS keeps; any other reads as 0 (mhartid: hart 0). misa:
  //only with PLUS_RVC, else 0 too
  typedef enum logic [11:0] {
    CSR_MSTATUS = 12'h300,
    CSR_MISA    = 12'h301,
    CSR_MIE     = 12'h304,
    CSR_MTVEC   = 12'h305,
    CSR_MEPC    = 12'h341,
    CSR_MCAUSE  = 12'h342,
    CSR_MIP     = 12'h344
  } csr_addr_t;

  //the privileged instructions: SYSTEM, funct3 CSR_PRIV, told apart by [31:20]
  typedef enum logic [11:0] {
    ECALL  = 12'h000,
    EBREAK = 12'h001,
    WFI    = 12'h105,
    MRET   = 12'h302
  } funct12_priv_t;

  typedef struct packed {
    logic [11:0] csr;    // [31:20] a csr_addr_t, or a funct12_priv_t
    logic [4:0]  rs1;    // [19:15] or the uimm of csrr*i
    funct3_csr_t func3;  // [14:12]
    logic [4:0]  rd;     // [11:7]
  } grp_csr_t;  // for SYSTEM instructions

  //union declaration for variable parts of instruction, [31:7]
  typedef union packed {
    grp_reg2reg_t reg2reg;  //[31:7]-InstrGroup#1
    grp_imm_t     imm;      //[31:7]-InstrGroup#2
    grp_uimm_t    uimm;     //[31:7]-InstrGroup#3
    grp_store_t   store;    //[31:7]-InstrGroup#4
    grp_brnch_t   brnch;    //[31:7]-InstrGroup#5
    grp_jump_t    jump;     //[31:7]-InstrGroup#6
    grp_csr_t     csr;      //[31:7]-InstrGroup#7
    grp_alu_imm_t alu_imm;  //[31:7]-InstrGroup#8
  } grp_t;

  //complete instruction contains invariable opcode
  //  and opcode-dependent, variable parts
  typedef struct packed {
    grp_t    grp;     //[31:7]
    opcode_t opcode;  //[6:0]
  } instr_t;

  //------------------------------------------------------------------
  // PLUS_CFU: a Custom Function Unit, outside the core, runs custom-0
  //------------------------------------------------------------------
  // The core sends an R-type custom-0 instruction's operands and functs,
  // then waits in EXECUTE for the answer, which goes to rd. The core
  // decodes the opcode only; the unit decodes the functs
  typedef struct packed {
    logic       vld;     //[74]    held, with the rest, until rsp.rdy
    logic [6:0] funct7;  //[73:67]
    logic [2:0] funct3;  //[66:64]
    cpu_data_t  rs1;     //[63:32]
    cpu_data_t  rs2;     //[31:0]
  } cfu_req_t;

  typedef struct packed {
    logic      rdy;  //[32]   one clock: done; dat is rd's new value
    cpu_data_t dat;  //[31:0]
  } cfu_rsp_t;

  //------------------------------------------------------------------
  // PLUS_RTOS: machine-mode traps and interrupts, what FreeRTOS needs
  //------------------------------------------------------------------
  // The project default; edubos5 takes it as its PLUS_IRQ parameter,
  // which a bench or a SoC may override
  localparam bit PLUS_RTOS = 1'b0;

  //mstatus: only MIE and MPIE are kept, the rest reads as constants
  typedef struct packed {
    logic [18:0] wpri_31_13;  //[31:13] 0
    logic [1:0]  mpp;         //[12:11] machine mode, always: M_MODE
    logic [2:0]  wpri_10_8;   //[10:8]  0
    logic        mpie;        //[7]     MIE before the trap
    logic [2:0]  wpri_6_4;    //[6:4]   0
    logic        mie;         //[3]     interrupts on
    logic [2:0]  wpri_2_0;    //[2:0]   0
  } mstatus_t;

  localparam logic [1:0] M_MODE = 2'b11;

  //mie (enabled) and mip (pending) share one layout: a bit per interrupt
  typedef struct packed {
    logic [19:0] zero_31_12;  //[31:12]
    logic        mei;         //[11] the external interrupt
    logic [2:0]  zero_10_8;   //[10:8]
    logic        mti;         //[7]  the timer interrupt
    logic [6:0]  zero_6_0;    //[6:0]
  } irq_bits_t;

  //mcause: an interrupt, or an exception (ecall), and which
  typedef enum logic [3:0] {
    M_TIMER = 4'd7,  // interrupt: the timer, mtime >= mtimecmp
    M_EXT   = 4'd11  // interrupt: the external one
  } irq_code_t;

  typedef enum logic [3:0] {
    ECALL_M = 4'd11  // exception: an ecall from machine mode
  } exc_code_t;

  typedef struct packed {
    logic        intr;  //[31]    1: an interrupt (irq_code_t), 0: an exception (exc_code_t)
    logic [26:0] zero;  //[30:4]
    logic [3:0]  code;  //[3:0]
  } mcause_t;

  //a CSR value, as each CSR sees it: csr_wdat.mstatus.mie, csr_wdat.irq.mti
  typedef union packed {
    cpu_data_t word;
    mstatus_t  mstatus;
    irq_bits_t irq;      // mie, mip
    mcause_t   mcause;
  } csr_t;


  //------------------------------------------------------------------
  // PLUS_RVC: the compressed instructions (RV32C), each as its 32-bit twin
  //------------------------------------------------------------------
  // A 16-bit instruction, as the C chapter of the ISA draws it: a quadrant
  // in bits [1:0], then one of 9 formats in [15:2]

  //the quadrant: bits [1:0]; 3 is not one, but a 32-bit instruction
  typedef enum logic [1:0] {
    C0      = 2'd0,  // stack and register-based loads, stores
    C1      = 2'd1,  // constants, ALU, jumps, branches
    C2      = 2'd2,  // shifts, stack loads, stores, moves, jumps by register
    NOT_RVC = 2'd3   // the low half of a 32-bit instruction
  } rvc_quadrant_t;

  //funct3 of quadrant 0; the others are F, D or reserved
  typedef enum logic [2:0] {
    C_ADDI4SPN = 3'd0,
    C_LW       = 3'd2,
    C_SW       = 3'd6
  } rvc_q0_t;

  //funct3 of quadrant 1
  typedef enum logic [2:0] {
    C_ADDI     = 3'd0,  // also C.NOP
    C_JAL      = 3'd1,
    C_LI       = 3'd2,
    C_LUI      = 3'd3,  // C.ADDI16SP when rd is sp
    C_MISC_ALU = 3'd4,  // C.SRLI, C.SRAI, C.ANDI, and the CA ones
    C_J        = 3'd5,
    C_BEQZ     = 3'd6,
    C_BNEZ     = 3'd7
  } rvc_q1_t;

  //funct3 of quadrant 2; the others are F, D or reserved
  typedef enum logic [2:0] {
    C_SLLI      = 3'd0,
    C_LWSP      = 3'd2,
    C_JR_MV_ADD = 3'd4,  // C.JR, C.MV, C.EBREAK, C.JALR, C.ADD
    C_SWSP      = 3'd6
  } rvc_q2_t;

  //funct3, [15:13], as each quadrant reads it
  typedef union packed {
    rvc_q0_t    q0;
    rvc_q1_t    q1;
    rvc_q2_t    q2;
    logic [2:0] bits;  // bit by bit: where one bit tells the groups apart
  } rvc_funct3_t;

  //C_MISC_ALU: the operation, [11:10]
  typedef enum logic [1:0] {
    C_SRLI  = 2'd0,
    C_SRAI  = 2'd1,
    C_ANDI  = 2'd2,
    C_ARITH = 2'd3   // a CA one: register to register
  } rvc_alu_t;

  //C_ARITH: the operation, [6:5]
  typedef enum logic [1:0] {
    C_SUB = 2'd0,
    C_XOR = 2'd1,
    C_OR  = 2'd2,
    C_AND = 2'd3
  } rvc_arith_t;

  //a 3-bit register field: x8-x15, the registers compilers use most
  typedef logic [2:0] creg_t;

  function automatic logic [4:0] xreg(creg_t r);
    return {2'b01, r};
  endfunction

  //the registers RV32C names: x0, ra (the link register), sp
  localparam logic [4:0] X0 = 5'd0;

  localparam logic [4:0] RA = 5'd1;

  localparam logic [4:0] SP = 5'd2;

  // The 9 formats, [15:2]
  typedef struct packed {
    rvc_funct3_t func3;   // [15:13]
    logic        add;     // [12]    1: C.ADD, C.JALR, C.EBREAK; 0: C.MV, C.JR
    logic [4:0]  rd_rs1;  // [11:7]
    logic [4:0]  rs2;     // [6:2]
  } rvc_cr_t;  // register

  typedef struct packed {
    rvc_funct3_t func3;   // [15:13]
    logic        imm5;    // [12]
    logic [4:0]  rd_rs1;  // [11:7]
    logic [4:0]  imm4_0;  // [6:2]
  } rvc_ci_t;  // immediate

  typedef struct packed {
    rvc_funct3_t func3;   // [15:13]
    logic [5:2]  off5_2;  // [12:9]
    logic [7:6]  off7_6;  // [8:7]
    logic [4:0]  rs2;     // [6:2]
  } rvc_css_t;  // stack-relative store

  typedef struct packed {
    rvc_funct3_t func3;   // [15:13]
    logic [5:4]  imm5_4;  // [12:11]
    logic [9:6]  imm9_6;  // [10:7]
    logic        imm2;    // [6]
    logic        imm3;    // [5]
    creg_t       rd;      // [4:2]
  } rvc_ciw_t;  // wide immediate

  typedef struct packed {
    rvc_funct3_t func3;   // [15:13]
    logic [5:3]  off5_3;  // [12:10]
    creg_t       rs1;     // [9:7]
    logic        off2;    // [6]
    logic        off6;    // [5]
    creg_t       rd;      // [4:2]
  } rvc_cl_t;  // load

  typedef struct packed {
    rvc_funct3_t func3;   // [15:13]
    logic [5:3]  off5_3;  // [12:10]
    creg_t       rs1;     // [9:7]
    logic        off2;    // [6]
    logic        off6;    // [5]
    creg_t       rs2;     // [4:2]
  } rvc_cs_t;  // store

  typedef struct packed {
    rvc_funct3_t func3;   // [15:13]
    logic        w;       // [12]    RV64 only (C.SUBW, C.ADDW): reserved
    rvc_alu_t    alu;     // [11:10] C_ARITH
    creg_t       rd_rs1;  // [9:7]
    rvc_arith_t  op;      // [6:5]
    creg_t       rs2;     // [4:2]
  } rvc_ca_t;  // arithmetic

  typedef struct packed {
    rvc_funct3_t func3;   // [15:13]
    logic        imm5;    // [12]    a branch: offset[8]
    rvc_alu_t    alu;     // [11:10] a branch: offset[4:3]
    creg_t       rd_rs1;  // [9:7]
    logic [4:0]  imm4_0;  // [6:2]   a branch: offset[7:6|2:1|5]
  } rvc_cb_t;  // branch, and C.SRLI, C.SRAI, C.ANDI

  typedef struct packed {
    rvc_funct3_t func3;   // [15:13]
    logic        off11;   // [12]
    logic        off4;    // [11]
    logic [9:8]  off9_8;  // [10:9]
    logic        off10;   // [8]
    logic        off6;    // [7]
    logic        off7;    // [6]
    logic [3:1]  off3_1;  // [5:3]
    logic        off5;    // [2]
  } rvc_cj_t;  // jump

  typedef union packed {
    rvc_cr_t  cr;   // [15:2] C.JR, C.MV, C.EBREAK, C.JALR, C.ADD
    rvc_ci_t  ci;   // [15:2] C.ADDI, C.LI, C.LUI, C.ADDI16SP, C.SLLI, C.LWSP
    rvc_css_t css;  // [15:2] C.SWSP
    rvc_ciw_t ciw;  // [15:2] C.ADDI4SPN
    rvc_cl_t  cl;   // [15:2] C.LW
    rvc_cs_t  cs;   // [15:2] C.SW
    rvc_ca_t  ca;   // [15:2] C.SUB, C.XOR, C.OR, C.AND
    rvc_cb_t  cb;   // [15:2] C.BEQZ, C.BNEZ, C.SRLI, C.SRAI, C.ANDI
    rvc_cj_t  cj;   // [15:2] C.JAL, C.J
  } rvc_grp_t;

  typedef struct packed {
    rvc_grp_t      grp;       //[15:2]
    rvc_quadrant_t quadrant;  //[1:0]
  } rvc_t;

  // The immediates, each as its 32-bit twin takes it, named after the
  // instruction. Each takes its whole format, as the ISA draws it, and
  // reads only the immediate's fields
  function automatic logic [11:0] addi_imm(rvc_ci_t ci);  // C.ADDI, C.LI
    return {{7{ci.imm5}}, ci.imm4_0};
  endfunction

  function automatic logic [11:0] andi_imm(rvc_cb_t cb);
    return {{7{cb.imm5}}, cb.imm4_0};
  endfunction

  function automatic logic [31:12] lui_imm(rvc_ci_t ci);
    return {{15{ci.imm5}}, ci.imm4_0};
  endfunction

  // nzimm[9] in [12]; nzimm[4|6|8:7|5] in [6:2]
  function automatic logic [11:0] addi16sp_imm(rvc_ci_t ci);
    return {{3{ci.imm5}}, ci.imm4_0[2:1], ci.imm4_0[3], ci.imm4_0[0], ci.imm4_0[4], 4'd0};
  endfunction

  function automatic logic [11:0] addi4spn_imm(rvc_ciw_t ciw);
    return {2'd0, ciw.imm9_6, ciw.imm5_4, ciw.imm3, ciw.imm2, 2'b00};
  endfunction

  function automatic logic [11:0] lw_off(rvc_cl_t cl);
    return {5'd0, cl.off6, cl.off5_3, cl.off2, 2'b00};
  endfunction

  function automatic logic [11:0] sw_off(rvc_cs_t cs);
    return {5'd0, cs.off6, cs.off5_3, cs.off2, 2'b00};
  endfunction

  // uimm[5] in [12]; uimm[4:2|7:6] in [6:2]
  function automatic logic [11:0] lwsp_off(rvc_ci_t ci);
    return {4'd0, ci.imm4_0[1:0], ci.imm5, ci.imm4_0[4:2], 2'b00};
  endfunction

  function automatic logic [11:0] swsp_off(rvc_css_t css);
    return {4'd0, css.off7_6, css.off5_2, 2'b00};
  endfunction

  function automatic logic [20:1] jal_off(rvc_cj_t cj);  // C.JAL, C.J
    return {{10{cj.off11}}, cj.off10, cj.off9_8, cj.off7, cj.off6, cj.off5, cj.off4, cj.off3_1};
  endfunction

  // offset[8|4:3] in [12:10]; offset[7:6|2:1|5] in [6:2]
  function automatic logic [12:1] beqz_off(rvc_cb_t cb);  // C.BEQZ, C.BNEZ
    return {{5{cb.imm5}}, cb.imm4_0[4:3], cb.imm4_0[0], cb.alu, cb.imm4_0[2:1]};
  endfunction

  // C_ARITH: the ALU operation it stands for
  function automatic funct3_alu_t arith_funct3(rvc_arith_t op);
    funct3_alu_t f;
    unique case (op)
      C_SUB:   f = ADD_SUB;
      C_XOR:   f = XOR;
      C_OR:    f = OR;
      default: f = AND;  // C_AND
    endcase
    return f;
  endfunction

  // A 16-bit instruction to the 32-bit one it stands for. A reserved or
  // illegal one, or one for F or RV64, gives 0: an unknown opcode, which
  // halts the core. So does a 32-bit one (NOT_RVC): the core takes it whole
  function automatic instr_t rvc_expand(rvc_t c);
    logic   [11:0] s_off;  // a store's offset
    logic   [12:1] b_off;  // a branch's
    logic   [20:1] j_off;  // a jump's
    instr_t        x;

    s_off = '0;
    b_off = '0;
    j_off = '0;
    x     = '0;  // reserved, illegal

    unique case (c.quadrant)
      C0: begin
        unique case (c.grp.ciw.func3.q0)
          C_ADDI4SPN:
          if (addi4spn_imm(c.grp.ciw) != '0) begin
            x.grp.alu_imm = '{
                imm11_0: addi4spn_imm(c.grp.ciw),
                rs1: SP,
                func3: ADD_SUB,
                rd: xreg(c.grp.ciw.rd)
            };
            x.opcode = ALUIMM;
          end
          C_LW: begin
            x.grp.imm = '{
                imm11_0: lw_off(c.grp.cl),
                rs1: xreg(c.grp.cl.rs1),
                func3: LW,
                rd: xreg(c.grp.cl.rd)
            };
            x.opcode = LOAD;
          end
          C_SW: begin
            s_off = sw_off(c.grp.cs);
            x.grp.store = '{
                imm11_5: s_off[11:5],
                rs2: xreg(c.grp.cs.rs2),
                rs1: xreg(c.grp.cs.rs1),
                func3: SW,
                imm4_0: s_off[4:0]
            };
            x.opcode = STORE;
          end
          default: ;  // F, D, reserved
        endcase
      end

      C1: begin
        unique case (c.grp.ci.func3.q1)
          C_ADDI: begin  // C.NOP too
            x.grp.alu_imm = '{
                imm11_0: addi_imm(c.grp.ci),
                rs1: c.grp.ci.rd_rs1,
                func3: ADD_SUB,
                rd: c.grp.ci.rd_rs1
            };
            x.opcode = ALUIMM;
          end
          C_LI: begin
            x.grp.alu_imm = '{
                imm11_0: addi_imm(c.grp.ci),
                rs1: X0,
                func3: ADD_SUB,
                rd: c.grp.ci.rd_rs1
            };
            x.opcode = ALUIMM;
          end
          C_LUI: begin
            if (c.grp.ci.rd_rs1 == SP) begin
              if (addi16sp_imm(c.grp.ci) != '0) begin  // C.ADDI16SP
                x.grp.alu_imm = '{
                    imm11_0: addi16sp_imm(c.grp.ci),
                    rs1: SP,
                    func3: ADD_SUB,
                    rd: SP
                };
                x.opcode = ALUIMM;
              end
            end
            else if (lui_imm(c.grp.ci) != '0) begin
              x.grp.uimm = '{imm31_12: lui_imm(c.grp.ci), rd: c.grp.ci.rd_rs1};
              x.opcode   = LUI;
            end
          end
          C_MISC_ALU: begin
            unique case (c.grp.cb.alu)
              C_SRLI, C_SRAI:
              if (!c.grp.cb.imm5) begin  // shamt[5]: RV64 only
                x.grp.alu_imm = '{
                    imm11_0: {(c.grp.cb.alu == C_SRAI) ? SEL_SECOND : SEL_FIRST, c.grp.cb.imm4_0},
                    rs1: xreg(c.grp.cb.rd_rs1),
                    func3: SRL_SRA,
                    rd: xreg(c.grp.cb.rd_rs1)
                };
                x.opcode = ALUIMM;
              end
              C_ANDI: begin
                x.grp.alu_imm = '{
                    imm11_0: andi_imm(c.grp.cb),
                    rs1: xreg(c.grp.cb.rd_rs1),
                    func3: AND,
                    rd: xreg(c.grp.cb.rd_rs1)
                };
                x.opcode = ALUIMM;
              end
              default:  // C_ARITH
              if (!c.grp.ca.w) begin
                x.grp.reg2reg = '{
                    func7: (c.grp.ca.op == C_SUB) ? SEL_SECOND : SEL_FIRST,
                    rs2: xreg(c.grp.ca.rs2),
                    rs1: xreg(c.grp.ca.rd_rs1),
                    func3: arith_funct3(c.grp.ca.op),
                    rd: xreg(c.grp.ca.rd_rs1)
                };
                x.opcode = ALUREG;
              end
            endcase
          end
          C_BEQZ, C_BNEZ: begin
            b_off = beqz_off(c.grp.cb);
            x.grp.brnch = '{
                imm12: b_off[12],
                imm10_5: b_off[10:5],
                rs2: X0,
                rs1: xreg(c.grp.cb.rd_rs1),
                func3: (c.grp.cb.func3.q1 == C_BEQZ) ? BEQ : BNE,
                imm4_1: b_off[4:1],
                imm11: b_off[11]
            };
            x.opcode = BRNCH;
          end
          default: begin  // C_JAL, C_J
            j_off = jal_off(c.grp.cj);
            x.grp.jump = '{
                imm20: j_off[20],
                imm10_1: j_off[10:1],
                imm11: j_off[11],
                imm19_12: j_off[19:12],
                rd: (c.grp.cj.func3.q1 == C_JAL) ? RA : X0
            };
            x.opcode = JAL;
          end
        endcase
      end

      C2: begin
        unique case (c.grp.ci.func3.q2)
          C_SLLI:
          if (!c.grp.ci.imm5) begin  // shamt[5]: RV64 only
            x.grp.alu_imm = '{
                imm11_0: {SEL_FIRST, c.grp.ci.imm4_0},
                rs1: c.grp.ci.rd_rs1,
                func3: SLL,
                rd: c.grp.ci.rd_rs1
            };
            x.opcode = ALUIMM;
          end
          C_LWSP:
          if (c.grp.ci.rd_rs1 != X0) begin
            x.grp.imm = '{imm11_0: lwsp_off(c.grp.ci), rs1: SP, func3: LW, rd: c.grp.ci.rd_rs1};
            x.opcode  = LOAD;
          end
          C_JR_MV_ADD: begin
            if (c.grp.cr.rs2 != X0) begin  // C.MV, C.ADD: rd = (rd or x0) + rs2
              x.grp.reg2reg = '{
                  func7: SEL_FIRST,
                  rs2: c.grp.cr.rs2,
                  rs1: c.grp.cr.add ? c.grp.cr.rd_rs1 : X0,
                  func3: ADD_SUB,
                  rd: c.grp.cr.rd_rs1
              };
              x.opcode = ALUREG;
            end
            else if (c.grp.cr.rd_rs1 != X0) begin  // C.JR, C.JALR
              x.grp.alu_imm = '{
                  imm11_0: '0,
                  rs1: c.grp.cr.rd_rs1,
                  func3: ADD_SUB,
                  rd: c.grp.cr.add ? RA : X0
              };
              x.opcode = JALR;
            end
            else if (c.grp.cr.add) begin  // C.EBREAK
              x.grp.csr = '{csr: EBREAK, rs1: X0, func3: '{uimm: LO, op: CSR_PRIV}, rd: X0};
              x.opcode  = SYSTEM;
            end
          end
          C_SWSP: begin
            s_off = swsp_off(c.grp.css);
            x.grp.store = '{
                imm11_5: s_off[11:5],
                rs2: c.grp.css.rs2,
                rs1: SP,
                func3: SW,
                imm4_0: s_off[4:0]
            };
            x.opcode = STORE;
          end
          default: ;  // F, D, reserved
        endcase
      end

      default: ;  // NOT_RVC
    endcase
    return x;
  endfunction

  // The register numbers a 16-bit instruction reads, as its 32-bit twin
  // does, taken from its own fields: so the register file reads beside the
  // expander, not after it. One that reads no register gets any number.
  // x0 is not among them: rvc_rs1_x0 and rvc_rs2_x0 say when a source is
  // x0, and the register file clears that read. So the read address
  // waits only on which field it takes

  //where rs1 comes from
  typedef enum logic [1:0] {
    RS_FULL  = 2'd0,  // the 5-bit field, [11:7]
    RS_PRIME = 2'd1,  // the 3-bit field, [9:7]: x8-x15
    RS_SP    = 2'd2   // sp
  } rvc_rs_src_t;

  // One funct3 bit per quadrant tells the sources apart. An encoding that
  // reads x0 or no register (C.LI, C.JAL, C.J) or is reserved takes the side
  // its bit gives it
  function automatic rvc_rs_src_t rvc_rs1_src(rvc_t c);
    rvc_rs_src_t s;
    unique case (c.quadrant)
      // 1: C.LW, C.SW; 0: C.ADDI4SPN
      C0:      s = c.grp.ciw.func3.bits[1] ? RS_PRIME : RS_SP;
      // 1: C_MISC_ALU, the branches; 0: C.ADDI, C.LUI (C.ADDI16SP: rd is sp)
      C1:      s = c.grp.ci.func3.bits[2] ? RS_PRIME : RS_FULL;
      // 1: C.LWSP, C.SWSP; 0: C.SLLI, C_JR_MV_ADD. NOT_RVC: not used
      default: s = c.grp.ci.func3.bits[1] ? RS_SP : RS_FULL;
    endcase
    return s;
  endfunction

  function automatic logic [4:0] rvc_rs1(rvc_t c);
    rvc_rs_src_t       s;
    logic        [4:0] r;
    s = rvc_rs1_src(c);
    unique case (s)
      RS_PRIME: r = xreg(c.grp.cl.rs1);
      RS_SP:    r = SP;
      default:  r = c.grp.ci.rd_rs1;  // RS_FULL
    endcase
    return r;
  endfunction

  // C2 (C.MV, C.ADD, C.SWSP): the 5-bit field; C0, C1 (C.SW, the CA ones):
  // the 3-bit one. NOT_RVC: not used
  function automatic logic [4:0] rvc_rs2(rvc_t c);
    return (c.quadrant == C2) ? c.grp.cr.rs2 : xreg(c.grp.cs.rs2);
  endfunction

  // rs1 is x0: C.LI, C.MV (x0 + rs2)
  function automatic logic rvc_rs1_x0(rvc_t c);
    logic z;
    unique case (c.quadrant)
      C1:      z = (c.grp.ci.func3.q1 == C_LI);
      C2:      z = (c.grp.cr.func3.q2 == C_JR_MV_ADD) & ~c.grp.cr.add & (c.grp.cr.rs2 != X0);
      default: z = 1'b0;
    endcase
    return z;
  endfunction

  // rs2 is x0: C.BEQZ, C.BNEZ, compared with it
  function automatic logic rvc_rs2_x0(rvc_t c);
    return (c.quadrant == C1) & (c.grp.cb.func3.q1 inside {C_BEQZ, C_BNEZ});
  endfunction

  // The decode of the opcode a 16-bit instruction expands to, from its group
  // alone: beside the expander, not after it. A reserved one gets its
  // group's; it expands to 0, and the core halts on that (rvc_ill)
  function automatic instr_decode_t rvc_decode(rvc_t c);
    instr_decode_t d;
    d = '0;
    unique case (c.quadrant)
      C0: begin
        unique case (c.grp.ciw.func3.q0)
          C_ADDI4SPN: d.ALUIMM = HI;
          C_LW:       d.LOAD = HI;
          C_SW:       d.STORE = HI;
          default:    d.SYSTEM = HI;  // F, D, reserved
        endcase
      end
      C1: begin
        unique case (c.grp.ci.func3.q1)
          C_ADDI, C_LI:   d.ALUIMM = HI;
          C_LUI:
          if (c.grp.ci.rd_rs1 == SP) begin
            d.ALUIMM = HI;  // C.ADDI16SP
          end
          else begin
            d.LUI = HI;
          end
          C_MISC_ALU:
          if (c.grp.cb.alu == C_ARITH) begin
            d.ALUREG = HI;
          end
          else begin
            d.ALUIMM = HI;
          end
          C_BEQZ, C_BNEZ: d.BRNCH = HI;
          default:        d.JAL = HI;  // C_JAL, C_J
        endcase
      end
      C2: begin
        unique case (c.grp.ci.func3.q2)
          C_SLLI:  d.ALUIMM = HI;
          C_LWSP:  d.LOAD = HI;
          C_JR_MV_ADD:
          if (c.grp.cr.rs2 != X0) begin
            d.ALUREG = HI;  // C.MV, C.ADD
          end
          else if (c.grp.cr.add && (c.grp.cr.rd_rs1 == X0)) begin
            d.SYSTEM = HI;  // C.EBREAK
          end
          else begin
            d.JALR = HI;  // C.JR, C.JALR
          end
          C_SWSP:  d.STORE = HI;
          default: d.SYSTEM = HI;  // F, D, reserved
        endcase
      end
      default: d.SYSTEM = HI;  // NOT_RVC: not used
    endcase
    return d;
  endfunction

  //necessary for the ALU shifts
  function automatic logic [31:0] flip32(input logic [31:0] x);
    logic [31:0] y;
    for (int i = 0; i < 32; i++) begin
      y[i] = x[31-i];
    end
    return y;
  endfunction

endpackage : edubos5_pkg

// -----------------------------------------------------------------------------
// Project:     openPCIE
// Description: NLnet-sponsored open-source implementation
// Version:     1.0
// Date:        Aug 30, 2022
// -----------------------------------------------------------------------------
