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
//   Wrapper for any CPU to make it Plug-and-Play compatible with the SOC
//   infrastructure. Here is instantiated the VProc virtual processor,
//   optionally along with Instruction Memory (IMEM).
//   See individual files for details...
//--------------------------------------------------------------------------
// Address mapping is:
//  0x0000_0000 - 0x0FFF_FFFF - IMEM/PROGRAM space: ADDR_RESET = 0x0000_0000
//  0x1000_0000 - 0x1FFF_FFFF - BUS /DATA space, see 'soc_fabric.sv' for details
//
//  That's the full HARVARD architecture. However, as the Linker does not
//  understand overlapping memory spaces, to fool it, we fictitiously specify
//  that DATA is starting from 0x1000_0000, leaving 256MB for CODE and 256MB
//  for DATA. The 0x0000_0000-0x0FFF_FFFF DATA space is still valid as an alias.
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
/* verilator lint_off UNOPTFLAT */
module soc_cpu
   import soc_pkg::imem_wr_t;
#(
   parameter [31:0]   ADDR_RESET     = 32'h 0000_0000,  // Unused
   parameter int      NUM_WORDS_IMEM = soc_pkg::IMEM_WORDS,  // Unused
   parameter string   IMEM_INIT_FILE = "",                 // Unused
   parameter bit      USE_HW_MUL      = 1'b1,              // Unused: the RTL CPU's options
   parameter bit      STORE_WAITS_RDY = 1'b1,              // Unused
   parameter bit      EN_COUNTERS     = 1'b0,              // Unused
   parameter bit      WAIT4REGS       = 1'b0,              // Unused (ISS: rv32_timing_config.h)
   parameter [3:0]    NODE           = 0                // CPU defaults to VProc node 0
)(
   soc_if.MST         bus,

// access point for reloading CPU program memory
   input logic        imem_cpu_rst_n,
   input  imem_wr_t    imem_wr  // the UART loader, CPU in reset
);

//----------------------------------------------------
// Internal signal definitions
//----------------------------------------------------

// Signals for VProc
logic                 vp_wack, vp_rack,vp_we, vp_rd;
logic [3:0]           vp_be;
logic [31:0]          vp_addr;
logic [31:0]          vp_wdat;
logic [31:0]          vp_rdat;
logic                 cpu_access;
logic                 vp_acc;
logic                 done;

logic                 imem_write;
logic                 imem_read;
logic [31:0]          imem_readdata;
logic                 imem_readdatavalid;

//--------------------------------------------------------
// Combinatorial logic
//
// Maps VProc's generic memory mapped interface to comply
// with the soc_if protocol.
//
// VProc samples the ack on a rising edge and updates WE/RD
// on the following one, so it still holds the finished
// access for one cycle after the ack. 'done' masks that
// cycle: no second bus/IMEM access, no second ack. An
// access takes 2 clocks, as on the RTL cores.
//--------------------------------------------------------

always_ff @(posedge bus.clk) done <= vp_wack | vp_rack;

// VProc access in progress
assign vp_acc         = (vp_we | vp_rd) & ~done;

// Flag if accessin the local IMEM
assign cpu_access     = vp_addr[31:28] == '0;

// Combine VProc's WE with BE to produce bus write enables
assign bus.we         = vp_be & {4{vp_we}};

// Bus access valid on read or write
assign bus.vld        = vp_acc & ~cpu_access;

// Bus output is a word address
assign bus.addr       = vp_addr[31:2];

// Export write data onto bus
assign bus.wdat       = vp_wdat;

// Write to IMEM
assign imem_write     = vp_we & ~done & cpu_access;

// Read from IMEM
assign imem_read      = vp_rd & ~done & cpu_access;

`ifndef VERILATOR

  // Write acknowledge VProc when writing and bus.rdy
assign vp_wack        = vp_we & ~done & (bus.rdy | cpu_access);

  // Read acknowledge VProc when reading and bus.rdy
assign vp_rack        = vp_rd & ~done & (bus.rdy | imem_readdatavalid);

  // Mux source of read data
assign vp_rdat        = cpu_access ? imem_readdata : bus.rdat;

`else

// For Verilator, ensure all input signals resolved before sampling
always @(negedge bus.clk)
begin

  // Write acknowledge VProc when writing and bus.rdy
  vp_wack             = vp_we & ~done & (bus.rdy | cpu_access);

  // Read acknowledge VProc when reading and bus.rdy
  vp_rack             = vp_rd & ~done & (bus.rdy | imem_readdatavalid);

  // Mux source of read data
  vp_rdat             = cpu_access ? imem_readdata : bus.rdat;

end
`endif

//-----------------------------------------------------
// VProc virtual processor
//-----------------------------------------------------

// CPU reset, as the RTL cores take it (soc_cpu.PICORV32/EDUBOS5): the bus
// reset, or imem_cpu_rst_n while the UART reprograms IMEM. It drives VProc
// interrupt bit 3; the ISS (models/rv32/usercode) waits for its release and
// restarts at the reset vector on a new reset. Native code ignores it.
logic                 cpu_rst;
assign cpu_rst        = ~(bus.arst_n & imem_cpu_rst_n);

   VProc #(
      .INT_WIDTH             (4),
      .DISABLE_DELTA         (1)
   )
   u_cpu (
      .Clk                   (bus.clk),                // i

      .Addr                  (vp_addr),                // o

      .DataOut               (vp_wdat),                // o
      .WE                    (vp_we),                  // o
      .WRAck                 (vp_wack),                // i

      // Compile VProc with VPROC_BYTE_ENABLE defined for BE port
      .BE                    (vp_be),                  // o

      .DataIn                (vp_rdat),                // i
      .RD                    (vp_rd),                  // o
      .RDAck                 (vp_rack),                // i

      .Interrupt             ({cpu_rst, 3'b000}),      // i: bit 3 reset, 2:0 unused

      .Update                (),                       // o (unused)
      .UpdateResponse        ('0),                     // i (unused)

      .Node                  (NODE)
   );

//-----------------------------------------------------
// Memory model port for the imem write bus.
//
//-----------------------------------------------------

   mem_model u_imem (
      .clk               (bus.clk),                // i
      .rst_n             (bus.arst_n),             // i

      // Port used for reading program from VProc
      // when not using memory model's direct C API
      .address           (vp_addr),                // i
      .byteenable        (4'hf),                   // i
      .write             (imem_write),             // i
      .writedata         (vp_wdat),                // i
      .read              (imem_read),              // i
      .readdata          (imem_readdata),          // o
      .readdatavalid     (imem_readdatavalid),     // o

       // Port used when loading program via UART
      .wr_port_valid     (imem_wr.we),                // i
      .wr_port_data      (imem_wr.data),              // i
      .wr_port_addr      ({imem_wr.addr, 2'b00}),    // i

       // Unused burst ports
      .rx_waitrequest    (),                       // o (unused)
      .rx_burstcount     ('0),                     // i (unused)
      .rx_address        ('0),                     // i (unused)
      .rx_read           ('0),                     // i (unused)
      .rx_readdata       (),                       // o (unused)
      .rx_readdatavalid  (),                       // o (unused)

      .tx_waitrequest    (),                       // o (unused)
      .tx_burstcount     ('0),                     // i (unused)
      .tx_address        ('0),                     // i (unused)
      .tx_write          ('0),                     // i (unused)
      .tx_writedata      ('0)                      // i (unused)
   );

endmodule: soc_cpu

/*
-----------------------------------------------------------------------------
Version History:
-----------------------------------------------------------------------------
 2024/10/30 SS: initial creation
 2026/10/21   : CPU reset on VProc interrupt bit 3
 2026/10/26   : 2-clock handshake: mask the cycle after the ack
*/
