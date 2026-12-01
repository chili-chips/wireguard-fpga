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
//   SOC interconnect Fabric.
//
//   Standardized template, then customized to each particular SOC design.
//   This is the central module which all other SOC blocks, be they Masters
//   or Slaves, connect to. It is responsible for routing, address decoding
//   and muxing of data returned by the Slaves.
//--------------------------------------------------------------------------
// Address Decoding is as follows:
//  0x1000_0000 - 0x1FFF_FFFF - DMEM (soc_pkg DMEM_BYTES, 48 KiB: the stack top at
//                              DMEM_BASE + DMEM_BYTES, 0x1000_C000)
//  0x2000_0000 - 0x3FFF_FFFF - CSR
//
//  This shows total allocation. Actual resources take much less: DMEM decodes
//  its address up to the next power of two of its size. Past its end, below
//  that (0x1000_E000 - 0x1000_FFFF), reads and writes are
//  undefined (a write may be lost, or land anywhere in DMEM); only addresses
//  above it alias into DMEM
//==========================================================================

module soc_fabric
  import soc_pkg::*;
(
    // From Master(s):
    soc_if.SLV cpu,  //interface for the controlling CPU (this SOC has only 1 CPU)
    soc_if.SLV uart, //interface for the bus mastering via UART

    // To Peripheral(s):
    soc_if.MST dmem,  //interface to Data Memory of the CPU
    soc_if.MST csr    //interface to CSR register block
);

  //-----------------------------------------------------------
  // propagate/replicate common controls from Master to all Peripherals
  //-----------------------------------------------------------
  logic      cpu_ack;  // 1 as soon as CPU gets the bus
  logic      uart_busy;  // 1 when UART is already using the bus

  // The request that has the bus: the CPU's once cpu_ack, else the UART's
  soc_addr_t grant_addr;
  soc_we_t   grant_we;
  soc_data_t grant_wdat;
  logic      grant_vld;

  assign grant_addr = cpu_ack ? cpu.addr : uart.addr;
  assign grant_we   = cpu_ack ? cpu.we   : uart.we;
  assign grant_wdat = cpu_ack ? cpu.wdat : uart.wdat;

  //a request is valid from whoever has the bus: the UART once uart_busy, else
  //the CPU. A waiting CPU request must not reach a peripheral with the UART's
  //address (#61), nor a UART request before its grant: its rdy is gated by
  //uart_busy, so the UART would repeat it (a write twice)
  assign grant_vld  = uart.vld & uart_busy | cpu_ack;

  assign dmem.addr  = grant_addr;
  assign dmem.we    = grant_we;
  assign dmem.wdat  = grant_wdat;

  assign csr.addr   = grant_addr;
  assign csr.we     = grant_we;
  assign csr.wdat   = grant_wdat;

  //-----------------------------------------------------------
  // assign peripheral Point-to-Point controls per Memory Map
  //-----------------------------------------------------------
  // peripheral selects (soc_pkg memory map): they never overlap
  logic dmem_sel, csr_sel;

  assign dmem_sel  = is_dmem(grant_addr);
  assign csr_sel   = is_csr(grant_addr);

  //peripheral access is when peripheral is SELected and the request VLD
  assign dmem.vld  = grant_vld & dmem_sel;
  assign csr.vld   = grant_vld & csr_sel;

  //return RDY+RDAT to UART from the selected peripheral
  assign uart.rdy  = dmem_sel ? dmem.rdy & uart_busy : csr_sel ? csr.rdy & uart_busy : 1'b0;

  assign uart.rdat = dmem_sel ? dmem.rdat : csr_sel ? csr.rdat : '0;

  //return RDY+RDAT to CPU from the selected peripheral
  assign cpu.rdy   = dmem_sel ? dmem.rdy & ~uart_busy : csr_sel ? csr.rdy & ~uart_busy : 1'b0;

  assign cpu.rdat  = dmem_sel ? dmem.rdat : csr_sel ? csr.rdat : '0;

  //-----------------------------------------------------------
  // Arbitration between UART and CPU accesses to the bus.
  //
  // ACK must be combo because:
  //  -transaction is started w/o waiting for arbitration result
  //  -DMEM/CSR captures ADDR+WE on the cycle it sees VLD=1
  //  -and ACK is used for ADDR+WE selection
  //
  // CPU gets the bus if UART is not on it, or they both request it
  // at the same time. If UART is already using the bus, CPU has to
  // wait till UART is done. UART has to wait if CPU is already
  // using the bus, or wants it at the same time as CPU
  //-----------------------------------------------------------
  always_ff @(negedge cpu.arst_n or posedge cpu.clk) begin
    if (cpu.arst_n == 1'b0) begin
      uart_busy <= 1'b0;
    end
    else begin
      uart_busy <= uart_busy
      // once started, UART keeps the bus while it holds vld (SOP to EOP, or
      // its timeout); a read or write waits for its rdy (DMEM and the CSR take
      // a write at once), and vld drops only bytes later, so nothing
      // is in flight then. Not "no rdy yet | uart.vld": that
      // held the bus until a rdy after vld dropped, which only came while
      // the CSR answered the UART's half-built address every clock
      ? uart.vld

      // UART gets bus if CPU doesn't want it at that very moment
      : ({cpu.vld, uart.vld} == 2'b01);
    end
  end

  // CPU cannot interrupt an ongoing UART transaction
  assign cpu_ack = cpu.vld & ~uart_busy;
endmodule : soc_fabric

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
