// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// Wireguard-1GE FPGA * NLnet-sponsored open-source implementation
//--------------------------------------------------------------------------
// Description: the build choices of top (top.sv), in one place: the
//  hardware version, the feature switches, the CPU's build options and the
//  crypto core's profile. top.sv's parameters default from here (a bench
//  may still set them, -G). Shared infrastructure stays in soc_pkg (the
//  contract with the other repos), the DPE's own options in dpe_pkg.
//==========================================================================

package top_pkg;
  //--------------------------------------------------------------------------
  // 1. Hardware version: csr.hw_version (MAJOR, MIDDLE, MINOR). The firmware
  //    prints it at boot and with the `version` command
  //--------------------------------------------------------------------------
  localparam int REV_MAJOR               = 2;
  localparam int REV_MIDDLE              = 0;
  localparam int REV_MINOR               = 0;

  //--------------------------------------------------------------------------
  // 2. Feature switches: the safe setting is the default
  //--------------------------------------------------------------------------
  // Streaming decrypt (top STREAM_DECRYPT; csr.hw_cfg.stream_decrypt).
  // 0 (default): the crypto core holds a received packet's plaintext until
  //    its Poly1305 tag is checked; a packet whose tag does not check out
  //    never leaves the FPGA, in no part. WireGuard's reference behaviour.
  // 1: the plaintext leaves as it is decrypted, before the tag check; only
  //    the frame's last beat waits for the verdict. A bad tag ends the frame
  //    with tuser.bad, and the frame FIFO it goes to drops it whole: the
  //    Ethernet TX FIFO (store and forward) and the CPU's FIFO; a frame
  //    routed back into the tunnel (to another peer) leaves the encryptor
  //    marked too, so a forged packet never gets a valid tag. The replay
  //    window moves only on a good tag.
  //    A bad frame is sent whole, only marked on its last beat.
  //    Pros: lower decrypt latency (dpe_switch perf bench, one packet alone,
  //    first beat in to first beat out): 1420 B 190 -> 117 clocks, 100 B
  //    109 -> 57, 20 B 84 -> 82. Decrypt alone keeps its throughput (1420 B
  //    100.9 -> 100.1 clocks a packet, 20 B 10.1 -> 10.3).
  //    Cons:
  //    - mixed traffic gets slower: the decryptor holds its output from a
  //      frame's first beat until its tag is checked, so frames that pass
  //      it (the encrypt direction) wait longer. Encrypt and decrypt
  //      alternating: 20 B 9.1 -> 10.9 clocks a packet, 100 B 18.6 -> 26.5
  //      (over the 4 x 1GbE budget of about 19 clocks for 100 B frames),
  //      1420 B 100.6 unchanged;
  //    - plaintext of a forged or corrupted packet travels the FPGA's data
  //      path before the tag check (not only the core's FIFO). Every exit
  //      drops it today, but an exit that streams (a cut-through MAC FIFO,
  //      a new port, a debug tap) would send the whole unauthenticated
  //      plaintext, ended with GMII TX_ER (4.sim/rtl/gmii2gmii_test,
  //      TX_FRAME_FIFO=0): cut-through switches forward it, sniffers see
  //      it, the link partner's receive-error counters rise;
  //    - a forged packet still costs: the egress lookup's work and token
  //      buckets (TTL, echo), and a hairpin's encrypt counter;
  //    - it deviates from WireGuard's reference behaviour (decrypt, check,
  //      then forward), which reviewers and certifications assume;
  //    - the core netlist must match: the one built with build.py
  //      --decrypt-stream (soc/*.stream.v.gz), listed in top.filelist
  //      instead of the default one (checked as the core profile, below;
  //      a bench's -GSTREAM_DECRYPT only in simulation). A mismatch fails
  //      safe: a holding core with STREAM marks every packet bad, a
  //      streaming core without it drops every packet.
  localparam bit TOP_STREAM_DECRYPT      = 1'b0;

  // fCAPZ (fpgacapZero) on-chip debug: no switch. Nothing selects it
  // today: the ELA is not in the repository, nor in top.sv
  // (1.hw/README.md, On-Chip Debug); a switch comes with its instance.

  //--------------------------------------------------------------------------
  // 3. CPU build options (eduBOS5; soc_cpu.PICORV32.sv maps them too)
  //--------------------------------------------------------------------------
  // RV32M (mul, div, rem), each in a fixed count of clocks; one DSP48E1. The
  // firmware is built for it (-march=rv32im, 3.build/MakefileSW): 0 needs
  // the firmware built for rv32i (and X25519, BLAKE2s get much slower)
  localparam bit TOP_CPU_USE_HW_MUL      = 1'b1;
  // A store holds its request until ready: the UART's bus master can hold
  // the bus (#61). 0 is a one-cycle store, which loses a store then: keep 1
  localparam bit TOP_CPU_STORE_WAITS_RDY = 1'b1;
  // Zicntr (rdcycle, rdtime, rdinstret). The firmware reads csr.cycle
  // instead: 0 saves the counters' flops; 1 only for code that uses them
  localparam bit TOP_CPU_EN_COUNTERS     = 1'b0;
  // eduBOS5's pipeline (its EN_WAIT4REGS; PicoRV32 has its own: 1 is an error there).
  // 0: 2 stages, fetch and execute: the register file is read in the
  //    execute clock. About 2 clocks an instruction (4.sim's ISS timing
  //    table, measured on this SoC); closes timing at 80 MHz.
  // 1: 3 stages: the register file is read in a clock of its own (WAIT4REGS).
  //    Pros: shorter paths through the core, for a faster clock (with the
  //    eduBOS5 repository's multicycle constraints, edubos5.3STG-ONLY.mcp.tcl,
  //    not in this build); eduBOS5's RF_SYNC_READ (a register file in block
  //    RAM, for an FPGA without LUT RAM; not used here) needs it.
  //    Cons: a clock more for most instructions: the firmware runs slower
  //    (RTL simulation, CPU=rtl, the firmware's boot: 2.24 -> 3.60 ms),
  //    with no gain at the 80 MHz the SoC runs at.
  localparam bit TOP_CPU_WAIT4REGS       = 1'b0;

  //--------------------------------------------------------------------------
  // 5. Peripherals (top's UART_*, FLASH_*; the co-simulation sets them lower)
  //--------------------------------------------------------------------------
  // uart.sv's bus-master timeout: 2**21 ticks of 1 us, about 2 s. At most 21
  localparam int TOP_UART_TIMEOUT_LOG2   = 21;
  // uart.sv's RX FIFO: 2**6 = 64 bytes (sync_fifo_srl: 4 to 8, #102); the
  // firmware's console drains that many a call (csr.hw_cfg)
  localparam int TOP_UART_RX_AWIDTH      = 6;
  // flash_spi's SCK: 4 clocks per half period, 10 MHz at 80 MHz
  localparam int TOP_FLASH_HALF_CLKS     = 4;

  //--------------------------------------------------------------------------
  // 4. Crypto core profile: what 3.build/pypeline_build built the netlist in
  //    top.filelist with: build.py --shared --soc (ChaCha20 and the Poly1305
  //    MAC shared), and --decrypt-stream when TOP_STREAM_DECRYPT is set.
  //    Checked:
  //    - dpe_switch instantiates chacha20poly1305_encrypt_decrypt_shared with
  //      its clock port clk_80p0: a netlist of one direction or of another
  //      clock fails elaboration (a MAC per direction or one shared: the
  //      same top and ports);
  //    - top checks CORE_DATA_W, CORE_MHZ, CORE_TAG_QUEUE against the design;
  //    - run-lint's tags phase (check-core-profile.py) reads the netlist's
  //      module names, which carry its build arguments: verify and tag FIFO
  //      depths, wait_to_verify or stream_to_verify, the shared MAC or one
  //      per direction, against these, DPE_VERIFY_BEATS and
  //      TOP_STREAM_DECRYPT;
  //    - the decryptor checks the core's verdict pattern in simulation.
  //    The verify FIFO's depth is dpe_pkg's DPE_VERIFY_BEATS (the decryptor
  //    bounds DPE_OVERLAP by it), checked against the netlist too.
  //--------------------------------------------------------------------------
  localparam int CORE_DATA_W             = 128;   // build.py --soc: the DPE beat (DPE_DATA_W)
  localparam int CORE_MHZ                = 80;    // --soc: the system clock (soc_pkg PERIOD_PS)
  localparam int CORE_TAG_QUEUE          = 8;     // received tags queued (tag_fifo_depth)
  // One Poly1305 MAC for both directions (build.py --shared at 128 bits:
  // the netlist's poly1305_mac_shared), or one per direction (0: build.py
  // --share-chacha20, poly1305_mac_pipelined). The same ports either way.
  // 1 (default): one body pipeline, the directions take its clocks in turn.
  //    Pros: 64 DSP48E1 fewer; routed SoC (Vivado 2026.2) 165 -> 101 DSP,
  //    50,281 -> 49,309 LUT, 33,760 -> 32,819 FF; 80 MHz slack +0.300 ->
  //    +0.529 ns. A direction alone is as fast as with a MAC of its own.
  //    Cons: encrypt and decrypt at once share the MAC's operations (a
  //    clock per block, 11 per packet for Start and Finish): mixed traffic
  //    (dpe_switch perf bench) 20 B 7.9 -> 9.1 clocks a packet, 100 B
  //    15.8 -> 18.6 (4 x 1GbE budget about 19.2: little margin left),
  //    1420 B 98.2 -> 100.6.
  localparam bit CORE_SHARE_POLY1305     = 1'b1;
endpackage : top_pkg

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
