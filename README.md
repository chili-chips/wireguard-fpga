<!--
SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba

SPDX-License-Identifier: BSD-3-Clause
-->

[![NLnet:Funded](https://badgen.net/badge/NLnet/Funded/08C)](https://nlnet.nl/)
[![Stars](https://badgen.net/github/stars/chili-chips/wireguard-fpga?label=Stars)](https://github.com/chili-chips/wireguard-fpga/stargazers)
[![GitLab:Mirror](https://badgen.net/badge/GitLab/Mirror/08C)](https://gitlab.com/chili-chips/wireguard-fpga)
[![License:BSD-3](https://badgen.net/badge/License/BSD-3/blue)](LICENSES)
[![PipelineC:YES](https://badgen.net/badge/PipelineC/YES/green)](3.build/pipelinec_build)
[![PypelineHDL+Sim:YES](https://badgen.net/badge/PypelineHDL%2BSim/YES/green)](3.build/pypeline_build)
[![PeakRDL:YES](https://badgen.net/badge/PeakRDL/YES/green)](3.build/csr_build)
[![eduBOS5:YES](https://badgen.net/badge/eduBOS5/YES/green)](https://github.com/chili-chips/eduBOS5)
[![VProc:YES](https://badgen.net/badge/VProc/YES/green)](4.sim/README.md)
[![udpIpPg:YES](https://badgen.net/badge/udpIpPg/YES/green)](https://github.com/wyvernSemi/udpIpPg)
[![PCAP:YES](https://badgen.net/badge/PCAP/YES/green)](4.sim/rtl/pcap_reader_writer)
[![Wireshark:YES](https://badgen.net/badge/Wireshark/YES/green)](https://www.wireshark.org)
[![WaveCrux:YES](https://badgen.net/badge/WaveCrux/YES/green)](https://wavecrux.app)
[![fCAPZ:Yes](https://badgen.net/badge/fCAPZ/Yes/green)](1.hw/README.md#on-chip-debug-fpgacapzero)
[![JanusHDL:YES](https://badgen.net/badge/JanusHDL/YES/green)](https://que.no/janushdl/)
[![Lint](https://badgen.net/github/checks/chili-chips/wireguard-fpga/main/run-lint?label=Lint)](https://github.com/chili-chips/wireguard-fpga/actions/workflows/lint.yml)
[![Verible](https://badgen.net/github/checks/chili-chips/wireguard-fpga/main/verible?label=Verible)](https://github.com/chili-chips/wireguard-fpga/actions/workflows/verible.yml)
[![Firmware](https://badgen.net/github/checks/chili-chips/wireguard-fpga/main/firmware?label=Firmware)](https://github.com/chili-chips/wireguard-fpga/actions/workflows/firmware.yml)
[![REUSE](https://badgen.net/github/checks/chili-chips/wireguard-fpga/main/reuse?label=REUSE)](https://github.com/chili-chips/wireguard-fpga/actions/workflows/reuse.yml)
[![openXC7:Pass (DUMMY switch)](https://badgen.net/badge/openXC7/Pass/green)](3.build/README.md#hw-compilation---openxc7 "Pass with the DUMMY switch on openXC7 main (seed sweep 2026-11-23 on v1.0.0); the real switch does not route yet (#68)")

# Wireguard FPGA
Virtual Private Networks (VPNs) are the central and indispensable component of Internet security. They comprise a set of technologies that connect geographically dispersed, heterogeneous networks through encrypted tunnels, creating the impression of a homogenous private network on the public shared physical medium. 
<div align="center">
  <img width="56%" alt="WireGuard FPGA" src="0.doc/artwork/wireguardfpga.banner.png">
</div>

With traditional solutions (such as OpenVPN / IPSec) starting to run out of steam, Wireguard is increasingly coming to the forefront as a modern, secure data tunneling and encryption method, one that's also easier to manage than the incumbents. Both software and hardware implementations of Wireguard already exist. However, the software performance is far below the speed of wire. The existing hardware approaches are both prohibitively expensive and based on proprietary, closed-source IP blocks and tools.<br> 

This project aims to bridge these gaps with an `open-source, FPGA-based` implementation of Wireguard. It puts to work multiple open-source technologies:

   ⭐ **PipelineC** HLS-like, with its **Pypeline** Python HDL + Sim
 
   ⭐ **PeakRDL** CSR
 
   ⭐ **RISC-V** CPU
 
   ⭐ **VProc** CoSim
 
   ⭐ **OpenXC7** PNR

   ⭐ **Yosys** `read_slang` SystemVerilog frontend (**SV2V** as an option)
   
and taps into ⭐ **Verilog-Ethernet** open-source IP library in order to compose a coherent hardware-software SOC for secure networking.


## A Glimpse into History 
We have contributed to the **Blackwire** project, which is a 100Gbps hardware implementation of Wireguard switch based on AMD/Xilinx-proprietary AlveoU50 PC-accelerator card (SmartNIC form-factor), and implementable only with proprietary Vivado toolchain. 

While working on the _Blackwire_, we have touched multiple sections, and focused on the novel algorithm for [_Balanced Binary Tree Search_](0.doc/Wireguard/Scalable-Balanced-Pipelined-IPv6-Lookup.pdf) of IP tables. However, the _Blackwire_ hardware platform is expensive and priced out of reach of most educational institutions. Its gateware is written in SpinalHDL, a nice and powerful but a niche HDL, which has not taken roots in the industry. While _Blackwire_ is now released to open-source, that decision came from their financial hardship -- It was originaly meant for sale. Moreover, the company behind it is subject to disputes and obligations that bring into question the legality of ownership over the codebase they "donated" to the open source community. 

## Back to the Future
To make the hardware Wireguard truly accessible in the genuine spirit of open-source movement, this project implements it:
-	for an [inexpensive hardware platform](https://www.en.alinx.com/Product/FPGA-Development-Boards/Artix-7/AX7201.html) with four 1000Base-T ports
-	in a self-sufficient way, i.e. w/o requiring PC host
-	using a commodity Artix7 FPGA
-	which is supported by open-source tools  
-	and with all gateware written in the ubiquitous Verilog / System Verilog

<div align="center">
  <img width="50%" src="0.doc/Alinx/AX7201.png">
  <img width="50%" src="0.doc/Alinx/ALINX7201x2.jpg">
</div>

# Project Outline

## Scope
The Phase1 (This!) is primarily **Proof of Concept**, i.e. not full-featured, and definitely not a deployable product. It is envisioned as a mere on-ramp, a springboard for future build-up and optimizations.

The Phase2 continuation project is therefore also in the plans, to maximize efficiency and overall usability, such as by increasing the number of channels, facilitating management with GUI apps, or something else as identified by the community feedback.

## Recognized Challenges 
1) HW/SW partitioning, interface, interactions and workload distribution
    - While, contrary to _Blackwire_, we don’t rely on an external PC connected via PCIE, we will still have an on-chip RISC-V CPU with intricate hardware interface and significant Embedded Software component that controls the backbone of wire-speed datapath

2) HW/SW co-development, integration and debugging
    - Standard simulation is impractical for the project of this size and complexity. We therefore intend to put to test and good use the very promising new [VProc ISS](https://www.linkedin.com/posts/simon-southwell-7684482_riscv-iss-embeddedsoftware-activity-7217116220754411520-08xZ?utm_source=share&utm_medium=member_desktop) [Ref6]
    - It’s also impractical and expensive to provide full test systems with real traffic generators and checkers to all developers. We therefore plan to rent some space for a central lab that will host two test systems, then provide remote access to all developers

3)	Real-life, at-speed testing
4)	Extent of open-source tools support for SystemVerilog and all needed FPGA primitives and IP functions
5)	QOR of the (still maturing) open-source tools
    - _Blackwire_ used commercial, AMD/Xilinx-proprietary Vivado toolchain, as well as high-end Alveo U50 FPGA silicon. Even then, they ran into multiple timing closure, utilization and routing congestion challenges.
6) Financial resources
    - Given that this is a complex, multi-disciplinary dev effort, the available funding may not be sufficient to bring it to completion. _Blackwire_, despite a larger allocated budget, ended up with funding crisis and abrupt cessation of dev activities.


# Design Blueprint
## HW/SW Partitioning
Since the WireGuard node essentially functions as an IP router with WireGuard protocol support, we have decided to design the system according to a two-layer architecture: a control plane responsible for managing IP routing processes and executing the WireGuard protocol (managing remote peers, sessions, and keys), and a data plane that will perform IP routing and cryptography processes at wire speed. The control plane will be implemented as software running on a soft CPU, while the data plane will be fully implemented in RTL on an FPGA.

<div align="center">
  <img width="80%" src="0.doc/Wireguard/wireguard-fpga-muxed-Architecture-HW-SW-Partitioning.png">
</div>
 
In the HW/SW partitioning diagram, we can observe two types of network traffic: control traffic, which originates from the control plane and goes toward the external network (and vice versa), and data traffic, which arrives from the external network and, after processing in the data plane, returns to the external network. Specifically, control traffic represents WireGuard protocol handshake messages, while data traffic consists of end-user traffic, either encrypted or in plaintext, depending on the perspective.

## Hardware Architecture and Theory of Operation

<div align="center">
  <img width="90%" src="0.doc/Wireguard/wireguard-fpga-Architecture-HW.png">
</div>

The hardware architecture essentially follows the HW/SW partitioning and consists of two domains: a soft CPU for the control plane and RTL for the data plane.

The soft CPU is [eduBOS5](1.hw/ip.cpu/cpu.EDUBOS5/README.md) (default; its store fix passes the [`UART_BUS_STRESS`](4.sim/README.md#uart-bus-master-test-uart_bus_stress) simulation, hardware check pending) or PicoRV32, picked in [`1.hw/top.filelist`](1.hw/top.filelist). It runs from on-chip memory: 96 KiB IMEM and 48 KiB DMEM, set in [`soc_pkg.sv`](1.hw/ip.infra/soc_pkg.sv) ([Memory](2.sw/README.md#memory)). This memory serves only the control plane and does not store packets. The connection between the control and data planes is established through a CSR-based HAL.

The data plane consists of several IP cores, including data plane engine (DPE) and supporting components, which are listed and explained in the direction of network traffic propagation. The default build's DPE is multiplexer -> WireGuard switch ([`dpe_switch.sv`](1.hw/ip.dpe/dpe_switch.sv): disassembler, decryptor, IP lookup, encryptor, one shared ChaCha20-Poly1305 core) -> demultiplexer. The alternative is `dpe_switch.DUMMY.sv`, a fixed crossbar ([`1.hw/top.filelist`](1.hw/top.filelist)). The switch is linted and simulated as a whole ([`4.sim/rtl/dpe_switch`](4.sim/rtl/dpe_switch)); it does not route on openXC7 yet ([#68](https://github.com/chili-chips/wireguard-fpga/issues/68)).
- _PHY Controller_ - initial configuration of Realtek PHYs and monitoring link activity (link up/down events)
- _1G MAC_ - execution of the 1G Ethernet protocol (framing, flow control, FCS, etc.)
- _Rx FIFOs_ - clock domain crossing, bus width conversion, and store & forward packet handling
- _Per-Packet Round Robin Multiplexer_ - servicing Rx FIFOs on a per-packet basis using a round-robin algorithm
- _Header Parser_ (in the disassembler) - extraction of WireGuard-related information from packet headers (IP addresses, UDP ports, WireGuard message type, peer ID, etc.)
- _Wireguard/UDP Packet Disassembler_ - finding the WireGuard data packets and their peer for decryption of tunneled traffic; handshakes go to the CPU, packets of an unknown receiver index are dropped
- _ChaCha20-Poly1305 Decryptor_ - decapsulation, decryption and authentication of tunneled traffic
- _IP Lookup Engine_ - routing/forwarding table lookup, mapping packets to the appropriate WireGuard peer, and making packet accept/reject decisions (a decrypted packet's source must belong to its peer); a routed packet gets its next hop's MAC from the [neighbor table](1.hw/README.md#neighbor-table-from-a-route-to-a-mac); IPv4 to the device's own addresses goes to the CPU
- _ChaCha20-Poly1305 Encryptor_ - encryption and authentication of traffic to be tunneled
- _Wireguard/UDP Packet Assembler_ (in the encryptor) - encapsulation of the encrypted packet into a WireGuard data packet for tunneling to the remote peer
- _Per-Packet Demultiplexer_ - forwarding packets to Tx FIFOs based on packet type and destination
- _Tx FIFOs_ - clock domain crossing, bus width conversion, and store & forward packet handling

_ChaCha20-Poly1305 Encryptor/Decryptor_ are using [RFC 8439's](https://datatracker.ietf.org/doc/html/rfc8439) AEAD (Authenticated Encryption with Associated Data) construction based on [ChaCha20](http://cr.yp.to/chacha.html) for symmetric encryption and [Poly1305](http://cr.yp.to/mac.html) for authentication.

The details of hardware architecture can be found in the [README.md](./1.hw/README.md) in the `1.hw/` directory.

## Software Architecture and Theory of Operation

<div align="center">
  <img width="60%" src="0.doc/Wireguard/wireguard-fpga-muxed-Architecture-SW.png">
</div>

The conceptual class diagram provides an overview of the components in the software part of the system without delving into implementation details. The focus is on the WireGuard Agent, which implements the protocol's handshake procedures, along with the following supplementary components:
- [Curve25519](http://cr.yp.to/ecdh.html) - an ECDH algorithm implementation for establishing a shared secret using a public-private key pair between two remote parties connected via an insecure channel, such as the Internet
- ChaCha20-Poly1305 - an AEAD algorithm implementation that encrypts and authenticates the static key and the TAI64N timestamp in the handshake (the timestamp prevents replay)
- XChaCha20-Poly1305 - the XAEAD that encrypts and authenticates the cookie in cookie reply messages, against DoS (see [Cookies](2.sw/README.md#cookies))
- [BLAKE2s](https://www.blake2.net) - an implementation of the BLAKE2s hash function for MAC authentication and keyed hashing, per [RFC7693](https://datatracker.ietf.org/doc/html/rfc7693)
- [RNG](2.sw/README.md#random-number-generator-lib) - a ChaCha20 DRBG, seeded from the ring-oscillator TRNG ([`1.hw/ip.infra/trng`](1.hw/ip.infra/trng/README.md)); it supplies the ephemeral keys, receiver indices and secrets
- Timer - cycle-counter timer; the session timers (rekey, retry, keepalive, key expiry) are in `wg_session.c` ([Timers](2.sw/README.md#timers))
- [HKDF](https://eprint.iacr.org/2010/264) - an implementation of the algorithm for expanding the ECDH result
- [Noise handshake](2.sw/README.md#noise-handshake) - WireGuard's Noise_IKpsk2 initiation and response, and the transport keys; tested against Linux WireGuard
- [RTC](2.sw/README.md#timestamps-across-a-reboot) - a real-time clock for the TAI64N timestamp, kept increasing across a reboot by a mark in flash
- [Peer lookup](2.sw/README.md#peer-lookup) - finds a peer by its decrypted static public key (a search of the 63 peers)
- Routing DB Updater - a subsystem for maintaining the cryptokey routing table content and deploying it to the data plane via the HAL/CSR interface
- [Ports and ARP](2.sw/README.md#ports-arp-and-the-neighbor-table) - each port an interface (its own address, subnet, MAC); answers ARP for each, and fills the data plane's neighbor table: the next hops' MACs
- ICMP - implementing basic ICMP protocol functions (echo request/reply, TTL exceeded, etc.)
- CLI - a USB/UART-based command-line interface for configuring the WireGuard node (setting the local IP address, remote peer IP addresses, network addresses, keys, etc.)
- HAL/CSR Driver - a CSR-based abstraction for data plane components with an interface for reading/writing the corresponding registers

The details of software architecture can be found in the [README.md](./2.sw/README.md) in the `2.sw/` directory.

### Keys do not linger in memory

**The problem.** Crypto code leaves secrets in RAM after it returns: the X25519 private key and its ladder state, the BLAKE2s and HMAC key blocks, the Poly1305 one-time key, the expected tag of a rejected packet. They stay in local buffers and on the stack until something overwrites them, and the UART debug mode (an R&D tool) can read all of the data memory. A key could be read back long after its use.

**How it is addressed**, in two layers:

1. **Wipe where the secret is made.** Each crypto function clears its secrets before it returns: the ChaCha20 state and keystream, the Poly1305 key and the expected tag, the X25519 scalar and ladder state, the BLAKE2s context and work words, the HMAC and KDF buffers. The stores cannot be optimized away (`volatile`, or `memset` in a freestanding build).
2. **Scrub the stack.** After start-up, each packet, each command and each poll of the session timers, `stack_scrub()` (`2.sw/app/main.cpp`) zeroes the stack below the stack pointer, where nothing is live (eduBOS5 takes no interrupts). It catches what layer 1 leaves, such as the X25519 multiply scratch, which is too hot to wipe on each of its ~2600 calls.

### Multiply time does not depend on the key

**The problem** (fixed: X25519 timing, hardware multiply). RV32I has no multiply instruction, so the firmware multiplied in libgcc's `__mulsi3`, a loop whose time depends on the operand values. In X25519 and Poly1305 those values come from the keys. So the response time varied with the key: an attacker who measures it over many handshakes or packets could reverse-engineer the key (a timing side-channel attack).

**How it is addressed.** eduBOS5 now multiplies in hardware (RV32M, `PLUS_HW_MUL=1`) in a fixed number of cycles, and the firmware is built for `rv32im`. On the RTL core, `poly1305_mac` on a 64-byte message takes 5222 cycles for every key tried; built for `rv32i`, it took 36790 to 73334 cycles, depending on the key. Details: [Multiply timing](./2.sw/README.md#multiply-timing).

## HW/SW Working Together as a Coherent System
To illustrate the operation of the system as a whole, we have prepared a step-by-step analysis of packets processing based on the capture of real WireGuard traffic. The experimental topology consists of four nodes:
- 10.10.0.2 - the end-user host at site A
- 10.9.0.1 - WireGuard peer A
- 10.9.0.2 - WireGuard peer B
- 10.10.0.1 - the end-user host at site B

<div align="center">
  <img width="70%" src="0.doc/Wireguard/wireguard-fpga-muxed-Example-Topology.png">
</div>

The detailed analysis can be found in the [README.md](./1.hw/README.md#hwsw-working-together-as-a-coherent-system) in the `1.hw/` directory.

## Pypeline Intro

The ChaCha20-Poly1305 AEAD core is also written in [Pypeline](https://github.com/JulianKemmerer/PipelineC#what-is-pypelinec), the Python front-end of PipelineC: hardware design and cycle-exact simulation in plain Python, RFC 8439-conformant and verified on silicon.

<div align="center">
  <img width="80%" src="3.build/pypeline_build/0.doc/wireguard-pypeline-sim-light.png"
   alt="Pypeline native sim: Python HDL, cycle-exact sim engine, silicon-verified">
</div>

Details: [3.build/pypeline_build](3.build/pypeline_build/README.md).

## Simulation Test Bench

The [Wireguard FPGA test bench](4.sim/README.md) aims to have a flexible approach to simulation which allows a common test environment to be used whilst selecting between alternative CPU components, one of which uses the [_VProc_ virtual processor](https://github.com/wyvernSemi/vproc) co-simulation element. This allows simulations to be fully HDL, with a RISC-V processor RTL implementation (eduBOS5 or PicoRV32), or to co-simulate software using the virtual processor, with a significant speed up in simulation times. The test bench has the following features:

* A [_VProc_](https://github.com/wyvernSemi/vproc) virtual processor based [`soc_cpu.VPROC`](4.sim/models/README.md#soc_cpuvproc) component
  * [Selectable](4.sim/README.md#selecting-the-soc_cpu-component) between this or an RTL softcore
  * Can run natively compiled test code
  * Can run the application compiled natively with the [auto-generated co-sim HAL](3.build/README.md#csr-hal-compilation)
  * Can run RISC-V compiled code using the [rv32 RISC-V ISS model](4.sim/models/rv32/README.md)
* Uses a C [sparse memory model](https://github.com/wyvernSemi/mem_model)
  * An [HDL component](4.sim/models/cosim/README.md) instantiated in logic gives logic access to this memory
  * An API is provided to _VProc_ running code for direct access
* The [_udpIpPg VIP_](https://github.com/wyvernSemi/udpIpPg) is used to drive the logic's four ethernet ports in a four port [`bfm_ethernet`](4.sim/models/README.md#the-bfm_ethernet-ethernet-driver-module) block.
  * An [MDIO slave interface](4.sim/models/README.md#the-bfm_phy_mdio-mdio-slave-driver-module) is also provided that maps *mem_model* memory areas to the registers with instantiated *mem_model* components

The figure below shows an overview block diagram of the test bench HDL.

<div align="center">
   <img width="60%" alt="Test bench block diagram" src="https://github.com/user-attachments/assets/98cb3a19-11c7-4470-a4e1-41c503429e14">
</div>

More details on the architecture and usage of the Wireguard test bench can be found in the [README.md](4.sim/README.md) in the `4.sim` directory.

**Protocol decoding with [WaveCrux](https://wavecrux.app).** The co-sim waveform with WaveCrux's Ethernet (GMII) decoder on two ports ([`4.sim/wave.GMII.wavecrux`](4.sim/wave.GMII.wavecrux); receive light blue, transmit orange; taken before the fix below). A UDP frame from the _udpIpPg_ model arrives on port 3 and leaves port 4 about 1.3 µs later. The decoder marks the incoming frame red: it has only 6 preamble bytes, where IEEE 802.3 needs 7. The bug is in the test model, not in our design ([#50](https://github.com/chili-chips/wireguard-fpga/issues/50)). Our MAC accepts the frame and sends it on with a full preamble (blue, right).

<div align="center">
   <img src="0.doc/sim/wavecrux-gmii-short-preamble.png" width=700>
</div>

**Crypto checked in the waveform.** The [`dpe_switch`](4.sim/rtl/dpe_switch) system bench with WaveCrux's ChaCha20-Poly1305 and AXI-Stream decoders on both sides of the shared core ([`wave.encrypt.wavecrux`](4.sim/rtl/dpe_switch/wave.encrypt.wavecrux), [`wave.decrypt.wavecrux`](4.sim/rtl/dpe_switch/wave.decrypt.wavecrux); regenerate with [`wavecrux_sessions.py`](4.sim/rtl/dpe_switch/wavecrux_sessions.py) after an RTL change). The decoder reads key, nonce and AAD at each packet's first beat, computes what RFC 8439 gives, and checks it against the core; the AXI-Stream decoder checks the VALID/READY rules. Encryptor, its first three packets: peer 1's key, its counter crossing 2³² (`…FFFFFFFE`, `…FFFFFFFF`, `0x1_00000000`), every output packet as expected.

<div align="center">
   <img src="0.doc/sim/wavecrux-chacha20-encrypt.png" width=800>
</div>

Decryptor: two peers' keys, tags OK; the listing shows each packet's length, nonce and, further right, its plaintext.

<div align="center">
   <img src="0.doc/sim/wavecrux-chacha20-decrypt.png" width=800>
</div>

One of the bench's packets carries a corrupted tag on purpose ([`sys_check.py`](4.sim/rtl/dpe_switch/sys_check.py)). The decoder marks it red (tag mismatch), the decryptor leaves `m_verified` low, and the DPE drops the packet: 5 of 6 packets verify, as they should.

<div align="center">
   <img src="0.doc/sim/wavecrux-chacha20-tag-mismatch.png" width=800>
</div>

## HAL

The control and status register (CSR) RTL and the firmware's register header are [auto-generated](3.build/README.md#csr-hal-compilation) from one SystemRDL file, [`3.build/csr_build/csr.rdl`](3.build/csr_build/csr.rdl), with [`peakrdl`](https://peakrdl-cheader.readthedocs.io/en/latest/). The firmware reaches every register through four macros in `csr_regs.h`: `CSR_REG32`, `CSR_GET`, `CSR_SET`, `CSR_RMW`. They are loads and stores on the RISC-V core, and *VProc* bus cycles when the same firmware is compiled for the host in co-simulation ([4.sim](4.sim/README.md#hal)). One header and one source for both, with no generator beyond `peakrdl`.

### CSR access, step by step

| | HAL | One register access | Writing a field | `.text` | `.bss` |
|---|---|---|---|---|---|
| until 2026-10 | `new csr_vp_t()`: a tree of C++ objects on the heap, one per register | loads 2-3 pointers, then the access | read-modify-write of the whole register | 28,308 B | 37,424 B |
| 2026-10 | `csr_hw.h` (generated): each class laid out like its registers | one load or store | a byte or half-word store when the field fills whole bytes | 23,308 B | 3,112 B |
| now | `csr_regs.h` macros on the `peakrdl` header | one load or store | the same; a read-modify-write stores only the field's bytes | 24,452 B | 3,108 B |

The last step drops the generated C++ class trees (`csr_hw.h`, `csr_cosim.h` and their generator) for one header that serves both the hardware and the co-simulation, as on [openPCIE](https://github.com/chili-chips/openPCIE/blob/main/5.sim/README.md#hal). It costs 1.1 kB of code.

## Build process
The details of the build process can be found in the [README.md](3.build/README.md) in the `3.build/` directory.

## Lab Test and Validation Setup
The figure shows the test topology: hosts A and B, each on its own LAN subnet, connected in a VPN by two WireGuard-FPGA routers. The nodes' eth1 ports, cabled together, stand in for the public network and carry the WireGuard tunnel. A Wireshark analyzer on that cable shows that the traffic is encrypted. Detailed instructions for configuring the WireGuard-FPGA nodes are provided in [README.md](5.test/README.md) in the `5.test/` directory.

<div align="center">
  <img width="70%" src="0.doc/Wireguard/wireguard-fpga-Test-Topology.png">
</div>

## Performance Analysis

The Data Plane Engine against 4 x 1GbE, measured in simulation (`dpe_switch` perf bench, `4.sim/rtl`, the real switch, lookup, crypto wrappers and core at 80 MHz, byte-exact). The four ports bring in at most 4 Gb/s in all, and each packet is encrypted or decrypted once, so the engine has one wire time per packet: (frame + 20 B of preamble and gap) x 0.16 clocks. That is 13.4 clocks for a 64 B frame and 243 for a 1420 B packet.

| Case | Clocks per packet | Budget | Load |
|---|---:|---:|---:|
| encrypt / decrypt 20 B (64 B frames) | 10.3 / 10.1 | 13.4 | 77% / 75% |
| mixed 20 B | 9.1 | 13.4 | 68% |
| encrypt / decrypt 100 B | 18.6 / 18.8 | 19.2 or more | 98% at most |
| mixed 100 B | 18.6 | 19.2 or more | 97% at most |
| encrypt / decrypt 1420 B | 100.8 / 100.9 | 243 | 41% |
| mixed 1420 B | 100.6 | 243 | 41% |

So the engine keeps up with wire speed in every measured case, small packets and mixed traffic included. The 100 B budget takes a bare 100 B frame; WireGuard framing makes it larger, so the real load is lower.

**One Poly1305 MAC for both directions** (the default build; [how to switch, and when](3.build/pypeline_build/README.md#one-mac-or-two)): it saves 64 DSP48E1s (routed SoC 165 to 101) and about 1k LUTs. A direction alone runs as with a MAC of its own; mixed traffic shares the MAC's clocks: 20 B 7.9 to 9.1 clocks a packet, 100 B 15.8 to 18.6 (little margin left), 1420 B 98.2 to 100.6.

Caveats:

- **Simulation only:** to be confirmed on the board.
- **Tunnel overhead:** encryption adds about 60 B a packet, so a WAN port cannot carry a LAN port's full rate of small packets. That is the protocol's cost, not the engine's.
- **Handshakes** go through the CPU's CSR FIFO (about 200 Mb/s, by design): control traffic, not wire speed.

**Streaming decrypt** (`1.hw/top_pkg.sv` `TOP_STREAM_DECRYPT`, off by default; [risks](1.hw/README.md#build-choices-top_pkg)): the plaintext leaves before the tag check, only the last beat waits. Measured with the same bench, off / on:

| Case | Latency, one packet alone (clocks, first beat in to first beat out) | Clocks per packet |
|---|---:|---:|
| decrypt 1420 B | 190 / 117 | 100.9 / 100.1 |
| decrypt 100 B | 109 / 57 | 18.8 / 18.8 |
| decrypt 20 B | 84 / 82 | 10.1 / 10.3 |
| encrypt, any size | unchanged | unchanged |
| mixed 1420 B | | 100.6 / 100.6 |
| mixed 100 B | | 18.6 / 26.5 |
| mixed 20 B | | 9.1 / 10.9 |

Decrypt alone reaches its port sooner; mixed traffic gets slower, because the decryptor holds its output from a frame's first beat until its tag is checked, and the frames passing it wait. Mixed 100 B then goes over the budget above, so the switch stays off.

How the core got there (packet overlap, the MAC's Finish overlap, the encryptor's frame FIFO, the decrypt tag queue, the shared MAC): [3.build/pypeline_build/README.md](3.build/pypeline_build/README.md), and issues [#40](https://github.com/chili-chips/wireguard-fpga/issues/40) and [#119](https://github.com/chili-chips/wireguard-fpga/issues/119).

---
# Project Execution Plan / Tracking

This project is in its final wrap-up phase. The checkmarks below indicate status. Until all checkmarks are in place, anything you get from here is w/o guaranty -- Use at own risk, as you see fit, and don't blame us if it is not working 🌤️

## Take1
**Board bring up. In-depth review of Wireguard ecosystem and prior art. Design Blueprint**

While the board we're using is low cost, it is also not particularly known in the open-source community. We certainly don’t have prior experience with it. In this opening take we will build a solid foundation for efficient project execution. Good preparation is crucial for a smooth run. We thus seek to first _`understand and document what we will be designing: SOC Architecture, Datapath Microarchitecture, Hardware/Software Partitioning, DV and Validation Strategy`_. 

Getting a good feel for our Fmax is also a goal of this take. Artix-7 does not support High-Performance (HP) I/O. Consequently, we cannot push its I/O beyond 600MHz, nor its core logic beyond 100 MHz. 

- ✅ Familiarization with HW platform
  - Create our first FPGA program that blinks LEDs
  - Verify pinouts and connectivity using simple test routines
  - Generate a few Ethernet test patterns 

- ✅ Familiarization with SW platform
  - Initial bring up of embedded CPU within a _cookie-cutter_ SOC, such as [Ref5]
  - Design and test a simple SW interface to rudimentary HW Ethernet datapath

- ✅ Detailed analysis and comparisons of:
  - Wireguard [White Papers](https://www.ndss-symposium.org/wp-content/uploads/2017/09/ndss2017_04A-3_Donenfeld_paper.pdf)
  - existing implementations in software [Ref1]
  - vs. _Blackwire_ hardware implementation [Ref2]
  - [cryptographic algorithms](https://eprint.iacr.org/2018/080.pdf) used for Wireguard, esp. **ChaCha20** for encryption, **Poly1305** for authentication [Ref4] and, to a lesser extent, _Curve25519_ for key exchange and _blake2_ for hashing
  
- ✅ Identification and assimilation of prior art and building IP blocks, in particular **Corundum** [Ref3] and, to a lesser extent, _10GE Switch_ [Ref7] 

- ✅ Architecture/uArch Design. HW/SW Partitioning. Verification Plan

- ✅ Creation of sufficient initial documentation for project divide-and-conquer across a multi-disciplinary team of half a dozen developers

## Take2
**Implementation of a basic, statically pre-configured Wireguard link**

It is in this take that we start creating hardware Datapath and hardening Wireguard encryption protocols, all using Vivado and Xilinx primitives.

- ✅ Integration of collected RTL blocks into a coherent HW system that implements the basic Wireguard datapath for a handful of manually pre-configured channels.
  - Corundum FPGA-based NIC and platform for opensource Ethernet development [Ref3]
  -	IP Core for **ChaCha20-Poly1305** [Ref4] -- Definitely in hardware from the get-go
    - https://github.com/Goshik92/FpgaCha
    - https://github.com/secworks/ChaCha20-Poly1305
    - https://github.com/FPGA-House-AG/ChaCha20Poly1305
    - https://github.com/JulianKemmerer/PipelineC/tree/master/examples/chacha20poly1305

  - _Curve25519_ module for key exchange -- Likely in software at this point
    - https://github.com/kazkojima/x25519-fpga
  - _blake2_ module for hashing (we'll most likely do it in software)
    - https://github.com/secworks/blake2
      
- ✅ Timing closure. Resolution of FPGA device utilization and routing congestion issues
- [ ] Creation of cocoTB DV in the CI/CD environment, and representative test cases for datapath simulation (cocoTB and native tests, with [functional coverage](3.build/pypeline_build/README.md#functional-coverage), run locally in `3.build/pypeline_build`; CI runs only lint and Verible)

## Take3
**Development and integration of embedded management software (Control Plane)**

This work package is about hardware/software codesign and integration. The firmware will run on a soft RISC V processor, inside the FPGA. Our vanilla SOC is at this point starting to be customized to Wireguard needs. This work can to some extent go on in parallel with hardware activities of Take2. 

- ✅ SW design for on-chip processor (Part 1)
  - Code is to be written in the bare-metal C with, as necessary, a few sections in Assembly
  - SW is responsible for configuration and management of hardware blocks
  - SW must not participate in the bulk datapath transfers
  - SW may however intercept the low-frequency management packets

- ✅ SW design for on-chip processor (Part 2)
  - KMM function -- Key Management Module

- ✅ HW/SW Integration

## Take4
**VPN Tunnel: Session initialization, maintenance, and secure closure**

This is about managing the bring-up, maintenance and tear-down of VPN tunnels between two devices.
- ✅ Session Initialization: Starting the handshake process to establish secure communication with another device (simulation and Linux WireGuard interop; board test pending)
- ✅ Session Maintenance: Keeping the session active through the regular exchange of control messages, which allows detection and recovery from problems such as connection interruptions (rekey, retransmit, keepalive, session pool; simulation, board test pending)
- ✅ Session Closure: Securely close the VPN tunnel when communication is no longer needed, ensuring that all temporary keys and sensitive data are deleted (key expiry wipe, stack scrub; simulation, board test pending)

## Take5
**Testing, Profiling and Porting to OpenXC7**

- [ ] Functional testing on the real system. Does it work as intended? Bug fixes

- [ ] Performance testing. HW/SW profiling, updates and enhancements to ensure the design indeed operates at close to the wire speed on all preconfigured channels

- ✅ Porting to openXC7 [Ref8] using [SV2V](https://github.com/zachjs/sv2v)
  - This is challenging, as openXC7 has thus far been crashing for NES SV
  - Ported to openXC7 v1.0.0 (Yosys 0.69 + nextpnr-himbaechel) on 2026-10-21, now with `read_slang` instead of sv2v; built from openXC7 main since 2026-11-26 ([3.build](3.build/README.md#hw-compilation---openxc7))

- ✅ Timing closure with openXC7 v1.0.0: eduBOS5 meets every clock at the default seed 2 (seed sweep 2026-11-23, [#3](https://github.com/chili-chips/wireguard-fpga/issues/3), before the TRNG, RTC and flash; to be swept again on main); RX margins are thin, so sweep again after RTL changes. With the DUMMY switch: the real switch does not route yet ([#68](https://github.com/chili-chips/wireguard-fpga/issues/68)). We build openXC7 main since 2026-11-26
  - This is definitely challenging, given that openXC7 is currently without accurate timing-driven STA

- ✅ Filing bug tickets with open source developers for issues found in their tools, supporting them all the way to the resolution
      
- ✅ Creation and maintenance of an attractive and well-documented Github repo, to entice community interest
      
- ✅ Ongoing documentation updates and CI/CD script maintenance to keep it valid in the light of inevitable design mutations compared to the original Design Blueprint.


## Take6 (time-permitting Bonus)
**Flow control module for efficient and stable VPN tunnel data management**

The objective of this optional deliverable is to ensure stable and efficient links, thus taking this project one step closer to a deployable product.

- [ ] Develop software components for management of data flow within VPN tunnels


## References

**[Ref1]** Wireguard implementations in software:
  - [Netbird](https://github.com/netbirdio/netbird)
  - [Tailscale](https://tailscale.com/blog/more-throughput)
  - [Linux Kernel](https://thenewstack.io/Wireguard-vpn-protocol-coming-to-a-linux-kernel-near-you)
  
**[Ref2]** 100Gbps [_Blackwire_](https://github.com/brightai-nl/BrightAI-Blackwire) Wireguard 
  
**[Ref3]** [Corundum](https://github.com/corundum/corundum), open-source FPGA-NIC platform 
  
**[Ref4]** [ChaCha20-Poly1305](https://github.com/mrdcvlsc/ChaCha20-Poly1305) open-source Crypto RTL 
  
**[Ref5]** Cookie Cutter [SOC](https://github.com/chili-chips/openXC7-TetriSaraj)

**[Ref6]** [RISC-V ISS](https://github.com/wyvernSemi/riscV/tree/main/iss)

**[Ref7]** [10Gbps Ethernet Switch](https://github.com/ZipCPU/eth10g)
  
**[Ref8]** [OpenXC7](https://github.com/openXC7) open-source tools for Xilinx Series7

**[Ref9]** [Alex's Ethernet Stack](https://github.com/alexforencich/verilog-ethernet)

**[Ref10]** [High-performance Switches and Routers](https://books.google.ba/books?id=kzstoFdvZ2sC&printsec=frontcover&redir_esc=y#v=onepage&q&f=false)

**[Ref11]** [Amina's ADASEC-SDN](https://github.com/etf-tk-sdn/ADASEC-SDN)

**[Ref12]** [opencryptohw](https://github.com/IObundle/iob-soc-opencryptohw)

**[Ref13]** [Pypeline Native Sim](https://github.com/JulianKemmerer/PipelineC/blob/master/examples/pypeline/chacha20poly1305/pypeline_sim_and_wireguard.md)

**[Ref14]** [fpgacapZero](https://github.com/lcapossio/fpgacapZero), open-source on-chip logic analyzer (our ChipScope ILA replacement)

**[Ref15]** [eduBOS5](https://github.com/chili-chips/eduBOS5), our open-source RISC-V CPU (RV32IM): the control-plane CPU of this design

### Acknowledgements
We are grateful to **NLnet Foundation** for their sponsorship of this development activity.

<div align="center">
   <a href="https://nlnet.nl"><img width="30%" alt="NLnet logo" src="0.doc/artwork/NLnet-logo.png"></a>
   <a href="https://nlnet.nl/entrust"><img width="20%" alt="NGI-Entrust-Logo" src="0.doc/artwork/NGI0-Entrust.logo.svg"></a>
</div>

This project was funded through the NGI0 Entrust Fund, a fund established by NLnet with financial support from the European Commission's Next Generation Internet programme, under the aegis of DG Communications Networks, Content and Technology under grant agreement No 101069594.

The **wyvernSemi**'s wisdom and contribution made a great deal of difference -- Thank you, we are honored to have you on the project.

<div align="center">
   <a href="https://github.com/wyvernSemi"><img width="15%" alt="wyvernSemi-Logo" src="0.doc/artwork/wyvernSemi-logo-rounded.png"></a>
</div>

If it was not for **Julian Kemmerer's** unreserved support helping us move our two cryptography blocks from C to gates, be it by guiding and mentoring, or by doing it himself, the meat of this project would not have been so easily pushed through to hardware using `PipelineC`. Thank you Mr.OpensourceHLS 🙏. 

<div align="center">
 <a href="https://github.com/JulianKemmerer/PipelineC"><img width="50%" alt="PipelineC logo" src="0.doc/artwork/pipelineC.logo.png"></a>
</div>

<div align="center">
 <a href="https://github.com/JulianKemmerer/PipelineC#what-is-pypelinec"><img width="50%" alt="PypelineC logo" src="0.doc/artwork/pypelinec.logo.png"></a>
</div>

**openXC7**, with **Yosys** at its core, turns RTL into a loadable FPGA bitfile. **PeakRDL** turns our SystemRDL file into CSR RTL+headers+RegMap docs. **Verilator**, **slang** and **Verible** keep our RTL clean, and Verilator runs the SoC co-simulation. **cocotb** with **GHDL** verifies the generated crypto cores. **WaveCrux** decodes our waveforms: Ethernet, AXI-Stream and ChaCha20-Poly1305, and checks every tag. **[checkrtl](https://github.com/chipsalliance/uhdm2rtlil/tree/main/src/plugins/checkrtl)** (`80c03eb8`), a Yosys plugin, checks our clock and reset domain crossings in CI. **LintCrux** runs GHDL, Verilator, Verible, slang and svlint in one CI gate. **fpgacapZero** is our open on-chip logic analyzer, in place of the closed-source ChipScope ILA. **[sv2v](https://github.com/zachjs/sv2v)** converted our SystemVerilog for the first openXC7 port, and is still there as `FRONTEND=sv2v`. But, that's not everything that made this project possible -- Thank you all for these wonderful tools :sparkles:.

<div align="center"> 
  <a href="https://github.com/openXC7"><img alt="openXC7 logo" width="35%" src="0.doc/artwork/openXC7.logo.png"></a>
  <a href="https://www.symbioticeda.com"><img alt="Symbiotic EDA logo" width="25%" src="0.doc/artwork/symbioticeda.logo.png"></a>
</div>

<div align="center">
  <a href="https://peakrdl.readthedocs.io"><img alt="PeakRDL logo" width="14%" src="0.doc/artwork/PeakRDL.logo.png"></a>
  <a href="https://www.yosyshq.com"><img alt="YosysHQ logo" width="25%" src="0.doc/artwork/YosysHQ.logo.png"></a>
</div>

<div align="center">
  <a href="https://verilator.org"><img alt="Verilator logo" width="25%" src="0.doc/artwork/Verilator.logo.png"></a>
  <a href="https://www.cocotb.org"><img alt="cocotb logo" width="20%" src="0.doc/artwork/cocotb.logo.png"></a>
  <a href="https://wavecrux.app"><img alt="WaveCrux logo" width="12%" src="0.doc/artwork/wavecrux.logo.png"></a>
  <a href="https://lintcrux.app"><img alt="LintCrux logo" width="12%" src="0.doc/artwork/lintcrux.logo.png"></a>
  <a href="https://github.com/lcapossio/fpgacapZero"><img alt="fpgacapZero logo" width="12%" src="0.doc/artwork/fcapz.logo.png"></a>
  <a href="https://que.no/janushdl/"><img alt="JanusHDL logo" width="25%" src="0.doc/artwork/JanusHDL.logo.png"></a>
  <a href="https://github.com/ghdl/ghdl"><img alt="GHDL logo" width="20%" src="0.doc/artwork/GHDL.logo.png"></a>
  <a href="https://github.com/MikePopoloski/slang"><img alt="MikePopoloski slang logo" width="25%" src="0.doc/artwork/slang.logo.png"></a>
  <a href="https://www.chipsalliance.org/projects"><img alt="Chips Alliance SV Tools logo" width="15%" src="0.doc/artwork/ChipsAlliance-SV-Tools.logo.png"></a>
  <a href="https://github.com/chipsalliance/verible"><img alt="Verible logo" width="25%" src="0.doc/artwork/Verible.logo.png"></a>
  <a href="https://github.com/chili-chips/eduBOS5"><img alt="eduBOS5 logo" width="17%" src="0.doc/artwork/eduBOS5.logo.png"></a>
  <a href="https://github.com/YosysHQ/picorv32"><img alt="PicoRV32 logo" width="20%" src="0.doc/artwork/picoRV32.logo.png"></a>
  <a href="https://riscv.org"><img alt="RISC-V logo" width="12%" src="0.doc/artwork/RISC-V.logo.JPG"></a>
  <a href="https://www.drawio.com"><img alt="draw.io logo" width="25%" src="0.doc/artwork/drawio.logo.png"></a>
</div>

### Community Outreach
**Spotlight:** [IEEE Xplore paper](https://ieeexplore.ieee.org/document/11773138), "High-Throughput ChaCha20-Poly1305 Accelerator for WireGuard VPN Using PipelineC", at the [18th International Conference on Human System Interaction (HSI 2026)](https://hsi2026.welcometohsi.org/), Sarajevo, July 15-17, 2026

<div align="center">
  <a href="https://ieeexplore.ieee.org/document/11773138"><img alt="IEEE Xplore: High-Throughput ChaCha20-Poly1305 Accelerator for WireGuard VPN Using PipelineC; HSI 2026, Sarajevo, July 15-17; International Burch University, IEEE Industrial Electronics Society, Gdansk University of Technology" width="60%" src="0.doc/conference-papers/hsi-2026.ieee-xplore.png"></a>
</div>

**Spotlight:** [FPGA Conference Europe 2025, Munich](https://www.linkedin.com/posts/simon-southwell-7684482_had-a-great-time-at-the-fpga-conference-europe-share-7347534736002605056-S4I2/?utm_source=share&utm_medium=member_desktop&rcm=ACoAAAJv-TcBSi_5ff0VNMrInrT-xg44YF3jnyU): Simon Southwell on this project's co-simulation ([slides](0.doc/conference-papers/FPGA-Conf-Europe--CoSim.2025-07-03.pdf))

<div align="center">
  <a href="https://www.linkedin.com/posts/simon-southwell-7684482_had-a-great-time-at-the-fpga-conference-europe-share-7347534736002605056-S4I2/?utm_source=share&utm_medium=member_desktop&rcm=ACoAAAJv-TcBSi_5ff0VNMrInrT-xg44YF3jnyU"><img alt="Simon Southwell's LinkedIn post: FPGA Conference Europe 2025, Munich" width="60%" src="0.doc/conference-papers/fpga-conference-europe-2025.southwell.png"></a>
</div>

**Sampler of relevant Postings:**

- [2026-11-12](https://www.linkedin.com/posts/jkemmerer_excited-that-a-paper-featuring-pipelinec-share-7526696968883093504-4t7m/?utm_source=share&utm_medium=member_desktop&rcm=ACoAAAJv-TcBSi_5ff0VNMrInrT-xg44YF3jnyU)
- [2025-12-11](https://www.linkedin.com/posts/chili-chips_wireguard-fpga-opensource-activity-7404799997201833985-Hh-j?utm_source=share&utm_medium=member_desktop&rcm=ACoAAAJv-TcBSi_5ff0VNMrInrT-xg44YF3jnyU)
- [2025-10-12, daily.dev](https://daily.dev/posts/chili-chips-ba-wireguard-fpga-full-throttle-wire-speed-hardware-implementation-of-wireguard-vpn-u-wsf6uxyf1) (from Hacker News)
- [2025-10-12](https://www.linkedin.com/pulse/wireguard-fpga-advanced-co-simulation-verification-case-southwell-z64ce)
- [2025-05-17](https://www.linkedin.com/posts/chili-chips_opensource-wireguard-fpga-activity-7329738780876197888-ljJR?utm_source=share&utm_medium=member_desktop&rcm=ACoAAAJv-TcBSi_5ff0VNMrInrT-xg44YF3jnyU)
- [2025-01-18](https://www.linkedin.com/feed/update/urn:li:activity:7283512029850533888?commentUrn=urn%3Ali%3Acomment%3A%28activity%3A7283512029850533888%2C7286441731925966848%29&replyUrn=urn%3Ali%3Acomment%3A%28activity%3A7283512029850533888%2C7286511091923202048%29&dashCommentUrn=urn%3Ali%3Afsd_comment%3A%287286441731925966848%2Curn%3Ali%3Aactivity%3A7283512029850533888%29&dashReplyUrn=urn%3Ali%3Afsd_comment%3A%287286511091923202048%2Curn%3Ali%3Aactivity%3A7283512029850533888%29)
- [2024-10-27](https://www.linkedin.com/posts/simon-southwell-7684482_riscv-iss-embeddedsoftware-activity-7256311551178027008-1nlZ?utm_source=share&utm_medium=member_desktop)
- [2024-09-19](https://www.linkedin.com/posts/chili-chips_fpga-cpu-ethernet-activity-7242729037771522048-as-C?utm_source=share&utm_medium=member_desktop)

**Contributions upstream** from this project: issues, ideas, offers and test cases, open and closed. Thanks to the maintainers who attended to them. Details of the open ones: [openXC7 issues](3.build/README.md#openxc7-issues).

<table>
<tr><th><sub>Tool</sub></th><th><sub>Contribution</sub></th><th><sub>What</sub></th><th><sub>State</sub></th></tr>
<tr><td><sub>openXC7 nextpnr</sub></td><td><sub>nextpnr#125</sub></td><td><sub>no mapping for <code>BUFGMUX</code></sub></td><td><sub>fixed on main (<a href="https://github.com/openXC7/nextpnr/pull/132">nextpnr#132</a>), which we build since 2026-11-26; <code>bufgmux_map.v</code> removed</sub></td></tr>
<tr><td><sub>openXC7 nextpnr</sub></td><td><sub><a href="https://github.com/openXC7/nextpnr/issues/185">nextpnr#185</a></sub></td><td><sub>XDC targets other than <code>get_ports</code> / <code>get_cells</code> abort the run</sub></td><td><sub>fixed on main (<a href="https://github.com/openXC7/nextpnr/pull/193">nextpnr#193</a>), which we build since 2026-11-26</sub></td></tr>
<tr><td><sub>openXC7 nextpnr</sub></td><td><sub><a href="https://github.com/openXC7/nextpnr/issues/184">nextpnr#184</a></sub></td><td><sub>a differential input needs its N pin constrained</sub></td><td><sub>fixed on main (<a href="https://github.com/openXC7/nextpnr/pull/194">nextpnr#194</a>), which we build since 2026-11-26</sub></td></tr>
<tr><td><sub>openXC7 nextpnr</sub></td><td><sub><a href="https://github.com/openXC7/nextpnr/issues/181">nextpnr#181</a></sub></td><td><sub>no legal placement for a CARRY4 at 48% CARRY4 use, XC7A200T (<a href="https://github.com/chili-chips/wireguard-fpga/issues/33">#33</a>)</sub></td><td><sub>open</sub></td></tr>
<tr><td><sub>openXC7 nextpnr</sub></td><td><sub><a href="https://github.com/openXC7/nextpnr/issues/230">nextpnr#230</a></sub></td><td><sub>router2 prints nothing for hours in its first iteration: the SoC fills 84 % of the LUT6 sites, and searches around the hard blocks (PCIE, GTP) run long; maintainers working on it. A build at about 9 % of the LUTs (DUMMY switch) stalls too, with either CPU core (<a href="https://github.com/openXC7/nextpnr/issues/230#issuecomment-8277696441">retest</a>). No max-iterations or timeout option (<a href="https://github.com/chili-chips/wireguard-fpga/issues/68">#68</a>)</sub></td><td><sub>open</sub></td></tr>
<tr><td><sub>openXC7 nextpnr</sub></td><td><sub><a href="https://github.com/openXC7/nextpnr/issues/241">nextpnr#241</a></sub></td><td><sub>an undeclared clock into a <code>BUFGMUX</code> is dropped silently; a <code>BUFGMUX</code> output is timed with one input clock only (25 MHz MII picked over 125 MHz GTX, so <code>eN_txc</code> stays out of nextpnr's XDC); a default-timed clock warns but passes; ask: Vivado-style constraint checks (<a href="https://github.com/chili-chips/wireguard-fpga/issues/72">#72</a>)</sub></td><td><sub>open</sub></td></tr>
<tr><td><sub>openXC7 nextpnr</sub></td><td><sub><a href="https://github.com/openXC7/nextpnr/issues/242">nextpnr#242</a></sub></td><td><sub>feature: allow combinational loops selectively (<code>ALLOW_COMBINATORIAL_LOOPS</code> per net); today <code>--ignore-loops</code> for the whole SoC, for the TRNG rings (<a href="https://github.com/chili-chips/wireguard-fpga/issues/75">#75</a>)</sub></td><td><sub>open</sub></td></tr>
<tr><td><sub>openXC7 nextpnr</sub></td><td><sub><a href="https://github.com/openXC7/nextpnr/issues/243">nextpnr#243</a></sub></td><td><sub>feature: honour <code>ASYNC_REG</code> (synchronizer placement), <code>IOB = "TRUE"</code> (I/O flops) and <code>DONT_TOUCH</code> (<a href="https://github.com/chili-chips/wireguard-fpga/issues/76">#76</a>)</sub></td><td><sub>open</sub></td></tr>
<tr><td><sub>Yosys</sub></td><td><sub><a href="https://github.com/YosysHQ/yosys/issues/6582">yosys#6582</a>, <a href="https://github.com/openXC7/nextpnr/issues/278">nextpnr#278</a></sub></td><td><sub><code>synth_xilinx</code> leaves a shift register of words, or one read through <code>$bmux</code>, in flip-flops, not SRLs (<a href="https://github.com/chili-chips/wireguard-fpga/issues/103">#103</a>)</sub></td><td><sub>closed (fixed by <a href="https://github.com/YosysHQ/yosys/pull/6674">yosys#6674</a>, in the OSS CAD Suite 2026-12-17; workaround removed)</sub></td></tr>
<tr><td><sub>Yosys</sub></td><td><sub><a href="https://github.com/YosysHQ/yosys/issues/6567">yosys#6567</a></sub></td><td><sub><code>synth_xilinx</code> packs an <code>ASYNC_REG</code> synchronizer chain into an <code>SRL16E</code> (<a href="https://github.com/chili-chips/wireguard-fpga/issues/76">#76</a>)</sub></td><td><sub>open</sub></td></tr>
<tr><td><sub>EQY (YosysHQ)</sub></td><td><sub><a href="https://github.com/YosysHQ/eqy/issues/108">eqy#108</a></sub></td><td><sub>the partitioner aborts on a Yosys assert (MEMID) when memories are not collected; <code>run-eqy.sh</code> runs <code>memory_collect</code> (<a href="https://github.com/chili-chips/wireguard-fpga/issues/90">#90</a>)</sub></td><td><sub>open</sub></td></tr>
<tr><td><sub>EQY (YosysHQ)</sub></td><td><sub><a href="https://github.com/YosysHQ/eqy/issues/109">eqy#109</a></sub></td><td><sub>the <code>sat</code> strategy never returns on the route lookup partition (<code>best_idx</code>), and EQY waits for it instead of moving on to <code>sby</code>, which proves it in 5 s; <code>run-eqy.sh</code> sets EQY's <code>sat</code> option <code>timeout</code> (<code>EQY_SAT_TIMEOUT</code>, 180 s), after which <code>sby</code> proves the partition: <code>top</code> passes in 50 min (<a href="https://github.com/chili-chips/wireguard-fpga/issues/91">#91</a>)</sub></td><td><sub>open</sub></td></tr>
<tr><td><sub>openXC7 nextpnr</sub></td><td><sub><a href="https://github.com/openXC7/nextpnr/issues/244">nextpnr#244</a></sub></td><td><sub>proposal: fpgacapZero as the open on-chip logic analyzer (ChipScope ILA replacement); builds on main (<a href="https://github.com/chili-chips/wireguard-fpga/issues/77">#77</a>)</sub></td><td><sub>open</sub></td></tr>
<tr><td><sub>GateMate nextpnr</sub></td><td><sub><a href="https://github.com/YosysHQ/nextpnr/issues/1952">YosysHQ/nextpnr#1952</a></sub></td><td><sub>an undeclared clock is timed at 12 MHz with no warning; a fabric clock mux drops its declared input clock (pointer: <a href="https://github.com/YosysHQ/prjpeppercorn/issues/41">prjpeppercorn#41</a>; <a href="https://github.com/chili-chips/wireguard-fpga/issues/72">#72</a>)</sub></td><td><sub>open</sub></td></tr>
<tr><td><sub>PipelineC (Pypeline)</sub></td><td><sub><a href="https://github.com/JulianKemmerer/PipelineC/issues/394">PipelineC#394</a></sub></td><td><sub>empty VHDL record from an untyped namedtuple; Vivado 2026.1 and GHDL reject it (<a href="https://github.com/chili-chips/wireguard-fpga/issues/35">#35</a>, <a href="3.build/pypeline_build/README.md#issues-filed-upstream">Pypeline issues</a>)</sub></td><td><sub>fixed (<code>99e5e018</code>)</sub></td></tr>
<tr><td><sub>PipelineC (Pypeline)</sub></td><td><sub><a href="https://github.com/JulianKemmerer/PipelineC/issues/395">PipelineC#395</a></sub></td><td><sub>an enum field's NULL calls <code>&lt;enum&gt;_to_slv</code> before its body is elaborated (GHDL <code>-Welaboration</code>, generated <code>c_structs_pkg</code>) (<a href="https://github.com/chili-chips/wireguard-fpga/issues/36">#36</a>)</sub></td><td><sub>fixed, closed</sub></td></tr>
<tr><td><sub>PipelineC (Pypeline)</sub></td><td><sub><a href="https://github.com/JulianKemmerer/PipelineC/issues/396">PipelineC#396</a></sub></td><td><sub>feature: auto-pipeliner aware of DSP48 boundaries, to absorb its registers into the DSP48 (<a href="https://github.com/chili-chips/wireguard-fpga/issues/37">#37</a>)</sub></td><td><sub>open</sub></td></tr>
<tr><td><sub>PipelineC (Pypeline)</sub></td><td><sub><a href="https://github.com/JulianKemmerer/PipelineC/issues/397">PipelineC#397</a></sub></td><td><sub>feature: faster sweep, with less repeated whole-design synthesis (<a href="https://github.com/chili-chips/wireguard-fpga/issues/38">#38</a>)</sub></td><td><sub>open</sub></td></tr>
<tr><td><sub>PipelineC (Pypeline)</sub></td><td><sub><a href="https://github.com/JulianKemmerer/PipelineC/issues/398">PipelineC#398</a></sub></td><td><sub>feature: formal equivalence (LEQ) between the Python source and the generated HDL (<a href="https://github.com/chili-chips/wireguard-fpga/issues/42">#42</a>)</sub></td><td><sub>open</sub></td></tr>
<tr><td><sub>PipelineC (Pypeline)</sub></td><td><sub><a href="https://github.com/JulianKemmerer/PipelineC/issues/400">PipelineC#400</a></sub></td><td><sub>feature: unique module names per top (<code>--module_prefix</code>); the encrypt and decrypt netlists share 419 names (<a href="https://github.com/chili-chips/wireguard-fpga/issues/59">#59</a>)</sub></td><td><sub>fixed in 4e7a7ced (<code>--module_prefix</code>), closed; <code>soc/*.v.gz</code> rebuilt with it 2026-11-23 (65.6 MHz, simulation only)</sub></td></tr>
<tr><td><sub>PipelineC (Pypeline)</sub></td><td><sub><a href="https://github.com/JulianKemmerer/PipelineC/issues/417">PipelineC#417</a></sub></td><td><sub>fails on Python 3.14: a <code>Reg[...]</code> annotation with a factory-local type (<code>make_dwidth_widen</code>) (<a href="https://github.com/chili-chips/wireguard-fpga/issues/107">#107</a>)</sub></td><td><sub>fixed in 52ece57c; <a href="3.build/pypeline_build/pipelinec.ref"><code>pipelinec.ref</code></a> names a newer commit</sub></td></tr>
<tr><td><sub>PipelineC (Pypeline)</sub></td><td><sub><a href="https://github.com/JulianKemmerer/PipelineC/issues/418">PipelineC#418</a></sub></td><td><sub>feature: native simulation with random start values, to find a missing reset (<a href="https://github.com/chili-chips/wireguard-fpga/issues/110">#110</a>)</sub></td><td><sub>open</sub></td></tr>
<tr><td><sub>PipelineC (Pypeline)</sub></td><td><sub><a href="https://github.com/JulianKemmerer/PipelineC/issues/419">PipelineC#419</a></sub></td><td><sub>native simulation rejects a clock with a reset imported by name (<a href="https://github.com/chili-chips/wireguard-fpga/issues/111">#111</a>)</sub></td><td><sub>open</sub></td></tr>
<tr><td><sub>JanusHDL</sub></td><td><sub><a href="https://github.com/chili-chips/wireguard-fpga/issues/1">#1</a></sub></td><td><sub>0.17.0: what simulates and what does not</sub></td><td><sub>all listed items fixed in 0.21.0, <code>+define+SYNTHESIS</code> workaround removed; on 0.22.0 the full co-simulation ends (15 min 38 s), on 0.31.0 with <code>--strict</code> in 347 s; the crypto benches: <a href="https://github.com/chili-chips/wireguard-fpga/issues/64">#64</a></sub></td></tr>
<tr><td><sub>JanusHDL</sub></td><td><sub><a href="https://github.com/chili-chips/wireguard-fpga/issues/41">#41</a></sub></td><td><sub>0.17.0: a member of a struct-typed signal in an interface names nothing</sub></td><td><sub>fixed in 0.21.0, closed</sub></td></tr>
<tr><td><sub>JanusHDL</sub></td><td><sub><a href="https://github.com/chili-chips/wireguard-fpga/issues/47">#47</a></sub></td><td><sub>0.17.0: a cast to a named type (<code>len16_t'(...)</code>) in a constant expression is not evaluated</sub></td><td><sub>fixed in 0.20.0, closed</sub></td></tr>
<tr><td><sub>JanusHDL</sub></td><td><sub><a href="https://github.com/chili-chips/wireguard-fpga/issues/53">#53</a></sub></td><td><sub>0.20.0: a struct <code>localparam</code> set by a named-member assignment pattern is rejected</sub></td><td><sub>fixed in 0.21.0, closed</sub></td></tr>
<tr><td><sub>JanusHDL</sub></td><td><sub><a href="https://github.com/chili-chips/wireguard-fpga/issues/54">#54</a></sub></td><td><sub>0.20.0: an element of an interface instance array (<code>link[k]</code>) is rejected on an interface port</sub></td><td><sub>fixed in 0.21.0, closed</sub></td></tr>
<tr><td><sub>JanusHDL</sub></td><td><sub><a href="https://github.com/chili-chips/wireguard-fpga/issues/64">#64</a></sub></td><td><sub>0.21.0: the ChaCha20-Poly1305 benches do not finish in 20 min</sub></td><td><sub>they finish since 0.26.0 (bench resets) and 0.28.0 (<code>dpe_switch</code>, core reset); 0.31.0 (<code>--strict</code>, <code>--xprop merge</code>): encryptor 10.6 s, decryptor 28.2 s, <code>dpe_switch</code> 85.6 s; closed</sub></td></tr>
<tr><td><sub>JanusHDL</sub></td><td><sub><a href="https://github.com/chili-chips/wireguard-fpga/issues/104">#104</a></sub></td><td><sub>0.25.0: a hierarchical name through an interface port (<code>u_fabric.cpu.clk</code>) names nothing; the system co-simulation stops at elaboration</sub></td><td><sub>fixed in 0.26.0, closed</sub></td></tr>
<tr><td><sub>JanusHDL</sub></td><td><sub><a href="https://github.com/chili-chips/wireguard-fpga/issues/55">#55</a></sub></td><td><sub>0.20.0: <code>$bits</code> of a type is not a constant in a part-select bound</sub></td><td><sub>fixed in 0.21.0, closed</sub></td></tr>
<tr><td><sub>JanusHDL</sub></td><td><sub><a href="https://github.com/chili-chips/wireguard-fpga/issues/56">#56</a></sub></td><td><sub>0.20.0: a task argument default of <code>'1</code> gives 1, not all ones</sub></td><td><sub>default fixed in 0.21.0, an explicit <code>'1</code> argument in 0.22.0; closed</sub></td></tr>
<tr><td><sub>Icarus Verilog</sub></td><td><sub><a href="https://github.com/steveicarus/iverilog/issues/1820">iverilog#1820</a></sub></td><td><sub><code>unique if</code> / <code>unique0 if</code> / <code>priority if</code>: syntax error (<a href="https://github.com/chili-chips/wireguard-fpga/issues/43">#43</a>)</sub></td><td><sub>open</sub></td></tr>
<tr><td><sub>Icarus Verilog</sub></td><td><sub><a href="https://github.com/steveicarus/iverilog/issues/1821">iverilog#1821</a></sub></td><td><sub>an interface port's parameter rejected in a constant expression (<a href="https://github.com/chili-chips/wireguard-fpga/issues/44">#44</a>)</sub></td><td><sub>open</sub></td></tr>
<tr><td><sub>Icarus Verilog</sub></td><td><sub><a href="https://github.com/steveicarus/iverilog/issues/1929">iverilog#1929</a></sub></td><td><sub><code>$bits()</code> of a member reached through an interface port ("no known data type"): no <code>axis_if</code> bench runs on Icarus (<a href="https://github.com/chili-chips/wireguard-fpga/issues/108">#108</a>)</sub></td><td><sub>fixed upstream (closed 2026-12-29), not yet in our pinned Icarus</sub></td></tr>
<tr><td><sub>Icarus Verilog</sub></td><td><sub><a href="https://github.com/steveicarus/iverilog/issues/266">iverilog#266</a></sub></td><td><sub>unpacked structs (our case added; <a href="https://github.com/chili-chips/wireguard-fpga/issues/45">#45</a>)</sub></td><td><sub>open; a branch passes <code>dpe_mux</code>, <code>dpe_demux</code> unpacked</sub></td></tr>
<tr><td><sub>Icarus Verilog</sub></td><td><sub><a href="https://github.com/steveicarus/iverilog/issues/1830">iverilog#1830</a></sub></td><td><sub>a member of a function's result (<code>lookup(5).valid</code>) is a syntax error (our struct case added; <a href="https://github.com/chili-chips/wireguard-fpga/issues/124">#124</a>)</sub></td><td><sub>open</sub></td></tr>
<tr><td><sub>Icarus Verilog</sub></td><td><sub><a href="https://github.com/steveicarus/iverilog/issues/1840">iverilog#1840</a></sub></td><td><sub>a task or function argument default of <code>'1</code> gives 1, not all ones (<a href="https://github.com/chili-chips/wireguard-fpga/issues/57">#57</a>, closed)</sub></td><td><sub>fixed (a2f4a3ac1)</sub></td></tr>
<tr><td><sub>Icarus Verilog</sub></td><td><sub><a href="https://github.com/steveicarus/iverilog/issues/1895">iverilog#1895</a></sub></td><td><sub>a variable index into a packed struct member (<code>p.data[i]</code>) is an error; bench source and sink use a flat vector (<a href="https://github.com/chili-chips/wireguard-fpga/issues/66">#66</a>)</sub></td><td><sub>open</sub></td></tr>
<tr><td><sub>Icarus Verilog</sub></td><td><sub><a href="https://github.com/steveicarus/iverilog/issues/1877">iverilog#1877</a></sub></td><td><sub>a queue of a packed struct is not supported; our benches do not need one (<a href="https://github.com/chili-chips/wireguard-fpga/issues/63">#63</a>, closed)</sub></td><td><sub>open</sub></td></tr>
<tr><td><sub>Icarus Verilog</sub></td><td><sub><a href="https://github.com/steveicarus/iverilog/issues/1901">iverilog#1901</a></sub></td><td><sub>a <code>force</code> from a task on a continuously assigned port fails elaboration; <code>trng_bank</code> drives <code>smp</code> from <code>always_comb</code> (<a href="https://github.com/chili-chips/wireguard-fpga/issues/69">#69</a>)</sub></td><td><sub>open</sub></td></tr>
<tr><td><sub>Verilator</sub></td><td><sub><a href="https://github.com/verilator/verilator/issues/9373">verilator#9373</a></sub></td><td><sub>feature: warn on <code>always @*</code> with a timing control, which never waits by design (<a href="https://github.com/verilator/verilator/issues/9196">verilator#9196</a>); <code>trng_bank</code> uses an explicit sensitivity list (<a href="https://github.com/chili-chips/wireguard-fpga/issues/71">#71</a>, closed)</sub></td><td><sub>fixed (<code>ALWNIWAIT</code>, 6de1351)</sub></td></tr>
<tr><td><sub>Verilator</sub></td><td><sub><a href="https://github.com/verilator/verilator/issues/9493">verilator#9493</a></sub></td><td><sub><code>$assertcontrol(4)</code> left the <code>unique if</code> reports on; <code>4.sim/versimSV.cpp</code> started with <code>assertOn(false)</code> instead (<a href="https://github.com/chili-chips/wireguard-fpga/issues/113">#113</a>)</sub></td><td><sub>fixed in master <code>v5.054-550</code>: <code>4.sim/tb.sv</code> turns them off at time 0 and on after the reset with <code>$assertcontrol</code>, workaround removed, closed</sub></td></tr>
<tr><td><sub>udpIpPg (wyvernSemi)</sub></td><td><sub><a href="https://github.com/chili-chips/wireguard-fpga/issues/50">#50</a></sub></td><td><sub>1.0.5 sends a 6-byte GMII preamble (802.3: 7); fixed here by <a href="4.sim/models/udpIpPg/udpIpPg-preamble.patch"><code>udpIpPg-preamble.patch</code></a></sub></td><td><sub>not filed upstream: fixed by our patch</sub></td></tr>
<tr><td><sub>PeakRDL-regblock</sub></td><td><sub><a href="https://github.com/SystemRDL/PeakRDL-regblock/issues/225">PeakRDL-regblock#225</a></sub></td><td><sub>the address decode keeps an always-true upper-bound compare when a block ends at the top of the address space (Verilator CMPCONST); waived for the generated csr.sv (<a href="https://github.com/chili-chips/wireguard-fpga/issues/52">#52</a>)</sub></td><td><sub>open</sub></td></tr>
<tr><td><sub>Verible</sub></td><td><sub><a href="https://github.com/chipsalliance/verible/issues/2656">verible#2656</a></sub></td><td><sub>feature: align <code>?</code> and <code>:</code> in conditional assigns, wrap a long one under <code>=</code> (<a href="https://github.com/chili-chips/wireguard-fpga/issues/46">#46</a>)</sub></td><td><sub>open</sub></td></tr>
<tr><td><sub>WaveCrux (Ferrite)</sub></td><td><sub><a href="https://github.com/Ferrite-Engineering/wavecrux/issues/104">wavecrux#104</a></sub></td><td><sub>AXI-Stream decoder: TDATA 8 to 64 bits only, no VALID/READY checks; decoder errors without a reason; File Picker behind the window; feature: ChaCha20-Poly1305 decoder; comments on <a href="https://github.com/Ferrite-Engineering/wavecrux/issues/89#issuecomment-6970424096">#89</a>, <a href="https://github.com/Ferrite-Engineering/wavecrux/issues/69#issuecomment-6970424421">#69</a>, <a href="https://github.com/Ferrite-Engineering/wavecrux/issues/92#issuecomment-6970424716">#92</a> (<a href="https://github.com/chili-chips/wireguard-fpga/issues/51">#51</a>)</sub></td><td><sub>fixed in 1.2.0, closed (also #69, #92); #89 open, tracked in <a href="https://github.com/chili-chips/wireguard-fpga/issues/61">#61</a></sub></td></tr>
<tr><td><sub>WaveCrux (Ferrite)</sub></td><td><sub><a href="https://github.com/Ferrite-Engineering/wavecrux/issues/116">wavecrux#116</a></sub></td><td><sub>ChaCha20-Poly1305 decoder: Data width defaults to 32, so a 128-bit stream gives false tag mismatches; 1.2 status on <a href="https://github.com/Ferrite-Engineering/wavecrux/issues/102#issuecomment-7095268238">#102</a>: no WCP tab list, a session on the command line opens a second process (<a href="https://github.com/chili-chips/wireguard-fpga/issues/61">#61</a>)</sub></td><td><sub>open; fix (width taken from <code>tdata</code>) ships in EDACrux 2.0 (no 1.2.1). #102 closed: WCP tab list in 2.0; handing a file to the running WaveCrux in <a href="https://github.com/Ferrite-Engineering/wavecrux/issues/118">wavecrux#118</a> (2.1)</sub></td></tr>
<tr><td><sub>LintCrux (Ferrite)</sub></td><td><sub><a href="https://github.com/Ferrite-Engineering/lintcrux/issues/57">lintcrux#57</a></sub></td><td><sub>feature: <code>baseline set</code> in the free CLI; question: svlint <code>exclude_paths</code> (<a href="https://github.com/chili-chips/wireguard-fpga/issues/62">#62</a>)</sub></td><td><sub>closed upstream 2026-12-01: both fixed; ships in EDACrux 2.0 (no 1.2.1; CI pins 1.2.0)</sub></td></tr>
<tr><td><sub>LintCrux (Ferrite)</sub></td><td><sub><a href="https://github.com/Ferrite-Engineering/lintcrux/issues/59">lintcrux#59</a></sub></td><td><sub>CDC: a synchronizer with a sync reset or as a vector shift is flagged, a vector shift gets the wrong width, a crossing into a flop with enable + sync reset is missed (<a href="https://github.com/chili-chips/wireguard-fpga/issues/70">#70</a>)</sub></td><td><sub>closed upstream 2026-12-01: fixed; ships in EDACrux 2.0 (no 1.2.1; CI pins 1.2.0)</sub></td></tr>
<tr><td><sub>LintCrux (Ferrite)</sub></td><td><sub><a href="https://github.com/Ferrite-Engineering/lintcrux/issues/60">lintcrux#60</a></sub></td><td><sub>feature: XDC/SDC constraint checks like Vivado <code>check_timing</code> and <code>report_methodology</code> (<a href="https://github.com/chili-chips/wireguard-fpga/issues/72">#72</a>)</sub></td><td><sub>open; planned for 2.1</sub></td></tr>
<tr><td><sub>LintCrux (Ferrite)</sub></td><td><sub><a href="https://github.com/Ferrite-Engineering/lintcrux/issues/61">lintcrux#61</a></sub></td><td><sub>feature: report an async set/reset/clear driven by combinational logic (Vivado LUTAR-1) (<a href="https://github.com/chili-chips/wireguard-fpga/issues/73">#73</a>, closed: our RTL fixed)</sub></td><td><sub>open; planned for 2.1</sub></td></tr>
<tr><td><sub>LintCrux (Ferrite)</sub></td><td><sub><a href="https://github.com/Ferrite-Engineering/lintcrux/issues/62">lintcrux#62</a></sub></td><td><sub>proposal: CDC engine after Bedrock's cdc_snitch (per-pin D/CE/reset classes, mixed-domain logic, unmarked crossings) (<a href="https://github.com/chili-chips/wireguard-fpga/issues/74">#74</a>)</sub></td><td><sub>open; planned for 2.1 (own implementation, not cdc_snitch code)</sub></td></tr>
<tr><td><sub>LintCrux (Ferrite)</sub></td><td><sub><a href="https://github.com/Ferrite-Engineering/lintcrux/issues/63">lintcrux#63</a></sub></td><td><sub>feature: check IOB flops at every data pin, and synchronizer flops packed into an SRL16E (<a href="https://github.com/chili-chips/wireguard-fpga/issues/83">#83</a>)</sub></td><td><sub>open; planned for 2.1</sub></td></tr>
<tr><td><sub>LintCrux (Ferrite)</sub></td><td><sub><a href="https://github.com/Ferrite-Engineering/lintcrux/issues/64">lintcrux#64</a></sub></td><td><sub>svlint parse error after `<code> </code>resetall `<code> in a module header with two or more parameters or ports, in every verilog-ethernet/verilog-axis file: sv-parser bug <a href="https://github.com/dalance/sv-parser/issues/89">sv-parser#89</a>, fix in <a href="https://github.com/dalance/sv-parser/pull/127">sv-parser#127</a>; asked to ship svlint with it. Our fork has no </code><code> </code>resetall ``</sub></td><td><sub>open</sub></td></tr>
<tr><td><sub>Yosys</sub></td><td><sub><a href="https://github.com/YosysHQ/yosys/issues/6565">yosys#6565</a></sub></td><td><sub>proposal: a native CDC check pass, after Bedrock's cdc_snitch (<a href="https://github.com/chili-chips/wireguard-fpga/issues/74">#74</a>)</sub></td><td><sub>closed 2026-12-07</sub></td></tr>
<tr><td><sub>openXC7 nextpnr-xilinx</sub></td><td><sub><a href="https://github.com/openXC7/nextpnr-xilinx/issues/75">nextpnr-xilinx#75</a></sub></td><td><sub><code>BUFGMUX</code> not supported (legacy toolchain)</sub></td><td><sub>closed (fixed, <a href="https://github.com/openXC7/nextpnr-xilinx/pull/81">nextpnr-xilinx#81</a>)</sub></td></tr>
<tr><td><sub>openXC7 nextpnr-xilinx</sub></td><td><sub><a href="https://github.com/openXC7/nextpnr-xilinx/issues/74">nextpnr-xilinx#74</a></sub></td><td><sub><code>IBUFGDS</code> not supported (legacy toolchain)</sub></td><td><sub>closed</sub></td></tr>
<tr><td><sub>openXC7 nextpnr-xilinx</sub></td><td><sub><a href="https://github.com/openXC7/nextpnr-xilinx/issues/73">nextpnr-xilinx#73</a></sub></td><td><sub><code>IOBUFGDS</code>, <code>PLLE2_BASE</code> not supported (legacy toolchain)</sub></td><td><sub>closed</sub></td></tr>
</table>

Numbers without a link were filed from an account that is no longer available. JanusHDL has no public tracker (closed source, so it can read encrypted IP): its issues are in our repos, under the [`JanusHDL` label](https://github.com/issues?q=org%3Achili-chips+label%3AJanusHDL).

### Community Involvement

Feel like helping opensource VPN community grow better and larger?! See [Contributions](CONTRIBUTING.md).

Don't feel shy to reach out and ask for help ===> [![issues](https://badgen.net/github/open-issues/chili-chips/wireguard-fpga?label=issues)](https://github.com/chili-chips/wireguard-fpga/issues).

--------------------

### RTL Coding Rules

New RTL follows our [RTL coding rules](1.hw/README.md#rtl-coding-rules), as in [openPCIE](https://github.com/chili-chips/openPCIE/blob/main/2.rtl/README.md#rtl-coding-rules) and [openCologne](https://github.com/chili-chips/openCologne/blob/main/7.SerDes/3.iclink-sv/1.hw/README.md#rtl-coding-rules). [Contributions](CONTRIBUTING.md) lists the QA steps every change goes through: lint, format, simulation, build.

--------------------

### GenAI

Our repo may contain elements of work facilitated by the modern GenAI tools <img alt="Claude" height="16" src="https://cdn.simpleicons.org/claude/D97757">, used under strict guidance and tight supervision of the blood-and-flesh developers, and solely as suggestions.

In the end, it is us, the human devs, who are fully responsible for any shortfalls you may uncover while tapping into repo resources.

--------------------

### Star and cite

If this project helps your work, give it a ⭐ and cite it 📚:

> Chili.CHIPS (2026). *wireguard-fpga: open-source WireGuard networking in an FPGA*. https://github.com/chili-chips/wireguard-fpga

```bibtex
@software{wireguard_fpga,
  author = {{Chili.CHIPS}},
  title  = {wireguard-fpga: open-source WireGuard networking in an FPGA},
  year   = {2026},
  url    = {https://github.com/chili-chips/wireguard-fpga}
}
```

--------------------
#### End of Document
