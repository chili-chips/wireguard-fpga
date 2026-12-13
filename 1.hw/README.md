<!--
SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba

SPDX-License-Identifier: BSD-3-Clause
-->

## Hardware Architecture and Theory of Operation
![HWArchitecture](../0.doc/Wireguard/wireguard-fpga-Architecture-HW.png)

The hardware architecture essentially follows the HW/SW partitioning and consists of two domains: a soft CPU for the control plane and RTL for the data plane.

The soft CPU is equipped with a on-chip instruction memory (IMEM) and data memory (DMEM). The connection between the control and data planes is established through a CSR-based HAL.

The soft CPU is [eduBOS5](ip.cpu/cpu.EDUBOS5/README.md) (default) or PicoRV32. More on eduBOS5, such as the CPU comparison, formal proofs and WaveCrux views, is in its [README](https://github.com/chili-chips/eduBOS5/blob/main/2.rtl/2.eduBOS5/README.md).

The data plane consists of several IP cores, including data plane engine (DPE) and supporting components, which are listed and explained in the direction of network traffic propagation:
- _PHY Controller_ - initial configuration of Realtek PHYs and monitoring link activity (link up/down events)
- _1G MAC_ - execution of the 1G Ethernet protocol (framing, flow control, FCS, etc.)
- _Rx FIFOs_ - clock domain crossing, bus width conversion, and store & forward packet handling
- _Per-Packet Round Robin Multiplexer_ - servicing Rx FIFOs on a per-packet basis using a round-robin algorithm
- _Header Parser_ (in the disassembler) - extraction of WireGuard-related information from packet headers (IP addresses, UDP ports, WireGuard message type, peer ID, etc.)
- _Wireguard/UDP Packet Disassembler_ - finding the WireGuard data packets and their peer for decryption of tunneled traffic; handshakes go to the CPU, packets of an unknown receiver index are dropped
- _Wireguard Decryptor_ - decapsulation of the payload from the WireGuard data packet and decryption and authentication of tunneled traffic
- _IP Lookup Engine_ (`lkup_egress`) - routing/forwarding table lookup, mapping packets to the appropriate WireGuard peer, and making packet accept/reject decisions
- _Wireguard Encryptor_ - encryption, authentication and encapsulation of the encrypted packet into a WireGuard data packet for tunneling to the remote peer
- _Per-Packet Demultiplexer_ - forwarding packets to Tx FIFOs based on packet type and destination
- _Tx FIFOs_ - clock domain crossing, bus width conversion, and store & forward packet handling

_ChaCha20-Poly1305 Encryptor/Decryptor_ are using [RFC 8439's](https://datatracker.ietf.org/doc/html/rfc8439) AEAD (Authenticated Encryption with Associated Data) construction based on [ChaCha20](http://cr.yp.to/chacha.html) for symmetric encryption and [Poly1305](http://cr.yp.to/mac.html) for authentication.

## Hardware Data Flow
The hardware architecture features three clock signal domains:
- 125 MHz domain with an 8-bit bus for interfacing the DPE with 1G MAC cores (marked in blue)
- 80 MHz domain with a 32-bit bus for interfacing the DPE with the CPU (marked in red)
- 80 MHz domain with a 128-bit bus for the packet transfer through the DPE pipeline (marked in green)

The blue domain is defined based on the SDR GMII interface, which operates at 125 MHz and connects the Realtek PHY controller with the MAC cores on the FPGA.

The red domain encompasses the entire CSR with all peripherals. The clock signal frequency and bus width are defined based on the assumption that WireGuard peers exchange handshake messages sporadically—during connection initialization and periodically, typically every few minutes, for key rotation. Since handshake signaling does not significantly impact network traffic, we decided to implement the connection between the data and control planes without DMA, utilizing direct CPU interaction with Tx/Rx FIFOs through a CSR interface.

Although the DPE (green domain) transfers packets at approximately 10 Gbps, the cores in the DPE pipeline are not expected to process packets at such a rate. Given that we have 4 x 1Gbps Ethernet interfaces, the cryptographic cores must process packets at a rate of at least 4 Gbps to ensure the system works at wire speed. For some components, such as the _IP Lookup Engine_, packet rate is more critical than data rate because their processing focuses on the packet headers rather than the payload. Assuming that, in the worst-case scenario, the smallest packets (64 bytes) arrive via the 1 Gbps Ethernet interface, the packet rate for each Ethernet interface would be 1,488,095 packets per second (pps). Therefore, in the worst-case scenario, such components must process packets at approximately 6 Mpps rate (e.g. 6 million IP table lookups per second).

### DPE Data Flow
![DPEInterfaces](../0.doc/Wireguard/wireguard-fpga-muxed-Interfaces.webp)

The cores within the DPE transmit packets via the AXI4-Stream interface with standard signals (`TREADY`, `TVALID`, `TDATA`, `TKEEP`, `TLAST`, `TUSER`, and `TID`). Although data transfer on the `TDATA` bus is organized as little-endian, it is important to note that the internal organization of fields within the headers of Ethernet, IP, and UDP protocols follows big-endian format (also known as network byte order). On the other hand, the fields within the headers of the WireGuard protocol are transmitted in little-endian format. In this setup, `TUSER` is used to carry instructions for internal packet routing:
- `TUSER[8:8] = bad` – Valid with `TLAST` only: the frame is bad, drop it. Only the decryptor sets it, with [streaming decrypt](#build-choices-top_pkg) on, when a frame's tag does not check out; the frame FIFOs at the ports (Ethernet TX, the CPU's) drop such a frame whole. 0 everywhere else.
- `TUSER[7:7] = bypass_all` – Instructs that the packet should not be routed through the DPE but sent directly to the ETH interface or the CPU (and vice versa).
- `TUSER[6:6] = bypass_stage` – Instructs the packet to skip the next stage within the DPE (used internally within the DPE).
- `TUSER[5:3] = src` – Internal source address of the packet (0 - _CPU_, 1 - _eth1_, 2 - _eth2_, 3 - _eth3_, 4 - _eth4_).
- `TUSER[2:0] = dst` – Internal destination address of the packet (0 - _CPU_, 1 - _eth1_, 2 - _eth2_, 3 - _eth3_, 4 - _eth4_, 7 - _broadcast_).

`TID[5:0]` carries the peer index within the DPE (a result of the peer table lookup): a cryptokey entry, `DPE_ID_W` = 6 bits (64 entries), so no other value exists. Between the DPE and the CPU (`csr.cpu_fifo.*.control.tid`, [#97](https://github.com/chili-chips/wireguard-fpga/issues/97)) it marks every decrypted frame the CPU gets (an ICMP echo request to us, or one whose next hop has no MAC yet) with its peer, and pins the CPU's reply to that peer ([Neighbor Table](#neighbor-table-from-a-route-to-a-mac), Pings through the tunnel); 0 on every other frame neither `bypass_all` nor encrypted. Entry 0 is never a peer, so `tid` 0 means none.

![DPEPacketTransfer](../0.doc/Wireguard/hw_st_if_packet_data.png)

### UART Data Flow
The UART interface is implemented with a dual purpose:
- Standard data exchange of printable characters between the PC host and the CPU within the FPGA SoC, supporting a CLI in the software
- A special mode for binary data exchange between the PC host and the FPGA SoC

Console bytes go to a 64-byte RX FIFO (`sync_fifo_srl`, `uart.sv` parameter `RX_AWIDTH` = 6: an SRL per bit, two LUT6 and a MUXF7 at 64 deep; [#102](https://github.com/chili-chips/wireguard-fpga/issues/102)). A byte into the full FIFO is lost and sets `csr.uart.rx.oflow`, sticky until the CPU's next read of `csr.uart.rx` (a loss in the clock of that read stays for the read after). The bytes of a special-mode session never enter the FIFO, nor its SOP and the command after it. `top` passes the depth (`UART_RX_AWIDTH`) and the UART's time base (`UART_TICK_CLKS`) to `csr.hw_cfg` too: the firmware's console drains and times by them.

The special mode enables four functionalities:
- Programming the IMEM, ie. modifying the entire content with CPU reset (`IMPR`)
- Modifying a single instruction in the IMEM without resetting the CPU (`IMWR`)
- Reading data from the DMEM/CSR bus (`BUSR`)
- Writing data to the DMEM/CSR bus (`BUSW`)

The following diagrams illustrate these functionalities. They are not cycle-accurate, but rather show the relative timing and relationships between the data sent by the PC host (`uart_rx_data`) and the data sent by the UART module (`uart_tx_data`). Additionally, several internal signals such as FSM states and bus signals are shown to clarify what is happening.

Entry into the special mode is triggered when the PC host sends the `C_SOP` character. Upon receiving `C_SOP`, the UART FSM transitions into a state where it waits for an instruction indicating which mode to switch to. Upon receiving `C_IMPR`, UART FSM assert CPU reset signal and the procedure for programming the IMEM begins (`IMPR`). At the beginning of the `IMPR` procedure, the UART FSM expects the lower and upper byte of the length of the binary/hex file that will be transferred over UART and programmed into the IMEM. After that, the file transfer begins word by word (4 bytes each), where the UART FSM sends an acknowledgment (`C_ACK`) after receiving each word. Once the last word has been transferred and acknowledged, an 8-bit checksum is sent, calculated over all bytes starting from the length field up to the last data word:

```
CHECKSUM = LEN[7:0] + LEN[15:8] + DATA_1[7:0] + DATA_1[15:8] + DATA_1[23:16] + DATA_1[31:24] + DATA_2[7:0] + ... + DATA_N[31:24]
```

After that, CPU reset is deasserted. This allows the application on the PC host to verify that the entire file has been transferred without errors and to conclude the communication by sending a `C_EOP`.

![UARTIMPROk](../0.doc/Wireguard/uart_impr_ok.png)

The UART FSM also implements a timeout mechanism to ensure correct system operation even in the event of a communication interruption between the PC host and the FPGA SoC during an active transaction. The following figure illustrates a timeout occurring during IMEM programming.

SOP alone takes nothing: the UART takes the bus (and the console's RX) at the first command byte. So a stray SOP (`0x12`, a Ctrl-R on the console) neither stops the CPU nor eats typed bytes: the wait for a command ends on any other byte, or quietly after the same timeout (2^21 µs, about 2.1 s; `top`'s `UART_TIMEOUT_LOG2`). Neither the SOP nor the command reaches the console's RX FIFO; a byte that ends the wait does (it was typed). After a command, the timeout ends the session with `C_TOUT`. A host must not pause longer than that between the commands of one session. While a session holds the bus, the UART shows its address only during an access, so no CSR sees a read with side effects.

![UARTIMPRTimeout](../0.doc/Wireguard/uart_impr_timeout.png)

In addition to programming the entire IMEM, it is also possible to modify a single instruction within IMEM. This is achieved using the `C_IMWR` command. Upon receiving `C_IMWR`, the UART FSM expects a 2-byte address and a 4-byte data word to determine the location within IMEM where the existing instruction will be replaced. After that, the UART FSM responds with a checksum calculated over all received bytes, starting from the address up to the data to be written:

```
CHECKSUM = ADDR[7:0] + ADDR[15:8] + DATA[7:0] + DATA[15:8] + DATA[23:16] + DATA[31:24]
```

In this process, the CPU is not reset. With PicoRV32 this allows real-time modifications of the running program, e.g. for inserting breakpoints. With eduBOS5, `C_IMWR` is safe only while the CPU is stopped or in reset: the IMEM write port is also the port the CPU uses for data loads from IMEM ([`soc_cpu.EDUBOS5.sv`](ip.cpu/soc_cpu.EDUBOS5.sv)).

![UARTIMWR](../0.doc/Wireguard/uart_imwr.png)

When the special communication mode is initiated, the UART FSM activates the `bus.vld` signal, thereby taking control of the bus and effectively pausing the CPU operation. This allows observation or modification of entire memory blocks in DMEM/CSR without the risk of the CPU making changes during that period. Therefore, we can safely say that accesses to DMEM/CSR are atomic. eduBOS5 stores wait for `dmem_rdy` (`STORE_WAITS_RDY=1`), so a CPU store issued during a UART transaction is held, not lost.

The C_BUSR command is used for reading from the bus, after which the UART FSM expects a 4-byte address from which it will read the data. This data can originate from either the DMEM or CSR address space. After reading the data from the bus, it is sent to the PC host byte by byte. The data is then followed by a checksum, which is calculated based over all received and transmitted bytes, starting from the address up to the read data:

```
CHECKSUM = ADDR[7:0] + ADDR[15:8] + ADDR[23:16] + ADDR[31:24] + DATA[7:0] + DATA[15:8] + DATA[23:16] + DATA[31:24]
```

![UARTBUSR](../0.doc/Wireguard/uart_busr.png)

The `C_BUSW` command is used for writing data to the bus. Upon receiving `C_BUSW`, the UART FSM expects a 4-byte address and a 4-byte data word to be written to the specified address. After the write-enable byte it holds the write on the bus until ready (the CPU may hold the bus for a moment), then responds with a checksum calculated in the same way as in the `BUSR` procedure. No ready within the timeout: `C_TOUT`, nothing written.

`C_TOUT` (`0x07`) ends the session (the bus goes back to the CPU; send no `C_EOP` after it). Besides the timeout, it answers at once an address that is neither DMEM nor CSR (`soc_pkg` `is_dmem`, `is_csr`, as `soc_fabric` decodes it): `C_BUSW` after the write-enable byte, nothing written; `C_BUSR` instead of the data. The host waits for each answer before it sends the next byte: bytes that come while the UART waits for the bus are dropped. A `C_BUSW` checksum of `0x07` cannot be told from `C_TOUT`; read the word back to be sure (`5.test/busw.UART.py` says so). A `C_BUSR` answer can: `C_TOUT` comes alone, the data with four more bytes. Changing the protocol to remove this would break existing hosts, so it stays.

![UARTBUSW](../0.doc/Wireguard/uart_busw.png)

It is important to note that immediately upon entering the special mode, the UART FSM takes control of the bus and effectively halts the CPU for the duration of the special communication mode. This allows multiple read/write transactions on the bus, which can be useful for implementing software-in-the-loop (SIL) co-emulation techniques.

## HW/SW Working Together as a Coherent System
The example is based on a capture of real Wireguard traffic, recorded and decoded using the Wireshark tool ([encrypted](https://gitlab.com/wireshark/wireshark/-/blob/master/test/captures/wireguard-ping-tcp.pcap) and [decrypted](https://gitlab.com/wireshark/wireshark/-/blob/master/test/captures/wireguard-ping-tcp-dsb.pcapng)). The experimental topology consists of four nodes:
- 10.10.0.2 - the end-user host at site A
- 10.9.0.1 - WireGuard peer A
- 10.9.0.2 - WireGuard peer B
- 10.10.0.1 - the end-user host at site B

![ExampleTopology](../0.doc/Wireguard/wireguard-fpga-muxed-Example-Topology.png)

To illustrate the operation of the system as a whole, we will follow the step-by-step passage of packets through the system in several phases:
- Sending a Handshake Initiation from peer A
- Receiving the Handshake Initiation on peer B and sending a Handshake Response back to peer A
- Receiving the Handshake Response on peer A
- Encryption and tunneling of the ICMP Echo Request packet (from host A to host B via peer A)
- Detunneling and decryption of the ICMP Echo Request packet (from host A to host B via peer B)

A packet is WireGuard for this peer only if it is IPv4 UDP to the device's own address and listen port, `wg_ip:wg_port` (CSR `csr.dpe.wg_ip` and `csr.dpe.wg_port`; the firmware sets them to the address of the port WireGuard listens on and its WireGuard port, default 51820, at boot and after `config network`). WireGuard traffic to any other address passes through the router like any other packet.

![Example1](../0.doc/Wireguard/wireguard-fpga-muxed-Example-1-A-Handshake-Initiation.webp)

1. The WireGuard Agent on peer A initiates the establishment of the VPN tunnel by generating the contents of the _Handshake Initiation_ packet.
2. The CPU transfers the _Handshake Initiation_ packet from RAM to the Rx FIFO via the CSR interface towards the data plane.
3. Once the entire packet is stored in the Rx FIFO, the Round Robin Multiplexer services the packet from the FIFO and injects it into the data plane pipeline.
4. In the first three cycles of the packet transfer, the Header Parser extracts important information from the packet header (including the destination IP address and type of WireGuard message) and supplements the extracted metadata to the packet before passing it along. The packet goes to peer B's address, not to this peer's own `wg_ip`, so the WireGuard/UDP Packet Disassembler and ChaCha20-Poly1305 Decryptor forward it without any further processing.
5. The IP Lookup Engine searches the routing table based on the destination IP address and determines the outgoing Ethernet interface, supplementing this information to the packet before forwarding it. Similar to the previous step, the WireGuard/UDP Packet Assembler and ChaCha20-Poly1305 Encryptor forward the packet without any additional processing.
6. Based on the accompanying metadata, the Demultiplexer directs the packet to the corresponding Tx FIFO (to _if1_).
7. Once the entire packet is stored in the Tx FIFO, it is dispatched to the MAC core of the outgoing interface _if1_, provided that the corresponding 1 Gbps link is active and ready.
8. The 1G MAC calculates the FCS on the fly, adds it to the end of the Ethernet frame, and sends it to peer B. It leaves the addresses as they are: the CPU wrote them.

![Example23](../0.doc/Wireguard/wireguard-fpga-muxed-Example-2-3-B-Handshake-Initiation-Response.webp)

9. On peer B, the 1G MAC receives the incoming Ethernet frame and calculates the FCS on the fly. If the frame is valid, it is forwarded to the Rx FIFO (from _if1_).
10. Once the entire packet is stored, the Rx FIFO signals the Round-Robin Multiplexer.
11. The Round-Robin Multiplexer services the packet from the FIFO and injects it into the data plane pipeline.
12. The Header Parser extracts important information from the packet header (including the destination IP address, UDP port and type of WireGuard message). The packet is UDP to `wg_ip:wg_port` and of type _Handshake Initiation_, so the WireGuard/UDP Packet Disassembler marks it for the control plane (`bypass_all`, `bypass_stage`, destination CPU). The ChaCha20-Poly1305 Decryptor forwards it without any further processing.
13. The IP Lookup Engine keeps that destination: a handshake to this peer needs no table search. Similar to the previous step, the ChaCha20-Poly1305 Encryptor and the WireGuard/UDP Packet Assembler forward the packet without any additional processing.
14. Based on the accompanying metadata, the Demultiplexer directs the packet to the corresponding Tx FIFO (toward the CPU).
15. Once the entire packet is stored in the Tx FIFO, the CPU transfers the packet from the FIFO to RAM via the CSR-based interface and hands it over to the WireGuard Agent for further processing.
16. The WireGuard Agent processes the _Handshake Initiation_ request and generates the _Handshake Response_.
17. The Routing DB Updater updates the routing table per the WireGuard Agent's instructions (adding the peer's IP address and WireGuard-related data).
18. The CPU updates the registers from which the data plane reads the routing table and the corresponding cryptographic keys via the CSR interface.
19. The CPU transfers the _Handshake Response_ packet from RAM to the Rx FIFO (to the data plane) via the CSR interface.
20. The Round-Robin Multiplexer services the packet from the FIFO and injects it into the data plane pipeline.
21. The Header Parser extracts important information from the packet header (including the destination IP address and type of WireGuard message) and supplements the extracted metadata to the packet before passing it along. The packet goes to peer A's address, not to this peer's own `wg_ip`, so the WireGuard/UDP Packet Disassembler and ChaCha20-Poly1305 Decryptor forward it without any further processing.
22. The IP Lookup Engine searches the routing table based on the destination IP address and determines the outgoing Ethernet interface, supplementing this information to the packet before forwarding it. Similar to the previous step, the WireGuard/UDP Packet Assembler and ChaCha20-Poly1305 Encryptor forward the packet without any additional processing.
23. Based on the accompanying metadata, the Demultiplexer directs the packet to the corresponding Tx FIFO (toward _if1_).
24. Once the entire packet is stored in the Tx FIFO, it is dispatched to the MAC core of the outgoing interface _if1_, provided that the corresponding 1 Gbps link is active and ready.
25. The 1G MAC calculates the FCS on the fly, adds it to the end of the Ethernet frame, and sends it to peer A. It leaves the addresses as they are: the CPU wrote them.

![Example4](../0.doc/Wireguard/wireguard-fpga-muxed-Example-4-A-Handshake-Response.webp)

26. On peer A, the 1G MAC receives the incoming Ethernet frame and calculates the FCS on the fly. If the frame is valid, it is forwarded to the Rx FIFO (from _if1_).
27. Once the entire packet is stored, the Rx FIFO signals the Round-Robin Multiplexer.
28. The Round-Robin Multiplexer services the packet from the FIFO and injects it into the data plane pipeline.
29. The Header Parser extracts important information from the packet header (including the destination IP address, UDP port and type of WireGuard message). The packet is UDP to `wg_ip:wg_port` and of type _Handshake Response_, so the WireGuard/UDP Packet Disassembler marks it for the control plane (`bypass_all`, `bypass_stage`, destination CPU). The ChaCha20-Poly1305 Decryptor forwards it without any further processing.
30. The IP Lookup Engine keeps that destination: a handshake to this peer needs no table search. Similar to the previous step, the ChaCha20-Poly1305 Encryptor and the WireGuard/UDP Packet Assembler forward the packet without any additional processing.
31. Based on the accompanying metadata, the Demultiplexer directs the packet to the corresponding Tx FIFO (toward the CPU).
32. Once the entire packet is stored in the Tx FIFO, the CPU transfers the packet from the FIFO to RAM via the CSR-based interface and hands it over to the WireGuard Agent for further processing.
33. The WireGuard Agent processes the _Handshake Response_.
34. The Routing DB Updater updates the routing table per the WireGuard Agent's instructions (adding the peer's IP address and WireGuard-related data).
35. The CPU updates the registers from which the data plane reads the routing table and the corresponding cryptographic keys. The session is now officially established, and the exchange of user data over the encrypted VPN tunnel can commence.

![Example5](../0.doc/Wireguard/wireguard-fpga-muxed-Example-5-A-Transfer-Data.webp)

36. On peer A, an end-user packet (_ICMP Echo Request_) arrives via the _if2_ Ethernet interface. The 1G MAC receives the incoming Ethernet frame and calculates the FCS on the fly. If the frame is valid, it is forwarded to the Rx FIFO (from _if2_).
37. Once the entire packet is stored, the Rx FIFO signals the Round-Robin Multiplexer.
38. The Round-Robin Multiplexer services the packet from the FIFO and injects it into the data plane pipeline.
39. The Header Parser extracts important information from the packet header (including the destination IP address and protocol type) and supplements the extracted metadata to the packet before passing it along. Now, knowing the protocol type (ICMP), the WireGuard/UDP Packet Disassembler and ChaCha20-Poly1305 Decryptor forward the packet without any further processing.
40. The IP Lookup Engine searches the routing table based on the destination IP address and determines the target WireGuard peer and the outgoing Ethernet interface, supplementing this information to the packet before forwarding it.
41. Based on the information about the target peer and the corresponding key, the ChaCha20-Poly1305 Encryptor encrypts the packet and adds an authentication tag.
42. The WireGuard/UDP Packet Assembler adds WireGuard, UDP, IP, and Ethernet headers filled with the appropriate data to the encrypted packet and forwards it.
43. Based on the accompanying metadata, the Demultiplexer directs the packet to the corresponding Tx FIFO (toward _if1_).
44. Once the entire packet is stored in the Tx FIFO, it is sent to the MAC core of the outgoing interface _if1_, provided that the corresponding 1 Gbps link is active and ready.
45. The 1G MAC calculates the FCS on the fly, which it ultimately appends to the end of the Ethernet frame, and then sends it to peer B. The addresses are the assembler's: the peer's MAC from the cryptokey table, this device's as source.

![Example6](../0.doc/Wireguard/wireguard-fpga-muxed-Example-6-B-Transfer-Data.webp)

46. On peer B, the 1G MAC receives the incoming Ethernet frame and calculates the FCS on the fly. If the frame is valid, it is forwarded to the Rx FIFO (from _if1_).
47. Once the entire packet is stored, the Rx FIFO signals the Round-Robin Multiplexer.
48. The Round-Robin Multiplexer services the packet from the FIFO and injects it into the data plane pipeline.
49. The Header Parser extracts important information from the packet header (including source/destination IP addresses and the type of WireGuard message) and supplements the extracted metadata to the packet before passing it along.
50. The packet is UDP to `wg_ip:wg_port` and of type _Transport Data_, so the WireGuard/UDP Packet Disassembler knows that it is intended for this peer. It finds the session from the packet's receiver index ([below](#receiver-index-from-a-wireguard-packet-to-its-peer)) and forwards the packet, with that peer, for further processing. An unknown or stale index drops the packet.
51. The ChaCha20-Poly1305 Decryptor decrypts the packet and, after verifying the authentication tag, forwards it further.
52. The IP Lookup Engine now receives the decrypted plaintext user packet (_ICMP Echo Request_). After searching the cryptokey routing table based on the source IP address of the decrypted plaintext packet, a decision is made to accept or reject the packet. If the packet correspondingly routes, it is forwarded: the source's route must be encrypted and lead to the same peer the packet was decrypted for. Otherwise it is dropped. Its route goes out of _if2_ as it is, so the IP Lookup Engine gives it the end-user host's MAC as destination and the port's as source ([Neighbor Table](#neighbor-table-from-a-route-to-a-mac)).
53. Based on the accompanying metadata, the Demultiplexer directs the packet to the corresponding Tx FIFO (toward _if2_).
54. Once the entire packet is stored in the Tx FIFO, it is sent to the MAC core of the outgoing interface _if2_, provided that the corresponding 1 Gbps link is active and ready.
55. The 1G MAC calculates the FCS on the fly, which it ultimately appends to the end of the Ethernet frame, and then sends it to the end-user host of peer B.

### Receiver Index: From a WireGuard Packet to Its Peer

Every WireGuard data message names its session by a 32-bit _receiver index_: the index the receiving peer chose for itself during the handshake. In step 50, the data plane must find the session's keys from that index alone, at line rate.

The firmware and the hardware split the work:

- **Firmware (handshake):** for a new session it picks a free entry `e` (1 to 63; entry 0 is not used) of the cryptokey table, and its own index as random upper 26 bits with `e` in the low 6 bits: `local_id = (random() & ~0x3F) | e`. It writes the session (keys, `local_id`, the peer's index, addresses) to entry `e` over the CSR, and sends `local_id` in its handshake message. The handshake firmware (`2.sw/app/wg_session.c`) does this. Entries written by hand over the CLI (`config cryptokeys`) get their own entry as peer tag and must follow the same rule, as the [lab setup](../5.test/README.md) does (entry 1, Local ID `CCBACA01` and `CCBACA41`).
- **Hardware (every data packet):** the disassembler takes the entry from the low 6 bits of the packet's receiver index, reads it, and compares all 32 bits with the entry's `local_id`. A match gives the peer to the decryptor; a mismatch (a stale session, an unknown or forged index) drops the packet. WireGuard packets are IPv4 UDP to the device's address and listen port (`csr.dpe.wg_ip`, `csr.dpe.wg_port`, default 51820). Handshake messages (types 1 to 3) go to the CPU untouched.
- **Hardware (keepalives, [#92](https://github.com/chili-chips/wireguard-fpga/issues/92)):** a keepalive is a data message with an empty payload: the tag alone, outer IPv4 length 60, 74 bytes. The core gives no plaintext for it, so it never goes there. With a matching index the disassembler sends it to the CPU untouched (`bypass_all`, `tid` = its entry), and the firmware checks its tag and counter ([Keepalives](../2.sw/README.md#keepalives)). The disassembler knows it by its IPv4 length (beat 1) and decides one beat later than for data, at its last beat; data packets lose no clock. Malformed ones never reach the CPU: an IPv4 length of 60 with a frame of another size is dropped there; the tag alone under another IPv4 length is dropped by the decryptor.
- **Hardware (after decryption):** the IP lookup routes the plaintext packet by its destination, and also looks up its source. The source route must be encrypted and its `peer_idx` must be the peer tag of the entry the packet was decrypted with, else the packet is dropped (WireGuard's AllowedIPs, step 52). The tag (`local_port.tag`, bits 21:16) is the entry the peer's routes point at, the same in all of its entries, so a packet on its next or old session ([Session pool](../2.sw/README.md#session-pool)) passes too. The decryptor puts it in the packet's `tid`.

Why this way:

- **One read, one compare.** No search over 64 entries.
- **Indices look random on the wire,** as WireGuard intends: an observer cannot count sessions or link them across rekeys.
- **Rekeys overlap.** The new session gets another entry, so old and new keys both decrypt until the firmware retires the old entry ([session pool](../2.sw/README.md#session-pool)). The routes point at one of them: the source check above drops what the other decrypts. With all 63 entries in use, the firmware rekeys in place.

**Valid bit ([#105](https://github.com/chili-chips/wireguard-fpga/issues/105)).** Bit 24 of word 0 (`local_mac_47_32.valid`) says the entry holds a session. Clear, the data plane uses none of it: the encryptor drops its packets but still counts them in `send_cnt` (the firmware's cue for a handshake), the decryptor drops its data before the core with its window kept, and the disassembler matches none of its indices. The firmware clears it before it writes a key word and sets it last, so a packet that sees it set sees a whole key, also when the data plane did not drain (the boot's clear, `ck_reset`). The bit lives in the RAM of word 0's byte 3, read for all three blocks in the same read as the keys; the table's RAMs start zero (their initial value, the LUTRAM's INIT), so every entry starts invalid. A reset keeps the table; the firmware clears it at boot. A SIM_ONLY assertion in `lkup_peer_table` checks that no key word is written while its entry is valid. An all-zero key still counts as no session (a backstop). `csr.dpe_drops.tx_nosession` and `rx_nosession` count the drops.

Each entry has a key per direction: the encryptor uses `encrypt_key` and `send_cnt` (and writes the counter back after each packet; an entry that is not valid, or whose `encrypt_key` is all zero, has no session, so the encryptor drops its packets but still counts them in `send_cnt`, which tells the firmware to start a handshake), the decryptor `decrypt_key` and the replay window: `recv_cnt`, the highest counter accepted, and `recv_win`, a 64-bit bitmap whose bit i is set when counter `recv_cnt` - i was seen (WireGuard paper 5.4.6, [#79](https://github.com/chili-chips/wireguard-fpga/issues/79)). The decryptor drops a frame whose counter was seen, lies 64 or more below `recv_cnt`, or reaches `REJECT_AFTER_MESSAGES` (2^64 - 2^13 - 1), before it reaches the core; it writes the window back only after the frame's tag checked out. A keepalive's counter goes into the same window, by the firmware, under the pause/drain handshake. The firmware zeroes both at install: nothing seen. A key goes in as eight words, `*_key_255_224` first; key byte 0 (the first byte of the 32-byte key) is bits 7:0 of `*_key_31_0`. So a key stored as a byte array is written word by word from its end, not copied as it lies in memory.

**Where the table lives.** 64 entries of 32 words (an entry is `addr[12:7]` of the CSR address). The CPU writes and reads it over the CSR. In the data plane, the encryptor and the decryptor each read a whole entry at the start of a packet, the disassembler reads `local_id` for every WireGuard packet, the encryptor writes `send_cnt` back and the decryptor the replay window. Three ways to hold it:

| | Pros | Cons |
|---|---|---|
| **Flip-flops** | Any number of readers, simplest RTL | 61k flip-flops, about a quarter (23%) of the XC7A200T's 269,200, and wide read multiplexers that hurt timing |
| **Block RAM** | One or two BRAM36, hardly any LUTs | Two ports for four users (CPU, encryptor with its write-back, decryptor, disassembler): arbitration, and a clocked read where the disassembler wants a combinational one |
| **Distributed RAM (LUTRAM)** | A write port and as many read ports as needed, combinational read, small | LUTs: about 2.6k for the table |

LUTRAM was selected. Each word is stored once, in a 64-entry RAM beside the block that reads it: the addresses, `encrypt_key` and `send_cnt` at the encryptor; `decrypt_key`, `recv_cnt` and `recv_win` at the decryptor; `local_id` at the disassembler. The CSR writes reach every RAM, a byte at a time, and reads back through a second read port. No data-plane block ever waits and no arbitration is needed (a CPU write to a counter in the clock of its write-back is posted to the next clock). Yosys mapped the table, then of 30 words, to about 1.9k LUTs as RAM and 0.7k as logic: about 2% of the XC7A200T's LUTs.

### Neighbor Table: From a Route to a MAC

A routed packet must go to the MAC of its next hop ([#82](https://github.com/chili-chips/wireguard-fpga/issues/82)). A decrypted packet comes out of the decryptor with the outer Ethernet header, this device's MAC as destination; a plain packet keeps its sender's header. The 1G MAC sends a frame as it is. So the IP Lookup Engine (`lkup_egress`) writes the addresses:

- **The next hop.** A route has a `gateway` (`csr.routing_table.entry.gateway`, 0: directly connected). The next hop is the gateway, or else the packet's IPv4 destination.
- **Free routes.** A routing entry takes part only when its `valid` bit is set (`dst` register, bit 8; a flop, clear after reset). No prefix and mask can say "nothing": 0/0 matches every address, so before the bit an unwritten entry caught everything after it.
- **The table.** `csr.neighbor_table`: 64 entries of IPv4 address, MAC, a valid and a pending bit, 2-way set associative ([#94](https://github.com/chili-chips/wireguard-fpga/issues/94)): 32 sets of 2 ways (`set[0..31].way[0..1]`). The neighbor with address `a` is in set `a[4:0]`, in the way the firmware picks; the address is the tag. The lookup reads both ways of the next hop's set and compares both tags in the same clock. Addresses and MACs are LUTRAM, a 32-entry RAM per way (a write port, the CPU's read port, the lookup's), the valid and pending bits flops, clear after reset. The firmware fills it from ARP, under the pause/drain handshake ([Ports, ARP and the neighbor table](../2.sw/README.md#ports-arp-and-the-neighbor-table)).
- **Hit.** A frame routed out of an Ethernet port as it is (not encrypted, IPv4, not `bypass_all`) gets the neighbor's MAC as destination and its port's MAC (`csr.ethernet[n].mac`, one per port: each port is an interface of its own) as source: bytes 0 to 11 of its first beat, in the lookup's buffer.
- **Miss.** No valid entry with that address in either way: the frame goes to the CPU as it is (decrypted, with its peer in `tid`, [#97](https://github.com/chili-chips/wireguard-fpga/issues/97)). The firmware drops it, sends an ARP request and marks a way of the set pending (valid word bit 1; the way its answer will take, when one holds no neighbor in use).
- **Pending.** Frames to a pending address are dropped in the lookup, so a burst to a host with no MAC yet does not flood the CPU's FIFO. The answer writes the entry valid; with no answer in 3 s the firmware clears it, and the next frame reaches the CPU again.
- **Not rewritten.** Encrypted packets (the assembler builds their header from the cryptokey table), packets to the CPU, `bypass_all` frames, anything not IPv4.
- **Ingress.** A frame in from an Ethernet port is routed only if sent to that port's MAC. To a group address (broadcast, multicast) it goes to the CPU; to another host's MAC it is dropped. A decrypted frame keeps the outer header its peer sent: to a group or another host's MAC it is dropped too, checked before its source, so it never reaches the CPU in the clear without the AllowedIPs check. The firmware no longer bridges eth1 and eth2.
- **Our own addresses.** IPv4 to one of the ports' addresses (`csr.eth_ip`, the firmware writes them; 0: none) goes to the CPU, whatever the routes say. Without it, a frame to us that only a default route through a gateway covers would go back out to that gateway. A decrypted one is dropped after its source check (`own`), but for a ping (below): the device serves nothing else through the tunnel.
- **Pings through the tunnel ([#97](https://github.com/chili-chips/wireguard-fpga/issues/97)).** A decrypted ICMP echo request (IPv4 IHL 5, not a fragment, type 8 code 0) to one of our addresses goes, past its source check, to the CPU with `tid` = its peer (the entry's tag), at most 1000 a second, a burst of 16 (a token bucket of its own, `lkup_pkg::ECHO_RATE_*`); over it, dropped (`own`). The only other decrypted frame the CPU gets is one whose next hop has no MAC yet (the Miss above): it too carries its peer in `tid`, and the firmware only asks for that MAC (ARP) and drops it. Every other frame that leaves the lookup neither `bypass_all` nor encrypted has `tid` 0, so the CPU knows a decrypted frame by its `tid` (with `bypass_stage` set: not the encryptor's), and answers the echo only into the tunnel ([2.sw](../2.sw/README.md#pings-through-the-tunnel)). The reply comes from the CPU with that `tid` (`csr.cpu_fifo.rx.control.tid`; `dpe_mux` passes the CPU port's `tid`, an Ethernet port's is 0): a CPU frame with a `tid` (pinned) goes on only when its destination's route is encrypted to that peer, checked in `SRC` as a decrypted frame's source is; anything else, also no IPv4 or to us, is dropped (`src`), and so is a `bypass_all` CPU frame with a `tid`. Entry 0 is never a peer: no receiver index of entry 0 matches (nothing decrypts under it), the encryptor treats it as no session, and a decrypted frame tagged 0 is dropped (`src`). So the reply goes back encrypted to the peer that pinged, never out in the clear, also when a route changed after the request. The CPU FIFOs carry `tid` (`ID_ENABLE`) as a 6-bit cryptokey entry and `tkeep` as a 4-bit byte count (0: a full beat); `rx_fifo` also drops `tuser.src` (the multiplexer sets it), so its word is 144 bits, four 36-bit RAMB18s. `tx_fifo` keeps all of `tuser` (into the CPU `dst` is the CPU or a broadcast): 147 bits, five RAMB18s (see `cpu_fifo.sv`). No clock on the data path: 217/316/207 clocks per 1420-byte frame, as before.
- **Drops, counted.** `csr.dpe_drops` counts the frames the data plane drops, by reason: `l2` (ingress), `pending`, `src` (a decrypted frame's inner source not its peer's, or not IPv4; a pinned CPU frame whose route is not to its peer), `own` (decrypted, to us: not a ping, or over the ping bucket), `ttl` (below), `csum` (a bad IPv4 header checksum or total length, below), `opts` (IPv4 options longer than the lookup checks, below), and from the encryptor and the decryptor `tx_nosession`, `rx_nosession` (an entry without a session, [#105](#receiver-index-from-a-wireguard-packet-to-its-peer)). Free-running 32-bit counters from reset, wrapping; the firmware's `show drops` shows them since its last `clear drops`.
- **Time.** The lookup takes a clock after the route (state `NBR`). A decrypted packet does it in the clock of its source check (`SRC`), so neither direction through the tunnel loses a clock; a plain routed frame takes one more. Whether a route has a gateway is a flop set when the gateway is written, so the next hop is a 2-way select after the gateway's LUTRAM read. The route lookup takes the address in two halves, as the beats bring them: the upper halves of the 64 compares are registered with beat 1; with beat 2 come the lower halves and the first match (a balanced tree of 2-way picks), its action and index registered too (the gateway a LUTRAM read at that index), so `DECIDE` decides from flops. The inner source follows a clock behind (beat 2, then `DECIDE`), its answer there in `SRC`: no clock lost, 217/316/207 clocks per 1420-byte frame as before. In one clock, compares, select and decisions missed 80 MHz by 3 ns; with only the compares registered, select and decisions were still 25 LUT levels, the worst `bus_cpu.clk` path ([#99](https://github.com/chili-chips/wireguard-fpga/issues/99)). Now 11 (Vivado, `lkup_egress_top` out of context at 12.5 ns: WNS +0.90 ns, 5.5k LUTs). The gateways are read at the registered index, not at the pick tree's: in the full design that RAM address was the worst egress path (-3.1 ns).
- **TTL ([#93](https://github.com/chili-chips/wireguard-fpga/issues/93)).** IPv4 routed on, out of one Ethernet port or into the tunnel, leaves with its TTL 1 lower and its header checksum updated (RFC 1624, `net_pkg::ipv4_csum_ttl_dec`): plain, decrypted, and the inner packet before the encryptor (the outer header has a TTL of its own, 64). A hairpin is decremented once. The new bytes are computed as beat 1 comes in and written into the buffered beat 1 while beat 0 leaves: no clock added (217/316/207 clocks per 1420-byte frame, as before). With TTL 0 or 1 a plain packet goes to the CPU as it is, also one for the tunnel (Linux checks the TTL before WireGuard), and the firmware answers with an ICMP Time Exceeded ([Time Exceeded](../2.sw/README.md#time-exceeded)); a token bucket caps them at 1000 a second, a burst of 16 (`lkup_pkg::TTL_RATE_*`), the rest dropped (`ttl`). A decrypted one is dropped (`ttl`): never to the CPU in the clear. Untouched: `bypass_all`, whatever goes to the CPU (to us, a group, no route, a route to the CPU, a next hop without a MAC: the firmware tells that one from an expired TTL by its TTL), a route to several ports, and what the CPU sends. IPv4 here is EtherType IPv4, version 4 and IHL 5 to 8; IHL 9 to 15 in from a port is dropped (`opts`, below); anything else takes the default route (the CPU drops it), decrypted it is dropped (`src`).
- **Header checksum ([#106](https://github.com/chili-chips/wireguard-fpga/issues/106)).** The packets the TTL step routes on (plain, decrypted, the inner packet into the tunnel) must carry a right IPv4 header checksum and a total length that holds the header (RFC 1812 5.2.2). Else, or with a header the frame cuts short, it is dropped and counted (`csum`) before its TTL counts: never forwarded, never decremented, no Time Exceeded. The egress lookup sums the header's words as the beats come in (`net_pkg::ipv4_hdr_sum`, one adder tree for beats 0 to 2) and folds the carries in its decision clock: no clock added (217/316/207). Options are summed too: a header of IHL 6 to 8 ends in the three beats the lookup buffers. A longer one (IHL 9 to 15) cannot be checked before the decision: in from a port, plain or decrypted, it is dropped and counted (`opts`), also one to us, not forwarded unchecked. The frame length is not compared with the total length (the lookup decides before the frame ends). Not checked here: what goes to the CPU (to us with IHL 5 to 8, a group, no route; a next hop without a MAC is reached only after the check); the firmware checks every header it acts on ([2.sw](../2.sw/README.md#time-exceeded)).

Why this way:

- **One read and compare per way,** two at once, as for the receiver index: no search over 64 entries, no CAM.
- **Small.** About 0.7k LUTs and 0.2k flops (Yosys `synth_xilinx` of `lkup_egress`), 0.5% of the XC7A200T's LUTs; the routes' gateways are LUTRAM too ([`ip.lkup`](ip.lkup/README.md)).
- **No hash.** Neighbors on one subnet differ in their last bits, so `a[4:0]` spreads them.
- **Two ways ([#94](https://github.com/chili-chips/wireguard-fpga/issues/94)).** Direct-mapped on `a[5:0]`, two neighbors whose addresses shared those bits (`.5` and `.69`) took turns in one entry, each turn a dropped packet, an ARP and a data-plane pause. Now they share a set, one in each way, and both hit. The firmware picks the way to replace: the one that holds the address, else free, stale, pending, then of two in use the one that is no route's gateway, the older ([2.sw](../2.sw/README.md#the-neighbor-table)). Only a third next hop in a set of two in use takes turns, as before: the firmware asks at most once a second per next hop and keeps the ways in use against unasked ARPs. Same 64 entries and LUTRAM: Yosys maps the two 32-entry ways to 40 `RAM32M` (160 LUTs, as the 80 `RAM64X1D` of one 64-entry table), the second tag compare and the MAC select add no LUT to speak of (6871 LUTs of logic in `lkup_egress`, 6869 before), and no clock (217/316/207 per 1420-byte frame).

### Ethernet Port Without Link

The DPE's output demux sends a frame on only when every port it goes to takes it (a broadcast goes to all four), and the pause/drain handshake waits for the whole DPE. So one port that takes nothing would hold every port and every table write. Each port therefore drops what it cannot send, and counts it:

- **TX FIFO full:** the TX frame FIFO (`eth_mac_1g_gmii_fifo`, Alex Forencich's `axis_async_fifo`) drops a frame that finds it full (`DROP_WHEN_FULL`), instead of holding its input. This covers a slow or stalled link.
- **No TX clock:** with no link the speed detect reads 10 Mb/s, so the TX clock mux is on the PHY's MII TX clock (`eN_txc`), which the PHY may stop. The FIFO's write side may then sit in the TX clock's reset (after a switch of the mux, which a stopped clock cannot end): the FIFO then still takes every beat and drops the frame (a frame cut by that reset too; its start never leaves the FIFO), so its input never waits on the TX clock. A detector in the logic clock (`tx_clk_ok`: a 3-bit count in the TX clock, synchronized, no edge for 1024 clocks = 12.8 µs) tells `eth_mac` to drop whole frames before the FIFO, until the clock runs again.
- **Re-link at 1000 Mb/s:** the PHY then drives no TXC, and a clock mux without `IGNORE` (the former `BUFGMUX_CTRL`) lets go of a clock only after that clock's high phase (UG472): it stayed on the stopped TXC, and the port sent nothing until the bitfile was reloaded. `gmii_phy_if` now has a `BUFGCTRL` with `IGNORE1` high, which leaves TXC at once (`IGNORE0` stays low: the GTX clock always runs). A switch to or from TXC may then cut a pulse short, so `gmii_phy_if` holds the TX side in reset for 1024 ns across each switch. The select changes 512 ns into it, more than a period of the slowest TXC (400 ns), so a running TXC clocks the reset in first; a stopped one is left after the same 512 ns. Frames sent to the port in that reset (about 1 µs at 1000 Mb/s, 3 µs at 10 Mb/s: the reset ends on TX clock edges) are dropped and counted, so a few TX drops right after a link comes up or changes speed are normal.
- **Counted:** `csr.eth_drops[k].tx` (free-running) counts them all, also the frames a TX reset (the clock switch) wipes from the TX FIFO or cuts on the pins: the TX `axis_async_fifo` (`COUNT_FLUSH`) counts frames committed less frames whole on the pins (the MAC's `tx_frame_done`, its count crossing gray-coded), and a reset ends `gmii_tx_en` at once, so each frame is whole on the pins or counted, once (up to 2 a clock: `incrvalue`). `csr.ethernet[k].status.tx_clk` shows the detector. The firmware's `show ports` and `show drops` print them.
- **Bench:** `4.sim/rtl/eth_tx_stall`: the demux and four `eth_mac`, port 1 with no clocks. 300 broadcast frames: ports 2 to 4 send all, port 1 drops all, nothing is held; then port 1's clocks start and it sends; then 300 frames back to back to port 1 at 10 Mb/s: the FIFO full drops some, holds nothing; then port 1's TXC stops in a frame, its FIFO full: the other ports send on, port 1 drops and counts, nothing is held, and when TXC runs again it sends on (the cut frame comes out whole in the bench: its clock only paused); then the cable pulled at 10 Mb/s and a link at 1000 Mb/s with no TXC: the port must leave the stopped TXC and send (with a `BUFGMUX_CTRL` it stays dead); then speed changes with TXC running, each short pulse on the TX clock checked to come in reset, and each switch away from a running clock to come after the TX side saw its reset; then the cable pulled at 1000 Mb/s in the middle of a slow frame to port 1, TXC stopped: the mux goes to the stopped TXC and the TX side stays in reset, yet the demux takes the frame and 10 more, port 1 drops them, and after a re-link it sends whole frames only. Then 20 frames queued at 10 Mb/s and a link at 1000 Mb/s: each is whole on the pins or counted; a re-link in a slow frame to port 1, the reset coming and going in it (with a beat in the reset, and with none): nothing of it goes out, counted once; and broadcast frames across four speed changes: whole plus counted equals sent. Each frame on port 1's pins is checked whole (FCS and data) or cut by a TX reset. Before the fix the demux stopped after 129 frames.

### Random Numbers: Ring Oscillators

WireGuard needs secret random numbers: ephemeral keys, receiver indices, the cookie secret. They come from [`ip.infra/trng`](ip.infra/trng/README.md) ([#2](https://github.com/chili-chips/wireguard-fpga/issues/2)), a true random number generator built from fabric logic, with no special primitive.

- **Source:** two banks, A and B, of 8 free-running ring oscillators each: a LUT2 NAND (enable) plus a chain of LUT1 inverters. Each ring length is a different odd prime (3 to 59), so no two rings lock to each other.
- **Sampling:** each ring is sampled by its own flop on the 80 MHz system clock, and the 8 samples of a bank are XORed. The entropy is the rings' phase jitter, gathered over 200 ns between samples: 5 Msample/s per bank.
- **Why not the Ethernet RX clocks:** they are recovered from the link partner's signal, so an attacker on the wire sets their phase.
- **Health tests in hardware**, per bank, on every sample (SP 800-90B 4.4): the Repetition Count Test (fails at 81 equal samples) and the Adaptive Proportion Test (824 of a 1024-sample window). A startup test of one full window comes first. A failure latches until `enable` goes to 0.
- **Claim:** 0.5 bit of min-entropy per sample per bank. It is a design assumption, still to be measured on hardware (raw mode, NIST `ea_non_iid`).
- **Hardware does no conditioning.** The firmware ([`random.c`](../2.sw/app/random.c)) hashes 1024 samples per bank into a seed with BLAKE2s, and runs a ChaCha20 DRBG from it.
- **CSR:** `csr.trng` (0x094 to 0x0A7): `ctrl`, `status`, `data` (16 samples of each bank, interleaved), and `rct_max` and `apt_max` for the margin.
- **Cost:** about 505 LUTs (438 in the rings) and 221 flops.
- **Tools:** Vivado needs no XDC: the `allow_combinatorial_loops` attribute makes DRC report the rings as warnings (LUTLP-2). nextpnr needs `--ignore-loops`.
- **Simulation:** under `SIM_ONLY`, each bank is a seeded xorshift32, or with `+trng_rings=1` the rings themselves, each stage a `#` delay with jitter (about 130× slower, for the unit bench). `status.impl` reads 2, so the firmware knows the numbers are not random. Bench: [`4.sim/rtl/trng`](../4.sim/rtl/trng).

### Flash and Real-Time Clock

WireGuard's handshake timestamps must only grow, also across a reboot, and the board has no battery-backed clock ([#30](https://github.com/chili-chips/wireguard-fpga/issues/30)). The firmware keeps a high-water mark in the configuration flash ([`2.sw/README.md`](../2.sw/README.md#timestamps-across-a-reboot)), and below it two copies of the saved configuration (key pair, network, peers, routes: [#4](https://github.com/chili-chips/wireguard-fpga/issues/4), [Configuration in flash](../2.sw/README.md#configuration-in-flash)), all in the top 24 KiB, far above the bitstream. The hardware:

- **[`ip.infra/rtc.sv`](ip.infra/rtc.sv), `csr.rtc` (0x100):** 64-bit seconds and nanoseconds on the 80 MHz system clock, 12.5 ns a clock. 0 at reset; `ctrl.load` sets it. Reading `nsec` latches the seconds, so a read is atomic.
- **[`ip.infra/flash_spi.sv`](ip.infra/flash_spi.sv), `csr.flash` (0x140):** x1 SPI at 10 MHz (`HALF_CLKS` 4; the co-simulation sets 2 through top's `FLASH_HALF_CLKS`: 20 MHz, the least MISO's timing takes), mode 0. The CPU drives chip select and sends a byte at a time (`tx`), or four back to back with SCK running on (`tx4`, read in `rx4`, [#4](https://github.com/chili-chips/wireguard-fpga/issues/4)): a read streams at the SPI clock, one CPU access per four bytes; the firmware speaks the flash commands ([`flash.c`](../2.sw/app/flash.c)).
- **[`fpgatech_lib/XILINX/fpga_startup.sv`](fpgatech_lib/XILINX/fpga_startup.sv):** the flash clock is the dedicated CCLK pin, which only STARTUPE2 reaches. STARTUPE2 drops the first three clocks after configuration, so the controller sends 8 with the flash deselected, then sets `ready`.
- **Pins:** `qspi_cs` T19, `qspi_d0` P22 (MOSI), `qspi_d1` R22 (MISO), `qspi_d2` P21 and `qspi_d3` R21 held high (W#, HOLD#).
- **Bench:** [`4.sim/rtl/flash_spi`](../4.sim/rtl/flash_spi), with a flash model ([`4.sim/models/spi_flash_model.sv`](../4.sim/models/spi_flash_model.sv)), also in the co-simulation.

### On-Chip Debug: fpgacapZero

We use [fpgacapZero](https://github.com/lcapossio/fpgacapZero) (fcapz, Apache-2.0) instead of Vivado's closed-source ChipScope ILA: an embedded logic analyzer in plain Verilog, read out over JTAG (BSCANE2), so it builds with both Vivado and openXC7. The old ILA block (`MARK_DEBUG`, `u_ila_0`) is gone from `top.xdc`.

- **openXC7 check (2026-12-09, fCAPZ `main` at `f7ad9bf`, Yosys and nextpnr main):** an 8-bit, 1024-sample ELA (`fcapz_ela_xilinx7`) takes one BSCANE2, one RAMB18E1, 1453 LUTs and 1302 flip-flops, routes, meets 100 MHz on its sample clock (139 MHz) and assembles to a bitstream. Not yet tried on the board.
- **Host:** OpenOCD or Vivado's hw_server; captures export to VCD, which opens in WaveCrux.
- **Use:** instantiate `fcapz_ela_xilinx7` on the signals of interest, with a `create_clock` on its JTAG clock; it is not in `top.sv` by default.

### Build Choices: top_pkg

[`top_pkg.sv`](top_pkg.sv) holds the choices a build makes, and `top.sv`'s parameters default from it (a bench can still set them, `-G`). `soc_pkg` stays the shared infrastructure contract with the other repositories; `dpe_pkg` keeps the DPE's own options (`DPE_PASS_AHEAD`, `DPE_OVERLAP`, `DPE_VERIFY_BEATS`).

- **Version:** `REV_MAJOR.REV_MIDDLE.REV_MINOR`, read back in `csr.hw_version`; the firmware prints it at boot and with `version`.
- **Feature switches**, the safe setting by default, with their pros and cons at the declaration:
  - `TOP_STREAM_DECRYPT` (off): streaming decrypt. The decryptor sends a packet's plaintext as the core decrypts it, before the Poly1305 tag is checked; only the frame's last beat waits for the verdict. A bad-tag frame is sent whole, marked `tuser.bad` on its last beat, and every exit drops it: the Ethernet TX FIFO and the CPU's FIFO are frame FIFOs, and a frame routed back into the tunnel leaves the encryptor marked too, so a forged packet never gets a valid tag. The replay window moves only on a good tag. Gain: lower latency (see the [Performance Analysis](../README.md#performance-analysis)). Risks: plaintext of an unauthenticated packet travels the data path; an exit that streams (a cut-through FIFO, a new port) would send the whole unauthenticated plaintext, ended with GMII TX_ER (`4.sim/rtl/gmii2gmii_test`, `TX_FRAME_FIFO=0`), which cut-through switches forward, sniffers see and the link partner counts as a receive error; mixed traffic gets slower (the decryptor holds its output until each tag is checked); it deviates from WireGuard's reference behaviour. It needs the core built with `build.py --decrypt-stream` (`soc/chacha20poly1305_encrypt_decrypt_shared.stream.v.gz`) in `top.filelist` and, for Vivado, `hw_build.Vivado/wireguard.xpr`; `csr.hw_cfg.stream_decrypt` tells the firmware.
  - fCAPZ: no switch, as nothing selects the ELA today ([On-Chip Debug](#on-chip-debug-fpgacapzero)).
- **CPU options:** `TOP_CPU_USE_HW_MUL`, `TOP_CPU_STORE_WAITS_RDY`, `TOP_CPU_EN_COUNTERS`, `TOP_CPU_WAIT4REGS` (eduBOS5's; `soc_cpu.PICORV32.sv` maps them; a 3-stage pipeline is an error there). `TOP_CPU_WAIT4REGS` is 0, the 2-stage pipeline; 1 selects the 3-stage one.
- **Peripherals:** the UART's timeout and RX FIFO, the flash's SCK.
- **Crypto core profile:** what the netlist in `top.filelist` was built with (128 bits, 80 MHz, 8 queued tags, one Poly1305 MAC for both directions, a build choice ([one MAC or two](../3.build/pypeline_build/README.md#one-mac-or-two)); the verify FIFO is `dpe_pkg`'s `DPE_VERIFY_BEATS`). Checked at elaboration (the instance's name and clock port, `top`'s width and clock check), by run-lint's tags phase (`check-core-profile.py` reads the netlist's module names, which carry its build arguments, also streaming or not) and in simulation (the decryptor checks the core's verdict pattern against `STREAM`).

### RTL coding rules

IEEE 1800-2009 SystemVerilog, the same rules as on [openPCIE](https://github.com/chili-chips/openPCIE/blob/main/2.rtl/README.md#rtl-coding-rules). For our RTL in `1.hw` (the files [`top.filelist`](top.filelist) builds) and the models that stand in for it. No `` `timescale ``, `timeunit` or `timeprecision`, also not under `SIM_ONLY`: the simulator command line gives the timescale (`run-lint` tags phase). One exception: plain `always` with `#` delays inside `SIM_ONLY` blocks (the PLL models' clocks, the TRNG ring model). Alex Forencich's verilog-ethernet and verilog-axis (`external_lib`) are trimmed to what this design uses on Xilinx 7-series and follow these rules too; PicoRV32 and the PeakRDL-generated CSR keep their own style. [`run-lint`](../3.build/hw_build.openXC7/run-lint.sh), [`run-format`](../3.build/hw_build.openXC7/run-format.sh) and [`run-leq`](../3.build/hw_build.openXC7/run-leq.sh) are in `3.build/hw_build.openXC7`.

- **Declare and size once:** widths, constants and types live in a `_pkg` (`soc_pkg.sv`, `dpe_pkg.sv`, the generated `csr_pkg.sv`); no module redeclares them. Every parameter has a type (`int`, `logic [N:0]`).
- **Fewer, richer ports:** interfaces (`soc_if`, `axis_if`, `gmii_if`, `lkup_if`) and struct-typed ports, not many scalars. Every AXI-Stream port is an `axis_if` (`ip.infra/axis_if.sv`): the instance sets the widths and the `tuser` type (the DPE's: `DPE_DATA_W`, `DPE_ID_W`, `dpe_tuser_t` from `dpe_pkg`), a module takes them from its port (`$bits(s_axis.tdata)`), never as parameters of its own. Each CSR client drives only its own sub-struct of `csr__in_t`, never the whole struct.
- **Packages:** `import p::*;` in the module or interface header, right after its name, never after the port list; wildcard only, no selective `import p::name;`; no `p::` prefix on a use; no import at file level. `run-format.sh --check` reports them.
- **Bitwise, not logical, in `assign`:** `&`, `|`, `~` on 1-bit operands, never `&&`, `||`, `!`. An integer parameter used as a flag is `(P != 0)`; a vector under `!` is `~|v`. Mind precedence: `&` binds tighter than `|` but looser than `==`, so `a & (b == c)` and `(a & b) | c` need no other parentheses. `run-format.sh --check` reports the logical operators.
- **No macros for code:** a `` `define`` with arguments or a body over several lines stands in for code: write the code (a loop, function, struct or interface). Flags (`` `ifdef``), include guards and value macros are fine; eduBOS5 keeps its own. `run-format.sh --check` reports them.
- **Parameters, not a macro per feature:** a few main macros select the view (`SIM_ONLY`, `SYNTHESIS`). Any other simulation or test knob is a parameter with the hardware default, passed down from `top` and set by the bench (Verilator `-G`), e.g. `top`'s `UART_TIMEOUT_LOG2`. A debug print is a plusarg under `SIM_ONLY` (`+CSR_DEBUG=1`, `+RAM_DEBUG=1`, `+UART_DEBUG=1`, `+UART_BFM_DEBUG=1` on the simulator command line): no rebuild. `SYN_YOSYS_BUG` is a tool workaround and goes with its fix.
- **Case:** signals and ports lower case, constants UPPER CASE (parameters, localparams, enum values, macros). Only vendor primitive pins (`PLLE2_BASE`, `BUFG`, ...) keep vendor names.
- **Procedural blocks:** `always_ff` for flip-flops, `always_comb` for combinational logic, never plain `always`. `unique case` for parallel muxes whose items cover every value, `unique0 case` where no item may match, `priority case` for priority encoders: every `case` has one of them. Keep a sensible `default`, also in a `unique case` whose items cover every value (slang's case-redundant-default is waived for it); only a `unique0 case` has none. No inferred latches: every variable an `always_comb` assigns gets a default at its top. An `if`/`else if` chain that tests one selector is a `unique case`.

  | Keyword | Several items match | No item matches | Synthesis meaning |
  |---|---|---|---|
  | `unique` | violation | violation, unless there is a `default` | `parallel_case` + `full_case` |
  | `unique0` | violation | allowed, nothing happens | `parallel_case` only |
  | `priority` | first one wins | violation, unless there is a `default` | ordered (priority) logic |

- **`logic`, not `wire`:** every signal and port is `logic`, every `input`/`output` typed (`input logic ...`). Declare a signal before its first use.
- **`initial` blocks:** not in RTL, except the IMEM program load (`imem.INIT.vh`). Models and test benches may use them freely. A RAM that must start from a known value gets it as a declared initial value, its INIT (`logic [7:0] mem[N] = '{default: '0};`): the cryptokey table's, so every entry starts invalid ([#105](#receiver-index-from-a-wireguard-packet-to-its-peer)); an `initial` block would be a second process beside its `always_ff`.
- **No `` `timescale `` in RTL:** the test bench sets it. RTL has no `#` delays; only the `SIM_ONLY` models have them: the PLLs (`fpgatech_lib`) and the TRNG rings.
- **No initial values on registers:** a register gets its value from the reset branch of its `always_ff`.
- **A flop at every data pin (IOB flop):** an input pin drives a flop's D directly, with no logic before it; an output pin comes straight from a flop's Q, and that flop drives nothing else. Then Vivado (and later nextpnr, [openXC7/nextpnr#243](https://github.com/openXC7/nextpnr/issues/243)) can put the flop in the I/O tile, and the pin's timing no longer depends on place and route. Clock pins and pins on I/O primitives (ODDR, IBUFDS, STARTUPE2) are exempt. The `iob` lint phase checks it ([#78](https://github.com/chili-chips/wireguard-fpga/issues/78), done).
- **Arrays, not flat buses:** arrays of lanes or structs, no index arithmetic on flat buses.
- **Open outputs:** an unused output pin of a primitive or third-party core is written `.PIN (  /*LINT:OK*/),  // why it is open`, the reason always given. Never on an input (`run-lint.sh` flags it); unused inputs are tied off.
- **No-connects:** unused bits of a bus output go to `NC_` signals: `.PIN ({NC_x, used})`. `NC_` signals are never read.
- **Lint:** fix findings at the root; waive only as a last resort, as described in [`run-lint-waivers.txt`](../3.build/hw_build.openXC7/run-lint-waivers.txt). Don't mold legal, intended code around one tool's quirk: waive it with a reason instead.
- **Variants in one file:** a parameter selects the variant inside one module, never a copy of the module. The differences go in `generate` with named branches, `if (PARAM == ...) begin : g_x` / `else begin : g_y`. Exception: the CPU, picked by which `soc_cpu.*.sv` `top.filelist` lists.
- **One signal per function:** no `x` plus `x_q` pairs. When a control is registered, the flop is the signal.
- **Minimal logic:** leave out terms that do not change behaviour, and say why in a comment.
- **Assertions:** only under an `ifdef`, and the RTL is never changed for them.
- **Clean diffs:** no blank-line or alignment changes beyond what `run-format.sh` makes; check `git diff` before a commit. Prove a cleanup with `run-leq.sh`.
- **Models follow the RTL:** a model keeps the ports, interfaces, structs and names of the RTL it replaces.
- **Formatting:** [`run-format.sh`](../3.build/hw_build.openXC7/run-format.sh) puts every `if`, `else`, `always`, `for` and `initial` body in `begin` ... `end`, even a single statement, then runs Verible (`verible-verilog-format`) at its defaults plus all alignment options set to `align`, `end` and `else` on separate lines, LF line endings: the same flags as openPCIE. A named parameter or port connection has at least one space before its `(`: `.NAME (signal)`. A `logic` declaration next to the `assign` that drives it: in a block of adjacent `logic` and `assign` lines the names share a column, and so do the `=`. A module port list is one alignment: the same direction, type, dimension, name and comment columns in every group of ports. An interface port has no direction: its type starts in the direction column, its name in the name column. Adjacent one-line conditional assigns align their `?` and their `:` as well as their `=`; a conditional assign longer than the line takes three lines, `?` and `:` stacked under the `=`. Lines are at most 100 columns; wrap longer ones by hand. Run it last, after lint, before a commit. `run-format.sh --check` only lists unformatted files.

--------------------
#### End of Document
