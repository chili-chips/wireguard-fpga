<!--
SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba

SPDX-License-Identifier: BSD-3-Clause
-->

## Lab Test and Validation Setup

After connecting the Alinx AX7201 boards with cables according to the topology, the FPGA must programmed as described in
[build process](../3.build/README.md#hw-compilation---vivado).

<div align="center">
  <img width="70%" src="../0.doc/Wireguard/wireguard-fpga-Test-Topology.png">
</div>

The AX7201 board provides a USB UART interface, which is used as the WireGuard CLI. A connection to the CLI can be established using a serial terminal application such as minicom:

```
minicom -D /dev/ttyUSB0
```

Once connected to the CLI, the FPGA can be reset (or reconfigured). This will generate a welcome message on the terminal, as shown in the figure below.

<div align="center">
  <img width="70%" src="../0.doc/Wireguard/wireguard_cli.png">
</div>

We will now go through the steps to configure the WireGuard-FPGA nodes using the CLI.

Each node is a router: every Ethernet port is an interface of its own, with its own address, subnet and MAC ([Ports, ARP and the neighbor table](../2.sw/README.md#ports-arp-and-the-neighbor-table)). Each side gets a subnet of its own:

| | Left node | Right node |
|---|---|---|
| eth1, the tunnel (the two nodes' eth1 cabled together; WireGuard) | 192.168.1.98/24 | 192.168.1.99/24 |
| eth2, the LAN | 192.168.10.1/24, host A 192.168.10.2 | 192.168.20.1/24, host B 192.168.20.2 |
| The other side's LAN | 192.168.20.0/24 through the tunnel | 192.168.10.0/24 through the tunnel |

WireGuard listens on eth1, UDP port 51820. The Wireshark analyzer in the picture listens on the tunnel cable through an Ethernet tap: it has no address and does not take part.

Each host takes its node's eth2 address as its gateway to the other side, for example on Linux:

```
ip addr add 192.168.10.2/24 dev eth0                 # host A; host B: 192.168.20.2/24
ip route add 192.168.20.0/24 via 192.168.10.1        # host B: 192.168.10.0/24 via 192.168.20.1
```

First, we configure network settings for the left node (Enter keeps a value):

```
(wireguard-fpga)# config network
Enter new network configuration:
  eth1 IP address [192.168.1.98]:
  eth1 subnet mask [255.255.255.0]:
  eth2 IP address [0.0.0.0]: 192.168.10.1
  eth2 subnet mask [0.0.0.0]: 255.255.255.0
  eth3 IP address [0.0.0.0]:
  eth3 subnet mask [0.0.0.0]:
  eth4 IP address [0.0.0.0]:
  eth4 subnet mask [0.0.0.0]:
  Generate new MAC address? (y/n) [n]: y
  WireGuard on eth (1-4) [1]:
  WireGuard port (1-65535) [51820]:
Network configuration updated.
Network configuration:
  eth1 IP address:   192.168.1.98
  eth1 subnet mask:  255.255.255.0
  eth2 IP address:   192.168.10.1
  eth2 subnet mask:  255.255.255.0
  eth3 IP address:   0.0.0.0
  eth3 subnet mask:  0.0.0.0
  eth4 IP address:   0.0.0.0
  eth4 subnet mask:  0.0.0.0
  MAC address:       CC:BA:CA:CA:BD:AF
  WireGuard on eth:  1
  WireGuard port:    51820
  eth1 MAC:          CC:BA:CA:CA:BD:AF
  eth2 MAC:          CC:BA:CA:CA:BD:B0
  eth3 MAC:          CC:BA:CA:CA:BD:B1
  eth4 MAC:          CC:BA:CA:CA:BD:B2
(wireguard-fpga)#
```

Since the MAC address of the right node will be needed later, we configure it right now:

```
(wireguard-fpga)# config network
Enter new network configuration:
  eth1 IP address [192.168.1.98]: 192.168.1.99
  eth1 subnet mask [255.255.255.0]:
  eth2 IP address [0.0.0.0]: 192.168.20.1
  eth2 subnet mask [0.0.0.0]: 255.255.255.0
  eth3 IP address [0.0.0.0]:
  eth3 subnet mask [0.0.0.0]:
  eth4 IP address [0.0.0.0]:
  eth4 subnet mask [0.0.0.0]:
  Generate new MAC address? (y/n) [n]: y
  WireGuard on eth (1-4) [1]:
  WireGuard port (1-65535) [51820]:
Network configuration updated.
Network configuration:
  eth1 IP address:   192.168.1.99
  eth1 subnet mask:  255.255.255.0
  eth2 IP address:   192.168.20.1
  eth2 subnet mask:  255.255.255.0
  eth3 IP address:   0.0.0.0
  eth3 subnet mask:  0.0.0.0
  eth4 IP address:   0.0.0.0
  eth4 subnet mask:  0.0.0.0
  MAC address:       CC:BA:CA:CA:FA:89
  WireGuard on eth:  1
  WireGuard port:    51820
  eth1 MAC:          CC:BA:CA:CA:FA:89
  eth2 MAC:          CC:BA:CA:CA:FA:8A
  eth3 MAC:          CC:BA:CA:CA:FA:8B
  eth4 MAC:          CC:BA:CA:CA:FA:8C
(wireguard-fpga)#
```

Now we return to the configuration of the left WireGuard-FPGA node. First, we will configure the routing table: the right side's LAN through the tunnel (out of eth1), its own LAN on eth2:

```
(wireguard-fpga)# config routes
Enter new routing table entry:
  Entry index (0-63) [0]: 0
  Destination IP address [0.0.0.0]: 192.168.20.0
  Subnet mask [0.0.0.0]: 255.255.255.0
  Peer index (0-63) [0]: 1
  Encrypt (0/1: through the tunnel to the peer) [0]: 1
  Destination interface (0-7) [0]: 1
  Gateway (0.0.0.0: directly connected) [0.0.0.0]:
  Valid (0/1: 0 frees the entry) [1]:
Routing table entry updated.
  (0) IP: 192.168.20.0, Mask: 255.255.255.0, Peer index: 1, Encrypt: 1, Destination interface: 1 [.1...], Gateway: 0.0.0.0, Valid: 1
(wireguard-fpga)# config routes
Enter new routing table entry:
  Entry index (0-63) [0]: 1
  Destination IP address [0.0.0.0]: 192.168.10.0
  Subnet mask [0.0.0.0]: 255.255.255.0
  Peer index (0-63) [0]: 0
  Encrypt (0/1: through the tunnel to the peer) [0]: 0
  Destination interface (0-7) [0]: 2
  Gateway (0.0.0.0: directly connected) [0.0.0.0]:
  Valid (0/1: 0 frees the entry) [1]:
Routing table entry updated.
  (1) IP: 192.168.10.0, Mask: 255.255.255.0, Peer index: 0, Encrypt: 0, Destination interface: 2 [..2..], Gateway: 0.0.0.0, Valid: 1
(wireguard-fpga)#
```

Next, we still need to configure the WireGuard peer: its MACs are the two nodes' eth1 MACs. A key goes in as base64, as WireGuard tools print it (`wg genkey`, 44 characters). Or press Enter and give 64 hex digits, 8 per prompt, starting from key byte 31: the key is one little-endian 256-bit number (`csr.rdl`).

```
(wireguard-fpga)# config cryptokeys
Enter new cryptokey table entry:
  Entry index (1-63) [1]:
  Local MAC address [000000000000]: CCBACACABDAF
  Local IP address [0.0.0.0]: 192.168.1.98
  Local port (0-65535) [0]: 51820
  Local ID (8 hex digits) [00000000]: CCBACA01
  Remote MAC address [000000000000]: CCBACACAFA89
  Remote IP address [0.0.0.0]: 192.168.1.99
  Remote port (0-65535) [0]: 51820
  Remote ID (8 hex digits) [00000000]: CCBACA41
  Encryption key, base64 (Enter: 8 hex words):
  Encryption key (1st 8 hex digits) [00000000]: 01234567
  Encryption key (2nd 8 hex digits) [00000000]: 89ABCDEF
  Encryption key (3rd 8 hex digits) [00000000]: 01234567
  Encryption key (4th 8 hex digits) [00000000]: 89ABCDEF
  Encryption key (5th 8 hex digits) [00000000]: 01234567
  Encryption key (6th 8 hex digits) [00000000]: 89ABCDEF
  Encryption key (7th 8 hex digits) [00000000]: 01234567
  Encryption key (8th 8 hex digits) [00000000]: 89ABCDEF
  Decryption key, base64 (Enter: 8 hex words):
  Decryption key (1st 8 hex digits) [00000000]: FEDCBA98
  Decryption key (2nd 8 hex digits) [00000000]: 76543210
  Decryption key (3rd 8 hex digits) [00000000]: FEDCBA98
  Decryption key (4th 8 hex digits) [00000000]: 76543210
  Decryption key (5th 8 hex digits) [00000000]: FEDCBA98
  Decryption key (6th 8 hex digits) [00000000]: 76543210
  Decryption key (7th 8 hex digits) [00000000]: FEDCBA98
  Decryption key (8th 8 hex digits) [00000000]: 76543210
  Reset send/recv counters? (y/n) [n]: y
Cryptokey table entry updated.
  (1) Local MAC: CCBACACABDAF, Local IP: 192.168.1.98, Local port: 51820, Local ID: 0xCCBACA01
    Remote MAC: CCBACACAFA89, Remote IP: 192.168.1.99, Remote port: 51820, Remote ID: 0xCCBACA41
    Encryption key: 0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
    Decryption key: 0xFEDCBA9876543210FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210
    Send counter: 0x0000000000000000
    Recv counter: 0x0000000000000000
(wireguard-fpga)#
```

Now we will complete the configuration of the right node. First, we will configure the routing table, the mirror of the left node's:

```
(wireguard-fpga)# config routes
Enter new routing table entry:
  Entry index (0-63) [0]: 0
  Destination IP address [0.0.0.0]: 192.168.10.0
  Subnet mask [0.0.0.0]: 255.255.255.0
  Peer index (0-63) [0]: 1
  Encrypt (0/1: through the tunnel to the peer) [0]: 1
  Destination interface (0-7) [0]: 1
  Gateway (0.0.0.0: directly connected) [0.0.0.0]:
  Valid (0/1: 0 frees the entry) [1]:
Routing table entry updated.
  (0) IP: 192.168.10.0, Mask: 255.255.255.0, Peer index: 1, Encrypt: 1, Destination interface: 1 [.1...], Gateway: 0.0.0.0, Valid: 1
(wireguard-fpga)# config routes
Enter new routing table entry:
  Entry index (0-63) [0]: 1
  Destination IP address [0.0.0.0]: 192.168.20.0
  Subnet mask [0.0.0.0]: 255.255.255.0
  Peer index (0-63) [0]: 0
  Encrypt (0/1: through the tunnel to the peer) [0]: 0
  Destination interface (0-7) [0]: 2
  Gateway (0.0.0.0: directly connected) [0.0.0.0]:
  Valid (0/1: 0 frees the entry) [1]:
Routing table entry updated.
  (1) IP: 192.168.20.0, Mask: 255.255.255.0, Peer index: 0, Encrypt: 0, Destination interface: 2 [..2..], Gateway: 0.0.0.0, Valid: 1
(wireguard-fpga)#
```

Finally, we need to configure the WireGuard peer:

```
(wireguard-fpga)# config cryptokeys
Enter new cryptokey table entry:
  Entry index (1-63) [1]:
  Local MAC address [000000000000]: CCBACACAFA89
  Local IP address [0.0.0.0]: 192.168.1.99
  Local port (0-65535) [0]: 51820
  Local ID (8 hex digits) [00000000]: CCBACA41
  Remote MAC address [000000000000]: CCBACACABDAF
  Remote IP address [0.0.0.0]: 192.168.1.98
  Remote port (0-65535) [0]: 51820
  Remote ID (8 hex digits) [00000000]: CCBACA01
  Encryption key, base64 (Enter: 8 hex words):
  Encryption key (1st 8 hex digits) [00000000]: FEDCBA98
  Encryption key (2nd 8 hex digits) [00000000]: 76543210
  Encryption key (3rd 8 hex digits) [00000000]: FEDCBA98
  Encryption key (4th 8 hex digits) [00000000]: 76543210
  Encryption key (5th 8 hex digits) [00000000]: FEDCBA98
  Encryption key (6th 8 hex digits) [00000000]: 76543210
  Encryption key (7th 8 hex digits) [00000000]: FEDCBA98
  Encryption key (8th 8 hex digits) [00000000]: 76543210
  Decryption key, base64 (Enter: 8 hex words):
  Decryption key (1st 8 hex digits) [00000000]: 01234567
  Decryption key (2nd 8 hex digits) [00000000]: 89ABCDEF
  Decryption key (3rd 8 hex digits) [00000000]: 01234567
  Decryption key (4th 8 hex digits) [00000000]: 89ABCDEF
  Decryption key (5th 8 hex digits) [00000000]: 01234567
  Decryption key (6th 8 hex digits) [00000000]: 89ABCDEF
  Decryption key (7th 8 hex digits) [00000000]: 01234567
  Decryption key (8th 8 hex digits) [00000000]: 89ABCDEF
  Reset send/recv counters? (y/n) [n]: y
Cryptokey table entry updated.
  (1) Local MAC: CCBACACAFA89, Local IP: 192.168.1.99, Local port: 51820, Local ID: 0xCCBACA41
    Remote MAC: CCBACACABDAF, Remote IP: 192.168.1.98, Remote port: 51820, Remote ID: 0xCCBACA01
    Encryption key: 0xFEDCBA9876543210FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210
    Decryption key: 0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
    Send counter: 0x0000000000000000
    Recv counter: 0x0000000000000000
(wireguard-fpga)#
```

Now we can test the communication between hosts A and B, for example by pinging host B from host A:

```
ping 192.168.10.1     # first host A's gateway, the left node's eth2
ping 192.168.20.2     # then host B, through the tunnel
```

Host A finds its gateway's MAC by ARP (the left node answers for eth2's address). The left node encrypts the ping to the right node, which decrypts it; the right node has no MAC for host B yet, so it asks by ARP from 192.168.20.1 ([neighbor table](../1.hw/README.md#neighbor-table-from-a-route-to-a-mac)) and drops that first packet; the next ones go through. `show neighbors` on each node lists the hosts it learnt, `show drops` what its data plane dropped.

> **Blueprint, work in progress.** The image below is the target this test is heading for, not a result of the current build. The default DPE now has the WireGuard switch with the shared ChaCha20-Poly1305 core, but this capture has not been reproduced on the board. The procedure above is checked in simulation only ([End-to-end WireGuard test](../4.sim/README.md#end-to-end-wireguard-test)); the capture below was taken with the older addressing (one subnet for both hosts).

The image shows the first encrypted packet (ICMP Echo Request) captured between the two nodes (then by an analyzer at 192.168.1.1).

<div align="center">
  <img width="70%" alt="Blueprint (WIP): the first encrypted packet, an ICMP Echo Request, captured between the two nodes" src="../0.doc/Wireguard/wireguard_test_wireshark.png">
</div>

## WireGuard Test Scripts

Here are the scripts for testing certain functionalities of the complete build (HW + SW) and for debugging:
- `loopback.UART.py` - For loopback testing of the UART controller and peripheral hardware (CP2102), the script generates data blocks consisting of repeating characters A–Z and sends them over the serial port to the FPGA. Once the data is received back from the FPGA, it is compared with the originally sent data to verify correctness.
- `imwr.UART.py` - For replacing a single instruction in IMEM (as described in the [UART Data Flow](/1.hw/README.md#uart-data-flow)), the script sends the C_IMWR command followed by a 2-byte address and a 4-byte instruction. With PicoRV32 this modifies the program in real time without resetting the CPU; with eduBOS5 use it only while the CPU is stopped or in reset.
- `busr.UART.py` - Used for reading data from the DMEM/CSR address space (as described in the [UART Data Flow](/1.hw/README.md#uart-data-flow)). Includes an example of reading the GPIO register.
- `busw.UART.py` - Used for writing data to the DMEM/CSR address space (as described in the [UART Data Flow](/1.hw/README.md#uart-data-flow)). Includes an example of writing to the GPIO register.
- `dump_packet.UART.py` - For reading an entire Ethernet packet (structure `eth_raw_packet_t`) from DMEM, including both hexadecimal and textual display of the payload.


