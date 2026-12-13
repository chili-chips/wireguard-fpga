<!--
SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba

SPDX-License-Identifier: BSD-3-Clause
-->

## Bitfiles

[`0.bitfiles`](0.bitfiles) holds the bitstreams for the board tests, firmware included, compressed (`BITSTREAM.GENERAL.COMPRESS`).

| File | Commit | Built with | Timing |
|---|---|---|---|
| `wireguard-fpga.2026-12-13.a807f38.bit` | `a807f38` | Vivado 2026.2 | met, worst slack +0.210 ns (Ethernet RX pins), +0.346 ns on the 80 MHz clock, hold +0.016 ns |

The real `dpe_switch` with the shared crypto core; 49,459 LUTs (37 %), 32,729 flops, 81.5 block RAMs, 101 DSPs. The TX clock muxes are `BUFGCTRL` with `IGNORE1` high (re-link at 1000 Mb/s).

Load it over JTAG, from `3.build/hw_build.Vivado`:

```
vivado -mode batch -source program_fpga.tcl -tclargs ../../5.test/0.bitfiles/wireguard-fpga.2026-12-13.a807f38.bit
```

## The board

The excerpts below are from Alinx's [AX7201 user manual](../0.doc/Alinx/AX7201_User_Manual.pdf) and [carrier schematic](../0.doc/Alinx/AX7201_examples/04_PCB/01_Schematics_PDF/AX7201-Carrier-Schematics.pdf), with what the WireGuard design does with each part.

<div align="center">
  <img width="60%" alt="The AX7201: AC7200 core board on the carrier, four RJ45 on the left, JTAG at the front" src="../0.doc/Alinx/AX7201.png">
</div>

**Power.** 12 V, at least 2 A, into the DC jack CN1; SW1 switches it (2 A fuse F1). On the core board, PWR lights with power and DONE once the bitfile is loaded.

<div align="center">
  <img width="55%" alt="Carrier schematic: CN1 DC jack, SW1 power switch, F1 fuse" src="../0.doc/Alinx/excerpts/ax7201-power-in.png">
</div>

**JTAG.** A Xilinx-compatible cable (Platform Cable USB or a Digilent JTAG-HS2/HS3) on the 2x5 header J9, marked JTAG. Plug and unplug it with the power off: the manual warns against hot plugging. Vivado Lab Edition is enough to load a bitfile. `program_fpga.tcl` takes the first device on the first cable it finds, so connect only one board.

<div align="center">
  <img width="35%" alt="The JTAG header on the carrier board" src="../0.doc/Alinx/excerpts/ax7201-jtag.jpg">
</div>

**UART.** The mini-USB J10, marked UART: a Silicon Labs CP2102 (Windows: install its VCP driver if no COM port appears; Linux: `/dev/ttyUSB0`). The TX and RX LEDs next to it blink with the traffic: RX when you type, TX when the board prints. TX blinks at load and no banner shows: check the baud rate. Nothing blinks: check the cable and the port.

<div align="center">
  <img width="40%" alt="The UART mini-USB J10 with the TX and RX LEDs" src="../0.doc/Alinx/excerpts/ax7201-uart.jpg">
</div>

**LEDs and Reset.** The design drives the carrier's LED1 and LED2, next to the VGA connector (not the core board's user LED):

| LED | Meaning |
|---|---|
| LED1 on | the firmware has booted (set just before the banner) |
| LED2 flickers | the CPU receives frames (ARP, ping to the board, handshakes) |

The **Reset** button on the core board is the design's `rst_n`: the CPU starts again and prints the banner. If it does not, write it down and load the bitfile again. KEY1 and KEY2 are read into the CSRs but not used yet.

<div align="center">
  <img width="25%" alt="Carrier LED1 and LED2" src="../0.doc/Alinx/excerpts/ax7201-user-leds.jpg">
  <img width="60%" alt="Core board: DONE and PWR LEDs, Reset button" src="../0.doc/Alinx/excerpts/ac7200-core-leds-reset.jpg">
</div>

**Ethernet.** Four Realtek RTL8211EG PHYs (U1 to U4), each on GMII to the FPGA, each with its own 25 MHz crystal and its own RJ45 (J1 to J4, Ethernet1 to Ethernet4: [the port map](#which-connector-is-eth1-to-eth4)).

<div align="center">
  <img width="55%" alt="RTL8211EG to the Artix-7 over GMII" src="../0.doc/Alinx/excerpts/ax7201-phy-gmii.png">
  <img width="30%" alt="The four RJ45, Ethernet1 to Ethernet4" src="../0.doc/Alinx/excerpts/ax7201-ethernet-ports.jpg">
</div>

The design has no MDIO (the PHYs' registers are never written), so the pin straps are the whole PHY configuration. Each PHY comes out of reset in GMII mode (COL pulled down), auto-negotiates 10, 100 and 1000 Mb/s full and half duplex (RXD7, RXER pulled up), with PHY address 001 and no RGMII clock delays:

<div align="center">
  <img width="90%" alt="RTL8211EG pin straps: GMII, PHY address 001, auto-negotiation, no TX/RX delay" src="../0.doc/Alinx/excerpts/ax7201-phy-straps.png">
</div>

The RJ45 LEDs come from the PHY, not from the FPGA: green (PHY LED1) is link up at any speed, yellow (PHY LED0) blinks with traffic (Realtek's defaults; the PHY's registers are not changed). So a green LED with the cable in only says the PHY has a link; that the FPGA's MAC works shows only in pings. No green LED with a good cable: a cable, PHY or power problem; the design only ties each PHY's `eN_reset` high (`1.hw/top.sv`), so with the bitfile loaded every PHY is out of reset. `show ports` prints each port's link speed (`csr.ethernet[N].status.speed`, which the MAC measures on the RX clock) and whether its TX clock runs; on the PC, `ethtool eth0` on Linux.

<div align="center">
  <img width="80%" alt="RTL8211EG LED0 to the yellow LED and LED1 to the green LED of the RJ45" src="../0.doc/Alinx/excerpts/ax7201-rj45-leds.png">
</div>

## Test Sequence

From the simplest to the whole system: go on only when a step passes. Steps 1 to 4 and 6 need one board, step 5 two. Write the bitfile, the board and the result of each step into an issue.

**When a step fails**, before anything else, capture:

1. The last 30 console lines, and LED1, LED2 and the RJ45 LEDs of each port in use.
2. `version` (does the CLI still answer?), `show ports`, `show drops`, `show neighbors`, `show routes`, `wg show`.
3. Pings: the port, the cable, both sizes (`-s 56` and `-s 1472`), cold or warm board.
4. `debug`, then the failing ping again: the console shows each frame to and from the CPU (`<< NET_PROTO_ARP: 60`); `debug` again turns it off.

A port without link never holds the data plane: what it cannot send, it drops and counts (`show ports`, and `eth<N> TX full/no clock/reset` in `show drops`). The other ports and the CPU's table writes go on. If a cable out ever stops the other ports or the console says `The data plane does not drain`, write it down: that is a fail.

A few TX drops in `show drops` right after a link comes up or changes speed are normal: frames sent to the port during its TX clock switch (about 1 µs at 1000 Mb/s, 3 µs at 10 Mb/s), and those still queued in its TX FIFO, are dropped and counted.

### 1. UART CLI

Open the terminal at 115200 baud, 8N1, no flow control: on Linux `minicom -b 115200 -D /dev/ttyUSB0`, on Windows Tera Term on the board's COM port (the CP2102 USB UART), with UTF-8 (Setup > General > Language UTF-8; else the banner's © shows as `Â©`). Then load the bitfile. Avoid Ctrl-R in the terminal: it starts a UART bus-master session (what the `5.test` scripts use). On its own it does nothing: the session waits for a command byte and ends on any other byte, or after about 2 s. But Ctrl-R followed at once by Ctrl-E holds the CPU in reset (load the bitfile again), and by Ctrl-N, Ctrl-O or Ctrl-Z starts a bus access.

| Do | Pass |
|---|---|
| Load the bitfile | the banner below, then the prompt; LED1 on |
| `version` | `Hardware v2.0.0, streaming decrypt off` |
| `help` | the list of commands (33, `test chacha20poly1305` to `help`), no character lost |
| `show ports` | per port: its speed (`1000 Mb/s` with a PC at 1 Gb/s, `10 Mb/s or no link` without a cable), `TX clock runs` with a cable in, `TX drops 0` |
| `test chacha20poly1305` | `: PASS` per test vector, then `ChaCha20-Poly1305 test passed!` |
| `test blake2s` | `BLAKE2s test passed!` |
| `test curve25519` | `Key exchange successful! Alice and Bob have the same shared secret` |
| `test rng` (the TRNG's first run on hardware) | 10 lines of 32 random bytes, then 10 numbers from 10 to 1000: all different, not all `00` or `FF`. `RNG: <why>: no random numbers, halted` is a fail: write the line down, load the bitfile again |
| `test timer` | 10 dots, one a second: time them with a stopwatch (10 s), then `Test passed!` (printed always: the stopwatch is the test) |
| `flash id` | a JEDEC ID |
| `config network`, `save`, `reboot` | the banner says "Configuration: from the flash"; `show network` has the addresses |

No banner: see [the board](#the-board) (UART LEDs, DONE). `Hardware ID mismatch! Halting...` means the bitfile's firmware and hardware do not belong together: write it down. `Clock: ...` lines after the prompt (flash missing or busy) are notes, not errors.

The banner of a board with no saved configuration:

```
==========================================
              WireGuard FPGA
    Copyright © 2024-2026 Chili.CHIPS
==========================================
Hardware v2.0.0, streaming decrypt off
No saved configuration: defaults (show config, save)
Network configuration:
  eth1 IP address:   192.168.1.98
  eth1 subnet mask:  255.255.255.0
  eth2 IP address:   0.0.0.0
  eth2 subnet mask:  0.0.0.0
  eth3 IP address:   0.0.0.0
  eth3 subnet mask:  0.0.0.0
  eth4 IP address:   0.0.0.0
  eth4 subnet mask:  0.0.0.0
  MAC address:       CC:BA:CA:CA:00:01
  WireGuard on eth:  1
  WireGuard port:    51820
  eth1 MAC:          CC:BA:CA:CA:00:01
  eth2 MAC:          CC:BA:CA:CA:00:02
  eth3 MAC:          CC:BA:CA:CA:00:03
  eth4 MAC:          CC:BA:CA:CA:00:04

Type 'help' to display commands.
(wireguard-fpga)#
```

A flash that holds something else prints `Configuration not loaded, <reason>: defaults (show config)` in place of the `No saved configuration` line. Write down which one you see. A screenshot of this banner on the board goes into the report: it will replace the rendered picture below.

### Which connector is eth1 to eth4

The CLI's ethN is the carrier board's connector printed **EthernetN** ([AX7201 user manual](../0.doc/Alinx/AX7201_User_Manual.pdf), Figure 3-3-2; [carrier schematic](../0.doc/Alinx/AX7201_examples/04_PCB/01_Schematics_PDF/AX7201-Carrier-Schematics.pdf)). The chain: ethN = DPE port N = `u_eth_N` in `1.hw/top.sv` = the `eN_*` pins in `1.hw/constraints/top.xdc` (PORTN) = the manual's `EN_*` pins = PHY UN (RTL8211EG) = RJ45 JN.

| CLI | Silkscreen | RJ45 | PHY | RX clock pin (`eN_rxc`) |
|---|---|---|---|---|
| eth1 | Ethernet1 | J1 | U1 | K18 |
| eth2 | Ethernet2 | J2 | U2 | J20 |
| eth3 | Ethernet3 | J3 | U3 | V13 |
| eth4 | Ethernet4 | J4 | U4 | Y18 |

The four connectors sit in a row along one edge, Ethernet1 at one end and Ethernet4 at the other. Confirm the table before step 2:

1. `config network`: eth1 192.168.1.98, eth2 192.168.2.98, eth3 192.168.3.98, eth4 192.168.4.98, each mask 255.255.255.0.
2. Connect the PC to Ethernet1, give it 192.168.1.10/24, and `ping 192.168.1.98`; then Ethernet2 with 192.168.2.10 and `ping 192.168.2.98`, and so on.

**Pass:** each connector answers on its own subnet only. Any other answer: write down which subnet answered on which connector, and stop.

### 2. All four ports at 1 Gb/s, long pings

This is also the test of the Ethernet RX timing: the RX flops sit in the I/O cells, and their input delay is constrained to 3.75 ns, where the PHY's datasheet allows 5.5 ns. Only the board can show that it holds.

Give each port a subnet of its own with `config network`, for example 192.168.1.98, 192.168.2.98, 192.168.3.98 and 192.168.4.98, mask 255.255.255.0. Connect a PC to one port after the other, with an address in that subnet:

```
ethtool eth0 | grep Speed                           # 1000Mb/s
sudo ping -i 0.01 -c 10000 -s 56   192.168.1.98     # short frames
sudo ping -i 0.01 -c 10000 -s 1472 192.168.1.98     # the longest frames, 100 s
```

`show ports` on the board: the port in use at `1000 Mb/s`, `TX clock runs`.

**Pass:** 0% packet loss on each port, with both sizes, cold and after 30 minutes; `TX drops` stays 0. Then all four ports at once, if there are enough PCs. A loss on one port only points at that port's RX timing or cable: swap the cable first.

### 3. Routing in the clear, at full rate

The CPU answers the pings of step 2. Here the data plane forwards by itself. First `config network`: eth2 192.168.10.1/24, eth3 192.168.20.1/24. Host A on eth2 (192.168.10.2), host B on eth3 (192.168.20.2), each with its port as the gateway. Two entries with `config routes`, Encrypt 0: 192.168.10.0 to interface 2, 192.168.20.0 to interface 3.

```
ping 192.168.20.2               # from host A; the first one is lost to ARP
iperf3 -s                       # on host B
iperf3 -c 192.168.20.2 -t 60    # on host A; then with -R, and with --bidir
```

**Pass:** a steady rate near 940 Mb/s in each direction, and no reason in `show drops` that counts up during the run (`clear drops` before it). Then the same over eth1 and eth4.

### 4. WireGuard with a Linux PC

One board and a PC with `wireguard-tools`: the handshake, the keys and the data path against an independent implementation.

Start from a clean board: `erase config`, `reboot` (step 3's routes would mix in). The addresses in this example: the PC's eth0 192.168.1.10 on the board's eth1 (192.168.1.98), the PC's tunnel address 10.0.0.2, and a host (`<host>`) 192.168.10.2 on the board's eth2 (192.168.10.1/24), with the route `ip route add 10.0.0.2/32 via 192.168.10.1`.

1. On the PC: `wg genkey | tee pc.key | wg pubkey > pc.pub`.
2. On the board, `wg key`, Enter: it makes a key and prints `Public key: ...`. Copy it.
3. On the board, `wg peer add`:

   ```
   (wireguard-fpga)# wg peer add
     Public key, base64: <the content of pc.pub>
     Preshared key, base64 (Enter: none):
     Endpoint IP (Enter: learn it from the peer's handshake): 192.168.1.10
     Endpoint port [51820]:
     Endpoint (or gateway) MAC, 12 hex digits: <the PC's eth0 MAC, from ip link, without colons>
     Ethernet port (1-4) [1]:
     Peer 1 added.
   ```

4. On the board, `config routes`: entry 0, destination 10.0.0.2, mask 255.255.255.255, peer index 1, Encrypt 1, destination interface 1; entry 1, destination 192.168.10.0, mask 255.255.255.0, peer index 0, Encrypt 0, destination interface 2.
5. On the PC, `/etc/wireguard/wg0.conf`, then `sudo wg-quick up wg0`:

   ```
   [Interface]
   PrivateKey = <the content of pc.key>
   Address    = 10.0.0.2/32
   ListenPort = 51820

   [Peer]
   PublicKey  = <the board's public key from step 2>
   Endpoint   = 192.168.1.98:51820
   AllowedIPs = 192.168.10.0/24
   ```

6. `wg initiate` on the board (peer 1), then `ping 192.168.10.2` from the PC, through the tunnel.

**Pass:** `wg show` on both sides has a handshake; the pings are answered, also after 5 minutes (a new session about every 2 minutes); then `iperf3` through the board to a host behind it, for 10 minutes, with no reason in `show drops` that counts up. Write the rate down.

**Sessions.** Then the session checks, in this order. Watch the tunnel cable on the PC with `sudo tcpdump -ni eth0 udp port 51820` (UDP payload: message 1 = 148 bytes, message 2 = 92, cookie reply = 64, keepalive = 32, data more). `<board>` is the board's eth1 address, `<host>` the host behind the board.

| Do | Pass |
|---|---|
| `save`, `reboot` the board (no session), then ping `<host>` from the PC, no `wg initiate` | the pings are lost for up to about 15 s (the PC still has its old session), then the PC's 148-byte message 1, the board's 92-byte answer; pings answered; board `wg show`: `it initiated`, `1 answered` |
| One-way traffic, PC to board: on `<host>` `nc -lu 9 > /dev/null` (else it answers with ICMP), on the PC `while sleep 1; do echo x; done \| nc -u <host> 9`, 60 s | tcpdump: a 32-byte message from `<board>` about every 10 s; `keepalives sent` counts up; no new handshake at 15 s |
| `wg keepalive` (peer 1, 25 s), `save`, `reboot`; no traffic | `wg show`: `persistent keepalive 25 s`; within 25 s the board sends message 1 by itself, then a 32-byte message every 25 s. Watch 6 minutes: the board sends a new message 1 about every 2 minutes (at the first keepalive after 120 s), `rekeys` counts up, `keys rejected` stays 0 |
| `wg keepalive` back to 0 (none on the PC either). `<host>` pings the PC's tunnel address every second; pull the tunnel cable for 30 s, plug it back | pings resume within about 5 s; `wg show`: `rekeys` and `retransmits` up, `gave up` and `keys rejected` unchanged |
| The same, cable out for 4 minutes | `wg show` at 3 minutes: `no session`, `handshake pending`; `gave up` +1 (at about 105 s), `keys rejected` +1; at 4 minutes `gave up` can be +2 (a second try from about 120 s). Plugged back: a handshake within about 5 s, pings resume |
| Stop all traffic, wait 3 minutes, `show cryptokeys` | the peer's entries: `Valid` 0, both keys zero, local ID 0 |
| A session up again (ping), then `wg peer remove` (peer 1); ping the PC's tunnel address from `<host>`, 30 s | `Removed.`; `show cryptokeys` all zero; `show routes`: the PC's route still Encrypt 1, its peer entry 0; `show drops`: `To a peer without session` counts up; tcpdump `-ni eth0 not arp` shows nothing from `<board>` (in particular no ICMP in clear) |
| `wg peer add` again (and the route), `wg load on`; restart the PC's interface (`sudo ip link set wg0 down; sudo ip link set wg0 up`) and ping `<host>` | tcpdump: message 1, a 64-byte cookie reply, about 5 s later message 1 again, then the 92-byte answer; pings answered; `wg show`: `Cookie replies: 1 sent`. Then `wg load auto` |

### 5. WireGuard between two boards

The setup of the [next section](#lab-test-and-validation-setup), with Wireshark on the tunnel cable. That section uses static test keys; for WireGuard sessions, skip its `config cryptokeys`: set up the peers with `wg key` and `wg peer add` as in step 4, then `config routes` (after `wg peer add`, so the route names an existing peer).

**Pass:** host A pings host B; on the cable there are only WireGuard packets (UDP 51820) and ARP, nothing in the clear; `iperf3` between the hosts for 10 minutes.

### 6. Link speed changes

The TX clock changes with a `BUFGCTRL` (`gmii_phy_if`), its TX side in reset across the switch. On the PC, with a ping to the port running:

```
sudo ethtool -s eth0 speed 100  duplex full autoneg on
sudo ethtool -s eth0 speed 10   duplex full autoneg on
sudo ethtool -s eth0 speed 1000 duplex full autoneg on
```

After each change, `show ports` on the board: the new speed, `TX clock runs`.

Then the re-link: at 10 Mb/s pull the cable for a few seconds, set the PC to 1000 Mb/s (`speed 1000`), plug it in again. `show ports`: 1000 Mb/s, `TX clock runs`, and the ping goes on. Before the `BUFGCTRL` the port stayed without a TX clock until the bitfile was reloaded.

**Pass:** the ping goes on at each speed once the link is up again, 20 changes on each port and 5 re-links, with no reload of the board.

### 7. Overnight

Steps 4 or 5 with `iperf3` for 12 hours, then pull and plug the cables and the power.

**Pass:** no stop of the traffic, the CLI still answers, the saved configuration is back after power-up (from the flash: the bitfile has to be loaded again), and the tunnel comes up by itself.

A cable out drops that port's frames (`show ports`: `TX drops` counts up) and holds nothing else. **Pass:** after 180 s without the cable, `show cryptokeys` has the session's entries zeroed (`Valid` 0); with the cable back, the tunnel recovers. The console must never say `The data plane does not drain`, and `wg show` must count no `Keys removed without a drain`: if it does, write both down.

## Lab Test and Validation Setup

After connecting the Alinx AX7201 boards with cables according to the topology, load the bitfile from [Bitfiles](#bitfiles), or build one as described in
[build process](../3.build/README.md#hw-compilation---vivado).

<div align="center">
  <img width="70%" src="../0.doc/Wireguard/wireguard-fpga-Test-Topology.png">
</div>

The AX7201 board provides a USB UART interface, which is used as the WireGuard CLI: 115200 baud, 8N1, with minicom on Linux or Tera Term on Windows (step 1). Once connected, reset or reconfigure the FPGA: it prints the banner shown in [step 1](#1-uart-cli).

The picture below shows the banner and `help` of a board with no saved configuration. It is rendered from the sources (the banner and commands from `2.sw/app/main.cpp`, the network defaults from `network.c`, the version from `1.hw/top_pkg.sv`) by [`render-cli.py`](../0.doc/Wireguard/render-cli.py), not captured on a board; CI fails when it is stale (`render-cli.py --check`); a board capture will replace it after the first test.

<div align="center">
  <img width="70%" alt="The boot banner and help of WireGuard FPGA v2.0.0, rendered from the firmware text" src="../0.doc/Wireguard/wireguard_cli.png">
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
  MAC address:       CE:BA:CA:CA:BD:AF
  WireGuard on eth:  1
  WireGuard port:    51820
  eth1 MAC:          CE:BA:CA:CA:BD:AF
  eth2 MAC:          CE:BA:CA:CA:BD:B0
  eth3 MAC:          CE:BA:CA:CA:BD:B1
  eth4 MAC:          CE:BA:CA:CA:BD:B2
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
  MAC address:       CE:BA:CA:CA:FA:89
  WireGuard on eth:  1
  WireGuard port:    51820
  eth1 MAC:          CE:BA:CA:CA:FA:89
  eth2 MAC:          CE:BA:CA:CA:FA:8A
  eth3 MAC:          CE:BA:CA:CA:FA:8B
  eth4 MAC:          CE:BA:CA:CA:FA:8C
(wireguard-fpga)#
```

Now we return to the configuration of the left WireGuard-FPGA node. First, we will configure the routing table: the right side's LAN through the tunnel (out of eth1), its own LAN on eth2:

```
(wireguard-fpga)# config routes
Enter new routing table entry:
  Entry index (0-63, or auto) [auto]: 0
  Destination IP address [0.0.0.0]: 192.168.20.0
  Subnet mask [0.0.0.0]: 255.255.255.0
  Peer index (0-63; a WireGuard peer if Encrypt is 1) [0]: 1
  Encrypt (0/1: through the tunnel to the peer) [0]: 1
  Destination interface (0-7) [0]: 1
  Gateway (0.0.0.0: directly connected) [0.0.0.0]:
  Valid (0/1: 0 frees the entry) [1]:
Routing table entry updated.
  (0) IP: 192.168.20.0, Mask: 255.255.255.0, Peer index: 1, Encrypt: 1, Destination interface: 1 [.1...], Gateway: 0.0.0.0, Valid: 1
(wireguard-fpga)# config routes
Enter new routing table entry:
  Entry index (0-63, or auto) [auto]: 1
  Destination IP address [0.0.0.0]: 192.168.10.0
  Subnet mask [0.0.0.0]: 255.255.255.0
  Peer index (0-63; a WireGuard peer if Encrypt is 1) [0]: 0
  Encrypt (0/1: through the tunnel to the peer) [0]: 0
  Destination interface (0-7) [0]: 2
  Gateway (0.0.0.0: directly connected) [0.0.0.0]:
  Valid (0/1: 0 frees the entry) [1]:
Routing table entry updated.
  (1) IP: 192.168.10.0, Mask: 255.255.255.0, Peer index: 0, Encrypt: 0, Destination interface: 2 [..2..], Gateway: 0.0.0.0, Valid: 1
(wireguard-fpga)#
```

Next, we still need to configure the WireGuard peer: its MACs are the two nodes' eth1 MACs. These are static test keys, a data-plane test with no handshake: the entries are cleared at boot and not saved (`save` stores their encrypt route as a drop route). For a real tunnel, use `wg key` and `wg peer add` on both nodes, as in step 4. A key goes in as base64, as WireGuard tools print it (`wg genkey`, 44 characters). Or press Enter and give 64 hex digits, 8 per prompt, starting from key byte 31: the key is one little-endian 256-bit number (`csr.rdl`).

```
(wireguard-fpga)# config cryptokeys
Enter new cryptokey table entry:
  Entry index (1-63) [1]:
  Local MAC address [000000000000]: CEBACACABDAF
  Local IP address [0.0.0.0]: 192.168.1.98
  Local port (0-65535) [0]: 51820
  Local ID (8 hex digits) [00000000]: CCBACA01
  Remote MAC address [000000000000]: CEBACACAFA89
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
  (1) Valid: 1, Local MAC: CEBACACABDAF, Local IP: 192.168.1.98, Local port: 51820, Tag: 1, Local ID: 0xCCBACA01
    Remote MAC: CEBACACAFA89, Remote IP: 192.168.1.99, Remote port: 51820, Remote ID: 0xCCBACA41
    Encryption key: 0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
    Decryption key: 0xFEDCBA9876543210FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210
    Send counter: 0x0000000000000000
    Recv counter: 0x0000000000000000
    Recv window: 0x0000000000000000
(wireguard-fpga)#
```

Now we will complete the configuration of the right node. First, we will configure the routing table, the mirror of the left node's:

```
(wireguard-fpga)# config routes
Enter new routing table entry:
  Entry index (0-63, or auto) [auto]: 0
  Destination IP address [0.0.0.0]: 192.168.10.0
  Subnet mask [0.0.0.0]: 255.255.255.0
  Peer index (0-63; a WireGuard peer if Encrypt is 1) [0]: 1
  Encrypt (0/1: through the tunnel to the peer) [0]: 1
  Destination interface (0-7) [0]: 1
  Gateway (0.0.0.0: directly connected) [0.0.0.0]:
  Valid (0/1: 0 frees the entry) [1]:
Routing table entry updated.
  (0) IP: 192.168.10.0, Mask: 255.255.255.0, Peer index: 1, Encrypt: 1, Destination interface: 1 [.1...], Gateway: 0.0.0.0, Valid: 1
(wireguard-fpga)# config routes
Enter new routing table entry:
  Entry index (0-63, or auto) [auto]: 1
  Destination IP address [0.0.0.0]: 192.168.20.0
  Subnet mask [0.0.0.0]: 255.255.255.0
  Peer index (0-63; a WireGuard peer if Encrypt is 1) [0]: 0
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
  Local MAC address [000000000000]: CEBACACAFA89
  Local IP address [0.0.0.0]: 192.168.1.99
  Local port (0-65535) [0]: 51820
  Local ID (8 hex digits) [00000000]: CCBACA41
  Remote MAC address [000000000000]: CEBACACABDAF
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
  (1) Valid: 1, Local MAC: CEBACACAFA89, Local IP: 192.168.1.99, Local port: 51820, Tag: 1, Local ID: 0xCCBACA41
    Remote MAC: CEBACACABDAF, Remote IP: 192.168.1.98, Remote port: 51820, Remote ID: 0xCCBACA01
    Encryption key: 0xFEDCBA9876543210FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210
    Decryption key: 0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
    Send counter: 0x0000000000000000
    Recv counter: 0x0000000000000000
    Recv window: 0x0000000000000000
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
- `loopback.UART.py` - For loopback testing of the UART controller and peripheral hardware (CP2102), through the CLI echo of the application firmware (2.sw/app), idle at its prompt. It sends lines of A–Z, checks each echo byte for byte, and waits for the prompt before the next line, so the 64-byte RX FIFO never overflows.
- `imwr.UART.py ADDR INSTR` - For replacing a single instruction in IMEM (as described in the [UART Data Flow](/1.hw/README.md#uart-data-flow)), the script sends the C_IMWR command followed by a 2-byte address and a 4-byte instruction. Take both from the listing of the firmware the board runs (`3.build/sw_build/main.dump`). With PicoRV32 this modifies the program in real time without resetting the CPU; with eduBOS5 use it only while the CPU is stopped or in reset.
- `busr.UART.py` - Used for reading data from the DMEM/CSR address space (as described in the [UART Data Flow](/1.hw/README.md#uart-data-flow)). Includes an example of reading the GPIO register.
- `busw.UART.py` - Used for writing data to the DMEM/CSR address space (as described in the [UART Data Flow](/1.hw/README.md#uart-data-flow)). Includes an example of writing to the GPIO register.
- `dump_packet.UART.py` - For reading an entire Ethernet packet (structure `eth_raw_packet_t`) from DMEM, including both hexadecimal and textual display of the payload. It reads `eth_packet_rx` (or `--symbol eth_packet_tx`) at the address `nm` finds in the firmware's ELF (`--elf`, default `3.build/sw_build/main.elf`: it must be the build the board runs), or at `--addr`.

Each script takes the serial port (default `/dev/ttyUSB0`; its usage line at the top says how) and exits with status 1 on a timeout, a `C_TOUT` or a checksum or echo mismatch.

--------------------
#### End of Document
