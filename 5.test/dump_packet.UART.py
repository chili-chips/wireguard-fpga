# Copyright (C) 2024-2025 Chili.CHIPS*ba
# SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba, 2024-2025
#
# SPDX-License-Identifier: BSD-3-Clause

# Dump an Ethernet packet the firmware holds in DMEM (eth_raw_packet_t,
# 2.sw/app/ethernet.h): by default eth_packet_rx, the last one the CPU took
# from the data plane. Its address moves with every firmware build, so it
# comes from the ELF the board runs (nm), or from --addr.
#
# usage: python3 dump_packet.UART.py [--port P] [--elf F] [--symbol S] [--addr A]
# Exit status 1 on a missing symbol, a timeout, C_TOUT or a checksum mismatch

import argparse
import os
import serial
import shutil
import struct
import subprocess
import sys

def hex_dump(data: bytes, length: int, width: int = 16):
    length = min(length, len(data))
    for i in range(0, length, width):
        chunk = data[i:min(i + width, length)]
        hex_bytes = ' '.join(f"{b:02x}" for b in chunk)
        ascii_bytes = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        print(f"{i:04x}  {hex_bytes:<{width*3}}  {ascii_bytes}")

C_SOP  = 0x12                           # Enter special mode
C_EOP  = 0x14                           # Exit special mode
C_IMPR = 0x05                           # Enter IMEM programming mode
C_ACK  = 0x06                           # ACK for IMEM programming mode
C_TOUT = 0x07                           # Timeout, or a bus address neither DMEM nor CSR: the session ends
C_BUSW = 0x0E                           # Enter DMEM/CSR write data mode
C_BUSR = 0x0F                           # Enter DMEM/CSR read data mode
C_IMWR = 0x1A                           # Enter IMEM write-single-instruction mode

# eth_raw_packet_t (2.sw/app/ethernet.h): dst, src, bypass_stage, bypass_all,
# tid (bytes 0-4), then len (uint32_t, aligned) and payload
OFS_LEN     = 8
OFS_PAYLOAD = 12
ETH_MAX_FRAME_LENGTH = 1536

HERE = os.path.dirname(os.path.abspath(__file__))
ap = argparse.ArgumentParser(description="Dump an eth_raw_packet_t from DMEM over the UART")
ap.add_argument('--port', default='/dev/ttyUSB0', help="serial port (default /dev/ttyUSB0; Windows: COM3, ...)")
ap.add_argument('--elf', default=os.path.join(HERE, '..', '3.build', 'sw_build', 'main.elf'),
                help="the firmware the board runs (default 3.build/sw_build/main.elf)")
ap.add_argument('--symbol', default='eth_packet_rx', help="eth_packet_rx (default) or eth_packet_tx")
ap.add_argument('--addr', type=lambda s: int(s, 0), help="the packet's DMEM address; skips the ELF lookup")
args = ap.parse_args()

# the symbol's address: NM, else the RISC-V toolchain's nm (xPack or Ubuntu's), else nm
def symbol_addr(elf, symbol):
    if not os.path.isfile(elf):
        sys.exit(f"Error: {elf} not found: build the firmware (3.build: make -f MakefileSW) or give --addr")
    nms = [os.environ['NM']] if os.environ.get('NM') else \
          ['riscv-none-elf-nm', 'riscv64-unknown-elf-nm', 'nm']
    for nm in nms:
        if shutil.which(nm):
            out = subprocess.run([nm, elf], capture_output=True, text=True)
            if out.returncode != 0:
                sys.exit(f"Error: {nm} {elf}: {out.stderr.strip()}")
            for line in out.stdout.splitlines():
                f = line.split()
                if len(f) == 3 and f[2] == symbol:
                    return int(f[0], 16)
            sys.exit(f"Error: no symbol {symbol} in {elf}")
    sys.exit(f"Error: no nm found ({', '.join(nms)}; set NM), or give --addr")

address = args.addr if args.addr is not None else symbol_addr(args.elf, args.symbol)
print(f"{args.symbol if args.addr is None else 'packet'} at {address:#010x}")

try:
    ComPort = serial.Serial(args.port)
except serial.SerialException as e:
    sys.exit(f"Error: cannot open {args.port}: {e}")
ComPort.baudrate = 115200               # set Baud rate to 115200, fixed on FPGA side
ComPort.bytesize = serial.EIGHTBITS     # Number of data bits = 8
ComPort.parity   = serial.PARITY_NONE   # No parity
ComPort.stopbits = serial.STOPBITS_ONE  # Number of Stop bits = 1
ComPort.timeout  = 3                    # s: above the UART's 2.1 s bus timeout

def end(msg = None):
    if msg is not None and not msg.startswith("Error: C_TOUT"):
        ComPort.write(struct.pack('B', int(C_EOP)))      # end the session: the bus back to the CPU
    ComPort.close()
    if msg is not None:
        sys.exit(msg)

# One C_BUSR: the word at addr. The answer: 4 data bytes and the checksum, or
# C_TOUT alone (the session over)
def busr(addr):
    ComPort.write(struct.pack('<BI', C_BUSR, addr))
    ans = ComPort.read(5)
    if len(ans) == 1 and ans[0] == C_TOUT:
        end(f"Error: C_TOUT at {addr:#010x}, nothing read: no bus ready within 2.1 s, or an "
            "address neither DMEM nor CSR. The session is over (no EOP sent)")
    if len(ans) < 5:
        end(f"Error: {len(ans)} of 5 answer bytes within 3 s at {addr:#010x}")
    checksum = (sum(struct.pack('<I', addr)) + sum(ans[0:4])) & 0xFF
    if ans[4] != checksum:
        end(f"Error: checksum mismatch at {addr:#010x}: {ans[4]:#04x} received, {checksum:#04x} expected")
    return ans[0:4]

#------------------------------
# Begin communication
#------------------------------

ComPort.write(struct.pack('B', int(C_SOP)))
print(f">> SOP: {C_SOP:#04x}")

#------------------------------
# DPE routing info, tid, length
#------------------------------

hdr = busr(address)
print(f"packet.dst:          {hdr[0]}")
print(f"packet.src:          {hdr[1]}")
print(f"packet.bypass_stage: {hdr[2]}")
print(f"packet.bypass_all:   {hdr[3]}")
print(f"packet.tid:          {busr(address + 4)[0]}")

packet_len = int.from_bytes(busr(address + OFS_LEN), byteorder='little')
print(f"packet.len:          {packet_len}")
if packet_len > ETH_MAX_FRAME_LENGTH:
    end(f"Error: packet.len {packet_len} over {ETH_MAX_FRAME_LENGTH}: not a packet at {address:#010x}")

#------------------------------
# Packet payload
#------------------------------

packet_payload = bytearray()
for i in range(0, packet_len, 4):
    packet_payload += busr(address + OFS_PAYLOAD + i)

print("packet.payload:")
hex_dump(packet_payload, length = packet_len)

#------------------------------
# End communication
#------------------------------

ComPort.write(struct.pack('B', int(C_EOP)))
print(f">> EOP: {C_EOP:#04x}")
end()

#=============================================================
# End-of-File
#=============================================================

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
