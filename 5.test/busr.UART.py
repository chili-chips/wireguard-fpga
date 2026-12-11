# Copyright (C) 2024-2025 Chili.CHIPS*ba
# SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba, 2024-2025
#
# SPDX-License-Identifier: BSD-3-Clause

import textwrap
import serial
import struct
import sys
import time

C_SOP  = 0x12                           # Enter special mode
C_EOP  = 0x14                           # Exit special mode
C_IMPR = 0x05                           # Enter IMEM programming mode
C_ACK  = 0x06                           # ACK for IMEM programming mode
C_TOUT = 0x07                           # Timeout, or a bus address neither DMEM nor CSR: the session ends
C_BUSW = 0x0E                           # Enter DMEM/CSR write data mode
C_BUSR = 0x0F                           # Enter DMEM/CSR read data mode
C_IMWR = 0x1A                           # Enter IMEM write-single-instruction mode

# usage: python3 busr.UART.py [port]    default /dev/ttyUSB0 (Windows: COM3, ...)
# Exit status 1 on a timeout, C_TOUT or a checksum mismatch
PORT = sys.argv[1] if len(sys.argv) > 1 else '/dev/ttyUSB0'
try:
    ComPort = serial.Serial(PORT)
except serial.SerialException as e:
    sys.exit(f"Error: cannot open {PORT}: {e}")
ComPort.baudrate = 115200               # set Baud rate to 115200, fixed on FPGA side
ComPort.bytesize = serial.EIGHTBITS     # Number of data bits = 8
ComPort.parity   = serial.PARITY_NONE   # No parity
ComPort.stopbits = serial.STOPBITS_ONE  # Number of Stop bits = 1
ComPort.timeout  = 3                   # s: above the UART's 2.1 s bus timeout

ot = ComPort.write(struct.pack('B', int(C_SOP)))         #Send C_SOP to FPGA
print("SOP:   ", hex(C_SOP))

ot = ComPort.write(struct.pack('B', int(0x0F)))          #Send C_BUSR enter DMEM/CSR read data mode
print("CMD:   ", hex(0x0F))

ot = ComPort.write(struct.pack('B', int(0x48)))          #Send ADDR0 to FPGA
print("ADDR0: ", hex(0x48))

ot = ComPort.write(struct.pack('B', int(0x00)))          #Send ADDR1 to FPGA
print("ADDR1: ", hex(0x00))

ot = ComPort.write(struct.pack('B', int(0x00)))          #Send ADDR2 to FPGA
print("ADDR2: ", hex(0x00))

ot = ComPort.write(struct.pack('B', int(0x20)))          #Send ADDR3 to FPGA
print("ADDR3: ", hex(0x20))

# The answer: 4 data bytes and the checksum, or C_TOUT alone (nothing read,
# the session over: no bus ready within the UART's 2.1 s timeout, or an address
# neither DMEM nor CSR). A first data byte 0x07 is told from C_TOUT by the
# bytes after it: none follow C_TOUT. Send nothing before the answer
ans = ComPort.read(5)                                    #Receive DATA0..3 and the checksum
if len(ans) == 1 and ans[0] == C_TOUT:
    ComPort.close()
    sys.exit("Error: C_TOUT, nothing read: no bus ready within 2.1 s, or an address "
             "neither DMEM nor CSR. The session is over (no EOP sent)")
if len(ans) < 5:
    ComPort.close()
    sys.exit(f"Error: {len(ans)} of 5 answer bytes within 3 s")

it1 = ans[0:1]
print(f"DATA0:  {hex(int.from_bytes(it1, byteorder='big'))}")

it2 = ans[1:2]
print(f"DATA1:  {hex(int.from_bytes(it2, byteorder='big'))}")

it3 = ans[2:3]
print(f"DATA2:  {hex(int.from_bytes(it3, byteorder='big'))}")

it4 = ans[3:4]
print(f"DATA3:  {hex(int.from_bytes(it4, byteorder='big'))}")

checksum = 0x48 + 0x00 + 0x00 + 0x20 + int.from_bytes(it1, byteorder='big') + int.from_bytes(it2, byteorder='big') + int.from_bytes(it3, byteorder='big') + int.from_bytes(it4, byteorder='big');
checksum = int(checksum & 0xFF)
print("ECS:   ", hex(checksum))

rcs = ans[4]                                             #the checksum from FPGA
print(f"RCS:    {hex(rcs)}")
if rcs != checksum:
    ComPort.write(struct.pack('B', int(C_EOP)))          #End the session: the bus back to the CPU
    ComPort.close()
    sys.exit(f"Error: checksum mismatch: {hex(rcs)} received, {hex(checksum)} expected")

ot = ComPort.write(struct.pack('B', int(C_EOP)))         #Send C_EOP to FPGA
print("EOP:   ", hex(C_EOP))

ComPort.close()

#=============================================================
# End-of-File
#=============================================================

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
