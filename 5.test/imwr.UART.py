# Copyright (C) 2024-2025 Chili.CHIPS*ba
# SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba, 2024-2025
#
# SPDX-License-Identifier: BSD-3-Clause

# Replace one instruction in IMEM (C_IMWR), the CPU not reset. With eduBOS5
# (the default CPU) only while the CPU is stopped or in reset (1.hw/README.md,
# UART Data Flow). The address and the instruction depend on the firmware
# build: take them from its listing (3.build/sw_build/main.dump).
#
# usage: python3 imwr.UART.py ADDR INSTR [port]
#        ADDR   IMEM byte address, a multiple of 4 below 0x10000 (C_IMWR has 2
#               address bytes: the first 64 KiB of IMEM only)
#        INSTR  the new 32-bit instruction, e.g. 0x0000f7b7
#        port   default /dev/ttyUSB0 (Windows: COM3, ...)
# Exit status 1 on a bad argument, a timeout, C_TOUT or a checksum mismatch

import serial
import struct
import sys

C_SOP  = 0x12                           # Enter special mode
C_EOP  = 0x14                           # Exit special mode
C_IMPR = 0x05                           # Enter IMEM programming mode
C_ACK  = 0x06                           # ACK for IMEM programming mode
C_TOUT = 0x07                           # Timeout: the session ends
C_BUSW = 0x0E                           # Enter DMEM/CSR write data mode
C_BUSR = 0x0F                           # Enter DMEM/CSR read data mode
C_IMWR = 0x1A                           # Enter IMEM write-single-instruction mode

if len(sys.argv) < 3:
    sys.exit("usage: python3 imwr.UART.py ADDR INSTR [port]  (e.g. 0x07c0 0x0000f7b7)")
try:
    addr  = int(sys.argv[1], 0)
    instr = int(sys.argv[2], 0)
except ValueError:
    sys.exit("Error: ADDR and INSTR must be numbers (0x... for hex)")
if addr < 0 or addr > 0xFFFC or addr % 4 != 0:
    sys.exit(f"Error: ADDR {hex(addr)}: a multiple of 4 below 0x10000")
if instr < 0 or instr > 0xFFFFFFFF:
    sys.exit(f"Error: INSTR {hex(instr)}: 32 bits")
PORT = sys.argv[3] if len(sys.argv) > 3 else '/dev/ttyUSB0'

try:
    ComPort = serial.Serial(PORT)
except serial.SerialException as e:
    sys.exit(f"Error: cannot open {PORT}: {e}")
ComPort.baudrate = 115200               # set Baud rate to 115200, fixed on FPGA side
ComPort.bytesize = serial.EIGHTBITS     # Number of data bits = 8
ComPort.parity   = serial.PARITY_NONE   # No parity
ComPort.stopbits = serial.STOPBITS_ONE  # Number of Stop bits = 1
ComPort.timeout  = 3                    # s: above the UART's 2.1 s timeout

ot = ComPort.write(struct.pack('B', int(C_SOP)))         #Send C_SOP to FPGA
print("SOP:   ", hex(C_SOP))

ot = ComPort.write(struct.pack('B', int(C_IMWR)))        #Send C_IMWR to enter IMEM write-single-instruction data mode
print("CMD:   ", hex(C_IMWR))

payload = struct.pack('<HI', addr, instr)                #ADDR0..1, DATA0..3: little-endian
for i, b in enumerate(payload):
    ComPort.write(struct.pack('B', b))
    print(f"{'ADDR' if i < 2 else 'DATA'}{i if i < 2 else i - 2}: ", hex(b))

checksum = sum(payload) & 0xFF
print("ECS:   ", hex(checksum))

# The answer: the checksum, or C_TOUT (the session over). A checksum of 0x07
# cannot be told from C_TOUT
it1 = (ComPort.read(1))                                  #Receive checksum from FPGA
if len(it1) == 0:
    ComPort.close()
    sys.exit("Error: no answer within 3 s")
rcs = it1[0]
print(f"RCS:    {hex(rcs)}")
if rcs == C_TOUT and checksum != C_TOUT:
    ComPort.close()
    sys.exit("Error: C_TOUT, the session is over (no EOP sent)")
if rcs != checksum:
    ComPort.write(struct.pack('B', int(C_EOP)))          #End the session: the bus back to the CPU
    ComPort.close()
    sys.exit(f"Error: checksum mismatch: {hex(rcs)} received, {hex(checksum)} expected")

ot = ComPort.write(struct.pack('B', int(C_EOP)))         #Send C_EOP to FPGA
print("EOP:   ", hex(C_EOP))

ComPort.close()                          # Close the Com port

#=============================================================
# End-of-File
#=============================================================

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
