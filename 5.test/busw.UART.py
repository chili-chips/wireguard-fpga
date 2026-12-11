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

# usage: python3 busw.UART.py [port]    default /dev/ttyUSB0 (Windows: COM3, ...)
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

ot = ComPort.write(struct.pack('B', int(C_BUSW)))        #Send C_BUSW to enter DMEM/CSR write data mode
print("CMD:   ", hex(C_BUSW))

ot = ComPort.write(struct.pack('B', int(0x48)))          #Send ADDR0 to FPGA
print("ADDR0: ", hex(0x48))

ot = ComPort.write(struct.pack('B', int(0x00)))          #Send ADDR1 to FPGA
print("ADDR1: ", hex(0x00))

ot = ComPort.write(struct.pack('B', int(0x00)))          #Send ADDR2 to FPGA
print("ADDR2: ", hex(0x00))

ot = ComPort.write(struct.pack('B', int(0x20)))          #Send ADDR3 to FPGA
print("ADDR3: ", hex(0x20))

ot = ComPort.write(struct.pack('B', int(0x00)))          #Send DATA0 to FPGA
print("DATA0: ", hex(0x00))

ot = ComPort.write(struct.pack('B', int(0x03)))          #Send DATA1 to FPGA
print("DATA1: ", hex(0x03))

ot = ComPort.write(struct.pack('B', int(0x00)))          #Send DATA2 to FPGA
print("DATA2: ", hex(0x00))

ot = ComPort.write(struct.pack('B', int(0x00)))          #Send DATA3 to FPGA
print("DATA3: ", hex(0x00))

ot = ComPort.write(struct.pack('B', int(0x0F)))          #Send WE to FPGA
print("WE:    ", hex(0x0F))

checksum = 0x48 + 0x00 + 0x00 + 0x20 + 0x00 + 0x03 + 0x00 + 0x00 + 0x0F;
checksum = int(checksum & 0xFF)
print("ECS:   ", hex(checksum))

# The answer: the checksum once the write is done, or C_TOUT (nothing written,
# the session over: no bus ready within the UART's 2.1 s timeout, or an address
# neither DMEM nor CSR). Send nothing before it: bytes meanwhile are dropped.
# A checksum of 0x07 reads as C_TOUT: then the answer cannot tell them apart
# (read the word back with busr.UART.py)
it1 = (ComPort.read(1))                                  #Receive checksum from FPGA
if len(it1) == 0:
    ComPort.close()
    sys.exit("Error: no answer within 3 s")
rcs = it1[0]
print(f"RCS:    {hex(rcs)}")
if rcs == C_TOUT and checksum != C_TOUT:
    ComPort.close()
    sys.exit("Error: C_TOUT, nothing written: no bus ready within 2.1 s, or an address "
             "neither DMEM nor CSR. The session is over (no EOP sent)")
if rcs != checksum:
    ComPort.write(struct.pack('B', int(C_EOP)))          #End the session: the bus back to the CPU
    ComPort.close()
    sys.exit(f"Error: checksum mismatch: {hex(rcs)} received, {hex(checksum)} expected")
if checksum == C_TOUT:
    print("Note: checksum 0x07 equals C_TOUT; read the word back to be sure it landed")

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
