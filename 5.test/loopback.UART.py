# SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba, 2024-2025
#
# SPDX-License-Identifier: BSD-3-Clause

# UART loopback through the CLI of the application firmware (2.sw/app): the
# CLI echoes what it reads. Each round sends a line of A-Z (rotated), checks
# its echo byte for byte, then ends it with CR and waits for the prompt
# ("Unknown command" before it). A line stays under the CLI's 46 characters
# and the RX FIFO's 64 bytes, and the next one goes only after the prompt, so
# no byte is lost to an overflow ("input lost" fails the run).
#
# usage: python3 loopback.UART.py [--port P] [--repeats N]
# Exit status 1 on a mismatch, a timeout or a serial port error

import argparse
import sys

import serial

BAUD_RATE = 115200
TIMEOUT   = 3                          # s, for each answer
PROMPT    = b'(wireguard-fpga)# '       # 2.sw/app/main.cpp
ALPHABET  = b'ABCDEFGHIJKLMNOPQRSTUVWXYZ'

def fail(msg):
    sys.exit(f'  ERROR: {msg}')

def main():
    ap = argparse.ArgumentParser(description='UART loopback through the CLI echo')
    ap.add_argument('--port', default='/dev/ttyUSB0', help='serial port (default /dev/ttyUSB0; Windows: COM3, ...)')
    ap.add_argument('--repeats', type=int, default=1000, help='lines to send (default 1000)')
    args = ap.parse_args()

    try:
        with serial.Serial(port=args.port, baudrate=BAUD_RATE, timeout=TIMEOUT,
                           bytesize=serial.EIGHTBITS, parity=serial.PARITY_NONE,
                           stopbits=serial.STOPBITS_ONE) as ser:
            # an empty line: the prompt again, and the start in step with it
            ser.reset_input_buffer()
            ser.write(b'\r')
            got = ser.read_until(PROMPT)
            if not got.endswith(PROMPT):
                fail(f'no CLI prompt within {TIMEOUT} s (received {got!r}): '
                     'needs the application firmware (2.sw/app), its CLI idle at the prompt')

            for i in range(args.repeats):
                print(f'Iteration {i+1}/{args.repeats}')
                k     = i % len(ALPHABET)
                line  = ALPHABET[k:] + ALPHABET[:k]
                ser.write(line)
                echo = ser.read(len(line))
                if echo != line:
                    fail(f'echo mismatch\n  Sent:     {line!r}\n  Received: {echo!r}')
                ser.write(b'\r')
                got = ser.read_until(PROMPT)
                if b'input lost' in got:
                    fail(f'the firmware lost input bytes: {got!r}')
                if not got.endswith(PROMPT):
                    fail(f'no prompt within {TIMEOUT} s after the line end (received {got!r})')
            print(f'SUCCESS: {args.repeats} lines echoed correctly.')

    except serial.SerialException as e:
        fail(f'serial port {args.port}: {e}')

if __name__ == '__main__':
    main()

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
