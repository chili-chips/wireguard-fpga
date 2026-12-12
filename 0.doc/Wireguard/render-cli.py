#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chili.CHIPS
# SPDX-License-Identifier: BSD-3-Clause
# Render the WireGuard FPGA boot banner and `help` as a terminal window
# (styled like the old minicom screenshot). Text from 2.sw/app/main.cpp.
# Usage: render-cli.py <repo> <out.png>
import re, sys
from PIL import Image, ImageDraw, ImageFont

repo, out = sys.argv[1], sys.argv[2]
src = open(f"{repo}/2.sw/app/main.cpp", encoding="utf-8").read()

cmds = re.findall(r'^\s*\{"([^"]+)",\s*"([^"]+)",\s*\w+\},', src, re.M)
assert len(cmds) == 32, len(cmds)

def f(label, val):
    return "  " + (label + ":").ljust(19) + val

lines = [
    "",
    "==========================================",
    "              WireGuard FPGA",
    "    Copyright © 2024-2026 Chili.CHIPS",
    "==========================================",
    "Hardware v2.0.0, streaming decrypt off",
    "No saved configuration: defaults (show config, save)",
    "Network configuration:",
    f("eth1 IP address", "192.168.1.98"),
    f("eth1 subnet mask", "255.255.255.0"),
]
for k in (2, 3, 4):
    lines += [f(f"eth{k} IP address", "0.0.0.0"), f(f"eth{k} subnet mask", "0.0.0.0")]
lines += [f("MAC address", "CC:BA:CA:CA:00:01"), f("WireGuard on eth", "1"), f("WireGuard port", "51820")]
lines += [f(f"eth{k} MAC", f"CC:BA:CA:CA:00:0{k}") for k in (1, 2, 3, 4)]
lines += ["", "Type 'help' to display commands.", "(wireguard-fpga)# help", "Available commands:"]
lines += ["  " + n.ljust(23) + "- " + h for n, h in cmds]
lines += ["(wireguard-fpga)# █"]

FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
font = ImageFont.truetype(FONT, 26)
bbox = font.getbbox("M")
cw, ch = font.getlength("M"), 34
ST = " CTRL-A Z for help | 115200 8N1 | NOR | Minicom 2.9 | VT102 | Offline | ttyUSB0"
cols = max(max(len(l) for l in lines), len(ST)) + 2
W = int(cw * cols) + 60
TITLE, STATUS = 90, 44
H = TITLE + 20 + ch * len(lines) + STATUS + 30
img = Image.new("RGB", (W + 40, H + 40), (255, 255, 255))
d = ImageDraw.Draw(img)
# window with shadow
d.rounded_rectangle((24, 24, W + 24, H + 24), 22, fill=(200, 200, 200))
d.rounded_rectangle((18, 18, W + 18, H + 18), 22, fill=(48, 10, 36))
d.rounded_rectangle((18, 18, W + 18, 18 + TITLE), 22, fill=(38, 38, 38))
d.rectangle((18, 18 + TITLE - 22, W + 18, 18 + TITLE), fill=(38, 38, 38))
# title-bar buttons
for i, x in enumerate((W - 170, W - 90, W - 10)):
    d.ellipse((x - 20, 18 + 25, x + 20, 18 + 65), fill=(60, 60, 60))
d.rounded_rectangle((40, 18 + 20, 110, 18 + 70), 10, fill=(55, 55, 55))
y = 18 + TITLE + 20
for l in lines:
    d.text((40, y), l, font=font, fill=(236, 236, 236))
    y += ch
# minicom status bar
st = ST
d.rectangle((40, y + 4, W - 4, y + 4 + STATUS - 6), fill=(236, 236, 236))
d.text((40, y + 8), st, font=font, fill=(48, 10, 36))
img.save(out, optimize=True)
print(out, img.size, len(lines), "lines")
