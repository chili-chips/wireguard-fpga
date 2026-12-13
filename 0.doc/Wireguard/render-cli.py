#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chili.CHIPS
# SPDX-License-Identifier: BSD-3-Clause
# Render the WireGuard FPGA boot banner and `help` as a terminal window
# (styled like the old minicom screenshot). The text comes from the
# sources: the banner and the commands from 2.sw/app/main.cpp, the network
# defaults from 2.sw/app/network.c, the version and the streaming-decrypt
# switch from 1.hw/top_pkg.sv. The PNG carries that text (a PNG text chunk:
# iTXt, key "cli"; tEXt is Latin-1 only, the cursor is not), so --check
# can tell a stale picture without rendering.
# Usage: render-cli.py <repo> <out.png>
#        render-cli.py --check <repo> <png>   (exit 1 when stale)
import re, sys

check = sys.argv[1:2] == ["--check"]
args = sys.argv[2:] if check else sys.argv[1:]
if len(args) != 2:
    sys.exit("usage: render-cli.py [--check] <repo> <png>")
repo, out = args


def read(path):
    return open(f"{repo}/{path}", encoding="utf-8").read()


def one(pattern, text, what):
    m = re.search(pattern, text, re.S | re.M)
    if not m:
        sys.exit(f"render-cli.py: {what} not found")
    return m


main = read("2.sw/app/main.cpp")
net = read("2.sw/app/network.c")
pkg = read("1.hw/top_pkg.sv")

cmds = re.findall(r'^\s*\{"([^"]+)",\s*"([^"]+)",\s*\w+\},', main, re.M)
assert len(cmds) == 33, len(cmds)

# the banner: the four uart_send lines from the first row of '='
ban = one(r'uart_send\("\\r\\n(=+)\\r\\n"\);\s*uart_send\("([^"]*)\\r\\n"\);\s*'
          r'uart_send\("([^"]*)\\r\\n"\);\s*uart_send\("(=+)\\r\\n"\);', main, "banner")
banner = [ban.group(k).replace("\\u00A9", "©") for k in (1, 2, 3, 4)]

# the version and the streaming-decrypt default (top_pkg.sv)
rev = [one(rf"localparam\s+int\s+REV_{p}\s*=\s*(\d+);", pkg, f"REV_{p}").group(1)
       for p in ("MAJOR", "MIDDLE", "MINOR")]
stream = one(r"localparam\s+bit\s+TOP_STREAM_DECRYPT\s*=\s*1'b([01]);", pkg, "TOP_STREAM_DECRYPT")
hw = f"Hardware v{'.'.join(rev)}, streaming decrypt {'on' if stream.group(1) == '1' else 'off'}"

# the network defaults (network.c net_config_defaults: eth1's address and
# mask, the MAC; WireGuard on eth1, port 51820; eth2 to eth4 no address)
d = one(r"net_config_defaults.*?def = \{\s*\{\{\{([\d, ]+)\},\s*\{([\d, ]+)\}\}\},\s*\{([^}]+)\},\s*"
        r"DPE_ADDR_ETH_(\d)", net, "net_config_defaults")
ip = ".".join(x.strip() for x in d.group(1).split(","))
mask = ".".join(x.strip() for x in d.group(2).split(","))
mac = [int(x, 0) for x in d.group(3).split(",")]
wg_ifc = d.group(4)
wg_port = one(r"config->wg_port == 0\) config->wg_port = (\d+);", net, "the WireGuard port").group(1)


def macs(m):
    return ":".join(f"{b:02X}" for b in m)


def f(label, val):
    return "  " + (label + ":").ljust(19) + val


lines = ["", *banner, hw, "No saved configuration: defaults (show config, save)",
         "Network configuration:", f("eth1 IP address", ip), f("eth1 subnet mask", mask)]
for k in (2, 3, 4):
    lines += [f(f"eth{k} IP address", "0.0.0.0"), f(f"eth{k} subnet mask", "0.0.0.0")]
lines += [f("MAC address", macs(mac)), f("WireGuard on eth", wg_ifc), f("WireGuard port", wg_port)]
lines += [f(f"eth{k} MAC", macs(mac[:5] + [(mac[5] + k - 1) & 0xFF])) for k in (1, 2, 3, 4)]
lines += ["", "Type 'help' to display commands.", "(wireguard-fpga)# help", "Available commands:"]
lines += ["  " + n.ljust(23) + "- " + h for n, h in cmds]
lines += ["(wireguard-fpga)# █"]
text = "\n".join(lines)

from PIL import Image, ImageDraw, ImageFont, PngImagePlugin

if check:
    have = Image.open(out).text.get("cli")
    if have != text:
        sys.exit(f"{out}: stale: run render-cli.py")
    print(out, "up to date")
    sys.exit(0)

FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
font = ImageFont.truetype(FONT, 26)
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
d.rectangle((40, y + 4, W - 4, y + 4 + STATUS - 6), fill=(236, 236, 236))
d.text((40, y + 8), ST, font=font, fill=(48, 10, 36))
meta = PngImagePlugin.PngInfo()
meta.add_itxt("cli", text)  # iTXt: UTF-8 (the banner's ©, the cursor)
img.save(out, optimize=True, pnginfo=meta)
print(out, img.size, len(lines), "lines")
