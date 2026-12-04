#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba
#
# SPDX-License-Identifier: BSD-3-Clause
#
# The black boxes of a design, less those that have a model here (README.md):
#   <name>.sv       a hand-written model: its stub is left out
#   one-clock.txt   a block with one clock: its stub becomes a clocked shell,
#                   made from its ports. Every input bit is sampled by a flop of
#                   that clock, every output bit comes from one. What goes on in
#                   between is not modeled: each output follows all inputs
#
# usage:  python3 gen_models.py <stubs.sv> > <out.sv>
#   the stubs: "(* blackbox *)", a module header, old style or ANSI, with one port
#   declaration per line (gen_xilinx_bb.py, gen_core_bb.py)

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def one_clock():
  for line in open(HERE + '/one-clock.txt'):
    line = line.split('#')[0].split()
    if line:
      yield line[0], line[1]


def shell(stub, name, clock):
  ports = {'input': [], 'output': []}
  decl = (r'^ *(input|output|inout)\b *(?:(?:wire|reg)\b)? *(?:signed\b)? *(?:\[[^\]]*\])?'
          r' *(\w+(?: *, *\w+)*) *[,;]?$')
  found = re.findall(decl, stub, re.M)
  if len(found) != len(re.findall(r'^ *(?:input|output|inout)\b', stub, re.M)):
    sys.exit('gen_models.py: %s has a port declaration it does not read' % name)
  for direction, names in found:
    if direction == 'inout':
      sys.exit('gen_models.py: %s has an inout port' % name)
    ports[direction] += [n.strip() for n in names.split(',')]
  if clock not in ports['input']:
    sys.exit('gen_models.py: %s has no clock input %s' % (name, clock))
  inputs = '{%s}' % ', '.join(p for p in ports['input'] if p != clock)
  outputs = '{%s}' % ', '.join(ports['output'])
  return re.sub(r'^\(\* *blackbox *\*\)\n', '', stub).replace('endmodule', '''\
  logic [$bits(%s)-1:0] shell_i;
  logic [$bits(%s)-1:0] shell_o;
  always_ff @(posedge %s) begin
    shell_i <= %s;
    shell_o <= {$bits(shell_o){^shell_i}};
  end
  assign %s = shell_o;
endmodule''' % (inputs, outputs, clock, inputs, outputs))


def main(path):
  shells = dict(one_clock())
  for stub in re.findall(r'^\(\* *blackbox *\*\)\s*\nmodule .*?^endmodule\n?', open(path).read(), re.M | re.S):
    name = re.search(r'^module\s+(\w+)', stub, re.M).group(1)
    if os.path.exists('%s/%s.sv' % (HERE, name)):
      continue
    print(shell(stub, name, shells[name]) if name in shells else stub)


if __name__ == '__main__':
  main(sys.argv[1])

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
