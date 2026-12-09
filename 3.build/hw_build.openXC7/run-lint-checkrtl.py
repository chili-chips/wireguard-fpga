#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba
#
# SPDX-License-Identifier: BSD-3-Clause
#
# The checkrtl phase of run-lint.sh: the JSON report of the checkrtl Yosys
# plugin (chipsalliance/uhdm2rtlil) as lint findings.
#
# One kind of finding is dropped here, a bug of the plugin: "cdc/sync_enable"
# (the first flop of a synchronizer holds its value) on a flop with no enable
# pin. The plugin takes a synchronous reset pin for an enable, so it reports
# every synchronizer that has one (commit 8b18c1fe). With an enable pin, or
# when the flop is not found in the netlist, the finding stays.
#
# usage:  python3 run-lint-checkrtl.py <report.json> <netlist.json> [<report.json> ...]
#   the report: checkrtl -json; the netlist: write_json just before it; more
#   reports: further checkrtl runs on the same netlist (rstglitch -all)
#
# Output: one line per finding,
#   "<file>:<line>: '<signal> [<bits>]' <rule>/<kind>: <text>"
#   ("constraints:0" and the constraint's object for a finding of rule sdc
#   that names no design source)
# Exit status 1 when the report cannot stand for a check: fewer than two
# clock domains found.

import json
import sys

FF = {'$dff', '$dffe', '$adff', '$adffe', '$sdff', '$sdffe', '$sdffce',
      '$aldff', '$aldffe', '$dffsr', '$dffsre'}


def flops(path):
  """(signal -> its bits, lowest index first; net -> the flop that drives it)"""
  nl = json.load(open(path))
  top = [d for d in nl['modules'].values() if d.get('attributes', {}).get('top')]
  if len(top) != 1:
    sys.exit('error: need one top module, found %d' % len(top))
  names = {n: (d['bits'], d.get('offset', 0)) for n, d in top[0]['netnames'].items()}
  q = {}
  for c in top[0]['cells'].values():
    if c['type'] in FF:
      for b in c['connections']['Q']:
        q[b] = c
  return names, q


def no_enable(f, names, q):
  """every flop of the finding is there, and none has an enable pin"""
  if f['wire'] not in names:
    return False
  bits, offset = names[f['wire']]
  for i in range(f['lo'] - offset, f['hi'] - offset + 1):
    if not 0 <= i < len(bits) or bits[i] not in q or 'EN' in q[bits[i]]['connections']:
      return False
  return True


def file_line(src):
  """The plugin's source, 'file:line.col' or 'file:line.col-line.col' (of
  several, '|'-separated, the first), as 'file:line'."""
  first = src.split('|')[0]
  path, sep, pos = first.rpartition(':')
  return path + sep + pos.split('.')[0].split('-')[0] if sep else first


def main(report, netlist, *more):
  rep = json.load(open(report))
  for m in more:
    rep['findings'] += json.load(open(m))['findings']
  if len(rep['clocks']) < 2:
    print('error: %d clock domain(s) found' % len(rep['clocks']), file=sys.stderr)
    return 1
  for c in rep['clocks']:
    print('clock %s: %d flip-flop bits' % (c['name'], c['bits']), file=sys.stderr)
  if rep['unknown_clock_bits']:
    print('%d flip-flop bits with no clock identified: not checked' % rep['unknown_clock_bits'])
  names, q = flops(netlist)
  dropped = 0
  seen = set()
  for f in rep['findings']:
    if f['waived']:
      continue
    if (f['rule'], f['kind']) == ('cdc', 'sync_enable') and no_enable(f, names, q):
      dropped += 1
      continue
    # a finding on a constraint (rule sdc) can name no design source: the
    # constraint's object instead
    src = f.get('src') or 'constraints:0'
    line = "%s: '%s' %s/%s: %s" % (file_line(src),
                                   f.get('range') or f.get('object', ''),
                                   f['rule'], f['kind'], f['text'])
    if line not in seen:  # rstglitch is in both runs
      seen.add(line)
      print(line)
  print('%d sync_enable finding(s) on flops with no enable dropped' % dropped, file=sys.stderr)
  return 0


if __name__ == '__main__':
  sys.exit(main(*sys.argv[1:]))

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
