#!/usr/bin/perl
# SPDX-FileCopyrightText: 2026 Chili.CHIPS
#
# SPDX-License-Identifier: BSD-3-Clause

#==========================================================================
# Description:
#   pack-structs.pl: makes PeakRDL regblock's structs packed, in place.
#   PeakRDL makes them unpacked by choice, with no option (PeakRDL-regblock
#   #62, #160); packed, every simulator and synthesis tool takes them (Icarus
#   has no unpacked ones). A register array in a struct, name[N], becomes the
#   packed array [N-1:0] name: name[i] is the same element, element 0 at the
#   least significant end (as byte 0 of a little-endian word). Only the order
#   of the elements in the struct's bits changes, which the design never
#   reads as a whole; the logic is the same, checked with Yosys.
#
#   usage: perl pack-structs.pl csr.sv csr_pkg.sv
#
#   Master: openCologne-PCIE 4.build/csr_build; copies in openPCIE, eduBOS5,
#   Elreg-Phase2, wireguard-fpga and uberClock must match.
#==========================================================================

use strict;
use warnings;

$^I = '';  # in place
my $depth = 0;  # struct nesting
while (<>) {
    if (/\bstruct\b[^;]*\{/) {
        s/\bstruct \{/struct packed {/;
        $depth++;
    }
    elsif ($depth > 0 && /^\s*\}/) {
        # the end of a nested struct, with an array: } name[N];
        s/\}\s*(\w+)\s*\[(\d+)\]\s*;/"} [" . ($2 - 1) . ":0] $1;"/e;
        $depth--;
    }
    elsif ($depth > 0) {
        # a member array: type name[N]; the new dimension goes first, after
        # the base type (logic [7:0] x[2] -> logic [1:0][7:0] x)
        s{^(\s*)([\w:]+)(.*?)\s+(\w+)\s*\[(\d+)\]\s*;}
         {"$1$2 [" . ($5 - 1) . ":0]$3 $4;"}e;
    }
    print;
}
