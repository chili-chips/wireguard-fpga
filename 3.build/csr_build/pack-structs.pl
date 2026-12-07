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
#   packed array [0:N-1] name: name[i] is the same element, and the bits lie
#   in the same order (element 0 the most significant, as when the unpacked
#   one is flattened). The logic is the same; the csr module is checked equal
#   to the unpacked one with Yosys.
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
        s/\}\s*(\w+)\s*\[(\d+)\]\s*;/"} [0:" . ($2 - 1) . "] $1;"/e;
        $depth--;
    }
    elsif ($depth > 0) {
        # a member array: type name[N]; the new dimension goes first, after
        # the base type (logic [7:0] x[2] -> logic [0:1][7:0] x)
        s{^(\s*)([\w:]+)(.*?)\s+(\w+)\s*\[(\d+)\]\s*;}
         {"$1$2 [0:" . ($5 - 1) . "]$3 $4;"}e;
    }
    print;
}
