# SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba
# 
# SPDX-License-Identifier: BSD-3-Clause

open_project wireguard.xpr

reset_run synth_1
reset_run impl_1
file delete -force [file join [get_property DIRECTORY [get_runs impl_1]] top.timing_failed.bit]

# a failed run or missed timing ends the build with an error (exit 1)
proc check_run {run done} {
  set status [get_property STATUS [get_runs $run]]
  if {[get_property PROGRESS [get_runs $run]] ne "100%" || ![string match "$done*" $status]} {
    puts "ERROR: $run: $status"
    exit 1
  }
}

launch_runs synth_1 -jobs 6
wait_on_run synth_1
check_run synth_1 "synth_design Complete"

launch_runs impl_1 -to_step write_bitstream -jobs 6
wait_on_run impl_1
check_run impl_1 "write_bitstream Complete"

set wns [get_property STATS.WNS [get_runs impl_1]]
set whs [get_property STATS.WHS [get_runs impl_1]]
puts "impl_1: WNS $wns ns, WHS $whs ns"
if {$wns < 0 || $whs < 0} {
  # make deletes top.bit on the error (.DELETE_ON_ERROR, MakefileHW); keep a
  # copy under its own name, for a lab try only: it may fail on the board
  set bit [file join [get_property DIRECTORY [get_runs impl_1]] top.bit]
  if {[file exists $bit]} {
    file copy -force $bit [file join [file dirname $bit] top.timing_failed.bit]
    puts "impl_1: top.bit kept as top.timing_failed.bit"
  }
  puts "ERROR: impl_1 misses timing"
  exit 1
}

exit

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
