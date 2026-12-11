#!/bin/bash
# Build the blinky bitstream with Vivado and program the board.
#
#   VIVADO           the vivado command (default: vivado on PATH)
#   VIVADO_SETTINGS  optional settings64.sh to source first
#
# e.g. VIVADO=~/Xilinx/2026.2/Vivado/bin/vivado 3.build/run.sh

set -e

VIVADO="${VIVADO:-vivado}"

if [ -n "$VIVADO_SETTINGS" ]; then
    if [ ! -f "$VIVADO_SETTINGS" ]; then
        echo "Error: Vivado settings file does not exist at $VIVADO_SETTINGS"
        exit 1
    fi
    source "$VIVADO_SETTINGS"
fi

if ! command -v "$VIVADO" > /dev/null; then
    echo "Error: $VIVADO not found: put vivado on PATH or set VIVADO"
    exit 1
fi

# The TCL scripts use paths relative to this directory
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# Check if the build.tcl exists
if [ ! -f "build.tcl" ]; then
    echo "Error: build.tcl does not exist in $SCRIPT_DIR"
    exit 1
fi

# Check if the program-board.tcl exists
if [ ! -f "program-board.tcl" ]; then
    echo "Error: program-board.tcl does not exist in $SCRIPT_DIR"
    exit 1
fi

# Run the build TCL script with Vivado
"$VIVADO" -mode batch -source build.tcl

# Run the programming TCL script with Vivado
"$VIVADO" -mode batch -source program-board.tcl
