# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

An open-source, FPGA-based implementation of WireGuard VPN — a self-sufficient (no PC host) SoC on a low-cost Artix-7 (AX7201, 4x 1000Base-T) board, with all gateware in Verilog/SystemVerilog and supported by open-source tools end to end. The system splits into two layers:

- **Control plane** (software): a soft RISC-V CPU running bare-metal C/C++ that implements the WireGuard protocol handshake, session management, cryptokey routing table maintenance, and a UART CLI. Never touches the bulk datapath.
- **Data plane** (hardware): a Data Plane Engine (DPE) — a pipelined RTL AXI4-Stream datapath doing IP routing, WireGuard encapsulation/decapsulation, and ChaCha20-Poly1305 AEAD crypto at (aspirationally) wire speed across 4x 1Gbps ports.

The two planes talk exclusively through a CSR-based HAL, auto-generated from a single SystemRDL spec so hardware RTL, RISC-V firmware, and the co-simulation testbench all share one register API.

See the root `README.md` for the full architecture writeup (HW/SW partitioning diagrams, DPE dataflow example walkthrough, project phase tracker) — it's long and detailed; read it before making cross-cutting changes.

## Repository Layout

```
1.hw/          SystemVerilog RTL: DPE cores and their packages (ip.dpe/), IP lookup engine
               (ip.lkup/: route table + lookup), Ethernet port glue
               (ip.eth/: MAC/PHY wrappers, GMII), infra (ip.infra/: axis_if, CSR, FIFOs, UART, clocking),
               soft CPU (ip.cpu/: eduBOS5 default, or PicoRV32), top.sv + top.filelist,
               top_pkg.sv (build choices: version, feature switches, CPU options, core profile)
2.sw/          Bare-metal C/C++ firmware for the RISC-V control plane (app/), CSR register tests (tests/)
3.build/       Build orchestration — see "Build Commands" below
4.sim/         VProc/Verilator co-simulation testbench (RTL soc_cpu or virtual-processor RISC-V models)
5.test/        UART-based hardware bring-up/test scripts + lab test topology instructions (README.md)
99.warmup/     Standalone bring-up exercises (blinky, Ethernet, crypto primitives, PicoRV32) — early
               learning/prototyping, not part of the production build
0.doc/         Architecture docs, datasheets, diagrams — not code
```

`3.build/` has two independent, parallel HLS crypto-core subprojects, each with its own `CLAUDE.md` — **read the relevant one before touching either**:
- `3.build/pipelinec_build/` — the original C/PipelineC HLS ChaCha20-Poly1305 implementation (has known Poly1305 math and ciphertext-length bugs, intentionally left as-is).
- `3.build/pypeline_build/` — a from-scratch Python/Pypeline port of the same design, RFC 8439-conformant, with those bugs fixed. **Its tags/ciphertext lengths deliberately differ from the C version — do not port fixes back to `pipelinec_build/`.**

## Build Commands

The overall build is three independent stages, each with its own top-level Makefile in `3.build/`, run in this dependency order:

**1. CSR/HAL generation** (`3.build/MakefileCSR`) — compiles `3.build/csr_build/csr.rdl` (SystemRDL) via `peakrdl`/`systemrdl-compiler` into the CSR RTL and `csr.h`; `csr_build/csr_regs.h` wraps it, so the RISC-V firmware, the VProc co-simulation and the RTL all share one register map:
```bash
make -f MakefileCSR         # generates 3.build/csr_build/generated-files/*
make -f MakefileCSR clean-all     # also deletes the checked-in generated files
```

**2. Firmware build** (`3.build/MakefileSW`) — must run before the hardware build, since it produces `imem.INIT.vh`, consumed by synthesis. Requires `riscv64-unknown-elf-gcc` (Ubuntu: `sudo apt install gcc-riscv64-unknown-elf`, per the `3.build/MakefileSW` header; `0.doc/1.README.Tool-Installs.txt` does not cover it):
```bash
make -f MakefileSW sw_all        # -> 3.build/sw_build/{main.elf,main.hex,main.bin,main.dump,imem.INIT.vh}
make -f MakefileSW CROSS=riscv-none-elf- sw_all   # same, with the xPack riscv-none-elf-gcc
make -f MakefileSW program       # reprogram IMEM over UART on already-configured hardware, no resynthesis
```

**3. Hardware build** — two independent toolchains target the same RTL (`1.hw/top.filelist`):
```bash
# Vivado (proprietary reference flow)
make -f MakefileHW              # -> hw_build.Vivado/wireguard.runs/impl_1/top.bit
make -f MakefileHW program

# openXC7 main (Yosys main read_slang + nextpnr-himbaechel main via the nextpnr-xilinx shim; not a release)
cd hw_build.openXC7
make check-env check-sources    # NEXTPNR_XILINX_DIR = openXC7 prefix, or its bin on PATH
make                            # -> build_artifacts.slang/top.bit (~8 min, 3 GB)
```
The default `top.filelist` builds the real `dpe_switch`, which does not route on openXC7 yet (#68); for a bitstream today, select `dpe_switch.DUMMY.sv` (the ~8 min is DUMMY on v1.0.0). openXC7 needs the software built first for `imem.INIT.vh`. `FRONTEND=sv2v` converts with sv2v instead of `read_slang`; `TOOLCHAIN=old` is the legacy nextpnr-xilinx flow. nextpnr gets only the port lines of `top.xdc` (minus the `eN_txc` MII clocks, nextpnr#241) plus `top.openxc7.xdc`, the TX clock mux is a `BUFGCTRL` instance (`IGNORE1` high), and `NEXTPNR_OPTS` (`--tmg-ripup --placer-heap-timingweight 30`) is what closes the Ethernet RX clocks; issues in the `3.build/README.md` openXC7 table.

**Simulation** (`4.sim/`, Verilator-based, VProc co-sim):
```bash
make -f MakefileVProc.mk run                 # build + run batch sim, native VUserMain0.cpp test code
make -f MakefileVProc.mk BUILD=ISS run        # run RISC-V-compiled code on the rv32 ISS instead
make -f MakefileVProc.mk gui                  # same, then WaveCrux (WAVECRUX=...; File > Open wave.GMII.wavecrux)
make -f MakefileVProc.mk clean
```
`soc_cpu` is auto-selected between RTL (eduBOS5/PicoRV32; IBEX exists only as an ISS timing model) and the VProc virtual-processor model depending on which files are in `top.filelist`; see `4.sim/README.md` for the full picture (co-sim HAL usage, ISS timing models, PCAP replay, gdb debugging). `4.sim/Makefile` runs `MakefileVProc.mk CPU=rtl`: the RTL `soc_cpu` that `1.hw/top.filelist` lists (eduBOS5 by default) runs the firmware, and VProc still drives the UDP BFMs.

**Lint, format, LEQ** (`3.build/hw_build.openXC7/`, as on openPCIE; sources from `1.hw/top.filelist`, plus the DPE blocks inside `dpe_switch`, each also linted as a top of its own (`BLOCK_TOPS` in `sources.sh`: a block with `axis_if` ports through its wrapper `<block>_top.sv`, which makes the interfaces with the DPE's parameters); CI: `.github/workflows/lint.yml`, `verible.yml` run the same scripts):
```bash
S=3.build/hw_build.openXC7
bash $S/run-lint.sh                       # tags, verilator, yosys, reset, init, ram, iob, strobe, checkrtl, slang, verible, ghdl, ghdl-verilator, cdc, check-timing, methodology; waivers in run-lint-waivers.txt
PYPELINEC=<PipelineC>/src/pypelinec bash $S/run-lint.sh ghdl ghdl-verilator  # Pypeline core VHDL (pypelinec --no_synth, no Vivado)
VIVADO=~/Xilinx/2026.2/Vivado/bin/vivado bash $S/run-lint.sh cdc check-timing methodology  # Vivado report_cdc, check_timing, report_methodology on top (one run, ~3 min; core a black box); skipped without Vivado, so not in CI
CHECKRTL=<checkrtl.so> bash $S/run-lint.sh checkrtl  # CDC, reset domains, async resets on the Yosys netlist of top, and its clocks against top.xdc (rule sdc) (~10 s, in CI): plugin of chipsalliance/uhdm2rtlil, built for the Yosys in use; default: the one in Yosys' plugins directory; skipped without it. Black boxes (BUFGMUX, the crypto core, ...) become plain-RTL models, loaded by the plugin's `checkrtl_models` pass (8ce297e2 or newer) from `checkrtl_models/` (`-dir`) and `one-clock.txt` (its README.md: method, how to add one; `run-tests.sh` there)
VIEW=sim bash $S/run-lint.sh              # simulation view (SIM_ONLY)
LINT_ALLOW_SKIP=1 bash $S/run-lint.sh     # a skipped phase (tool missing) fails; this accepts it for a partial local run, never in CI
CPU=picorv32 bash $S/run-lint.sh          # the other CPU (default: the one top.filelist lists)
bash $S/run-format.sh --check             # Verible format of our own RTL
bash 3.build/sw_build/run-fw-qa.sh        # firmware QA (qa-kit): cppcheck, clang-tidy, -Os/-O1/-O2 builds, size; heavy: host suites, ASan, -O compare
bash qa-kit/hygiene/run-hygiene.sh        # reuse, line endings, local paths, AI credits
bash $S/run-leq.sh <gold 1.hw> <gate 1.hw> # prove a cleanup keeps the logic
```
Verible rules and their rationale are in `3.build/hw_build.openXC7/rules.md`.

RTL conventions: [`1.hw/README.md#rtl-coding-rules`](1.hw/README.md#rtl-coding-rules). The gate enforces: our own RTL, eduBOS5, PicoRV32 and `external_lib` (our fork of Alex Forencich's verilog-ethernet/verilog-axis, trimmed to Xilinx 7-series and what the design uses) are linted and Verible-formatted (2-space indent, LF line endings, at most 100 columns); only the PeakRDL CSR is checked but not reformatted. Every control flop and flag has an asynchronous, active-low reset (`negedge rst_n`; data and address flops need none; the `reset` phase checks it). Every data pin of top has its flop at the pin, so it can be an IOB flop: an input drives a flop's D directly, an output comes straight from a flop that drives nothing else (the `iob` phase checks it). Ticks, strobes and clock enables must be flopped, never logic (the `strobe` phase). `&&`, `||` and `!` only in `if`/`while`/`case` conditions and assertions; `&`, `|`, `~` on 1-bit operands elsewhere. An open output is `.PIN (  /*LINT:OK*/),  // why`. A waiver goes in `run-lint-waivers.txt` with its reason, only for a false positive. Each CSR client (uart, cpu_fifo, dpe) drives only its own sub-struct of `csr__in_t`, never the whole struct.

**CPU:** eduBOS5 (default; RV32IM as built here (`PLUS_HW_MUL=1`, `USE_MUL17=1`: fixed clock count, one DSP48E1; firmware `-march=rv32im`), Harvard; option `PLUS_COUNTERS` (Zicntr) is off; lost-store fix (stores wait for `dmem_rdy`, soc_fabric) and passes the RTL `UART_BUS_STRESS` sim; hardware check pending) or PicoRV32, selected by which `soc_cpu.*.sv` lines `1.hw/top.filelist` lists. eduBOS5 halts on any SYSTEM instruction, so the firmware reads the `csr.cycle` CSR counter (`cycles()` in `2.sw/app/timer.c`), never `rdcycle`/`csrr`.

**Crypto core HLS builds** (`3.build/pipelinec_build/`, `3.build/pypeline_build/`) — each has its own build scripts/`build.py` and CLAUDE.md with full sim/synth command reference; don't duplicate that detail here. The SoC core shares one Poly1305 MAC between both directions; a MAC per direction is a rebuild, not a parameter (when and how: `3.build/pypeline_build/README.md#one-mac-or-two`).

## Key Architectural Details

**CSR as the sole control/data-plane bridge.** Everything crossing between the RISC-V CPU and the DPE — including the Rx/Tx FIFO packet data itself — goes through 32-bit CSR registers (`csr.cpu_fifo.rx.*`/`tx.*`), not DMA. This is deliberate: control traffic (handshakes) is infrequent, so a CSR-mapped FIFO interface (~210-220 Mbps ceiling per `2.sw/README.md`'s estimate) is acceptable for it, but it must never carry bulk user data — that stays entirely in the DPE's AXI4-Stream pipeline.

**AXI4-Stream `TUSER` carries internal routing metadata**, not protocol data: `TUSER[8]=bad` (with tlast: drop the frame; only streaming decrypt sets it, top_pkg), `TUSER[7]=bypass_all` (skip the DPE entirely), `TUSER[6]=bypass_stage` (skip next DPE stage), `TUSER[5:3]=src`/`TUSER[2:0]=dst` (0=CPU, 1-4=eth ports, 7=broadcast). `TID[5:0]` carries the peer index (a cryptokey entry, `DPE_ID_W` = 6) from the routing-table lookup. Endianness is mixed by design: `TDATA` is little-endian, but Ethernet/IP/UDP header fields inside it are big-endian (network order) while WireGuard protocol fields are little-endian — get this backwards and header parsing silently corrupts.

**Atomic CSR updates use a pause/drain handshake, not double-buffering.** Because the cryptokey routing table lives in plain registers (not write-buffered — 1-bit WBR costs 3 flip-flops), updating it safely means: CPU sets `csr.dpe.fcr.pause`, the round-robin input mux stops accepting new packets after its current queue, every DPE stage drains in flight and goes IDLE, CPU polls `csr.dpe.fcr.idle`, only then writes the table, then clears `pause`. Never assume a register write to routing/key tables is safe while the DPE is running.

**Every HLS/RTL/SW component instance follows a factory or `#define`+`#include` naming-prefix pattern**, not hand-copied files — see each `3.build/*_build/CLAUDE.md` and `1.hw/ip.dpe/` for the concrete conventions before adding a new instance of chacha20/poly1305/etc.

**`99.warmup/`** exercises are intentionally standalone/duplicative (their own copies of chacha20, poly1305, curve25519, blake2s, etc.) — they predate and are independent of `2.sw/app/`'s integrated versions. Don't try to unify them; they're kept as isolated bring-up references.

## Licensing

REUSE-compliant (`reuse lint` in CI: `.github/workflows/reuse.yml`); BSD-3-Clause is the default project license, and the other texts in `LICENSES/` cover third-party files through their own SPDX headers. `REUSE.toml` has one annotation: files without an SPDX header under `0.doc/`, `99.warmup/`, `3.build/csr_build/generated-files/`, `hw_build.openXC7/{build_artifacts,converted}/`, `hw_build.Vivado/`, `sw_build/`, `pipelinec_build/`, `pypeline_build/measurements/`, and `4.sim` waveform, session and PCAP files (`*.gtkw`, `*.wavecrux`, `*.fst`, `*.ron`, `*.pcap`) get BSD-3-Clause, © Chili.CHIPS*ba (`precedence = "aggregate"`, so a file's own header still applies). Other new files need their own SPDX header.
