# Agent guidance

Applies to `3.build/pypeline_build/`. The [README](README.md) is the reference
for the current design, [source layout](README.md#source-layout), and
[setup and options](README.md#setup-and-options). Link there instead of
duplicating design descriptions, parameter tables, commands, or results here.

## Licensing new files

Create new source, script, configuration, and documentation files with
SPDX copyright and license notices at the top, except for Markdown (`.md`),
`.drawio` files, HTML diagrams, and plain-text README files. Copy this subtree's existing BSD-3-Clause
attribution, also recorded in the root `REUSE.toml`:

```python
# SPDX-FileCopyrightText: 2026 Julian Kemmerer
# SPDX-FileCopyrightText: 2026 Chili.CHIPS
#
# SPDX-License-Identifier: BSD-3-Clause
```

Use the appropriate year for future contributions. Preserve existing and
third-party notices. Use the file format's comment syntax (`#` for Python and
`.gitignore`), keeping shebangs and format declarations first.
Do not add license headers to Markdown, `.drawio` files, HTML diagrams, or plain-text README files;
the existing `REUSE.toml` annotation covers them. Binary assets are also covered by
`REUSE.toml` and do not need `.license` sidecars. For assets or formats that
cannot carry comments and need different attribution or licensing, preserve
that information in a specific `REUSE.toml` annotation or a `.license` sidecar.
Include headers when creating source and other commentable text files, with
the exceptions above, even though `REUSE.toml` also covers this directory.

## Editing the design

- Keep changes in this subproject unless the task requires otherwise. Do not
  backport fixes to `../pipelinec_build/` without a request; see the
  [earlier-design comparison](README.md#comparison-with-the-earlier-pipelinec-design).
- Keep `import wireguard_env  # noqa: F401` as the first import in hardware
  design and testbench files. It bootstraps this tree's flat module imports.
- [pipelinec.ref](pipelinec.ref) names the oldest PipelineC commit this design
  is known to work with. That commit or any newer one should work, and the
  latest is preferred; never require one exact PipelineC version. CI lints with
  that commit, and `build.py` warns when the local checkout predates it. A
  design change that needs a newer PipelineC moves `pipelinec.ref` forward in
  the same commit, after `run-lint.sh ghdl ghdl-verilator` passes with it.
- Reserve leading underscores in Python names for use within one file. APIs
  used across files should have public names; update their callers when renaming.
- Keep profile resolution and defaults in
  [src/wireguard_env.py](src/wireguard_env.py), shared by the build and
  measurement scripts. Hardware configuration uses parameters, not environment
  variables. Change `DEFAULT_PROFILE` only to promote a validated result.
- Identical encrypt/decrypt modules must retain matching pipeline depths and
  AUTO_FSM schedules; keep the build and measurement checks enforcing this.
- Follow the existing interface functions in the
  [dataflow cores](README.md#data-flow). Keep explicit `Wire` assignments at
  top-level and shared-resource boundaries. Interface ports use matching `_if`
  names across arguments and results; interface types use `_if_t`.
- One small function per DSP tile, with its own input, M and P `Reg`s
  (`tile_head`, `tile_dsp_add`, `tile_dsp_add2`), never one `Reg` that holds
  all tiles. In the Verilog export
  one array `Reg` becomes one wide vector, and Vivado then leaves MREG unused.
  Our 64-tile body: MREG on 0 of 64 DSPs and 3787 FFs, against 64 of 64 and
  1707 FFs with a function per tile (Vivado 2026.2, 2026-12-02). PipelineC's
  VHDL read directly packs both forms
  ([PipelineC#396](https://github.com/JulianKemmerer/PipelineC/issues/396)).
- Sum products in the DSPs, not the fabric: write `p_r = m_r + addend` in
  the tile's function, with `addend` another tile's P register (Vivado makes a
  PCIN cascade) or a fabric value (the C port). Match each link's registers
  so the chain ends on the stage you want (`tile_head`, `tile_dsp_add`,
  `tile_dsp_add2`). No attributes, no primitives.
- A plain add goes into a DSP48E1 only with `USE_DSP` from an XDC; Vivado
  ignores it on `current_design`, and Pypeline has no attribute. Give each such
  add its own small function with the DSP's registers (`dsp_add_p` in
  [chacha20.py](src/chacha20/chacha20.py)) and name the add
  inside it in `1.hw/constraints/top.synth.xdc` (`<call>/bin_op_plus_*`: on
  the call's own instance `USE_DSP` does not reach the add). Only at a stage's
  start or end: a DSP between two fabric adds misses 80 MHz
  ([adds in DSP48E1s](src/chacha20/chacha20_design.md#adds-in-dsp48e1s)).
- Size buffers from the selected instances' resolved pipeline metadata, ex. using
  [aead_types.py](src/aead_types.py).
- Give every hardware MAIN `core_clock.CORE_CLOCK` and, if it has registers,
  `reset_registers="all"`; mark a data register `Reg[T, NO_RESET]`
  ([reset](README.md#reset)). A testbench's
  stimulus and checker are simulation-only MAINs (`@MAIN` over `@sim_input` or
  `@sim_output`), a bare `@MAIN` with no clock; do not tag them `@wires`.
- Report PypelineC compiler or shared performance-library bugs to the user.

## Validation

Use the README's [simulation workflow](README.md#simulation) and
[HDL build instructions](README.md#building-vhdl-and-verilog).

- Native simulation is sufficient for functional acceptance during ordinary
  development. Do not automatically run generated-HDL/compiler rendering
  checks or final Verilog export. For an explicitly requested final export,
  run the selected design's pipelined GHDL/cocotb check once immediately before
  exporting, and require it to pass.
- Preserve independent reference checks in correctness and performance
  testbenches. Sinks count transfers and check that stalled data and sidebands stay stable. Keep assertions that make mismatches or incomplete runs exit nonzero.
- Obtain timing and area from the real external-port hardware top, never a
  synthesized testbench.
- When changing measurement or bottleneck tooling, run the corresponding
  existing `--selftest` described in [measurement controls](README.md#measurement-controls).
  Builds and self-tests must not depend on saved local measurement archives.
- A change to the random testbenches, their stimulus or the probes changes what a
  run reaches. Run `./measure.py --coverage default --comb` (about ten minutes;
  `stress` takes longer, so run it on request) and update the waiver lists in
  [func_coverage_goals.py](src/chacha20poly1305/func_coverage_goals.py) with the
  reason for each corner. Never waive a bin only to make a run pass.
- Lint the generated HDL before pushing. From the repo root, run
  `PYPELINEC=<PipelineC>/src/pypelinec bash 3.build/hw_build.openXC7/run-lint.sh ghdl ghdl-verilator`.
  It generates the VHDL with `pypelinec --comb --no_synth`, without Vivado. GHDL
  then analyzes it, and Verilator lints its GHDL-Yosys Verilog. CI job
  `pypeline-lint` in `.github/workflows/lint.yml` runs the same check with
  the oldest supported PipelineC (`pipelinec.ref`). Fix findings in the design
  or in PipelineC. A waiver
  goes in `3.build/hw_build.openXC7/run-lint-waivers.txt` only for a proven
  false positive.

## Performance work

Follow [throughput measurement](README.md#throughput-measurement) and
[bottleneck analysis](README.md#finding-a-bottleneck) for commands, sampling,
and interpretation.

- Start with the documented large-packet measurement; collect the full
  small-packet curve after meeting the throughput goals. Keep longer
  functional/stress/soak campaigns separate and run them when requested;
  they are not a reason to enlarge performance samples.
- Reuse compatible hardware and the shared synthesis store through the
  [build controls](README.md#build-and-simulation-controls). Investigate
  unexpected cache misses before repeating synthesis. Do not bypass
  compatibility checks or force guessed latencies. Cold-cache build-time
  comparisons are separate work, only when requested.
- Run each test campaign and long build from a fresh clone of the latest
  PipelineC ([setup](README.md#setup-and-options)), so changes to your own
  checkout cannot alter the generated VHDL midway and the campaign's later runs
  keep hitting the synthesis cache. Pass the same absolute `--syn-cache` path to
  every build and measurement. Outside CI, leave `PYPELINEC_CACHE_DIR` unset so
  builds use the clone's committed `cache/`; a runner that sets it first copies
  that `cache/` there, so it does not start empty.
- Preserve valid synthesis logs after interruption; rename only an identified
  incomplete or failed vendor log. Distinguish cache restoration from an actual
  Vivado launch, and report whether synthesis is characterizing blocks,
  searching schedules, or confirming the whole design.

## Adding performance probes

Use the compiler's `stream.stream_perf_probe` library and the existing probes
in the hardware as examples.

- Place probes in plain `@hw_func` or `@MAIN` bodies, not interface-function
  bodies or AUTO_PIPELINE arithmetic cores.
- Sample state before FSM assignments and handshakes after output assignments.
- Update `stream_perf_probe.MAIN_LABELS` in place in
  [tb_common_sim.py](src/chacha20poly1305/tb_common_sim.py), so encrypt and
  decrypt instances keep separate labels in performance and coverage runs.
- Add new blocks to `BLOCKS` in [measure.py](measure.py) for report rollups.
  Reuse the probed buffer factories in [aead_types.py](src/aead_types.py).
- A corner for [functional coverage](README.md#functional-coverage) is a
  `cover.<block>.<corner>` probe whose transfer marks the corner: an
  unconditional `perf_taps.hs(name, event, ready)` at body level. Pass the
  consumer's ready when the corner's beat can wait for it, else `1`. Build
  `event` from existing signals, adding no local signals, and sample registers
  before their assignments. An event that fires once per packet also needs its
  model in `EVENTS` of [func_coverage_goals.py](src/chacha20poly1305/func_coverage_goals.py).

## Maintaining documentation and results

- Keep the README focused on the current default, with non-default choices in
  its options tables and baseline results in the appendix. Preserve the opening
  image. Keep diagrams consistent with current wiring, including shared-unit
  request and return paths.
- Keep the current results independent of baseline comparisons. Publish through
  the [current-results workflow](README.md#current-results), preserving both
  `MEASURED-RESULTS` and `BLOCK-RESULTS` marker pairs and the compact formatter.
  When promoting a default, update `DEFAULT_PROFILE` and its descriptions
  together; retain validation and profile-agreement guards.
- Keep [raw measurements](README.md#measurement-outputs), diagnostic outputs,
  and scratch investigations local and ignored by Git. Publish concise
  provenance without local absolute paths; do not link to ignored artifacts.
- Keep [ChaCha20](src/chacha20/chacha20_design.md) and
  [Poly1305](src/poly1305/poly1305_design.md) design notes focused on the
  current architecture and implementation-specific tradeoffs; link to the
  README for shared commands, options, and results. Link to these notes instead
  of duplicating component details elsewhere. Preserve Poly1305's legacy and
  intermediate architectures and illustration link, with a short history
  timeline and a final baseline reference. Remove stale investigations,
  compiler internals, and debugging stories rather than keeping a running log.
- Check documented commands and flags against the scripts, and verify links
  and README anchors after documentation edits.

## Design write-ups: executive summary

Full documents:
[Exploring Pypeline native simulation with ChaCha20-Poly1305](https://github.com/JulianKemmerer/PipelineC/blob/master/examples/pypeline/chacha20poly1305/pypeline_sim_and_wireguard.md)
(PipelineC repo, 2026-09-14),
[Poly1305 design](src/poly1305/poly1305_design.md) and
[ChaCha20 design](src/chacha20/chacha20_design.md).

- **Verification:** testbenches check random packets against Python's
  `cryptography` ChaCha20-Poly1305 (RFC 8439). That is how three Poly1305
  math bugs were found in the old `pipelinec_build` core, whose testbench used
  the same buggy C code as its reference. The synthesizable fixed-vector
  testbench (`--syn_tb`) also runs under cocotb/GHDL and on an FPGA.
- **Pipelined native sim emulates latency:** each pipelined call runs as an
  instant Python call plus a delay line, so it is not a per-register model.
  Check against generated VHDL with PipelineC's `pypeline_sim_debug.py`.
- **Poly1305:** the serial `(a+c)·r` chain is regrouped into interleaved lanes
  (5 at 256 bits, lane stride `q^L` with `q = r²`). The body takes one 16-byte block per clock
  at 128 bits, or two at 256 bits. At 128 bits the body also computes the powers
  of `r` and the sum of the lanes; at 256 bits two AUTO_FSMs do that.
  Those FSMs are experimental placeholders, meant to be replaced by
  hand-designed units. A nearer-term option is to
  [derive the FSM latency caps from a small-packet throughput target](src/poly1305/poly1305_design.md#auto_fsm-versus-auto_mcp).
- **Packet rate, not width, limits short packets (256 bits):** finalization costs a fixed
  48 clocks per packet (init 44), so packets up to about 1.4 KB run at
  80 MHz / 48 = 1.67 Mpacket/s per direction whatever the width. 64-byte
  packets get 0.85 Gb/s. Minimum-size frames on 4x 1GbE need about 6
  Mpacket/s. Faster init and finalization is the lever for small packets.
- **ChaCha20:** one 512-bit block pipeline shared by both directions, with
  per-block round-robin arbitration (decrypt first). It serves 30.8 B/clock at
  1920 bytes, so it is not a bottleneck. At 128 bits it has half of the rounds,
  and each block goes through them
  [twice](src/chacha20/chacha20_design.md#two-passes-128-bits).
- **Next steps the write-up lists:** waveform output for native sim, random
  backpressure (partly covered since by `-D TB_STRESS=1`), coverage-driven
  stimulus, and manually set pipeline depths.
- **Stale in the PipelineC write-up:** it predates the 256-bit, overlapped
  design (128-bit only, packets up to 1024 bytes). Its links and images point
  to the suspended `chili-chips-ba` org (now `chili-chips`). Its README anchor
  `#fixed-poly1305-320-bit-math-is-now-rfc-8439-correct` no longer exists;
  that content now lives in
  [Corrections from the earlier PipelineC implementation](src/poly1305/poly1305_design.md#corrections-from-the-earlier-pipelinec-implementation).

## Open review notes (PR #34)

Notes from the PR #34 review, merged 2026-11-16. Delete each item once it
is done.

- **Vivado 2026.2:** builds work with 2019.2 or 2026.x, and the published
  results used 2019.2. Re-measure timing and area on 2026.2.
- **Perf sim speed:** removing the native arithmetic models made the native
  perf sim about 24% slower (1.04 vs 0.84 s/cycle, same PipelineC). Restore
  the models or accept the cost.
- **Duplicated code:** `perf_tb_common.packet_mismatch_message` repeats
  `tb_common_sim.check_packet_result`. Share one copy.
- **`tag_words = 2`** in `aead_types.py` holds only for 128- and 256-bit
  beats. Add an assert against `DATA_BITWIDTHS` so a new width fails loudly.
- **Random benches: own traffic per direction** (2026-12-11, Chili.CHIPS, #122):
  decrypt sent exactly encrypt's packets, all with one key and nonce, so a
  direction or packet mix-up in the shared core passed. Now decrypt draws its
  own stream (`direction_rng`), every packet has its own random key, nonce
  and AAD bytes (`TB_PACKET_PARAMS=1` adds a random AAD length), the tamper
  flips a random tag, ciphertext or AAD bit, and coverage bins each packet's
  `aad_len`. Decrypt's default and stress waivers follow its new lengths.
  Still open: the `--soc --shared` profile is not gated, and no mode runs
  `TB_PACKET_PARAMS`.

### SoC integration

Where it stands (2026-12-08). Chili.CHIPS works on the SoC side, on `main`
too: pull before you edit `1.hw/` or `4.sim/`.

- **Swapped in** ([#48](https://github.com/chili-chips/wireguard-fpga/issues/48), `98cc510`,
  2026-11-17): `1.hw/ip.dpe/dpe_wg_encryptor.sv` and `dpe_wg_decryptor.sv`
  now take this core: standalone `--enc --soc` and `--dec --soc` builds,
  Verilog gzip'd in `soc/*.v.gz` (`4.sim/rtl/sim.mk` unpacks it; lint and LEQ
  read it as is). The tracked netlists are the latest rebuild with module
  prefixes (below). With them our benches pass byte
  for byte, RFC 8439 tags included. The ports keep the old core's names, so
  the swap was an instance change. Keep the port names and their meaning
  stable; tell us (issue or note here) before changing them.
- **What the wrappers give the core** (rewritten 2026-11-17, `cedffc4`,
  `cc96f5d`): 128-bit beats at 80 MHz (the DPE's `axis_if`: `tdata[127:0]`,
  `tkeep[15:0]`, byte 0 in `[7:0]`); whole 16-byte blocks, the IPv4 packet
  zero-padded, `tkeep` all ones; `key` byte 0 in `[7:0]`; nonce
  `{counter, 32'd0}` (4 zero bytes, then the little-endian counter); no AAD.
  Key and nonce are valid with each packet's first beat; up to 8 packets of
  a direction overlap in the core (#32, #119, below).
- **80 MHz timing in the SoC: met**
  ([#67](https://github.com/chili-chips/wireguard-fpga/issues/67), 2026-12-02).
  The 128-bit Poly1305 body is hand-pipelined now
  ([feedback stages](src/poly1305/poly1305_design.md#feedback-stages)). The
  routed SoC (Vivado 2026.2) went from 20.65 ns to 12.5 ns, WNS +0.107 ns.
  The initialization and finalization AUTO_FSMs were next, with 0.1 to 0.2 ns to
  spare. They are gone since 2026-12-04
  ([one pipeline](src/poly1305/poly1305_design.md#start-and-finish-on-the-body-pipeline)).
- **Done: key, nonce, AAD and `aad_len` per packet in the core**
  ([#32](https://github.com/chili-chips/wireguard-fpga/issues/32), 2026-12-06).
  [packet_params.py](src/chacha20poly1305/packet_params.py) queues them with
  each packet's first beat, one FIFO for ChaCha20 (key, nonce) and one for
  the authentication framing (AAD, length; `prep_auth_data_fsm` now keeps
  `aad_len` in a register for the lengths block). The unit test:
  `TB_PACKET_PARAMS=1`, a different key, nonce, AAD and length per packet,
  packets back to back and overlapping, both directions (128 and 256 bits;
  the old core fails it from the first packet). The DPE wrappers keep up to 4
  packets in the core (8 since #119): 1420 B 101 clocks a packet either way (was 170 and
  269), 20 B 26 (was 75 and 74);
  [Throughput in the SoC](README.md#throughput-in-the-soc).
- **Done: a shorter fixed tag latency** (#40, lever 3). 108 clocks after the
  last beat became about 72; a minimum packet takes 74 to 75 clocks in the SoC
  (119 to 126 before), about a fifth of 4x 1GbE line rate. The 128-bit MAC runs
  its start and finish on the body pipeline; we rewrote
  `poly1305_mac_pipelined.py` for it, the 256-bit MAC is as it was. What is
  left is mostly ChaCha20's latency.
- **WaveCrux checks the core** (Pro 1.2): its ChaCha20-Poly1305 decoder
  reads key, nonce and AAD at each packet's first beat, the same contract,
  and checks every tag (or computes the ciphertext a plaintext packet must
  give); its AXI-Stream decoder checks VALID/READY. Sessions on our bench:
  `4.sim/rtl/dpe_switch/wave.{encrypt,decrypt}.wavecrux` (regenerate with
  `wavecrux_sessions.py`; set `data_width` 128, the default 32 gives false tag
  mismatches). Snapshots in the top-level README. Use it on your own benches.
- **Failed authentication: handled.** The decryptor drops a packet whose
  plaintext comes with `is_verified_out` low; the loopback bench flips one
  ciphertext bit and checks the packet is dropped.
- **Benches that check this core:** `4.sim/rtl/dpe_wg_encryptor` (12
  frames, 30 to 2032 IPv4 bytes, stalls on both sides) and
  `4.sim/rtl/dpe_wg_decryptor` (encryptor to decryptor loopback).
  `4.sim/rtl/wg_check.py` rebuilds every frame in Python, tag included
  (RFC 8439, checked against `cryptography`).
- **Two cores, one design:** separate PipelineC builds give their helper
  modules the same names (`bin_op_plus_uint128_t_uint128_t_0clk_de264c78_Barch`),
  so two netlists read into one design clash: Verilator `MODDUP` keeps one
  body, Yosys stops with "Re-definition of module", synthesis of both
  clashes. `build.py --enc` and `--dec` pass `--module_prefix enc_` and
  `dec_` ([PipelineC#400](https://github.com/JulianKemmerer/PipelineC/issues/400),
  [#59](https://github.com/chili-chips/wireguard-fpga/issues/59)), so every
  module of those netlists except the top has its own core's prefix.
  **Rebuilt 2026-11-23** (main `385d383`, PipelineC `4e7a7ced`, Vivado 2026.2,
  full sweep): 487 of 488 encrypt and 494 of 495 decrypt modules carry the
  prefix (the tops do not), none shared, and the benches dropped
  `-Wno-MODDUP`; `dpe_wg_encryptor`, `dpe_wg_decryptor` and `dpe_switch` pass.
  **Timing not met then:** both sweeps kept 65.6 MHz (WNS -2.745 ns; best seen
  71.6 MHz) against 80 MHz, at 40.7k / 39.5k LUT, 32k FF, 121 DSP48 each, so
  those netlists were for simulation only, not hardware. Reported in
  [#59](https://github.com/chili-chips/wireguard-fpga/issues/59): the sweep keeps
  its last observation, not its best, and stops at "more states cannot help".
  **Rebuilt 2026-12-04** (PipelineC `8a7be595`, the 128-bit MAC on one pipeline,
  with `rst`): both meet 80 MHz in PipelineC's synthesis (95.2 MHz, ChaCha20 in 19
  stages). **Rebuilt again 2026-12-04** with ChaCha20 in two passes (#112):
  112.4 MHz in synthesis, 7 min each. There is no AUTO_PIPELINE left at 128 bits,
  so nothing is swept and no hints are kept.
- **The shared core (2026-11-24).** The two standalone cores do not fit
  beside the SoC (about 134%, #40), so `dpe_switch.sv` uses one
  `./build.py --shared --soc --verilog` core for both directions
  (`soc/chacha20poly1305_encrypt_decrypt_shared.v.gz`), which also avoids
  the name clash ([#27](https://github.com/chili-chips/wireguard-fpga/issues/27)).
  The build (87 min, cold cache, `pipelinec.ref` `4e7a7ced`) meets 80 MHz in
  PipelineC's own synthesis check (the routed SoC did not, #67):
  WNS +0.277 ns, 57.1k LUT, 47.2k FF, 183 DSP48, 18.5 BRAM (synthesis only).
  Rebuilt 2026-12-02 on `52ece57c` with the hand-pipelined body (59 min): the
  core alone, placed and routed, WNS +0.084 ns, 63.3k LUT, 49.6k FF, 199 DSP48.
  Rebuilt 2026-12-04 on `8a7be595` with the MAC on one pipeline and the reset
  (31 min): the core alone, placed and routed, WNS +0.601 ns, 36.9k LUT,
  22.5k FF, 128 DSP48, 18.5 BRAM. The routed SoC (Vivado 2026.2, 15 min): 59.0k
  LUT (44%), 40.7k FF, 129 DSP48, 77.5 BRAM, every constraint met. The worst
  path on the 80 MHz clock has 0.540 ns to spare (the UART), in the core 0.725 ns
  (ChaCha20's pipeline), in the MACs 1.8 ns.
  Rebuilt 2026-12-04 with ChaCha20 in two passes
  ([#112](https://github.com/chili-chips/wireguard-fpga/issues/112), 8 min): the
  core alone, placed and routed, WNS +1.828 ns, 27.6k LUT, 15.4k FF, 128 DSP48,
  18.5 BRAM. The routed SoC (Vivado 2026.2, 15 min), every constraint met:

  | | LUT | FF | RAMB36 + RAMB18 | DSP48 |
  | --- | ---: | ---: | ---: | ---: |
  | ChaCha20 block pipeline | 18,089 → 9,154 | 12,673 → 5,547 | 8 + 1 | 0 |
  | The core | 35,494 → 26,468 | 21,878 → 14,747 | 16 + 5 | 128 |
  | The SoC | 59,019 (44%) → 50,043 (37%) | 40,699 → 33,568 | 74 + 7 | 129 |

  In that build the worst path on the 80 MHz clock had 0.130 ns to spare: the
  system reset, one flop with thousands of loads all over the chip, 11.4 ns of
  wire and no logic. With the reset on a global buffer (`clk_rst_gen.sv`, same
  day) the clock has 0.624 ns to spare (UART to the CPU's read data), the SoC
  50,008 LUT. A reset flop of its own for the core did not help (0.025 ns).
  `top.filelist` now selects the real switch; the standalone netlists stay
  for the encryptor and decryptor block benches.
  Rebuilt 2026-12-05 with Poly1305's tile sums in the DSPs' post-adders
  ([sums in the DSPs](src/poly1305/poly1305_design.md#feedback-stages), 8 min;
  the standalone `--enc` and `--dec` netlists too, 6 min each):
  the core alone, placed and routed, WNS +1.704 ns, 24.4k LUT, 13.6k FF,
  1,719 CARRY4, 128 DSP48, 18.5 BRAM. The routed SoC (Vivado 2026.2), every
  constraint met, 80 MHz clock +0.664 ns (CPU to the UART):

  | | LUT | FF | CARRY4 | DSP48 |
  | --- | ---: | ---: | ---: | ---: |
  | One MAC (the core alone) | 5,351 → 3,760 | 2,525 → 1,637 | unchanged | 64 |
  | The core, in the SoC | 26,459 → 23,216 | 14,747 → 12,971 | unchanged | 128 |
  | The SoC | 50,008 (37%) → 46,757 (35%) | 33,568 → 31,792 | 2,461 | 129 |

  Rebuilt 2026-12-05 with 36 of ChaCha20's adds in DSP48E1s
  ([adds in DSP48E1s](src/chacha20/chacha20_design.md#adds-in-dsp48e1s); the
  standalone netlists too). The SoC's synthesis reads
  `1.hw/constraints/top.synth.xdc` for it. Same latency, same clocks per
  packet. The routed SoC (Vivado 2026.2), every constraint met, 80 MHz clock
  +0.470 ns (was +0.664); ChaCha20's worst path has 1.674 ns.

  | | LUT | FF | CARRY4 | DSP48 |
  | --- | ---: | ---: | ---: | ---: |
  | ChaCha20 block pipeline, in the SoC | 9,145 → 7,985 | 5,547 → 4,392 | 176 adds → 140 | 0 → 36 |
  | The core, in the SoC | 23,216 → 22,056 | 12,971 → 11,816 | | 128 → 164 |
  | The SoC | 46,757 (35%) → 45,631 (34%) | 31,792 → 30,637 | 2,461 → 2,173 | 129 → 165 |

  Rebuilt 2026-12-06 with the per-packet parameters (#32; shared 13 min, the
  standalone netlists 14 and 13 min), the DPE wrappers overlapping up to 4
  packets. The parameter FIFOs are distributed RAM
  (`aead_types.make_aead_lutram_fifo`: `make_ram` with a combinational read);
  as `make_aead_fifo`'s FIFOs (a registered read) Vivado had put them in 12
  RAMB36. The routed SoC (Vivado 2026.2), every constraint met, 80 MHz clock
  +0.317 ns (was +0.470):

  | | LUT | FF | RAMB36 + RAMB18 | DSP48 |
  | --- | ---: | ---: | ---: | ---: |
  | The parameter FIFOs, both directions | 1,454 (824 as RAM) | 32 | 0 | 0 |
  | The core, in the SoC | 22,056 → 23,927 | 11,816 → 12,409 | 16 + 5 | 164 |
  | The SoC | 45,631 (34%) → 47,702 (36%) | 30,637 → 32,527 | 74 + 7 | 165 |

  The rest is the DPE wrappers' queues and `dpe_switch`'s key and nonce at
  the slices (642 FF).
  Rebuilt 2026-12-07 with the MAC's Finishes overlapping
  ([#119](https://github.com/chili-chips/wireguard-fpga/issues/119): four
  packet contexts, a two-tag queue, a 3-operation Finish for short packets),
  the verify FIFO for 8 maximum-size packets and `DPE_OVERLAP` 8 (shared 16
  min, the standalone netlists 13 min each). 20 B: 26 clocks a packet to 11
  (encrypt) and 12.3 (decrypt); 1420 B unchanged
  ([Throughput in the SoC](README.md#throughput-in-the-soc)). The routed SoC
  (Vivado 2026.2), every constraint met, 80 MHz clock +0.316 ns (was +0.317;
  the MAC's worst path +1.117 ns):

  | | LUT | FF | RAMB36 + RAMB18 | DSP48 |
  | --- | ---: | ---: | ---: | ---: |
  | The core, in the SoC | 23,927 → 26,342 | 12,409 → 13,927 | 16 + 5 → 18 + 5 | 164 |
  | The SoC | 47,702 (36%) → 50,191 (38%) | 32,527 → 34,056 | 74 + 7 → 76 + 7 | 165 |

  The encryptor's frame buffer (2026-12-07, no core change; mixed traffic
  [Throughput in the SoC](README.md#throughput-in-the-soc)): routed SoC
  (Vivado 2026.2) 50,191 → 50,212 LUT, 34,056 → 33,866 FF, 79.5 → 81.5
  BRAM tiles (the buffer: 2 RAMB36), every constraint met. The 80 MHz clock
  has +0.079 ns (was +0.316; the worst path now CPU to the UART), the
  encryptor's worst +0.534 ns.

  Rebuilt 2026-12-07 with a queue of 8 received tags in the decrypt core
  (`tag_fifo_depth`, as many as `VERIFY_HELD_PACKETS`; distributed RAM read
  into the comparator's register, was 2 entries and an output register), and
  the decryptor's feed a clock shorter per frame (shared 12 min, the
  standalone netlists 12 min each; the encrypt netlist: generated names only,
  no logic change). Decrypt 20 B 12.3 → 10.1 clocks a packet, mixed 20 B
  8.4 → 7.9, 100 B 16.1 → 15.8, 1420 B 99.6 → 98.2, `make overlap` decrypt
  100 B (`dea100`) 15.4 → 14.4; no case slower
  ([Throughput in the SoC](README.md#throughput-in-the-soc)). The routed SoC
  (Vivado 2026.2), every constraint met, 80 MHz clock +0.595 ns (was +0.079;
  the worst path now the system reset to ChaCha20's delay RAM):

  | | LUT | FF | RAMB36 + RAMB18 | DSP48 |
  | --- | ---: | ---: | ---: | ---: |
  | The tag queue and comparator | 142 → 205 (86 as RAM) | 392 → 269 | 0 | 0 |
  | The core, in the SoC | 26,342 → 26,393 | 13,927 → 13,622 | 18 + 5 | 164 |
  | The SoC | 50,212 (37%) → 50,314 (37%) | 33,866 → 33,742 | 78 + 7 | 165 |

  Rebuilt 2026-12-08 with **one Poly1305 MAC for both directions**
  ([one MAC](src/poly1305/poly1305_design.md#one-mac-for-both-directions):
  `--shared` at 128 bits now shares the MAC too;
  the shared core and its `.stream` variant, PipelineC
  `8a7be595`, synthesis 6 min each; the standalone netlists are one direction
  and unchanged). A direction alone is as before; mixed traffic shares the
  MAC's clocks: 20 B 7.9 → 9.1 clocks a packet, 100 B 15.8 → 18.6, 1420 B
  98.2 → 100.6 ([Throughput in the SoC](README.md#throughput-in-the-soc)).
  The routed SoC (Vivado 2026.2, the same main before and after), every
  constraint met, 80 MHz clock +0.300 → +0.529 ns:

  | | LUT | FF | RAMB36 + RAMB18 | DSP48 |
  | --- | ---: | ---: | ---: | ---: |
  | The MAC(s) | 5,007 + 4,108 → 7,614 | 2,306 + 2,305 → 3,674 | 0 | 128 → 64 |
  | The core, in the SoC | 26,355 → 25,382 | 13,622 → 12,681 | 18 + 5 | 164 → 100 |
  | The SoC | 50,281 (38%) → 49,309 (37%) | 33,760 → 32,819 | 78 + 7 | 165 → 101 |
- **Export the Verilog with `memory -nomap`.** PipelineC's `--verilog`
  conversion (`src/OPEN_TOOLS.py`, `RENDER_FINAL_TOP_VERILOG`) runs Yosys
  `memory`, which maps every FIFO to flops: in Vivado the shared core then
  takes 129k LUT and 302k FF, and `top` 111% LUT / 118% FF. Re-exported
  with `memory -nomap` (the same GHDL/Yosys commands otherwise), the FIFOs
  stay memories: `top` with the real switch takes 74.2k LUT (55%), 62.5k FF
  (23%), 73 BRAM, 184 DSP48 (Vivado 2026.2 out of context, 2026-11-24); the
  core 53.5k LUT, 46.6k FF. The 2026-11-22 numbers of the two standalone
  cores above came from the flop-mapped export too. `build.py --verilog`
  now runs the conversion again with `memory -nomap` after pypelinec
  (`reexport_verilog_nomap`, about 14 min for the shared core); the tracked
  `soc/chacha20poly1305_encrypt_decrypt_shared.v.gz` is that export.
- **`pipelinec.ref`** was `8a7be595` on 2026-12-04 (PipelineC master), for the
  #392, #394, #395 and #417 fixes and `--module_prefix` (#400), which
  `build.py --enc` and `--dec` pass. No workaround is left in this tree: no
  waiver, no patch, and `pypelinec` runs on Python 3.14 as on CI's 3.12. The
  2026-11 SoC builds above used `97097a87` and `4e7a7ced`.
- **Fast rebuild, proposed for `build.py`** (256 bits; the `--soc` builds take 7 to
  8 min since 2026-12-04): a `build.py --no-sweep` option. With a warm
  synthesis cache and a kept latency profile, `pypelinec ... --syn_cache
  <shared store> --latency_hints <profile>.json --no_sweep` rebuilt the
  `--enc --soc` Verilog in 14 min with no Vivado run, byte-identical to the
  2.5 h build (2026-11-17, on `99e5e018`). Valid while the source is
  unchanged; a design change needs one full build to re-verify 80 MHz and
  refresh the hints. The prefix renames every module, so on `4e7a7ced` the
  old cache gave 0 hits and a `--no_sweep` build took 90 min and planned about
  5 MHz (2026-11-23). The caches of the prefixed full builds (455 and 439 MB)
  are kept outside the repo on our build PC, at
  `~/.cache/wg-pypeline/syn_cache_{enc,dec}`, for `--syn-cache`. We also skip `--sim --syn_tb` for the SoC cores: our
  benches check the exported Verilog against RFC 8439.
- **Size the core to the board** ([#40](https://github.com/chili-chips/wireguard-fpga/issues/40)):
  the published default uses about 61% of the
  xc7a200t's LUTs and 45% of its DSPs (81,489 LUT, 332 DSP48) and gives
  19.2 Gb/s per direction. 4x 1GbE needs at most 4 Gb/s per direction, and the
  MACs, CPU and DPE must fit too. Measure `--data-bitwidth 128` at 80 MHz as
  the SoC profile.
  **Measured 2026-11-22** (Vivado 2026.2 out of context, `soc/*.v.gz`): the
  two standalone cores do not fit. Encrypt 71.7k LUT / 127k FF, decrypt
  77.3k LUT / 166k FF, 115 DSP48 each; with the SoC (17.7k LUT) and the DPE
  blocks (13.4k LUT) that is about 180k LUT, 134% of the xc7a200t. The
  shared 128-bit core (63.6k LUT / 56k FF) gives about 70%: the SoC will use
  one shared core for both directions.
- **Routed timing:** the published 256-bit default (81.32 MHz, 1.6% margin) is
  synthesis only; the SoC profile is routed (above).
- **Reproducibility:** published results name the PipelineC commit they used,
  which must be `pipelinec.ref` or newer. A newer PipelineC should still build
  and pass, though its timing and area can differ.

### The core's I/O, as the SoC drives it

From `1.hw/ip.dpe/dpe_wg_encryptor.sv` and `dpe_wg_decryptor.sv` (the
wrappers). One clock, `clk_80p0` (80 MHz), and its synchronous reset `rst`
(active high, [reset](README.md#reset)), both from the DPE's `axis_if`.

**Streams.** AXI4-Stream, 128-bit beats, byte 0 in `tdata[7:0]`. Every
handshake is independent: either side can stall at any beat (our benches
throttle both at random).

| Port | What travels | Framing |
|---|---|---|
| `encrypt_s_axis` | the IPv4 packet, zero-padded to 16-byte blocks | whole blocks, `tkeep` all ones, `tlast` on the last block |
| `encrypt_m_axis` | the ciphertext blocks, then the 16-byte tag | the tag is the last beat (`tlast`) |
| `decrypt_s_axis` | the ciphertext blocks, then the 16-byte tag | whole blocks, `tkeep` all ones, `tlast` on the tag |
| `decrypt_m_axis` | the plaintext blocks, only after the tag is checked | `tlast` on the last block |

**Decrypt verdict.** The core holds a packet's plaintext until its tag is
checked (`wait_to_verify`; at most `AEAD_MAX_PT_BYTES` = 2032 bytes of
plaintext, the core's limit; the verify FIFO is sized for it). Then it sends
the plaintext with `decrypt_m_verified` valid on
every beat, the same value for the whole packet. A failed packet still comes
out, with `decrypt_m_verified` low: the wrapper drains and drops it. The
wrapper reads the verdict at the packet's first output beat.

**Key, nonce, AAD.**
- `key` 256 bits, byte 0 in `[7:0]`. `nonce` 96 bits: `{counter, 32'd0}`
  (4 zero bytes, then the little-endian 64-bit WireGuard counter). `aad`
  256 bits and `aad_len` 8 bits, today always 0.
- The core takes them with each packet's first `s_axis` beat (#32,
  [packet_params.py](src/chacha20poly1305/packet_params.py)): valid with that
  beat's `tvalid`, held until its handshake (as its `tdata`), free from the
  next clock. Two FIFOs per direction (4 packets each) keep them in packet
  order: ChaCha20 reads key and nonce until the packet's last block is in its
  pipeline, the authentication framing takes AAD and `aad_len` when the
  packet's ciphertext reaches it. Every packet carries at least one
  ciphertext byte: the core gives nothing for a decrypt packet of the tag
  alone, and its parameters would stay queued, so every later packet would
  take the one before's (the DPE never sends one).
- Encryptor: the peer table is read as the frame's first beat (the Ethernet
  header) is taken and answers in the next clock (`peer_rd`), before the
  packet's first core beat; `send_cnt + 1` is written back in the clock
  after, so the next packet of the peer has its own counter. So `send_cnt`
  counts packets started, not sent, and a frame the encryptor then drops for
  a bad IPv4 length has used a counter (accepted 2026-12-06: counters need
  only be unique and rising). Key and counter stay on the core's ports until
  the next packet's answer.
- Decryptor: the key comes from the peer table, the counter from the
  WireGuard header (`FEED_WG`), both before the first ciphertext beat; they
  stay until the next packet's.
- So several packets of a direction can be in the core at once (the
  wrappers' `OVERLAP`, default 8, `DPE_OVERLAP` in `dpe_pkg`; the decrypt
  verify FIFO holds the plaintext of 8 maximum-size packets,
  `VERIFY_HELD_PACKETS` in [aead_types.py](src/aead_types.py)). In
  `dpe_switch` the key and nonce follow the first beat through the register
  slice in front of the core.

**Rates.** 4x 1GbE needs at most 4 Gb/s per direction, both directions at
once, so about 0.4 beats per clock each way at 80 MHz, and up to about
6 Mpacket/s for minimum-size frames on all four ports.

### Checking the core in WaveCrux

[WaveCrux](https://wavecrux.app) Pro 1.2 decodes ChaCha20-Poly1305 on an
AXI-Stream and checks every tag against RFC 8439. Start from our sessions,
then use the same setup on your own waves.

1. **Our bench, as is.** From the repository root:
   ```bash
   cd 4.sim/rtl/dpe_switch
   make                          # the system bench, writes output/wave.fst
   python3 wavecrux_sessions.py  # wave.encrypt.wavecrux, wave.decrypt.wavecrux
   ```
   Open a session with File > Open (or `wavecrux_pro <session>`). Each one
   shows one core's key, nonce, `aad_len` and stream handshakes, and its
   decoder rows (ChaCha20-Poly1305 and AXI-Stream). The Transactions table
   lists every packet: length, nonce, plaintext or ciphertext, and "tag OK"
   or a red, hatched tag mismatch (hover it for the reason). The bench sends
   one corrupted tag on purpose: that packet, and only that one, must be red.
2. **After an RTL change**, run `wavecrux_sessions.py` again: a session names
   signals by FST handle, and stale handles leave the decoders empty.
3. **Your own waves.** `./build.py --sim --comb --native --soc --wave enc.vcd
   --enc` writes the core's flat ports under the same names
   (`encrypt_s_axis_tdata`, `encrypt_key`, ...). Open it, add Protocol
   Decoder > ChaCha20-Poly1305 (AXI-Stream), bind `aclk`, `tvalid`, `tready`,
   `tdata`, `tlast`, `tkeep` to one stream and `key`, `nonce`, `aad`,
   `aad_len` to the core's ports, and set:
   - **Data width 128** (the default 32 reads `tdata[31:0]` only and gives
     false tag mismatches);
   - **Stream carries:** Plaintext on the encryptor's `s_axis`; Ciphertext +
     tag (encryptor output) on its `m_axis`; Ciphertext + tag (decryptor
     input) on the decryptor's `s_axis`.
   Add an AXI-Stream decoder (data width 128) on each stream for the
   VALID/READY checks. Save the session next to the wave; for scripts, copy
   `session()` from `wavecrux_sessions.py` and change the paths.
4. **The per-packet test (#32):** the decoder samples key, nonce and AAD at
   each packet's first beat, the contract we ask of the core. With a
   different key, nonce and AAD per packet and packets overlapping, every
   packet should still read "tag OK"; one that took the next packet's params
   shows red.
