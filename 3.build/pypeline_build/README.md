# ChaCha20-Poly1305 AEAD in Pypeline

This design implements concurrent ChaCha20-Poly1305 encryption and decryption
using **Pypeline HDL** to generate FPGA hardware and run native simulation. 

<div align="center">
  <img width="90%" src="0.doc/wireguard-pypeline-sim-light.png"
   alt="Pypeline native sim: Python HDL, cycle-exact sim engine, silicon-verified">
</div>

The default targets Artix-7 at **80 MHz**, with a **256-bit packet
datapath**, one shared ChaCha20 pipeline, and a private pipelined Poly1305 MAC
per direction. Poly1305 processes two 16-byte blocks per beat using
[paired, interleaved accumulators](src/poly1305/poly1305_design.md#breaking-the-serial-chain), and experimental Pypeline HDL
[AUTO_FSM based initialization/finalization state machines](src/poly1305/poly1305_design.md#auto_fsm-versus-auto_mcp).
The SoC uses the 128-bit profile (`--soc --shared`): one block per beat, one
[hand-made pipeline](src/poly1305/poly1305_design.md#128-bit-controller-and-feedback)
for the whole MAC, which [both directions share](src/poly1305/poly1305_design.md#one-mac-for-both-directions),
and half of ChaCha20's rounds, which each block
goes through [twice](src/chacha20/chacha20_design.md#two-passes-128-bits),
with the adds at its register stages in DSP48E1s
([adds in DSP48E1s](src/chacha20/chacha20_design.md#adds-in-dsp48e1s)).
Current throughput targets use 1420- and 1920-byte payloads. For smaller
packets, the FSM latency caps could be derived from the required throughput
at a chosen payload size.

Packet streams use valid/ready handshakes, 32 byte-enable bits, and a last-beat
flag. Encryption appends a 16-byte authentication tag; decryption buffers
plaintext until its authentication verdict is available. With `--decrypt-stream` it
holds only each packet's last beat for the verdict ([options](#design-parameters)). The supported payload
limit is 2032 bytes, with up to 32 bytes of associated data (AAD).

The default profile is defined in [src/wireguard_env.py](src/wireguard_env.py).
Its [published results](#current-results) appear below.

## Data flow

Each diagram below is one level of the design's hierarchy, as the build's
[`diagram.html`](0.doc/diagram.html) draws it ([Building VHDL and Verilog](#building-vhdl-and-verilog)):
the forward data between the blocks a function calls, each wire named as the
code names it. Stream ready signals travel in reverse and are not drawn, nor
are the key, nonce and AAD ports; `params_func`
([packet_params.py](src/chacha20poly1305/packet_params.py)) queues them per
packet (#32). Operators and registers form logic blocks, and a dashed edge
passes through a `Feedback` variable. To refresh one, open the page at that
view and use **copy as Mermaid**. The `params_func` nodes were added by hand;
the copy in `0.doc/diagram.html` predates #32.

### Top level

```mermaid
flowchart LR
    n0["chacha20_pipeline_shared<br>MAIN  80 MHz"]
    n1["decrypt_dataflow<br>MAIN  80 MHz"]
    n2["encrypt_dataflow<br>MAIN  80 MHz"]
    subgraph inputs[" "]
        n3["decrypt_s_axis<br>Input pins (4)  290b"]
        n4["encrypt_s_axis<br>Input pins (4)  290b"]
    end
    style inputs fill:none,stroke:none
    subgraph outputs[" "]
        n5["decrypt_m_axis<br>Output pins (4)  290b"]
        n6["encrypt_m_axis<br>Output pins (4)  290b"]
    end
    style outputs fill:none,stroke:none
    n0 -->|"encrypt_pipeline_out_if.stream"| n2
    n0 -->|"decrypt_pipeline_out_if.stream"| n1
    n1 -->|"decrypt_pipeline_in_if.stream: data,<br>valid"| n0
    n1 -->|"axis_out_if.stream"| n5
    n2 -->|"encrypt_pipeline_in_if.stream: data,<br>valid"| n0
    n2 -->|"axis_out_if.stream"| n6
    n3 -->|"axis_in_if.stream"| n1
    n4 -->|"axis_in_if.stream"| n2
    n0 ~~~ n5
```

`encrypt_dataflow` and `decrypt_dataflow` each handle one direction. Both send
ChaCha20 work to the one `chacha20_pipeline_shared` MAIN over global wires and
take its results back. Each direction's AXIS pins form one stream port in and
one out.

### Encrypt

```mermaid
flowchart LR
    n2["aead_2broadcast<br>axis_broadcast_interlock"]
    n3["append_func<br>buffered_append"]
    n4["chacha_func<br>chacha20_encrypt_shared_adapter"]
    n5["mac_func<br>poly1305_mac_paired"]
    n6["prep_func<br>buffered_prep_interface"]
    n7["params_func<br>packet_params"]
    subgraph inputs[" "]
        n0["axis_in_if<br>input  aead_axis_if_t.fwd_t (290b)"]
    end
    style inputs fill:none,stroke:none
    subgraph outputs[" "]
        n1["axis_out_if<br>output  aead_axis_if_t.fwd_t (290b)"]
    end
    style outputs fill:none,stroke:none
    n0 -->|"axis_in_if"| n7
    n7 -->|"params.axis_out_if"| n4
    n7 -->|"params.chacha_params_if"| n4
    n7 -->|"params.aad_params_if"| n6
    n2 -->|"bcast.axis_out_if[1]"| n3
    n2 -->|"bcast.axis_out_if[0]"| n6
    n3 -->|"append.axis_out_if"| n1
    n4 -->|"chacha.key_if"| n5
    n4 -->|"chacha.axis_out_if"| n2
    n5 -->|"mac.auth_tag_if"| n3
    n6 -->|"prep.axis_if"| n5
    n3 ~~~ n1
```

In [encrypt_dataflow](src/chacha20poly1305/encrypt_dataflow.py),
[ChaCha](src/chacha20/chacha20_design.md#packet-streams-and-the-poly1305-key)
supplies ciphertext (`chacha.axis_out_if`) and a separate per-packet Poly1305 key
(`chacha.key_if`). `aead_2broadcast` forks the ciphertext: the first
fork is framed with the AAD, padding and lengths by `prep_func` and
authenticated by `mac_func`
([Poly1305 design](src/poly1305/poly1305_design.md#current-design)); the other
keeps the ciphertext unpadded, and `append_func` packs the tag (`mac.auth_tag_if`) after it. With pipelined MACs,
`append_func` also includes the append FIFO and output slice.

### Decrypt

```mermaid
flowchart LR
    n2["aead_2broadcast<br>axis_broadcast_interlock"]
    n3["chacha_func<br>chacha20_decrypt_shared_adapter"]
    n4["compare_func<br>buffered_compare"]
    n5["mac_func<br>poly1305_mac_paired"]
    n6["prep_func<br>buffered_prep"]
    n7["stripping_func<br>strip_auth_tag_wide"]
    n8["verify_func<br>wait_to_verify"]
    n9["params_func<br>packet_params"]
    subgraph inputs[" "]
        n0["axis_in_if<br>input  aead_axis_if_t.fwd_t (290b)"]
    end
    style inputs fill:none,stroke:none
    subgraph outputs[" "]
        n1["axis_out_if<br>output  aead_axis_if_t.fwd_t (290b)"]
    end
    style outputs fill:none,stroke:none
    n0 -->|"axis_in_if"| n9
    n9 -->|"params.axis_out_if"| n7
    n9 -->|"params.chacha_params_if"| n3
    n9 -->|"params.aad_params_if"| n6
    n2 -->|"bcast.axis_out_if[1]"| n3
    n2 -->|"bcast.axis_out_if[0]"| n6
    n3 -->|"chacha.key_if"| n5
    n3 -->|"chacha.axis_out_if"| n8
    n4 -->|"compare.tags_match_if"| n8
    n5 -->|"mac.auth_tag_if"| n4
    n6 -->|"prep.axis_if"| n5
    n7 -->|"strip.auth_tag_out_if"| n4
    n7 -->|"strip.axis_out_if"| n2
    n8 -->|"verified.axis_out_if"| n1
    n8 ~~~ n1
```

In [decrypt_dataflow](src/chacha20poly1305/decrypt_dataflow.py),
`stripping_func` separates the received tag (`strip.auth_tag_out_if`) from the
ciphertext, which `aead_2broadcast` forks to authentication and decryption.
[ChaCha](src/chacha20/chacha20_design.md) supplies plaintext and the per-packet
Poly1305 key; `prep_func` and
`mac_func` calculate the tag. Both tag streams preserve packet order, and
`compare_func` compares one pair per verdict (`compare.tags_match_if`).
`verify_func` releases the plaintext after the verdict, holding it on
`is_verified_out` for every valid beat, including packets whose authentication
failed.

### One level down

The ChaCha20 and Poly1305 blocks continue in their design documents, each
section built around the same kind of diagram:

- [ChaCha20 design](src/chacha20/chacha20_design.md): the block function and
  its pipeline, the per-packet FSM inside `chacha_func` that sends the
  Poly1305 key, and the shared `chacha20_pipeline_shared` MAIN of the top
  level with its arbiter and result demux.
- [Poly1305 design](src/poly1305/poly1305_design.md): `mac_func`
  (`poly1305_mac_paired`) and its initialization, body and finalization
  stages, down to the two pipelines that process each pair of blocks.

### Time-domain multiplexing of the Poly1305 loop

Poly1305 is a loop: each block needs the previous result, `h = (h + c)*r mod p`.
A one-clock loop would have to fit a 130x130 multiply and the reduction mod
`p` in 12.5 ns, which it cannot. Instead, `L` independent lanes take turns in
one feedback pipeline `L` clocks deep (C-slow): block `i` goes to lane
`i mod L`, so a lane's next block issues exactly when its last result
returns, and every stage works on a different lane each clock. One multiplier
serves all lanes at one block per clock.

- **Stride `r^L`.** A lane sees every `L`-th block, so it multiplies by `r^L`
  instead of `r`. At the end each lane is weighted by its power of `r` and
  they are added, so the tag is exactly RFC 8439's.
- **One pipeline for the whole MAC** (128 bits). The powers of `r` and the sum
  of the lanes are 11 more operations per packet on the same pipeline (7 for a
  packet of at most three blocks). It is idle while a packet starts and ends,
  so no other unit is needed: `r^7` is ready 26 clocks after the key (the
  first seven blocks do not wait for it), the tag 29 clocks after the last
  block (23 for a short packet, and Finish waits for `r^4`, 11 clocks after
  the key). Up to four packets are in the MAC at once,
  their Starts and Finishes interleaved on the pipeline in its free clocks
  ([schedules](src/poly1305/poly1305_design.md#start-and-finish-on-the-body-pipeline)).
- **Seven plain stages.** The 128-bit body is hand-pipelined
  ([#67](https://github.com/chili-chips/wireguard-fpga/issues/67)): 64 DSP
  tiles of 17x17 bits, each a function with its own registers (the DSP48E1's
  AREG/BREG and PREG; MREG on all but the chain heads, and a second input
  register on the chain tails). The tiles of each diagonal add in the DSPs'
  post-adders, in chains of up to three (PCOUT to PCIN), and `c` goes into
  their C ports ([sums in the DSPs](src/poly1305/poly1305_design.md#feedback-stages)).
  Then carry-save adders down to two words, the fold `low + 5*high` in
  carry-save form, one 133-bit add, then a select of `x` or `x + 5 - 2^130`.
  No stage has more than one 133-bit carry chain. Each register adds a lane,
  not a stall: `L = 7`.
- **No multicycle paths.** Every register is a plain single-cycle stage with
  no every-other-clock enable, so Vivado, nextpnr (which cannot honour our
  multicycle constraints, openXC7/nextpnr#182) and simulators all time it as
  written.

[Poly1305 design](src/poly1305/poly1305_design.md#feedback-stages) has the
stage table, the lane math and the 256-bit paired variant.

### Reset

The core has one synchronous reset, the top port `rst` (active high, on the
core's clock). It clears the control registers: valid bits, FIFO pointers,
state machines, counters. Beats offered while `rst` is high are lost, whatever
`tready` says. After it the core holds no packet
([#109](https://github.com/chili-chips/wireguard-fpga/issues/109)).

- Every `MAIN` with registers is
  `@MAIN(core_clock.CORE_CLOCK, reset_registers="all")`
  ([core_clock.py](src/core_clock.py)). Only `"all"` resets the library FIFOs'
  pointers.
- A register that holds only data, a key or a product is `Reg[T, NO_RESET]`:
  the DSP, accumulator, key and tag registers.
- Pypeline has no way to leave out the data stages of an `AUTO_PIPELINE` or of
  a library buffer. So the 256-bit profile's ChaCha20 pipeline resets too; the
  128-bit one is [written out](src/chacha20/chacha20_design.md#two-passes-128-bits),
  without a reset on its data.
- The whole reset cost 692 LUTs (1.9%) and 1,119 flops (5%) of the shared `--soc`
  core and no timing: 36,218 LUT, 21,423 FF, slack 0.37 ns without it; 36,910
  LUT, 22,542 FF, slack 0.60 ns with it (the core alone, placed and routed at
  80 MHz on `xc7a200t-2`, Vivado 2026.2, 2026-12-04, with ChaCha20 still in one
  AUTO_PIPELINE).
- The `reset` phase of `run-lint.sh` reads the core's netlist too and reports a
  control register without a reset.
- Native simulation pulses `rst` in cycle 0, so the testbenches send nothing in
  that cycle.

## Source layout

| Location | Purpose |
| --- | --- |
| [build.py](build.py) | Hardware build, HDL export, and simulation entrypoint. |
| [measure.py](measure.py) | Throughput, latency, timing, area, and bottleneck analysis; [functional coverage](#functional-coverage) of the random testbenches. |
| [src/wireguard_env.py](src/wireguard_env.py) | Build parameters, default profile, and source imports. |
| [src/core_clock.py](src/core_clock.py) | The core's clock and its [reset](#reset). |
| [src/aead_types.py](src/aead_types.py) | Stream types, limits, and buffer factories. |
| [src/chacha20/](src/chacha20/) | ChaCha20 arithmetic and stream processing; [pipeline and sharing design](src/chacha20/chacha20_design.md). |
| [src/poly1305/](src/poly1305/) | Poly1305 arithmetic and packet processing; [architecture and throughput](src/poly1305/poly1305_design.md). |
| [src/prep_auth_data/](src/prep_auth_data/) | Authentication framing. |
| [src/auth_tag/](src/auth_tag/) | Tag append/strip for both widths and decrypt verification buffering. |
| [src/chacha20poly1305/](src/chacha20poly1305/) | Encrypt/decrypt dataflows and structured ports, testbench support, and the [functional-coverage goals](src/chacha20poly1305/func_coverage_goals.py). |
| [src/chacha20poly1305.py](src/chacha20poly1305.py) | Hardware top and flat external I/O. |
| [src/chacha20poly1305_tb.py](src/chacha20poly1305_tb.py) | Native testbench top for random/stress checks and performance measurement. |
| [src/chacha20poly1305_syn_tb.py](src/chacha20poly1305_syn_tb.py) | Fixed-vector testbench top. |
| [src/chacha20/block_pipeline_tb.py](src/chacha20/block_pipeline_tb.py) | Native testbench of ChaCha20's [block pipeline](src/chacha20/chacha20_design.md#verification), with the RFC 8439 vectors. |
| [src/poly1305/mac_components_tb.py](src/poly1305/mac_components_tb.py), [src/poly1305/paired_path_tb.py](src/poly1305/paired_path_tb.py) | Poly1305 component and paired-path testbenches; the MAC mode also runs the RFC 8439 vectors of [rfc8439_mac_vectors.py](src/poly1305/rfc8439_mac_vectors.py). |
| [soc/](soc/) | The SoC's gzip'd Verilog: the shared core `top.filelist` uses, and the standalone encrypt and decrypt cores for the block benches; the shared and decrypt cores also built with `--decrypt-stream` (`*.stream.v.gz`, streaming decrypt). |
| [latency_hints/](latency_hints/) | Kept pipeline depths (`latency_profile.json`) of the 256-bit profile, for `--latency-hints`. The 128-bit profile has no depth to search for. |
| [pipelinec.ref](pipelinec.ref) | Oldest PipelineC commit this design works with. |
| `generated-files/` | Ignored local build outputs, synthesis cache, and measurements. |

## Setup and options

Run commands from `3.build/pypeline_build`. Use Python 3.10 or newer (PypelineC's
minimum) with `cryptography` for reference checks, and a PypelineC checkout with its
dependencies installed.
Vivado is needed for hardware synthesis; 2019.2, 2026.1 and 2026.2 work.
PipelineC runs `vivado` from `PATH`, else from `$XILINX_VIVADO`, else from its
built-in default install path. Generated-VHDL simulation uses GHDL and cocotb,
and Verilog export additionally uses Yosys.

```bash
export PYPELINEC=/path/to/PipelineC/src/pypelinec
./build.py --show-config
./measure.py --show-config
```

`build.py` also accepts `pypelinec` on `PATH`. For measurement tooling, set
`PYPELINEC` as above or keep the compiler checkout at `../../../PipelineC`.
[pipelinec.ref](pipelinec.ref) names the oldest PipelineC commit known to
work. That commit or any newer one should work, and the latest is preferred.
CI lints with that commit, and `build.py` warns when the checkout predates it.
`--show-config` prints the resolved settings and output paths without building.

For a test campaign or a long build, clone the latest PipelineC fresh and run
every step from that clone. Your own checkout can then change meanwhile without
changing the generated VHDL, so the campaign's later builds and simulations
reuse its synthesis cache entries:

```bash
clone=$PWD/generated-files/pipelinec-$(date +%Y%m%d-%H%M)
git clone -q https://github.com/JulianKemmerer/PipelineC "$clone"  # or a local checkout, for unpushed commits
export PYPELINEC=$clone/src/pypelinec
```

The clone brings PipelineC's committed `cache/` of per-operator delay and area
measurements, which builds use by default. Leave `PYPELINEC_CACHE_DIR` unset in
normal use. A CI runner may set it, after copying the clone's `cache/` there so
it does not start empty. The shared `--syn-cache` holds module and whole-design
syntheses instead.

### Design parameters

The table gives defaults for the published profile. The named flags are shared
by `build.py` and `measure.py` unless noted. The parameter column names the
corresponding direct PypelineC `-D` parameter; use named flags in the scripts.

| Option | PypelineC parameter | Values and default |
| --- | --- | --- |
| No design flag; `--enc`, `--dec` (`build.py` only) | `DESIGN` | `shared` (default combined top), `encrypt`, `decrypt`. Standalone directions cannot take sharing flags. |
| `--shared`, `--share-chacha20`, `--share-poly1305`, `--share-none` | `SHARE` | `auto` (default: ChaCha20 only), `both`, `chacha20`, `poly1305`, `none`. `--shared` explicitly shares both resources; the two resource flags together do the same. Poly1305 sharing shares the initialization/finalization units at 256 bits, and the [whole MAC](src/poly1305/poly1305_design.md#one-mac-for-both-directions) at 128 bits (the SoC's `--shared --soc`). An explicit selection replaces the default set. `--share-none` excludes other sharing flags. |
| `--poly1305` | `POLY1305_IMPL` | `pipelined` (default), `legacy`. Legacy requires 128 bits and inferred multiplication, defaults to ChaCha20 sharing, and cannot share Poly1305. |
| `--data-bitwidth` | `DATA_BITWIDTH` | `256` (default), `128`; selects packet data and byte-enable widths. Legacy defaults to `128`. |
| `--poly1305-mult` | `POLY1305_MULT_IMPL` | 256 bits only: `inferred_body` (default: inferred feedback product, Karatsuba elsewhere), `inferred` (wide products), `hybrid` (Karatsuba), `hybrid_square` (Karatsuba plus explicit squares). Legacy defaults to `inferred`. The 128-bit MAC always uses its [tiled DSP product](src/poly1305/poly1305_design.md#feedback-stages). |
| `--poly1305-compute` | `POLY1305_COMPUTE_IMPL` | 256 bits only: `fsm` (default), `mcp`; selects initialization/finalization ([architecture comparison](src/poly1305/poly1305_design.md#auto_fsm-versus-auto_mcp)). MCP automatically shares both resources unless sharing is explicitly selected. |
| `--poly1305-prologue-cap`, `--poly1305-epilogue-cap` | `POLY1305_PROLOGUE_MAX_LATENCY`, `POLY1305_EPILOGUE_MAX_LATENCY` | 256 bits only: initialization/finalization FSM latency caps; defaults `44` / `45`. The 128-bit profile keeps `64` / `64` in its name without effect. |
| `--target-mhz` | `TARGET_MHZ` | Positive integer MHz. Default `80` for 256-bit `inferred_body` and legacy; other 256-bit profiles default to `85` when sharing both resources; every other profile defaults to `30` (`--soc` sets `80`). |
| `-D CHACHA20_PASSES=N` (`build.py` only) | `CHACHA20_PASSES` | Times a block goes through ChaCha20's rounds: `1` (256 bits: 20 rounds, a block per clock) or `2` (128 bits: 10 rounds, a block per two clocks). Default: by width ([block pipeline](src/chacha20/chacha20_design.md#block-pipeline)). |
| `--decrypt-stream` (`build.py` only) | `DECRYPT_STREAM` | `0` (default): decrypt releases a packet's plaintext after its tag is checked (`wait_to_verify`). `1`: at once, every beat but the last with `is_verified_out` 0; the last beat waits for the verdict and carries it (`stream_to_verify`), the same FIFO depth. The SoC's streaming decrypt (`1.hw/top_pkg.sv` `TOP_STREAM_DECRYPT`) needs it: `soc/<core>.stream.v.gz`. Output directories end in `-stream`. |
| `--soc` | `DATA_BITWIDTH`, `TARGET_MHZ` | SoC profile: `--data-bitwidth 128 --target-mhz 80`, the DPE stream width and clock. A different explicit value for either is an error. |

Thanks to **FPGA-House-AG** for the
[Karatsuba DSP multiplier reference](https://github.com/FPGA-House-AG/ChaCha20Poly1305/blob/7e75c097af32429ff2c7979b976fe876efbdb9f3/src_dsp_opt/mul_136_kar.vhd)
that inspired the multiplication choices.

### Build and simulation controls

Generated build directories and default measurement labels include the top, Poly1305
architecture, sharing, multiplier, compute implementation, datapath width, target
clock, and both latency caps. The default hardware directory ends in
`-256bit-80mhz-procap44-epicap45`. With `--soc` it ends in
`-128bit-80mhz-procap64-epicap64`. Use `--show-config` to print the full paths.

| Option | Purpose |
| --- | --- |
| `--show-config` | Print resolved profile and paths; available in both scripts. |
| `--sim` | Run a correctness testbench instead of building the hardware. |
| `--native` | Use native simulation; otherwise `--sim` selects cocotb/GHDL. |
| `--comb` | Simulate without automatic pipeline delays; also available in `measure.py` for a rig check without timing/area. |
| `--syn_tb` | Select fixed vectors; default correctness simulation uses random vectors and requires `--native`. |
| `-D NAME=VALUE` | Pass non-profile testbench parameters, such as `TB_STRESS=1`; profile parameters use the named flags above. |
| `--wave FILE` | With `--sim`, write the simulation's [waveform](#waveforms): `.vcd` or `.fst` natively (FST needs GTKWave's `vcd2fst`), or `.vcd`, `.fst` or `.ghw` from GHDL. |
| `--wave-signals PATTERN` | With `--wave` and `--native`, also record the global Wires whose waveform path matches the glob (`pypelinec --wave_signals`), e.g. `'encrypt_dataflow/*'`; repeatable. |
| `--perf` | Set `PERF=1` on the native testbench; implies `--sim --native` and requires the combined design. Prefer `measure.py` for reports. |
| `--verilog` | Export the hardware top to Verilog, FIFOs as memories (`memory -nomap`); cannot combine with simulation. |
| `-j N`, `--jobs N` | Limit concurrent synthesis jobs; positive integer, available in both scripts. |
| `--continue` | Preserve the build output directory; required to reuse a nonempty custom directory. |
| `--rebuild` | Force a hardware build; available in both scripts. |
| `--out-dir DIR` | Select a hardware output directory; pass the same directory to measurement or pipelined native simulation. Available in both scripts. |
| `--syn-cache DIR` | Select the shared synthesis store; default `generated-files/syn_cache`, or `none` to disable. Available in both scripts. |
| `--latency-hints FILE` | Start a hardware build with depths from an earlier build's `latency_profile.json` (`pypelinec --latency_hints`). Repeatable. By default, `build.py` looks in [latency_hints/](latency_hints/) for the profile's generated hardware directory name plus `.json`, including with a custom `--out-dir`. Use `none` to skip hints. |

PypelineC reuses unchanged builds automatically. Its latency memory and shared
synthesis cache avoid repeating matching pipeline searches and syntheses.
Ordinary measurement therefore re-simulates existing hardware without synthesis
when its sources, compiler, and settings match; changed inputs may need a build.
The cache matches the exact generated VHDL, which records Python source line
numbers. An edit that shifts lines in a design file therefore also misses for
the modules after it in that file and for the syntheses that read the shared
VHDL packages; a newer PipelineC can change the generated VHDL too.

### Measurement controls

| Option | Purpose / default |
| --- | --- |
| `--label NAME` | Local run under `generated-files/measurements/`; defaults to a profile-derived name. An absolute path selects another directory. |
| `--sizes N,N,...` | Payload sizes in bytes; default `1420,1920`, maximum `2032`. |
| `--packets N` | Back-to-back packets per size/direction; default `4`. |
| `--dirs {both,enc,dec}` | Traffic directions; default `both`. This changes stimulus, not the hardware profile. |
| `--peak-bytes N` | Add a long-packet phase; default `0` (disabled). |
| `--seed N` | Payload RNG seed; default `8439`. With `--coverage`, the seed of the random modes (`TB_SEED`). |
| `--taps FILTER` | Internal probes; default `all`. Accepts block/direction prefixes or exact names; `--taps ''` keeps boundary measurements only. |
| `--steady-trim N` | Exclude N warm-up and N drain packets from completion-rate measurement; default no trimming. |
| `--require-parity` | Check the 1420/1920-byte throughput goal, direction parity, and interval stability; needs at least four packets per size and a pipelined run. |
| `--reuse-syn` | Skip the hardware build step; requires matching, current hardware artifacts. Mutually exclusive with `--rebuild`. |
| `--bottleneck-report RESULTS_JSON` | Print block analysis of a saved record without building, simulating, or changing it. |
| `--coverage MODES` | [Functional coverage](#functional-coverage) of the comma-separated modes `default`, `stress`, `closure`, instead of performance. With `--comb` nothing is built; otherwise it simulates the already-built hardware (build it first). Writes `coverage.md` and `coverage.json`; exits nonzero on a lost corner. |
| `--coverage-report RUN` | Print a saved `--coverage` run (its label or directory) without simulating. |
| `--coverage-diff A B` | Compare two saved `--coverage` runs: corners gained or lost, and bins redefined by a different build. |
| `--parse-only` | Regenerate reports from the selected run's existing outputs without building or simulating; with `--coverage`, re-judge the named modes from their saved raw facts. |
| `--update-readme` | Publish a validated result matching the default profile into this README. |
| `--save-evidence` | Package build evidence with the local measurement. |
| `--check-record DIR` | Check a saved record and its retained evidence without rewriting it. |
| `--area-report LOG_OR_DIR` | Print utilization; `--per-module` adds module reports and `--json` selects JSON. |
| `--no-per-module-area` | Skip per-module area parsing during measurement. |
| `--audit-mcps DIR` | Inspect emitted MCP arithmetic; `--audit-directions` selects `encrypt`, `decrypt`, or `encrypt,decrypt` (default). |
| `--selftest` | Check measurement/report tooling without synthesis; includes block analysis, saved-report and coverage checks. |

Use `./build.py --help` and `./measure.py --help` for the full CLI reference.

## Simulation

Both correctness testbenches check against an independent RFC 8439 reference
using Python's `cryptography` package. They cover packet boundaries and
partial words; decryption also checks a packet with one bit of its tag,
ciphertext or AAD flipped. Every packet has its own random key, nonce and AAD,
and decrypt draws its own packets, not encrypt's, so a packet or direction
mix-up in the shared core fails. A run passes only when
it exits zero. Random runs print their seed for reproducibility.

| Testbench / mode | Command | Prerequisite / use |
| --- | --- | --- |
| Random, native combinational | `./build.py --sim --comb --native` | Quick functional check; no synthesis. |
| Fixed vectors, native combinational | `./build.py --sim --syn_tb --comb --native` | Fixed-vector functional check; no synthesis. |
| Stress, native combinational | `./build.py --sim --comb --native -D TB_STRESS=1` | Directed lengths, input gaps, output stalls, and tampered-tag recovery. |
| Random, native pipelined | `./build.py --sim --native` | Build hardware first; simulates its actual latencies and schedules. |
| Functional coverage, native | `./measure.py --coverage default --comb` | Which corners the random runs reach, against the waiver lists; see [functional coverage](#functional-coverage). |
| Fixed vectors, native pipelined | `./build.py --sim --syn_tb --native` | Build hardware first; fixed-vector check of that build. |
| Fixed vectors, generated VHDL | `./build.py --sim --syn_tb` | GHDL/cocotb check before final Verilog export; includes synthesis. |

Build the default hardware with `./build.py` before pipelined native simulation.
A missing or stale build is rejected. Add `-D TB_STRESS=1` to the native random
pipelined command to exercise backpressure with the built schedules.

Testbench parameters (`-D NAME=VALUE`; none change the hardware):

| Parameter | Default | Purpose |
| --- | --- | --- |
| `TB_STRESS` | `0` | 20 directed lengths, input gaps, output stalls, and a mid-run tampered packet. |
| `TB_SEED` | `8439` | Seed of the random lengths, payloads, keys, nonces and AAD; each direction and its parameters draw a stream of their own. |
| `TB_PACKETS` | `0` | Packets per direction; `0` keeps the mode's count (12, 20 with stress, the plan's with closure). Decrypt adds one tampered packet. |
| `TB_CLOSURE` | `0` | Replace the random lengths with the coverage-closing plan of [func_coverage_goals.py](src/chacha20poly1305/func_coverage_goals.py). |
| `TB_PACKET_PARAMS` | `0` | Also a random AAD length (0 to 32 bytes) per packet. Without it every packet still has its own random key, nonce and AAD bytes (29), on the ports from its first beat to its last; packets follow back to back and overlap in the core ([#32](https://github.com/chili-chips/wireguard-fpga/issues/32)): a packet that took another's parameters fails its check. |
| `TB_WATCHDOG_CYCLES` | `2000` | Fail a direction that accepts no beat for this many cycles with packets pending. |
| `TB_COVERAGE_JSON` | none | Write the run's raw coverage facts and turn the probe taps on; `measure.py --coverage` sets it. |

The native testbench defaults to random/stress checks (`PERF=0`). Its performance
mode (`PERF=1`, selected by `--perf`) uses coordinated packet-size phases,
continuous input, and always-ready outputs, while still checking every packet.
[perf_tb_common.py](src/chacha20poly1305/perf_tb_common.py) handles phase
coordination and recording.

Fixed-vector testbenches support both simulators; adding `--comb` to their
generated-VHDL command skips automatic
pipelining. Native checks are the ordinary development workflow.

### Waveforms

`--wave FILE` records any simulation's waveform, for WaveCrux or GTKWave:

```bash
./build.py --sim --comb --native --wave enc.vcd --enc
./build.py --sim --syn_tb --comb --native --wave shared.fst --wave-signals '*dataflow/*'
```

A native waveform shows the hardware top's flat ports, `encrypt_s_axis_tdata`,
`encrypt_s_axis_tkeep`, `_tlast`, `_tvalid`, `_tready`, the `encrypt_m_axis_*` side,
`encrypt_key`, `_nonce`, `_aad` and `_aad_len`, and their `decrypt_*` counterparts with
`decrypt_m_verified`, packed by the [hardware top](src/chacha20poly1305.py) with
lane 0 in the low byte. The [encrypt dataflow](src/chacha20poly1305/encrypt_dataflow.py)
and [decrypt dataflow](src/chacha20poly1305/decrypt_dataflow.py) define these waveform
names alongside the structured wires that the testbenches drive. Every
stream probe appears too, as `<direction>/<block>/.../valid` and `ready`, and each state
probe as its state's name. `--wave-signals` adds the structured port Wires themselves. A
generated-VHDL run (no `--native`) has GHDL write the file instead, with the design's VHDL
signals; use `.ghw` there, since GHDL's VCD and FST skip records and arrays.

### Functional coverage

A random run reports only pass or fail. A repeat on an improved design, or on
the same design built differently, can pass while reaching other corners, and a
different seed or packet count does the same. `measure.py --coverage` records
which corners the random testbenches reached, compares them with the goals in
[func_coverage_goals.py](src/chacha20poly1305/func_coverage_goals.py), and exits
nonzero when a corner a mode used to reach is lost.

```bash
./measure.py --coverage default,stress,closure --comb --label cov-comb        # no build; 2 MAC lanes
./measure.py --coverage default,stress,closure --label cov-pipe               # the built hardware
./measure.py --coverage-diff cov-comb cov-pipe                                # what the build changed
./measure.py --coverage default,stress,closure --label cov-comb --parse-only  # re-judge saved runs
```

Each mode simulates once through `build.py --sim --native` and leaves
`coverage-<mode>.json` (its raw facts, with the run's exit code and revisions),
`coverage.json` and `coverage.md` under `generated-files/measurements/<label>/`
(default label starts with `coverage-comb-shared` or `coverage-pipe-shared`
and includes the full profile). `--parse-only`
re-judges the modes it names from their raw files, and `coverage.json` then
holds those modes. A native run takes about 2 s per simulated cycle: `default`
is 217 cycles on a comb build (about ten minutes) and `closure` 458 (about
twenty); `stress` runs longer, so budget an hour or more. Turning the probe taps
on costs under 1% of the simulation time.

| Mode | Stimulus |
| --- | --- |
| `default` | The random run: 12 packets per direction, plus a tampered one for decrypt. |
| `stress` | `-D TB_STRESS=1`: directed lengths up to 2032 bytes, input gaps, output stalls, and a mid-run tamper. |
| `closure` | `-D TB_CLOSURE=1`: 36 packets from a greedy set cover, so every length-dependent bin below is reached for both beat widths and up to eight MAC lanes. All but the three the long length classes need (1024, 1091 and 2032 bytes) are at most 198 bytes. |

**What is binned.** Functional bins must be hit; timing bins are reported.

- *Stimulus, per direction* (functional): packet length class, the bytes in the
  final beat and final Poly1305 word, how the tag meets the final beat (append
  and strip paths), authentication block parity and the MAC lane that takes the
  final pair (256 bits), the final ChaCha20 block, the AAD class, and the
  verdict and its sequence.
- *Design* (functional): every declared state of every FSM, whether each edge
  transferred, and each arbitration requester, from the probe taps of PipelineC's
  `stream_perf_probe`. The probes are simulation-only and add no hardware.
- *Cover probes* (`cover.*`): one event per packet for the corners above. Where
  the stimulus predicts an event count, the probe must report exactly it, so a
  stale model or a probe that stops firing fails the run.
- *Timing*: packet timing (first packet, back to back, after a gap, after a
  drain, input gaps, output stalls, input held back), edge stalls, FIFO
  high-water marks, arbitration blocking and contention, and races between
  stages. These depend on the design's timing as well as the stimulus, so comb
  and pipelined runs can differ. A mode requires only the few its stimulus
  guarantees: input gaps and output stalls under `stress`.

**The baseline is the waiver list.** [func_coverage_goals.py](src/chacha20poly1305/func_coverage_goals.py)
names each mode's empty bins with the reason, and the holes no mode can close
(`PERMANENT`). A run fails on an empty bin that is not listed (a lost corner),
on a listed bin that is hit (a stale waiver to delete), on a required timing
bin that stays empty, and on a model mismatch. With all three modes, the suite
view also fails on a hole no mode closes. Only the default 256-bit shared build
has lists; other profiles, such as `--soc`, are reported without gating.

**What it does not cover.** Every packet carries a 29-byte AAD (its own random
bytes, key and nonce), so the AAD classes and single-pair packets stay
permanent holes; `TB_PACKET_PARAMS=1` varies the length, but no mode runs it. Outputs are always ready except under `stress`,
whose patterns are unchanged, and no run restarts after a full drain (a timing
bin, so it is reported, not waived). The fixed-vector testbenches are not
simulated here; their lengths are listed in the suite view only.

**Builds differ.** The MAC has body latency + 2 accumulator lanes: `--comb` has
2, the built default 5, and each lane is its own bin. A pipelined run therefore
reaches corners a comb run cannot, and the diff of the two shows them as
redefined bins. A build with another latency gets another lane count: its new
lanes are unwaived holes until a mode reaches them (`closure` covers up to eight).
Packet timing also differs between builds, which is why it is reported, not gated.

## Measuring QoR

### Throughput measurement

```bash
./measure.py --label throughput-check
./measure.py --label final-curve --sizes 16,64,256,1024,1420,1920
```

The first command measures four packets at each of 1420 and 1920 bytes, with
concurrent encrypt/decrypt traffic and internal probes enabled. The second
collects the full payload-size curve. Each command builds only what is needed,
then runs native performance simulation on the matching hardware. Every
packet is checked against the reference model.

Four completions give three packet-completion intervals. Increase packet count
only when those intervals are inconsistent; the parity check allows a 5%
spread. Cold first-packet latency is reported separately from throughput.
Changing payload sizes, packet counts, or seeds only requires simulation.

### What is measured

| Metric | Meaning |
| --- | --- |
| Synthesis fmax | Timing estimate from the real external-port hardware build; routed timing is not measured. |
| Area | Hardware-top LUT, FF, DSP48, and BRAM utilization from Vivado. |
| Sustained B/cycle | Payload bytes divided by mean packet-completion period, excluding cold first-packet latency. |
| Gb/s | Sustained B/cycle × clock MHz × 0.008; local reports include target-clock and fmax rates. |
| Packet period | Mean cycles between packet completions. |
| Cold first output | Cycles from the first packet's input start to its first output. |
| Median total latency | Median cycles from each packet's input start to its final output. |
| Block rates and stalls | Internal handshake, FSM, buffer, and arbitration measurements used to locate bottlenecks. |

### Finding a bottleneck

```bash
./measure.py --label bottleneck-check --sizes 1920 --packets 4 --dirs both --taps all
```

Normal measurement writes the bottleneck analysis to `blocks.md`. To print it
again from a saved record:

```bash
./measure.py --bottleneck-report generated-files/measurements/bottleneck-check/results.json
```

Read `summary.md` for payload throughput and periods, then `blocks.md` for block
processing rates, input starvation, downstream stalls, buffer occupancy, and
shared-resource arbitration. Use the Poly1305 lifecycle breakdown to separate
initialization, body, drain, and finalization costs. Check the ChaCha20-to-Poly1305 key
handoff as well as payload edges when investigating packet-boundary stalls.
Use pipelined simulation for performance conclusions; combinational checks
omit the hardware's pipeline delays.
[Where the time goes](src/poly1305/poly1305_design.md#where-the-time-goes)
reads the current results this way, stage by stage.

### Measurement outputs

Outputs live under `generated-files/measurements/<label>/` and are ignored by Git.

| File | Contents |
| --- | --- |
| `summary.md`, `summary.csv` | Detailed throughput and latency by payload size/direction. |
| `blocks.md`, `blocks.csv` | Block throughput, stalls, and bottleneck analysis. |
| `results.json` | Complete configuration, provenance, timing, area, and validation record. |
| `taps.csv`, `perf_raw.json` | Internal counters and raw simulation results. |
| `pypelinec.log` | Build/simulation progress and diagnostics. |

### Current results

These are the published measurements for the default profile. Timing and area
come from the external-port hardware top; routed timing has not been measured.
Finite-burst completion rates can retain some startup effects.

<!-- MEASURED-RESULTS:BEGIN -->

_Measured sources: wireguard-fpga `7283e9ffd0c5` (with local changes); PypelineC `dd212e9453ea` (frozen source snapshot `1e54c6517f5c`); Vivado 2019.2. Full provenance and raw artifacts are retained in local measurement outputs._

| Target clock | Synthesis fmax | LUT | FF | DSP48 | BRAM tiles |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 80 MHz | 81.32 MHz | 81,489 | 67,232 | 332 | 26.5 |

Native pipelined simulation; directions: encrypt, decrypt; 4 packets per size/direction; seed 8439. Throughput uses packet-completion intervals.

| Payload bytes | Direction | Sustained B/cycle | Packet period (cycles) | Gb/s @80 MHz | Cold first output (cycles) | Median total latency (cycles) |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 16 | encrypt | 0.333 | 48.0 | 0.213 | 134 | 204.5 |
| 16 | decrypt | 0.333 | 48.0 | 0.213 | 139 | 206.0 |
| 64 | encrypt | 1.333 | 48.0 | 0.853 | 31 | 203.5 |
| 64 | decrypt | 1.032 | 62.0 | 0.661 | 140 | 225.5 |
| 256 | encrypt | 5.333 | 48.0 | 3.413 | 31 | 200.0 |
| 256 | decrypt | 5.333 | 48.0 | 3.413 | 146 | 207.0 |
| 1024 | encrypt | 21.333 | 48.0 | 13.653 | 31 | 183.0 |
| 1024 | decrypt | 21.333 | 48.0 | 13.653 | 170 | 214.0 |
| 1420 | encrypt | 28.784 | 49.3 | 18.422 | 31 | 183.5 |
| 1420 | decrypt | 28.400 | 50.0 | 18.176 | 183 | 229.0 |
| 1920 | encrypt | 30.000 | 64.0 | 19.200 | 31 | 198.0 |
| 1920 | decrypt | 29.845 | 64.3 | 19.101 | 198 | 258.0 |

<!-- MEASURED-RESULTS:END -->

<!-- BLOCK-RESULTS:BEGIN -->

Detailed per-block service/stall, shared arbitration and lifecycle measurements
are generated locally as `blocks.md` in the measurement directory.
Raw measurement artifacts are not included in the repository.

<!-- BLOCK-RESULTS:END -->

To refresh this table from a validated default-profile run:

```bash
./measure.py --label final-curve --sizes 16,64,256,1024,1420,1920 --update-readme
```

Publication rejects unvalidated or non-default measurements. Keep full evidence
locally; [Poly1305 component notes](src/poly1305/poly1305_design.md) explain the
architecture and throughput tradeoffs, and
[which stage limits each packet size](src/poly1305/poly1305_design.md#where-the-time-goes).

### Throughput in the SoC

The core alone streams one 128-bit beat per clock: at 80 MHz, 4 Gb/s of
1420-byte packets would need only about 30 MHz. The core takes key, nonce and
AAD with each packet's first beat
([#32](https://github.com/chili-chips/wireguard-fpga/issues/32),
[packet_params.py](src/chacha20poly1305/packet_params.py)), so packets
overlap in it: the DPE's encryptor and decryptor keep up to 8 each in the core
(their `OVERLAP`, `DPE_OVERLAP` in `dpe_pkg`), the next one fed while the last
waits for its tag. The MAC interleaves the Starts and Finishes of up to four
packets of each direction ([#119](https://github.com/chili-chips/wireguard-fpga/issues/119));
both directions share it ([one MAC](src/poly1305/poly1305_design.md#one-mac-for-both-directions)).
The encryptor sends a frame only once its tag is in (a frame buffer), so a
frame that passes it never waits for a tag.

Measured 2026-12-07 and 2026-12-08 (One MAC for both directions) on the real
`dpe_switch` (shared `--soc` core with the
[whole MAC on one pipeline](#time-domain-multiplexing-of-the-poly1305-loop) and
ChaCha20 in [two passes](src/chacha20/chacha20_design.md#two-passes-128-bits),
`4.sim/rtl/dpe_switch` in Verilator): 24 back-to-back frames, no throttling,
output always ready, every output byte-exact. To repeat it: `cd 4.sim/rtl/dpe_switch; make perf
CASE=dec1420` (`enc`, `dec`, `mix` and others, see `4.sim/rtl/dpe_switch/Makefile`; then the
inner IPv4 bytes).

| Case | Clocks/packet, one at a time | Overlapping, one Finish at a time (2026-12-06) | Overlapping, Finishes interleaved (#119) | Encryptor frame buffer, shorter feed | 8-tag queue, shorter decrypt feed | One MAC for both directions | Gb/s @80 MHz | Clock for 4x 1GbE line rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Encrypt, 1420 B | 170 | 101 | 101 | 100.8 | 100.8 | 100.8 | 9.02 | 33 MHz |
| Decrypt, 1420 B | 269 | 101 | 101 | 100.9 | 100.9 | 100.9 | 9.01 | 33 MHz |
| Encrypt and decrypt alternating, 1420 B | 184.5 (average) | 130.3 | 130.3 (184.5 with `PASS_AHEAD=0`) | 99.6 (183.5) | 98.2 (183.5) | 100.6 (186.0) | 9.03 | 33 MHz |
| Encrypt, 100 B | | 28.5 | 18.7 | 18.6 | 18.6 | 18.6 | 3.44 | 47 MHz |
| Decrypt, 100 B | | 28.4 | 18.8 | 18.8 | 18.8 | 18.8 | 3.40 | 47 MHz |
| Encrypt and decrypt alternating, 100 B | | | 18.2 | 16.1 (59.5) | 15.8 (59.5) | 18.6 (60.5) | 3.44 | 47 MHz |
| Encrypt, 20 B (smallest) | 75 | 26 | 11.0 | 10.3 | 10.3 | 10.3 | 1.24 | 61 MHz |
| Decrypt, 20 B (smallest) | 74 | 26 | 12.3 | 12.3 | 10.1 | 10.1 | 1.27 | 60 MHz |
| Encrypt and decrypt alternating, 20 B | | 13.9 | 15.3 (41.0 with `PASS_AHEAD=0`) | 8.4 (41.0) | 7.9 (41.0) | 9.1 (41.5) | 1.41 | 54 MHz |

Measured with the parameter FIFOs as block RAM (2026-12-06, before the LUTRAM
FIFOs, which took 2 clocks off at 1420 B): `OVERLAP` 3 gives the same as 4; 2
gives 103 and 135.5 at 1420 B, 38 and 37.5 at
20 B; 1 is one at a time (one clock more than before #32 for encrypt). With
interleaved Finishes, `OVERLAP` 4 gives 17.7 at 20 B either way, 6 gives 11.9
and 12.3. The 2026-12-02 core, with AUTO_FSM units for initialization and
finalization, took 206, 305, 201.5, 119 and 126 clocks one at a time.

Line rate for 1420-byte packets is 329 kpacket/s for 4 ports; for 64-byte
frames, 5.95 Mpacket/s. So at 80 MHz, either direction alone carries 1420-byte
packets at 2.4x line rate, and 20-byte packets at 7.8 (encrypt) and 7.9
(decrypt) Mpacket/s, 1.3x line rate.

Where the clocks go:

- **1420 B, either direction:** the MAC. Its one pipeline takes an operation
  per clock: the packet's 90 blocks (89 and the lengths) and the 11 of Start
  and Finish, so 101 clocks a packet.
- **100 B:** the MAC too: 8 blocks and 11 operations, 19 clocks.
- **20 B, encrypt:** the MAC, which needs 10 clocks a packet (3 blocks, 4
  for Start, 3 for a short Finish): 10.3. The encryptor takes a frame's
  first beat as it reads the peer table, and its first core beat 2 clocks
  later, so it feeds a 4-beat frame in 5 clocks (it took 11: 4 in `IDLE`
  for the next frame, 2 for the peer table, 5 to feed). Now it keeps its 8
  packets in the core and waits for a tag (an `OVERLAP` of 12 gives the
  same 10.3: the core binds).
- **20 B, decrypt:** the MAC's 10 clocks and the decryptor's feed, 10
  clocks a frame: 10.1. The core queues the received tags of up to 8
  packets (`tag_fifo_depth` in
  [decrypt_dataflow.py](src/chacha20poly1305/decrypt_dataflow.py), as many as
  `DPE_OVERLAP`), so the MAC gets its 4 packets; with 2 tags the queue was
  full, the next packets waited at the core's input and the MAC had 3 (12.3).
  The deeper queue alone gave 11.0: then the feed bound, 11 clocks a frame
  (6 frame beats, the tail core beat, a clock after the frame, `IDLE`, 2 for
  the peer table). It now goes back to `IDLE` with the frame's last beat. Emit
  takes 7 clocks a frame, so its idle clock does not bind.
- **Mixed:** a frame that passes a block (bypass) leaves between two frames
  of the block's emit, ahead of packets still in its core (`PASS_AHEAD`,
  `dpe_switch`, on by default); frames of one flow (an IPv4 5-tuple) keep
  their order, and a peer's packets take their counters in the order they
  are encrypted. The encryptor puts the core's ciphertext and tag into a
  frame buffer (two packets of the most ciphertext, 256 beats) and starts a
  frame only once its tag is in, so a decrypted frame that passes it waits
  at most for one frame going out, never for a tag still in the MAC (it
  waited up to 30 clocks for one before). With a MAC per direction, 1420 B
  alternating took 98.2 clocks a frame (130.3 before), 100 B 15.8 (18.2),
  20 B 7.9 (15.3): each direction at its own rate. With one MAC for both
  (2026-12-08), the MAC binds again, as for one direction: a frame of either
  direction takes its blocks and 11 operations (7 for a short one) of the
  one pipeline, 100.6, 18.6 and 9.1 clocks a frame. Both directions take
  about as long, so mixed frames leave in the order they came; `make perf CASE=bye20` (plain frames passing encrypt
  packets) checks that the encryptor still lets frames pass. With
  `PASS_AHEAD=0` a bypass frame waits until the packets in the core are
  out, so frames leave in the order they came: 183.5 and 41 (186.0 and 41.5
  with one MAC), as one at a time; the encryptor then has no frame buffer and starts a frame with its
  first ciphertext beat.
- **Counters:** the encryptor writes `send_cnt + 1` back when a packet starts,
  so the CSR's `send_cnt` counts packets started, and a frame dropped later
  for a bad IPv4 length has used a counter.

What would change it, biggest first:

1. **Done: small decrypt packets** (a queue of 8 received tags in the core,
   the decryptor's feed a clock shorter): 20 B at the MAC's 10 clocks a
   packet: 10.1 (encrypt 10.3).
2. **A shorter fixed tag latency** (about 72 clocks): one at a time, it set the
   small-packet rate; with overlap it only sets the latency. The MAC's share
   is 29. What binds the rest (measured 2026-12-05):
   - Decrypt, and encrypt above a few blocks: the MAC's key. The key block
     leaves ChaCha20 23 clocks after the first beat, and `r^7` is usable 26
     clocks after it ([Start](src/poly1305/poly1305_design.md#start-and-finish-on-the-body-pipeline)).
     The ciphertext waits in the authentication FIFO.
   - Encrypt, 20 B: the ciphertext. Its block enters ChaCha20 4 clocks after
     the key block (the beats are packed first), and reaches the MAC 9 clocks
     after the key.
   - So computing the keystream ahead of the data gains at most 3 clocks
     (encrypt, 20 B), one packet at a time. Shortening the key's path
     (Start, the key block) is the lever.
3. **Done: mixed traffic** (the encryptor sends a frame only when it is
   whole) **and the encryptor's per-frame steps** (Finishes that overlap,
   #119; the peer table read with the first beat, no clock between two
   frames). At 20 B the core binds now, in both directions.
4. **The clock** is not the lever: either direction meets line rate at
   33 MHz for 1420-byte packets.

## Building VHDL and Verilog

Build the default hardware and inspect its output location:

```bash
./build.py
./build.py --show-config
```

PypelineC writes the generated VHDL and its `vhdl_files.txt` source list under
the reported output directory, with `diagram.html`, a page to browse the
design's hierarchy in (the [data flow](#data-flow) diagrams come from it; a
copy is kept at [`0.doc/diagram.html`](0.doc/diagram.html)). The
default top is `chacha20poly1305_encrypt_decrypt_shared`.

For final Verilog export, first run the fixed-vector generated-HDL check:

```bash
./build.py --sim --syn_tb
./build.py --verilog
```

Run the export only after the check succeeds. The Verilog conversion uses
GHDL and Yosys and retains the hardware top name. `build.py` runs it a second
time with Yosys `memory -nomap`: pypelinec's own conversion maps every FIFO to
flops, which more than doubles the core's LUTs and multiplies its flops by six
in Vivado.

The standalone cores (`--enc`, `--dec`) start every module name of their
Verilog with `enc_` or `dec_`, except the top (`chacha20poly1305_encrypt`,
`chacha20poly1305_decrypt`). Both netlists then go into one design: without
the prefix, the two define the same helper modules, and a simulator or
synthesis tool keeps one of each name or stops.

### One MAC or two

The SoC core (`soc/chacha20poly1305_encrypt_decrypt_shared.v.gz`, and its
`.stream` variant) has one Poly1305 MAC that both directions share
([why](src/poly1305/poly1305_design.md#one-mac-for-both-directions)). It is a
build choice: no parameter selects it, and the two builds have the same ports.

| | One MAC (default) | A MAC per direction |
|---|---|---|
| Build | `./build.py --shared --soc --verilog` | `./build.py --share-chacha20 --soc --verilog` |
| DSP48E1 (routed SoC) | 101 | 165 |
| Mixed traffic, clocks a packet (20 / 100 / 1420 B) | 9.1 / 18.6 / 100.6 | 7.9 / 15.8 / 98.2 |

A direction alone runs the same with either. With one MAC, 100 B mixed
traffic uses 97% of the 4x 1GbE budget (about 19.2 clocks): build two MACs
when both directions must carry small packets at line rate and the 64 DSPs
are free (a bigger FPGA, or a design that needs fewer DSPs elsewhere).

To switch: rebuild both SoC netlists (add `--decrypt-stream` for the
`.stream` one), replace the two files in `soc/`, then run the `dpe_switch`
bench and `run-lint.sh` (its tags phase checks the other build arguments).

## Comparison with the earlier PipelineC design

The [earlier PipelineC sources](../pipelinec_build/src/) implement the same
AEAD operation. See the Poly1305 notes for the
[legacy architecture](src/poly1305/poly1305_design.md#legacy-architecture) and
[arithmetic and framing corrections](src/poly1305/poly1305_design.md#corrections-from-the-earlier-pipelinec-implementation).

Pypeline uses function calls to instantiate hardware and interfaces to connect
forward data and reverse handshakes. Per-instance C macros become ordinary
function definitions; external hardware ports are kept separate from testbenches.

## Issues filed upstream

Issues filed upstream from this design, open and closed.

| Tool | Issue | What | Workaround | State |
| --- | --- | --- | --- | --- |
| PipelineC | [PipelineC#396](https://github.com/JulianKemmerer/PipelineC/issues/396) ([#37](https://github.com/chili-chips/wireguard-fpga/issues/37)) | Feature: auto-pipeliner aware of DSP48 boundaries. The Poly1305 coefficient product `(c0·r + c1) mod p` infers 36 DSP48E1 but runs them combinationally. | None needed; 80 MHz is met by more stages. | open |
| PipelineC | [PipelineC#397](https://github.com/JulianKemmerer/PipelineC/issues/397) ([#38](https://github.com/chili-chips/wireguard-fpga/issues/38)) | Feature: faster sweep. The default build takes 1 h 55 min on Vivado 2026.1, 54 min of it in 7 whole-design syntheses of all three MAINs. | Reuse the latency memory and `--syn-cache`, or pass a kept `latency_profile.json` as `--latency-hints`. | open |
| PipelineC | [PipelineC#400](https://github.com/JulianKemmerer/PipelineC/issues/400) ([#59](https://github.com/chili-chips/wireguard-fpga/issues/59)) | Feature: unique module names per top. The standalone encrypt and decrypt netlists share 419 module names, so Verilator needs `-Wno-MODDUP` and keeps one body of each. | `build.py --enc` and `--dec` pass `--module_prefix enc_` and `dec_`. | fixed in 4e7a7ced (`--module_prefix`), closed; the standalone `soc/` cores rebuilt with it 2026-11-23 for the block benches, which no longer need `-Wno-MODDUP` (65.6 MHz then; the 2026-12-04 ones meet 80 MHz in synthesis, [#59](https://github.com/chili-chips/wireguard-fpga/issues/59)). The SoC uses the shared core, `soc/chacha20poly1305_encrypt_decrypt_shared.v.gz` (2026-11-24). |
| PipelineC | [PipelineC#394](https://github.com/JulianKemmerer/PipelineC/issues/394) | Bug: an empty VHDL record from an untyped namedtuple, which Vivado 2026.1 and GHDL reject; it stopped two 256-bit builds ([appendix](#appendix-vivado-20261-profile-comparison)). | None needed. | fixed in 99e5e018 |
| PipelineC | [PipelineC#395](https://github.com/JulianKemmerer/PipelineC/issues/395) ([#36](https://github.com/chili-chips/wireguard-fpga/issues/36)) | Bug: an enum field's NULL calls `<enum>_to_slv` before its body is elaborated (GHDL `-Welaboration`, generated `c_structs_pkg`). | None needed. | fixed |
| PipelineC | [PipelineC#398](https://github.com/JulianKemmerer/PipelineC/issues/398) ([#42](https://github.com/chili-chips/wireguard-fpga/issues/42)) | Feature: prove the generated HDL equal to the Python source by formal equivalence (LEQ): an unpipelined reference HDL from the same source, a latency-shifted miter, Yosys or SymbiYosys. | Simulation only; our RTL LEQ, `3.build/hw_build.openXC7/run-leq.sh`, is the example. | open |
| PipelineC | [PipelineC#417](https://github.com/JulianKemmerer/PipelineC/issues/417) ([#107](https://github.com/chili-chips/wireguard-fpga/issues/107)) | Bug: fails on Python 3.14 (Ubuntu 26.04's default). A `Reg[...]` annotation with a factory-local type (`make_dwidth_widen`'s `narrow_axis_if_t`) is no longer resolved: annotations are evaluated lazily since 3.14. | None needed: fixed in 52ece57c; [`pipelinec.ref`](pipelinec.ref) (8a7be595) is newer. | fixed in 52ece57c; the Python 3.12 workaround removed |
| PipelineC | [PipelineC#418](https://github.com/JulianKemmerer/PipelineC/issues/418) ([#110](https://github.com/chili-chips/wireguard-fpga/issues/110)) | Feature: an option to start registers at random values in native simulation. They start at their initial values and the reset comes in cycle 0, so a missing reset (#109) passes. | The `reset` phase of `run-lint.sh` on the netlists; random start values in `4.sim/rtl`. | open |
| PipelineC | [PipelineC#419](https://github.com/JulianKemmerer/PipelineC/issues/419) ([#111](https://github.com/chili-chips/wireguard-fpga/issues/111)) | Bug: native simulation stops with "bound to no wire" for a clock with a reset imported by name. | Import the module, not the name. | open |

## Appendix: Vivado 2026.1 profile comparison

The default 256-bit profile next to the 128-bit SoC profile (`--soc`), both
built and measured with Vivado 2026.1 for `xc7a200tffg1156-2` at an 80 MHz
goal. Sizing for the SoC is tracked in
[#40](https://github.com/chili-chips/wireguard-fpga/issues/40).

| | 256-bit (default) | 128-bit (`--soc`) |
| --- | ---: | ---: |
| **Throughput per direction, both directions running** | | |
| 1920-byte packets | 19.20 / 19.10 Gb/s | 9.91 / 9.91 Gb/s |
| 1420-byte packets | 18.42 / 18.18 Gb/s | 9.67 / 9.67 Gb/s |
| 64-byte packets | 0.85 / 0.66 Gb/s | 0.82 / 0.81 Gb/s |
| Packet period at 64 bytes, encrypt / decrypt | 48 / 62 clocks | 50 / 50.3 clocks |
| **Resources** | | |
| LUT | 82,944 (61.6%) | 63,574 (47.2%) |
| FF | 67,171 (25.0%) | 55,982 (20.8%) |
| DSP48E1 | 332 (44.9%) | 230 (31.1%) |
| BRAM tiles | 26.5 (7.3%) | 18.5 (5.1%) |
| **Fmax (synthesis, whole design)** | | |
| Encrypt / decrypt | 81.57 MHz | 81.81 MHz |
| ChaCha20 (shared) | 95.69 MHz | 95.69 MHz |
| **Pipeline** | | |
| ChaCha20 block | 19 stages | 19 stages |
| Poly1305 feedback body | 3 stages, 5 lanes | 4 stages, 6 lanes |
| Poly1305 coefficient | 8 stages | none (one block per clock) |
| Poly1305 init / finalization response | 43 / 46 clocks | 47 / 36 clocks |
| **Wall clock** | | |
| Hardware build | 1 h 55 min, 7 sweep passes | 1 h 17 min, 3 sweep passes |
| of which whole-design synthesis | 54 min (7 runs) | 25 min (4 runs) |
| Throughput measurement (native sim) | 31.6 min | 31.6 min |

Throughput is `encrypt / decrypt` at 80 MHz, from 4 back-to-back packets per
size. The 256-bit build reused per-block results from two earlier attempts
that stopped on PipelineC#394; the 128-bit build started from an empty store.

**Critical paths** (Vivado post-synthesis, 12.5 ns budget):

| Path | 256-bit | 128-bit |
| --- | --- | --- |
| Whole design, worst | 12.29 ns, slack +0.24 ns: Poly1305 init AUTO_FSM (decrypt); 27 levels (22 CARRY4, 1 DSP48) | 12.18 ns, slack +0.28 ns: Poly1305 feedback body; 71 levels (64 CARRY4) |
| Poly1305 feedback body, `A·r^L + c mod p` | 12.18 ns at 3 stages; 71 levels (64 CARRY4); 64 DSP48 | 12.18 ns at 4 stages; same path |
| Poly1305 coefficient, `(c0·r + c1) mod p` | 11.37 ns at 8 stages; 24 levels (19 CARRY4, 2 DSP48); 36 DSP48 | none |

The feedback body's delay is the `uint260_mod_prime` reduction's carry chains,
not its DSP48s. The coefficient product's DSP48s run without their internal
registers ([#37](https://github.com/chili-chips/wireguard-fpga/issues/37)).
Its delay fell with depth: 37.4 ns combinational, 16.7 ns at 4 stages,
11.4 ns at 8.

Sources: wireguard-fpga `27e74cd` (256-bit) and `7643c59` (128-bit), same
design files; PipelineC `5b816e9d` with the PipelineC#394 workaround. The
256-bit profile's pipeline depths are kept in [latency_hints/](latency_hints/).

## Appendix: baseline results

The recorded starting point used a 128-bit datapath, legacy Poly1305 with a
six-cycle body loop, and shared ChaCha20 at 80 MHz. Native pipelined simulation
ran concurrent encrypt/decrypt traffic, four packets per size/direction, with
seed 8439. All 48 reference checks passed.

| Payload bytes | Encrypt Gb/s @80 MHz | Decrypt Gb/s @80 MHz |
| ---: | ---: | ---: |
| 16 | 0.330 | 0.258 |
| 64 | 0.836 | 0.710 |
| 256 | 1.354 | 1.267 |
| 1024 | 1.567 | 1.167 |
| 1420 | 1.607 | 1.060 |
| 1920 | 1.620 | 1.181 |

Synthesis met the 80 MHz goal and reported 31,192 LUT, 16,049 FF, 420 DSP,
and 11 BRAM tiles. This area came from a synthesized performance testbench,
whose constant inputs can remove hardware, and is not directly comparable
with the current external-port hardware-top area.

Recorded sources: wireguard-fpga `db70c9753c44` with local changes,
PypelineC `32356330ec7c`, Vivado 2019.2. These are retained historical results,
not a new measurement of the baseline.

--------------------
#### End of Document
