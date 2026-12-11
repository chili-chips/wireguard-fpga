# ChaCha20 design

The default design shares one 512-bit ChaCha20 block pipeline between encrypt
and decrypt. Each direction keeps its own packet counters, input/output FSMs,
and width converters. Both directions use the same arithmetic: XOR with the
keystream encrypts plaintext or decrypts ciphertext.

The build README's [encrypt](../../README.md#encrypt) and
[decrypt](../../README.md#decrypt) charts show where ChaCha20 sits in each
direction: the `chacha_func` block supplies the payload stream and the
per-packet key for the [Poly1305 MAC](../poly1305/poly1305_design.md). The
README also covers [configuration](../../README.md#design-parameters) and
[current measurements](../../README.md#current-results).

The diagrams below are the build's [`diagram.html`](../../0.doc/diagram.html) views of the code, one per
function, read as the README's [data flow](../../README.md#data-flow) section
describes: each wire is named by the variable that carries it, ready signals
are not drawn, and a dashed edge passes through a `Feedback` variable. A
rectangle labelled with operators (`mux & ~ | …`) is the function's own logic,
with its register count; a circle is logic without registers. The sections run
from the arithmetic outwards: the block function, the pipeline around it, the
packet FSM that feeds it, and the sharing between the two directions.

## Block function

`chacha20_loop_body` in [chacha20.py](chacha20.py) turns one 64-byte block of
input into one 64-byte block of output. This is the one-pass form, with all 20
rounds unrolled, that the 256-bit profile uses. The 128-bit profile does the
same arithmetic in [two passes](#two-passes-128-bits):

```mermaid
flowchart LR
    n3["chacha20_block"]
    n4["chacha20_init"]
    n5(("^ mux<br>128 ops"))
    subgraph inputs[" "]
        n0["inputs<br>input  chacha20_loop_body_in_t (961b)"]
    end
    style inputs fill:none,stroke:none
    subgraph outputs[" "]
        n1["frag<br>output  axis512_bus_t (576b)"]
        n2["eod<br>output  uint1_t[1] (1b)"]
    end
    style outputs fill:none,stroke:none
    n0 -->|"inputs.axis_in.frag: data[0..63],<br>keep[0..63]"| n5
    n0 -->|"inputs: key, nonce, counter"| n4
    n0 -->|"inputs.axis_in"| n2
    n0 -->|"inputs.axis_in"| n1
    n3 -->|"keystream[0..63]"| n5
    n4 -->|"chacha20_init → chacha20_block.state"| n3
    n5 -->|"axis_out.frag.data[0..63]"| n1
    n5 ~~~ n1
```

Each block carries its own `key`, `nonce` and `counter`
(`chacha20_loop_body_in_t`), so blocks are independent of each other.
`chacha20_init` builds the
[RFC 8439 state](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.3) from
them: the four constant words, then key, counter and nonce. `chacha20_block`
chains ten `chacha20_block_step` calls, each a column round and a diagonal
round of quarter rounds, then adds the original state. The result is
serialized little-endian into `keystream`.

The circle is the XOR: for each of the 64 byte lanes, a kept byte
(`keep[i]`) becomes input XOR keystream, and an unused lane is forced to zero
so a partial final block never exposes raw keystream. The byte enables and the
end-of-data flag (`eod`) pass straight from `inputs.axis_in` to the output.

## Block pipeline

`make_block_pipeline` in [chacha20.py](chacha20.py) builds the block pipeline
with the number of passes of the profile, `CHACHA20_PASSES`
([parameters](../../README.md#design-parameters)):

| | One pass | Two passes |
| --- | --- | --- |
| Profile | 256 bits | 128 bits, `--soc` among them |
| Rounds built | 20 | 10 |
| Blocks per clock | 1 | 1/2 |
| Needed for the data, both directions at full rate | 1 | 1/2 |
| Stages | PipelineC's choice (AUTO_PIPELINE) | 10, a register after each round |
| Accepted block to result | 23 clocks (19 stages) | 23 clocks |
| Blocks in flight | at most 24 | at most 17 |

Both have the same valid/ready ports and keep the order of the blocks.

### One pass (256 bits)

`make_stream_auto_pipeline(chacha_shared_pipeline)` in
[chacha20_pipeline_shared.py](chacha20_pipeline_shared.py) wraps that function
(plus a direction bit, described [below](#sharing-between-encrypt-and-decrypt))
in a valid/ready stream. This is its `pipeline_func` view:

```mermaid
flowchart LR
    n2["auto_pipelined_func<br>auto_pipelined"]
    n3["fifo_func<br>fifo<br>vhdl"]
    n4["& mux #lt; ~ …<br>14 ops  2 regs"]
    subgraph inputs[" "]
        n0["stream_in_if<br>input  chacha_shared_pipeline_in_stream…"]
    end
    style inputs fill:none,stroke:none
    subgraph outputs[" "]
        n1["stream_out_if<br>output  chacha_shared_pipeline_out_stre…"]
    end
    style outputs fill:none,stroke:none
    n0 -->|"stream_in_if.stream.valid"| n4
    n0 -->|"stream_in_if.stream.data"| n2
    n2 -->|"no_handshake_out: data, valid"| n3
    n3 -->|"f: data_out, data_out_valid"| n1
    n3 -->|"f.data_out_valid"| n4
    n4 -->|"no_handshake_in.valid"| n2
    n4 ~~~ n1
```

`auto_pipelined_func` is the block function as an AUTO_PIPELINE with
registered input and output: it advances every clock and has no ready signal
(`no_handshake_in`/`no_handshake_out`). PypelineC chooses its depth `L` for the
target clock. The logic block counts the words in flight against a credit
limit of `L+5` and launches an input word (`no_handshake_in.valid`) only while
a credit is free; `fifo_func` holds the results until the consumer is ready.
That is enough to accept one 64-byte block per clock while the consumer keeps
up, and several packets, from both directions, can be in flight at once.

### Two passes (128 bits)

`make_two_pass_pipeline` builds half of the rounds and sends each block through
them twice ([#112](https://github.com/chili-chips/wireguard-fpga/issues/112)):

```mermaid
flowchart LR
    in["block<br>data, keep, key, nonce, counter"] --> init["initial state<br>register"]
    in --> ram["delay line<br>RAM, 32 x 962 bits"]
    init --> mux(("mux"))
    mux --> rounds["10 rounds<br>a register after each"]
    rounds -->|"first pass: again"| mux
    rounds -->|"second pass: result"| add["+ initial state<br>XOR data, keep"]
    ram --> add
    add --> fifo["result FIFO<br>16 words"]
    fifo --> out["result"]
```

- **The time tells the place.** The stages never stall. A block accepted in
  clock `t` starts its first pass in `t+1`, its second in `t+11`, and its result
  goes to the FIFO in `t+21`. So the results keep the order of the blocks, and
  no tag, address or scheduler is needed.
- **A second pass goes first.** `ready` is a register. It is low in the one
  clock before a second pass starts, so a new block never meets one. Nothing can
  block a second pass, so there is no deadlock. Under full load the pipeline takes
  10 blocks in 10 clocks, then none for 10. The longest wait is 10 clocks for one
  direction alone, 11 when both send.
- **The block waits in a delay line.** The last step needs the initial state
  again, and the data to XOR. They wait in a distributed RAM, written every clock
  and read 21 words behind. It takes 642 LUTs; a shift register takes 962.
- **The mux is cheap.** It takes 188 LUTs for 512 bits: the first round's adders
  and XORs absorb the rest, and four words of an initial state are constants.
- **The capacity is the limit of the core alone.** Both directions at full rate
  take every slot for the data, and the key blocks come on top. With 1420-byte
  packets back to back, the core alone does 8.8 Gb/s encrypt and 7.9 Gb/s
  decrypt at once (104 and 115 clocks per packet, `measure.py --shared --soc`,
  2026-12-04). 4x 1GbE needs 4 Gb/s each way, and the
  [DPE](../../README.md#throughput-in-the-soc) gives the core less.
- **Credits.** At most 17 blocks are in flight, so all results fit into the
  FIFO (16 words and its output register) when the receivers stall.
- **Reset.** The valid bits, the counters and the FIFO reset. The states and the
  delay line hold only data and do not.

The stages are written out, not left to AUTO_PIPELINE. One round per stage fits
the 12.5 ns clock, so there is no depth to search for, and the data registers go
without a reset.

`chacha20_pipeline_shared` alone, placed and routed at 80 MHz (`xc7a200t-2`,
Vivado 2026.2, 2026-12-04):

| | LUT | FF | RAMB36 + RAMB18 | Slack |
| --- | ---: | ---: | ---: | ---: |
| One pass, 19 stages | 19,325 | 13,359 | 8 + 1 | 0.46 ns |
| Two passes | 10,877 | 5,634 | 8 + 1 | 1.98 ns |

### Adds in DSP48E1s

A quarter round is four 32-bit adds in a row, each followed by an XOR and a
rotation; a stage computes all four in one clock. A DSP48E1 add can keep a
register only at the start or the end of that path, and one between two
other adds is too slow: a ring of 10 rounds with every add in a DSP misses
80 MHz by 2.6 ns. So the last add of each quarter round, `c + d`, goes into a
DSP and ends in its P register (`dsp_add_p`), the register between two
rounds. The latency stays as it was. `b`'s last XOR and rotation
(`b ^= c; b <<<= 7`) need the new `c`, so they move behind the register.

A stage hands on its round "open": `c` before its last add, `b` before its last
XOR. `round_stage` closes it behind the register and computes the next round.
The first stage takes the full state from the mux, and the last closes its round
in the fabric for the mux and the final add: 9 of the 10 register stages hold
4 DSPs each, 36 in all. The other three adds of each quarter round, and all
XORs, stay in LUTs.

The next round's first add, `a + b`, could take `a` from a DSP input register
too (72 DSPs, about 1,100 flops less), but then a stage starts and ends in a
DSP: the routed SoC kept only +0.049 ns at 80 MHz, so we left it out.

Vivado puts an add into a DSP only when told so, and Pypeline has no
attribute for it: `1.hw/constraints/top.synth.xdc` sets `USE_DSP` on the add
inside each `dsp_add_p` call, in the SoC's synthesis only. PipelineC's own
synthesis check has no such file, so it times the adds in the fabric.

The shared core alone, placed and routed at 80 MHz (`xc7a200t-2`, Vivado 2026.2,
2026-12-05), with the `USE_DSP` line:

| `chacha20_pipeline_shared` | LUT | FF | CARRY4 | DSP48 |
| --- | ---: | ---: | ---: | ---: |
| All adds in the fabric | 9,984 | 5,579 | 176 adds | 0 |
| 36 adds in DSPs | 8,178 | 4,422 | 140 adds | 36 |

The core's worst slack: 1.52 ns before, 1.63 ns after.

## Packet streams and the Poly1305 key

`chacha20_fsm` in [chacha20.py](chacha20.py) adapts one direction's packet
stream to the block pipeline:

```mermaid
flowchart LR
    n5["aead_to_axis512<br>dwidth_widen"]
    n6["axis512_to_aead<br>dwidth_narrow"]
    n7["mux == & + …<br>34 ops  3 regs"]
    subgraph inputs[" "]
        n0["axis_in_if<br>input  aead_axis_if_t.fwd_t (290b)"]
        n1["from_pipeline_if<br>input  axis512_if_t.fwd_t (578b)"]
        n8["params_if<br>input  chacha20_params_if_t.fwd_t"]
    end
    style inputs fill:none,stroke:none
    subgraph outputs[" "]
        n2["key_if<br>output  poly1305_key_stream_if_t.fwd_t …"]
        n3["axis_out_if<br>output  aead_axis_if_t.fwd_t (290b)"]
        n4["to_pipeline_if<br>output  chacha20_loop_body_stream_if_t.…"]
    end
    style outputs fill:none,stroke:none
    n0 -->|"axis_in_if: stream, stream.valid"| n7
    n8 -->|"params_if.stream: data.key,<br>data.nonce, valid"| n7
    n1 -->|"from_pipeline_if: stream,<br>stream.data.eod[0],<br>stream.data.frag.data[0..31],<br>stream.valid"| n7
    n5 -->|"block_in_stream: data, valid<br>o.to_pipeline_if.stream.data.axis_in.eod[0]"| n7
    n6 -->|"block_to_out.narrow_out_if"| n3
    n7 -->|"o.to_pipeline_if.stream: data.axis_in,<br>data.counter, valid"| n4
    n7 -.->|"aead_to_axis512.narrow_in_if"| n5
    n7 -->|"axis512_to_aead.wide_in_if"| n6
    n7 -->|"o.key_if"| n2
    n6 ~~~ n2
```

The logic block holds two independent FSMs, `input_side_state` and
`output_side_state`, and the `block_count` register. Key and nonce come per
packet on `params_if` (#32), taken when the packet's last block is in the
pipeline. The `params_if` node was added by hand; the view predates #32.

- **Input side** (`axis_in_if` → `to_pipeline_if`). When a packet arrives, the
  input FSM first submits an all-zero block with counter zero: the
  [Poly1305 key generation](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.6)
  block. It then gates the packet into `aead_to_axis512`, which packs bus beats
  into 64-byte blocks (two beats on the default 256-bit bus, four on the
  128-bit bus). Payload blocks leave on `to_pipeline_if` with counters starting
  at one; the block flagged `eod` resets the counter for the next packet. The
  dashed edge is the converter's ready signal returning through the `Feedback`
  variable `block_in_ready`.
- **Output side** (`from_pipeline_if` → `key_if`, `axis_out_if`). The first
  result of each packet is the key block: its first 32 bytes
  (`frag.data[0..31]`) leave on `key_if` as the packet's one-time Poly1305 key.
  The FSM releases the packet's payload blocks to `axis512_to_aead` only after
  Poly1305 accepts that key, then returns to the key state after the `eod`
  block. `axis512_to_aead` unpacks each block to bus beats; a partial final
  block keeps its byte enables and packet boundary.

Poly1305's own [key precomputation](../poly1305/poly1305_design.md#initialization-stage)
is a separate, later step.

## Sharing between encrypt and decrypt

By default both directions use one block pipeline, in the `chacha20_pipeline_shared`
MAIN of [chacha20_pipeline_shared.py](chacha20_pipeline_shared.py). In the
README's [top level](../../README.md#top-level) it exchanges requests and
results with `encrypt_dataflow` and `decrypt_dataflow` over global wires:

```mermaid
flowchart LR
    n4["pipeline_func<br>stream_auto_pipeline"]
    n5["mux & ~ |<br>25 ops  3 regs"]
    n6(("mux<br>6 ops"))
    subgraph inputs[" "]
        n0["decrypt_pipeline_in_if<br>wire read  chacha20_loop_body_stream_in…"]
        n1["encrypt_pipeline_in_if<br>wire read  chacha20_loop_body_stream_in…"]
    end
    style inputs fill:none,stroke:none
    subgraph outputs[" "]
        n2["decrypt_pipeline_out_if<br>wire write  axis512_if_t.wire_t (579b)"]
        n3["encrypt_pipeline_out_if<br>wire write  axis512_if_t.wire_t (579b)"]
    end
    style outputs fill:none,stroke:none
    n0 -->|"decrypt_pipeline_in_if.stream: data,<br>valid"| n5
    n1 -->|"encrypt_pipeline_in_if.stream: data,<br>valid"| n5
    n4 -.->|"pipeline_out: data.data,<br>data.is_encrypt, valid"| n6
    n5 -->|"pipeline_in_s: data.data,<br>data.is_encrypt, valid"| n4
    n6 -->|"encrypt_pipeline_out_if.stream"| n3
    n6 -->|"decrypt_pipeline_out_if.stream"| n2
    n6 ~~~ n2
```

- **Arbiter** (the logic block). Its three registers are `priority_encrypt`,
  `grant_stalled` and `stalled_is_encrypt`. It picks one direction's request
  per block, key blocks included, and tags it with `is_encrypt` on
  `pipeline_in_s`. With both directions requesting, decrypt has initial
  priority and priority changes after each accepted request; a lone requester
  can use every slot. A grant stalled by the pipeline holds its direction until
  accepted, so the pipeline input stays stable. No direction is locked for a
  whole packet.
- **Pipeline** (`pipeline_func`). The [block pipeline](#block-pipeline) above,
  with `is_encrypt` carried alongside each block through the arithmetic and the
  FIFO.
- **Result demux** (the circle). `pipeline_out.data.is_encrypt` routes each
  result to its direction's output wire and takes the pipeline's ready from
  that direction. Results stay in launch order: a stalled receiver blocks later
  results of either direction, eventually using up the credits and stopping new
  requests. The edge is dashed because `pipeline_out` is a `Feedback` variable:
  the demux is written before the `pipeline_func` call that drives it.

Each direction's `chacha_func`, here `chacha20_encrypt_shared_adapter`, puts
the same `chacha20_fsm` on those wires:

```mermaid
flowchart LR
    n5["chacha20_fsm"]
    subgraph inputs[" "]
        n0["encrypt_pipeline_out_if<br>wire read  axis512_if_t.wire_t (579b)"]
        n2["axis_in_if<br>input  aead_axis_if_t.fwd_t (290b)"]
        n6["params_if<br>input  chacha20_params_if_t.fwd_t"]
    end
    style inputs fill:none,stroke:none
    subgraph outputs[" "]
        n1["encrypt_pipeline_in_if<br>wire write  chacha20_loop_body_stream_i…"]
        n3["key_if<br>output  poly1305_key_stream_if_t.fwd_t …"]
        n4["axis_out_if<br>output  aead_axis_if_t.fwd_t (290b)"]
    end
    style outputs fill:none,stroke:none
    n0 -->|"encrypt_pipeline_out_if.stream"| n5
    n2 -->|"axis_in_if"| n5
    n6 -->|"params_if"| n5
    n5 -->|"fsm_out.to_pipeline_if.stream"| n1
    n5 -->|"fsm_out.key_if"| n3
    n5 -->|"fsm_out.axis_out_if"| n4
    n5 ~~~ n1
```

The FSM's `to_pipeline_if` becomes the request wire `encrypt_pipeline_in_if`,
and the result wire `encrypt_pipeline_out_if` becomes its `from_pipeline_if`;
the two ready signals travel back on the same wires.
`chacha20_decrypt_shared_adapter` is the same with the `decrypt_` wires. Its
`key_if` and `axis_out_if` are the `chacha.key_if` and `chacha.axis_out_if`
wires of the README's encrypt and decrypt charts.

When sharing is disabled, `chacha20_if_func` connects the same FSM to a
private `pipeline_func` at each call site instead. The dataflow interface is
the same either way; the sharing options are in the README's
[parameter table](../../README.md#design-parameters).

Sharing gives both directions the combined capacity of one block per clock, or
one per two clocks with [two passes](#two-passes-128-bits).
Key blocks, partial blocks, and downstream stalls consume some of that capacity,
so it is not an end-to-end payload throughput guarantee. See the README's
[bottleneck analysis](../../README.md#finding-a-bottleneck) for measurements.

## Source map

| Source | Responsibility |
| --- | --- |
| [chacha20.py](chacha20.py) | [Block function](#block-function), [block pipeline](#block-pipeline) with one or two passes, [packet FSM](#packet-streams-and-the-poly1305-key), width conversion, and private pipeline wiring. |
| [chacha20_pipeline_shared.py](chacha20_pipeline_shared.py) | [Shared pipeline](#sharing-between-encrypt-and-decrypt), arbitration, direction routing, and wire adapters. |
| [block_pipeline_tb.py](block_pipeline_tb.py) | Native testbench of the shared block pipeline. |
| [encrypt_dataflow.py](../chacha20poly1305/encrypt_dataflow.py), [decrypt_dataflow.py](../chacha20poly1305/decrypt_dataflow.py) | Select private or shared definitions for each dataflow. |
| [aead_types.py](../aead_types.py) | Stream types and downstream FIFO sizing from the selected pipeline's latency and credits. |

## Verification

ChaCha20 is checked by the full AEAD testbenches against independent reference
results; use the README's [simulation workflow](../../README.md#simulation).
[Functional coverage](../../README.md#functional-coverage) records whether each
packet's last block is partial or whole (`cover.chacha.last_*`).

[block_pipeline_tb.py](block_pipeline_tb.py) checks the shared block pipeline
alone, with one or two passes. Every block has its own key, nonce, counter, data
and length; the first ones are the vectors of RFC 8439. It covers both directions
at once, full rate, gaps, stalls of one direction and resets with blocks in both
passes. It also checks the order, the rate and the latency (3 to 5 minutes):

```bash
pypelinec src/chacha20/block_pipeline_tb.py --sim --comb --run all \
  --out_dir generated-files/block-pipeline-tb -D DATA_BITWIDTH=128 -D TARGET_MHZ=80
```
