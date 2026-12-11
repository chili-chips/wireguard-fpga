# Poly1305 design

The current default accepts up to two 16-byte authentication blocks per clock on a
256-bit stream. Each direction has its own pipelined MAC, with interleaved
accumulators, two packet contexts, and private AUTO_FSM initialization/finalization.
The initialization/finalization [AUTO implementations](#auto_fsm-versus-auto_mcp)
use experimental PypelineC features and serve mainly as placeholders for future
hand-designed units. A nearer-term option is to size the AUTO_FSM latency
caps for smaller packets. The current throughput targets use 1420- and
1920-byte payloads.
The SoC's 128-bit MAC has no such units: its
[one body pipeline](#128-bit-controller-and-feedback) does that work too.
The `inferred_body` arithmetic selection uses an inferred feedback multiplier
and Karatsuba elsewhere.

See the build README for [configuration](../../README.md#design-parameters),
[full-design data flow](../../README.md#data-flow), and
[current measurements](../../README.md#current-results). This document explains
the Poly1305 architecture and its throughput tradeoffs:

- [Breaking the serial chain](#breaking-the-serial-chain): the math that lets
  two blocks enter every clock, when the textbook loop takes one block at a
  time and waits for each result.
- [Current design](#current-design): how the hardware in
  [poly1305_mac_paired.py](poly1305_mac_paired.py) implements it.
- [Where the time goes](#where-the-time-goes): the measured per-packet cost of
  each stage, and which one limits throughput at each packet size.

## Breaking the serial chain

Poly1305 is a polynomial in the key `r`, evaluated modulo `p = 2^130 - 5`. The
RFC evaluates it one block at a time, and each step needs the previous step's
result. The default design computes the same polynomial with the terms
regrouped so that no step waits on the one before it. This section works
through one 20-block packet using the default build's real constants: 5
accumulator lanes, a 10-clock coefficient pipeline and a 5-clock feedback
pipeline, as the measurement summary reports them (`accumulators=5`,
`coefficient response=10 cycles`, `feedback response=5 cycles`). These
diagrams are drawn by hand from the math. The generated [`diagram.html`](../../0.doc/diagram.html) views
start at [current design](#current-design).

Notation: `c0 … c19` are the packet's 16-byte authentication blocks, each read
little-endian with bit 128 set; `r` is the clamped key, `s` the additive key,
and `q = r²`. Everything is modulo `p` until the final `+ s`.

### The legacy loop: one block at a time

```mermaid
flowchart LR
    c0["c0"] --> s0
    h0["h = 0"] --> s0["h = (h + c0)·r"]
    s0 --> s1["h = (h + c1)·r"]
    c1["c1"] --> s1
    s1 --> s2["h = (h + c2)·r"]
    c2["c2"] --> s2
    s2 --> more["… 16 more …"]
    more --> s19["h = (h + c19)·r"]
    c19["c19"] --> s19
    s19 --> tag["tag = h + s"]
```

This is RFC 8439's loop, and it is what
[poly1305_legacy.py](poly1305_legacy.py) builds: `poly1305_mac_loop_body` adds
the block, multiplies by `r` and reduces, and `poly1305_mac_fsm` feeds it one
block at a time. Every box needs the `h` from the box before it, so the chain
is as long as the packet. The kernel runs as a five-cycle multi-cycle path
(`make_stream_auto_multi_cycle`) plus one handshake cycle, so a 16-byte block
enters every six clocks: 2.7 bytes per clock, about 1.7 Gb/s at 80 MHz. The
recorded [baseline](../../README.md#appendix-baseline-results) measured
1.62 Gb/s at 1920 bytes. A faster or pipelined multiplier does not remove the
wait, because the next block still needs this block's finished `h`.

### Same polynomial, regrouped

Unrolled, the loop computes

```text
h = c0·r²⁰ + c1·r¹⁹ + c2·r¹⁸ + … + c18·r² + c19·r
```

The loop is one order of evaluating this sum (Horner's rule). Modular
addition and multiplication can be reordered and factored like ordinary
algebra, so any grouping that leaves each block with its own power of `r`
gives the same `h`. The design uses two regroupings.

**Pairs.** Factor each pair of neighbouring terms:
`c0·r²⁰ + c1·r¹⁹ = r·q⁹·(c0·r + c1)`. Call the bracket `d0`. Then

```text
d_t = c_(2t)·r + c_(2t+1)                  (d0 = c0·r + c1, …, d9 = c18·r + c19)
h   = r·S,   S = d0·q⁹ + d1·q⁸ + … + d8·q + d9
```

`S` has ten terms in `q` where `h` had twenty in `r`. Each `d_t` needs only
its two blocks and `r`; no `d_t` depends on another, or on any running sum.

**Lanes.** Next, group the terms of `S` whose powers of `q` differ by 5:
`d0·q⁹ + d5·q⁴ = q⁴·(d0·q⁵ + d5)`. That bracket is accumulator lane `A0`,
built by the step `A = A·q⁵ + d` once per pair. Doing the same for every
pair gives five lanes:

| Pair | Blocks | Term of `S` | Lane | Lane after its pairs | Lane weight |
| ---: | --- | --- | --- | --- | --- |
| 0 | c0, c1 | d0·q⁹ | A0 | A0 = d0·q⁵ + d5 | q⁴ |
| 1 | c2, c3 | d1·q⁸ | A1 | A1 = d1·q⁵ + d6 | q³ |
| 2 | c4, c5 | d2·q⁷ | A2 | A2 = d2·q⁵ + d7 | q² |
| 3 | c6, c7 | d3·q⁶ | A3 | A3 = d3·q⁵ + d8 | q |
| 4 | c8, c9 | d4·q⁵ | A4 | A4 = d4·q⁵ + d9 | 1 |
| 5 | c10, c11 | d5·q⁴ | A0 | | |
| 6 | c12, c13 | d6·q³ | A1 | | |
| 7 | c14, c15 | d7·q² | A2 | | |
| 8 | c16, c17 | d8·q | A3 | | |
| 9 | c18, c19 | d9 | A4 | | |

Multiplying each lane by its weight gives back every term exactly once:
`S = A0·q⁴ + A1·q³ + A2·q² + A3·q + A4`. The new computation's dependency
graph, coloured by lane, is:

```mermaid
flowchart LR
    subgraph grpCoef["coefficient_pipeline: no dependencies, one pair per clock"]
        d0["d0 = c0·r + c1"]
        d1["d1 = c2·r + c3"]
        d2["d2 = c4·r + c5"]
        d3["d3 = c6·r + c7"]
        d4["d4 = c8·r + c9"]
        d5["d5 = c10·r + c11"]
        d6["d6 = c12·r + c13"]
        d7["d7 = c14·r + c15"]
        d8["d8 = c16·r + c17"]
        d9["d9 = c18·r + c19"]
    end
    subgraph grpBody["body_pipeline: 5 independent chains, stride q⁵"]
        A0["A0 = d0·q⁵ + d5"]
        A1["A1 = d1·q⁵ + d6"]
        A2["A2 = d2·q⁵ + d7"]
        A3["A3 = d3·q⁵ + d8"]
        A4["A4 = d4·q⁵ + d9"]
    end
    subgraph grpFinish["finish_unit: once per packet"]
        S["S = A0·q⁴ + A1·q³ + A2·q² + A3·q + A4"]
        tag["tag = r·S + s"]
    end
    d0 --> A0
    d5 --> A0
    d1 --> A1
    d6 --> A1
    d2 --> A2
    d7 --> A2
    d3 --> A3
    d8 --> A3
    d4 --> A4
    d9 --> A4
    A0 --> S
    A1 --> S
    A2 --> S
    A3 --> S
    A4 --> S
    S --> tag
    classDef l0 fill:#dbeafe,stroke:#1d4ed8,color:#000
    classDef l1 fill:#dcfce7,stroke:#15803d,color:#000
    classDef l2 fill:#fef9c3,stroke:#a16207,color:#000
    classDef l3 fill:#fee2e2,stroke:#b91c1c,color:#000
    classDef l4 fill:#f3e8ff,stroke:#7e22ce,color:#000
    class d0,d5,A0 l0
    class d1,d6,A1 l1
    class d2,d7,A2 l2
    class d3,d8,A3 l3
    class d4,d9,A4 l4
```

The longest chain is now two lane steps, where the loop had twenty. Each group
in the graph is one piece of hardware in the [body stage](#body-stage):

- **`coefficient_pipeline`**, the left group, computes `d = c0·r + c1`
  (`poly1305_pair_coefficient`). It reads no state, so it can start a new pair
  every clock and be as deep as timing needs.
- **`body_pipeline`**, the middle group, computes `A = A·q⁵ + d`
  (`poly1305_pair_accumulate`). A lane step needs only that lane's previous
  value, from five pairs earlier.
- **`finish_unit`** in the [finalization stage](#finalization-stage) does the
  right group once per packet: five weighted products, an add tree, the final
  `r`, and `+ s`. The powers `q … q⁵` come from `init_unit` in the
  [initialization stage](#initialization-stage), also once per packet.

The general formulas, for any lane count and for an odd block count, are in
[paired coefficients and interleaving](#paired-coefficients-and-interleaving).
The regrouping is exact: every simulated tag is checked against an independent
reference implementation. The
[original illustration/animation](https://share.gemini.google/dCzLp7lhYqaR)
shows the interleaving idea in motion.

### Five lanes hide the loop latency

The same 20 blocks over time, legacy loop against the default design:

```mermaid
---
displayMode: compact
---
gantt
    title 20 blocks, legacy loop versus paired interleaved body (clocks)
    dateFormat X
    axisFormat %s
    section Legacy loop
    c0 : 0, 5
    c1 : 6, 11
    c2 : 12, 17
    c3 : 18, 23
    c4 : 24, 29
    c5 : 30, 35
    c6 : 36, 41
    c7 : 42, 47
    c8 : 48, 53
    c9 : 54, 59
    c10 : 60, 65
    c11 : 66, 71
    c12 : 72, 77
    c13 : 78, 83
    c14 : 84, 89
    c15 : 90, 95
    c16 : 96, 101
    c17 : 102, 107
    c18 : 108, 113
    c19 : 114, 119
    section coefficient_pipeline
    d0 : 0, 10
    d1 : 1, 11
    d2 : 2, 12
    d3 : 3, 13
    d4 : 4, 14
    d5 : 5, 15
    d6 : 6, 16
    d7 : 7, 17
    d8 : 8, 18
    d9 : 9, 19
    section body_pipeline
    d0 into A0 : 10, 15
    d1 into A1 : 11, 16
    d2 into A2 : 12, 17
    d3 into A3 : 13, 18
    d4 into A4 : 14, 19
    d5 into A0 : 15, 20
    d6 into A1 : 16, 21
    d7 into A2 : 17, 22
    d8 into A3 : 18, 23
    d9 into A4 : 19, 24
```

- **Legacy loop:** one row, one block at a time: five clocks computing plus a
  handshake clock, 120 clocks in all.
- **`coefficient_pipeline`:** a new pair enters every clock and leaves ten
  clocks later. Nothing in it waits on anything else.
- **`body_pipeline`:** each row is one lane. `d0` enters lane `A0` at clock 10
  and its result returns at clock 15, exactly when `d5`, the lane's next pair,
  enters. The logic block passes the returning value straight to the new
  request (same-cycle forwarding). Meanwhile lanes `A1` to `A4` fill clocks 11
  to 14, so the pipeline takes a new pair every clock.

The lane count is set by the feedback latency: with a five-clock
`body_pipeline`, a lane can take a new pair every five clocks, so five lanes
keep it busy every clock. Fewer lanes would stall; more would only add powers
to precompute and products to finish. This is `L = feedback_core_latency + 2`
(the 128-bit body is [hand-pipelined](#feedback-stages): `L = 7`)
in [latency-derived constants](#latency-derived-constants). The coefficient
pipeline's depth adds latency (the ten clocks before the first `d0` arrives,
and a longer drain at packet end) but no lanes, because coefficients never wait
on an accumulator.

The body is done after 25 clocks instead of 120. In steady state it takes 32
bytes every clock, against 2.7 for the legacy loop: twelve times the rate. The
per-packet setup and finalization are not in this chart; they are in
[where the time goes](#where-the-time-goes).

### What each choice bought

| Choice | Removes | Costs |
| --- | --- | --- |
| Interleaved lanes (`A = A·r^L + c`, the 128-bit [poly1305_mac_pipelined.py](poly1305_mac_pipelined.py)) | The loop wait: one block per clock instead of one per six. | `L` accumulators per packet, powers of `r` in setup, and a weighted combine in finalization. |
| Pairs (`d = c0·r + c1`, default 256-bit) | One block per lane step: two blocks per clock, the full 256-bit beat. | The coefficient pipeline's extra multiplier, and the final `r` (or odd-tail) step in finalization. |
| Inferred feedback multiplier (`inferred_body`, 256-bit) | A deep feedback pipeline, which would need more lanes. | A wider single product on the feedback path; Karatsuba stays elsewhere ([multipliers](#multipliers-and-arithmetic-bounds)). |
| One pipeline for everything (128-bit) | The setup and finalization units, with their multipliers. | 11 of the body's clocks per packet ([schedules](#start-and-finish-on-the-body-pipeline)). |
| One MAC for both directions (128-bit SoC build) | The second body pipeline: 64 DSP48E1 tiles and its fabric ([sharing](#one-mac-for-both-directions)). | Both directions' operations on one pipeline: a clock per operation of either. |
| Tiled carry-save feedback (128-bit, [#67](https://github.com/chili-chips/wireguard-fpga/issues/67)) | A routed stage holding a whole inferred product or a whole reduction. | 64 DSP48E1 tiles with their own registers, summed along each diagonal in DSP cascades; carry-save adders in LUTs for the rest; `L = 7` ([feedback stages](#feedback-stages)). |
| Two packet banks | A wait for the 15-clock drain before the next packet can stream. | A second bank of `r`, `s`, powers and accumulators. |
| Private setup and finalization units (256-bit) | Arbitration between encrypt and decrypt for each packet's setup and tag ([sharing](#shared-versus-private-compute-units)). | A setup unit and a finalization unit per direction. |
| AUTO_FSM for setup and finalization (256-bit) | Duplicated multipliers: each unit reuses a few multipliers over many clocks ([AUTO_FSM versus AUTO_MCP](#auto_fsm-versus-auto_mcp)). | 44 clocks of setup and 47 of finalization per packet, which sets the packet-rate floor ([where the time goes](#where-the-time-goes)). |

## Current design

We use **initialization** (`init`) and **finalization** (`finish`), matching the
[Secworks Poly1305 hardware interface](https://github.com/secworks/poly1305#usage).
Initialization clamps the packet key's `r` and performs **key precomputation**
(the powers needed by interleaved lanes).
[ChaCha20's one-time key generation](../chacha20/chacha20_design.md#packet-streams-and-the-poly1305-key)
is a separate step. Finalization reduces the completed lanes,
accounts for an unmatched block, and adds `s` to form the tag.

The diagrams below are the build's [`diagram.html`](../../0.doc/diagram.html) views of
[poly1305_mac_paired.py](poly1305_mac_paired.py), read as the README's
[data flow](../../README.md#data-flow) section describes: each wire is named by
the variable that carries it, ready signals are not drawn, and a dashed edge
passes through a `Feedback` variable. A rectangle labelled with operators
(`mux == | …`) is the function's own logic, with its register count.

`poly1305_mac_paired` is the `mac_func` of the README's
[encrypt](../../README.md#encrypt) and [decrypt](../../README.md#decrypt)
charts. It takes the packet key from ChaCha20 (`key_if`) and the framed
authentication data (`data_in_if`) from `prep_func`, and returns one tag per
packet (`auth_tag_if`). Inside, it is three stages in a row:

```mermaid
flowchart LR
    n3["body_stage"]
    n4["finish_stage"]
    n5["init_stage"]
    subgraph inputs[" "]
        n0["data_in_if<br>input  aead_axis_if_t.fwd_t (290b)"]
        n1["key_if<br>input  poly1305_key_stream_if_t.fwd_t (…"]
    end
    style inputs fill:none,stroke:none
    subgraph outputs[" "]
        n2["auth_tag_if<br>output  poly1305_auth_tag_stream_if_t.f…"]
    end
    style outputs fill:none,stroke:none
    n0 -->|"data_in_if"| n3
    n1 -->|"key_if"| n5
    n3 -->|"body_result.completed_if"| n4
    n4 -->|"finish_result.auth_tag_if"| n2
    n5 -->|"prepared.prepared_if"| n3
    n4 ~~~ n2
```

- [`init_stage`](#initialization-stage) turns the key into a prepared
  descriptor (`prepared.prepared_if`): `r`, `s` and the powers of `r`.
- [`body_stage`](#body-stage) authenticates two 16-byte blocks per beat into
  per-lane accumulators, and hands a completed packet's accumulators on
  (`body_result.completed_if`).
- [`finish_stage`](#finalization-stage) combines them into the tag
  (`finish_result.auth_tag_if`).

Each stage has its own state, and the stages hand over one packet at a time
through single-slot holding registers, so different packets can be in
different stages: the next packet's key is prepared, and the previous packet's
tag finalized, while the body stage streams. Each direction has its own MAC;
the arithmetic pipelines run every clock, including bubbles, and admission and
the holding registers provide backpressure at the MAC boundary.

### Initialization stage

```mermaid
flowchart LR
    n2["clamp"]
    n3["init_unit<br>func_auto_fsm"]
    n4["mux == | ~<br>29 ops  4 regs"]
    subgraph inputs[" "]
        n0["key_if<br>input  poly1305_key_stream_if_t.fwd_t (…"]
    end
    style inputs fill:none,stroke:none
    subgraph outputs[" "]
        n1["prepared_if<br>output  stream_if_fwd_t#lt;prepared_t, uin…"]
    end
    style outputs fill:none,stroke:none
    n0 -->|"key_bytes[0..15]"| n2
    n0 -->|"key_bytes[16..31]<br>key_if.stream.valid"| n4
    n2 -->|"r_bytes.bytes"| n4
    n3 -.->|"result.stream_out_if.stream: data, valid"| n4
    n4 -->|"request: data, valid"| n3
    n4 -->|"o.prepared_if.stream: data, valid"| n1
    n4 ~~~ n1
```

The 32-byte key splits into `r` (`key_bytes[0..15]`, clamped by `clamp`) and
`s` (`key_bytes[16..31]`). The logic block's four registers are the FSM
`state`, `r`, the `descriptor` being built, and `next_context`, the packet bank
the descriptor will claim in the body stage. Its FSM steps through `IDLE`
(accept a key), `INIT_LAUNCH` (send `r` to `init_unit` as `request`),
`INIT_WAIT` (take the powers back on the dashed `result` edge) and
`OUTPUT_DESCRIPTOR` (offer `prepared_if` until the body stage takes it).
`init_unit` is the key-precomputation function `init` in
[poly1305_compute.py](poly1305_compute.py) as an AUTO_FSM, a multi-cycle unit
private to this MAC; see [AUTO_FSM versus AUTO_MCP](#auto_fsm-versus-auto_mcp)
and, for one unit serving both directions,
[shared versus private compute units](#shared-versus-private-compute-units).

### Body stage

```mermaid
flowchart LR
    n3["body_pipeline"]
    n4["coefficient_pipeline"]
    n5["mux == [i]= [i] …<br>165 ops  6 regs"]
    subgraph inputs[" "]
        n0["data_in_if<br>input  aead_axis_if_t.fwd_t (290b)"]
        n1["prepared_if<br>input  stream_if_fwd_t#lt;prepared_t, uint…"]
    end
    style inputs fill:none,stroke:none
    subgraph outputs[" "]
        n2["completed_if<br>output  stream_if_fwd_t#lt;completed_t, ui…"]
    end
    style outputs fill:none,stroke:none
    n0 -->|"data_in_if.stream: data.eod[0],<br>data.frag.data[0..15],<br>data.frag.keep[0..31], valid"| n5
    n0 -->|"data_in_if.stream.data.frag.data"| n4
    n1 -->|"prepared_if.stream: data.context_v,<br>data.powers, data.r, data.s, valid"| n5
    n3 -.->|"result: data, valid"| n5
    n4 -.->|"coefficients: data, valid"| n3
    n4 -.->|"coefficients.valid"| n5
    n5 -->|"coefficient_request: data.r, valid"| n4
    n5 -->|"request.data: accumulator, stride"| n3
    n5 -->|"o.completed_if.stream"| n2
    n3 ~~~ n2
```

Each input beat carries a pair of 16-byte blocks. The pair's 32 bytes go
straight to `coefficient_pipeline`, which forms `d = c0*r + c1` modulo `p`
using the packet's `r` from the logic block (`coefficient_request`). Its result
(`coefficients`) is the coefficient input of `body_pipeline`, which updates one
accumulator, `A = A*q^L + d` modulo `p`; the logic block supplies that
accumulator and the stride `q^L` (`request.data`) and takes the updated value
back (`result`). The math is in
[paired coefficients and interleaving](#paired-coefficients-and-interleaving),
and the split into two pipelines in
[two pipelines per pair](#two-pipelines-per-pair).

The logic block holds the six registers that give this datapath its packet
state: the two packet `banks` (each a packet's `r`, `s`, powers, `L`
accumulators, saved tail block and outstanding count), `issue_context` and
`complete_context` (the bank now streaming and the bank to complete next),
`completion` (the completed bank's snapshot, offered on `completed_if`), and
the ownership delay lines `coefficient_owners` and `owners`. From
`data_in_if` it takes only the control fields: the byte enables (`keep`, which
tell a pair from a final single block), `eod`, and the first block
(`data[0..15]`), saved as the tail when it is unmatched. The three dashed
edges are `Feedback` variables, the pipeline results read before the calls
that compute them. Expanded by hand, the logic block and its two pipelines are:

```mermaid
flowchart TB
    key["Packet MAC key"] --> pro["Initialization stage: private AUTO_FSM"]
    pro --> prepared["Prepared descriptor"] --> banks["Two packet contexts: L accumulators each"]
    data["Framed authentication blocks"] --> dispatch["Pair dispatch"]
    banks -->|r, context and lane| dispatch
    dispatch -->|two blocks, r, valid| coeff["Coefficient pipeline: c0*r + c1"]
    dispatch -.->|context, lane, valid| cowners["Coefficient ownership delay: C clocks"]
    coeff -->|coefficient, valid| read["Read accumulator / forward retiring result"]
    cowners -.-> read
    banks -->|accumulator and stride| read
    read --> feedback["Feedback pipeline: A*stride + coefficient"]
    read -.->|context, lane, valid| owners["Feedback ownership delay: L clocks"]
    feedback -->|updated accumulator| retire["Retire result"]
    owners -.-> retire
    retire -->|writeback to owning context and lane| banks
    retire -->|same-cycle forwarding| read
    dispatch -->|unmatched final block| banks
    banks -->|after final writeback| completed["Completion snapshot"]
    completed --> epi["Finalization stage: private AUTO_FSM"]
    epi --> held["Held tag"] --> tag["Authentication tag output"]
```

Here the dashed arrows are the ownership delays (`coefficient_owners`,
`owners`), which carry each pair's bank and lane alongside the arithmetic so
its result is written back to the right accumulator. A descriptor claims an
empty bank; the bank streams the packet, drains its outstanding results, and
is snapshotted into `completion` once its final writeback has landed, while
the other bank can already take the next packet. The
[latency-derived constants](#latency-derived-constants) and
[packet banks and backpressure](#packet-banks-and-backpressure) sections give
the details.

### Finalization stage

```mermaid
flowchart LR
    n2["finish_unit<br>func_auto_fsm"]
    n3["mux == & | …<br>31 ops  4 regs"]
    subgraph inputs[" "]
        n0["completed_if<br>input  stream_if_fwd_t#lt;completed_t, uin…"]
    end
    style inputs fill:none,stroke:none
    subgraph outputs[" "]
        n1["auth_tag_if<br>output  poly1305_auth_tag_stream_if_t.f…"]
    end
    style outputs fill:none,stroke:none
    n0 -->|"completed_if.stream: data.context_v,<br>valid"| n3
    n0 -->|"completed_if.stream.data.data"| n2
    n2 -.->|"result.stream_out_if.stream: data, valid"| n3
    n3 -->|"request.valid"| n2
    n3 -->|"o.auth_tag_if.stream: data, valid"| n1
    n3 ~~~ n1
```

The completed bank's contents (`completed_if.stream.data.data`: accumulators,
powers, tail, `s`) go straight to `finish_unit`, the `finish` function of
[poly1305_compute.py](poly1305_compute.py) as an AUTO_FSM; the logic block only
launches it (`request.valid`) when idle. Its four registers are the FSM
`state` (`IDLE`, `FINISH_WAIT`, `OUTPUT_TAG`), the packet's context on launch
(`owner_context`) and on return (`tag_context`), checked against each other in
simulation, and the held `tag`, offered on `auth_tag_if` until the consumer
takes it. The finalization formula is in
[paired coefficients and interleaving](#paired-coefficients-and-interleaving).

### Implementation map

| Source | Throughput responsibility |
| --- | --- |
| [poly1305_select.py](poly1305_select.py) | Selects the MAC at elaboration and exposes latency, lane, and compute unit metadata. |
| [poly1305_mac_paired.py](poly1305_mac_paired.py) | Default two-block body, packet overlap, ownership tracking, and forwarding. |
| [poly1305_compute.py](poly1305_compute.py) | The 256-bit MAC's initialization/key precomputation, weighted finalization, payload types, and AUTO_FSM/AUTO_MCP wrappers. |
| [poly1305_math.py](poly1305_math.py) | Multiplier selection, exact-width arithmetic, and modular reduction. |
| [poly1305_compute_shared.py](poly1305_compute_shared.py) | Optional shared initialization/finalization compute units and per-direction adapters for 256 bits; supports both compute modes. |
| [poly1305_mac_pipelined.py](poly1305_mac_pipelined.py) | [One-block, 128-bit MAC](#128-bit-controller-and-feedback): the body pipeline, its operand memory, and the operations of every packet; one direction's, or both directions' ports. |
| [poly1305_mac_shared.py](poly1305_mac_shared.py) | The 128-bit MAC [both directions share](#one-mac-for-both-directions): its MAIN and the per-direction adapters. |
| [poly1305_legacy.py](poly1305_legacy.py) | Selectable legacy single-accumulator MAC. |

### Paired coefficients and interleaving

For the standard algorithm, see [RFC 8439, Poly1305](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.5).
Here `p = 2^130 - 5`, `r` is the clamped key, `s` is the additive key, and
`c_i = LE(block_i) + 2^128` for each complete, AEAD-padded 16-byte block.
The implementation groups consecutive blocks into pairs; all arithmetic below
is modulo `p` until the final tag addition:

```text
q = r*r
d_t = c_(2t)*r + c_(2t+1)
A_(t mod L) = A_(t mod L)*q^L + d_t

S = sum_j A_j * q^((M-1-j) mod L)       # M complete pairs
H = r*S                              # even number of blocks
H = q*S + r*c_tail                    # odd number of blocks instead
tag = (H+s) mod 2^128
```

Accumulators start at zero. Finalization rotates weights using the next lane
(`M mod L`); inactive lanes contribute zero and `q^0` is one even when `r=0`.
An unmatched final block bypasses both body pipelines and is saved for
finalization, without advancing a lane or inventing a second block. The odd-tail
expression computes its tail product independently of the lane reduction.

The wide formatter in [prep_auth_data.py](../prep_auth_data/prep_auth_data.py) pads AAD and
ciphertext separately to 16-byte boundaries, then packs pairs across those
boundaries and the final lengths block. A MAC input beat therefore contains
32 valid bytes, or 16 valid bytes on an unmatched final beat.

[Breaking the serial chain](#breaking-the-serial-chain) works these formulas
through for 20 blocks and five lanes; the [body stage](#body-stage) diagrams
describe the current wiring.

### Two pipelines per pair

The paired recurrence separates work that depends only on the incoming blocks
and key from work that needs an accumulator. Both pipelines accept one pair's
work per clock, so after filling they process different pairs concurrently.
This gives two authentication blocks per clock during continuous body input.
In the [body stage](#body-stage) view they are `coefficient_pipeline` and
`body_pipeline`; each wraps one function, an AUTO_PIPELINE with an input and an
output register.

`poly1305_pair_coefficient`, inside `coefficient_pipeline`:

```mermaid
flowchart LR
    n2["residue_mul_add_mod"]
    n3(("|<br>1 op"))
    n4(("|<br>1 op"))
    subgraph inputs[" "]
        n0["x<br>input  coefficient_in_stream_t (387b)"]
    end
    style inputs fill:none,stroke:none
    subgraph outputs[" "]
        n1["return_output<br>output  body_out_stream_t (131b)"]
    end
    style outputs fill:none,stroke:none
    n0 -->|"x.data.blocks[0..15]"| n3
    n0 -->|"x.data.blocks[16..31]"| n4
    n0 -->|"x.valid"| n1
    n0 -->|"x.data.r"| n2
    n2 -->|"o.data"| n1
    n3 -->|"residue_mul_add_mod.a"| n2
    n4 -->|"residue_mul_add_mod.c"| n2
    n2 ~~~ n1
```

The two circles read the pair's blocks little-endian and set bit 128 of each
(`c0`, `c1`); `residue_mul_add_mod(c0, r, c1)` in
[poly1305_math.py](poly1305_math.py) returns `c0*r + c1` modulo `p`. The valid
bit passes alongside.

`poly1305_pair_accumulate`, inside `body_pipeline`:

```mermaid
flowchart LR
    n2["feedback_mul_add_mod<br>residue_mul_add_mod_inferred"]
    subgraph inputs[" "]
        n0["x<br>input  body_in_stream_t (391b)"]
    end
    style inputs fill:none,stroke:none
    subgraph outputs[" "]
        n1["return_output<br>output  body_out_stream_t (131b)"]
    end
    style outputs fill:none,stroke:none
    n0 -->|"x.valid"| n1
    n0 -->|"x.data: accumulator, stride, coefficient"| n2
    n2 -->|"o.data"| n1
    n2 ~~~ n1
```

`feedback_mul_add_mod` returns `accumulator*stride + coefficient` modulo `p`.
With the default `inferred_body` selection it is
`residue_mul_add_mod_inferred`, an inferred multiplier, as the block's second
line shows; the coefficient path keeps the Karatsuba multiplier
([multipliers and arithmetic bounds](#multipliers-and-arithmetic-bounds)).

| Pipeline in [poly1305_mac_paired.py](poly1305_mac_paired.py) | Work for one pair | State dependency |
| --- | --- | --- |
| `coefficient_pipeline` / `poly1305_pair_coefficient` | Form `d = c0*r + c1` modulo `p`. | Uses the packet's `r`; no accumulator read. |
| `body_pipeline` / `poly1305_pair_accumulate` | Update `A = A*q^L + d` modulo `p`. | Read the owning bank/lane when its coefficient returns; forward a simultaneous writeback to that same lane. |

`coefficient_owners` delays each accepted pair's context, lane, and valid bit
to the accumulator read. `owners` then delays that ownership through feedback
to writeback. Both lines shift on every clock, so input gaps become bubbles
without moving the pair-admission lane. A pair increments the bank's outstanding
count at admission and decrements it only at feedback retirement; assertions
check ownership alignment, lane order, and that the bank has not been released.

### Latency-derived constants

`L = feedback_core_latency + 2` includes the feedback pipeline's input/output
registers and sets the number of accumulators per bank; coefficient delay is
`C = coefficient_core_latency + 2`. A pair takes `C + L` clocks from admission
to writeback, but only `L` separates an accumulator read from its result, so
coefficient delay adds no lanes. With continuous pairs, the same lane is read
again exactly as its previous result returns.
[Buffer sizing](../aead_types.py) uses the selected instances' resolved
latencies, credits, and stage handoffs, rounding memory depths to powers of two.

### Packet banks and backpressure

Each bank holds one packet's `r`, salt `s`, powers `q^1` through `q^L`, `L`
accumulators, admission/retirement lane indices, outstanding-pair count, and
optional tail. Initialization clamps `r` and precomputes the powers; finalization
combines a completed bank using the [paired formula](#paired-coefficients-and-interleaving).

| Bank state | Transition |
| --- | --- |
| `EMPTY` | Accept a prepared descriptor, clear accumulators, lane indices, and tail state, then become `READY`. |
| `READY` | Accept the packet's first beat when selected by `issue_context`. |
| `STREAM_BODY` | Advance the lane for each accepted pair; save an unmatched final block separately. The final beat enters `DRAIN` and switches issue to the other bank. |
| `DRAIN` | Retire all outstanding pairs, copy the bank into the completion register in packet order, then become `EMPTY`. |

A one-beat packet goes directly from `READY` to `DRAIN`; a tail-only packet
launches neither pipeline. The next bank may accept pairs while the previous
bank still has coefficients or feedback results in flight.

Snapshot eligibility uses the outstanding count from the start of the cycle,
so completion follows the last committed writeback. Copying the snapshot frees
the bank without waiting for finalization or the tag consumer; a new descriptor may
load that bank on the same edge, but body admission waits until the next cycle.
The completion register can likewise be consumed and refilled on the same edge.
A stalled tag is held stable and blocks the next finalization request; backpressure
reaches body admission when the completion slot and banks fill.

### Future option: rotating bank or lane storage

The paired MAC uses indexed banks (the 128-bit one keeps its lanes in a
[small memory](#128-bit-controller-and-feedback)). Key assignment, `issue_context`, and
`complete_context` each alternate `0, 1` on different events; result writeback
follows delayed ownership. Admission, accumulator read, and writeback are
separated by the two pipeline delays. Lane order is cyclic,
but gaps separate admission from delayed reads and writebacks. An unmatched
tail switches the issue context without advancing a lane.

The ownership metadata already shifts. Rotating accumulator storage remains
an option to investigate, with separate advance rules, preserved forwarding,
and correct lane ordering in completion snapshots. A common every-clock bank
rotation would not follow the current access pattern; any replacement needs
an area/timing comparison before adoption.

## Where the time goes

With the serial chain gone, the body stage no longer sets Poly1305's speed.
What remains is each packet's fixed cost. Each stage of the
[current design](#current-design) spends the following clocks per packet. The
figures come from the Poly1305 lifecycle table (`blocks.md`) of the measurement
behind the README's [current results](../../README.md#current-results); `N` is
the packet's authentication block count, defined in
[128-bit versus 256-bit bodies](#128-bit-versus-256-bit-bodies):

| Stage | Clocks per packet | What it is doing |
| --- | ---: | --- |
| [`init_stage`](#initialization-stage) | 44 | `init_unit` (a 43-cycle AUTO_FSM, plus its handshake) computing `q … q⁵`. |
| [`body_stage`](#body-stage), streaming | `ceil(N/2)` | One pair per clock. |
| [`body_stage`](#body-stage), draining | 15 | The last pair passing through both pipelines (10 + 5 clocks). |
| [`finish_stage`](#finalization-stage) | 47 + 1 | `finish_unit` (a 46-cycle AUTO_FSM, plus its handshake) weighting and combining the lanes, then one clock to hand over the tag. |

The stages work on different packets at the same time, so these costs overlap
rather than add up: the packet period is set by the busiest stage. The
schedules below are drawn from the stage costs above, for steady
back-to-back traffic.

```mermaid
---
displayMode: compact
---
gantt
    title 256-byte packets back to back (clocks)
    dateFormat X
    axisFormat %s
    section init_stage
    P0 setup : 0, 44
    P1 setup : 48, 92
    P2 setup : 96, 140
    P3 setup : 144, 188
    section body_stage
    P0 body : 44, 54
    P0 drain : 54, 69
    P1 body : 92, 102
    P1 drain : 102, 117
    P2 body : 140, 150
    P2 drain : 150, 165
    P3 body : 188, 198
    P3 drain : 198, 213
    section finish_stage
    P0 finish : 69, 116
    P1 finish : 117, 164
    P2 finish : 165, 212
    P3 finish : 213, 260
```

A 256-byte packet is 19 blocks, so the body streams for only 10 clocks. Each
`finish_unit` run takes 47 clocks plus the one-clock tag handoff, and it
handles one packet at a time, so `finish_stage` starts a new packet only every
48 clocks. That is the measured packet period. `init_stage` waits 4 clocks per
packet for it, and `body_stage` sits idle most of the time.

```mermaid
---
displayMode: compact
---
gantt
    title 1920-byte packets back to back (clocks)
    dateFormat X
    axisFormat %s
    section init_stage
    P0 setup : 0, 44
    P1 setup : 64, 108
    P2 setup : 128, 172
    section body_stage
    P0 body : 44, 106
    P0 drain : 106, 121
    P1 body : 108, 170
    P1 drain : 170, 185
    P2 body : 172, 234
    P2 drain : 234, 249
    section finish_stage
    P0 finish : 121, 168
    P1 finish : 185, 232
    P2 finish : 249, 296
```

A 1920-byte packet is 123 blocks, 62 body clocks, so now `body_stage` is the
busiest stage. Its two bars overlap because of the two
[packet banks](#packet-banks-and-backpressure): `P1` streams from one bank
while `P0` drains in the other, so the drain costs no throughput. The
measured period is 64 clocks: 62 body clocks plus about 2 for packet framing.
This is the 256-bit datapath's own limit, 30 of the 32 bytes it could take per
clock.

Measured across packet sizes:

| Payload bytes | `N` blocks | Body clocks | Measured period, encrypt / decrypt | Busiest stage |
| ---: | ---: | ---: | ---: | --- |
| 16 | 4 | 2 | 48 / 48 | `finish_stage` |
| 64 | 7 | 4 | 48 / 62 | `finish_stage`; decrypt waits for its key upstream |
| 256 | 19 | 10 | 48 / 48 | `finish_stage` |
| 1024 | 67 | 34 | 48 / 48 | `finish_stage` |
| 1420 | 92 | 46 | 49.3 / 50 | Both, about equal |
| 1920 | 123 | 62 | 64 / 64.3 | `body_stage` |

The bottlenecks, in order:

1. **Per-packet finalization, below about 1.4 KB.** The 48-clock floor holds
   from 16 to 1024 bytes, so short packets run at a fixed packet rate rather
   than a byte rate. `finish_unit` computes five lane products, an add tree
   and a final product. As an AUTO_FSM it reuses a few multipliers over 46
   cycles instead of building them all; [AUTO_MCP](#auto_fsm-versus-auto_mcp)
   would keep the parallel products, at more area. Fewer lanes mean less
   finalization and setup work, which is one reason for the shallow
   `inferred_body` feedback multiplier. `init_stage` is close behind at
   44 clocks: shortening finalization alone gains at most 4 clocks per packet
   before setup becomes the limit.
2. **The 256-bit beat, above about 1.4 KB.** The body takes a pair every
   clock, the full width of the stream. Going further would need more blocks
   per beat: a wider datapath, more coefficient arithmetic, and a longer
   finalization.
3. **Decrypt's next key, for some sizes.** At 64 bytes decrypt's period is 62
   clocks although its MAC stage costs match encrypt's. The extra wait is
   outside Poly1305: decrypt's next key comes out of ChaCha20 only after the
   current packet's keystream. To trace a wait like this, use the README's
   [bottleneck analysis](../../README.md#finding-a-bottleneck), which also
   covers the ChaCha20-to-Poly1305 key handoff.

Two things are not bottlenecks: the body arithmetic, at one pair per clock,
and ChaCha20, which serves 30.8 bytes per clock when fed at 1920 bytes.
Compared with the [legacy baseline](#baseline-reference), a 1920-byte packet
went from about 2.5 to 30 payload bytes per clock.

## AUTO_FSM versus AUTO_MCP

[poly1305_compute.py](poly1305_compute.py) applies this choice only to the 256-bit
MAC's initialization and finalization; its body remains automatically pipelined
in both modes. The 128-bit MAC has neither
([one pipeline](#128-bit-controller-and-feedback)).
**AUTO_FSM and AUTO_MCP are experimental PypelineC features.** AUTO_MCP here
refers to the automatic multi-cycle-path mode (`AUTO_MULTI_CYCLE`). These AUTO
implementations of initialization (`init`) and finalization (`finish`) serve
mainly as placeholders so the pipelined body and full packet flow can be developed
and measured. The longer-term plan is to replace them with hand-designed init
and finish units, with arithmetic sharing and scheduling tailored to each kernel.

In the shorter term, the AUTO_FSM latency caps could be derived from a target
payload size and a required fraction of peak datapath throughput. For example,
sustaining 90% of the default 32 bytes/clock per direction on `B`-byte payloads
allows at most `B / (0.90 × 32)` clocks between packet completions on average.
For a 1024-byte payload, each private stage can therefore spend at most 35
whole clocks per packet. Init and finish overlap across packets, so each gets
that budget. Allowing one handshake clock for each and one more for the tag
handoff gives candidate AUTO_FSM caps of 34 clocks for init and 33 for finish.
The [end-to-end measurement](../../README.md#throughput-measurement) would
show whether the body and the rest of the packet path also sustain that rate.

| | AUTO_FSM (default) | AUTO_MCP |
| --- | --- | --- |
| Arithmetic | Schedules operations into clocked states and reuses arithmetic units across states. | Keeps the whole kernel combinational between its launch/capture registers, allowing multiple clocks for it to settle. |
| Resource tradeoff | Can reduce duplicated arithmetic, with added registers, multiplexers, and control. | Retains the kernel's parallel products; increasing lane count can make initialization/finalization expensive. |
| Latency selection | Schedules against timing and the configured initialization/finalization caps. | Selects a multi-cycle timing constraint for the complete kernel. |
| Request handling | One transaction at a time per compute unit. | One transaction at a time per compute unit. |

Both use a valid/ready wrapper that holds the result under backpressure.
Response latency and the unstalled request interval are `compute latency + 1`;
packet-stage handoffs and optional arbitration add further overhead.
FSM caps are upper bounds, not promises of an exact schedule or device fit.
The flags and default caps are in the README's
[design parameters](../../README.md#design-parameters).

Sharing arithmetic **within an AUTO_FSM** is distinct from sharing an entire
compute unit **between encrypt and decrypt**, described next. Private instances use
the same kernel definitions and matched schedules, but own separate hardware.

## Shared versus private compute units

At 256 bits, encrypt and decrypt each have private initialization and
finalization compute units by default. The 128-bit MAC has none: sharing
shares the [whole MAC](#one-mac-for-both-directions) there.
Optional Poly1305 sharing replaces these four compute units with two: one shared
initialization and one shared finalization. Each direction still owns its body pipelines,
keys, powers, and accumulator banks.

[poly1305_compute_shared.py](poly1305_compute_shared.py) implements the following path
**separately for each phase**, for either AUTO_FSM or AUTO_MCP:

```mermaid
flowchart TB
    subgraph requesters["Private phase requesters"]
        enc["Encrypt adapter"]
        dec["Decrypt adapter"]
    end
    enc -->|request| arb["Round-robin arbiter: hold stalled grant"]
    dec -->|request| arb
    arb -->|request with direction| compute["Shared compute unit"]
    compute -->|result with direction| route["Response demux"]
    route -->|encrypt response| enc
    route -->|decrypt response| dec
```

Arrows show data/valid; ready travels back along each connection. The two
`@MAIN` functions each instantiate one arbiter and compute unit, connected
to the direction requesters by `Wire` interfaces. Each compute unit handles one
outstanding request. There is no packet-wide lock: encrypt's initialization and
decrypt's finalization can run concurrently.

### Arbitration and backpressure

`make_compute_arbiter` applies the same rules in both compute modes:

| Event | Behavior |
| --- | --- |
| New selection with both directions requesting | Initial priority is decrypt; priority switches to the other direction after each accepted request. |
| Only one direction requests | Select it regardless of priority, unless a previous stalled grant is held. |
| Compute unit cannot accept | Hold the selected direction until acceptance; that requester must keep its valid and payload stable. A later peer request cannot replace it. |
| Result is stalled | The result's direction bit selects both output valid and response ready. The compute unit holds data and direction; this phase accepts no new request until the owner accepts the result. |
| Result is accepted | The compute unit can accept the next request on the same clock. |

The arbiter's `busy` register only tracks occupancy for performance probes;
the compute unit wrapper controls acceptance and result storage.

### Capacity and adapters

`CAPACITY` follows the matched encrypt/decrypt body latency, including its two
boundary registers, just like the [local lane count](#latency-derived-constants).
`make_shared_compute_adapters` adds no buffering: it returns only the MAC's local powers
and zero-pads unused accumulator/power slots in finalization requests. `lane_count`
and `next_lane` keep weight rotation local to the requester; inactive slots
contribute zero. The adapter also forwards `r`, `tail`, and `has_tail`.
The kernels and payload types live in
[poly1305_compute.py](poly1305_compute.py); arbitration and wire binding remain
in [poly1305_compute_shared.py](poly1305_compute_shared.py). The
`encrypt_init_shared_adapter`, `decrypt_init_shared_adapter`, and corresponding
`finish` definitions connect direction-local logic to global wires. The payload
adapters resize the local powers and completion snapshots without storage.

Sharing saves duplicated compute units but makes the two directions compete for each
phase. Under continuous equal demand, a compute unit with compute latency `T` has a
best-case per-direction interval of `2*(T+1)` cycles, before local handoffs or
stalls. Private compute units remove that arbitration cost, which matters when the
256-bit body finishes packets quickly. See the README for
[sharing selectors](../../README.md#design-parameters).

## 128-bit versus 256-bit bodies

Both pipelined variants interleave lanes and overlap packet stages. Selection
is static; the unused variant creates no hardware. Packet width changes across
the AEAD design, while Poly1305's mathematical block remains 16 bytes.

| | 128-bit interleaved | 256-bit paired (default) |
| --- | --- | --- |
| Body work per accepted beat | One authentication block. | Two blocks, or one unmatched final block. |
| Arithmetic path | One hand-pipelined body, `L = 7`, for everything. | Coefficient pipeline, feedback pipeline, initialization and finalization units. |
| Lane stride | `r^L`. | `q^L`, where `q=r^2`. |
| Finalization | Lanes in pairs on the body pipeline, weights `r`, `r^2`, `r^4`. | Rotate powers of `q`, combine lanes, and apply the final `r`/tail step. |
| Ideal body admission | `N` cycles for `N` blocks. | `ceil(N/2)` cycles for `N` blocks. |

The 128-bit recurrence is `A_j = A_j*r^L + c_i`, with `j = i mod L`; the sum
of the lanes is `sum_j A_j*r^(1+((N-1-j) mod L))`, and `s` is added for the
tag. These weights differ from the paired formula above.

An initiation interval of one means one body operation per cycle,
not one complete packet per cycle. Widening can double body capacity, but adds
coefficient arithmetic and finalization work; initialization time, framing, and
backpressure can still limit payload throughput, particularly for short packets.
For `AAD_bytes` and `ciphertext_bytes`, the authentication block count is
`N = ceil(AAD_bytes/16) + ceil(ciphertext_bytes/16) + 1`.
Use the README's [bottleneck analysis](../../README.md#finding-a-bottleneck)
to distinguish those limits; overlapping stages must not be summed as a
sequential packet budget.

### 128-bit controller and feedback

[poly1305_mac_pipelined.py](poly1305_mac_pipelined.py) has one arithmetic unit,
the body: `a*b + c mod p`, one operation per clock, the result `L = 7` clocks
later. A packet is a list of operations on it:

- **Start:** four operations make `r^2`, `r^4` and `r^7` from the key.
- **Blocks:** one operation each, `A_j = A_j*r^7 + c_i`.
- **Finish:** seven operations add up the seven lanes (three for a packet of
  at most three blocks); then `+ s` gives the tag.

```mermaid
flowchart TB
    key["Packet key"] -->|r, s| ctx["Four packet contexts: state, r, s, next lane, Start and Finish counts"]
    blocks["16-byte authentication blocks"] --> pick["One operation per clock: a Start, then a Finish (oldest packet first), then a block"]
    ctx --> pick
    pick -->|addresses| mem["Operand memory: 4 x 16 words, 1 write and 3 read ports"]
    pick -->|operation| line["Operation line: one entry per stage"]
    mem -->|a, b| body["Body: a*b + c mod p, 7 clocks"]
    mem -->|c, 2 clocks later| body
    blocks -->|or c = block + 2^128| body
    body -->|forward to a| body
    body -->|result| mem
    line -->|where the result goes| mem
    body -->|z| tag["Tag queue, 2 slots: z + s mod 2^128"]
    tag --> out["Authentication tag output"]
```

Accumulators, powers and partial sums are words of one memory, 16 per context:
the seven lanes, `r^2`, `r^3`, `r^4`, `r^7` and four partial sums. The memory
is the PypelineC library's `make_ram` (one write port, three combinational
read ports), which Vivado maps to distributed RAM in place of 130-bit
registers and their read multiplexers. `r` and `s` have registers of
their own.

`operation_stage` reads the operands, runs the body and writes the result back.
The operation travels beside its data in a line of one entry per stage, so a
result knows its destination. Three places take a result before it is in the
memory:

- **Operand `a`, from the output register into the tile inputs.** This is the
  lane loop: a lane's next block can follow its last one after exactly `L` clocks.
- **Operand `a`, into its register**, when the result arrives one clock earlier.
- **Operand `c`**, the same.

Simulation assertions check that no operation reads a word whose result is
still in the pipeline.

#### Start and Finish on the body pipeline

Each packet context has its own Start count, from the first clock after the
key, and its own Finish count, from the first clock after the last block once
its `r^4` is requested. The tables give the earliest count of each operation.
A result can be operand `a` of an operation 7 clocks later, `c` of one
6 clocks later (`c` joins two clocks after `a` and `b`), and `b` of one 9 clocks
later (`b` has no forwarding).

| Start | Operation | | Finish | Operation |
| ---: | --- | --- | ---: | --- |
| 0 | `r^2 = r*r` | | 0, 2, 4 | `x0 = a0*r + a1`, `x1 = a2*r + a3`, `x2 = a4*r + a5` |
| 7 | `r^3 = r^2*r` | | 6 | `x3 = a6*r` |
| 9 | `r^4 = r^2*r^2` | | 8 | `y0 = x0*r^2 + x1` |
| 16 | `r^7 = r^4*r^3` | | 12 | `y1 = x2*r^2 + x3` |
| 25 | `r^7` usable | | 18 | `z = y0*r^4 + y1` |

`a0` is the lane of the oldest block still counting, the one the next block
would take; `a6` is the last block's. This is Estrin's scheme for
`a0*r^7 + a1*r^6 + … + a6*r`. The first operation goes the clock after the last
block: `a0` comes out of the body just then, and the other lanes follow one per
clock. The tag is valid 29 clocks after the last block.

- **No wait for `r^7`.** The first seven blocks start their lanes with an
  accumulator of 0, so they go while Start runs. Only block 8 needs `r^7`.
- **Short packets.** A packet of fewer than seven blocks leaves its oldest lanes
  unwritten. They are the highest powers and count as zero. With at most three
  blocks, `a0` to `a3` are all zero, so `x0`, `x1` and `y0` are zero and
  `z = y1`: Finish is `x2`, `x3` and `y1` (counts 4, 6, 12), and `y1` is the
  tag, valid 22 clocks after Finish begins (28 for a longer packet): 23 and
  29 clocks after the last block when Finish begins the clock after it. A
  20-byte WireGuard packet is two blocks and the lengths block.
- **Finish waits for `r^4`.** It reads `r^2` and `r^4`, so a Finish begins once
  its packet's `r^4` is requested, at the earliest 11 clocks after the key.
  `r^2` and `r^4` are then ready when Finish reads them (`b` at 9 clocks).
- **One operation per clock, sequences that slip.** Each clock takes one
  operation: a Start's first, then a Finish's, then a block; among Starts or
  Finishes, the oldest packet's. An operation that does not get its clock
  holds its sequence's count, so every later operation of that sequence moves
  with it: waiting longer is always right, because operands stay in the
  memory, and the distances within a sequence only grow. Blocks take the
  clocks that are left, all but 11 per packet (7 for a short one).
- **Four packets** ([#119](https://github.com/chili-chips/wireguard-fpga/issues/119)).
  Keys, blocks and tags take the four contexts in turn. The Starts and
  Finishes of up to four packets interleave on the pipeline, as the lanes do:
  a packet can stream while the ones before it finish, and the one after it
  starts. Contexts use separate words of the memory, so their operations
  never depend on each other.
- **Backpressure.** The pipeline never stalls. Tags go into a queue of two,
  and a tag operation (`z`, or `y1`) is only requested in packet order and
  when the queue has a slot for its result, counting those still in the
  pipeline. So a tag that is not taken holds up the next packets' tag
  operations, and then the keys. A context is free again when its tag is in
  the queue.

#### One MAC for both directions

With Poly1305 sharing at 128 bits (`--shared`, the SoC build), encrypt and
decrypt use one MAC: one body pipeline, one operand memory. The controller of
[poly1305_mac_pipelined.py](poly1305_mac_pipelined.py) then has two ports
(`MAC_PORTS`), and [poly1305_mac_shared.py](poly1305_mac_shared.py) holds it
in a MAIN of its own. Each direction's adapter has a private MAC's interface
and connects to it over global wires, as the shared ChaCha20 does.

- **Each port has its own packets:** four contexts, its key, block and tag
  pointers, and its tag queue of two. The memory has 16 words for each of the
  eight contexts; a context's words are its own, so the ports never wait for
  each other's results.
- **One operation per clock, as before:** Starts, then Finishes, then blocks.
  Within a port, the oldest packet's first; between the ports, the one whose
  turn it is. The turn passes to the other port after every operation
  (decrypt first after reset), so two ports streaming blocks alternate. An
  operation that waits holds its sequence's count, as it does for a Start of
  the same port.
- **Neither port can stop the other.** A port's tag operations wait only for
  its own tag queue, its blocks only for its own data. A port whose tags are
  not taken stops its own keys, nothing else.
- **Cost:** a direction alone runs as with a MAC of its own. Both at once
  share the pipeline's clocks: a packet takes 11 clocks of Start and Finish
  (7 for at most three blocks) plus a clock per block, whichever direction it
  is in.

#### Feedback stages

The 128-bit body is one feedback pipeline that the `L` lanes share in turn
(C-slow): while one lane's block is in a stage, the other `L - 1` lanes'
blocks fill the rest, so one multiplier serves them all at one block per
clock. A lane's result returns after `L` clocks, exactly when its next block
issues, which is why its stride is `r^L`. Every register is an ordinary
single-cycle stage: no enable every other clock and no multicycle constraint,
so every tool times it as written.

The body is hand-pipelined, not an AUTO_PIPELINE
([#67](https://github.com/chili-chips/wireguard-fpga/issues/67)). It computes
`A*r^L + c mod p` in seven registered stages, so `L = 7`:

| Register | Work before it | Longest logic |
| --- | --- | --- |
| Tile A, B | operand `a` or the forwarded result; operand `b` | 2:1 mux |
| DSP 2 | 64 products `a_i*b_j` of 17-bit limbs: M, or P of a chain's first tile | one DSP48E1 multiply |
| DSP 3 | product + the previous tile's P (PCIN) or + up to 34 bits of `c` (C port) | DSP post-adder |
| DSP 4 | each chain's last add: 27 sums of 1 to 3 tiles of one diagonal, `c` included (`tile_products`) | DSP post-adder |
| Fold | the sums concatenated into 9 words (`tile_words`), carry-save 9 to `S + C`, then `low + 5*high` of both, to 2 (`tile_fold`) | seven LUT levels |
| Folded | one 133-bit add: `f < 7*2^130` | 34 CARRY4 |
| Output | `x = l + 5q` and `y = x + 5` side by side; `y - 2^130` if `y >= 2^130`, else `x` (`uint133_mod_prime`) | 33 CARRY4 and a mux |

- **Sums in the DSPs.** Tile `a_i*b_j` sits `17*(i+j)` bits up, so the tiles
  of one diagonal add with no shift. Up to three of them form a chain: each
  DSP48E1's P register cascades into the next one's post-adder
  (`P = A*B + PCIN`), one clock a link. The three kinds of tile differ only in
  their registers, so that every chain ends four clocks after `a` and `b`:
  `tile_head` (AREG/BREG, PREG; no MREG), `tile_dsp_add` (AREG/BREG, MREG,
  PREG) and `tile_dsp_add2` (two input registers, MREG, PREG). A diagonal of
  `n` tiles takes `ceil(n/3)` chains. `c` goes into the C ports of the chains
  that start with an adder (`P = A*B + C`), up to 34 bits a diagonal; a single
  tile takes its part a clock later, from `c`'s register (CREG). So the 64
  products and `c` leave the DSPs as 27 sums in 9 words, where the tiles alone
  took 15 words and `c` one more, and the DSPs' P registers replace the
  partial-sum register.
- **DSP template.** Each tile is one small function with its own input, M and
  P registers directly around the multiply and add. Vivado packs all of them
  into the tile's DSP48E1, with no attribute (Vivado 2026.2, 2026-12-05,
  shared core): AREG/BREG and PREG on all 128 tiles, MREG on all but the 24
  chain heads, 74 PCIN cascades, the C port on 10. One `Reg` for all 64 tiles
  describes the same stages, but the Verilog export writes it as one wide
  vector, and then Vivado leaves MREG unused and about 2,080 registers in the
  fabric (2026-12-02). The datapath registers have no
  [reset](../../README.md#reset); the operation line does.
- **No wide carry chain.** A sum spans 36 bits from `17*d` up, so sums of
  diagonals three apart never overlap: first fit in diagonal order packs the
  27 into 9 words by concatenation alone. A 3:2 carry-save adder needs two LUTs per bit if
  the tool may flatten the hierarchy. PypelineC writes each operator as a
  module, so with the hierarchy kept it takes up to seven: synthesize the core
  with Vivado's default, `-flatten_hierarchy rebuilt`.
  Every word of a carry-save tree is at most the true total, below `2^260`,
  so 260-bit words never drop a carry, and `S + C` equals `A*r^L + c`.
- **Exact reduction.** The fold gives `f = q*2^130 + l < 7*2^130`, so
  `x = l + 5q <= 2^130 + 29 < 2p`; `x >= p` exactly when `x + 5 >= 2^130`.

Until #67 the body was an AUTO_PIPELINE of the multiply-add-mod with an
inferred 130x130 product. PypelineC timed its stages from synthesis alone
(12.18 ns), but the inferred multiply kept its whole adder tree in one stage
and the reduction kept two serial carry chains and a compare in another. In
the routed SoC these stages took 19.8 ns (the core alone: 18.6 ns). With the
hand-pipelined body the routed SoC met 80 MHz, and the worst paths were in
the two AUTO_FSM units that then did initialization and finalization. Both
are gone now ([Start and Finish](#start-and-finish-on-the-body-pipeline)).
In the routed SoC of 2026-12-04 (Vivado 2026.2, 12.5 ns; `d252584`, before
ChaCha20 in two passes, [#112](https://github.com/chili-chips/wireguard-fpga/issues/112))
the MAC's worst path has 1.8 ns to spare, the worst path of the core, in
ChaCha20's pipeline, 0.7 ns. The table is of the same build.

| Both directions, routed SoC | Two AUTO_FSM units (2026-12-04, `9179052`) | One pipeline |
| --- | ---: | ---: |
| DSP48E1, whole SoC | 200 | 129 |
| LUT, whole SoC | 85.5k (64%) | 59.0k (44%) |
| Encrypt, 1420 B: last input beat of the core to the tag | 108 clocks | 72 clocks |

Until 2026-12-05 every tile was a DSP of its own, with P = M only, and the
fabric added all 64 products and `c`: 15 words and `c`, 16 to 6 in a partial
stage, then 6 to 2 and the fold. With the sums in the DSPs, the same seven
stages and the same 128 DSP48E1 (Vivado 2026.2, routed, 80 MHz):

| | Tiles summed in LUTs | Sums in the DSPs |
| --- | ---: | ---: |
| One MAC: LUT / FF | 5,351 / 2,525 | 3,760 / 1,637 |
| The core alone: LUT / FF | 27,604 / 15,350 | 24,428 / 13,574 |
| The core alone: WNS | +1.770 ns | +1.704 ns |
| The MAC's worst path | +2.886 ns | +2.627 ns |
| The SoC: LUT / FF | 50,008 / 33,568 | 46,757 / 31,792 |

The CARRY4 count does not change (1,719 in the core): the two 133-bit carry
chains are as they were.

## Multipliers and arithmetic bounds

[poly1305_math.py](poly1305_math.py) selects arithmetic by operand type.
For the default, `make_mult_karatsuba_inferred_leaves` handles 130-bit products
with a 34-bit recursion threshold and inferred DSP-mappable leaves; specialized
squares reuse equal-operand work in key precomputation. The 256-bit body's
`feedback_mul_add_mod` instead pins a wide inferred product: a shallower
feedback pipeline needs fewer lanes, reducing the key-precomputation and
finalization work as well. The 128-bit body always uses its
[tiled DSP product](#feedback-stages), whatever the multiplier option.
The [multiplier options](../../README.md#design-parameters) retain the other
choices for comparisons.

Thanks to **FPGA-House-AG** for the
[Karatsuba DSP multiplier reference](https://github.com/FPGA-House-AG/ChaCha20Poly1305/blob/7e75c097af32429ff2c7979b976fe876efbdb9f3/src_dsp_opt/mul_136_kar.vhd)
that inspired this decomposition. See the
[Karatsuba algorithm](https://en.wikipedia.org/wiki/Karatsuba_algorithm) for the
general mathematics; this implementation uses Pypeline arithmetic rather than
copied VHDL.

Lane state and powers are canonical 130-bit residues. Full products and
multiply-adds retain 260 bits before `uint260_mod_prime` reduces them: one
fold of `2^130 = 5 (mod p)` gives `f = q*2^130 + l < 6*2^130`, then
`x = l + 5q <= 2^130 + 24 < 2p`. Since `x >= p` exactly when `x + 5 >= 2^130`,
it computes `x` and `y = x + 5` in parallel and takes `y - 2^130` when bit
130 of `y` is set: no magnitude compare. Additions retain their 131-bit
carry. Powers and feedback operands are general residues,
so multipliers cannot assume the original key's clamped bit pattern. The
legacy path separately retains corrected 320-bit limb helpers.

## Verification

Poly1305 is verified through the full AEAD build-and-simulate workflow, with
independent reference tags, packet ordering, and backpressure checks. Follow
the README's [simulation](../../README.md#simulation) and
[measurement](../../README.md#measuring-qor) instructions; performance conclusions
use the built pipeline latencies and FSM schedules.

Standalone [paired-path](paired_path_tb.py) and
[MAC/component](mac_components_tb.py) testbenches also exist for focused debugging.
The native paired-path modes check the 256-bit MAC, authentication framing, and
tag append/strip paths. The hardware-style modes check the 128-bit MAC (`mac`:
every length from 1 to 20 blocks, alone and back to back with different keys,
gaps and stalls on every interface, several contexts finishing at once, the RFC 8439
vectors), its body pipeline, the arithmetic, and the 256-bit MAC's shared compute
units (`sharing`). Both cover backpressure and use independent reference results.

[Functional coverage](../../README.md#functional-coverage) records which MAC
lane takes each packet's final pair (`cover.poly.final_lane*`) and whether a
packet has fewer pairs than lanes. The lane count follows the body latency, so
a build with another latency shows its new lanes as unreached corners.

## Legacy architecture

The selectable fallback in [poly1305_legacy.py](poly1305_legacy.py) uses a single accumulator
and a private multi-cycle body per direction:

```mermaid
flowchart LR
    key["Key"] --> fsm["MAC FSM: accumulator a, r, s"]
    blocks["16-byte blocks"] --> fsm
    fsm -->|a, r, block| mcp["Body MCP: a_next = (a+c)*r mod p"]
    mcp -->|a_next| fsm
    fsm -->|final add s| tag["Authentication tag"]
```

Each block waits for the preceding accumulator result
([the legacy loop](#the-legacy-loop-one-block-at-a-time) shows the chain and
its timeline). The recorded baseline
used a five-cycle MCP plus its handshake cycle: one block every six clocks.
The automatic search starts at five but may increase the count for timing.
There is no key-precomputation initialization; finalization is the FSM's addition of
`s`. Legacy is limited to 128-bit streams and inferred multiplication, without
shared Poly1305 compute units; see the [configuration table](../../README.md#design-parameters).

### Corrections from the earlier PipelineC implementation

The Pypeline legacy fallback already includes arithmetic fixes; it is distinct
from the [original C helpers](../../../pipelinec_build/src/poly1305/poly1305.h):

- Limb multiplication retains full 128-bit products and propagates carries.
- Reduction uses the correct `0x3` mask in limb 2, folds all upper limbs, and
  subtracts the complete modulus, including its top limb, when needed.

There is also a framing difference in the old
[encrypt testbench](../../../pipelinec_build/src/chacha20poly1305/encrypt_tb.c):
it marks zero-padding in a partial final plaintext beat as valid input.
The Pypeline testbenches preserve the actual byte count, and the
[authentication formatter](../prep_auth_data/prep_auth_data.py) pads only the
MAC input while recording the unpadded length. Tags and output lengths from
those old fixtures are therefore not the expected results for this design.

## Intermediate design: duplicated MCP engines

This **unimplemented alternative** explains how staggered multi-cycle engines
could approximate an interleaved pipeline. Dispatch consecutive blocks to
separate engines, each updating one lane with the 128-bit strided recurrence
`A_j*r^L + c_i`, then use the same rotated end-of-packet combine.

```mermaid
flowchart TB
    blocks["16-byte blocks"] --> dispatch["Round-robin dispatch: one launch per cycle"]
    lanes["Lane registers: A0, A1, A2, A3"] -->|current lane and stride r^4| dispatch
    dispatch -->|cycle 0 mod 4| m0["MCP engine 0"]
    dispatch -->|cycle 1 mod 4| m1["MCP engine 1"]
    dispatch -->|cycle 2 mod 4| m2["MCP engine 2"]
    dispatch -->|cycle 3 mod 4| m3["MCP engine 3"]
    m0 -->|A0 writeback| lanes
    m1 -->|A1 writeback| lanes
    m2 -->|A2 writeback| lanes
    m3 -->|A3 writeback| lanes
    lanes -->|after final results commit| combine["Rotated weighted combine, then add s"]
    combine --> tag["Authentication tag"]
```

Four lanes are illustrative: one launch per clock requires each engine's full
transaction interval, including handshake and feedback availability, to fit within
four cycles. A six-cycle interval would need at least six engines. This duplicates
arithmetic hardware; the implemented interleaved body uses one pipeline per
arithmetic stage, with multiple operations in flight. Duplicating the original
`(a+c)*r` loop unchanged would not compute the required strided lane recurrence.

## Baseline reference

The branch's throughput work is compared with the corrected **Pypeline legacy**
MAC: 128-bit streams, a six-cycle body loop, and shared ChaCha20 at 80 MHz.
It is not a measurement of the unfixed PipelineC arithmetic. The
[README baseline appendix](../../README.md#appendix-baseline-results) retains
the recorded rates and provenance; the
[current results](../../README.md#current-results) remain separate.

Baseline area came from a synthesized performance testbench and is not directly
comparable with today's external-port hardware-top area. Clock, width, compute units,
and integration buffering also changed, so the overall gain is not an isolated
Poly1305 arithmetic comparison.
