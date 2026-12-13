<!--
SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba

SPDX-License-Identifier: BSD-3-Clause
-->

# Models for checkrtl

[checkrtl](https://github.com/chipsalliance/uhdm2rtlil/tree/main/src/plugins/checkrtl) checks clock crossings on RTL. A vendor primitive or a generated core is a black box to it: a crossing into one is not seen. Here such a block gets a small plain-RTL model. The checker needs no change: it reads the model as it reads the rest of the design.

The `checkrtl` phase of [`run-lint.sh`](../run-lint.sh) puts these models in place of the black boxes, with the plugin's own pass ([`checkrtl_models`](https://github.com/chipsalliance/uhdm2rtlil/blob/main/src/plugins/checkrtl/docs/models.md), plugin `8ce297e2` or newer), after `read_slang` and before `hierarchy`:

```
checkrtl_models -dir checkrtl_models -one-clock-file checkrtl_models/one-clock.txt
```

It loads `<module>.sv` from `-dir` for each black box of that name, and makes a clocked shell of each block in `one-clock.txt`. The models came to the plugin from here: `BUFGMUX`, `BUFGMUX_CTRL`, `ODDR` and `STARTUPE2` now also ship with it. Ours take precedence (`-dir` is searched first). They are for lint only, never for synthesis or simulation of the design.

## Models

| Block | Model | What it makes visible |
|---|---|---|
| `BUFGMUX` | [`BUFGMUX.sv`](BUFGMUX.sv) | the output has the clocks of both inputs; a select from another clock |
| `BUFGMUX_CTRL` | [`BUFGMUX_CTRL.sv`](BUFGMUX_CTRL.sv) | the output has the clocks of both inputs; its select may come from any clock |
| `BUFGCTRL` | [`BUFGCTRL.sv`](BUFGCTRL.sv) | the output has the clocks of both inputs; S0, S1 may come from any clock; a clock enable from another clock. `IGNORE` is not modelled (its short pulse is no crossing) |
| `ODDR` | [`ODDR.sv`](ODDR.sv) | data or enable from another clock; an async set or reset made in logic |
| `STARTUPE2` | [`STARTUPE2.sv`](STARTUPE2.sv) | `EOS` used without a synchronizer |
| crypto core, `DSP48E1` | clocked shell, [`one-clock.txt`](one-clock.txt) | any input from another clock |

Black boxes on purpose: `BUFG` and `IBUFGDS` (the checker follows them by itself), `PLLE2_BASE` (it makes clocks), `LUT1` and `LUT2` (the TRNG's ring oscillators).

## With and without

wireguard-fpga `top`, 2026-12-03, still with `BUFGMUX`:

| | Without | With |
|---|---|---|
| Clock domains | 10 | 15 |
| Findings before waivers | 77 | 81 |
| Select of the four `BUFGMUX` (Vivado CDC-13) | not seen | 4 |
| Injected: one flop on `EOS` | missed | caught |
| Injected: core key bit from an Ethernet clock | missed | caught |
| Injected: `ODDR` data from the system clock | missed | caught |

The four selects were a real weakness: `mii_select` comes from another clock, and `BUFGMUX` can glitch when its select changes at a bad moment (UG953). `gmii_phy_if` then used `BUFGMUX_CTRL`, whose select may change at any time (UG472), and the four findings were gone (Vivado still reports CDC-13 on it: waived). Since 2026-12-12 it is a `BUFGCTRL` with `IGNORE1` high, so it can leave a stopped MII TXC: the model leaves `IGNORE` out: the short pulse it may give at a switch is no crossing, and the TX side is in reset across each switch.

`NO_CHECKRTL_MODELS=1 bash run-lint.sh checkrtl` runs without them.

## Add a model

- **One clock:** add a line `<module> <clock port>` to `one-clock.txt`. The plugin makes a shell from the ports of the black-box stub: a flop on every input and every output.
- **Anything else:** write `<module>.sv` with the same ports and parameters. It replaces the black box of that name; nothing to register or rebuild. It needs every parameter of the stub (`bb.sv` of `run-lint.sh`), even one it does not use: read_slang gives each instance all of them, and `hierarchy` rejects one the model lacks (`MSGON`, `XON` of `ODDR`).
- Add a case to `tests/`, with the findings expected without and with the model in its header.

A good model:

- samples every pin with the clock that samples it in the real block, and only then uses it;
- adds no synchronizer the block does not have: a crossing at its pins must stay a finding (the exception is a pin the vendor guarantees for any clock, as the select of `BUFGMUX_CTRL`);
- crosses between its own clocks only from a flop, through two flops;
- holds a clock enable in a latch that is open while the clock is low, not in a falling-edge flop;
- leaves out everything that changes no clock and no reset, and says so in its header.

## Tests

```bash
bash run-tests.sh    # about 2 s: yosys with the checkrtl plugin, iverilog
```

It switches `BUFGMUX.sv` 4000 times and looks for glitches, then runs each case without and with the models. "With" uses only the models of this folder (`-no-builtin`), so a model of the plugin cannot pass a test for ours. CI runs it too.

--------------------
#### End of Document
