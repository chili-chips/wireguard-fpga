<!--
SPDX-FileCopyrightText: 2026 Chili.CHIPS

SPDX-License-Identifier: BSD-3-Clause
-->

# eduBOS5

<div align="center">
  <a href="https://github.com/chili-chips/eduBOS5"><img alt="eduBOS5 logo" width="25%" src="../../../0.doc/artwork/eduBOS5.logo.png"></a>
</div>

[eduBOS5](https://github.com/chili-chips/eduBOS5) is Chili.CHIPS' compact RV32I RISC-V core (RV32IM as built here), open source under BSD-3-Clause. The master is the [eduBOS5 repo](https://github.com/chili-chips/eduBOS5), with its [docs](https://github.com/chili-chips/eduBOS5/blob/main/2.rtl/2.eduBOS5/README.md) and validation (riscv-formal, timing). The four RTL files here have the same code as eduBOS5 `81ff25e` (2026-12-31); only their footers differ.

Before major work here, check the master for a newer eduBOS5: copy the four files below unchanged and note the commit. Fixes go to the eduBOS5 repo first.

| File | |
|---|---|
| `edubos5.sv` | the core: control FSM, decode, load/store; multiply and divide (`PLUS_HW_MUL`) |
| `edubos5_alu.sv` | ALU, registered output |
| `edubos5_rf.sv` | register file: 2 read ports, asynchronous (LUT RAM) or registered (block RAM, `USE_BRAMRF`), 1 synchronous write port |
| `edubos5_pkg.sv` | common types and opcodes |

## In this SOC

eduBOS5 is the default CPU, PicoRV32 the alternative; the hardware check is pending. Its stores now wait for `dmem_rdy`, and the RTL [`UART_BUS_STRESS`](../../../4.sim/README.md#uart-bus-master-test-uart_bus_stress) simulation passes with it (0 lost stores; the old core dropped 360 and failed the firmware read-back). [`soc_cpu.EDUBOS5.sv`](../soc_cpu.EDUBOS5.sv) wraps it with the ports of [`soc_cpu.PICORV32.sv`](../soc_cpu.PICORV32.sv); [`1.hw/top.filelist`](../../top.filelist) picks one of the two.

- **Harvard.** Fetch uses the IMEM read port. Data loads from IMEM space (rodata, the `.data` image) use IMEM port B, which also takes the UART program writes while the CPU is held in reset. Loads and stores to DMEM and CSR go over `soc_if`.
- **Stores wait for ready:** a store holds its request while the UART has the bus, and `soc_fabric.sv` keeps a waiting CPU request off the UART's access. On RAM and CSR a store still takes no extra cycle.
- **RV32IM.** `PLUS_HW_MUL=1` adds RV32M (`mul`, `div`, `rem`), on here: a fixed clock count for any operands. `USE_MUL17=1`: four 17-bit products, one DSP48E1 in the build. The firmware is built for `rv32im`. Any SYSTEM instruction (ecall, ebreak, csr*) halts the core. `PLUS_COUNTERS=1` would add the Zicntr counters (`rdcycle`, `rdinstret`); it is off here. The firmware reads the `csr.cycle` counter instead of `rdcycle`. The firmware's `ebreak` (hardware-ID mismatch in `main.cpp`) halts the core on purpose.
- **`halt`, `halted`:** an agent that needs the CPU's memories stops the core between two instructions ([rules](https://github.com/chili-chips/eduBOS5/blob/main/2.rtl/2.eduBOS5/README.md#stopping-the-cpu-halt-halted)). Not used here: `halt` is tied low, `halted` open. A program reload holds the CPU in reset.
- **Not used here:** `PLUS_IRQ` (interrupts: `irq_timer`, `irq_ext` tied low), `PLUS_CFU` (custom instructions: `cfu_rsp` tied to 0), `PLUS_RVC` (compressed instructions: `imem_half` open). `imem_rdy` is tied high: the IMEM answers in one clock.
- **Reset.** The PC starts at 0. sp is not set by hardware: `2.sw/boot_crt.s` sets it.
- **Core:** 2-state (`PLUS_3STG=0`), set by `top_pkg`'s `TOP_CPU_PLUS_3STG` (its pros and cons there); 1 selects the 3-state core.

QA: `bash 3.build/hw_build.openXC7/run-lint.sh` lints the default CPU (eduBOS5), `CPU=picorv32 bash 3.build/hw_build.openXC7/run-lint.sh` PicoRV32.

-----------
#### End-of-Document

--------------------
#### End of Document
