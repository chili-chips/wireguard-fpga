<!--
SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba
SPDX-FileCopyrightText: 2026 Simon Southwell

SPDX-License-Identifier: BSD-3-Clause
-->

# Wireguard FPGA Simulation Test Bench

## Table of Contents

* [Introduction](#introduction)
* [VerilatorSimCtrl (interactive run control)](#verilatorsimctrl-interactive-run-control)
* [Selecting the soc_cpu Component](#selecting-the-soc_cpu-component)
* [_VProc_ Software](#vproc-software)
  * [Other Software Use Cases](#other-software-use-cases)
    * [Natively Compiled Application](#natively-compiled-application)
    * [RISC-V Compiled Application](#risc-v-compiled-application)
* [Building and Running Code](#building-and-running-code)
  * [Configuring ISS timing model](#configuring-iss-timing-model)
  * [Running ISS code](#running-iss-code)
  * [RTL-Only Simulation Makefile](#rtl-only-simulation-makefile)
    * [UART bus master test](#uart-bus-master-test-uart_bus_stress)
    * [UART session test](#uart-session-test-uart_sop_test)
    * [Reboot test](#reboot-test-uart_reboot_test)
    * [Preload test](#preload-test-uart_preload_test)
  * [Sanity and regression](#sanity-and-regression)
  * [JanusHDL](#janushdl)
* [Debugging Code](#debugging-code)
  * [Natively Compiled Code](#natively-compiled-code)
  * [ISS Software](#iss-software)
* [The mem_model Co-Simulation Sparse Memory Model](#the-mem_model-co-simulation-sparse-memory-model)
* [Driving the Wireguard Logic Ethernet Ports](#driving-the-wireguard-logic-ethernet-ports)
  * [udpIpPg Software](#udpippg-software)
  * [System-Level Ethernet Simulation](#system-level-ethernet-simulation)
    * [PCAP replay/record quickstart](#pcap-replayrecord-quickstart-vusermainpcap)
* [HAL](#hal)
* [End-to-end WireGuard test](#end-to-end-wireguard-test)
* [Simulation speed](#simulation-speed)
  * [Verilator threads](#verilator-threads)
* [Tool Versions](#tool-versions)
  * [Local changes](#local-changes)
  * [Timescale, delays and the UART](#timescale-delays-and-the-uart)
* [References](#references)

## Introduction

The Wireguard FPGA test bench aims to have a flexible approach to simulation which allows a common test environment to be used whilst selecting between alternative CPU components, one of which uses the [_VProc_ virtual processor](https://github.com/wyvernSemi/vproc) co-simulation element. This allows simulations to be fully HDL, with a RISC-V processor RTL implementation (eduBOS5 or PicoRV32), or to co-simulate software using the virtual processor, with a significant speed up in simulation times.

The _VProc_ component is wrapped up into an [`soc_cpu.VPROC`](models/README.md#soc_cpuvproc) component with identical interfaces to the RTL. Some conversion logic is added to this BFM to convert between _VProc_'s generic memory mapped interface and the <tt>soc_if</tt> defined interface. This is very lightweight logic, with less than ten combinatorial gates to match the control signals. In addition, the <tt>soc_cpu.VPROC</tt> component has a [<tt>mem_model</tt>](models/cosim/README.md) component instantiated. This is a 'memory port' to the [<tt>mem_model</tt>](https://github.com/wyvernSemi/mem_model) C software implementation of a sparse memory model, allowing updates to the RISC-V program, if using the rv32 RISC-V ISS model ([see below](#risc-v-compiled-application)). The diagram below shows a block diagram of the test bench HDL.

<div align="center">
<img src="https://github.com/user-attachments/assets/98cb3a19-11c7-4470-a4e1-41c503429e14" width=800>
</div>

The diagram shows the Wireguard FPGA top level (<tt>top</tt>) with <tt>soc_cpu.VPROC</tt> as one of three possible <tt>soc_cpu</tt> components:

- The IMEM write port goes to the UART for program updates. The <tt>soc_if</tt> of <tt>soc_cpu.VPROC</tt> goes to the interconnect fabric (<tt>soc_fabric</tt>), as for the two RTL CPUs.
- Around <tt>top</tt>, the test bench has a UART driver (<tt>bfm_uart</tt>) and drives the four GMII interfaces with `bfm_ethernet`, based on the [_udpIpPg_](https://github.com/wyvernSemi/udpIpPg) GMII VProc VIP (RGMII support removed: the design uses GMII).
- MDIO slave models answer the PHY MDIO accesses and read and write allocated _VProc_ memory, for the _VProc_ `soc_cpu` code. Each access is logged with the name of its Clause 22 register.
- The test bench generates the GMII clocks and the board reset for <tt>clk_rst_gen</tt>; the PLL models make the system and Ethernet clocks.
- The keys go through <tt>debounce</tt>, which in simulation samples every 16 clocks (<tt>KEY_SAMPLE_CLKS</tt> in <tt>soc_pkg</tt>), not every 4 ms.

## VerilatorSimCtrl (interactive run control)

What it does:
- Interactive CLI inside the simulation (node 15) for `run/for/until/finish` and forces `wave.fst` flush so the waveform viewer sees fresh samples without restarting.
- Opens the waveform in [WaveCrux](https://wavecrux.app) (`WAVECRUX` in `MakefileVProc.mk`; under WSL its Windows `.exe` works). Then File > Open `wave.GMII.wavecrux` (`WAVESESSION`) for the Ethernet decoders; the other `wave.*.wavecrux` sessions show the CPU bus, CSRs, UART and GPIO.

- Reload the waveform in the viewer (WaveCrux: File > Reload) to see new samples, then zoom to the latest time.

How to enable:
- Pass `DISABLE_SIM_CTRL=0`, e.g.:  
  `make -f MakefileVProc.mk BUILD=ISS DISABLE_SIM_CTRL=0 rungui`
- `DISABLE_SIM_CTRL=1` disables it (default). Instance is in `tb.sv` (node 15).

Key commands at the `VerSimCtrl>` prompt:
- `run for <N> <units>` (e.g., `run for 100 ns`, `run for 500 cycles`)
- `run until <N> <units>` (e.g., `run until 5 us`)
- `continue`/`c` — same as `run`
- `finish`/`quit`/`exit` — ends simulation (`$finish`)
- Units: `ps | ns | us | ms | s | cycle(s)`; default is cycles if omitted.
- Each command flushes waves; in the viewer, reload and zoom to the end to see the new range.

## Selecting the soc_cpu Component

<tt>1.hw/top.filelist</tt> lists the RTL, including the <tt>soc_cpu</tt> files under <tt>ip.cpu</tt>. The make file variable <tt>CPU</tt> selects the CPU ([see below](#building-and-running-code)):

- <tt>CPU=vproc</tt> (default): the make file writes a local copy of <tt>top.filelist</tt> without the <tt>ip.cpu</tt> files (<tt>imem.sv</tt> included) and uses <tt>4.sim/models/soc_cpu.VPROC.sv</tt>. The VProc and mem_model HDL is in <tt>4.sim/models/cosim</tt> (<tt>tb.filelist</tt>); only <tt>verilator_sim_ctrl.sv</tt> comes from the VProc clone.
- <tt>CPU=rtl</tt>: keeps the CPU that <tt>1.hw/top.filelist</tt> lists (eduBOS5 by default) and drops <tt>soc_cpu.VPROC.sv</tt> ([RTL-Only Simulation Makefile](#rtl-only-simulation-makefile)).

## VProc Software

The VProc software consists of DPI-C code for communication and synchronisation with the simulation, for both the memory model and VProc itself. On top of this are the APIs for VProc and mem_model for use by the running code. In the case of VProc there is a low level C API) or, if preferred, a C++ API. In Wireguard, the VProc <tt>soc_cpu</tt> is node 0, and so the entry point for user software is <tt>VUserMain0</tt>, in place of <tt>main</tt>.

The _VProc_ software is compiled into `libvproc.a` from the VProc and mem_model clones ([Building and Running Code](#building-and-running-code); the models: [models/cosim](models/cosim/README.md)). The C++ API is defined in a class <tt>VProc</tt> (defined in <tt>VProcClass.h</tt>), and a constructor creates an API object, defining the node for which it is connected:

```c++
VProc (const uint32_t node);
```

For the C++ VProc API there are two basic word access methods:

```c++
    int  write (const unsigned   addr, const unsigned    data, const int delta=0);
    int  read  (const unsigned   addr,       unsigned   *data, const int delta=0);
```

For these methods, the address argument is agnostic to being a byte address or a word address, but for the Wireguard implementation these are **byte addresses**. The delta argument is unused in Wireguard, and should be left at its default value, with just the address and data arguments used in the call to these methods. Along with these basic methods is a method to advance simulation time without doing a read or write transaction.

```c++
int  tick (const unsigned ticks);
```
This method's units of the <tt>ticks</tt> argument are in clock cycles, as per the clock that the VProc HDL is connected to. An example of native test code (the original <tt>usercode/VUserMain0.cpp</tt>; today that file calls the firmware, [see below](#natively-compiled-application)):

```c++
#include "VProcClass.h"
extern "C" {
#include "mem.h"
}

static const int node    = 0;

extern "C" void VUserMain0(void)
{
    // Create VProc access object for this node
    VProc* vp0 = new VProc(node);

    // Wait a bit
    vp0->tick(100);

    uint32_t addr  = 0x10001000;
    uint32_t wdata = 0x900dc0de;

    vp0->write(addr, wdata);
    VPrint("Written   0x%08x  to  addr 0x%08x\n", wdata, addr);

    vp0->tick(3);

    uint32_t rdata;
    vp0->read(addr, &rdata);

    if (rdata == wdata)
    {
        VPrint("Read back 0x%08x from addr 0x%08x\n", rdata, addr);
    }
    else
    {   VPrint("***ERROR: data mis-match at addr = 0x%08x. Got 0x%08x, expected 0x%08x\n", addr, rdata, wdata);
    }

    // Sleep forever
    while(true)
        vp0->tick(GO_TO_SLEEP);
}
```
Note that the <tt>VUserMain0</tt> function must have C linkage as the VProc software that calls it is in C (as all the programming logic interfaces, including DPI-C, are C). The API also has a set of other methods for finer access control which are listed below, and more details can be found in the [VProc manual](https://github.com/wyvernSemi/vproc/blob/master/doc/VProc.pdf).

```c++
    int  writeByte    (const unsigned   byteaddr, const unsigned    data, const int delta=0);
    int  writeHword   (const unsigned   byteaddr, const unsigned    data, const int delta=0);
    int  writeWord    (const unsigned   byteaddr, const unsigned    data, const int delta=0);
    int  readByte     (const unsigned   byteaddr,       unsigned   *data, const int delta=0);
    int  readHword    (const unsigned   byteaddr,       unsigned   *data, const int delta=0);
    int  readWord     (const unsigned   byteaddr,       unsigned   *data, const int delta=0);

```
The other methods is this class are not, at this point, used by Wireguard. These methods can now be used to write test code to drive the <tt>soc_if</tt> bus of the <tt>soc_cpu</tt> component, and is the basic method to write test code software. As well as the VProc API, the user software can have direct access to the sparse memory model API by including <tt>mem.h</tt>, which are a set of C methods (and <tt>mem.h</tt> must be included as <tt>extern "C"</tt> in C++ code). The functions relevant to Wireguard are shown below:

```c++
void     WriteRamByte  (const uint64_t addr, const uint32_t data, const uint32_t node);
void     WriteRamHWord (const uint64_t addr, const uint32_t data, const int little_endian, const uint32_t node);
void     WriteRamWord  (const uint64_t addr, const uint32_t data, const int little_endian, const uint32_t node);
uint32_t ReadRamByte   (const uint64_t addr, const uint32_t node);
uint32_t ReadRamHWord  (const uint64_t addr, const int little_endian, const uint32_t node);
uint32_t ReadRamWord   (const uint64_t addr, const int little_endian, const uint32_t node);
```

Note that, as C functions, there are no default parameters and the <tt>little_endian</tt> and <tt>node</tt> arguments must be passed in, even though they are constant. The <tt>little_endian</tt> argument is non-zero for little endian and zero for big endian. The <tt>node</tt> argument is **not** the same as for VProc, but allows multiple separate memory spaces to be modelled, just as for VProc multiple virtual processor instantiations. For Wireguard, this is always 0. All instantiated <tt>mem_model</tt> components in the HDL have (through the DPI) access to the same memory space model as the API, and so data can be exchanged from the simulation and the running code, such as the RISC-V programs over the IMEM write interface.

Compiling co-designed application code, either compiled for the native host machine, or to run on the <tt>rv32</tt> RISC-V ISS will need further layers on top of these APIs, which will be virtualised away by that point ([see the sections below](#hal)). The diagram below summarises the software layers that make up a program running on the VProc HDL component. The "native test code" use case, shown at the top left, is for the case just described above  that use the APIs directly.

<div align="center">
<img src="https://github.com/user-attachments/assets/373676ee-f7e2-4a1a-b9b9-079ccef90c37" width=800>
</div>

### Other Software Use Cases

#### Natively Compiled Application

As well as native test code like the above, the Wireguard firmware itself is compiled for the host: that is the default build (`BUILD=DEFAULT`). <tt>MakefileVProc.mk</tt> compiles <tt>2.sw/app</tt> as C++ with <tt>main</tt> renamed <tt>fw_main</tt>, and <tt>usercode/VUserMain0.cpp</tt> calls it. Its register accesses become VProc bus cycles on the <tt>soc_if bus</tt> port of the <tt>soc_cpu</tt> component, with the addresses and byte enables of the RISC-V core ([HAL](#hal)).

#### RISC-V Compiled Application

To execute RISC-V compiled application code, the <tt>rv32</tt> instruction set simulator is used as the code running on the virtual processor. The <tt>VUserMain0</tt> program now becomes software to creates an ISS object and integrate with VProc. This uses the ISS's external memory access callback function to direct loads and stores either towards the sparse memory model, the VProc API for simulation transactions, or back to the ISS itself to handle. This ISS integration <tt>VUserMain0</tt> program is located in <tt>4.sim/models/rv32/usercode</tt>. The make file builds the ISS library (<tt>obj/rv32/librv32.a</tt>) from its sources in <tt>4.sim/models/rv32/src</tt>, which also hold its headers. Linux/WSL only: the Windows (MSYS2/mingw64) prebuilt libraries are gone. More details of the integration code and methods can be found [here](models/rv32/README.md).

The ISS supports interrupts, but these are not currently used on Wireguard. The integration software can read a configuration file, if present in the <tt>4.sim/</tt> directory, called <tt>vusermain.cfg</tt>. This allows the ISS and other features to be configured at run-time. The configuration file is in lieu of command line options and the entries in the file are formatted as if they were such, with a command matching the VUserMain program:

```
vusermain0 [options]
```
One of the options is <tt>-h</tt> for a help message, which is as shown below:
```
Usage:vusermain0 -t <test executable> [-hHebdrgxXRcI][-n <num instructions>]
      [-S <start addr>][-A <brk addr>][-D <debug o/p filename>][-p <port num>]
      [-l <line bytes>][-w <ways>][-s <sets>][-j <imem base addr>][-J <imem top addr>]
      [-P <cycles>][-x <base addr>][-X <top addr>][-V <core>]
   -t specify test executable/binary file (default test.exe)
   -B specify to load a raw binary file (default load ELF executable)
   -L specify address to load binary, if -B specified (default 0x00000000)
   -n specify number of instructions to run (default 0, i.e. run until unimp)
   -d Enable disassemble mode (default off)
   -r Enable run-time disassemble mode (default off. Overridden by -d)
   -C Use cycle count for internal mtime timer (default real-time)
   -a display ABI register names when disassembling (default x names)
   -T Use external memory mapped timer model (default internal)
   -H Halt on unimplemented instructions (default trap)
   -e Halt on ecall instruction (default trap)
   -E Halt on ebreak instruction (default trap)
   -b Halt at a specific address (default off)
   -A Specify halt address if -b active (default 0x00000040)
   -D Specify file for debug output (default stdout)
   -R Dump x0 to x31 on exit (default no dump)
   -c Dump CSR registers on exit (default no dump)
   -g Enable remote gdb mode (default disabled)
   -p Specify remote GDB port number (default 49152)
   -S Specify start address (default 0)
   -I Enable instruction cache timing model (default disabled)
   -l Specify number of bytes in icache line (default 8)
   -w Specify number of ways in icache (default 2)
   -s Specify number of sets in icache (default 256)
   -j Specify cached IMEM base address (default 0x00000000)
   -J Specify cached IMEM top address (default 0x7fffffff)
   -P Specify penalty, in cycles, of one slow mem access (default 4)
   -x Specify base address of external access region (default 0xFFFFFFFF)
   -X Specify top address of external access region (default 0xFFFFFFFF)
   -V Specify RISC-V core timing model to use (default "DEFAULT")
   -h display this help message
```
With these options the model can load an elf executable to memory directly and be set up with some execution termination conditions. Disassembly output can also be switched on and registers dumped on exit. More details of all these features can be found in the <tt>rv32</tt> [ISS manual](https://github.com/wyvernSemi/riscV/blob/main/iss/doc/iss_manual.pdf).

Specific to the Wireguard project is the ability to specify the region where memory loads and stores will make external simulation transactions rather than use internal memory modelling or peripherals, using the <tt>-x</tt> and <tt>-X</tt> options. This is useful to allow access to the CSR registers in the HDL whilst mapping all of the memory internal using the sparse C memory model of <tt>mem_model</tt>. The cache model can be enabled with the <tt>-I</tt> option and the cache configured. The <tt>-l</tt> option specifies the number of bytes in a cache line, which can be 4, 8 or 16. The number of ways is set with <tt>-w</tt> and can be either 1 or 2, and the number of sets is specified with the <tt>-s</tt> options and can be 128, 256, 512 or 1024. The Wireguard project also has the option to load a raw binary file to memory in place of reading an ELF file. The <tt>-B</tt> selects this mode (with the <tt>-t</tt> still specifying the file name), and the load address can be changed from 0 with the <tt>-L</tt> option. A set of pre-configured timing models can be specified with the <tt>-V</tt> option. The argument must be one of the following:

* DEFAULT
* PICORV32
* EDUBOS5STG2
* EDUBOS5STG3
* IBEXMULSGL
* IBEXMULFAST
* IBEXMULSLOW

This reflects the available models as detailed in the _Configuring ISS timing model_ section below.

## Building and Running Code

A <tt>MakefileVProc.mk</tt> file is provided in the <tt>4.sim/</tt> directory to compile the user *VProc* software, for both the `soc_cpu` and _udpIpPg_ components, and to build and run the test bench HDL. The make file will compile all the user code or, where an ISS build is selected (see make file variables below) the provided `soc_cpu` user code that's the _rv32_ ISS integration software. By default, the make file will compile the firmware in <tt>2.sw/app</tt>, with the <tt>VUserMain0.cpp</tt> that calls it, for `soc_cpu` and `VUserMainUdp.cpp` for _udpIpPg_ located in <tt>4.sim/usercode</tt>, but the directory and list of files to compile can be specified on the command line (see below). The `VUserMainUdp.cpp` file contains the `VUserMain<n>` entry points for all four instantiated _udpIpPg_ modules (nodes 1 to 4). `USER_C` lists extra files linked beside the firmware: `VUserMain0.cpp` is always added, so do not list it. The `UDP_C` variable lists the files for the Ethernet components. The location of the source files is in the variable `USRCODEDIR`, which may also be altered. Any modifications can be done to the make file itself, or on the command line. E.g., to add a file:

```
make -f MakefileVProc.mk USER_C="MyTest1Class.cpp"
```

If many variants of software build are required then either scripts can be constructed with the various command line variable modification calls to `make` or other make files which set these variables and call the common make file. This is useful in managing source code for multiple tests located in different directories, compiling for ISS (perhaps also calling the RISC-V application build), or for compiling application code natively which will have a different set of source files.

The user software is compiled into a local static library, <tt>libuser.a</tt>, which is linked to the simulation code within Verilator along with <tt>libvproc.a</tt>. The make file builds <tt>libvproc.a</tt> with *VProc*'s own Verilator make file: *VProc*, *mem_model*, the VerilatorSimCtrl node and, with <tt>BUILD=ISS</tt>, the ISS integration code. It clones *VProc* and *mem_model* next to the repository, one directory per version (<tt>../../vproc-ae80e5b5-&lt;patch sha&gt;</tt>, <tt>../../mem_model-c7b9c62</tt>; the VProc directory also names the hash of its patch), and takes their C headers from there. Neither library is tracked. A change of <tt>CPU</tt>, <tt>BUILD</tt>, the model versions, <tt>ISS_BUS_CREDIT</tt>, <tt>USER_C</tt>, <tt>UDP_C</tt>, <tt>WG_E2E</tt> or <tt>WG_TIME_SCALE</tt> deletes the objects and both libraries (stamp file <tt>obj/.build</tt>), so DEFAULT and ISS builds cannot mix. The HDL for these models is in <tt>4.sim/models/cosim</tt>, at the same versions. <tt>models/cosim/lib/libcosimlnx.a</tt> and <tt>models/cosim/include</tt> are not used by the build.

The <tt>MakefileVProc.mk</tt> make file has a target <tt>help</tt>, which produces the following output:

```
make -f MakefileVProc.mk help          Display this message
make -f MakefileVProc.mk               Build C/C++ and HDL code without running simulation
make -f MakefileVProc.mk run           Build and run batch simulation
make -f MakefileVProc.mk rungui/gui    Build and run GUI simulation
make -f MakefileVProc.mk clean         clean previous build artefacts

Command line configurable variables:
  USER_C:           extra user source files for libuser; BUILD=DEFAULT adds VUserMain0.cpp itself, do not list it (default blank)
  USRCODEDIR:       directory containing user source code (default $(CURDIR)/usercode)
  OPTFLAG:          Optimisation flag for VProc code (default -g)
  TIMINGOPT:        Verilator timing flags (default --timing)
  TRACEOPTS:        Verilator trace flags (default --trace-fst --trace-structs)
  TOPFILELIST:      RTL file list name (default top.filelist)
  SOCCPUMATCH:      string to match for soc_cpu filtering in h/w file list (default ip.cpu)
  USRSIMOPTS:       additional Verilator flags, such as setting generics (default blank)
  WAVESESSION:      WaveCrux session to open after make gui (default wave.GMII.wavecrux)
  WAVECRUX:         WaveCrux program (default wavecrux; a Windows .exe works under WSL)
  BUILD:            Select build type from DEFAULT or ISS (default DEFAULT)
  CPU:              vproc (VProc soc_cpu) or rtl (the RTL soc_cpu in 1.hw/top.filelist) (default vproc)
  SW_MAIN:          CPU=rtl: the firmware's main.cpp folder, built into obj/sw_build (default blank: 2.sw/app)
  FW_BIN:           CPU=rtl: run this main.bin, not built (default blank: build SW_MAIN)
  CROSS:            CPU=rtl: RISC-V toolchain prefix (default riscv-none-elf- if on PATH, else riscv64-unknown-elf-)
  SIM:              verilator or janushdl; janushdl has the run target only (default verilator)
  XPROP:            SIM=janushdl: merge (an if or case on X takes both ways, listed at the end) or standard (default merge)
  JHDL_FLAGS:       SIM=janushdl: more jhdl options (default --strict: code IEEE 1800 forbids is an error)
  TIMEOUTUS:        Test bench timeout period in microseconds (default 50000)
  SEED:             random start values of registers without a reset: <n> repeats a run, off starts them at 0 (default another one each run)
  DISABLE_SIM_CTRL: Disable/enable Verilator simulation control (default disabled)
  ISS_BUS_CREDIT:   BUILD=ISS: 1 for bus credit and no fetch/load wait states (default 1)
  UART_TICK_CLKS:     UART time base in clocks-1; 0 = 80x the hardware speed (a bit in 8.68 clocks), 79 = hardware (default 0)
  FLASH_HALF_CLKS:    the flash's SCK, clocks per half period; 2 = 20 MHz (the least), 4 = hardware, 10 MHz (default 2)
  TRACE:            0: no waveform, faster (default 1; 0 with WG_E2E=1)
  WG_E2E:           1: the end-to-end WireGuard test, usercode/VUserMainWg.cpp (default 0)
  FLASH_INIT:       the configuration flash's $readmemh image at time 0 (default blank: erased)
  WG_TIME_SCALE:    WG_E2E=1: the firmware's WireGuard timers this many times faster (default 20000)
  RUN_DIR:          a folder below this one for the build and the run (default blank: this one)
  NPROC:            jobs of the generated C++ build (default all the cores)
```

By default, without a named target, the simulation executable will be built but not run. With a <tt>run</tt> target, the simulation executable is built and then executed in batch mode. To fire up waveforms after the run, a target of <tt>rungui</tt> or <tt>gui</tt> can be used. A target of <tt>clean</tt> removes all intermediate files of previous compilations.

The make file has a set of variables (with default settings) that can be overridden on running <tt>make</tt>. E.g. <tt>make VAR=NewVal</tt>. The help output shows these variables with brief descriptions. Entries with multiple values should be enclosed in double quotes. By default the firmware is built for the host, but if <tt>BUILD</tt> is set to <tt>ISS</tt>, then the rv32 ISS and VProc program is compiled: node 0 is the ISS, and the <tt>USER_C</tt> files are still linked.

The <tt>USER_C</tt> and <tt>USRCODEDIR</tt> make file variables add user source files and change where the user code is located. Node 0's code stays <tt>VUserMain0.cpp</tt> (the firmware) or the ISS; replacing it needs a change to <tt>MakefileVProc.mk</tt>. By default, the VProc code is compiled for debugging (<tt>-g</tt>), but this can be overridden by changing <tt>OPTFLAG</tt>. The trace and timing options can also be overridden to allow a faster executable. The Wireguard <tt>top.filelist</tt> filename can be overridden to allow multiple configurations to be selected from, if required. The processing of this file to remove the listed <tt>soc_cpu</tt> HDL files is selected on a pattern (<tt>ip.cpu</tt>) but this can be changed using <tt>SOCCPUMATCH</tt>. If any additional options for Verilator are required, then these can be added to <tt>USRSIMOPTS</tt>. WaveCrux is selected with <tt>WAVECRUX</tt>, and the session it suggests with <tt>WAVESESSION</tt>.

The simulation ends when the test is done: the last receiving UDP node (<tt>VUserMainUdp.cpp</tt>: both frames in and checked, see [below](#system-level-ethernet-simulation); <tt>VUserMainPcap.cpp</tt>: every replayed frame in) sets the _udpIpPg_ halt, and <tt>tb.sv</tt> stops 10 us later. <tt>TIMEOUTUS</tt>, in microseconds, is the time limit for a test that never finishes. Some example commands using the make file are shown below:

```
make -f MakefileVProc.mk run                                                   # Build and run the firmware natively (usercode/VUserMain0.cpp calls it)
make -f MakefileVProc.mk                                                       # Build but don't run default code
make -f MakefileVProc.mk USER_C="test1.cpp subfuncs.cpp" USRCODEDIR=test1 run  # Also link test1.cpp and subfuncs.cpp from test1/
make -f MakefileVProc.mk BUILD=ISS gui                                         # Build and run ISS simulation and show waves
make -f MakefileVProc.mk clean                                                 # Clean all intermediate files
```

### Configuring ISS timing model

Configuration of the timing model can done from the supplied integration code in <tt>VUserMain0.cpp</tt>. The main <tt>pre_run_setup()</tt> function, in <tt>VUserMain0.cpp</tt>, creates an <tt>rv32_timing_config</tt> object (<tt>rv32_time_cfg</tt>) which has an <tt>update_timing</tt> method that takes a pointer to the iss object and an enumerated type to select the model to use for the particular core timings required. This second argument is selected from one of the following:

* <tt>rv32_timing_config::risc_v_core_e::DEFAULT&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;</tt> : Default timing values
* <tt>rv32_timing_config::risc_v_core_e::PICORV32&nbsp;&nbsp;&nbsp;&nbsp;</tt> : picoRV32 timings
* <tt>rv32_timing_config::risc_v_core_e::EDUBOS5STG2&nbsp;</tt> : 2 stage eduBOS5
* <tt>rv32_timing_config::risc_v_core_e::EDUBOS5STG3&nbsp;</tt> : 3 stage eduBOS5
* <tt>rv32_timing_config::risc_v_core_e::IBEXMULSGL&nbsp;&nbsp;</tt> : IBEX single cycle multiplier
* <tt>rv32_timing_config::risc_v_core_e::IBEXMULFAST&nbsp;</tt> : IBEX fast multi-cycle multiplier
* <tt>rv32_timing_config::risc_v_core_e::IBEXMULSLOW&nbsp;</tt> : IBEX slow multi-cycle multiplier

As detailed in the _RISC-V Compiled Application_ section above, the ISS can be configured via the <tt>vusermain.cfg</tt> file using the <tt>-V</tt> option.

### Running ISS code

When the test bench is built for the rv32 ISS, the actual 'user' application code is run on the RISC-V ISS model itself, and is compiled using the normal RISC-V GNU toolchain to produce a binary file that the ISS can load and run. As described above, the code that is run is selected with the <tt>vusermain.cfg</tt> file and the <tt>-t</tt> option. The various flags configure the ISS and determines when the ISS is halted (if at all). An example assembly file is provided in <tt>4.sim/models/rv32/riscvtest/main.s</tt> (as well as a pre-compiled <tt>main.bin</tt>). This assembly code reproduces the functionality of the example <tt>VUserMain0.cpp</tt> program discussed previously, writing to memory, reading back and comparing for a mismatch. The example assembly code is compiled with:

```
cd models/rv32/riscvtest && bash rv_asm.sh    # RISCV_PREFIX=riscv-none-elf- for the xPack toolchain
```
In this instance, the code is set to compile to use the MAFDC extensions (maths, atomic, float, double and compressed). To run this code the <tt>vusermain.cfg</tt> is set to:

```
vusermain0 -x 0x10000000 -X 0x20000000 -rEHRca -t ./models/rv32/riscvtest/main.bin
```
This sets the address region that will be sent to the HDL <tt>soc_cpu</tt> bus to be between byte addresses 0x10000000 and 0x1FFFFFFF. All other accesses will use the direct memory model's API, with no simulation transactions. The next set of options turn on run-time disassembly (<tt>-r</tt>), exit on <tt>ebreak</tt> (<tt>-E</tt>) or unimplemented instruction (<tt>-H</tt>), dump registers (<tt>-R</tt>) and CSR register (<tt>-c</tt>) and display the registers in ABI format (<tt>-a</tt>). The pre-compiled example program binary is then selected with the <tt>-t</tt> option. Of course, many of these options are not necessary and, for example, the output flags (<tt>-rRca</tt>) can be removed and the program will still run correctly. In the <tt>4.sim/</tt> directory, using <tt>make</tt> to build and run the code gives output like this (captured with older Verilator and VProc versions):

```
$make -f MakefileVProc.mk BUILD=ISS run
- V e r i l a t i o n   R e p o r t: Verilator 5.024 2024-04-05 rev v5.024-42-gc561fe8ba
- Verilator: Built from 2.145 MB sources in 40 modules, into 0.556 MB in 20 C++ files needing 0.001 MB
- Verilator: Walltime 0.298 s (elab=0.020, cvt=0.087, bld=0.000); cpu 0.000 s on 1 threads; alloced 14.059 MB
Archive ar -rcs Vtb__ALL.a Vtb__ALL.o
VInit(0): initialising DPI-C interface
  VProc version 1.11.4. Copyright (c) 2004-2024 Simon Southwell.
                   0 TOP.tb.error_mon (0) - ERROR_CLEARED

  ******************************
  *   Wyvern Semiconductors    *
  * rv32 RISC-V ISS (on VProc) *
  *     Copyright (c) 2024     *
  ******************************

00000000: 0x00001197    auipc     gp, 0x00000001
00000004: 0x0101a183    lw        gp, 16(gp)
00000008: 0x0001a103    lw        sp, 0(gp)
0000000c: 0x10001237    lui       tp, 0x00010001
00000010: 0x00222023    sw        sp, 0(tp)
00000014: 0x00022283    lw        t0, 0(tp)
00000018: 0x00229663    bne       t0, sp, 12
0000001c: 0x00004505'   addi      a0, zero, 1
0000001e: 0x00004501'   addi      a0, zero, 0
00000020: 0x05d00893    addi      a7, zero, 93
00000024: 0x00009002'   ebreak
    *

Register state:

  zero = 0x00000000   ra = 0x00000000   sp = 0x900dc0de   gp = 0x00001000
    tp = 0x10001000   t0 = 0x900dc0de   t1 = 0x00000000   t2 = 0x00000000
    s0 = 0x00000000   s1 = 0x00000000   a0 = 0x00000000   a1 = 0x00000000
    a2 = 0x00000000   a3 = 0x00000000   a4 = 0x00000000   a5 = 0x00000000
    a6 = 0x00000000   a7 = 0x0000005d   s2 = 0x00000000   s3 = 0x00000000
    s4 = 0x00000000   s5 = 0x00000000   s6 = 0x00000000   s7 = 0x00000000
    s8 = 0x00000000   s9 = 0x00000000  s10 = 0x00000000  s11 = 0x00000000
    t3 = 0x00000000   t4 = 0x00000000   t5 = 0x00000000   t6 = 0x00000000

CSR state:

  mstatus    = 0x00003800
  mie        = 0x00000000
  mvtec      = 0x00000000
  mscratch   = 0x00000000
  mepc       = 0x00000000
  mcause     = 0x00000000
  mtval      = 0x00000000
  mip        = 0x00000000
  mcycle     = 0x0000000000000037
  minstret   = 0x000000000000000b
  mtime      = 0x0006263f2bfc6bcf
  mtimecmp   = 0xffffffffffffffff
Exited running ./models/rv32/riscvtest/main.bin
- tb.sv:...: Verilog $finish
```
Note that the disassembled output is a mixture of 32-bit and compressed 16-bit instructions, with the compressed instruction hexadecimal values shown followed by a <tt>'</tt> character and the instruction heximadecimal value in the lower 16-bits. Unlike for the native compiled code use cases, unless the HDL has changed, the test bench does not need to be re-built when the RISC-V source code is changed or a different binary is to be run, just the RISC-V code is re-compiled or the <tt>vusermain.cfg</tt> updated to point to a different binary file.

### RTL-Only Simulation Makefile

`CPU=rtl` keeps the real `soc_cpu` RTL that `1.hw/top.filelist` selects (PicoRV32 or eduBOS5), running the firmware. VProc then only drives the sim control and the UDP/IPv4 BFMs (nodes 1-4). `MakefileVProc.mk` builds the firmware from source (`3.build/MakefileSW SW_BLD=obj/sw_build`) whenever a `2.sw` source, `MakefileSW` or `soc_pkg.sv` changes, so the run tests the code as it is, not the committed `3.build/sw_build` image, and never writes that image. `SW_MAIN=<folder>` builds another `main.cpp` (a test firmware), `FW_BIN=<main.bin>` runs a ready image, `CROSS=<prefix>` picks the RISC-V gcc (default the xPack `riscv-none-elf-` if on `PATH`, as CI, else `riscv64-unknown-elf-`). The program is not compiled in: `MakefileVProc.mk` turns `main.bin` into `obj/imem.INIT.hex`, and `imem.sv` reads it at time 0 (`$readmemh`, `tb.sv` `IMEM_INIT_FILE`). So a firmware rebuild leaves the Verilator C++ unchanged (all ccache hits). Synthesis and lint keep the default, `imem.INIT.vh` built in. `4.sim/Makefile` is a short wrapper for it:

| Command | Does |
|---|---|
| `make sim` | `make -f MakefileVProc.mk CPU=rtl run` |
| `make wave` | the same, then WaveCrux (`gui`) |
| `make clean` | clean |

All `MakefileVProc.mk` variables apply, e.g. `make sim TIMEOUTUS=7000`.

The RTL eduBOS5 runs the pipeline `top_pkg` sets (`TOP_CPU_WAIT4REGS`, 0: 2 stages); `make sim USRSIMOPTS="-GCPU_WAIT4REGS=1"` runs the 3-stage one (a `tb.sv` parameter; like any `-G`, after `make clean`; with `SIM=janushdl`: `-gCPU_WAIT4REGS=1`).

#### UART bus master test (`UART_BUS_STRESS`)

The UART can master the bus (`busw`/`busr`, [5.test](../5.test)) while the CPU runs, so the two share `soc_fabric`. Before the fix, eduBOS5 stores did not wait for ready and were lost, and a waiting CPU request reached DMEM/CSR with the UART's address. The test drives that collision:

- `bfm_uart` sends `UART_BUS_STRESS_N` bus writes to DMEM and checks each landed (a `tb` parameter, 0 = off: `-GUART_BUS_STRESS_N=16`).
- [`models/chk_uart_bus.sv`](models/chk_uart_bus.sv) flags a CPU store that leaves the bus before ready, and a CPU request reaching DMEM/CSR while the UART has the bus. It counts collisions: no collision fails the test, as it proves nothing.
- The [`store_stress`](../2.sw/tests/store_stress) firmware stores to DMEM back to back (words and bytes) and checks them, so most UART writes collide with a store.
- The block bench [`rtl/uart_bus`](rtl/uart_bus/tb.sv) holds a CPU request on the bus past a UART write: the write must wait for its grant and land once, or answer `C_TOUT` (`run-sanity.sh`).

```
cd 4.sim && make sim SW_MAIN=../2.sw/tests/store_stress TIMEOUTUS=7000 USRSIMOPTS="-GUART_BUS_STRESS_N=4"
```

`SW_MAIN` builds that firmware into `obj/sw_build`; the tracked `3.build/sw_build` images stay as they are.

It ends with `CHK_UART_BUS: PASS` or `FAIL`.

#### UART session test (`UART_SOP_TEST`)

`tb.sv` parameters, set with Verilator `-G`: `UART_SOP_TEST=1` runs three checks in `bfm_uart` after the routes, before the UDP senders go; `UART_TIMEOUT_LOG2` shortens the UART's bus-master timeout (`top`, default 21, about 2.1 s) to fit a short run.

- A stray SOP (`0x12`): the CPU must keep the bus. With no command, the UART ends the wait after its timeout, with no `C_TOUT` (the console has the TX); with a byte that is no command next (Ctrl-A), at once. The Ctrl-A must reach the console's RX FIFO, the SOPs must not.
- One UART read of `csr.gpio`: the CSR block must see exactly one read, so a register with a read side effect (`uart.rx.data`, `trng.data`) loses nothing, and no byte of the session may reach the console's RX FIFO.
- The same read after a stray SOP, its SOP 3/4 of the timeout later and its command half a timeout after that: the second SOP restarts the wait, and the session must work as without the stray SOP.

```
cd 4.sim && make -f MakefileVProc.mk CPU=rtl run USRSIMOPTS="-GUART_SOP_TEST=1 -GUART_TIMEOUT_LOG2=13"
```

Each check prints `UART_SOP_TEST: ... PASS` or `FAIL`; `run-sanity.sh` runs it.

#### Reboot test (`UART_REBOOT_TEST`)

`-GUART_REBOOT_TEST=1` checks that no cryptokey entry survives `reboot` ([#86](https://github.com/chili-chips/wireguard-fpga/issues/86)), a hand-made encrypt route only as a drop route, and that the saved configuration does ([#4](https://github.com/chili-chips/wireguard-fpga/issues/4)). It needs the RTL CPU: VProc parks on `reboot`. After the UDP test, at the firmware's prompt, `bfm_uart` sets entry 5 over the console (`config cryptokeys`: addresses, ports, both ids and both keys), two routes (`config routes`: route 10 encrypts to entry 5, a hand-made encrypt route; route 11 is plain) and the network (`config network`: eth2 192.168.50.1/24, a new MAC), then types `save`: "Saved: copy A, sequence 1", and route 10 saved as a drop route. It reads the entry's 32 words, the routes' valid bits, eth1's MAC, eth2's address and WireGuard's address and port back over the UART bus, in one session. Then it types `reboot`. `reboot()` waits for the flash, as before. The entry's valid bit (word 0 bit 24, [#105](https://github.com/chili-chips/wireguard-fpga/issues/105)) must read back set, as `config cryptokeys` sets it with a key. Once the new boot has written the table's last word (entry 63, word 31: `ck_reset` done) and prompted again, the entry must read back all zeros (valid clear), route 10 a drop route (valid, encrypt, entry 0: no keys, so its traffic is dropped, never sent in clear), routes 11, 0, 1 and 63 valid (as saved), the MAC and the addresses as saved, and the console must say "Configuration: from the flash, copy A, sequence 1". Then a boot with no saved configuration: route 10 on entry 5 again (`config routes`), `erase config`, `reboot`: `ck_reset` alone must leave route 10 a drop route (valid, encrypt, entry 0), never invalid (its traffic would then take a route in clear), route 11 valid, and the console "No saved configuration". No WireGuard key: no X25519 on the RTL CPU. LED1 cannot mark the second boot: a restart of the CPU alone leaves it on. The run ends after the checks, at 42.1 ms: the reboot waits for the first boot's flash work, and the second boot clears the table 1.0 ms after the command. Without a waveform (`TRACE=0`) it takes about 15 min with the build.

It prints `UART_REBOOT_TEST: PASS` or `FAIL`. Too long for `run-sanity.sh`; `run-regression.sh` runs it (`cosim-reboot`), next to `cosim-e2e`, so the regression takes no longer.

```
cd 4.sim && make -f MakefileVProc.mk CPU=rtl TRACE=0 run USRSIMOPTS="-GUART_REBOOT_TEST=1"
```

#### Preload test (`UART_PRELOAD_TEST`)

`-GUART_PRELOAD_TEST=1` with `FLASH_INIT=<image>` checks that a saved configuration is restored at boot ([#4](https://github.com/chili-chips/wireguard-fpga/issues/4)). The flash model (`spi_flash_model.sv`, 32 KiB in `tb.sv`) starts with the image: `2.sw/tests/config`'s `make preload` writes `build/flash_preload.hex`, copy A of a record made by `config.c` itself (generated, not checked in): a key pair (private key bytes 0xA0 ..), peers 5 (key 0xB0 .., a preshared key, keepalive 25 s) and 2 (key 0xD0 ..), saved from entries 1 and 2, the UDP test's routes 0, 1 and 63 (its default route last, [#118](https://github.com/chili-chips/wireguard-fpga/issues/118)), encrypt routes 10 (to peer 5) and 12 (to peer 2), a plain route 11, a hand-made encrypt route 13 (saved as a drop route), eth3 192.168.30.1/24 with WireGuard on it, UDP port 51999. The boot adds the peers in number order: peer 2 gets entry 1, peer 5 entry 2, so a route that named the entry, not the peer, would point at the wrong peer. At the prompt, `bfm_uart` reads over the UART bus: route 10 on entry 2, route 12 on entry 1, route 13 on entry 0, all encrypt; routes 11, 0, 1 and 63 valid; eth3's address and WireGuard's address and port as saved; then `wg show`: our public key with "(saved)", both peers on their entries, peer 5's keepalive. With `-GUART_PRELOAD_TEST=2` and `flash_full.hex`, the full image: 63 peers (peer 5 saved from entry 1, peers 1 to 4 from entries 2 to 5) and routes 3 to 62 encrypt to peers 3 to 62 (63 is the default route); after the boot peer n is on entry n, so route 3's peer index must be 3, not the 4 it was saved from; `wg show` lists the 63 peers (`TIMEOUTUS=120000`: the boot and that output take longer than the default). It prints `UART_PRELOAD_TEST: PASS` or `FAIL`, and when LED1 came. `run-regression.sh` runs both (`cosim-preload`, about 5 min with the build; `cosim-preload-full`, about 7 min; `run-regression.sh` estimates at `JOBS=8`).

```
cd 2.sw/tests/config && make preload
cd 4.sim && make -f MakefileVProc.mk CPU=rtl TRACE=0 run USRSIMOPTS="-GUART_PRELOAD_TEST=1" \
  FLASH_INIT=../2.sw/tests/config/build/flash_preload.hex
```

**Boot time** (LED1 on: the data plane up; RTL CPU, the co-simulation's 80 MHz, the flash's SCK at 20 MHz: `FLASH_HALF_CLKS` 2, the hardware's 10 MHz):

| Flash | LED1 now | before the speed-up | |
|---|---|---|---|
| empty | 2.23 ms | 2.26 ms | the first boot of `cosim-reboot`; 1.09 ms before #4 (`wg_session_init`, 32 KB of state wiped, now comes before the data plane: 1.1 ms) |
| typical (`flash_preload.hex`: a key, 2 peers, 7 routes, 462 bytes) | 4.26 ms | 5.41 ms | |
| full (`flash_full.hex`: a key, 63 peers, 64 routes, 6,844 bytes) | 25.8 ms | 48.0 ms | the CPU's work: the payload read and CRC'd twice (check, then apply), 2 x 0.7 M cycles; the peers 0.4 M |

The speed-up (#4): the payload read four bytes a CPU access with SCK running on (`csr.flash.tx4`, `flash_spi.sv`), the CRC a byte a step (a 256-word table, not 16), the peers' cookie keys (a BLAKE2s each) made on first use, not at boot, and the saved routes written under one pause. In the co-simulation the flash's SCK runs at 20 MHz (`MakefileVProc.mk` `FLASH_HALF_CLKS` 2, a top parameter; the least `flash_spi` takes); the board keeps 10 MHz. The rest is the CPU's: what is left of a full boot is the two passes over the payload and the 63 peers.


### Sanity and regression

`bash run-sanity.sh` (about 8 min, after every change: the RTL-CPU co-simulation about 5 min, its build most of it) runs the firmware's host tests, `3.build/check-image-secrets.sh` (no key in the firmware image, #4), the data-path block benches and the co-simulation with the RTL CPU. `bash run-regression.sh` (before a push; about 13.5 min side by side at the default `JOBS`, about 42 min with `JOBS=1`) runs the sanity set, then the other benches, the DPE throughput (`make perf`: it fails when encrypt, decrypt or mixed 1420-byte packets take more clocks per frame than 101, 101 and 101, or 20-byte ones more than 10.5, 10.5 and 9.4), simulators, the VProc-CPU co-simulation, the UART bus stress, the [reboot test](#reboot-test-uart_reboot_test) (`cosim-reboot`, about 10 min at `JOBS=4`, beside `cosim-e2e`), the [preload test](#preload-test-uart_preload_test) (`cosim-preload`), the [PCAP replay](#pcap-replayrecord-quickstart-vusermainpcap) (`cosim-pcap`, about 5 min, the firmware on the ISS; `cosim-pcap-host`, about 7.5 min, the firmware compiled for the host) and the [end-to-end WireGuard test](#end-to-end-wireguard-test). Both print one line per run, keep logs in `4.sim/logs/`, and exit 1 if any run fails. Run them in a local copy: the co-simulation builds in `4.sim`.

`run-regression.sh` runs side by side, `JOBS` at a time (`-j N` or `JOBS=N`; default half the cores, at most one run per 3 GB of free memory), the longest first (by the last passes' times in `logs/regression/.times`, else estimates, so `cosim-e2e` starts first on a fresh copy too), each in a folder of its own with its share of the cores (`NPROC`; `sanity` up to 2 slots, `cosim-e2e` 3 of 8): a bench in `rtl/<bench>/output-<name>/` (`make OUT=`), a co-simulation in `logs/regression/<name>/` (`make -f MakefileVProc.mk RUN_DIR=`, a folder below `4.sim`). A passed run's folder is removed, a failed one's kept for debugging; `KEEP=1` keeps them all (about 5 GB). The lines still come in list order. `JOBS=1` runs one after the other in the usual folders, as before. One regression at a time per checkout; Ctrl-C stops every run.

Times (Ryzen 9 6900HX, WSL2, default `JOBS=8`, `NPROC=2` a slot, a fresh copy without `.times`): 803 s in all (about 13.5 min), all of it `cosim-e2e` (803 s, started first); `sanity` 342 s, `cosim-rtl-sop` 170 s, `cosim-vproc` 144 s, `cosim-stress` 220 s, `cosim-pcap` 301 s (`cosim-pcap-host`: 472 s alone, cold, 2026-12-08), `dpe-switch` 77 s, `perf-enc` 77 s. `JOBS=1`: about 42 min.

### JanusHDL

`SIM=janushdl` runs the test bench on [JanusHDL](https://que.no/janushdl/) (`jhdl`, free but closed source) in place of Verilator:

```
make -f MakefileVProc.mk SIM=janushdl run
```

- The models are the same DPI-C build. `libvproc.a`, `libuser.a` and _udpIpPg_ are linked into `obj/libvprocdpi.so`, which `jhdl --sv-lib` loads.
- JanusHDL compiles the HDL at each run, so there is no simulator build.
- `VERILATOR` is not defined: the models take their event-simulator branches.
- `USRSIMOPTS` goes to `jhdl`, e.g. `USRSIMOPTS="--fst wave.fst"` for the waves.
- `--xprop merge` by default (`XPROP=standard` for the standard's behaviour): an `if` or `case` on X takes both ways, and the run ends with a list of those conditions.
- `--strict` by default (`JHDL_FLAGS`): code IEEE 1800 forbids is an error, also where its meaning is clear. `--timescale 1ns/1ns`, as Verilator's.
- Only the `run` target.

Status with JanusHDL 0.31.0 (`--strict`, `--xprop merge`; 2026-12-07): the default test passes in 347 s. The co-simulation with the RTL CPU, `make SIM=janushdl sim` ([`Makefile`](Makefile)), passed on 0.26.0 (1651 s; Verilator: 334 s with its build). Every block bench ends without error, the self-checking ones with PASS; simulation only, best of 3 on a quiet machine: `dpe_wg_encryptor` 10.6 s, `dpe_wg_decryptor` 28.2 s, `dpe_switch` 85.6 s ([#64](https://github.com/chili-chips/wireguard-fpga/issues/64), [rtl/README.md](rtl/README.md#status)). The limits found on 0.17.0 to 0.25.0 are fixed ([#1](https://github.com/chili-chips/wireguard-fpga/issues/1), [#104](https://github.com/chili-chips/wireguard-fpga/issues/104)).

## Debugging Code

In each of the three usage cases of software, each can be debugged using <tt>gdb</tt>, either for the host computer or the gnu RISC-V toolchain's gdb.

### Natively Compiled code

For natively compiled code, whether test code or natively compiled application code, so long as each was compiled with the -g flag set ([see above](#building-and-running-code) for make file options) then the Verilator compiled simulation is an executable file (compiled into an <tt>output/</tt> directory) that contains the all the compiled user code. Therefore, to debug using <tt>gdb</tt>, this executable just needs to be run with the host computer's <tt>gdb</tt>. E.g., from the <tt>4.sim/</tt> directory:

```
gdb output/Vtb
```

Debugging then proceeds just as for any other executable.

### ISS Software
The ISS has a remote <tt>gdb</tt> interface (enable with the <tt>-g</tt> option in the <tt>vusermain.cfg</tt> file) allowing the loading of programs via this connection, and of doing all the normal debugging steps of the RISC-V code. The [ISS manual](https://github.com/wyvernSemi/riscV/blob/main/iss/doc/iss_manual.pdf) details how to use the <tt>gdb</tt> remote debug interface but, to summarise, when the ISS is run in GDB mode, it will create a TCP socket and advertise the port number to the screen (e.g. <tt>RV32GDB: Using TCP port number: 49152</tt>). The RISC-V <tt>gdb</tt> is then run and a remote connection is made with a command:

 ```
 (gdb) target remote :49152
 ```

A blank before the colon character in the port number indicates the connection is on the local host, but a remote host name can be used to do remote debugging from another machine on the network, or even over the internet, if sufficient access permissions. The program (if not done so by other means) can be loaded over this connection and then debugging commence as normal.

The [ISS manual](https://github.com/wyvernSemi/riscV/blob/main/iss/doc/iss_manual.pdf) has more details on this and also has an appendix showing how to setup an Eclipse IDE project to debug the code via <tt>gdb</tt>.

## The mem_model Co-Simulation Sparse Memory Model

The Wireguard FPGA test bench makes use of the [mem_model](https://github.com/wyvernSemi/mem_model) co-simulation component. This consists of a sparse memory model, written in C with a software API for read and write transactions. It can map a 64-bit address space, with pages allocated on demand to restrict the actual memory required. The API can be accessed from any _VProc_ running code to share this memory space. This model can also be accessed from the HDL using the `mem_model` HDL component, which may be instantiated any number of times, but always accesses the same memory. This allows multiple _VProc_ virtual processors and the simulated test bench logic to access a common memory space.

Currently, the `soc_cpu.VPROC` component has a `mem_model` instantiated for program writes via a UART, and the software running on the _VProc_ virtual processor can access the memory directly via the API. The software running on the  _VProc_ used in the [_udpIpPg_ modules](#driving-the-wireguard-logic-ethernet-ports) in the `bfm_ethernet` driver also has access to the same API and memory space, and the `bfm_phy_mdio` uses instantiated `mem_model` modules to access this space as well. Thus, the memory model becomes the common connection within the test bench, allowing end-to-end access and verification of results.

Details of the memory model can be found in the [README.md](models/cosim/README.md) in `4.sim/models/cosim`.

## Driving the Wireguard Logic Ethernet Ports

The Wireguard FPGA logic has interfaces for four Ethernet ports, transferring UDP/IPv4 packets over GMII for 1GbE. Accompanying each Ethernet port is also an MDIO interface used for configuring the PHY with IEEE 802.3 Clause 22 registers. In order to drive these interfaces, the test bench has a [`bfm_ethernet`](models/README.md#the-bfm_ethernet-ethernet-driver-module) module based on the [udpIpPg VIP](https://github.com/wyvernSemi/udpIpPg) to generate packets over GMII, along with  [bfm_phy_mdio blocks](models/README.md#the-bfm_phy_mdio-mdio-slave-driver-module) to respond to the MDIO transactions and which map the registers to address ranges within in the [mem_model's](https://github.com/wyvernSemi/mem_model) memory space via instantiated mem_model HDL components.

<div align="center"><img width= "500" src="https://github.com/user-attachments/assets/5d441c97-9d9f-43d7-99da-d5156b7d106d"></div>

More details on the ethernet driver and udpIpPg can be found in the  [README.md](models/udpIpPg/README.md) file in 4.sim/models/udpIpPg.

### udpIpPg Software

Since the _udpIpPg_ bus functional model is based around a _VProc_ component, just as is the [`soc_cpu.VPROC`](#vproc-software), the basic structure is the same, but with a different API suitable for UDP datagram generation and payload reception. For each of the four instantiated _udpIpPg_ blocks in the `bfm_ethernet` module, there is a `VUserMain<n>` entry point, where `<n>` ranges from 1 to 4 for these models. The basic API for the user code is fairly simple and is as follows:

```c++
class udpIpPg  : public udpVProc
{
public:
    // Constructor
    udpIpPg(int nodeIn);

    // Function to register user callback function to receive packets
    void           registerUsrRxCbFunc (pUsrRxCbFunc_t pFunc, void* hdlIn);

    // Method to generate a UDP/IPv4 packet
    uint32_t       genUdpIpPkt         (udpConfig_t &cfg, uint32_t* frm_buf, uint32_t* payload, uint32_t payload_len);

    // Method to send a pre-prepared (raw) ethernet frame
    uint32_t       UdpVpSendRawEthFrame(uint32_t* frame, uint32_t len);

    // Method to idle for specified number of cycles
    uint32_t       UdpVpSendIdle(uint32_t ticks);

    // Method to set the halt output signal
    void           UdpVpSetHalt(uint32_t val);

};
```
Construction of the API object is just a matter of calling the constructor with the node number associated with the _VProc_ for this instance. This should match the `VUserMain<n>` "main" entry point. The `registerUsrRxCbFunc` method allows a user supplied callback function to be registered that will be called for each received packet. As well as the pointer to the callback function, and optional `hdl` handle void pointer can be specified which will be passed to the callback function when called. This can be used, for example, as a pointer to a buffer or queue in which to place received data. The callback function itself has two parameters. The first is of type `rxInfo_t`, which is a structure containing certain information about the received packet.

```c++
    // Structure for received packet information
typedef struct {
    uint64_t mac_src_addr;
    uint32_t ipv4_src_addr;
    uint32_t udp_src_port;
    uint32_t udp_dst_port;
    uint8_t  rx_payload[ETH_MTU];
    uint32_t rx_len;
} rxInfo_t;
```

The callback structure parameter has information about the source MAC and IPv4 addresses, as well as the source and destination ports. The payload, if any, will be in the `rx_payload[]` buffer, with the length of this given in `rx_len`.

Generation and transmitting of packets is done in two stages. An ethernet packet, encoded with IPv4 and UDP, is constructed into a frame buffer using the `genUdpIpPkt` method. The first parameter is a simple configuration structure (see below), followed by a frame buffer pointer with sufficient space for the packet, which won't be more than 2Kbytes.

```c++
// Structure definition for transmit parameters
typedef class {
public:
    // UDP controls
    uint32_t dst_port;

    // IPV4 parameters
    uint32_t ip_dst_addr ;

    // MAC parameters
    uint64_t mac_dst_addr;
} udpConfig_t;
```

A pointer to a buffer with a payload followed by the length of the payload make up the last two parameters. Note that the type of the buffers are `uint32_t`, but each entry represents a byte or symbol since the encoding process internally can expand the byte data to more than 8 bits for certain protocols, and consistency between all buffers in the encoding is maintained. The method returns the total length of the packet upon return.

Once the packet has been constructed it is sent over the GMII interface in the logic simulation, via _VProc_, with a call to the `UdpVpSendRawEthFrame`, which is provided with the frame buffer pointer and the length returned by `genUdpIpPkt`. When no packet is to be transmitted, the interface must send idle symbols, and the `UdpVpSendIdle` method does just this, specifying the number of clock cycles. This is comparable to the `tick` method for the `soc_cpu.VPROC` [software](#vproc-software).

### System-Level Ethernet Simulation

With the addition of the UdpIpPg Virtual Processor module and accompanying C++ driver, it is now possible to perform full end-to-end Ethernet packet tests directly from user code:

- **Frame generation**
  A C++ application (in `4.sim/usercode/VUserMainUdp.cpp`) uses the `udpIpPg` class to
  1. configure destination MAC/IP/UDP port,
  2. build a complete Ethernet + IPv4 + UDP frame via `genUdpIpPkt()`, and
  3. transmit it on GMII using `UdpVpSendRawEthFrame()`.
  Idle symbols are driven between frames with `UdpVpSendIdle()` to keep the link alive.

- **Frame reception**
  The same `udpIpPg` API supports a **user callback** registered by
  ```cpp
  pUdp.registerUsrRxCbFunc(rxCallback, nullptr);
  ```
  The callback gets only frames that pass _udpIpPg_'s own checks (CRC, MAC, IPv4 and UDP checksums), and drops the rest with a warning. So `VUserMainUdp.cpp`'s receivers (nodes 2 and 4) override `processFrame` instead: they see every frame and compare it with the one their sender sent.

- **What the UDP test checks**
  Node 1 sends a 64-byte payload to node 2, node 3 a 93-byte one to node 4, both a pseudo-random pattern from `SEED` (which `MakefileVProc.mk` exports). Each received IPv4 frame must be the frame sent, byte for byte, but for what the data plane rewrites (`lkup_egress.sv`): the destination MAC is the node's (the neighbor table), the source MAC its port's (`CC:BA:CA:CA:00:0N`), the TTL 1 lower, with a right IPv4 header checksum. The length, the IPv4 and UDP headers (UDP checksum too) and every payload byte must be as sent. Frames that are not IPv4 (the firmware's gratuitous ARPs) are left out. Each difference prints a `UDP_TEST: FAIL` line; with none, the last frame prints `All frames received, as sent: UDP_TEST PASS`. `run-sanity.sh` and `run-regression.sh` need that line and fail on any `UDP_TEST ... FAIL`.

- This mechanism now makes system-level testing of the Ethernet data path trivial—no manual RTL testbench tweaks are required. You can script packet streams, verify traffic, and log every received packet directly in your C++ test harness.

- Example Console Log:

```text
=== Received packet on node 2 ===
  MAC src      = CCBACACA0002
  IPv4 src     = C0A81908, TTL 254
  UDP src port = 0400
  UDP dst port = 0401
  Payload (64 bytes):
 51 E2 10 FB 21 00 1A A7 CF E5 BB D6 15 06 89 FB
 ......
Node2: frame as sent (headers as routed, payload)
...
=== All frames received, as sent: UDP_TEST PASS ===
```

#### PCAP replay/record quickstart (VUserMainPcap)

- Generate a test PCAP (writes into `tools/`):
  `python tools/gen_udp_pcap.py --frames 5 --interval-us 500 --out ./tools/test_udp_rand.pcap`
- The frames go to the device's port MAC (eth1's, eth3's: `DEV_MAC_ETH1`, `DEV_MAC_ETH3`), which routes them to Node2 and Node4 with their MACs from the neighbor table ([#82](https://github.com/chili-chips/wireguard-fpga/issues/82)); `bfm_uart` writes the routes and neighbors, and the nodes wait for them, as in the UDP test.
- Build fresh and run the Ethernet replay/record simulation (uses `PCAP_IN_1` default `./tools/test_udp_rand.pcap`):
  `make -f MakefileVProc.mk clean`
  `make -f MakefileVProc.mk UDP_C=VUserMainPcap.cpp BUILD=ISS run`
  (`BUILD=DEFAULT`: the firmware compiled for the host, as `cosim-pcap-host`)
  - Outputs of interest in `./output/`:
    - `node2_out.pcap`, `node4_out.pcap` – RX captures with corrected timestamps
    - `merge_node2.pcap`, `merge_node4.pcap` – TX+RX merged on a single timeline
  - In Wireshark: set Time Display to “Seconds Since Epoch” or “Date and Time of Day”. Start-to-start latency (TX→RX) should match what you measure in `wave.fst` in WaveCrux.

## HAL

One HAL, [`csr_regs.h`](../3.build/csr_build/csr_regs.h), serves the firmware everywhere: on the RISC-V core (eduBOS5) and compiled for the host in co-simulation. There is no separate co-simulation HAL: only its back end changes, the lines under `#ifdef VPROC` that turn each access into a _VProc_ bus cycle.

The firmware reaches the CSR through four macros in [`csr_regs.h`](../3.build/csr_build/csr_regs.h), which take every address from the `peakrdl`-generated `csr.h` ([3.build](../3.build/README.md#csr-hal-compilation)):

```
    CSR_REG32(cpu_fifo.rx.data_31_0) = d;                                 // whole register
    if (CSR_GET(dpe.fcr, CSR__DPE__FCR__IDLE)) ...                        // one field, read
    CSR_SET(cpu_fifo.rx.control, CSR__CPU_FIFO__RX__CONTROL__TKEEP, k);   // a field that owns its bytes
    CSR_RMW(gpio, CSR__GPIO__LED1, 1);                                    // a field that shares a byte
```

On the RISC-V core they are loads and stores: `lw`, and `sb`, `sh` or `sw` as wide as the field's bytes. With `BUILD=DEFAULT` the Makefile compiles the firmware for the host, as C++ with `VPROC` defined, and the same macros become _VProc_ bus cycles: `VRead`, `VWrite`, or `VWriteBE` with the byte enables of the core's store. Each access is followed by `CSR_VP_GAP` (8) idle SOC cycles.

> **Why `CSR_VP_GAP`.** The host runs the firmware in zero simulated time between two accesses. Without the gap, accesses come back to back, faster than any core issues them, and a polling loop costs one _VProc_ round trip (a thread switch between simulator and C code) per bus cycle, which makes the co-simulation slower in wall-clock time than the RTL core. The 8 cycles are about what a core spends on the instructions between two accesses. To change it: `make -f MakefileVProc.mk clean`, then `make -f MakefileVProc.mk OPTFLAG="-g -DCSR_VP_GAP=<n>" run`.

The firmware source has no co-simulation code but four spots:

- **Entry point:** every _VProc_ node starts at `VUserMain<n>`, and the simulator has its own `main()`. So the firmware is compiled with `-Dmain=fw_main`, and [`usercode/VUserMain0.cpp`](usercode/VUserMain0.cpp) calls it.
- **Halt and reboot:** `ebreak` and `jr zero` (`2.sw/app/main.cpp`) become a loop that ticks the _VProc_ node, so the simulation runs on to its end.
- **C library:** the bare-metal `memset`, `memcpy` and `memcmp` (`string_bare.c`) give way to the host's, which GCC needs under those names; the firmware's own `bare_strlen` and `bare_strcmp` run in the co-simulation too.
- **End-to-end test only** (`WG_E2E=1`, [below](#end-to-end-wireguard-test)): the main loop calls the bench's `wg_e2e_hook()` (`WG_E2E_HOOK`), and `wg_session.c` runs its timers `WG_TIME_SCALE` times faster. Hardware builds define neither.

## End-to-end WireGuard test

The ideal use case for _VProc_. The real firmware (all of `2.sw/app`, as for hardware) runs at native speed on the virtual CPU, against the RTL SoC with the real `dpe_switch` and its shared ChaCha20-Poly1305 core. Every CSR access still goes through the real hardware path. A complete handshake costs about 24 M cycles of X25519 on the RTL CPU, hours of RTL co-simulation; here it takes no simulated time and seconds of wall time.

```
make -f MakefileVProc.mk run WG_E2E=1
```

**Who does what.**
- **Node 0:** the firmware.
- **Node 1 (eth1):** a remote WireGuard peer, [`usercode/VUserMainWg.cpp`](usercode/VUserMainWg.cpp). It is built from the firmware's own `noise.c`, `chacha20poly1305.c`, `xchacha20poly1305.c` and `blake2s.c`, compiled for the host. Inner network 10.0.0.0/24.
- **Node 2 (eth2):** a LAN host, 192.168.152.1, on eth2's subnet. It finds its gateway (eth2's address, 192.168.152.254) by ARP and pings it; it checks what the DPE decrypts (also that it comes to its MAC, from eth2's) and sends plaintext to the peer's network, to the gateway's MAC as learnt. It answers the firmware's ARP requests.
- **Node 3 (eth3):** another host behind the device, on eth3's subnet (192.168.153.0/24): plain IPv4 to the LAN host, to eth3's MAC, routed by the DPE.
- **The ports** are interfaces of their own: eth1 192.168.1.98 (WireGuard), eth2 192.168.152.254, eth3 192.168.153.254, set over the console (`config network`), each with its own MAC.
- **UART:** `bfm_uart` (`CLI_MAILBOX`, tb `WG_E2E`) is the peer's console. It sends the lines the user code writes to a mailbox in the shared _mem_model_ memory, and logs what the firmware prints there. It paces each line: at most 8 bytes ahead of the firmware's echo (`bfm_uart` `CLI_PACE`, tb `UART_CLI_PACE`; `-GUART_CLI_PACE=0` sends at full speed). A line the user code marks unpaced (bit 31 of its length) goes at full speed either way. From the next paced line on, the firmware must never lose input: its `input lost` line then fails the run (`$error`). The peer sets up the firmware with the real CLI: `wg key`, `wg peer add` (endpoint learnt), three `config routes` (the default route last, entry 63), `config network`, `save`, `wg load on`, `erase config`.
- **Read-back:** `wg_e2e_hook()` runs on node 0 between two rounds of the firmware's main loop. It reads the cryptokey and routing tables with the firmware's own register accesses (the co-sim HAL), and copies the firmware's peer state and counters. Asked to, it also reads the saved configuration from the flash with the firmware's own decoder (`config.c`: `cfg_copies`, `cfg_read`), or both copies' 16 KiB raw.

**Traffic.** Handshakes are UDP to 192.168.1.98:51820. The DPE hands them to the CPU; the firmware answers through the CPU TX path. Transport data from the peer is decrypted by the DPE, checked against AllowedIPs and forwarded to eth2. Plaintext from the LAN to 10.0.0.0/24 is encrypted by the DPE and sent to the peer. Keepalives are encrypted by the firmware.

**Scaled timers.** The protocol's times are compile-time constants (`wg_session.h`). `WG_E2E=1` builds the firmware with `-DWG_TIME_SCALE=20000`: its timers and its load detection run 20,000 times faster. `REKEY_AFTER_TIME` (120 s) is then 6 ms simulated, the 200 ms poll 10 us. Timestamps and cookie ages keep the real rate. The clock's boot flash work runs in the background at the flash's real speed, in steps of up to 1.3 ms (26 s scaled): the timed tests start once it is done (`clock_ready` over the HAL). Hardware builds are unchanged (scale 1). The UART runs at 80 times the hardware speed (`UART_TICK_CLKS=0`, as in every co-simulation), for the console set-up.

**Checks.** Each prints `E2E: PASS <id>` or `E2E: FAIL <id>`; the run ends with `E2E: ALL PASS`.

| Id | What |
|---|---|
| `0-config` | the CLI set-up; the public key printed is the expected one |
| `0-net` | `config network` gives eth2 and eth3 their addresses ([#82](https://github.com/chili-chips/wireguard-fpga/issues/82)); the ports' MACs shown; a gratuitous ARP out of eth1 at boot (the peer) and out of eth2 after (the LAN host), from each port's address and MAC |
| `0s-save` | `save` ([#4](https://github.com/chili-chips/wireguard-fpga/issues/4)): "Saved: copy A, sequence 1"; `show config`: the defaults at boot, nothing unsaved, copy A valid, B empty; the copy read back from the flash with the firmware's decoder: our key pair, peer 1 (key, preshared key, no endpoint), the network, the 3 routes (route 0 encrypt to peer 1) |
| `2p-port` | the LAN host asks for its gateway, eth2's address: answered from eth2's MAC and address, and the LAN host learnt from its request (its neighbor entry read back); eth1's address asked on eth2: no answer; a ping of eth2's address: answered from it, out of eth2. Then `neighbor clear`, so that `2n-neighbor` sees a miss |
| `2d-default` | route 63 (last, [#118](https://github.com/chili-chips/wireguard-fpga/issues/118)) made 0.0.0.0/0 through the LAN host (a known neighbor) out of eth2; the LAN host pings eth3's address, which only that route covers: the data plane sends it to the CPU (one of the ports' addresses, `csr.eth_ip`), which answers from it; nothing comes back to the LAN host as routed. Route 63 back to the CPU |
| `1-handshake` | the peer initiates, the firmware answers; the entry read back (indices, both keys, endpoint, peer tag, valid bit set, [#105](https://github.com/chili-chips/wireguard-fpga/issues/105)), pending, routes still on the keyless entry (not valid) |
| `4a-confirm-wait` | key confirmation: a LAN packet before the peer's first data reaches nobody (dropped on the keyless entry, not valid, counted in `send_cnt`) |
| `2n-neighbor` | the neighbor table ([#82](https://github.com/chili-chips/wireguard-fpga/issues/82)): node 3's packet to the LAN host, no MAC for it yet, goes to the CPU, which drops it and sends one ARP request; the LAN host answers; its next packet goes out of eth2 to the LAN host's MAC, from eth2's; the ARP request from eth2's address and MAC; the entry read back |
| `2x-ingress` | node 3 sends to the LAN host, but to another host's MAC: the DPE drops it (a router takes only what is sent to it; the firmware no longer bridges eth1 and eth2); its next packet, to eth3's MAC, is routed |
| `2c-collide` | two next hops in one set of the 2-way neighbor table ([#94](https://github.com/chili-chips/wireguard-fpga/issues/94)): node 3 sends to the LAN host's second address, 192.168.152.65 (its own MAC; the set, and the low 6 bits, of .1, in use): to the CPU, one ARP request, answered into the set's other way; then 3 packets to each address go out of eth2 to their own MACs, with no request more and none lost; `show neighbors` lists both with their set and way |
| `2a-peer-to-lan` | peer data decrypted by the DPE, plaintext checked on eth2, to the LAN host's MAC |
| `4b-confirmed` | the first data confirms the session: routes and tag move to the new entry |
| `2b-lan-to-peer` | LAN data encrypted by the DPE, opened and checked by the peer |
| `3-replay` | replayed counters dropped, a late one accepted; `recv_cnt` and `recv_win` as expected |
| `5a-keepalive` | a keepalive after `KEEPALIVE_TIMEOUT` of receive only, its counter from `send_cnt` |
| `4c-rekey-peer` | a rekey by the peer under traffic both ways: nothing lost or dropped at AllowedIPs during the overlap (the peer tag), also a late packet on the old keys |
| `4d-keep` | the old entry kept 10 s without data (until the next switch or its `REJECT_AFTER_TIME`): a late packet on its keys still decrypts |
| `5c-reject` | `REJECT_AFTER_TIME`: keys and valid bit cleared (also the old entry's), the peer's data dropped; a LAN packet dropped (no session), its `send_cnt` starts a handshake from the firmware |
| `5d-prompt-guard` | `config cryptokeys` on the session's entry, its prompts left open while `REJECT_AFTER_TIME` clears the keys (the timers run while `ask()` waits, [#102](https://github.com/chili-chips/wireguard-fpga/issues/102)); answered after (a key, counters reset): "not written", the entry stays cleared and not valid |
| `4e-initiator` | the firmware as initiator: installs on message 2, its keepalive confirms the session |
| `5b-rekey-time` | the firmware rekeys at `REKEY_AFTER_TIME` while it sends; data goes on, none lost |
| `7-keepalive-only` | the firmware initiates (`wg initiate`); the peer then sends only keepalives, every 3 s for 25 s, while the LAN sends to it ([#92](https://github.com/chili-chips/wireguard-fpga/issues/92)): the first confirms the session (no more confirmation keepalives), all count as received (no "sent, nothing back" handshake at 15 s), none answered with a keepalive; one replayed is dropped; the window holds their counters |
| `6-cookie` | under load (`wg load on`): a cookie reply; the peer's next initiation with mac2 is answered |
| `8-keepalive-confirms` | the responder session of `6-cookie`, pending, confirmed by the peer's keepalive alone: the routes switch to it |
| `9-input-lost` | `help`, then at once, unpaced, 100 bytes while the firmware prints the help: its 64-byte RX FIFO overflows ([#102](https://github.com/chili-chips/wireguard-fpga/issues/102)); `input lost` once, the burst dropped, a new prompt; the next command works |
| `10-net-change` | after the session checks, as it moves the device's addresses ([#88](https://github.com/chili-chips/wireguard-fpga/issues/88)): a fresh session (the peer initiates, its data confirms), then `config network` gives eth1 192.168.1.99, UDP port 51821 and a new MAC; a gratuitous ARP out of eth1 (the peer) and eth2 (the LAN host, which takes the gateway's new MAC); the peer's data to the new endpoint decrypts to the LAN, and the LAN's reaches the peer from the new MAC, address and port; the entry read back holds them, its tag kept |
| `11-erase` | `erase config` (asked, y): "Erased"; `show config`: both copies empty, unsaved changes; both copies read 0xFF (16 KiB); the running configuration stays |
| `2t-ttl` | TTL ([#93](https://github.com/chili-chips/wireguard-fpga/issues/93)), after `11-erase`, so the other checks' counters stay as they were (every routed packet is checked all along with its TTL 1 lower and its checksum right: the peer's and the LAN's packets byte for byte, node 3's at the LAN host): node 3 to the LAN host with TTL 2 arrives with 1; with TTL 1 it is dropped, and node 3 gets an ICMP Time Exceeded from eth3's address and MAC quoting its header and UDP header; 20 at once: the data plane hands the CPU at most its bucket (16), the rest counted (`ttl`), the CPU answers at most its budget (10), the rest counted (`show drops`); the LAN's packet with TTL 2 reaches the peer with inner TTL 1; the peer's with inner TTL 1 is dropped and counted, never to the CPU |
| `2w-ping` | pings through the tunnel ([#97](https://github.com/chili-chips/wireguard-fpga/issues/97)), after `2t-ttl`: the peer pings eth2's address twice through the tunnel; the data plane hands each decrypted echo request to the CPU with its peer (`tid`), and the firmware's echo replies come back encrypted to the peer (opened and checked: from the address pinged, its id, sequence and data); nothing reaches the peer or the LAN in the clear; an echo reply and a UDP packet to that address through the tunnel are dropped and counted (`show drops`: "Through the tunnel to us" 2) |
| `2h-csum` | the IPv4 header checksum ([#106](https://github.com/chili-chips/wireguard-fpga/issues/106)), after `2w-ping`: node 3's packet to the LAN host and the peer's through the tunnel, each with its header checksum wrong, are dropped in the data plane and counted (`show drops`: "Bad IPv4 header checksum" 2, `csr.dpe_drops.csum`); nothing reaches the LAN host or the CPU; a right one from node 3 then arrives |
| `2g-gateway` | a gateway needs an address ([#96](https://github.com/chili-chips/wireguard-fpga/issues/96)): `config routes` refuses a route to a gateway out of eth4 (no address; not in `show routes`); out of eth2 it is taken, then freed |
| `2o-order` | the first match must be the longest prefix ([#118](https://github.com/chili-chips/wireguard-fpga/issues/118)): `config routes` refuses 10.0.0.128/25 after route 0 (10.0.0.0/24) that holds it (no entry is in order), the LAN route's prefix again (same as entry 1), and 10.0.0.0/8 before route 30 (10.30.0.0/16, taken for this) that it holds, naming entries 31 to 62; route 30 freed with that /8 typed in (freeing is always allowed); none of them in `show routes` |
| `2o-auto` | auto-place ([#118](https://github.com/chili-chips/wireguard-fpga/issues/118)), after `2o-order`: `config routes` without an index (Enter, or `auto`), with routes 0 (10.0.0.0/24), 1 and 63 there: 10.40.0.0/16 picked at 32, 10.40.1.0/24 at 9 (before it), 10.0.0.0/8 at 54 (after both and route 0), 10.40.1.7/32 at 2 (before the /24), each printed and in `show routes`; 10.0.0.128/25 refused (it must come before entry 0: no free entry in order), index 64 and auto with Valid 0 refused; the four freed by index |
| `12-peer-remove` | closure, last (the peer goes): two fresh sessions (a current and an old entry with keys), then `wg peer remove`: both entries read back cleared (valid bit, keys, indices, tag zero), route 0 on the keyless entry 0 and still encrypt (never a plain route); 3 LAN packets to the peer's network are dropped and counted (`show drops`: "To a peer without session" 3); nothing reaches the peer, and no frame on its wire holds the LAN's plaintext (sniffed); the peer's data on its old keys is not decrypted; the pool full again |

**Cost.** No waveform by default (`TRACE=0`; `TRACE=1` writes `wave.fst`, slower). The full run ends at 52.5 ms simulated (with `10-net-change`), 899 s with the Verilator build (Ryzen 9 6900HX, WSL2, another simulation running). Too long for `run-sanity.sh`; `run-regression.sh` runs it (`cosim-e2e`).

**Not covered.** The RTL CPU itself (`CPU=rtl` would take hours per handshake), real PHY timing, and a real peer's behaviour beyond what the peer model does (it never rekeys on its own timers). The Linux interop lives in `2.sw/tests/wg_session` (`make interop`).

## Simulation speed

The default test, simulation only (`make -f MakefileVProc.mk run` once `make -f MakefileVProc.mk all` has built it). Each run alone, on one PC (Ryzen 9 6900HX, WSL2, Verilator 5.055):

| Run | Before (`24fc84d`) | 2026-11-16 |
|---|---:|---:|
| Firmware on the host (`BUILD=DEFAULT`) | 291 s (2.0 ms simulated) | 11 s (3.7 ms simulated) |
| Firmware on the rv32 ISS (`BUILD=ISS`) | over 900 s, stopped | 12 s |
| Firmware on the RTL eduBOS5 (`CPU=rtl`) | over 900 s, stopped | 12 s |
| ISS end time against the RTL core | 1.5% late | 0.02% late |

The Verilator build (its C++ made with `-j`, one job per core) adds about 1 min when ccache holds the C++ objects, most of it Verilator's own conversion (about 50 s, one thread), and about 2.5 min when it does not (9 min before `-j`). A new firmware keeps the C++ cached: `CPU=rtl` reads the program at time 0. Time the two separately: one cold build hides the change in simulation speed.

The speed comes from VProc's [coroutine patch](#local-changes): before it, every access of a VProc node (the CPU model and the four _udpIpPg_ nodes) switched between two OS threads. The accuracy comes from the measured [ISS timing table](#configuring-iss-timing-model) and bus credit. Before, the default test ended at 2.0 ms: the co-simulated firmware skipped the UART.

### Verilator threads

Verilator `--threads N` does not pay here, so no make file sets it. Simulation time only, best of 3, one run at a time; Ryzen 9 6900HX (16 threads), WSL2, Verilator 5.055, 2026-12-08. The machine was busy with other jobs (load average in brackets), so treat the numbers as a trend:

| Run | 1 | 2 | 4 | 8 |
|---|---:|---:|---:|---:|
| `dpe_switch` `make perf CASE=mix1420` | 6.4 s (20) | 6.0 s (15) | 5.8 s (14) | 7.2 s (14) |
| `dpe_switch` `make perf CASE=enc20` | 0.79 s (14) | 0.84 s (13) | 0.84 s (11) | 0.98 s (11) |
| Co-simulation, `CPU=rtl` default run | 102 s (13) | 167 s (17) | 254 s (17) | over 25 min, stopped (24 to 37) |

The best gain is 1.1x (`mix1420`, 4 threads), under the 1.3x that would justify a switch. The co-simulation gets slower with every thread, most likely because its _VProc_ and _udpIpPg_ calls are serial and the threads wait on each other.

## Tool Versions

| Component | In use | Source |
|---|---|---|
| Verilator | 5.055 (devel, `v5.054-659-g929d7281`) | [verilator.org](https://verilator.org) |
| JanusHDL | 0.31.0 (`--strict` needs 0.31 or later), optional (`SIM=janushdl`): the default test passes (347 s on 0.31.0, 2026-12-07), see [JanusHDL](#janushdl) | [que.no/janushdl](https://que.no/janushdl/) |
| Icarus Verilog | 14.0 devel (`s20260301-1652-gc8785cc6f`), optional: some block benches (`SIM=icarus`, [rtl/README.md](rtl/README.md#status)) | [steveicarus/iverilog](https://github.com/steveicarus/iverilog) |
| VProc **(modified, see below)** | 1.13.4 + 2 (`ae80e5b5`) | [wyvernSemi/vproc](https://github.com/wyvernSemi/vproc) |
| mem_model | `main` c7b9c62 (1.0.1 + one fix) | [wyvernSemi/mem_model](https://github.com/wyvernSemi/mem_model) |
| rv32 ISS **(modified, see below)** | 1.3.3 (`774d84fa`) | [wyvernSemi/rv32](https://github.com/wyvernSemi/rv32) |
| udpIpPg **(modified, see below)** | 1.0.5 | [wyvernSemi/udpIpPg](https://github.com/wyvernSemi/udpIpPg) |

Linux/WSL only. [`tools/vip-upgrade.sh`](tools/vip-upgrade.sh) refreshes VProc, mem_model, rv32 and udpIpPg from upstream: the HDL, headers and `libcosimlnx.a` in `models/cosim`, the rv32 sources, the udpIpPg headers, HDL and `libudplnx.a` (built from its source), and the versions `MakefileVProc.mk` clones. It re-applies the local changes below (the `*.patch` files) and stops if a patch no longer applies.

### Local changes

| File | Change | Why |
|---|---|---|
| VProc `code/` (`models/cosim/vproc-coroutine.patch`, from [openPCIE_BFM](https://github.com/chili-chips/openPCIE_BFM) `01664f0`) | the user code runs as a coroutine on the simulator's thread, not a thread of its own | the default test simulates in 11 s, from 291 s, and the ISS and RTL ones in 12 s, from over 15 minutes ([Simulation speed](#simulation-speed)). `MakefileVProc.mk` applies it to its clone, `vip-upgrade.sh` to `libcosimlnx.a` and the headers |
| `models/cosim/extradefs.v`, `f_VProc.v`, `f_mem_model.v`, `mem_model.sv` | no `` `timescale``; `Update` a plain non-blocking assignment (no `` `MINDELAY``); before `VInit` a non-blocking assignment, whose edge calls `VInit`, instead of `` `MINDELAY`` (`#0`; `models/cosim/f_VProc-vinit.patch`) | as openPCIE_BFM: the simulator command line gives the timescale |
| `models/rv32/src/rv32csr_cpu.cpp` (in `models/rv32/rv32-openpcie.patch`) | the timer-compare check in `process_interrupts()` no longer charges cycles | it added 2 cycles to every instruction |
| `models/rv32/src/rv32i_cpu.cpp` (same patch) | `sw`, `sh` add the store extra cycles | upstream adds the load ones |
| `models/rv32/usercode/VUserMain0.cpp` | waits for reset release, restarts at the reset vector on a new reset | as the RTL cores do |
| `models/rv32/usercode/VUserMain0.cpp` | `ISS_BUS_CREDIT=1` (default): bus credit, no fetch/load wait states | an access then costs only its timing-table cycles |
| `models/udpIpPg/udp_ip_pg.v` (`models/udpIpPg/udp_ip_pg-wireguard.patch`) | no `` `timescale``; reads `rxd`, `rxer`, `rxdv` directly: no `#1ps` copy, no falling-edge copy for Verilator | no delays in the simulation; VProc reads before the DUT's non-blocking updates of the same edge. `vip-upgrade.sh` applies it |
| `models/udpIpPg/lib/libudplnx.a`, from `src/udpIpPg.cpp` (`models/udpIpPg/udpIpPg-preamble.patch`) | 7 preamble bytes (`ETH_PREAMBLE-1`), not 6 | 802.3 has 7; WaveCrux flags the 6-byte frames ([#50](https://github.com/chili-chips/wireguard-fpga/issues/50)). `vip-upgrade.sh` builds the library from the patched source; `libudpwin.a` is still the old build (no MinGW C++ in WSL) |
| the same library (`models/udpIpPg/udpIpPg-short-frame.patch`) | a received frame too short for its headers and CRC, or with an IPv4 length that does not fit it, is ignored with a warning | with random start values ([#110](https://github.com/chili-chips/wireguard-fpga/issues/110)) `txen` can be high for a clock at power-up, and the CRC check of that one-byte frame read far past the buffer: a crash. `vip-upgrade.sh` applies it |
| `models/udpIpPg/gmii_rgmii_conv.v` | removed, with the RGMII option of `bfm_ethernet.sv` | the design uses GMII |
| `models/soc_cpu.VPROC.sv` | CPU reset (`bus.arst_n & imem_cpu_rst_n`, as the RTL cores) on VProc interrupt bit 3 | for the ISS reset handling |
| `models/rv32/usercode/rv32_timing_config.h` | eduBOS5 2-stage measured in this SOC ([`2.sw/tests/iss_timing`](../2.sw/tests/iss_timing)): linear 2, jump and taken branch 2, load 5, store 2 | the ISS ends the default test 0.02% after the RTL core (3.7796 vs 3.7789 ms); the old table was 1.5% slow (with the new table, `ISS_BUS_CREDIT=0` is 1.3% slow). The other cores keep the original tables |

The patch and the `VUserMain0.cpp` changes come from [openPCIE](https://github.com/chili-chips/openpcie). Bus credit: a load or store to the simulation takes real clocks on the VProc bus. In `soc_cpu.VPROC.sv` VProc samples the ack at a rising edge, and the ack is `bus.rdy` sampled on the falling edge before it. Measured in `wave.fst`: a write takes 1 clock (DMEM and CSR), a CSR read 1, a DMEM read 2. With credit on, the ISS takes them off its next synchronisation.

Two other fixes: `vusermain.cfg` halted the ISS at `0x6c`, the `jal main` in `2.sw/boot_crt.s`, so `main()` never ran (now `0x70`, `loop_forever`). And the file was CRLF, so `parseArgs()` (`vuserutils.cpp`) kept a CR on the last option and could not open `main.bin`. The file is LF now, and `parseArgs()` strips both.

A hidden bug in `usercode/VUserMainUdp.cpp`: both UDP senders shared one frame buffer, hidden while they started at fixed times (2 and 4 ms). Now both start when `models/bfm_uart.sv` flags the routes done (`0x5000_1000` in the shared `mem_model`), in the same clock: each has its own buffer, and each receiver checks its frame against the one its sender sent ([what the UDP test checks](#system-level-ethernet-simulation)). `bfm_uart` writes the routes at once (plain routes: with no saved configuration the firmware's boot frees only encrypt ones, and a saved one sets its own routes, so the preload test's record holds these three; the UART session tests run after them, while it boots), the neighbors and port MACs only after the firmware's booted bit: `main.cpp` sets `csr.gpio.led1` (LED1 on the board) right after the boot clears the cryptokey table (`ck_reset`, [#86](https://github.com/chili-chips/wireguard-fpga/issues/86)) and the neighbor table (`nbr_reset`), and `bfm_uart` polls it (`tb.dut.from_csr.gpio.led1`), so a slower boot (`CPU=rtl`, `BUILD=ISS`) cannot wipe them. The boot brings the network up first and prints after; the flash work of the clock runs after the prompt, in the background (`2.sw/README.md`, "Timestamps across a reboot"). With the RTL CPU and an empty flash the bit comes at 2.23 ms of simulated time (1.09 ms before #4 put `wg_session_init` and the configuration's boot ahead of it, 0.92 ms before the boot cleared the cryptokey table; the [preload test](#preload-test-uart_preload_test) has the times with a saved configuration), and the UDP tests end soon after (`TIMEOUTUS` default 50000). A firmware that never sets the bit (`store_stress`) gets the neighbors anyway at three fifths of `TIMEOUTUS` (`tb.sv`: `FW_READY_US`), with a note in the log.

### Timescale, delays and the UART

As in our BFMs: no `` `timescale`` in our HDL (third-party and AMD files keep theirs), every `#` delay carries its unit, and the simulator command line gives the timescale: `--timescale 1ns/1ns`. Nothing here needs less than 1 ns (no SerDes), so every delay is a whole number of ns:

- The 80 MHz system clock (`fpga_pll_80M.sv`) has halves of 6, 6, 7 and 6 ns: periods of 12 and 13 ns, exactly 80 MHz on average.
- No 200 MHz board clock: the PLL models make the system and Ethernet clocks themselves, so `tb.sv` holds `clk_p` at 0. `verilator_sim_ctrl` counts system clocks.
- The only delays left are clock generation and the waits of the test bench and `bfm_uart`. Third party: AMD's `glbl.v` (its start-up reset pulses) and `ODDR.v` (`#1 $finish` on a bad parameter), unchanged.

The co-simulated firmware drives the real UART registers, as on the hardware, with no `VPROC` branch. To keep console output cheap in simulated time, the make files set `tb`'s `UART_TICK_CLKS` to 0 (`-GUART_TICK_CLKS=0`; `make UART_TICK_CLKS=79` for the hardware speed): the UART's time base (`top`, `uart.sv`) ticks every clock, a bit takes 8.68 clocks (80 times the hardware's speed, about 1.1 us a character), and `bfm_uart` follows it (108.5 ns a bit; Verilator's 1 ns precision makes it 109 ns, 0.5% slow, well inside the margin; JanusHDL keeps 108.5). At such a fast tick `uart.sv` starts its D0 wait 1 tick earlier (`RX_LAT`), for its IDLE-to-D0 clock: D0 then samples in the hardware's window. The bus-master timeout counts the same ticks, so the session test sets `UART_TIMEOUT_LOG2=13` (8192 clocks, as 10 was at the old tick of 8). In simulation the firmware skips its banner and the "Type 'help'" line (`tb` `SIM_BENCH`, `csr.hw_cfg.sim`; `-GSIM_BENCH=0` shows them); the network configuration and the prompt stay. `bfm_uart` prints each received line as `UART: ...`.

## References:
- [VProc](https://github.com/wyvernSemi/vproc)
- [mem_model](https://github.com/wyvernSemi/mem_model)
- [UDP/IP Packet Generator](https://github.com/wyvernSemi/udpIpPg)
- [rv32 RISC-V ISS](https://github.com/wyvernSemi/rv32)
- [WaveCrux](https://wavecrux.app)
- [Verilator](https://verilator.org/guide/latest/install.html)
- [SystemRDL](https://www.accellera.org/downloads/standards/systemrdl)
- [PeakRDL and SystemRDLcompiler](https://github.com/SystemRDL)

--------------------
#### End of Document
