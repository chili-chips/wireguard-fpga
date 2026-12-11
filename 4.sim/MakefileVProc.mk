# SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba
#
# SPDX-License-Identifier: BSD-3-Clause

# --------------------------------------------
# Command line modifiable variables
# --------------------------------------------

USER_C           =              # extra user sources for libuser (VUserMain0.cpp: added, see below)
USRCODEDIR       = $(CURDIR)/usercode
OPTFLAG          = -g
TIMINGOPT        = --timing
TRACEOPTS        = --trace-fst --trace-structs
TOPFILELIST      = top.filelist
SOCCPUMATCH      = ip.cpu
USRSIMOPTS       =
USRCFLAGS        =
# make gui: the WaveCrux session to open, and WaveCrux itself (under WSL, its
# Windows .exe works too: WAVECRUX=/mnt/<drive>/<path>/wavecrux_pro.exe)
WAVESESSION      = wave.GMII.wavecrux
WAVECRUX        ?= wavecrux
BUILD            = DEFAULT
# vproc: VProc is soc_cpu (BUILD=DEFAULT or ISS); rtl: the RTL soc_cpu that
# 1.hw/top.filelist lists (PicoRV32 or eduBOS5), running the firmware built
# from 2.sw (below)
CPU              = vproc
# CPU=rtl: the firmware is built from source (3.build/MakefileSW) into obj/,
# so the run tests the code as it is now, and the tracked 3.build/sw_build
# images stay as they are. SW_MAIN: the folder of its main.cpp (default
# blank: 2.sw/app; e.g. ../2.sw/tests/store_stress). FW_BIN=<main.bin>: run
# that image instead, not built. CROSS: the RISC-V toolchain's prefix
# (default riscv-none-elf-, the xPack gcc CI builds with, if on PATH, else
# riscv64-unknown-elf-)
SW_MAIN          =
FW_BIN           =
ifndef CROSS
  CROSS         := $(if $(shell command -v riscv-none-elf-g++ 2>/dev/null),riscv-none-elf-,riscv64-unknown-elf-)
endif
# verilator, or janushdl (jhdl, 0.31 or later): it loads the same DPI-C
# models as a shared library (--sv-lib) and compiles the HDL at each run
SIM              = verilator
# janushdl: an if or case on X takes both ways and merges them, and the run
# ends with a list of those conditions (jhdl 0.23 or later); standard: as the
# standard has it
XPROP            = merge
# janushdl: code IEEE 1800 forbids is an error, also where its meaning is
# clear (without --strict: a warning, simulated as written)
JHDL_FLAGS       = --strict
# the firmware's data plane is up 2.2 ms after reset with an empty flash, 4.3 ms
# with a typical saved configuration (its booted bit, csr.gpio.led1; the
# clock's flash work comes after the prompt, in the background), after which
# bfm_uart writes the neighbors and the UDP tests end. A full configuration
# (63 peers, 64 routes) boots in 26 ms (4.sim/README.md, "Preload test")
TIMEOUTUS        = 50000
DISABLE_SIM_CTRL = 1
# BUILD=ISS only. 1: bus credit and no fetch/load wait states (as openPCIE),
# for the measured eduBOS5 table (rv32_timing_config.h): the ISS then ends
# the default test within 0.02% of the RTL core. 0: wait states on top
# (see models/rv32/usercode/VUserMain0.cpp), 1.3% slow
ISS_BUS_CREDIT   = 1
# UART time base in simulation, in clocks (-1): 0 ticks every clock, a bit in
# 8.68 clocks, 80 times the hardware's speed (its 1us tick: 79 at 80 MHz), so
# console output costs little simulated time. The firmware drives the real
# UART registers either way.
UART_TICK_CLKS ?= 0
# the flash's SCK in simulation, clocks per half period: 2, 20 MHz (the
# least flash_spi takes; the hardware's 4: 10 MHz), so the boot's read of a
# saved configuration and the clock's flash work cost less simulated time.
# The firmware drives the real controller either way
FLASH_HALF_CLKS ?= 2
# 0: no waveform (no wave.fst; the run is faster)
TRACE            = 1
# 1: the end-to-end WireGuard test (README.md "End-to-end WireGuard test"):
# usercode/VUserMainWg.cpp plays a remote peer (eth1) and a LAN host (eth2)
# against the firmware, configured over the UART console (tb WG_E2E). The
# firmware runs its WireGuard timers WG_TIME_SCALE times faster, and calls
# the bench's table read-back (WG_E2E_HOOK). TRACE and TIMEOUTUS have their
# own defaults then
WG_E2E           = 0
WG_TIME_SCALE    = 20000
# the configuration flash's contents at time 0 (tb.sv FLASH_INIT_FILE): a
# $readmemh image, such as 2.sw/tests/config's "make preload" (#4, the
# preload test). Empty: the flash erased
FLASH_INIT       =
# a folder of its own for the build and the run (run-regression.sh's runs side
# by side), below this one: obj/, output/, the libraries, top.filelist and
# wave.fst go there, and the simulation runs in it. Empty: all in this folder
RUN_DIR          =

ifeq ("$(strip $(RUN_DIR))", "")
  RUN_ABS        = $(CURDIR)
  RUN_PFX        =
else
  # its real path (symbolic links resolved; it need not exist yet)
  RUN_ABS       := $(shell realpath -m -- '$(RUN_DIR)')
  RUN_PFX        = $(RUN_ABS)/
  RUN_CD         = cd $(RUN_ABS) &&
  # make clean deletes in it: only a folder below this one
  ifneq ("$(words $(RUN_DIR)):$(filter $(realpath $(CURDIR))/%,$(RUN_ABS))", "1:$(RUN_ABS)")
    $(error RUN_DIR must be a folder below this one (got "$(RUN_DIR)"))
  endif
endif

ifeq ("$(WG_E2E)", "1")
  ifeq ($(origin TRACE), file)
    TRACE        = 0
  endif
  ifeq ($(origin TIMEOUTUS), file)
    TIMEOUTUS    = 200000
  endif
  E2E_DEFS       = -DWG_TIME_SCALE=$(WG_TIME_SCALE) -DWG_E2E_HOOK
  E2E_INCL       = -I$(CURDIR)/../2.sw/app -I$(CURDIR)/../3.build/csr_build \
                   -I$(CURDIR)/../3.build/csr_build/generated-files
endif
ifeq ("$(TRACE)", "0")
  TRACEOPTS      =
  TRACEDEFS      = -DNO_TRACE
endif

# --------------------------------------------
# Global exported environment variables
# --------------------------------------------

HW_SRC          := $(CURDIR)/../1.hw
BLD_DIR         := $(CURDIR)/../3.build
SIM_DIR         := $(CURDIR)/../4.sim
TB_NAME         := tb

export BLD_DIR HW_SRC SIM_DIR TB_NAME

# --------------------------------------------
# VProc C/C++ variables
# --------------------------------------------

# Location of VProc and memory model libraries
COSIMDIR       = $(CURDIR)/models/cosim
UDPDIR         = $(CURDIR)/models/udpIpPg
UDP_C          = VUserMainUdp.cpp
UDPCODEDIR     = $(CURDIR)/usercode

# VProc external dependency (for VerilatorSimCtrl). Cloned next to the repo,
# one directory per version and patch, so that a bump gets a fresh clone, and
# patched with models/cosim/vproc-coroutine.patch: the user code runs as a
# coroutine on the simulator's thread, not a thread of its own (about 20x
# faster, and deterministic). The HDL and headers in models/cosim are the same
# version and patch (tools/vip-upgrade.sh).
VPROC_REPO     = https://github.com/wyvernSemi/vproc.git
VLIB           = $(RUN_ABS)/libvproc.a
VPROCVERSION   = ae80e5b5
VPROC_PATCH    = $(COSIMDIR)/vproc-coroutine.patch
VPROC_PATCHID := $(shell sha256sum $(VPROC_PATCH) | cut -c1-8)
VPROCDIR       = $(CURDIR)/../../vproc-$(VPROCVERSION)-$(VPROC_PATCHID)
VPROCMKFILE    = makefile.verilator
AUX_C          = VerilatorSimCtrl.cpp
AUXDIR         = $(VPROCDIR)/verilator/src

# Memory model (required by VProc build), at a commit past its last tag
MEMMODEL_REPO  = https://github.com/wyvernSemi/mem_model.git
MEMVERSION     = c7b9c62
MEMMODELDIR    = $(CURDIR)/../../mem_model-$(MEMVERSION)
MEM_C          = mem.c mem_model.c

# VProc user code lives in models/rv32/usercode: the sim-control node (VSC,
# node 15) always, the rv32 ISS for node 0 with BUILD=ISS. With BUILD=DEFAULT,
# node 0 runs the 2.sw firmware itself, compiled for the host (libuser).
VPROC_USRCDIR  = $(CURDIR)/models/rv32/usercode
VPROC_USER_C   = VUserMainVSC.cpp
ISS_USER_C     = VUserMain0.cpp mem_vproc_api.cpp uart.cpp rv32_cache.cpp vuserutils.cpp

# --------------------------------------------
# RV32 ISS variables (Linux/WSL only)
# --------------------------------------------
#
# If BUILD is ISS, then override user source code list and directory
# and define extra flags
#
VOBJDIR          = $(RUN_ABS)/obj

ifeq ("$(BUILD)", "ISS")

  # VProc ISS build: rv32 user code for node0 + VSC (node15) built into libvproc
  VPROC_USER_C   := $(VPROC_USER_C) $(ISS_USER_C)

  # UDP BFMs (nodes 1-4) stay in libuser from usercode/
  UDP_C          = VUserMainUdp.cpp

  # The ISS library is built here from the rv32 sources (upstream iss/src,
  # plus models/rv32/rv32-openpcie.patch), with upstream's flags
  RV32DIR        = $(CURDIR)/models/rv32
  RV32SRC        = $(RV32DIR)/src
  RV32INCLOPTS   = -I$(RV32SRC)
  RV32OBJDIR     = $(VOBJDIR)/rv32
  RV32LIB        = $(RV32OBJDIR)/librv32.a
  RV32LDOPTS     = $(RV32LIB)
  RV32OPTFLAG    = -O3
  RV32_CPP       = rv32i_cpu_elf rv32_cpu_gdb rv32i_cpu rv32csr_cpu rv32m_cpu rv32a_cpu \
                   rv32f_cpu rv32d_cpu rv32c_cpu rv32zba_cpu rv32zbb_cpu rv32zbs_cpu rv32zbc_cpu
  RV32OBJS       = $(addprefix $(RV32OBJDIR)/, $(RV32_CPP:=.o))
  RV32DEFS       = -DRV32_BUS_CREDIT=$(ISS_BUS_CREDIT)
else
  # node 0: the 2.sw firmware, compiled for the host as C++ with main()
  # renamed fw_main() for usercode/VUserMain0.cpp to call. Under VPROC its
  # register accesses (csr_regs.h) are VProc bus cycles. The same
  # sources and defines as 3.build/MakefileSW.
  USER_C        := VUserMain0.cpp $(USER_C)
  FW_C           = uart ethernet network string_bare chacha20 poly1305 chacha20poly1305 \
                   curve25519 x25519 blake2s hkdf random timer noise wg_session \
                   xchacha20poly1305 cookie flash rtc config
  FW_CPP         = main
endif

# WG_E2E=1: the peer and the LAN host in place of the UDP test
ifeq ("$(WG_E2E)", "1")
  UDP_C          = VUserMainWg.cpp
endif

# --------------------------------------------
# VProc user code build variables
# --------------------------------------------

# Compiler executables and standard flags
CC               = gcc
C++              = g++
CPPSTD           = -std=c++20

# C/C++ include paths for VProc, memory model and user code. The VProc and
# mem_model headers come from the clones only (not models/cosim/include, which
# is for the RTL-only Makefile), so one version is used.
INCLPATHS        = -I$(USRCODEDIR) -I$(UDPCODEDIR) -I$(UDPDIR)/include -I$(VPROCDIR)/code -I$(VPROCDIR)/verilator/src -I$(MEMMODELDIR)/src -I$(VPROC_USRCDIR) $(RV32INCLOPTS) $(E2E_INCL)
DEFS             = -DVERILATOR -DVPROC_SV -DVPROC $(E2E_DEFS)

# Object directories: libuser, libvproc (VProc's make file) and the ISS
# library each have their own, so a file name in two of them cannot collide
USROBJDIR        = $(VOBJDIR)/user
VPROCOBJDIR      = $(VOBJDIR)/vproc

# Separate C and C++ source files
USER_CPP_BASE    = $(notdir $(filter %cpp, $(USER_C) $(UDP_C)))
USER_C_BASE      = $(notdir $(filter %c,   $(USER_C) $(UDP_C)))

# Create list of object files (excluding any veriuser object)
VOBJS            = $(addprefix $(USROBJDIR)/,                 \
                    $(USER_C_BASE:%.c=%.o)                    \
                    $(USER_CPP_BASE:%.cpp=%.o)                \
                    $(addprefix fw_,$(FW_C:=.o) $(FW_CPP:=.o)))

# The firmware (BUILD=DEFAULT): its own directory first, as the ISS code
# has a uart.h too
FW_SRC_DIR       = $(CURDIR)/../2.sw/app
FW_HOST_FLAGS    = -x c++ -Dmain=fw_main -Wno-volatile -DTCM=1 -DHARVARD=1 -DUART_TEST \
                   -I$(FW_SRC_DIR) -I$(BLD_DIR)/csr_build -I$(BLD_DIR)/csr_build/generated-files
FW_HOST_DEPS     = $(wildcard $(FW_SRC_DIR)/*.h) $(BLD_DIR)/csr_build/csr_regs.h

USERLIB          = $(RUN_PFX)libuser.a

# Rule to build object file temporary directories
$(USROBJDIR) $(VPROCOBJDIR):
	@mkdir -p $@

# Rule to build user C sources
$(USROBJDIR)/%.o: $(USRCODEDIR)/%.c | $(USROBJDIR) $(VPROCDIR) $(MEMMODELDIR)
	@$(CC) -c -fPIC $(OPTFLAG) -Wno-write-strings $(DEFS) $(INCLPATHS) $< -o $@

# Rule to build user C++ sources
$(USROBJDIR)/%.o: $(USRCODEDIR)/%.cpp | $(USROBJDIR) $(VPROCDIR) $(MEMMODELDIR)
	@$(C++) -c -fPIC $(OPTFLAG) $(CPPSTD) -Wno-write-strings $(DEFS) $(INCLPATHS) $< -o $@

# Rules to build the firmware for the host (BUILD=DEFAULT)
$(USROBJDIR)/fw_%.o: $(FW_SRC_DIR)/%.c $(FW_HOST_DEPS) | $(USROBJDIR) $(VPROCDIR) $(MEMMODELDIR)
	@$(C++) -c -fPIC $(OPTFLAG) $(CPPSTD) $(FW_HOST_FLAGS) $(DEFS) $(INCLPATHS) $< -o $@

$(USROBJDIR)/fw_%.o: $(FW_SRC_DIR)/%.cpp $(FW_HOST_DEPS) | $(USROBJDIR) $(VPROCDIR) $(MEMMODELDIR)
	@$(C++) -c -fPIC $(OPTFLAG) $(CPPSTD) $(FW_HOST_FLAGS) $(DEFS) $(INCLPATHS) $< -o $@

# Rule to build UDP user C sources
$(USROBJDIR)/%.o: $(UDPCODEDIR)/%.c | $(USROBJDIR) $(VPROCDIR) $(MEMMODELDIR)
	@$(CC) -c -fPIC $(OPTFLAG) -Wno-write-strings $(DEFS) $(INCLPATHS) $< -o $@

# Rule to build UDP user C++ sources
$(USROBJDIR)/%.o: $(UDPCODEDIR)/%.cpp | $(USROBJDIR) $(VPROCDIR) $(MEMMODELDIR)
	@$(C++) -c -fPIC $(OPTFLAG) $(CPPSTD) -Wno-write-strings $(DEFS) $(INCLPATHS) $< -o $@

# The node 0 code differs per BUILD (native test code in libuser, or the ISS
# in libvproc): a change of BUILD, of the model versions, of ISS_BUS_CREDIT
# or of the user code lists (USER_C, UDP_C) throws the objects and both
# libraries away, so the next build cannot mix them. obj/.build holds the
# configuration of the last build.
BUILD_CFG        = $(CPU) $(BUILD) $(VPROCVERSION) $(MEMVERSION) $(ISS_BUS_CREDIT) $(USER_C) $(UDP_C) \
                   $(WG_E2E) $(WG_TIME_SCALE)
BUILD_STAMP      = $(VOBJDIR)/.build
$(BUILD_STAMP): FORCE
	@mkdir -p $(VOBJDIR)
	@if [ "$$(cat $@ 2>/dev/null)" != "$(BUILD_CFG)" ]; then              \
	    rm -rf $(USROBJDIR) $(VPROCOBJDIR) $(USERLIB) $(VLIB);            \
	    echo "$(BUILD_CFG)" > $@;                                         \
	fi

FORCE:

# Rule to build library of user code
# Note: delete existing archive first to avoid stale objects (e.g. switching UDP_C),
# and the simulator: Verilator's make does not see a new library, so it relinks
$(USERLIB): $(BUILD_STAMP) $(VOBJS)
	@rm -f $(USERLIB) $(SIMEXE)
	@ar crs $(USERLIB) $(VOBJS)

# Rules to build the rv32 ISS library (BUILD=ISS)
ifeq ("$(BUILD)", "ISS")
$(RV32OBJDIR):
	@mkdir -p $@

$(RV32OBJDIR)/%.o: $(RV32SRC)/%.cpp $(wildcard $(RV32SRC)/*.h) | $(RV32OBJDIR)
	@$(C++) -c -fPIC $(RV32OPTFLAG) -I$(RV32SRC) -D_REENTRANT $< -o $@

$(RV32LIB): $(RV32OBJS)
	@rm -f $@
	@ar cr $@ $(RV32OBJS)
endif

UDPLDOPT         = -ludplnx

WARNOPTS       = -Wall models/config.vlt
USRCDEFS      = -DMEM_MODEL_DEFAULT_ENDIAN=1

# --------------------------------------------
# Simulation variables
# --------------------------------------------

TBFILELIST    = $(TB_NAME).filelist
# the local copy of $(HW_SRC)/$(TOPFILELIST), soc_cpu filtered (see its rule)
TOPLOCAL      = $(RUN_PFX)$(TOPFILELIST)

WORKDIR          = $(RUN_PFX)output

SIMOPTS       = --cc                                          \
                --timescale 1ns/1ns                           \
                --exe versimSV.cpp                            \
                -sv                                           \
                $(TRACEOPTS) $(TIMINGOPT) $(USRSIMOPTS)       \
                -GRUN_SIM_US=$(TIMEOUTUS)                     \
                -GDISABLE_SIM_CTRL=$(DISABLE_SIM_CTRL)        \
                -GUART_TICK_CLKS=$(UART_TICK_CLKS)            \
                -GFLASH_HALF_CLKS=$(FLASH_HALF_CLKS)          \
                -GWG_E2E=$(WG_E2E)                            \
                $(VPROCDIR)/verilator/verilator_sim_ctrl.sv   \
                -Mdir $(WORKDIR)                              \
                -Wno-WIDTH

SIMDEFS          = +define+VPROC_BYTE_ENABLE                  \
                   +define+SIM_ONLY
# debug prints need no define: run $(SIMEXE) with +CSR_DEBUG=1, +RAM_DEBUG=1,
# +UART_DEBUG=1 or +UART_BFM_DEBUG=1

SIMINCLPATHS     = -I$(CURDIR) -I$(COSIMDIR) -I$(UDPDIR)/verilator -I$(VPROCDIR) -I$(VPROCDIR)/verilator -I$(MEMMODELDIR)
SIMCFLAGS        = -std=c++20 -Wno-attributes $(TRACEDEFS) $(USRCFLAGS)

# Get OS type
OSTYPE          := $(shell uname)

ifneq ($(OSTYPE), Linux)
  SIMLDFLAGS     = -Wl,-export-all-symbols
else
  SIMLDFLAGS     = -Wl,-E
endif

# the generated C++ built in parallel: a cold build (new firmware image or
# RTL) is most of a co-simulation run
NPROC           ?= $(shell nproc 2>/dev/null || echo 1)
SIMMAKEFLAGS     = --quiet -j$(NPROC)
SIMEXE           = $(WORKDIR)/V$(TB_NAME)
# registers without a reset or an initial value start at random values, so a
# missing reset shows: SEED=<n> repeats a run, SEED=off starts them at 0
ifndef SEED
  SEED          := $(shell bash -c 'echo $$((RANDOM + 1))')
endif
# also the UDP test's payload pattern (usercode/VUserMainUdp.cpp)
export SEED
SIMCMD          = $(SIMEXE) $(if $(filter off,$(SEED)),,+verilator+rand+reset+2 +verilator+seed+$(SEED))

# SIM=janushdl: the models' shared library, and the jhdl command line
ifeq ("$(SIM)", "janushdl")
  SIMEXE         = $(VOBJDIR)/libvprocdpi.so
  SIMCMD         = jhdl --top $(TB_NAME) --timescale 1ns/1ns  \
                   $(SIMDEFS)                                 \
                   $(patsubst -I%,+incdir+%,$(SIMINCLPATHS))  \
                   -f $(TOPLOCAL) -f $(abspath $(TBFILELIST)) \
                   $(VPROCDIR)/verilator/verilator_sim_ctrl.sv \
                   -gRUN_SIM_US=$(TIMEOUTUS)                  \
                   -gDISABLE_SIM_CTRL=$(DISABLE_SIM_CTRL)     \
                   -gUART_TICK_CLKS=$(UART_TICK_CLKS)         \
                   -gFLASH_HALF_CLKS=$(FLASH_HALF_CLKS)       \
                   -gWG_E2E=$(WG_E2E)                         \
                   --xprop $(XPROP) $(JHDL_FLAGS)             \
                   --sv-lib $(SIMEXE) $(USRSIMOPTS)
else ifneq ("$(SIM)", "verilator")
  $(error SIM must be verilator or janushdl (got "$(SIM)"))
endif

WAVEFILE         = $(RUN_PFX)wave.fst

#
# Formatting
#

SPC =

#======================================================
# BUILD RULES
#======================================================

.PHONY: all compile run rungui gui help clean FORCE

# make with no target builds: the first rule above is $(BUILD_STAMP)
.DEFAULT_GOAL := all
all: $(TOPLOCAL) $(SIMEXE)

#
# Call VProc's Verilator test makefile to compile library into
# this directory, including the memory model code and user code.
#
$(VLIB): $(BUILD_STAMP) $(VPROCDIR) $(MEMMODELDIR) $(addprefix $(VPROC_USRCDIR)/,$(VPROC_USER_C)) | $(VPROCOBJDIR)
	@make --no-print-directory -C $(VPROCDIR)/test        \
              -f $(VPROCMKFILE) ARCHFLAG=$(OPTFLAG)           \
              USRFLAGS="$(INCLPATHS) $(USRCDEFS) $(RV32DEFS) $(USRFLAGS)" \
              USRCDIR=$(VPROC_USRCDIR)                        \
              USER_C="$(VPROC_USER_C)"                        \
              MEMMODELDIR=$(MEMMODELDIR)/src                  \
              MEM_C="$(MEM_C)"                                \
              AUXDIR=$(AUXDIR)                                \
              AUX_C="$(AUX_C)"                                \
              TESTDIR=$(RUN_ABS)                              \
              VOBJDIR=$(VPROCOBJDIR)                          \
              $(VLIB)

#
# Compile simulation C++ code. The executable is always relinked: the
# Verilator make file does not track the libraries, and the linker (mold)
# fails to overwrite an existing executable on a network share.
#
compile: $(USERLIB) $(VLIB) $(RV32LIB) $(TOPLOCAL)
	@rm -f $(SIMEXE)
	@verilator    $(WARNOPTS)                            \
	               -F $(TOPLOCAL)                         \
                   -F $(TBFILELIST)                       \
	               $(SIMOPTS)                             \
	               $(SIMDEFS) $(SIMINCLPATHS)             \
	               $(ARE_TESTS)                           \
	   --top       $(TB_NAME)                             \
	   -MAKEFLAGS "$(SIMMAKEFLAGS)"                       \
	   -CFLAGS    "$(SIMCFLAGS)"                          \
	   -LDFLAGS   "$(SIMLDFLAGS)                          \
	               -Wl,-whole-archive                     \
	               -L$(RUN_ABS) -lvproc                   \
	               -L$(RUN_ABS) -luser                    \
	               -L$(UDPDIR)/lib $(UDPLDOPT)            \
	               -Wl,-no-whole-archive                  \
	               -ldl $(RV32LDOPTS)"

ifeq ("$(SIM)", "janushdl")
#
# The DPI-C models as one shared library, for jhdl --sv-lib. flushfst(),
# which VerilatorSimCtrl calls, is in versimSV.cpp: an empty one here.
#
$(SIMEXE): $(USERLIB) $(VLIB) $(RV32LIB)
	@echo 'void flushfst() {}' | $(C++) -x c++ -c -fPIC - -o $(VOBJDIR)/flushfst.o
	@$(C++) -shared -o $@                                 \
	               -Wl,-whole-archive                     \
	               $(VLIB) $(USERLIB)                     \
	               -L$(UDPDIR)/lib $(UDPLDOPT)            \
	               -Wl,-no-whole-archive                  \
	               $(VOBJDIR)/flushfst.o $(RV32LDOPTS) -ldl
else
#
# Generate Verilator test bench executable
#
$(SIMEXE): compile
	@+make --no-print-directory $(SIMMAKEFLAGS) -C$(WORKDIR) -f V$(TB_NAME).mk V$(TB_NAME)
endif

# Create local file list for top, with the RTL soc_cpu files removed, so
# soc_cpu.VPROC is used instead (CPU=vproc). CPU=rtl keeps them, and drops
# soc_cpu.VPROC from the test bench list.
ifeq ("$(CPU)", "rtl")
  SOCCPUMATCH    = __rtl_soc_cpu_kept__
  TBFILELIST     = $(VOBJDIR)/$(TB_NAME)_rtl.filelist
compile $(SIMEXE): $(TBFILELIST)
$(TBFILELIST): $(TB_NAME).filelist $(BUILD_STAMP)
	@grep -v "soc_cpu.VPROC.sv" $< > $@
# The RTL CPU's program, read at time 0 (tb.sv IMEM_INIT_FILE), not compiled
# in: one $readmemh word a line, from the firmware build's main.bin (the data
# of imem.INIT.vh), given by its absolute path (imem.sv stops when it is
# missing). A new firmware changes only this file
IMEM_HEX        = $(VOBJDIR)/imem.INIT.hex
ifeq ("$(SIM)", "janushdl")
  SIMCMD        += -gIMEM_INIT_FILE=$(IMEM_HEX)
else
  SIMOPTS       += -GIMEM_INIT_FILE='"$(IMEM_HEX)"'
endif
# The firmware (SW_MAIN, FW_BIN, CROSS: see the top), built in obj/sw_build
# when one of its sources, MakefileSW, soc_pkg.sv (the memory sizes), the
# CSR headers, SW_MAIN or CROSS changes
FW_BLD          = $(VOBJDIR)/sw_build
FW_MAIN_DIR     = $(abspath $(if $(strip $(SW_MAIN)),$(SW_MAIN),$(FW_SRC_DIR)))
FW_IMG          = $(if $(strip $(FW_BIN)),$(abspath $(FW_BIN)),$(FW_BLD)/main.bin)
all: $(IMEM_HEX)
$(IMEM_HEX): $(FW_IMG)
	@mkdir -p $(VOBJDIR)
	@od -An -v -tx4 -w4 --endian=little $< | tr -d ' ' > $@
ifeq ("$(strip $(FW_BIN))", "")
FW_CFG          = $(FW_MAIN_DIR) $(CROSS)
FW_STAMP        = $(FW_BLD)/.cfg
$(FW_STAMP): FORCE
	@mkdir -p $(FW_BLD)
	@[ "$$(cat $@ 2>/dev/null)" = "$(FW_CFG)" ] || echo "$(FW_CFG)" > $@
$(FW_BLD)/main.bin: $(FW_STAMP) $(wildcard $(FW_SRC_DIR)/*.[ch] $(FW_SRC_DIR)/*.cpp)  \
                    $(wildcard $(FW_MAIN_DIR)/*.[ch] $(FW_MAIN_DIR)/*.cpp)            \
                    $(CURDIR)/../2.sw/boot_crt.s $(CURDIR)/../2.sw/link_map.lds       \
                    $(BLD_DIR)/MakefileSW $(BLD_DIR)/imem.INIT.py                     \
                    $(HW_SRC)/ip.infra/soc_pkg.sv $(BLD_DIR)/csr_build/csr_regs.h     \
                    $(wildcard $(BLD_DIR)/csr_build/generated-files/*.h)
	@command -v $(CROSS)g++ > /dev/null ||                                        \
	    { echo "No RISC-V gcc $(CROSS)g++ (none of riscv-none-elf-, riscv64-unknown-elf- on PATH): add one to PATH, set CROSS=<prefix>, or run the tracked image: FW_BIN=$(BLD_DIR)/sw_build/main.bin"; exit 1; }
	@echo "Firmware: $(FW_MAIN_DIR)/main.cpp, $(CROSS)g++, into $(FW_BLD)"
	@$(MAKE) --no-print-directory -s -j1 -C $(BLD_DIR) -f MakefileSW CROSS=$(CROSS) \
	    SW_MAIN=$(FW_MAIN_DIR) SW_BLD=$(FW_BLD) sw_all > $(FW_BLD)/build.log 2>&1 \
	    || { cat $(FW_BLD)/build.log; exit 1; }
endif
endif
# the flash's image (FLASH_INIT), by its absolute path; like the other
# parameters (USRSIMOPTS), a new one needs make clean
ifneq ("$(strip $(FLASH_INIT))", "")
  ifeq ("$(SIM)", "janushdl")
    SIMCMD      += -gFLASH_INIT_FILE=$(abspath $(FLASH_INIT))
  else
    SIMOPTS     += -GFLASH_INIT_FILE='"$(abspath $(FLASH_INIT))"'
  endif
endif
$(TOPLOCAL): $(HW_SRC)/$(TOPFILELIST) $(BUILD_STAMP)
	@sed -e "/$(SOCCPUMATCH)/d" $< > $@

# RUN_DIR: what the simulation reads from its folder, there too:
# vusermain.cfg, its ./ and ../ paths made absolute, and tools/
ifneq ("$(RUN_ABS)", "$(CURDIR)")
  RUN_INPUTS     = $(RUN_ABS)/vusermain.cfg $(RUN_ABS)/tools
all: $(RUN_INPUTS)
$(RUN_ABS)/vusermain.cfg: vusermain.cfg
	@mkdir -p $(RUN_ABS)
	@sed -e 's#\([ \t]\)\(\.\.\?/\)#\1$(CURDIR)/\2#g' $< > $@
$(RUN_ABS)/tools:
	@mkdir -p $(RUN_ABS)
	@ln -sfn $(CURDIR)/tools $@
endif

# The generated ChaCha20-Poly1305 core, kept gzip'd (3.build/pypeline_build/soc).
# make unpack: only this (run-regression.sh, before its runs side by side)
CORE_V = $(BLD_DIR)/pypeline_build/soc/chacha20poly1305_encrypt_decrypt_shared.v
.PHONY: unpack
compile all unpack: $(CORE_V)
$(CORE_V): $(CORE_V).gz
	@gunzip -c $< > $@

# Clone the VIP models (VProc, mem_model) only
.PHONY: vip
vip: $(VPROCDIR) $(MEMMODELDIR)

# Check out VProc repo if not at expected location, and apply our patch.
# VPROCVERSION may be a commit, which --branch cannot take: clone, check out.
$(VPROCDIR):
	@rm -rf $(VPROCDIR).tmp
	@git clone -q --recursive $(VPROC_REPO) $(VPROCDIR).tmp
	@git -C $(VPROCDIR).tmp -c advice.detachedHead=false checkout -q $(VPROCVERSION)
	@sed -i 's/\r$$//' $(VPROCDIR).tmp/code/*.c $(VPROCDIR).tmp/code/*.h
	@patch -s -p1 -d $(VPROCDIR).tmp < $(VPROC_PATCH)
	@mv $(VPROCDIR).tmp $(VPROCDIR)

# Check out memory model repo if not at expected location. MEMVERSION is a
# commit, which --branch cannot take: clone, then check it out.
$(MEMMODELDIR):
	@git clone -q $(MEMMODEL_REPO) $(MEMMODELDIR)
	@git -C $(MEMMODELDIR) -c advice.detachedHead=false checkout -q $(MEMVERSION)

#======================================================
# EXECUTION RULES
#======================================================

run: all
	@echo "SEED=$(SEED)"
	@$(RUN_CD) $(SIMCMD)

# run, then show the waveform in WaveCrux; the session (decoders, colors) is
# opened with File > Open, as WaveCrux takes only a waveform on its command line
rungui: all
	@echo "SEED=$(SEED)"
	@$(RUN_CD) $(SIMCMD) | tee $(RUN_PFX)sim.log
	@case "$(WAVECRUX)" in *.exe) w=$$(wslpath -w $(WAVEFILE));; *) w=$(WAVEFILE);; esac; \
	    "$(WAVECRUX)" "$$w" >/dev/null 2>&1 &
	@echo "WaveCrux: File > Open $(WAVESESSION) for the decoded view"

gui: rungui

help:
	@$(info make -f MakefileVProc.mk help          Display this message)
	@$(info make -f MakefileVProc.mk               Build C/C++ and HDL code without running simulation)
	@$(info make -f MakefileVProc.mk run           Build and run batch simulation)
	@$(info make -f MakefileVProc.mk rungui/gui    Build and run GUI simulation)
	@$(info make -f MakefileVProc.mk clean         clean previous build artefacts)
	@$(info )
	@$(info Command line configurable variables:)
	@$(info $(SPC) $(SPC) USER_C:           extra user source files for libuser; BUILD=DEFAULT adds VUserMain0.cpp itself, do not list it (default blank))
	@$(info $(SPC) $(SPC) USRCODEDIR:       directory containing user source code (default $$(CURDIR)/usercode))
	@$(info $(SPC) $(SPC) OPTFLAG:          Optimisation flag for VProc code (default -g))
	@$(info $(SPC) $(SPC) TIMINGOPT:        Verilator timing flags (default --timing))
	@$(info $(SPC) $(SPC) TRACEOPTS:        Verilator trace flags (default --trace-fst --trace-structs))
	@$(info $(SPC) $(SPC) TOPFILELIST:      RTL file list name (default top.filelist))
	@$(info $(SPC) $(SPC) SOCCPUMATCH:      string to match for soc_cpu filtering in h/w file list (default ip.cpu))
	@$(info $(SPC) $(SPC) USRSIMOPTS:       additional Verilator flags, such as setting generics (default blank))
	@$(info $(SPC) $(SPC) WAVESESSION:      WaveCrux session to open after make gui (default wave.GMII.wavecrux))
	@$(info $(SPC) $(SPC) WAVECRUX:         WaveCrux program (default wavecrux; a Windows .exe works under WSL))
	@$(info $(SPC) $(SPC) BUILD:            Select build type from DEFAULT or ISS (default DEFAULT))
	@$(info $(SPC) $(SPC) CPU:              vproc (VProc soc_cpu) or rtl (the RTL soc_cpu in 1.hw/top.filelist) (default vproc))
	@$(info $(SPC) $(SPC) SW_MAIN:          CPU=rtl: the firmware's main.cpp folder, built into obj/sw_build (default blank: 2.sw/app))
	@$(info $(SPC) $(SPC) FW_BIN:           CPU=rtl: run this main.bin, not built (default blank: build SW_MAIN))
	@$(info $(SPC) $(SPC) CROSS:            CPU=rtl: RISC-V toolchain prefix (default riscv-none-elf- if on PATH, else riscv64-unknown-elf-))
	@$(info $(SPC) $(SPC) SIM:              verilator or janushdl; janushdl has the run target only (default verilator))
	@$(info $(SPC) $(SPC) XPROP:            SIM=janushdl: merge (an if or case on X takes both ways, listed at the end) or standard (default merge))
	@$(info $(SPC) $(SPC) JHDL_FLAGS:       SIM=janushdl: more jhdl options (default --strict: code IEEE 1800 forbids is an error))
	@$(info $(SPC) $(SPC) TIMEOUTUS:        Test bench timeout period in microseconds (default 50000))
	@$(info $(SPC) $(SPC) SEED:             random start values of registers without a reset: <n> repeats a run, off starts them at 0 (default another one each run))
	@$(info $(SPC) $(SPC) DISABLE_SIM_CTRL: Disable/enable Verilator simulation control (default disabled))
	@$(info $(SPC) $(SPC) ISS_BUS_CREDIT:   BUILD=ISS: 1 for bus credit and no fetch/load wait states (default 1))
	@$(info $(SPC) $(SPC) UART_TICK_CLKS:     UART time base in clocks-1; 0 = 80x the hardware speed (a bit in 8.68 clocks), 79 = hardware (default 0))
	@$(info $(SPC) $(SPC) FLASH_HALF_CLKS:    the flash's SCK, clocks per half period; 2 = 20 MHz (the least), 4 = hardware, 10 MHz (default 2))
	@$(info $(SPC) $(SPC) TRACE:            0: no waveform, faster (default 1; 0 with WG_E2E=1))
	@$(info $(SPC) $(SPC) WG_E2E:           1: the end-to-end WireGuard test, usercode/VUserMainWg.cpp (default 0))
	@$(info $(SPC) $(SPC) FLASH_INIT:       the configuration flash's $$readmemh image at time 0 (default blank: erased))
	@$(info $(SPC) $(SPC) WG_TIME_SCALE:    WG_E2E=1: the firmware's WireGuard timers this many times faster (default 20000))
	@$(info $(SPC) $(SPC) RUN_DIR:          a folder below this one for the build and the run (default blank: this one))
	@$(info $(SPC) $(SPC) NPROC:            jobs of the generated C++ build (default all the cores))
	@$(info )

#======================================================
# CLEANING RULES
#======================================================

# (RUN_DIR's tools: only the link this make file made)
clean:
	@rm -rf $(WORKDIR) $(WAVEFILE) $(TOPLOCAL) $(VOBJDIR) $(USERLIB) $(VLIB) obj_dir
ifneq ("$(RUN_INPUTS)", "")
	@rm -f $(RUN_ABS)/vusermain.cfg
	@[ ! -L $(RUN_ABS)/tools ] || rm -f $(RUN_ABS)/tools
endif

# -----------------------------------------------------------------------------
# Project:     WireGuard-FPGA
# Description: NLnet-funded open-source implementation
# Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
# -----------------------------------------------------------------------------
