# ** ----------------------------------------------------------------
# ** PicoRV32 blinky on the ALINX AX7201 (Artix-7 200T, FBG484, -2)
# **
# **   make CROSS=riscv-none-elf- firmware   firmware -> 2.sw/main.bin, progmem.v
# **   make                                  openXC7 bitstream -> top.bit
# **   make CROSS=riscv-none-elf- hex_chacha ChaCha20-Poly1305 test firmware
# **
# ** openXC7 main: Yosys, nextpnr-himbaechel through the nextpnr-xilinx
# ** shim, fpga-as. OPENXC7_ROOT is the openXC7 prefix: NEXTPNR_XILINX_DIR,
# ** else the directory above the nextpnr-xilinx on PATH.
# ** ----------------------------------------------------------------

OPENXC7_ROOT   ?= $(or $(NEXTPNR_XILINX_DIR),$(abspath $(dir $(shell command -v nextpnr-xilinx))..))
PRJXRAY_DB_DIR ?= $(OPENXC7_ROOT)/share/nextpnr/prjxray-db
# ** openXC7's tools first: its bin need not be on the shell's PATH
export PATH := $(OPENXC7_ROOT)/venv/bin:$(OPENXC7_ROOT)/bin:$(PATH)
XILINX_GEN      = $(OPENXC7_ROOT)/share/nextpnr/himbaechel/uarch/xilinx/gen/xilinx_gen.py

YOSYS          ?= yosys
NEXTPNR_XILINX ?= nextpnr-xilinx
BBASM          ?= bbasm
FPGA_AS        ?= fpga-as
PYTHON         ?= python3
OPENFPGALOADER ?= openFPGALoader
# ** JTAG cable of openFPGALoader, e.g. -c digilent_hs2
OFL_CABLE      ?= -c ft2232

DB_DIR = $(PRJXRAY_DB_DIR)
CHIPDB = ./chipdb

PART = xc7a200tfbg484-2

CURR_DIR := $(CURDIR)
SW_DIR := $(CURR_DIR)/2.sw

SRC_FILES := $(CURR_DIR)/1.hw/top.v \
             $(CURR_DIR)/1.hw/fpgatech_lib/XILINX/fpga_plls.v \
             $(CURR_DIR)/1.hw/external_lib/axis/sync_reset.v \
             $(CURR_DIR)/1.hw/ip.cpu/picosoc_noflash.v \
             $(CURR_DIR)/1.hw/ip.cpu/picorv32.v \
             $(CURR_DIR)/1.hw/ip.misc/simpleuart.v \
             $(CURR_DIR)/progmem.v

XDC_FILE := $(CURR_DIR)/1.hw/top.xdc

.PHONY: all
all: top.bit

.PHONY: program
program: top.bit
	$(OPENFPGALOADER) $(OFL_CABLE) --fpga-part xc7a200tfbg484 --bitstream $<

top.json: $(SRC_FILES)
	$(YOSYS) -q -p "synth_xilinx -flatten -abc9 -arch xc7 -top top; write_json top.json" $(SRC_FILES)

# The chip database only needs to be generated once
# that is why we don't clean it with make clean
${CHIPDB}/${PART}.bin:
	@mkdir -p ${CHIPDB}
	$(PYTHON) $(XILINX_GEN) --xray $(DB_DIR)/artix7 --device xc7a200t --bba ${PART}.bba
	$(BBASM) -l ${PART}.bba $@
	rm -f ${PART}.bba

# nextpnr gets the port constraints only (pins, I/O standards, clocks)
top.nextpnr.xdc: $(XDC_FILE)
	grep -E 'get_ports' $< | grep -v -E '^\s*#' > $@

top.fasm: top.json ${CHIPDB}/${PART}.bin top.nextpnr.xdc
	$(NEXTPNR_XILINX) --chipdb ${CHIPDB}/${PART}.bin --xdc top.nextpnr.xdc --json top.json --fasm $@

top.bit: top.fasm
	$(FPGA_AS) --prjxray_db_path=$(DB_DIR)/artix7 --part $(PART) < $< > $@

# ** Ensure the required RISC-V GCC package is installed:
# ** Command: apt install gcc-riscv64-unknown-elf
# ** Override for another toolchain, e.g.: make CROSS=riscv-none-elf- (xPack)
CROSS ?= riscv64-unknown-elf-
CFLAGS =

hex: $(SW_DIR)/main.elf
	$(CROSS)objcopy -O verilog $< $(SW_DIR)/main.hex

firmware: $(SW_DIR)/main.elf
	$(CROSS)objcopy -O binary $< $(SW_DIR)/main.bin
	$(PYTHON) progmem.py

$(SW_DIR)/main.elf: $(SW_DIR)/main.lds $(SW_DIR)/start.s $(SW_DIR)/main.c $(SW_DIR)/uart.c $(SW_DIR)/uart.h
	$(CROSS)gcc $(CFLAGS) -march=rv32im -mabi=ilp32 -Wl,--build-id=none,-Bstatic,-T,$(SW_DIR)/main.lds,-Map,$(SW_DIR)/main.map,--strip-debug -ffreestanding -nostdlib -o $@ $(SW_DIR)/start.s $(SW_DIR)/main.c $(SW_DIR)/uart.c

$(SW_DIR)/main.lds: $(SW_DIR)/sections.lds
	$(CROSS)cpp -P -o $@ $<

# --- chacha20poly1305 ---
CHACHA_DIR = 2.sw/chacha20poly1305

hex_chacha: $(CHACHA_DIR)/main.elf
	$(CROSS)objcopy -O verilog $< $(CHACHA_DIR)/main.hex

# progmem.py reads 2.sw/main.bin, so the ChaCha20 image goes there
firmware_chacha: $(CHACHA_DIR)/main.elf
	$(CROSS)objcopy -O binary $< $(SW_DIR)/main.bin
	$(PYTHON) progmem.py

$(CHACHA_DIR)/main.elf: $(CHACHA_DIR)/main.lds $(CHACHA_DIR)/start.s $(CHACHA_DIR)/main.c $(CHACHA_DIR)/chacha20.c $(CHACHA_DIR)/chacha20.h \
	$(CHACHA_DIR)/chacha20poly1305.c $(CHACHA_DIR)/chacha20poly1305.h $(CHACHA_DIR)/poly1305.c $(CHACHA_DIR)/poly1305.h \
	$(CHACHA_DIR)/wireguard.h $(CHACHA_DIR)/string_bare.c $(CHACHA_DIR)/string_bare.h
	$(CROSS)gcc $(CFLAGS) -march=rv32im -mabi=ilp32 -Wl,--build-id=none,-Bstatic,-T,$(CHACHA_DIR)/main.lds,-Map,$(CHACHA_DIR)/main.map,--strip-debug \
		-ffreestanding -nostdlib -o $@ $(CHACHA_DIR)/start.s $(CHACHA_DIR)/main.c $(CHACHA_DIR)/chacha20.c $(CHACHA_DIR)/chacha20poly1305.c \
		$(CHACHA_DIR)/poly1305.c $(CHACHA_DIR)/string_bare.c

$(CHACHA_DIR)/main.lds: $(CHACHA_DIR)/sections.lds
	$(CROSS)cpp -P -o $@ $<

.PHONY: clean clean_fw hex firmware hex_chacha firmware_chacha
clean:
	@rm -f *.bit
	@rm -f *.fasm
	@rm -f *.json
	@rm -f top.nextpnr.xdc
clean_fw:
	rm -f $(CURR_DIR)/2.sw/main.elf
	rm -f $(CURR_DIR)/2.sw/main.lds
	rm -f $(CURR_DIR)/2.sw/main.map
	rm -f $(CURR_DIR)/2.sw/main.bin
	rm -f progmem.v
	rm -f firmware.hex
	rm -f $(CURR_DIR)/2.sw/main.hex
	rm -f $(CHACHA_DIR)/main.elf $(CHACHA_DIR)/main.lds $(CHACHA_DIR)/main.map $(CHACHA_DIR)/main.hex
