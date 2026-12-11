# Makefile for ChaCha20-Poly1305 AEAD implementation (host build, Linux/WSL)
#   make        -> build_output/chacha20poly1305_test (+ objdump -s of each object)
#   make run    build and run the test

CC = gcc
CFLAGS = -Wall -Wextra -O2 -std=c99
LDFLAGS =
# objdump -s dumps each object as hex
OBJDUMP = objdump
BUILD_DIR = build_output

SRCS = main.c chacha20.c poly1305.c chacha20poly1305.c string_bare.c
OBJS = $(patsubst %.c, $(BUILD_DIR)/%.o, $(SRCS))
HEX_FILES = $(patsubst %.o, %.hex, $(OBJS))

TARGET = $(BUILD_DIR)/chacha20poly1305_test

all: $(TARGET) $(HEX_FILES)

$(BUILD_DIR):
	mkdir -p $@

# Link the final executable
$(TARGET): $(OBJS) | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(OBJS) -o $(TARGET) $(LDFLAGS)

# Compile each .c file into a .o file in build_output/
$(BUILD_DIR)/%.o: %.c $(wildcard *.h) | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

# Generate .hex file from .o file
$(BUILD_DIR)/%.hex: $(BUILD_DIR)/%.o
	$(OBJDUMP) -s $< > $@

run: $(TARGET)
	./$(TARGET)

# Clean build_output directory
clean:
	rm -rf $(BUILD_DIR)

.PHONY: all run clean
