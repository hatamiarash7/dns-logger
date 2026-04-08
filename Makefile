# SPDX-License-Identifier: GPL-2.0
# DNS Logger - Makefile for eBPF CO-RE program (Kernel 6.x)

CLANG      ?= clang
BPFTOOL    ?= bpftool
CC         ?= gcc
ARCH       := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')

# Paths
LIBBPF_INC := /usr/include
OUTPUT     := .output

# BPF compilation flags
BPF_CFLAGS := -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) \
              -I$(OUTPUT) -I$(LIBBPF_INC)

# User-space compilation flags
CFLAGS     := -g -O2 -Wall -I$(OUTPUT) -I$(LIBBPF_INC)
LDFLAGS    := -lbpf -lelf -lz

.PHONY: all clean vmlinux format

all: $(OUTPUT) dns_logger

$(OUTPUT):
	mkdir -p $(OUTPUT)

# Generate vmlinux.h from running kernel's BTF
vmlinux:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h

# Step 1: Compile BPF program to .o
$(OUTPUT)/dns_logger.bpf.o: dns_logger.bpf.c vmlinux.h | $(OUTPUT)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

# Step 2: Generate BPF skeleton header
$(OUTPUT)/dns_logger.skel.h: $(OUTPUT)/dns_logger.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

# Step 3: Compile user-space loader
dns_logger: dns_logger.c $(OUTPUT)/dns_logger.skel.h
	$(CC) $(CFLAGS) -I$(OUTPUT) -include $(OUTPUT)/dns_logger.skel.h \
		$< -o $@ $(LDFLAGS)

# Format source files
format:
	clang-format -i dns_logger.bpf.c dns_logger.c

clean:
	rm -rf $(OUTPUT) dns_logger
