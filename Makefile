# SPDX-License-Identifier: GPL-2.0
CLANG        ?= clang
CLANG_FORMAT ?= clang-format
CLANG_TIDY   ?= clang-tidy
BPFTOOL      ?= bpftool
BTF          ?= /sys/kernel/btf/vmlinux
PYTHON       ?= python3
UNAME_M      ?= $(shell uname -m)
ARCH         ?= $(shell echo '$(UNAME_M)' | sed -e 's/^x86_64$$/x86/' -e 's/^aarch64$$/arm64/')
OUTPUT       := .output

CPPFLAGS    += -I. -isystem $(OUTPUT)
CFLAGS      ?= -O2 -g
WARNINGS     = -Wall -Wextra -Wformat=2 -Wshadow -Wstrict-prototypes
BPF_CFLAGS  ?= -O2 -g
BPF_FLAGS    = -target bpf -mcpu=v1 -D__TARGET_ARCH_$(ARCH) $(CPPFLAGS)
LDLIBS      += -lbpf -lelf -lz

CORE_SRC     = wire.c stream.c output.c forward.c options.c
HEADERS      = event.h wire.h stream.h output.h forward.h options.h
USER_SRC     = dns_logger.c $(CORE_SRC)
TEST_SRC     = tests/unit.c
FORMAT_SRC   = $(USER_SRC) $(HEADERS) dns_logger.bpf.c $(TEST_SRC) tests/forward.c

.DEFAULT_GOAL := help
.DELETE_ON_ERROR:

##@ General

.PHONY: help
help: ## Show this help
	@awk 'BEGIN {FS = ":.*##"; printf "Usage: make \033[36m<target>\033[0m\n"} \
		/^[a-zA-Z0-9_-]+:.*##/ { printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2 } \
		/^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) }' $(MAKEFILE_LIST)

##@ Development

.PHONY: build
build: dns_logger ## Build the BPF program and userspace loader

.PHONY: all
all: build ## Build the logger (alias for build)

.PHONY: udp-receiver
udp-receiver: ## Print UDP messages forwarded to 127.0.0.1:5170
	@$(PYTHON) tests/udp_receiver.py

$(OUTPUT):
	mkdir -p $@

$(OUTPUT)/dns_logger.bpf.o: dns_logger.bpf.c event.h vmlinux.h | $(OUTPUT)
	$(CLANG) $(BPF_FLAGS) $(BPF_CFLAGS) $(WARNINGS) -c $< -o $@

$(OUTPUT)/dns_logger.skel.h: $(OUTPUT)/dns_logger.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

dns_logger: $(USER_SRC) $(HEADERS) $(OUTPUT)/dns_logger.skel.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) -pthread $(USER_SRC) $(LDFLAGS) $(LDLIBS) -o $@

##@ Generation

.PHONY: vmlinux
vmlinux: vmlinux.h ## Refresh vmlinux.h from the configured BTF file

vmlinux.h: $(if $(filter vmlinux,$(MAKECMDGOALS)),force-vmlinux)
	@set -e; trap 'rm -f vmlinux.btf.tmp vmlinux.h.tmp' EXIT; \
		cat "$(BTF)" > vmlinux.btf.tmp; \
		$(BPFTOOL) btf dump file vmlinux.btf.tmp format c > vmlinux.h.tmp; \
		mv vmlinux.h.tmp vmlinux.h

.PHONY: force-vmlinux
force-vmlinux:

##@ Quality

.PHONY: check
check: format-check lint test test-sanitize ## Check formatting, lint C code, and run userspace tests with and without sanitizers

$(OUTPUT)/unit: $(TEST_SRC) $(CORE_SRC) $(HEADERS) | $(OUTPUT)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) -pthread $(TEST_SRC) $(CORE_SRC) $(LDFLAGS) -o $@

.PHONY: test
test: $(OUTPUT)/unit $(OUTPUT)/forward-test ## Run userspace unit, JSON Lines and forwarding tests
	$(OUTPUT)/unit
	$(PYTHON) tests/check_json.py $(OUTPUT)/unit
	$(OUTPUT)/forward-test

$(OUTPUT)/forward-test: tests/forward.c $(CORE_SRC) $(HEADERS) | $(OUTPUT)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) -pthread tests/forward.c $(CORE_SRC) $(LDFLAGS) \
		-Wl,--wrap=send -Wl,--wrap=getaddrinfo -o $@

$(OUTPUT)/unit-sanitize: $(TEST_SRC) $(CORE_SRC) $(HEADERS) | $(OUTPUT)
	$(CLANG) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) -fsanitize=address,undefined -fno-sanitize-recover=all \
		-pthread $(TEST_SRC) $(CORE_SRC) $(LDFLAGS) -o $@

.PHONY: test-sanitize
test-sanitize: $(OUTPUT)/unit-sanitize $(OUTPUT)/forward-sanitize ## Run userspace tests with address and undefined behavior sanitizers
	$(OUTPUT)/unit-sanitize
	$(PYTHON) tests/check_json.py $(OUTPUT)/unit-sanitize
	$(OUTPUT)/forward-sanitize

$(OUTPUT)/forward-sanitize: tests/forward.c $(CORE_SRC) $(HEADERS) | $(OUTPUT)
	$(CLANG) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) -pthread -fsanitize=address,undefined \
		-fno-sanitize-recover=all tests/forward.c $(CORE_SRC) $(LDFLAGS) \
		-Wl,--wrap=send -Wl,--wrap=getaddrinfo -o $@

.PHONY: smoke
smoke: dns_logger ## Run the privileged loopback capture and attribution test
	$(PYTHON) tests/smoke.py
	$(PYTHON) tests/smoke.py udp
	$(PYTHON) tests/smoke.py tcp
	$(PYTHON) tests/smoke.py tcp-only

.PHONY: format
format: ## Format handwritten C sources and headers
	$(CLANG_FORMAT) -i $(FORMAT_SRC)

.PHONY: format-check
format-check: ## Check C formatting without modifying files
	$(CLANG_FORMAT) --dry-run --Werror $(FORMAT_SRC)

.PHONY: lint
lint: $(OUTPUT)/dns_logger.skel.h ## Run clang-tidy on userspace, test, and BPF code
	# The generated skeleton frees allocations through a libbpf call the analyzer cannot see.
	$(CLANG_TIDY) --checks=-clang-analyzer-unix.Malloc dns_logger.c -- $(CPPFLAGS) $(CFLAGS) $(WARNINGS)
	$(CLANG_TIDY) $(CORE_SRC) $(TEST_SRC) tests/forward.c -- $(CPPFLAGS) $(CFLAGS) $(WARNINGS) -pthread
	$(CLANG_TIDY) dns_logger.bpf.c -- $(BPF_FLAGS) $(BPF_CFLAGS) $(WARNINGS)

##@ Cleanup

.PHONY: clean
clean: ## Remove build and test outputs but keep vmlinux.h
	rm -rf .output dns_logger vmlinux.h.tmp vmlinux.btf.tmp
