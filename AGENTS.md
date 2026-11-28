# Repository guidance

## Build and verification

- On a fresh checkout, run `make vmlinux` **before** `make`: `vmlinux.h` is ignored and has no automatic generation rule. Generation reads `/sys/kernel/btf/vmlinux`; Linux with BTF, a BPF-capable Clang, `bpftool`, and libbpf/libelf/zlib development libraries are required (package commands in `README.md`).
- `make` builds the BPF object, generates `.output/dns_logger.skel.h`, then compiles the userspace loader with that header force-included. For kernel-side compilation only: `make .output/dns_logger.bpf.o`.
- Treat `vmlinux.h`, `.output/`, and `dns_logger` as generated artifacts. `make clean` removes the latter two but preserves `vmlinux.h`.
- `make format` formats both C sources using `.clang-format`. `.clang-tidy` supplies checks, but there is no Makefile lint target, automated test suite, or CI workflow.
- Compilation alone does not validate BPF loading or attachment. Runtime verification requires root: `sudo ./dns_logger` (all interfaces) or `sudo ./dns_logger <interface>` while generating UDP DNS traffic; see `README.md` for usage and capture limitations.

## Cross-file and BPF constraints

- `struct dns_event` and its size constants are duplicated in `dns_logger.bpf.c` and `dns_logger.c`; keep fields, padding, and array sizes identical. Userspace casts ring-buffer bytes directly. Addresses retain network byte order; ports and decoded DNS scalar fields use host byte order.
- Preserve constant-size packet-read fallbacks, bounded loops, and index guards in BPF code. Every successful ring-buffer reservation must end in submit or discard.
- `dns_payload_len` is the successfully copied size bucket (at most 512 bytes), not the original DNS message length. Question parsing reads separately from the SKB; switching it to the captured payload alone can lose data even for messages below 512 bytes.
- The loader needs both skeleton attachment for kprobes and explicit `SO_ATTACH_BPF` on an `AF_PACKET` socket for `dns_socket_filter`. Events arrive through the ring buffer, not socket reads; the filter returns zero after submitting them. An interface argument binds only the capture socket.
