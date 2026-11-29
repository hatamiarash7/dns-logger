# Repository guidance

## Build and verification

- Plain `make` shows help. `make build` generates `vmlinux.h` if missing, compiles the BPF object, generates the skeleton, and builds the loader. `make vmlinux` explicitly refreshes the header from `BTF` (default `/sys/kernel/btf/vmlinux`). Pass `CLANG`, `ARCH`, and `BPFTOOL` to override build tools/target. Keep generated `vmlinux.h`, `.output/`, and `dns_logger` out of source changes. `make clean` preserves `vmlinux.h`.
- `make test` and `make test-sanitize` exercise userspace without BTF, libbpf, or root. `make format-check lint` checks handwritten BPF and userspace C; `make format` applies the style. CI uses LLVM 19 tools.
- Compiling does not validate BPF verification or attachment. Run `sudo make smoke` on a privileged VM with IPv4 and IPv6 loopback and port 53 free. The smoke test checks capture, attribution, and loopback deduplication for all four IP/transport combinations.
- Verify the Docker runtime profile with `docker compose build` and `python3 tests/smoke.py docker` in a Linux/amd64 VM. Run Python on the host so its PID is the expected attribution. A `Listening` diagnostic alone does not verify that the host perf policy allowed kprobe attachment.

## Cross-file and BPF constraints

- `event.h` defines the attribution-ring ABI: addresses are wire bytes; ports and scalar fields use host byte order. Include `vmlinux.h` before it in BPF and `<linux/types.h>` before it in userspace. Preserve event size assertions and canonical IPv4 padding so tuple hashes match.
- `dns_logger.bpf.c` contains port filtering and outbound attribution only. Keep link/IP/extension header support aligned with `dns_parse_packet` in `wire.c`, which validates transport lengths before DNS parsing or TCP reassembly.
- Use classic packet loads in the socket filter, with absolute loads for the untagged Ethernet IP headers. Linux 5.8 does not expose direct `data`/`data_end` access or `bpf_skb_load_bytes` to this program type. A filter can load successfully yet receive no packets, so run the smoke test when changing loads. Accepted frames arrive in the memory-mapped `TPACKET_V3` ring; rejected frames return zero.
- The loader attaches the socket filter with `SO_ATTACH_BPF` and attaches attribution kprobes individually. Attribution events are separate, scoped by network namespace, and only applied to recent outgoing tuples. Missing attribution must not prevent packet capture.
