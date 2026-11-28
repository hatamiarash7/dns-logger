# DNS Logger

DNS Logger is a Linux eBPF tool for observing **unencrypted UDP and TCP DNS on
port 53**, over IPv4 or IPv6. It logs the questions, response headers, and answer
records visible on the selected network interface, with best-effort attribution
for locally sent traffic. It does not trace application resolver calls.

## Requirements

- A Linux **5.8 or newer** kernel with BPF, kernel BTF, kprobes and `AF_PACKET`
  enabled. IPv6 capture requires IPv6 support. Kernel configuration, privileges,
  and distribution patches matter in addition to the version. The privileged
  smoke test passed on x86-64 with Linux `5.8.0-050800-generic` and
  `6.12.118+deb13-amd64`.
- A C compiler, GNU Make, `clang` with its BPF target, `bpftool`, and development
  packages for libbpf **1.x**, libelf, and zlib. Build on the target architecture;
  x86-64 is runtime-tested.
- Root privileges for capture. Unprivileged tests need Python 3; formatting and
  lint use LLVM 19 tools in CI.

On Debian:

```bash
sudo apt install build-essential clang llvm bpftool libbpf-dev libelf-dev zlib1g-dev
```

On Ubuntu, use the distribution's `linux-tools` package providing `bpftool`; on
Fedora, install `gcc make clang llvm bpftool libbpf-devel elfutils-libelf-devel
zlib-devel`.

## Build and run

Run `make` or `make help` to list the available targets.

```bash
make build
sudo ./dns_logger                # all interfaces in the current network namespace
sudo ./dns_logger eth0           # one interface
sudo ./dns_logger --json lo      # one JSON object per DNS message
```

`make build` generates `vmlinux.h` from `/sys/kernel/btf/vmlinux` if it is missing.
Use `make vmlinux` to refresh it, or `make vmlinux BTF=/path/to/btf` to use a
different build-time BTF file. CO-RE still needs matching BTF at runtime. On a
machine where `clang` on `PATH` does not provide the BPF target, use
`make build CLANG=clang-19`. `BPFTOOL` is also overridable.

Output goes to stdout. Startup messages, errors, and shutdown counters go to
stderr, so redirected JSON Lines can be parsed directly. In JSON mode, `process`
is either `{pid, tid, comm}` or `null`; `response` represents the DNS QR bit, and
`direction` describes the packet capture (`IN`/`OUT`), independently of QR.
On loopback only the outgoing copy is logged, for both queries and responses.
Socket timestamps are Unix time; for TCP they reflect the packet that completed
the message in the logger. Text mode shows local time.

The logger decodes A, AAAA, and CNAME values. For other answer types it shows the
record's name, numeric type, class (JSON), TTL, and RDATA length. Authority and
additional counts come from the header; those sections are not decoded. At most
64 questions and 64 answers are printed per message. Partial decoding and
malformed records are marked in output. Treat DNS logs as sensitive data.

## Capture and attribution limits

- The BPF socket filter sends matching Ethernet-style frames to a memory-mapped
  `TPACKET_V3` capture ring. It does not parse DNS in the kernel. Userspace skips
  pure TCP ACKs and decodes DNS messages directly from the capture buffer when
  possible. This avoids a per-packet receive syscall; it is not a zero-copy
  guarantee.
- UDP kprobes observe the tuple after the kernel has chosen the local port and
  addresses, including with `sendto()` on an unconnected socket. A TCP send
  kprobe observes the socket tuple. Attribution uses recent sends in the same
  network namespace, not a guaranteed packet-to-thread identity. Incoming traffic
  has no attributed process; NAT, socket sharing, delayed sends, and unavailable
  probes can also leave attribution unknown. A local resolver's outbound packet
  may show the resolver, not the original application.
- TCP reassembly starts only after a SYN in that direction. It handles split
  length prefixes, multiple messages in one segment, retransmissions, and small
  out-of-order gaps. It keeps at most 1,024 directional flows, a 60-second idle
  limit, and up to four queued out-of-order segments totaling 16 KiB per flow.
  Each message may be up to 65,535 bytes. Capture loss, table eviction, and
  connections already active at startup can leave streams undecodable.
- On bridges, tunnels, or routed hosts, the same traffic may be visible at more
  than one capture point. Bind to a specific interface if that matters.
- DNS over HTTPS, TLS, or QUIC, non-port-53 DNS, IP fragments, IPv6 jumbograms,
  and non-Ethernet link-layer formats are outside the capture scope. The filter
  handles up to two VLAN tags and four supported IPv6 extension headers.
- Shutdown reports capture-ring drops, attribution-ring drops, TCP limit/framing
  failures, rejected captured frames, and malformed decoded messages. These are
  not counts of all DNS traffic outside the capture scope.

## Tests and development

```bash
make test              # packet parser, DNS decoder, TCP reassembly and JSON Lines
make test-sanitize     # same tests with AddressSanitizer and UndefinedBehaviorSanitizer
make format-check lint # check handwritten userspace, BPF and test C code
make format            # apply the configured C style
sudo make smoke        # privileged load, attach, capture, decode and attribution test
```

Run the smoke test in a VM with working IPv4 and IPv6 loopback and port 53 free
on `127.0.0.1` and `::1`. It uses local, controlled traffic only. Hosted CI checks
builds and unprivileged tests; it does not certify runtime kernel support.

## Support 💛

[![Donate with Bitcoin](https://img.shields.io/badge/Bitcoin-bc1qmmh6vt366yzjt3grjxjjqynrrxs3frun8gnxrz-orange)](https://donatebadges.ir/donate/Bitcoin/bc1qmmh6vt366yzjt3grjxjjqynrrxs3frun8gnxrz)

[![Donate with Ethereum](https://img.shields.io/badge/Ethereum-0x0831bD72Ea8904B38Be9D6185Da2f930d6078094-blueviolet)](https://donatebadges.ir/donate/Ethereum/0x0831bD72Ea8904B38Be9D6185Da2f930d6078094)

<div><a href="https://payping.ir/@hatamiarash7"><img src="https://cdn.payping.ir/statics/Payping-logo/Trust/blue.svg" height="128" width="128"></a></div>

## Contributing

Issues and pull requests are welcome. For a capture problem, include the kernel
release, interface type, DNS transport, and startup diagnostics. Strip private
DNS names and addresses from any logs you share.
