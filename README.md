# DNS Logger

An eBPF-based DNS logger that captures all DNS requests and responses on a Linux system. It logs the originating process, full DNS query/response details, and timestamps — in real time with zero packet copies to userspace.

## Features

- **Process identification** — PID, TID, and process name for every DNS query via kprobe correlation
- **Full DNS parsing** — query name, type (A, AAAA, CNAME, HTTPS, …), class, and response code
- **Answer decoding** — A/AAAA addresses, CNAME targets, TTLs for each answer record
- **DNS header flags** — QR, OPCODE, RCODE, AA, TC, RD, RA, AD, CD
- **Bidirectional capture** — both outgoing queries and incoming responses (works alongside a local DNS server)
- **CO-RE (Compile Once – Run Everywhere)** — uses BTF and vmlinux.h, portable across kernel versions
- **Kernel 6.x** — takes advantage of modern BPF features (bounded loops, ring buffer, LRU hash maps)

## Architecture

```text
┌───────────────────────────────────────────────────┐
│                   Kernel Space                    │
│                                                   │
│  kprobe/udp_sendmsg ──┐                           │
│  kprobe/udp_recvmsg ──┼─► pid_map (LRU hash)      │
│                        │   key: flow 4-tuple      │
│                        │   val: PID/TID/comm      │
│                        │                          │
│  socket filter ────────┼─► DNS packet parsing     │
│    (AF_PACKET)         │   + pid_map lookup       │
│                        │                          │
│                        └─► dns_events (ring buf)  │
└─────────────────────────────┬─────────────────────┘
                              │
┌─────────────────────────────▼────────────────────┐
│                   User Space                     │
│                                                  │
│  dns_logger (loader)                             │
│  - ring buffer polling                           │
│  - QNAME wire-format → dotted notation           │
│  - answer record decoding (A/AAAA/CNAME)         │
│  - human-readable output                         │
└──────────────────────────────────────────────────┘
```

## Requirements

- Linux kernel ≥ 5.8 (BTF support required; tested on 6.12)
- `clang` ≥ 11 (with BPF target)
- `bpftool`
- `libbpf-dev`
- `libelf-dev`
- `zlib1g-dev`

### Debian/Ubuntu

```bash
sudo apt install clang llvm libbpf-dev libelf-dev zlib1g-dev linux-tools-common bpftool
```

### Fedora

```bash
sudo dnf install clang llvm libbpf-devel elfutils-libelf-devel zlib-devel bpftool
```

## Building

Generate `vmlinux.h` from the running kernel's BTF (one-time):

```bash
make vmlinux
```

Build the project:

```bash
make
```

## Usage

Run as root (required for BPF and raw sockets):

```bash
sudo ./dns_logger
```

Bind to a specific interface:

```bash
sudo ./dns_logger eth0
```

### Example output

```text
──────────────────────────────────────────────────────────
  Time:      2026-04-08 14:02:56.363102
  Direction: OUT  |  QUERY
  PID:       12345     TID: 12345     Comm: dig
  127.0.0.1:43144 -> 1.1.1.1:53  (UDP)
  TxnID:     0xadf3
  Opcode:    QUERY (0)    RCODE: NOERROR (0)
  Flags:     AA=0 TC=0 RD=1 RA=0 AD=0 CD=0
  Counts:    QD=1 AN=0 NS=0 AR=0
  Query:     google.com  A IN
──────────────────────────────────────────────────────────
  Time:      2026-04-08 14:02:56.370218
  Direction: IN   |  RESPONSE
  PID:       12345     TID: 12345     Comm: dig
  1.1.1.1:53 -> 127.0.0.1:43144  (UDP)
  TxnID:     0xadf3
  Opcode:    QUERY (0)    RCODE: NOERROR (0)
  Flags:     AA=0 TC=0 RD=1 RA=1 AD=0 CD=0
  Counts:    QD=1 AN=1 NS=0 AR=0
  Query:     google.com  A IN
    Answer: A 142.250.80.46 (TTL 300)
```

## Project structure

```text
dns_logger.bpf.c   # eBPF kernel-side program (kprobes + socket filter)
dns_logger.c        # User-space loader, event printer, answer decoder
Makefile            # Build system (clang → bpftool → gcc pipeline)
vmlinux.h           # Kernel type definitions (generated from BTF)
```

## How it works

1. **kprobes** on `udp_sendmsg` and `udp_recvmsg` capture PID/TID/comm for processes making DNS calls, keyed by the UDP flow 4-tuple (saddr, daddr, sport, dport) in an LRU hash map.

2. A **socket filter** attached to an `AF_PACKET` raw socket inspects every UDP packet on port 53. It parses the DNS header, question section (QNAME + QTYPE/QCLASS), and copies the raw DNS payload into a ring buffer event.

3. The socket filter correlates each packet with the PID map using the flow 4-tuple, attaching process information to the event.

4. **User-space** polls the ring buffer, decodes wire-format QNAMEs to dotted notation, parses answer records (A, AAAA, CNAME), and prints human-readable output.

## Limitations

- **UDP only** — DNS over TCP, DoH, and DoT are not captured
- **IPv4 only** — IPv6 packets are not parsed (could be extended)
- **PID=0 for server responses** — when a DNS server process sends a response, the kprobe context may not match the server's PID
- **Loopback duplication** — queries to `127.0.0.1` may appear twice (OUT + IN) since both directions are visible on `lo`

---

## Support 💛

[![Donate with Bitcoin](https://img.shields.io/badge/Bitcoin-bc1qmmh6vt366yzjt3grjxjjqynrrxs3frun8gnxrz-orange)](https://donatebadges.ir/donate/Bitcoin/bc1qmmh6vt366yzjt3grjxjjqynrrxs3frun8gnxrz)

[![Donate with Ethereum](https://img.shields.io/badge/Ethereum-0x0831bD72Ea8904B38Be9D6185Da2f930d6078094-blueviolet)](https://donatebadges.ir/donate/Ethereum/0x0831bD72Ea8904B38Be9D6185Da2f930d6078094)

<div><a href="https://payping.ir/@hatamiarash7"><img src="https://cdn.payping.ir/statics/Payping-logo/Trust/blue.svg" height="128" width="128"></a></div>

## Contributing 🤝

Don't be shy and reach out to us if you want to contribute 😉

1. Fork it!
2. Create your feature branch: `git checkout -b my-new-feature`
3. Commit your changes: `git commit -am 'Add some feature'`
4. Push to the branch: `git push origin my-new-feature`
5. Submit a pull request

## Issues

Each project may have many problems. Contributing to the better development of this project by reporting them. 👍
