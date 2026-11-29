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

By default, output goes to stdout. Startup messages, errors, and shutdown counters go to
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

## Run with Docker on a Linux host

Use rootful Docker Engine on **Linux/amd64** with the kernel features listed
above. The builder downloads a checksum-pinned x86 reference header; it does
not need a compiler on the host, a generated `vmlinux.h`, or access to host BTF.
The running container needs the host kernel's BTF at `/sys/kernel/btf/vmlinux`.

```bash
docker build -t dns-logger:local .
docker run --rm --network host --read-only --security-opt no-new-privileges \
  --cap-drop ALL --cap-add BPF --cap-add PERFMON --cap-add NET_RAW \
  dns-logger:local
```

With Compose, `docker compose up --build` starts the same logger. Both commands
default to text on stdout and all interfaces in the host network namespace.
There is no listening port to publish. To select an interface or change the
output, append the usual CLI arguments after the image name, or run
`docker compose run --rm dns-logger --json lo`. Diagnostics stay on stderr.

`BPF` loads the programs and maps, `PERFMON` enables tracing and kprobe perf
events, and `NET_RAW` opens the packet socket. Host PID sharing and host volumes
are unnecessary. Use a Docker seccomp profile that permits `bpf` and
`perf_event_open` with these capabilities.

### Troubleshooting: kprobe `Permission denied`, but DNS records still appear

If startup reports `failed to create kprobe ... perf event: Permission denied`
for `trace_ipv4_send`, `trace_ipv6_send`, and `trace_tcp_send`, **DNS capture
still works**. The packet socket captures queries and responses independently.
Those three probes identify the local sender of IPv4 UDP, IPv6 UDP, and TCP
messages. When all three fail to attach, records show `Process: unknown` in text
or `"process": null` in JSON. If you only need DNS traffic logs, no change is needed.

If you need sender names and PIDs, run `sysctl kernel.perf_event_paranoid` on
the **Docker host**. On Debian, a value of `3` can deny these perf events even
with `PERFMON`. The Compose profile passed the attribution smoke test with Docker
Engine 29.10.1 on Debian Linux `6.12.118+deb13-amd64` at `2`. If your host
policy permits that **host-wide** change, set it with
`sudo sysctl -w kernel.perf_event_paranoid=2`, then run
`docker compose restart dns-logger` so the logger retries the probes at startup.

### Verify capture and process attribution

To verify the running image, use a Linux test VM with free UDP and TCP port 53 on
both `127.0.0.1` and `::1`, Python 3, and Docker Compose:

```bash
docker compose build
python3 tests/smoke.py docker
```

The host harness generates the queries and checks that the container reports
each query and response once, with the host sender's PID, for IPv4/IPv6 and
UDP/TCP. Image build and CLI checks run separately in CI.

## Forward JSON to a collector

Configure one raw JSON receiver with an explicit port:

```bash
sudo ./dns_logger --forward udp://127.0.0.1:5170
sudo ./dns_logger --forward tcp://collector.example:5170 eth0
sudo ./dns_logger --forward 'tcp://[::1]:5170' --stdout --json lo
```

Forwarding always uses the existing JSON schema, regardless of `--json`. It sends
every emitted DNS record, including queries, responses, and partially decoded
records marked `malformed`. It does not create records for rejected packets.
The JSON `transport`, addresses, and timestamps still describe the captured DNS
traffic, not the forwarding connection. Operational diagnostics stay on stderr.

Configuring `--forward` disables local DNS output unless `--stdout` is supplied.
With `--stdout`, local output remains text unless `--json` is also set. Without a
receiver, existing stdout behavior is unchanged. A slow optional stdout consumer
can still block capture.

The receiver must accept **one JSON object per UDP datagram**, or **newline-delimited
JSON over a persistent TCP connection**. Both include a trailing newline. This is
not syslog, Fluent Forward, or the Elasticsearch HTTP API. Use a compatible Fluent
Bit or SIEM input; use a collector's output plugin for onward Elasticsearch
ingestion. Connections are plain UDP/TCP, intended for a local collector or trusted
private network; this version does not implement TLS or authentication.

### Delivery and resource limits

- `--forward-buffer-bytes N`: retained serialized-payload budget, including the
  in-flight record; default **8,388,608** (8 MiB). Must be a positive integer no
  larger than `SIZE_MAX / 2`. Bookkeeping is additionally capped at **4,096 records**.
  On overflow, discard the oldest waiting records to favor new observations.
  An in-flight record cannot be evicted; new arrivals are dropped if it prevents
  admission. A record larger than the entire byte budget is dropped.
- `--forward-udp-max-bytes N`: **512–60,000**, default **60,000**, including the
  newline. Oversized records are counted and dropped, never truncated or split.
  Large datagrams may undergo IP fragmentation; prefer TCP for large records.
  Failed UDP sends are counted and not retried.
- `--forward-drain-ms N`: shutdown drain time in milliseconds, default **2,000**;
  zero discards pending records immediately. Remaining records are counted and
  discarded at the deadline. Polling/scheduling can add a small completion delay.
- Repeated `--forward`, missing/invalid ports, port **53**, incompatible tuning
  flags, and tuning without a receiver are errors. Port 53 is prohibited so the
  logger does not interpret its own forwarded JSON as DNS. Hostnames, IPv4, and
  bracketed IPv6 literals are supported. DNS lookups for the receiver remain
  ordinary captured DNS observations.

Capture continues when a receiver is unavailable, even at startup. Forwarding
uses an independent sender with background hostname resolution and no disk spool.
TCP connection attempts time out after five seconds; failures retry with
exponential backoff from one to 30 seconds. Hostnames are resolved again on
reconnect, trying returned IPv4/IPv6 addresses. A pending TCP send with no progress
for 30 seconds triggers reconnection. An uncertain in-flight record is discarded;
its suffix is never sent on the next connection and it is not replayed.

UDP resolution failures also retry with backoff; socket errors trigger address
refresh. A healthy UDP socket neither detects a receiver outage nor automatically
follows DNS changes. A stalled system resolver cannot block capture or shutdown;
at most one independent resolver job remains pending for the sender.

Neither protocol guarantees receiver delivery or durable storage. Shutdown
counters distinguish `socket_accepted_records` and `socket_accepted_bytes` from
delivery, and include offered records, connection/resolution failures, send
errors, and drops by queue, size, serialization/allocation, send, and shutdown.
Partial TCP writes count toward accepted bytes but not complete records. Runtime
failure summaries are limited to one per five seconds; final totals are always
printed on stderr.

### Fluent Bit examples

Start a UDP JSON input on loopback (Fluent Bit classic configuration):

```ini
[INPUT]
    Name         udp
    Listen       127.0.0.1
    Port         5170
    Format       json
    Chunk_Size   64
    Buffer_Size  64

[OUTPUT]
    Name         stdout
    Match        *
```

For TCP, replace the input with:

```ini
[INPUT]
    Name         tcp
    Listen       127.0.0.1
    Port         5170
    Format       json
    Chunk_Size   64
    Buffer_Size  2048
```

These sizes are in KB. UDP's 64 KB receive buffer accommodates the default
60,000-byte sender cap. TCP's 2 MiB buffer accommodates the current serializer's
64-question/64-answer display limits, including escaped names and values; revisit
it if those limits increase. Keep the output section to inspect records, or
configure a Fluent Bit Elasticsearch/SIEM output with that system's credentials
and ingestion settings. Bind a trusted-network interface instead of loopback only
when remote access is intended.

See the official [TCP input](https://docs.fluentbit.io/manual/data-pipeline/inputs/tcp)
and [UDP input](https://docs.fluentbit.io/manual/data-pipeline/inputs/udp) documentation,
and the agreed [forwarding design](docs/json-forwarding.md).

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
make test              # parsers, reassembly, JSON, CLI and UDP/TCP forwarding
make test-sanitize     # same tests with AddressSanitizer and UndefinedBehaviorSanitizer
make format-check lint # check handwritten userspace, BPF and test C code
make format            # apply the configured C style
sudo make smoke        # capture/attribution, plus UDP and TCP forwarding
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
