# JSON forwarding design

Status: implemented; userspace verification passed. Privileged capture smoke
verification is pending access to a suitable root-enabled test environment.

## Agreed scope

- Forward every DNS record the logger would otherwise emit, including queries,
  responses, and existing partially decoded records marked malformed. Do not
  introduce records for packets that the current parser rejects without output.
- Operational diagnostics remain on stderr.
- Send raw JSON to a compatible collector input over UDP or TCP. Direct
  Elasticsearch HTTP ingestion and product-specific SIEM protocols are outside
  this feature. Provide collector configuration examples.
- Support one receiver per process through `--forward udp://HOST:PORT` or
  `--forward tcp://HOST:PORT`. Require a port, support hostnames, IPv4, and
  bracketed IPv6, and reject repeated destinations or malformed configuration.
- Receiver output is always JSON. Configuring a receiver disables local DNS
  output by default; `--stdout` opts back in, with `--json` controlling local
  formatting. Without a receiver, preserve existing output behavior.
- Use plain UDP/TCP to a local collector or trusted private network. Direct TLS
  and authentication are outside this version.

## Agreed delivery priorities

- Prioritize continued DNS capture over lossless forwarding. Neither UDP nor
  raw TCP establishes that the receiver durably stored a record.
- Use bounded in-memory buffering, without a disk spool.
- Continue capture when the receiver is unavailable, including at startup;
  malformed configuration still fails immediately.
- Reconnect TCP automatically with capped backoff.
- On queue overflow, discard the oldest whole records not yet started, favoring
  newer observations. Report drops with counters and rate-limited stderr warnings.
- Optional local stdout retains its existing potential to block capture.

## Agreed wire format

- Preserve the existing JSON schema and capture timestamps without a forwarding
  envelope. Existing address and transport fields describe captured DNS traffic.
- UDP sends one complete newline-terminated JSON object per datagram.
- TCP sends newline-delimited JSON over a persistent connection.
- `--forward-udp-max-bytes` defaults to 60,000 bytes, including the newline, with
  an accepted range of 512 through 60,000. Drop and count oversized records;
  never truncate JSON or split a record across datagrams.
- Large UDP datagrams may undergo IP fragmentation. Use TCP when large records
  matter. Count failed UDP sends and discard those records without replay.

## Agreed resource and failure boundaries

- `--forward-buffer-bytes` defaults to 8,388,608 (8 MiB) and limits retained
  serialized payload bytes, including the in-flight record. Queue bookkeeping
  must also remain bounded.
- Require a positive integer byte budget with allocation/range validation.
  Drop any record larger than the whole budget. If an in-flight record prevents
  admission and no waiting record can be evicted, drop the new arrival.
- Reject forwarding-only tuning without a receiver and UDP-specific tuning
  with TCP. `--stdout` alone is harmless and preserves ordinary local output.
- After a TCP connection failure, discard and count the uncertain in-flight
  record. Start the next whole queued record on the replacement connection;
  never resume a partial line or replay a socket-written record. This policy
  does not guarantee delivery or receiver-side deduplication.
- On SIGINT/SIGTERM, stop capture and drain forwarding for up to 2,000 ms.
  `--forward-drain-ms` configures this deadline; zero skips draining. Count and
  discard remaining records after the deadline.
- Print final forwarding counters on stderr alongside capture counters. Label
  socket acceptance distinctly from actual receiver delivery.

## Collector compatibility evidence

Fluent Bit's `tcp` and `udp` inputs support JSON maps using `Format json`.
Their documented examples send newline-terminated objects. These are raw
JSON inputs, not Fluent Forward protocol inputs. Both document a default
32 KB chunk size and a receive-buffer limit defaulting to that chunk size;
examples must increase these limits to accommodate forwarded records.

For the 60,000-byte UDP cap, set both `Chunk_Size 64` and `Buffer_Size 64`.
TCP examples need a larger buffer suitable for the serialized-record limit;
the UDP cap does not constrain TCP records.

Sources checked during design (documentation, not a runtime compatibility test):

- <https://docs.fluentbit.io/manual/data-pipeline/inputs/tcp>
- <https://docs.fluentbit.io/manual/data-pipeline/inputs/udp>

## Recovery behavior

- TCP connection attempts have a five-second timeout. Retry with exponential
  backoff starting at one second and capped at 30 seconds.
- Reconnect after 30 seconds without forward progress on a pending TCP send.
- Resolve hostnames outside the capture loop, try returned IPv4/IPv6 addresses,
  and resolve again on reconnect.
- For UDP, retry unavailable address resolution using the same backoff and
  refresh resolution after socket errors. Do not replay failed datagrams.
  A healthy UDP socket does not detect receiver outages or automatically follow
  DNS changes.
- Resolution and network operations must not block capture or extend the
  configured shutdown deadline. These recovery timings are fixed defaults for
  this version rather than additional CLI controls.

## Forwarding statistics

Report the following on stderr at shutdown, separately from capture statistics:

- Records offered to forwarding.
- Records fully accepted by the local socket.
- Bytes accepted by the local socket, including partial TCP writes that did not
  complete a record.
- Connection attempts and failures, and send errors.
- Dropped records, broken down by queue overflow, oversized record,
  serialization/allocation failure, failed or uncertain send, and shutdown
  deadline.

Rate-limit repeated runtime forwarding warnings to one summary per five seconds.
Always emit final totals even if runtime warnings were suppressed. Socket
acceptance must never be described as receiver delivery.

## Interaction with captured traffic

Reject receiver port 53 to avoid interpreting outgoing JSON forwarding traffic
as captured DNS. Use another port, such as 5170, in examples. Ordinary DNS lookups
performed to resolve the receiver can themselves produce DNS records and remain
included in forwarding; do not add a process-based capture exclusion.

## Acceptance criteria

- Userspace tests cover CLI validation, JSON framing, UDP size limits, TCP
  partial writes and reconnections, bounded-queue eviction, unavailable
  receivers, and bounded shutdown.
- Exercise IPv4 and IPv6 loopback receivers.
- Run existing unit tests, sanitizer tests, formatting checks, and lint.
- Extend privileged capture smoke coverage to verify captured DNS records
  reach a configured receiver. Run when privileges and kernel support permit;
  explicitly report when this check could not run.
- Document CLI usage, delivery semantics, and Fluent Bit UDP/TCP examples with
  sufficient receive buffers in the README.
- Do not claim measured performance or lossless delivery without evidence.

## Final confirmation

The complete design was confirmed, with explicit approval to implement it.

## Implementation details

- Separate JSON serialization from stdout; preserve the existing output schema.
- A dedicated sender owns nonblocking sockets. A mutex-protected queue transfers
  ownership of whole serialized records out of the capture loop.
- In addition to the byte budget, cap retained records at 4,096 to bound queue
  metadata. Numeric budgets accept values through `SIZE_MAX / 2`; allocation
  failures are counted rather than fatal to capture.
- Use an independently owned resolver job for system `getaddrinfo`. A stalled
  NSS lookup cannot be safely cancelled universally; shutdown may abandon the
  single pending job, which releases its own state when resolution completes.
- Use monotonic deadlines and short polling intervals. Deadline completion can
  incur ordinary polling/scheduling latency, not an unbounded network wait.
- Link-time test adapters force partial writes, send failures, and blocked
  resolution; normal interoperability tests use real IPv4/IPv6 loopback sockets.

## Verification results

- `make build` and `make check` passed using LLVM 19 for BPF, formatting, lint,
  AddressSanitizer, and UndefinedBehaviorSanitizer.
- Userspace forwarding tests passed for IPv4/IPv6 UDP/TCP, schema serialization,
  CLI validation, queue eviction, UDP size boundaries, partial TCP writes,
  reconnection without partial-record replay, startup receiver recovery, and
  bounded shutdown including a blocked resolver.
- The privileged suite now exercises ordinary capture, UDP and TCP forwarding
  with local output, and TCP remote-only output. `sudo -n make smoke` could not
  run because sudo requires a password. No privileged runtime result is claimed.
- Fluent Bit examples were checked against official input documentation; an
  actual Fluent Bit instance was not run during implementation.
