# DNS Logger

Language for observing DNS traffic and forwarding its records to log collectors.

## Language

**Host capture**:

Observation of DNS traffic on interfaces in the host's network namespace. Traffic confined to another network namespace's loopback interface is outside that scope.

**DNS record**:

A log entry describing an observed DNS message, including its decoded content and capture context. A DNS record is distinct from an individual resource record within a DNS answer.

_Avoid_: Packet, DNS answer, or diagnostic when referring to the emitted log entry

**Operational diagnostic**:

A message about the logger's own startup, health, errors, or shutdown, rather than an observation of DNS traffic.

_Avoid_: DNS record

**Log receiver**:

The configured destination that accepts the logger's JSON records for collection or onward ingestion into a storage or analysis system.

_Avoid_: Elasticsearch endpoint when referring to a raw JSON receiver

**Forwarding transport**:

The transport used to send log records to a log receiver, independent of the transport used by the observed DNS traffic.

_Avoid_: DNS transport when referring to log delivery
