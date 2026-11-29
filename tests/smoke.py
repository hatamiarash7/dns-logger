#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0
"""Privileged end-to-end test using only controlled loopback traffic on port 53."""

import json
import os
import selectors
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid


def message(txid, name, response):
    flags = 0x8180 if response else 0x0100
    question = b"".join(
        bytes([len(label)]) + label for label in name.encode().split(b".")
    )
    question += b"\0" + struct.pack("!HH", 1, 1)
    answer = struct.pack("!HHHIH4B", 0xC00C, 1, 1, 300, 4, 192, 0, 2, 42)
    return (
        struct.pack("!HHHHHH", txid, flags, 1, int(response), 0, 0)
        + question
        + (answer if response else b"")
    )


def recv_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise RuntimeError("early EOF in smoke test")
        data.extend(part)
    return bytes(data)


def tcp_frame(data):
    return struct.pack("!H", len(data)) + data


def exercise(servers):
    expected = {}
    for family, transport, host, server in servers:
        txid = len(expected) + 100
        name = f"smoke-{txid}.example"
        query, reply = (message(txid, name, response) for response in (False, True))
        with socket.socket(family, transport) as client:
            client.settimeout(3)
            if transport == socket.SOCK_DGRAM:
                client.sendto(
                    query, (host, 53)
                )  # Exercise an unconnected/autobound UDP sender.
                data, peer = server.recvfrom(65535)
                assert data == query
                server.sendto(reply, peer)
                assert client.recv(65535) == reply
            else:
                client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                client.connect((host, 53))
                with server.accept()[0] as accepted:
                    accepted.settimeout(3)
                    query_frame = tcp_frame(query)
                    client.sendall(query_frame[:1])
                    assert recv_exact(accepted, 1) == query_frame[:1]
                    client.sendall(query_frame[1:])
                    assert recv_exact(accepted, len(query_frame) - 1) == query_frame[1:]
                    reply_frame = tcp_frame(reply)
                    accepted.sendall(reply_frame)
                    assert recv_exact(client, len(reply_frame)) == reply_frame
        expected[txid] = (
            name,
            4 if family == socket.AF_INET else 6,
            "UDP" if transport == socket.SOCK_DGRAM else "TCP",
        )
    # Same wire format on a different port must not appear in the logs.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as unrelated:
        unrelated.bind(("127.0.0.1", 0))
        unrelated.settimeout(3)
        packet = message(999, "not-port-53.example", False)
        unrelated.sendto(packet, unrelated.getsockname())
        assert unrelated.recv(65535) == packet
    return expected


class Collector:
    """Capture forwarded lines independently of the logger's local stdout."""

    def __init__(self, transport):
        self.transport = transport
        self.records = []
        self.errors = []
        self.stopping = threading.Event()
        self.socket = None
        self.thread = None
        self.url = None

    def __enter__(self):
        if self.transport is None:
            return self
        kind = socket.SOCK_STREAM if self.transport == "tcp" else socket.SOCK_DGRAM
        self.socket = socket.socket(socket.AF_INET, kind)
        self.socket.bind(("127.0.0.1", 0))
        self.socket.settimeout(0.1)
        if self.transport == "tcp":
            self.socket.listen(1)
        self.url = f"{self.transport}://127.0.0.1:{self.socket.getsockname()[1]}"
        self.thread = threading.Thread(target=self.receive, daemon=True)
        self.thread.start()
        return self

    def receive(self):
        connection = None
        pending = b""
        try:
            while not self.stopping.is_set():
                try:
                    if self.transport == "tcp" and connection is None:
                        connection, _ = self.socket.accept()
                        connection.settimeout(0.1)
                    chunk = (connection or self.socket).recv(65535)
                except socket.timeout:
                    continue
                if not chunk:
                    break
                if self.transport == "udp":
                    assert chunk.endswith(b"\n"), chunk
                    self.records.append(json.loads(chunk))
                else:
                    pending += chunk
                    while b"\n" in pending:
                        line, pending = pending.split(b"\n", 1)
                        self.records.append(json.loads(line))
            assert not pending, "incomplete forwarded TCP record"
        except Exception as exc:
            self.errors.append(exc)
        finally:
            if connection is not None:
                connection.close()

    def __exit__(self, *_):
        self.stopping.set()
        if self.thread is not None:
            self.thread.join(timeout=2)
            assert not self.thread.is_alive(), "collector did not stop"
            self.socket.close()


def main(forward_transport=None, local=True, container=False):
    if not container and os.geteuid() != 0:
        raise SystemExit("Run on a privileged test kernel as root (sudo make smoke).")
    servers = []
    try:
        for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
            for transport in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
                server = socket.socket(family, transport)
                servers.append((family, transport, host, server))
                server.settimeout(3)
                if family == socket.AF_INET6:
                    server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                try:
                    server.bind((host, 53))
                except OSError as exc:
                    raise RuntimeError(
                        f"need free port 53 on {host}; use a test VM or netns"
                    ) from exc
                if transport == socket.SOCK_STREAM:
                    server.listen(1)

        with (
            tempfile.TemporaryFile(mode="w+") as output,
            open(f"/proc/self/fd/{output.fileno()}", "w") as writer,
            Collector(forward_transport) as collector,
        ):
            command = ["./dns_logger"]
            if container:
                container_name = f"dns-logger-smoke-{uuid.uuid4().hex}"
                command = [
                    "docker",
                    "compose",
                    "run",
                    "--rm",
                    "-T",
                    "--interactive=false",
                    "--name",
                    container_name,
                    "dns-logger",
                ]
            command += ["--json", "lo"]
            if collector.url:
                command += ["--forward", collector.url]
                if local:
                    command += ["--stdout"]
            with subprocess.Popen(
                command,
                stdout=writer,
                stderr=subprocess.PIPE,
                text=True,
            ) as logger:
                diagnostics = []
                try:
                    deadline = time.monotonic() + (30 if container else 5)
                    with selectors.DefaultSelector() as selector:
                        selector.register(logger.stderr, selectors.EVENT_READ)
                        ready = b""
                        while time.monotonic() < deadline and selector.select(
                            max(0, deadline - time.monotonic())
                        ):
                            chunk = os.read(logger.stderr.fileno(), 4096)
                            if not chunk:
                                break
                            ready += chunk
                            if b"Listening for" in ready:
                                break
                        diagnostics.append(ready.decode(errors="replace"))
                        if b"Listening for" not in ready:
                            raise RuntimeError("DNS Logger did not start")
                    expected = exercise(servers)
                    deadline = time.monotonic() + 5
                    events = []
                    while time.monotonic() < deadline:
                        if not local:
                            assert not collector.errors, collector.errors
                            events = [
                                item
                                for item in collector.records
                                if item["id"] in expected
                            ]
                            if len(events) >= 2 * len(expected):
                                time.sleep(0.15)
                                events = [
                                    item
                                    for item in collector.records
                                    if item["id"] in expected
                                ]
                                break
                            time.sleep(0.02)
                            continue
                        offset = output.tell()
                        line = output.readline()
                        if not line.endswith("\n"):
                            output.seek(offset)
                            time.sleep(0.02)
                            continue
                        item = json.loads(line)
                        assert item["id"] != 999, item
                        if item["id"] in expected:
                            events.append(item)
                        if len(events) >= 2 * len(expected):
                            # Collect additional loopback duplicates, if any, before checking.
                            time.sleep(0.15)
                            for line in output:
                                item = json.loads(line)
                                assert item["id"] != 999, item
                                if item["id"] in expected:
                                    events.append(item)
                            break
                    assert len(events) == 2 * len(expected), events
                    assert {(e["id"], e["response"]) for e in events} == {
                        (txid, response)
                        for txid in expected
                        for response in (False, True)
                    }
                    for event in events:
                        name, family, transport = expected[event["id"]]
                        assert not event["malformed"] and event["direction"] == "OUT", (
                            event
                        )
                        assert event["questions"][0]["name"] == name, event
                        assert (
                            event["family"] == family
                            and event["transport"] == transport
                        ), event
                        assert (
                            event["process"] and event["process"]["pid"] == os.getpid()
                        ), event
                        if event["response"]:
                            assert event["answers"][0]["value"] == "192.0.2.42", event
                finally:
                    if logger.poll() is None:
                        if container:
                            subprocess.run(
                                ["docker", "stop", "--timeout", "4", container_name],
                                stdout=subprocess.DEVNULL,
                                check=False,
                            )
                        else:
                            logger.send_signal(signal.SIGINT)
                    try:
                        _, stderr = logger.communicate(timeout=5)
                    except subprocess.TimeoutExpired:
                        logger.kill()
                        _, stderr = logger.communicate()
                    print("".join(diagnostics) + stderr, end="")
                assert logger.returncode == 0
                if not local:
                    output.seek(0)
                    assert output.read() == "", (
                        "remote-only mode wrote DNS records to stdout"
                    )
                if collector.url:
                    deadline = time.monotonic() + 2
                    while (
                        len(collector.records) < len(events)
                        and time.monotonic() < deadline
                    ):
                        time.sleep(0.02)
                    assert not collector.errors, collector.errors
                    assert all(item["id"] != 999 for item in collector.records)
                    forwarded = [
                        item for item in collector.records if item["id"] in expected
                    ]
                    assert forwarded == events, (forwarded, events)
                    assert "socket_accepted_records=" in stderr, stderr
        print(
            f"Privileged IPv4/IPv6 UDP/TCP and process-attribution smoke test passed "
            f"(forwarding={forward_transport or 'disabled'}, local={local}, {os.uname().release})"
        )
    finally:
        for _, _, _, server in servers:
            server.close()


if __name__ == "__main__":
    if len(sys.argv) > 2 or (
        len(sys.argv) == 2 and sys.argv[1] not in ("udp", "tcp", "tcp-only", "docker")
    ):
        raise SystemExit("Usage: smoke.py [udp|tcp|tcp-only|docker]")
    mode = sys.argv[1] if len(sys.argv) == 2 else None
    if mode == "docker":
        main(container=True)
    else:
        main("tcp" if mode == "tcp-only" else mode, local=mode != "tcp-only")
