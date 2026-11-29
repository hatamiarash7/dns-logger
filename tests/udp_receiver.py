# SPDX-License-Identifier: GPL-2.0
"""Print UDP datagrams from the README's local forwarding example."""

import socket
import sys


def main():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
        receiver.bind(("127.0.0.1", 5170))
        print("Listening on udp://127.0.0.1:5170 (Ctrl-C to stop)", file=sys.stderr)
        while True:
            message = receiver.recv(65535)
            sys.stdout.buffer.write(message)
            if not message.endswith(b"\n"):
                sys.stdout.buffer.write(b"\n")
            sys.stdout.buffer.flush()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
