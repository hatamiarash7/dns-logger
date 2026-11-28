#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0
import json
import subprocess
import sys


def main():
    output = subprocess.check_output([sys.argv[1], "json"], text=True)
    valid, invalid = map(json.loads, output.splitlines())
    assert valid["questions"] == [{"name": "example", "class": 1, "type": 1}]
    assert valid["answers"][0]["value"] == "example"
    assert valid["answers"][1]["ttl"] == 2**32 - 1
    assert valid["process"] == {"pid": 42, "tid": 43, "comm": 'x"\\\n\x80'}
    assert valid["response"] and not valid["malformed"]
    assert invalid["malformed"] and len(invalid["answers"]) == 1
    print("JSON Lines tests passed")


if __name__ == "__main__":
    main()
