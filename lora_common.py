# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 loramesh-sniffer contributors
"""Helpers shared by the protocol decoders."""
import json
import sys
from datetime import datetime, timezone


class DecodeError(ValueError):
    pass


def printable(text):
    """Neutralise control characters sent over the air."""
    return "".join(c if c.isprintable() or c in "\n\u200d" else "\ufffd" for c in text)


def clean_text(raw):
    """Decode NUL-padded UTF-8 text."""
    return printable(raw.split(b"\0", 1)[0].decode("utf-8", "replace"))


def timestamp(secs):
    return datetime.fromtimestamp(secs, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run(packets, decode, format_packet, as_json):
    """Decode hex packets (arguments, or lines on stdin). Returns the exit code."""
    failed = False
    for line in packets or sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            pkt = decode(bytes.fromhex(line))
        except ValueError as e:  # bad hex or DecodeError
            print(f"error: {e}", file=sys.stderr)
            failed = True
            continue
        print(json.dumps(pkt, ensure_ascii=False) if as_json else format_packet(pkt) + "\n",
              flush=True)
    return int(failed)
