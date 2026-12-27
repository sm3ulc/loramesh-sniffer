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


def envelope(protocol, raw, packet, received_at=None, radio=None):
    """The JSON structure shared by all protocols.

    received_at (UTC, ISO 8601) and radio (a dict with freq_mhz, bw_khz, sf,
    rssi_db and snr_db) are only known to a receiver, and left out otherwise.
    """
    out = {"protocol": protocol}
    if received_at is not None:
        out["received_at"] = received_at
    if radio is not None:
        out["radio"] = radio
    return {**out, "raw": raw.hex(), "packet": packet}


def run(protocol, packets, decode, format_packet, as_json):
    """Decode hex packets (arguments, or lines on stdin). Returns the exit code."""
    failed = False
    for line in packets or sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            raw = bytes.fromhex(line)
            pkt = decode(raw)
        except ValueError as e:  # bad hex or DecodeError
            print(f"error: {e}", file=sys.stderr)
            failed = True
            continue
        if as_json:
            print(json.dumps(envelope(protocol, raw, pkt), ensure_ascii=False), flush=True)
        else:
            print(format_packet(pkt) + "\n", flush=True)
    return int(failed)
