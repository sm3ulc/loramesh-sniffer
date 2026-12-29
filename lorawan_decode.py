#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 loramesh-sniffer contributors
"""Simple LoRaWAN packet decoder.

    lorawan_decode.py 40f17dbe49...          decode hex given as arguments
    some-sniffer | lorawan_decode.py         decode one hex packet per line

Input is the raw LoRa payload. The contents are encrypted with keys that only the
device and its network have, so they are shown as hex.
"""
import argparse
import sys

from lora_common import DecodeError, run

TYPES = ("JOIN_REQUEST", "JOIN_ACCEPT", "UNCONFIRMED_UP", "UNCONFIRMED_DOWN",
         "CONFIRMED_UP", "CONFIRMED_DOWN", "REJOIN_REQUEST", "PROPRIETARY")
# MAC commands: name, bytes that follow it in an uplink and in a downlink
COMMANDS = {
    0x02: ("LinkCheck", 0, 2), 0x03: ("LinkADR", 1, 4), 0x04: ("DutyCycle", 0, 1),
    0x05: ("RXParamSetup", 1, 4), 0x06: ("DevStatus", 2, 0), 0x07: ("NewChannel", 1, 5),
    0x08: ("RXTimingSetup", 0, 1), 0x09: ("TxParamSetup", 0, 1), 0x0A: ("DlChannel", 1, 4),
    0x0D: ("DeviceTime", 0, 5),
}
NWK_ID_BITS = (6, 6, 9, 11, 12, 13, 15, 17)  # for each type of network
NETWORKS = {0x000000: "private or experimental", 0x000001: "private or experimental",
            0x000013: "The Things Network"}


def number(raw):
    """Numbers are sent with the lowest byte first."""
    return int.from_bytes(raw, "little")


def eui(raw):
    return f"{number(raw):016x}"


def net_id(address):
    """The network a device address belongs to, or None if it has no valid prefix."""
    kind = 0
    while address >> (31 - kind) & 1:
        kind += 1
        if kind == 8:
            return None
    bits = NWK_ID_BITS[kind]
    return kind << 21 | address >> (31 - kind - bits) & (1 << bits) - 1


def commands(raw, uplink):
    """Names of the MAC commands, or None if they make no sense (or are encrypted,
    as in LoRaWAN 1.1)."""
    out = []
    while raw:
        if raw[0] not in COMMANDS:
            return None
        name, up, down = COMMANDS[raw[0]]
        size = 1 + (up if uplink else down)
        if len(raw) < size:
            return None
        out.append(name)
        raw = raw[size:]
    return out


def decode_data(body, uplink):
    if len(body) < 7:
        raise DecodeError("truncated packet")
    address, control = number(body[:4]), body[4]
    end = 7 + (control & 15)
    if len(body) < end:
        raise DecodeError("truncated packet")
    out = {"dev_addr": f"{address:08x}"}
    network = net_id(address)
    if network is not None:
        out["net_id"] = f"{network:06x}"
        if network in NETWORKS:
            out["network"] = NETWORKS[network]
    out["counter"] = number(body[5:7])  # only the lower 16 bits are sent
    out["adr"] = bool(control & 0x80)
    out["ack"] = bool(control & 0x20)
    if uplink:
        out["adr_ack_req"] = bool(control & 0x40)
        out["class_b"] = bool(control & 0x10)
    else:
        out["more_waiting"] = bool(control & 0x10)
    payload = {}
    if end > 7:
        payload["mac_commands_hex"] = body[7:end].hex()
        names = commands(body[7:end], uplink)
        if names:
            payload["mac_commands"] = names
    if len(body) > end:
        payload["port"] = body[end]  # port 0 carries encrypted MAC commands
        payload["encrypted"] = body[end + 1:].hex()
    out["payload"] = payload
    return out


def decode_rejoin(body):
    kind = body[0] if body else None
    if kind in (0, 2) and len(body) == 14:
        payload = {"rejoin_type": kind, "net_id": f"{number(body[1:4]):06x}",
                   "dev_eui": eui(body[4:12]), "counter": number(body[12:])}
    elif kind == 1 and len(body) == 19:
        payload = {"rejoin_type": kind, "join_eui": eui(body[1:9]),
                   "dev_eui": eui(body[9:17]), "counter": number(body[17:])}
    else:
        raise DecodeError("malformed rejoin request")
    return {"payload": payload}


def decode(raw):
    """Decode one raw packet into a dict. Raises DecodeError if it is malformed.

    The integrity code (mic) can't be checked without the keys.
    """
    if not raw:
        raise DecodeError("empty packet")
    kind = TYPES[raw[0] >> 5]
    if raw[0] & 3:
        raise DecodeError(f"unknown LoRaWAN version {raw[0] & 3}")
    if kind == "PROPRIETARY":
        return {"type": kind, "payload": {"hex": raw[1:].hex()}}
    if len(raw) < 12:
        raise DecodeError("truncated packet")
    body, mic = raw[1:-4], raw[-4:].hex()
    if kind == "JOIN_ACCEPT":
        if len(raw) not in (17, 33):
            raise DecodeError("malformed join accept")
        return {"type": kind, "payload": {"encrypted": raw[1:].hex()}}  # so is its mic
    if kind == "JOIN_REQUEST":
        if len(body) != 18:
            raise DecodeError("malformed join request")
        out = {"payload": {"join_eui": eui(body[:8]), "dev_eui": eui(body[8:16]),
                           "dev_nonce": number(body[16:])}}
    elif kind == "REJOIN_REQUEST":
        out = decode_rejoin(body)
    else:
        out = decode_data(body, kind.endswith("UP"))
    return {"type": kind, "mic": mic, **out}


def decode_downlink(raw):
    """Like decode, but only for packets that a gateway can have sent."""
    pkt = decode(raw)
    if pkt["type"] not in ("JOIN_ACCEPT", "UNCONFIRMED_DOWN", "CONFIRMED_DOWN") or raw[0] & 0x1C:
        raise DecodeError("not from a gateway")
    return pkt


def uncertain(sf, snr_db):
    """Whether a packet without a checksum is so weak that it may well contain errors.

    In tests, errors began about 3 dB above the limit of a common radio chip (SX1276),
    which is -7.5 dB for SF7 and 2.5 dB lower for each step up. 1 dB is added, since the
    measured strength isn't exact."""
    return snr_db < -7.5 - 2.5 * (sf - 7) + 4


def format_packet(pkt):
    head = pkt["type"]
    if "dev_addr" in pkt:
        head += f"  device: {pkt['dev_addr']}  counter: {pkt['counter']}"
    lines = [head]
    if pkt.get("uncertain"):
        lines.append("  UNCERTAIN: weak and sent without a checksum, so the content may be damaged")
    if "net_id" in pkt:
        lines.append(f"  network: {pkt['net_id']}" + (f" ({pkt['network']})" if "network" in pkt else ""))
    flags = [k for k in ("adr", "ack", "adr_ack_req", "class_b", "more_waiting") if pkt.get(k)]
    if flags:
        lines.append(f"  flags: {', '.join(flags)}")
    for k, v in pkt["payload"].items():
        lines.append(f"  {k}: {', '.join(v) if isinstance(v, list) else v}")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="Decode LoRaWAN packets from hex.")
    ap.add_argument("packet", nargs="*", help="hex packets (default: one per line on stdin)")
    ap.add_argument("--json", action="store_true", help="print one JSON object per line")
    args = ap.parse_args()
    return run("lorawan", args.packet, decode, format_packet, args.json)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
