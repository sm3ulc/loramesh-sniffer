#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 loramesh-sniffer contributors
#
# The frame, position and acknowledgement parsing is ported from the MeshCom
# firmware (aprs_functions.cpp, ack_functions.h, ack_text.h):
#   https://github.com/icssw-org/MeshCom-Firmware
#   commit dbd8d065652f404660a638ed46b31a5d7a6abc10
#   Copyright (c) 2024 icssw.org, MIT License; see LICENSES/MeshCom-MIT.txt
"""Simple MeshCom packet decoder.

    meshcom_decode.py 3a78563412...          decode hex given as arguments
    some-sniffer | meshcom_decode.py         decode one hex packet per line

Input is the raw LoRa payload. MeshCom is not encrypted, so no keys are needed.
"""
import argparse
import re
import sys

from lora_common import DecodeError, printable, run

MAX_FRAME = 255
MAX_PATH = 119
MAX_HOPS = 7

HARDWARE = {
    1: "TLORA_V2", 2: "TLORA_V1", 3: "TLORA_V2_1_1p6", 4: "TBEAM", 5: "TBEAM_1268",
    6: "TBEAM_0p7", 7: "T_ECHO", 8: "T_DECK", 9: "RAK4631", 10: "HELTEC_V2_1",
    11: "HELTEC_V1", 12: "TBEAM_AXP2101", 39: "EBYTE_E22", 40: "T5_EPAPER",
    41: "HELTEC_TRACKER", 42: "HELTEC_STICK_V3", 43: "HELTEC_V3", 44: "HELTEC_E290",
    45: "TBEAM_1262", 46: "T_DECK_PLUS", 47: "TBEAM_SUPREME", 48: "ESP32_S3_EBYTE_E22",
    49: "TLORA_PAGER", 50: "T_DECK_PRO", 51: "TBEAM_1W", 52: "HELTEC_V4",
    53: "T_ETH_ELITE_1262", 54: "HELTEC_T114", 55: "T3_S3_V13", 56: "T_CONNECT_PRO",
    57: "HELTEC_WIRELESS_PAPER", 58: "HELTEC_E213", 59: "ESP32_LORAPRS_E22",
    60: "ESP32_LORAPRS_RA01", 61: "T_WATCH_S3", 62: "FAKETEC_V4", 63: "EBYTE_EORA_S3",
    64: "KFR_LR2012_V1",
}
# Position report tags, "/X=value".
TAGS = {
    "A": ("altitude_m", lambda v: round(int(v) * 0.3048)),  # sent in feet
    "B": ("battery_percent", int), "P": ("pressure_hpa", float),
    "H": ("humidity_percent", float), "T": ("temperature_c", float),
    "O": ("temperature2_c", float), "F": ("qfe_hpa", int), "Q": ("qnh_hpa", float),
    "S": ("uv_index", float), "G": ("gas_resistance", float), "C": ("co2_ppm", float),
    "U": ("bus_voltage", float), "I": ("bus_current", float),
    "V": ("sensor_format", int), "Y": ("telemetry", int),
}


def decode_text(raw):
    """UTF-8, except that stray bytes are CP1252, as some MeshCom clients send."""
    out = []
    while raw:
        try:
            out.append(raw.decode("utf-8"))
            break
        except UnicodeDecodeError as e:
            out.append(raw[:e.start].decode("utf-8"))
            out.append(raw[e.start:e.start + 1].decode("cp1252", "replace"))
            raw = raw[e.start + 1:]
    return printable("".join(out))


def le32(b):
    return int.from_bytes(b, "little")


# --- payloads ---------------------------------------------------------------

def degrees(value, hemisphere):
    """APRS ddmm.mm to signed degrees."""
    whole, minutes = divmod(float(value), 100)
    deg = round(whole + minutes / 60, 6)
    return -deg if hemisphere in "SW" else deg


POSITION = re.compile(r" *(\d{1,8}(?:\.\d*)?)([NS])(.) *(\d{1,8}(?:\.\d*)?)([EW])(.)(.*)", re.S)
TAG = re.compile(r"/(?:([A-Z])=|N(?=[1-9]))([^/ ]*)")


def decode_position(text):
    """APRS position with MeshCom's tags, or None if it isn't one."""
    m = POSITION.match(text)
    if not m:
        return None
    lat, lon = degrees(m[1], m[2]), degrees(m[4], m[5])
    if abs(lat) > 90 or abs(lon) > 180:
        return None
    out = {"lat": lat, "lon": lon, "symbol": m[3] + m[6]}
    rest = m[7]
    first = TAG.search(rest)
    comment, sep, name = rest[:first.start() if first else None].rpartition("#")
    if not sep:
        comment, name = name, ""
    if name.strip():
        out["name"] = name.strip()
    if comment.strip():
        out["comment"] = comment.strip()
    for tag, value in TAG.findall(rest):
        if tag == "R":
            key, val = "groups", [int(g) for g in value.split(";") if re.fullmatch(r"[0-9]{1,6}", g)]
        elif tag == "D":
            key, val = "digital_inputs", value if re.fullmatch("[01]{8}", value) else None
        elif tag == "":
            digits = re.match(r"[0-9]{1,3}", value)
            key, val = "neighbors", int(digits[0])
        elif tag in TAGS:
            key, conv = TAGS[tag]
            number = re.match(r"[-+]?[0-9]+(\.[0-9]+)?", value[:7])
            if not number:
                continue
            val = conv(number[0].split(".")[0] if conv is not float else number[0])
        else:
            key, val = f"tag_{tag}", value
        if val not in (None, []):
            out.setdefault(key, val)  # the first occurrence counts
    return out


def decode_message(text):
    ack = re.match(r":?([A-Z0-9-]{3,9}) *:(ack|rej)([0-9]+)", text)
    if ack:
        return {"to": ack[1], "ack" if ack[2] == "ack" else "reject": int(ack[3])}
    number = re.fullmatch(r"(.+)\{([0-9]{1,5})", text, re.S)
    if number:
        return {"text": number[1], "message_number": int(number[2])}
    return {"text": text}


def decode_hey(text):
    """Neighbour beacon: 'R<count>;' then 'count,rssi,snr;' added by each relay."""
    m = re.fullmatch(r"R([0-9]+);((?:[0-9]+,-?[0-9]+,-?[0-9]+;)*)", text)
    if not m:
        return {"text": text}
    out = {"neighbors": int(m[1])}
    hops = [list(map(int, g.split(","))) for g in m[2].split(";") if g]
    if hops:
        out["relays"] = [{"neighbors": n, "rssi_dbm": -rssi, "snr_db": snr} for n, rssi, snr in hops]
    return out


# --- packets ----------------------------------------------------------------

def decode_ack(raw):
    """12 bytes, optionally followed by a 3-byte hash of the acknowledging node."""
    if len(raw) < 12:
        raise DecodeError("truncated ACK")
    if not raw[5] & 0x80 or raw[5] & 0x7F > MAX_HOPS:
        raise DecodeError("not a plausible ACK")
    out = {"type": "ACK", "id": f"{le32(raw[1:5]):08x}", "hops_left": raw[5] & 0x7F,
           "payload": {"acked_id": f"{le32(raw[6:10]):08x}", "from_gateway": raw[10] == 1}}
    if raw[11] == 3 and len(raw) >= 15:
        out["payload"]["node_hash"] = f"{le32(raw[12:15]) & 0x3FFFFF:06x}"
    return out


def decode_lora_aprs(raw):
    """Plain LoRa-APRS: '<', 0xFF, 0x01, then 'SOURCE>DEST,PATH:information'."""
    text = decode_text(raw[3:].split(b"\0", 1)[0])
    m = re.fullmatch(r"([^>:]+)>([^:,]+)((?:,[^:,]+)*):(.*)", text, re.S)
    if raw[1:3] != b"\xff\x01" or not m:
        raise DecodeError("malformed LoRa-APRS packet")
    pos = decode_position(m[4][1:]) if m[4][:1] in ("!", "=") else None
    return {"type": "LORA_APRS", "from": m[1], "to": m[2],
            "path": m[3].split(",")[1:], "payload": pos or {"text": m[4]}}


def read_path(raw, start, end_byte, what):
    end = raw.find(end_byte, start, start + MAX_PATH + 1)
    path = raw[start:end] if end >= 0 else b""
    if not path or any(not 0x20 <= c <= 0x7E for c in path):
        raise DecodeError(f"malformed {what}")
    return path.decode().split(","), end + 1


def decode(raw):
    """Decode one raw packet into a dict. Raises DecodeError if it is malformed.

    A wrong checksum is reported as fcs_ok: False, not raised.
    """
    if not raw or len(raw) > MAX_FRAME:
        raise DecodeError(f"invalid packet size {len(raw)}")
    if raw[0] == 0x41:
        return decode_ack(raw)
    if raw[0] == 0x3C:
        return decode_lora_aprs(raw)
    kind = raw[:1]
    if kind not in (b":", b"!", b"@"):
        raise DecodeError(f"unknown packet type {raw[0]:#04x}")
    if len(raw) < 16:
        raise DecodeError("truncated packet")
    source, pos = read_path(raw, 6, b">", "source path")
    dest, pos = read_path(raw, pos, kind, "destination")
    end = raw.find(b"\0", pos)
    if end < 0 or len(raw) < end + 5:
        raise DecodeError("truncated packet")
    text = decode_text(raw[pos:end])
    hw, mod = raw[end + 1], raw[end + 2]
    flags = raw[5]

    if kind == b":":
        ptype, payload = "TEXT", decode_message(text)
    elif kind == b"!":
        ptype, payload = "POSITION", decode_position(text) or {"text": text}
    elif dest[-1] == "HN":
        ptype, payload = "NEIGHBOR_REPORT", {"text": text}
    else:
        ptype, payload = "HEY", decode_hey(text)
    out = {
        "type": ptype, "from": source[0], "to": dest[-1], "relayed_by": source[1:],
        "id": f"{le32(raw[1:5]):08x}", "hops_left": flags & 0x0F,
        "via_server": bool(flags & 0x80), "track": bool(flags & 0x40),
        "app_offline": bool(flags & 0x20), "mesh": bool(flags & 0x10),
        "fcs_ok": sum(raw[:end + 3]) & 0xFFFF == int.from_bytes(raw[end + 3:end + 5], "big"),
        "hardware": HARDWARE.get(hw, f"unknown({hw})"),
        "modulation": mod & 0x0F, "country_code": mod >> 4,
    }
    if len(dest) > 1:
        out["via"] = dest[:-1]
    trailer = raw[end + 5:]
    if trailer:
        out["firmware"] = str(trailer[0])
    if len(trailer) > 1:
        last = trailer[1] & 0x7F  # the top bit only marks newer firmware
        out["last_hop_hardware"] = HARDWARE.get(last, f"unknown({last})")
    if len(trailer) > 2 and chr(trailer[2]).isascii() and chr(trailer[2]).isalnum():
        out["firmware"] += chr(trailer[2])
    out["payload"] = payload
    return out


def format_packet(pkt):
    head = pkt["type"]
    if "from" in pkt:
        head += f"  {pkt['from']} -> {pkt['to']}"
    if "id" in pkt:
        head += f"  id: {pkt['id']}  hops left: {pkt['hops_left']}"
    lines = [head]
    if pkt.get("fcs_ok") is False:
        lines.append("  BAD CHECKSUM: the content may be damaged")
    for k in ("relayed_by", "via", "path"):
        if pkt.get(k):
            lines.append(f"  {k}: {' > '.join(pkt[k])}")
    flags = [k for k in ("via_server", "track", "app_offline", "mesh") if pkt.get(k)]
    if flags:
        lines.append(f"  flags: {', '.join(flags)}")
    for k in ("hardware", "firmware"):
        if k in pkt:
            lines.append(f"  {k}: {pkt[k]}")
    for k, v in pkt["payload"].items():
        if k == "relays":
            v = " > ".join(f"{r['rssi_dbm']} dBm/{r['snr_db']} dB" for r in v)
        elif isinstance(v, list):
            v = ", ".join(map(str, v))
        lines.append(f"  {k}: " + str(v).replace("\n", "\n    "))
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="Decode MeshCom packets from hex.")
    ap.add_argument("packet", nargs="*", help="hex packets (default: one per line on stdin)")
    ap.add_argument("--json", action="store_true", help="print one JSON object per line")
    args = ap.parse_args()
    return run("meshcom", args.packet, decode, format_packet, args.json)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
