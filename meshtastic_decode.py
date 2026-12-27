#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 loramesh-sniffer contributors
#
# Portions derived from meshtastic-sniffer, Copyright (c) 2026 CEMAXECUTER LLC
#   https://github.com/alphafox02/meshtastic-sniffer (GPL-3.0-or-later)
#   commit c4e2dd298193bfa58076bdf49f11f8db7b5c5a81
#   (mesh_packet.c, mesh_decoders.c, meshtastic.c, share_url.c)
# Modified 2026-12-27: ported from C to Python, made table-driven, and field
# types aligned with the official Meshtastic protobuf definitions.
"""Simple Meshtastic packet decoder.

    meshtastic_decode.py ffffffffefbeadde...     decode hex given as arguments
    some-sniffer | meshtastic_decode.py          decode one hex packet per line
    meshtastic_decode.py -k 'Name:base64key'     add a channel to try decrypting
    meshtastic_decode.py -u 'https://meshtastic.org/e/#...'

Input is the raw LoRa payload: 16-byte header plus encrypted data.
Requires: cryptography
"""
import argparse
import base64
import binascii
import math
import struct
import sys
from functools import reduce

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

import keystore
from lora_common import DecodeError, clean_text, run, timestamp

BROADCAST = 0xFFFFFFFF
MAX_FRAME = 255

# The stock channel key, published in the Meshtastic firmware ("AQ==").
DEFAULT_KEY = bytes.fromhex("d4f1bb3a20290759f0bcffabcf4e6901")
# A channel without a name of its own is called after its modem preset.
PRESETS = ["LongFast", "LongSlow", "LongMod", "LongTurbo", "MediumFast",
           "MediumSlow", "ShortFast", "ShortSlow", "ShortTurbo"]

PORTS = {
    0: "UNKNOWN_APP", 1: "TEXT_MESSAGE_APP", 2: "REMOTE_HARDWARE_APP", 3: "POSITION_APP",
    4: "NODEINFO_APP", 5: "ROUTING_APP", 6: "ADMIN_APP", 7: "TEXT_MESSAGE_COMPRESSED_APP",
    8: "WAYPOINT_APP", 9: "AUDIO_APP", 10: "DETECTION_SENSOR_APP", 11: "ALERT_APP",
    12: "KEY_VERIFICATION_APP", 13: "REMOTE_SHELL_APP", 32: "REPLY_APP", 33: "IP_TUNNEL_APP",
    34: "PAXCOUNTER_APP", 35: "STORE_FORWARD_PLUSPLUS_APP", 36: "NODE_STATUS_APP",
    64: "SERIAL_APP", 65: "STORE_FORWARD_APP", 66: "RANGE_TEST_APP", 67: "TELEMETRY_APP",
    68: "ZPS_APP", 69: "SIMULATOR_APP", 70: "TRACEROUTE_APP", 71: "NEIGHBORINFO_APP",
    72: "ATAK_PLUGIN", 73: "MAP_REPORT_APP", 74: "POWERSTRESS_APP", 75: "LORAWAN_BRIDGE",
    76: "RETICULUM_TUNNEL_APP", 77: "CAYENNE_APP", 78: "ATAK_PLUGIN_V2",
    112: "GROUPALARM_APP", 256: "PRIVATE_APP", 257: "ATAK_FORWARDER",
}
MAX_PORT = 511
TEXT_PORTS = {1, 10, 11, 32, 66}


def node_id(n):
    return "broadcast" if n == BROADCAST else f"!{n:08x}"


# --- protobuf ---------------------------------------------------------------

def read_varint(buf, pos):
    value = 0
    for shift in range(0, 70, 7):
        if pos >= len(buf):
            raise DecodeError("truncated varint")
        b = buf[pos]
        pos += 1
        value |= (b & 0x7F) << shift
        if b < 0x80:
            return value & 0xFFFFFFFFFFFFFFFF, pos
    raise DecodeError("varint too long")


def read_fields(buf):
    """Yield (field number, wire type, raw value); fixed-size values stay bytes."""
    pos = 0
    while pos < len(buf):
        tag, pos = read_varint(buf, pos)
        num, wire = tag >> 3, tag & 7
        if num == 0:
            raise DecodeError("invalid protobuf field number")
        if wire == 0:
            value, pos = read_varint(buf, pos)
        elif wire in (1, 2, 5):
            size = {1: 8, 5: 4}.get(wire)
            if size is None:
                size, pos = read_varint(buf, pos)
            value = buf[pos:pos + size]
            if len(value) < size:
                raise DecodeError("truncated protobuf field")
            pos += size
        else:
            raise DecodeError(f"invalid protobuf wire type {wire}")
        yield num, wire, value


def signed32(v):
    v &= 0xFFFFFFFF
    return v - (1 << 32) if v >> 31 else v


def le32(b):
    return int.from_bytes(b, "little")


def to_float(b):
    f = struct.unpack("<f", b)[0]
    return float(f"{f:.7g}") if math.isfinite(f) else None  # NaN is not valid JSON


# type -> (wire type, converter)
SCALARS = {
    "uint": (0, lambda v: v),
    "int": (0, signed32),
    "sint": (0, lambda v: signed32((v >> 1) ^ -(v & 1))),
    "bool": (0, bool),
    "time_v": (0, lambda v: timestamp(v & 0xFFFFFFFF)),
    "node_v": (0, lambda v: node_id(v & 0xFFFFFFFF)),
    "snr_q": (0, lambda v: signed32(v) / 4),
    "float": (5, to_float),
    "time": (5, lambda b: timestamp(le32(b))),
    "node": (5, lambda b: node_id(le32(b))),
    "degrees": (5, lambda b: signed32(le32(b)) / 1e7),
    "char": (5, lambda b: clean_text(chr(c).encode()) if 0 < (c := le32(b)) < 0xD800
             or 0xDFFF < c < 0x110000 else None),
    "text": (2, clean_text),
    "hex": (2, bytes.hex),
}


def decode_message(buf, spec):
    """Decode a protobuf message using {number: (name, type)}.

    type is a SCALARS name, a dict (nested message), or a tuple of enum names.
    A name ending in [] is repeated. Unknown or mistyped fields are skipped.
    """
    out = {}
    for num, wire, value in read_fields(buf):
        if num not in spec:
            continue
        name, kind = spec[num]
        if isinstance(kind, dict):
            want, conv = 2, lambda b, k=kind: decode_message(b, k)
        elif isinstance(kind, tuple):
            want, conv = 0, lambda v, k=kind: k[v] if v < len(k) and k[v] else f"unknown({v})"
        else:
            want, conv = SCALARS[kind]
        if not name.endswith("[]"):
            if wire == want:
                out[name] = conv(value)
            continue
        items = out.setdefault(name[:-2], [])
        if wire == want:
            items.append(conv(value))
        elif wire == 2 and want == 5:  # packed fixed32
            if len(value) % 4:
                raise DecodeError("bad packed field length")
            items += [conv(value[i:i + 4]) for i in range(0, len(value), 4)]
        elif wire == 2 and want == 0:  # packed varints
            pos = 0
            while pos < len(value):
                v, pos = read_varint(value, pos)
                items.append(conv(v))
    return out


def numbered(kind, names, start=1):
    return {i: (name, kind) for i, name in enumerate(names.split(), start)}


ROLES = ("CLIENT", "CLIENT_MUTE", "ROUTER", "ROUTER_CLIENT", "REPEATER", "TRACKER", "SENSOR",
         "TAK", "CLIENT_HIDDEN", "LOST_AND_FOUND", "TAK_TRACKER", "ROUTER_LATE", "CLIENT_BASE")
ROUTING_ERRORS = (
    "NONE", "NO_ROUTE", "GOT_NAK", "TIMEOUT", "NO_INTERFACE", "MAX_RETRANSMIT", "NO_CHANNEL",
    "TOO_LARGE", "NO_RESPONSE", "DUTY_CYCLE_LIMIT", *[None] * 22, "BAD_REQUEST",
    "NOT_AUTHORIZED", "PKI_FAILED", "PKI_UNKNOWN_PUBKEY", "ADMIN_BAD_SESSION_KEY",
    "ADMIN_PUBLIC_KEY_UNAUTHORIZED", "RATE_LIMIT_EXCEEDED", "PKI_SEND_FAIL_PUBLIC_KEY")

# Values keep the units of the official .proto files (e.g. PDOP is in 1/100).
POSITION = {
    1: ("lat", "degrees"), 2: ("lon", "degrees"), 3: ("altitude", "int"), 4: ("time", "time"),
    7: ("timestamp", "time"), 9: ("altitude_hae", "sint"),
    10: ("altitude_geoidal_separation", "sint"),
    **numbered("uint", "PDOP HDOP VDOP gps_accuracy ground_speed ground_track fix_quality "
                       "fix_type sats_in_view sensor_id next_update seq_number precision_bits", 11),
}
USER = {
    1: ("id", "text"), 2: ("long_name", "text"), 3: ("short_name", "text"),
    4: ("macaddr", "hex"), 5: ("hw_model", "uint"), 6: ("is_licensed", "bool"),
    7: ("role", ROLES), 8: ("public_key", "hex"), 9: ("is_unmessagable", "bool"),
}
ROUTE = {
    1: ("route[]", "node"), 2: ("snr_towards_db[]", "snr_q"),
    3: ("route_back[]", "node"), 4: ("snr_back_db[]", "snr_q"),
}
ROUTING = {1: ("route_request", ROUTE), 2: ("route_reply", ROUTE),
           3: ("error_reason", ROUTING_ERRORS)}
WAYPOINT = {
    1: ("id", "uint"), 2: ("lat", "degrees"), 3: ("lon", "degrees"), 4: ("expire", "time_v"),
    5: ("locked_to", "node_v"), 6: ("name", "text"), 7: ("description", "text"),
    8: ("icon", "char"),
}
NEIGHBORINFO = {
    1: ("node_id", "node_v"), 2: ("last_sent_by_id", "node_v"),
    3: ("node_broadcast_interval_secs", "uint"),
    4: ("neighbors[]", {1: ("node_id", "node_v"), 2: ("snr_db", "float")}),
}
PAXCOUNT = numbered("uint", "wifi ble uptime")
TELEMETRY = {
    1: ("time", "time"),
    2: ("device_metrics", {
        1: ("battery_level", "uint"), 5: ("uptime_seconds", "uint"),
        **numbered("float", "voltage channel_utilization air_util_tx", 2)}),
    3: ("environment_metrics", {
        **numbered("float", "temperature relative_humidity barometric_pressure gas_resistance "
                            "voltage current iaq distance lux white_lux ir_lux uv_lux "
                            "wind_direction wind_speed weight wind_gust wind_lull radiation "
                            "rainfall_1h rainfall_24h soil_moisture soil_temperature"),
        7: ("iaq", "uint"), 13: ("wind_direction", "uint"), 21: ("soil_moisture", "uint")}),
    4: ("air_quality_metrics", {
        **numbered("uint", "pm10_standard pm25_standard pm100_standard pm10_environmental "
                           "pm25_environmental pm100_environmental particles_03um particles_05um "
                           "particles_10um particles_25um particles_50um particles_100um co2"),
        **numbered("float", "co2_temperature co2_humidity form_formaldehyde form_humidity "
                            "form_temperature", 14),
        **numbered("uint", "pm40_standard particles_40um", 19),
        **numbered("float", "pm_temperature pm_humidity pm_voc_idx pm_nox_idx particles_tps", 21)}),
    5: ("power_metrics", numbered("float", " ".join(
        f"ch{i}_voltage ch{i}_current" for i in range(1, 9)))),
    6: ("local_stats", {
        1: ("uptime_seconds", "uint"), 2: ("channel_utilization", "float"),
        3: ("air_util_tx", "float"),
        **numbered("uint", "num_packets_tx num_packets_rx num_packets_rx_bad num_online_nodes "
                           "num_total_nodes num_rx_dupe num_tx_relay num_tx_relay_canceled "
                           "heap_total_bytes heap_free_bytes num_tx_dropped", 4),
        15: ("noise_floor", "int")}),
    7: ("health_metrics", {1: ("heart_bpm", "uint"), 2: ("spO2", "uint"),
                           3: ("temperature", "float")}),
    8: ("host_metrics", {
        **numbered("uint", "uptime_seconds freemem_bytes diskfree1_bytes diskfree2_bytes "
                           "diskfree3_bytes load1 load5 load15"),
        9: ("user_string", "text")}),
}
MESSAGES = {3: POSITION, 4: USER, 5: ROUTING, 8: WAYPOINT, 34: PAXCOUNT,
            67: TELEMETRY, 70: ROUTE, 71: NEIGHBORINFO}


# --- channels ---------------------------------------------------------------

def expand_key(key):
    """One byte N is shorthand for the default key ending in N; 0 or empty is no encryption."""
    if len(key) == 1:
        return DEFAULT_KEY[:-1] + key if key != b"\0" else b""
    if len(key) not in (0, 16, 32):
        raise ValueError("key must be 0, 1, 16 or 32 bytes")
    return key


def decode_key(text):
    """Key in base64, as shown in the Meshtastic app, or in hex."""
    if len(text) in (32, 64) and all(c in "0123456789abcdefABCDEF" for c in text):
        return bytes.fromhex(text)
    return expand_key(base64.b64decode(text, validate=True))


def channel_hash(name, key):
    return reduce(lambda a, b: a ^ b, name.encode() + key, 0)


def default_channels():
    return [(name, DEFAULT_KEY) for name in PRESETS]


def channels_from_url(url):
    """Channels in a meshtastic.org/e/#... share link."""
    b64 = url.rsplit("#", 1)[-1].split("?")[0].rstrip("=")
    try:
        data = base64.b64decode(b64 + "=" * (-len(b64) % 4), altchars=b"-_", validate=True)
        channels = []
        for num, wire, settings in read_fields(data):
            if (num, wire) != (1, 2):
                continue
            f = {n: v for n, w, v in read_fields(settings) if w == 2}
            key, name = expand_key(f.get(2, b"")), f.get(3, b"").decode()
            channels += [(n, key) for n in ([name] if name else PRESETS)]
    except (ValueError, binascii.Error) as e:
        raise ValueError(f"invalid channel link: {e}")
    if not channels:
        raise ValueError("no channels in link")
    return channels


def channels_from_store(section):
    channels = []
    for name, key in section["channels"].items():
        try:
            channels.append((name, decode_key(key)))
        except ValueError as e:
            raise keystore.KeyStoreError(f"key file: Meshtastic channel {name!r}: {e}")
    for i, url in enumerate(section["urls"], 1):
        try:
            channels += channels_from_url(url)
        except ValueError as e:
            raise keystore.KeyStoreError(f"key file: Meshtastic url {i}: {e}")
    return channels


# --- packet -----------------------------------------------------------------

def crypt(key, packet_id, sender, data):
    """AES-CTR; the nonce is packet id (8 bytes), sender (4), block counter (4)."""
    if not key:
        return data
    nonce = struct.pack("<QII", packet_id, sender, 0)
    d = Cipher(algorithms.AES(key), modes.CTR(nonce)).decryptor()
    return d.update(data) + d.finalize()


def parse_envelope(buf):
    """Parse the decrypted Data message, or return None if it isn't one.

    Channel encryption has no checksum, so being strict here is the only way
    to notice a wrong key.
    """
    wires = {1: 0, 2: 2, 3: 0, 4: 5, 5: 5, 6: 5, 7: 5, 8: 5, 9: 0}
    f = {}
    try:
        for num, wire, value in read_fields(buf):
            if wires.get(num, wire) != wire:
                return None
            f[num] = value
    except DecodeError:
        return None
    return f if 0 < f.get(1, 0) <= MAX_PORT else None


def decode_payload(port, payload):
    if port in TEXT_PORTS:
        return {"text": clean_text(payload)}
    if port in MESSAGES:
        try:
            return decode_message(payload, MESSAGES[port])
        except DecodeError as e:
            return {"error": str(e), "data": payload.hex()}
    return {"data": payload.hex()}


def decode(raw, channels=None):
    """Decode one raw packet into a dict. Raises DecodeError if it is malformed.

    channels is a list of (name, key) pairs.
    """
    if channels is None:
        channels = default_channels()
    if not 16 <= len(raw) <= MAX_FRAME:
        raise DecodeError(f"invalid packet size {len(raw)}")
    to, sender, packet_id, flags, chash, next_hop, relay = struct.unpack("<IIIBBBB", raw[:16])
    hop_limit, hop_start = flags & 0x07, flags >> 5
    out = {
        "type": "ENCRYPTED", "from": node_id(sender), "to": node_id(to),
        "id": f"{packet_id:08x}", "hop_limit": hop_limit, "hop_start": hop_start,
        "want_ack": bool(flags & 0x08), "via_mqtt": bool(flags & 0x10),
        "channel_hash": f"{chash:02x}",
        "next_hop": f"{next_hop:02x}", "relay_node": f"{relay:02x}",
    }
    data = raw[16:]
    if not data:
        return {**out, "type": "HEADER_ONLY", "payload": {}}
    for name, key in channels:
        if channel_hash(name, key) != chash:
            continue
        env = parse_envelope(crypt(key, packet_id, sender, data))
        if env is None:
            continue
        port = env[1]
        out["type"] = PORTS.get(port, f"PORT_{port}")
        out["channel"] = name
        if env.get(3):
            out["want_response"] = True
        for num, label in ((6, "request_id"), (7, "reply_id")):
            if num in env:
                out[label] = f"{le32(env[num]):08x}"
        if 8 in env and le32(env[8]):
            out["is_emoji_reaction"] = True
        out["payload"] = decode_payload(port, env.get(2, b""))
        return out
    if chash == 0 and to != BROADCAST:
        out["note"] = "probably a direct message, encrypted to the recipient's public key"
    out["payload"] = {"encrypted": data.hex()}
    return out


def format_packet(pkt):
    used = f"hops used: {pkt['hop_start'] - pkt['hop_limit']}/{pkt['hop_start']}" \
        if pkt["hop_start"] >= pkt["hop_limit"] and pkt["hop_start"] else \
        f"hops left: {pkt['hop_limit']}"
    lines = [f"{pkt['type']}  {pkt['from']} -> {pkt['to']}  id: {pkt['id']}  {used}",
             f"  channel: {pkt.get('channel', '?')} (hash {pkt['channel_hash']})"]
    for k in ("want_ack", "via_mqtt", "want_response", "is_emoji_reaction"):
        if pkt.get(k):
            lines.append(f"  {k}")
    for k in ("request_id", "reply_id", "note"):
        if k in pkt:
            lines.append(f"  {k}: {pkt[k]}")

    def show(d, indent):
        for k, v in d.items():
            if isinstance(v, dict):
                lines.append(f"{indent}{k}:")
                show(v, indent + "  ")
            elif isinstance(v, list) and v and isinstance(v[0], dict):
                lines.append(f"{indent}{k}:")
                for item in v:
                    lines.append(f"{indent}  - " + "  ".join(f"{a}: {b}" for a, b in item.items()))
            else:
                if isinstance(v, list):
                    v = " > ".join(map(str, v)) or "(none)"
                lines.append(f"{indent}{k}: " + str(v).replace("\n", "\n" + indent + "  "))
    show(pkt["payload"], "  ")
    return "\n".join(lines)


def parse_channel(text):
    name, sep, key = text.rpartition(":")
    try:
        if not sep:
            raise ValueError("expected NAME:KEY")
        return name, decode_key(key)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e))


def parse_url(text):
    try:
        return channels_from_url(text)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e))


def main():
    ap = argparse.ArgumentParser(description="Decode Meshtastic packets from hex.")
    ap.add_argument("packet", nargs="*", help="hex packets (default: one per line on stdin)")
    ap.add_argument("-k", "--channel", action="append", default=[], type=parse_channel,
                    metavar="NAME:KEY", help="channel to decrypt; key in base64 as shown in the "
                                             "app, or hex (repeatable)")
    ap.add_argument("-u", "--url", action="append", default=[], type=parse_url,
                    help="channel share link (repeatable; quote it)")
    keystore.add_option(ap)
    ap.add_argument("--json", action="store_true", help="print one JSON object per line")
    args = ap.parse_args()
    try:
        stored = channels_from_store(keystore.load("meshtastic", args.keys))
    except keystore.KeyStoreError as e:
        ap.error(str(e))
    channels = args.channel + [c for url in args.url for c in url] + stored + default_channels()
    return run("meshtastic", args.packet, lambda raw: decode(raw, channels), format_packet, args.json)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
