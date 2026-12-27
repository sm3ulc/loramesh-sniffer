#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 loramesh-sniffer contributors
"""Simple MeshCore packet decoder.

    meshcore_decode.py 150011C3C1...            decode hex given as arguments
    some-sniffer | meshcore_decode.py           decode one hex packet per line
    meshcore_decode.py -c '#test' -k <hexkey>   add channels to try decrypting

Requires: cryptography
"""
import argparse
import hashlib
import hmac
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

import keystore
from lora_common import DecodeError, clean_text, run, timestamp

ROUTES = ["TRANSPORT_FLOOD", "FLOOD", "DIRECT", "TRANSPORT_DIRECT"]
TYPES = {
    0x0: "REQ", 0x1: "RESPONSE", 0x2: "TXT_MSG", 0x3: "ACK", 0x4: "ADVERT",
    0x5: "GRP_TXT", 0x6: "GRP_DATA", 0x7: "ANON_REQ", 0x8: "PATH",
    0x9: "TRACE", 0xA: "MULTIPART", 0xB: "CONTROL", 0xF: "RAW_CUSTOM",
}
NODE_TYPES = {0: "none", 1: "chat", 2: "repeater", 3: "room", 4: "sensor"}
MAX_PATH = 64
MAX_PAYLOAD = 184
MAX_ADVERT_DATA = 32

# The built-in public channel; its key is published in the MeshCore docs.
PUBLIC_KEY = bytes.fromhex("8b3387e9c5cdea6ac9e5edbaa115cd72")


class Reader:
    """Consumes bytes from the front, failing cleanly on truncated input."""

    def __init__(self, data):
        self.data, self.pos = data, 0

    def take(self, n, what):
        chunk = self.data[self.pos:self.pos + n]
        if len(chunk) < n:
            raise DecodeError(f"truncated: need {n} bytes for {what}, have {len(chunk)}")
        self.pos += n
        return chunk

    def uint(self, n, what):
        return int.from_bytes(self.take(n, what), "little")

    def sint(self, n, what):
        return int.from_bytes(self.take(n, what), "little", signed=True)

    def rest(self):
        chunk = self.data[self.pos:]
        self.pos = len(self.data)
        return chunk


# --- channel crypto ---------------------------------------------------------

def hashtag_key(name):
    return hashlib.sha256(name.encode()).digest()[:16]


def channel_hash(key):
    return hashlib.sha256(key).digest()[0]


def hashtag_channel(name):
    name = "#" + name.lstrip("#")
    return name, hashtag_key(name)


def channels_from_store(section):
    channels = dict(hashtag_channel(name) for name in section["hashtags"])
    for name, text in section["channels"].items():
        try:
            channels[name] = parse_key(text)
        except argparse.ArgumentTypeError as e:
            raise keystore.KeyStoreError(f"key file: MeshCore channel {name!r}: {e}")
    return channels


def decrypt(key, mac, ciphertext):
    """AES-128-ECB with a 2-byte HMAC-SHA256 over the ciphertext; None on mismatch."""
    if not ciphertext or len(ciphertext) % 16:
        return None
    if not hmac.compare_digest(hmac.digest(key, ciphertext, "sha256")[:2], mac):
        return None
    d = Cipher(algorithms.AES(key[:16]), modes.ECB()).decryptor()
    return d.update(ciphertext) + d.finalize()


# --- payloads ---------------------------------------------------------------

def decode_advert(r):
    pubkey = r.take(32, "public key")
    ts = r.take(4, "timestamp")
    sig = r.take(64, "signature")
    app = r.rest()[:MAX_ADVERT_DATA]
    try:
        Ed25519PublicKey.from_public_bytes(pubkey).verify(sig, pubkey + ts + app)
        valid = True
    except (InvalidSignature, ValueError):
        valid = False
    out = {
        "public_key": pubkey.hex(),
        "timestamp": timestamp(int.from_bytes(ts, "little")),
        "signature_valid": valid,
    }
    if app:
        a = Reader(app)
        flags = a.uint(1, "advert flags")
        out["node_type"] = NODE_TYPES.get(flags & 0x0F, f"unknown({flags & 0x0F})")
        if flags & 0x10:
            out["lat"] = a.sint(4, "latitude") / 1e6
            out["lon"] = a.sint(4, "longitude") / 1e6
        if flags & 0x20:
            out["feature1"] = a.uint(2, "feature 1")
        if flags & 0x40:
            out["feature2"] = a.uint(2, "feature 2")
        if flags & 0x80:
            out["name"] = clean_text(a.rest())
    return out


def decode_group(r, ptype, channels):
    chash = r.uint(1, "channel hash")
    mac, ciphertext = r.take(2, "MAC"), r.rest()
    out = {"channel_hash": f"{chash:02x}"}
    for name, key in channels.items():
        if channel_hash(key) != chash:
            continue
        plain = decrypt(key, mac, ciphertext)
        if plain is None:
            continue
        out["channel"] = name
        p = Reader(plain)
        if ptype == 0x5:
            out["timestamp"] = timestamp(p.uint(4, "timestamp"))
            flags = p.uint(1, "text flags")
            if flags:
                out["flags"] = flags
            out["text"] = clean_text(p.rest())
        else:
            out["data_type"] = p.uint(2, "data type")
            out["data"] = p.take(p.uint(1, "data length"), "group data").hex()
        return out
    return {**out, "mac": mac.hex(), "encrypted": ciphertext.hex()}


def decode_trace(r):
    out = {
        "tag": f"{r.uint(4, 'trace tag'):08x}",
        "auth_code": f"{r.uint(4, 'auth code'):08x}",
    }
    size = 1 << (r.uint(1, "trace flags") & 0x03)
    hops = r.rest()
    out["route"] = [hops[i:i + size].hex() for i in range(0, len(hops), size)]
    return out


def decode_control(r):
    flags = r.uint(1, "control flags")
    sub = flags >> 4
    if sub == 0x8:
        out = {
            "subtype": "DISCOVER_REQ",
            "prefix_only": bool(flags & 1),
            "type_filter": f"{r.uint(1, 'type filter'):02x}",
            "tag": r.take(4, "tag").hex(),
        }
        since = r.rest()
        if len(since) >= 4:
            out["since"] = timestamp(int.from_bytes(since[:4], "little"))
        return out
    if sub == 0x9:
        return {
            "subtype": "DISCOVER_RESP",
            "node_type": NODE_TYPES.get(flags & 0x0F, f"unknown({flags & 0x0F})"),
            "snr_db": r.sint(1, "SNR") / 4,
            "tag": r.take(4, "tag").hex(),
            "public_key": r.rest().hex(),
        }
    return {"subtype": f"unknown({sub})", "data": r.rest().hex()}


def decode_payload(ptype, r, channels):
    if ptype in (0x0, 0x1, 0x2, 0x8):  # end-to-end encrypted between two nodes
        return {
            "dest_hash": r.take(1, "dest hash").hex(),
            "src_hash": r.take(1, "src hash").hex(),
            "mac": r.take(2, "MAC").hex(),
            "encrypted": r.rest().hex(),
        }
    if ptype == 0x3:
        return {"crc": r.take(4, "ACK CRC").hex()}
    if ptype == 0x4:
        return decode_advert(r)
    if ptype in (0x5, 0x6):
        return decode_group(r, ptype, channels)
    if ptype == 0x7:
        return {
            "dest_hash": r.take(1, "dest hash").hex(),
            "sender_public_key": r.take(32, "sender key").hex(),
            "mac": r.take(2, "MAC").hex(),
            "encrypted": r.rest().hex(),
        }
    if ptype == 0x9:
        return decode_trace(r)
    if ptype == 0xA:
        b = r.uint(1, "multipart header")
        out = {"remaining": b >> 4, "inner_type": TYPES.get(b & 0x0F, "UNKNOWN")}
        if b & 0x0F == 0x3:
            return {**out, "crc": r.take(4, "ACK CRC").hex()}
        return {**out, "data": r.rest().hex()}
    if ptype == 0xB:
        return decode_control(r)
    return {"data": r.rest().hex()}


# --- packet -----------------------------------------------------------------

def decode(raw, channels=None):
    """Decode one raw packet into a dict. Raises DecodeError if it is malformed."""
    if channels is None:
        channels = {"Public": PUBLIC_KEY}
    r = Reader(raw)
    header = r.uint(1, "header")
    route, ptype, version = header & 0x03, (header >> 2) & 0x0F, header >> 6
    out = {
        "type": TYPES.get(ptype, f"RESERVED({ptype:#x})"),
        "route": ROUTES[route],
        "version": version + 1,
    }
    if route in (0, 3):
        out["transport_codes"] = [f"{r.uint(2, 'transport code'):04x}" for _ in range(2)]

    path_len = r.uint(1, "path length")
    hops, size = path_len & 0x3F, (path_len >> 6) + 1
    if size > 3 or hops * size > MAX_PATH:
        raise DecodeError(f"invalid path length byte {path_len:#04x}")
    path = r.take(hops * size, "path")
    if ptype == 0x9:  # TRACE collects one SNR reading per hop here, not hashes
        out["path_snr_db"] = [int.from_bytes(path[i:i + 1], "little", signed=True) / 4
                              for i in range(len(path))]
    else:
        out["path"] = [path[i:i + size].hex() for i in range(0, len(path), size)]

    payload = r.rest()
    if not 1 <= len(payload) <= MAX_PAYLOAD:
        raise DecodeError(f"invalid payload size {len(payload)}")
    if version:  # only v1 payloads are defined so far
        out["payload"] = {"data": payload.hex()}
    else:
        out["payload"] = decode_payload(ptype, Reader(payload), channels)
    return out


def format_packet(pkt):
    path = pkt.get("path", pkt.get("path_snr_db"))
    lines = [f"{pkt['type']}  {pkt['route']}  v{pkt['version']}  "
             f"path: {' > '.join(map(str, path)) or '(none)'}"]
    if "transport_codes" in pkt:
        lines.append(f"  transport_codes: {' '.join(pkt['transport_codes'])}")
    for k, v in pkt["payload"].items():
        if isinstance(v, list):
            v = " > ".join(v)
        lines.append(f"  {k}: " + str(v).replace("\n", "\n    "))
    return "\n".join(lines)


def parse_key(text):
    try:
        key = bytes.fromhex(text)
    except ValueError:
        raise argparse.ArgumentTypeError("key must be hex")
    if len(key) not in (16, 32):
        raise argparse.ArgumentTypeError("key must be 16 or 32 bytes")
    return key


def main():
    ap = argparse.ArgumentParser(description="Decode MeshCore packets from hex.")
    ap.add_argument("packet", nargs="*", help="hex packets (default: one per line on stdin)")
    ap.add_argument("-c", "--channel", action="append", default=[], metavar="#NAME",
                    help="hashtag channel to decrypt (repeatable; quote the #)")
    ap.add_argument("-k", "--key", action="append", default=[], type=parse_key, metavar="HEX",
                    help="private channel key to decrypt with (repeatable)")
    keystore.add_option(ap)
    ap.add_argument("--json", action="store_true", help="print one JSON object per line")
    args = ap.parse_args()

    try:
        stored = channels_from_store(keystore.load("meshcore", args.keys))
    except keystore.KeyStoreError as e:
        ap.error(str(e))
    channels = {"Public": PUBLIC_KEY, **stored, **dict(map(hashtag_channel, args.channel))}
    for key in args.key:
        channels[f"key:{key.hex()[:8]}"] = key

    return run("meshcore", args.packet, lambda raw: decode(raw, channels), format_packet, args.json)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
