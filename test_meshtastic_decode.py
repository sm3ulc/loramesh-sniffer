# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 loramesh-sniffer contributors
# GOLDEN and the case list are adapted from tests/test_mesh_packet_decode.c in
# https://github.com/alphafox02/meshtastic-sniffer, Copyright (c) 2026
# CEMAXECUTER LLC. The other packets were generated on 2026-12-27 with the
# official "meshtastic" Python package 2.7.11.
import os
import struct
import unittest

import meshtastic_decode as m

GOLDEN = "ffffffffefbeadde7856341200080000aba22993ee1d"  # encrypted with openssl
TEXT = ("ffffffff441bdf356f75496263080044879b40eb45b47604bef694d063f689cec30a4120d9fe0a497f605ddd")
POS = ("ffffffff93ea7c65b95e00b363080093e612409574776c23bf0178290f63a5d310a86240132fdb576e617fbb"
       "5c4daf0e0e")
USER = ("ffffffff0e3bb5ba6f9455a26308000e1be9617ef40eaf9cb77ae4e951404e8bbacdc947aa5fc920fac77320"
        "2cda5025")
TELEMETRY = "ffffffffec6fafba5ca4aa86630800ec1ab235ccb4add8aa5e71fb1ed4035381a4e34eafd5"
ROUTE = ("ffffffffedb26f74e1efb481630800ed25544582dc9480b6ddab7b5877dd2f620697ec4117332e2992b8a43b"
         "7d0125ea")
PRIVATE = "ffffffff235b92f004d3063e63220023aa8043e751cc0ff635ac"
URL = ("https://meshtastic.org/e/#CgMSAQEKKhIgAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8aBkhlbWxp"
       "ZxICQAM")


def decode(text, *args):
    return m.decode(bytes.fromhex(text), *args)


def header(to=1, sender=2, flags=0, chash=0):
    return struct.pack("<IIIBBBB", to, sender, 3, flags, chash, 0, 0)


class Tests(unittest.TestCase):
    def test_golden(self):
        p = decode(GOLDEN)
        self.assertEqual((p["type"], p["from"], p["to"], p["id"]),
                         ("TEXT_MESSAGE_APP", "!deadbeef", "broadcast", "12345678"))
        self.assertEqual((p["channel"], p["payload"]), ("LongFast", {"text": "hi"}))

    def test_text(self):
        self.assertEqual(decode(TEXT)["payload"]["text"], "Hej från Göteborg 👋")

    def test_position(self):
        p = decode(POS)["payload"]
        self.assertAlmostEqual(p["lat"], 57.7089)
        self.assertAlmostEqual(p["lon"], 11.9746)
        self.assertEqual((p["altitude"], p["sats_in_view"]), (-12, 9))

    def test_nodeinfo(self):
        self.assertEqual(decode(USER)["payload"], {
            "id": "!deadbeef", "long_name": "Test Node", "short_name": "TN", "role": "ROUTER"})

    def test_telemetry(self):
        self.assertEqual(decode(TELEMETRY)["payload"]["device_metrics"], {
            "battery_level": 87, "voltage": 4.05, "uptime_seconds": 3600})

    def test_traceroute(self):
        p = decode(ROUTE)
        self.assertEqual(p["request_id"], "11223344")
        self.assertEqual(p["payload"], {"route": ["!deadbeef", "!01020304"],
                                        "snr_towards_db": [6.25, -7.75]})

    def test_private_channel_from_url(self):
        self.assertEqual(decode(PRIVATE)["type"], "ENCRYPTED")
        channels = m.channels_from_url(URL)
        self.assertIn(("LongFast", m.DEFAULT_KEY), channels)
        p = decode(PRIVATE, channels)
        self.assertEqual((p["channel"], p["payload"]["text"]), ("Hemlig", "secret"))

    def test_keys(self):
        self.assertEqual(m.parse_channel("LongFast:AQ=="), ("LongFast", m.DEFAULT_KEY))
        self.assertEqual(m.parse_channel("a:" + "00" * 16), ("a", bytes(16)))
        self.assertEqual(m.expand_key(b"\0"), b"")
        for bad in ("nokey", "a:!!", "a:AAAA"):
            with self.subTest(bad), self.assertRaises(m.argparse.ArgumentTypeError):
                m.parse_channel(bad)

    def test_flags(self):
        p = m.decode(header(flags=5 | 0x08 | 0x10 | 6 << 5))
        self.assertEqual((p["hop_limit"], p["hop_start"], p["want_ack"], p["via_mqtt"]),
                         (5, 6, True, True))

    def test_wrong_key(self):
        chash = m.channel_hash("LongFast", m.DEFAULT_KEY)
        wrong = [("x", bytes(15) + bytes([chash ^ ord("x")]))]
        self.assertEqual(decode(GOLDEN, wrong)["type"], "ENCRYPTED")

    def test_direct_message_note(self):
        self.assertIn("note", m.decode(header() + bytes(20)))

    def test_control_characters_are_neutralised(self):
        data = b"\x08\x01\x12\x04a\x1b[J"
        p = m.decode(header(chash=m.channel_hash("open", b"")) + data, [("open", b"")])
        self.assertEqual(p["payload"]["text"], "a\ufffd[J")

    def test_malformed(self):
        for size in (0, 15, 256):
            with self.subTest(size), self.assertRaises(m.DecodeError):
                m.decode(bytes(size))

    def test_random_payloads_never_crash(self):
        for i in range(20000):
            port = list(m.MESSAGES)[i % len(m.MESSAGES)]
            body = os.urandom(i % 60)
            env = b"\x08" + bytes([port]) + b"\x12" + bytes([len(body)]) + body
            m.format_packet(m.decode(header(chash=m.channel_hash("o", b"")) + env, [("o", b"")]))


if __name__ == "__main__":
    unittest.main()
