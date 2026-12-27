# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 loramesh-sniffer contributors
#
# The TEXT..HEY packets were generated on 2026-12-27 by the encodeAPRS()
# function of the MeshCom firmware (see meshcom_decode.py for the version).
import os
import unittest

import meshcom_decode as m

TEXT = ("3a4d3c2b1a85534d364142432d312c4f45314b42432d31323e2a3a48616c6cc3a5206672c3a56e2047c3b67465"
        "626f726720f09f918b002b83140d23896b7e")
NUMBERED = "3a0100000003534d364142432d313e4f45314b42432d31323a48656a7b303432002b8307ab23896b7e"
TEXT_ACK = ("3a02000000034f45314b42432d31323e534d364142432d313a534d364142432d31203a61636b303432002b8309"
            "9d23896b7e")
POSITION = ("21cdab000014534d364142432d313e2a21353734322e35334e2f30313135382e3438452354657374234b616c6c"
            "652f423d3038372f413d3030303332382f4e332f503d313030342e392f483d34302e322f543d2d322e352f523d"
            "3233323b323332313b002b8317bc23896b7e")
HEY = ("400300000002534d364142432d312c4f45314b42432d31323e4847405231323b332c39352c373b382c3131302c2d"
       "343b002b830a6423896b7e")


def decode(text):
    return m.decode(bytes.fromhex(text))


class Tests(unittest.TestCase):
    def test_text(self):
        p = decode(TEXT)
        self.assertEqual((p["type"], p["from"], p["relayed_by"], p["to"], p["id"]),
                         ("TEXT", "SM6ABC-1", ["OE1KBC-12"], "*", "1a2b3c4d"))
        self.assertEqual((p["hops_left"], p["via_server"], p["mesh"]), (5, True, False))
        self.assertEqual((p["hardware"], p["firmware"], p["last_hop_hardware"]),
                         ("HELTEC_V3", "35k", "RAK4631"))
        self.assertTrue(p["fcs_ok"])
        self.assertEqual(p["payload"], {"text": "Hallå från Göteborg 👋"})

    def test_numbered_message_and_ack(self):
        self.assertEqual(decode(NUMBERED)["payload"], {"text": "Hej", "message_number": 42})
        self.assertEqual(decode(TEXT_ACK)["payload"], {"to": "SM6ABC-1", "ack": 42})
        self.assertEqual(m.decode_message("say :ack1"), {"text": "say :ack1"})

    def test_position(self):
        self.assertEqual(decode(POSITION)["payload"], {
            "lat": 57.708833, "lon": 11.974667, "symbol": "/#", "name": "Kalle",
            "comment": "Test", "battery_percent": 87, "altitude_m": 100, "neighbors": 3,
            "pressure_hpa": 1004.9, "humidity_percent": 40.2, "temperature_c": -2.5,
            "groups": [232, 2321]})

    def test_position_hemispheres_and_range(self):
        p = m.decode_position("3345.00S/07030.00W#")
        self.assertEqual((p["lat"], p["lon"]), (-33.75, -70.5))
        self.assertIsNone(m.decode_position("9999.99N/99999.99E#"))

    def test_hey(self):
        self.assertEqual(decode(HEY)["payload"], {"neighbors": 12, "relays": [
            {"neighbors": 3, "rssi_dbm": -95, "snr_db": 7},
            {"neighbors": 8, "rssi_dbm": -110, "snr_db": -4}]})

    def test_ack(self):
        p = decode("41" "01000000" "83" "4d3c2b1a" "01" "00")
        self.assertEqual((p["type"], p["hops_left"]), ("ACK", 3))
        self.assertEqual(p["payload"], {"acked_id": "1a2b3c4d", "from_gateway": True})
        p = decode("41" "01000000" "83" "4d3c2b1a" "00" "03" "563412")
        self.assertEqual(p["payload"]["node_hash"], "123456")

    def test_lora_aprs(self):
        p = m.decode(b"<\xff\x01SM6ABC-7>APLT00-1,WIDE1-1:!5742.53N/01158.48E>hej")
        self.assertEqual((p["type"], p["from"], p["path"]), ("LORA_APRS", "SM6ABC-7", ["WIDE1-1"]))
        self.assertEqual(p["payload"]["comment"], "hej")

    def test_bad_checksum_is_reported(self):
        raw = bytearray.fromhex(TEXT)
        raw[30] ^= 1
        p = m.decode(bytes(raw))
        self.assertFalse(p["fcs_ok"])
        self.assertIn("BAD CHECKSUM", m.format_packet(p))

    def test_legacy_encoding_and_control_characters(self):
        self.assertEqual(m.decode_text("Umeå".encode("cp1252")), "Umeå")
        self.assertEqual(m.decode_text(b"a\x1b[J"), "a\ufffd[J")

    def test_malformed(self):
        for bad in ("", "3a", "ff" * 20, "41" + "00" * 11, "3c00", TEXT[:60], "3a" * 256):
            with self.subTest(bad), self.assertRaises(m.DecodeError):
                decode(bad)

    def test_random_input_never_crashes(self):
        for i in range(20000):
            raw = b":!@A<"[i % 5:i % 5 + 1] + os.urandom(5) + b"A>*" + \
                b":!@A<"[i % 5:i % 5 + 1] + os.urandom(i % 80)
            try:
                m.format_packet(m.decode(raw))
            except m.DecodeError:
                pass


if __name__ == "__main__":
    unittest.main()
