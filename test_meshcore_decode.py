# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 loramesh-sniffer contributors
import hmac
import os
import unittest

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

import meshcore_decode as m

# Captured packets from the meshcore-decoder README.
ADVERT = bytes.fromhex(
    "11007E7662676F7F0850A8A355BAAFBFC1EB7B4174C340442D7D7161C9474A2C94006CE7CF68"
    "2E58408DD8FCC51906ECA98EBF94A037886BDADE7ECD09FD92B839491DF3809C9454F5286D1D"
    "3370AC31A34593D569E9A042A3B41FD331DFFB7E18599CE1E60992A076D50238C5B8F8575737"
    "5354522F50756765744D65736820436F75676172")
GRP_TXT = bytes.fromhex(
    "150011C3C1354D619BAE9590E4D177DB7EEAF982F5BDCF78005D75157D9535FA90178F785D")


def seal(key, plain):
    plain += bytes(-len(plain) % 16)
    e = Cipher(algorithms.AES(key[:16]), modes.ECB()).encryptor()
    ct = e.update(plain) + e.finalize()
    return bytes([m.channel_hash(key)]) + hmac.digest(key, ct, "sha256")[:2] + ct


class Tests(unittest.TestCase):
    def test_advert(self):
        p = m.decode(ADVERT)
        self.assertEqual((p["type"], p["route"], p["path"]), ("ADVERT", "FLOOD", []))
        a = p["payload"]
        self.assertTrue(a["signature_valid"])
        self.assertEqual((a["node_type"], a["name"]), ("repeater", "WW7STR/PugetMesh Cougar"))
        self.assertAlmostEqual(a["lat"], 47.543968)

    def test_tampered_advert(self):
        self.assertFalse(m.decode(ADVERT[:-1] + b"X")["payload"]["signature_valid"])

    def test_public_channel(self):
        p = m.decode(GRP_TXT)["payload"]
        self.assertEqual(p["channel"], "Public")
        self.assertIn(": ", p["text"])

    def test_wrong_key_stays_encrypted(self):
        self.assertIn("encrypted", m.decode(GRP_TXT, {})["payload"])

    def test_hashtag_channel(self):
        key = m.hashtag_key("#test")
        self.assertEqual(key.hex(), "9cd8fcf22a47333b591d96a2b848b73f")  # MeshCore docs
        raw = b"\x15\x00" + seal(key, bytes(5) + b"bob: hi\x1b[2J")
        self.assertEqual(m.decode(raw, {"#test": key})["payload"]["text"], "bob: hi\ufffd[2J")

    def test_transport_and_multibyte_path(self):
        p = m.decode(bytes.fromhex("0c" "34120000" "42" "aabbccdd" "01020304"))
        self.assertEqual(p["transport_codes"], ["1234", "0000"])
        self.assertEqual(p["path"], ["aabb", "ccdd"])
        self.assertEqual(p["payload"], {"crc": "01020304"})

    def test_trace(self):
        p = m.decode(bytes.fromhex("26" "02" "28f8" "01000000" "02000000" "00" "aabbcc"))
        self.assertEqual(p["path_snr_db"], [10.0, -2.0])
        self.assertEqual(p["payload"]["route"], ["aa", "bb", "cc"])

    def test_malformed(self):
        for bad in ("", "11", "1100", "0dc1aabbccdd01", "0d05aabb", "0d000102"):
            with self.subTest(bad), self.assertRaises(m.DecodeError):
                m.decode(bytes.fromhex(bad))

    def test_random_input_never_crashes(self):
        for i in range(20000):
            try:
                m.format_packet(m.decode(os.urandom(i % 200)))
            except m.DecodeError:
                pass


if __name__ == "__main__":
    unittest.main()
