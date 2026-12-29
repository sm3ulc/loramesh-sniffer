# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 loramesh-sniffer contributors
import unittest

from lora_common import DecodeError
from lorawan_decode import decode, decode_downlink, format_packet, net_id, uncertain

# Example packets from the documentation of lora-packet
DATA = "40F17DBE4900020001954378762B11FF0D"
DOWN = "60F17DBE4920020001F9D65D27"
JOIN = "00DC0000D07ED5B3701E6FEDF57CEEAF0085CC587FE913"


def data(kind, control, rest=""):
    return decode(bytes.fromhex(f"{kind}34120126{control}0700{rest}01020304"))


class Tests(unittest.TestCase):
    def test_uplink(self):
        p = decode(bytes.fromhex(DATA))
        self.assertEqual((p["type"], p["dev_addr"], p["counter"], p["mic"]),
                         ("UNCONFIRMED_UP", "49be7df1", 2, "2b11ff0d"))
        self.assertEqual(p["payload"], {"port": 1, "encrypted": "95437876"})
        self.assertIn("49be7df1", format_packet(p))

    def test_join_request(self):
        p = decode(bytes.fromhex(JOIN))
        self.assertEqual((p["type"], p["mic"]), ("JOIN_REQUEST", "587fe913"))
        self.assertEqual(p["payload"], {"join_eui": "70b3d57ed00000dc",
                                        "dev_eui": "00afee7cf5ed6f1e", "dev_nonce": 0xCC85})
        self.assertIn("00afee7cf5ed6f1e", format_packet(p))

    def test_flags(self):
        up, down = data("80", "f0"), data("a0", "b0")
        self.assertEqual((up["type"], down["type"]), ("CONFIRMED_UP", "CONFIRMED_DOWN"))
        self.assertTrue(all(up[k] for k in ("adr", "ack", "adr_ack_req", "class_b")))
        self.assertTrue(all(down[k] for k in ("adr", "ack", "more_waiting")))
        self.assertEqual((up["net_id"], up["network"]), ("000013", "The Things Network"))
        self.assertEqual(up["payload"], {})

    def test_mac_commands(self):
        self.assertEqual(data("40", "03", "0307" "02")["payload"],
                         {"mac_commands_hex": "030702", "mac_commands": ["LinkADR", "LinkCheck"]})
        self.assertEqual(data("60", "01", "06")["payload"]["mac_commands"], ["DevStatus"])
        # unknown, or cut off
        self.assertEqual(data("40", "01", "ff")["payload"], {"mac_commands_hex": "ff"})
        self.assertEqual(data("60", "01", "03")["payload"], {"mac_commands_hex": "03"})

    def test_net_id(self):
        for address, network in ((0x26011234, 0x13), (0x49BE7DF1, 0x24), (0xBF000000, 0x20003F),
                                 (0xDFF00000, 0x4001FF), (0xFE000080, 0xE00001), (0xFF000000, None)):
            with self.subTest(f"{address:08x}"):
                self.assertEqual(net_id(address), network)

    def test_other_types(self):
        self.assertEqual(decode(bytes([0x20] + [7] * 16))["payload"], {"encrypted": "07" * 16})
        self.assertEqual(decode(b"\xe0\x01\x02")["payload"], {"hex": "0102"})
        p = decode(bytes.fromhex("c0" "00" "130000" "1e6fedf57ceeaf00" "0500" "01020304"))
        self.assertEqual(p["payload"], {"rejoin_type": 0, "net_id": "000013",
                                        "dev_eui": "00afee7cf5ed6f1e", "counter": 5})
        p = decode(bytes.fromhex("c0" "01" "dc0000d07ed5b370" "1e6fedf57ceeaf00" "0500" "01020304"))
        self.assertEqual(p["payload"]["join_eui"], "70b3d57ed00000dc")

    def test_downlink(self):
        p = decode_downlink(bytes.fromhex(DOWN))
        self.assertEqual((p["type"], p["dev_addr"], p["counter"], p["ack"]),
                         ("UNCONFIRMED_DOWN", "49be7df1", 2, True))
        self.assertEqual(decode_downlink(bytes([0x20] + [7] * 32))["type"], "JOIN_ACCEPT")
        for bad in (DATA, JOIN, "e0" + DOWN[2:], "64" + DOWN[2:]):
            with self.subTest(bad), self.assertRaises(DecodeError):
                decode_downlink(bytes.fromhex(bad))

    def test_uncertain(self):
        for sf, snr, expected in ((7, -3, False), (7, -4, True), (12, -15.5, False), (12, -16.5, True)):
            with self.subTest(sf=sf, snr=snr):
                self.assertEqual(uncertain(sf, snr), expected)
        p = decode_downlink(bytes.fromhex(DOWN))
        self.assertNotIn("UNCERTAIN", format_packet(p))
        self.assertIn("UNCERTAIN", format_packet({**p, "uncertain": True}))

    def test_malformed(self):
        for bad in ("", "40", "41" + DATA[2:], JOIN[:-2], "20" + "00" * 15, "c003" + "00" * 17,
                    "40341201260f0700" "0102" "01020304"):
            with self.subTest(bad), self.assertRaises(DecodeError):
                decode(bytes.fromhex(bad))

    def test_every_length(self):
        for kind in range(0, 256, 4):
            for size in range(40):
                try:
                    p = decode(bytes([kind]) + bytes(range(100, 100 + size)))
                except DecodeError:
                    continue
                self.assertIn("payload", p)
                format_packet(p)


if __name__ == "__main__":
    unittest.main()
