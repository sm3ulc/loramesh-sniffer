# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 loramesh-sniffer contributors
import contextlib
import io
import json
import unittest

import lora_common
import meshcom_decode
import meshcore_decode
import meshtastic_decode
from test_meshcom_decode import TEXT
from test_meshcore_decode import GRP_TXT
from test_meshtastic_decode import GOLDEN


class Tests(unittest.TestCase):
    def test_same_structure_for_every_protocol(self):
        for name, module, raw in (("meshcore", meshcore_decode, GRP_TXT.hex()),
                                  ("meshtastic", meshtastic_decode, GOLDEN),
                                  ("meshcom", meshcom_decode, TEXT)):
            with self.subTest(name):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    code = lora_common.run(name, [raw.upper(), raw], module.decode,
                                           module.format_packet, True)
                self.assertEqual(code, 0)
                lines = [json.loads(line) for line in out.getvalue().splitlines()]
                self.assertEqual(len(lines), 2)
                self.assertEqual(list(lines[0]), ["protocol", "raw", "packet"])
                self.assertEqual((lines[0]["protocol"], lines[0]["raw"]), (name, raw))
                self.assertIn("text", lines[0]["packet"]["payload"])
                self.assertIn("type", lines[0]["packet"])
                self.assertEqual(module.decode(bytes.fromhex(lines[0]["raw"])), lines[0]["packet"])

    def test_receiver_fields(self):
        e = lora_common.envelope("meshcom", b"\1", {}, "2026-12-27T20:15:03.412Z", {"sf": 11})
        self.assertEqual(e, {"protocol": "meshcom", "received_at": "2026-12-27T20:15:03.412Z",
                             "radio": {"sf": 11}, "raw": "01", "packet": {}})


if __name__ == "__main__":
    unittest.main()
