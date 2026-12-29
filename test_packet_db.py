# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 loramesh-sniffer contributors
import contextlib
import io
import json
import os
import sqlite3
import tempfile
import unittest
from unittest import mock

import numpy as np

import receive
from lora_test_signal import modulate
from packet_db import PacketDb
from test_lorawan_decode import DATA

RADIO = {"freq_mhz": 868.1, "bw_khz": 125, "sf": 7, "snr_db": 5.5}


class Tests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = os.path.join(folder.name, "packets.db")

    def rows(self, columns="*"):
        with contextlib.closing(sqlite3.connect(self.path)) as db:
            return db.execute(f"SELECT {columns} FROM packets ORDER BY id").fetchall()

    def test_save_and_add_more(self):
        for text in ("hej å", "again"):
            db = PacketDb(self.path)
            db.add("meshcom", b"\1\2", {"type": "TEXT", "payload": {"text": text}},
                   "2026-12-29T19:00:00.000Z", RADIO)
            db.close()
        self.assertEqual(self.rows("received_at, protocol, freq_mhz, bw_khz, sf, snr_db, type, raw")[0],
                         ("2026-12-29T19:00:00.000Z", "meshcom", 868.1, 125, 7, 5.5, "TEXT", "0102"))
        self.assertEqual([json.loads(p)["payload"]["text"] for p, in self.rows("packet")],
                         ["hej å", "again"])
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)

    def test_undecoded(self):
        db = PacketDb(self.path)
        db.add("meshcom", b"\1", None, None, RADIO)
        db.close()
        self.assertEqual(self.rows("received_at, type, raw, packet"), [(None, None, "01", None)])

    def test_other_files_are_left_alone(self):
        with contextlib.closing(sqlite3.connect(self.path)) as db:
            db.execute("CREATE TABLE packets (x)")
            db.commit()
        text = self.path + ".txt"
        with open(text, "w") as f:
            f.write("not a database, but something important " * 50)
        for path in (self.path, text, os.path.dirname(self.path), self.path + "/no/such/folder"):
            with open(path, "rb") if os.path.isfile(path) else io.BytesIO() as f:
                before = f.read()
            with self.subTest(path), self.assertRaises(ValueError):
                PacketDb(path)
            with open(path, "rb") if os.path.isfile(path) else io.BytesIO() as f:
                self.assertEqual(f.read(), before)

    def test_receiver_saves_packets(self):
        rate, rng = 1_000_000, np.random.default_rng(1)
        samples = np.concatenate([
            modulate(raw, 7, 125000, rate, offset_hz=200_000, delay=0.1)
            for raw in (bytes.fromhex(DATA), b"\x41 no LoRaWAN packet")])
        samples = 0.3 * samples + 0.01 * (rng.normal(size=len(samples)) + 1j * rng.normal(size=len(samples)))
        recording = self.path + ".cu8"
        iq = np.stack((samples.real, samples.imag), 1).ravel() * 128 + 127.5
        iq.round().clip(0, 255).astype(np.uint8).tofile(recording)
        out, err = io.StringIO(), io.StringIO()
        with (mock.patch("sys.argv", ["receive.py", "--file", recording, "--center", "867.9", "--rate",
                                      str(rate), "--db", self.path, "lorawan=868.1/125/7"]),
              contextlib.redirect_stdout(out), contextlib.redirect_stderr(err)):
            self.assertEqual(receive.main(), 0)
        self.assertEqual(self.rows("protocol, sf, type, raw"),
                         [("lorawan", 7, "UNCONFIRMED_UP", DATA.lower()),
                          ("lorawan", 7, None, b"\x41 no LoRaWAN packet".hex())])
        self.assertIn("49be7df1", out.getvalue())
        self.assertIn("not a valid packet", err.getvalue())


if __name__ == "__main__":
    unittest.main()
