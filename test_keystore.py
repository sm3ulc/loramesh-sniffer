# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 loramesh-sniffer contributors
import contextlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import keystore
import meshcore_decode
import meshtastic_decode
from test_meshtastic_decode import PRIVATE, URL

HERE = Path(__file__).parent
SECRET = "ab" * 16


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "sub" / "keys.json"

    def write(self, data):
        keystore.init(self.path)
        self.path.write_text(data if isinstance(data, str) else json.dumps(data))

    def run_script(self, script, *args):
        env = {**os.environ, "XDG_CONFIG_HOME": str(self.path.parent)}  # never the user's own keys
        return subprocess.run([sys.executable, str(HERE / script), *args], env=env,
                              capture_output=True, text=True, encoding="utf-8")

    def test_init(self):
        keystore.init(self.path)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertEqual(json.loads(self.path.read_text()), keystore.EMPTY)
        with self.assertRaises(FileExistsError):
            keystore.init(self.path)

    def test_sections(self):
        self.write({"meshcore": {"hashtags": ["test"], "channels": {"Mine": SECRET}},
                    "meshtastic": {"channels": {"A": "AQ=="}, "urls": [URL]}})
        core = meshcore_decode.channels_from_store(keystore.load("meshcore", self.path))
        self.assertEqual(core, {"#test": meshcore_decode.hashtag_key("#test"),
                                "Mine": bytes.fromhex(SECRET)})
        tastic = meshtastic_decode.channels_from_store(keystore.load("meshtastic", self.path))
        self.assertIn(("A", meshtastic_decode.DEFAULT_KEY), tastic)
        self.assertIn(("Hemlig", bytes(range(32))), tastic)

    def test_missing_file(self):
        with self.assertRaises(keystore.KeyStoreError):
            keystore.load("meshcore", self.path)
        self.assertEqual(self.run_script("meshtastic_decode.py", PRIVATE).returncode, 0)

    @unittest.skipUnless(os.name == "posix", "POSIX permissions")
    def test_warns_about_permissions(self):
        self.write({})
        for mode, warns in ((0o600, False), (0o640, True)):
            self.path.chmod(mode)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                keystore.load("meshcore", self.path)
            self.assertEqual("warning" in err.getvalue(), warns)

    def test_mistakes_are_reported_without_the_key(self):
        cases = ['{"meshcore": {"channels": {"x": "%s" }' % SECRET, [], {"meshcom": {}},
                 {"meshcore": []}, {"meshcore": {"channel": {"x": SECRET}}},
                 {"meshcore": {"hashtags": "#test"}}, {"meshcore": {"channels": {"x": 5}}},
                 {"meshcore": {"channels": {"x": SECRET + "zz"}}},
                 {"meshcore": {"channels": {"x": SECRET + "ab"}}}]
        for data in cases:
            with self.subTest(data):
                self.path.unlink(missing_ok=True)
                self.write(data)
                with self.assertRaises(keystore.KeyStoreError) as e:
                    meshcore_decode.channels_from_store(keystore.load("meshcore", self.path))
                self.assertNotIn(SECRET, str(e.exception))
        for section in ({"channels": {"x": SECRET + "!"}}, {"urls": ["https://x/#" + SECRET]}):
            with self.subTest(section):
                self.path.unlink()
                self.write({"meshtastic": section})
                with self.assertRaises(keystore.KeyStoreError) as e:
                    meshtastic_decode.channels_from_store(keystore.load("meshtastic", self.path))
                self.assertNotIn(SECRET, str(e.exception))

    def test_command_line(self):
        self.write({"meshtastic": {"urls": [URL]}})
        r = self.run_script("meshtastic_decode.py", "--json", "--keys", str(self.path), PRIVATE)
        self.assertEqual(json.loads(r.stdout)["packet"]["payload"], {"text": "secret"})
        self.path.write_text("{")
        r = self.run_script("meshcore_decode.py", "--keys", str(self.path), "00")
        self.assertEqual((r.returncode, "invalid JSON" in r.stderr), (2, True))


if __name__ == "__main__":
    unittest.main()
