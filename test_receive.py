# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 loramesh-sniffer contributors
import argparse
import contextlib
import io
import os
import subprocess
import sys
import unittest
from unittest import mock

import numpy as np

from lora_demod import OS, Demodulator
from lora_test_signal import modulate
from receive import (ALL, BANDS, Channelizer, find_channels, main, parse_ppm, parse_target, pick_center,
                     read_blocks, receive, stop)

FREQ = 433.875e6


def noisy(samples, snr_db, rng):
    """Add noise; the SNR is measured in the LoRa bandwidth."""
    level = 10 ** (-snr_db / 20) * (OS / 2) ** 0.5
    return samples + level * (rng.normal(size=len(samples)) + 1j * rng.normal(size=len(samples)))


def demodulate(samples, sf, bw, pieces=1):
    demod = Demodulator(sf, bw, FREQ)
    return [f for part in np.array_split(samples, pieces) for f in demod.feed(part)]


class DemodulatorTest(unittest.TestCase):
    def setUp(self):
        self.rng = np.random.default_rng(1)

    def check(self, sf, bw, cr=5, snr=10, offset=0.0, pieces=1, **options):
        payload = self.rng.bytes(40)
        samples = modulate(payload, sf, bw, OS * bw, cr, offset_hz=offset, delay=0.05,
                           clock_ppm=offset / FREQ * 1e6, **options)
        samples = np.concatenate((samples, np.zeros(6 * OS << sf)))
        frames = demodulate(noisy(samples, snr, self.rng), sf, bw, pieces)
        self.assertEqual([f.payload for f in frames], [payload])
        return frames[0]

    def test_settings(self):
        for sf, bw, cr in ((7, 62500, 5), (8, 62500, 6), (9, 125000, 7), (11, 250000, 6),
                           (12, 125000, 8)):
            with self.subTest(sf=sf, bw=bw, cr=cr):
                frame = self.check(sf, bw, cr)
                self.assertTrue(frame.crc_ok)
                self.assertEqual(frame.cr, cr)
                self.assertAlmostEqual(frame.snr_db, 10, delta=2)

    def test_off_frequency(self):
        for offset in (-28000, -16000, 5000, 28000):
            with self.subTest(offset=offset):
                self.assertAlmostEqual(self.check(8, 62500, offset=offset).offset_hz, offset, delta=60)

    def test_clock_error_with_long_symbols(self):
        for sf, bw, offset in ((11, 250000, -16000), (11, 250000, 16000), (12, 125000, -16000)):
            with self.subTest(sf=sf, offset=offset):
                self.assertTrue(self.check(sf, bw, offset=offset, preamble=16).crc_ok)

    def test_weak(self):
        self.assertTrue(self.check(8, 62500, snr=-5, preamble=16).crc_ok)

    def test_sync_word_and_small_pieces(self):
        self.assertEqual(self.check(8, 62500, sync_word=0x2B, pieces=50).sync_word, 0x2B)

    def test_inverted(self):
        payload = self.rng.bytes(30)
        for sf, offset in ((7, 9000), (9, -20000), (12, 20000)):
            with self.subTest(sf=sf):
                samples = modulate(payload, sf, 125000, OS * 125000, offset_hz=-offset, has_crc=False,
                                   delay=0.05, clock_ppm=offset / FREQ * 1e6).conj()
                samples = noisy(np.concatenate((samples, np.zeros(6 * OS << sf))), 10, self.rng)
                frames = Demodulator(sf, 125000, FREQ, inverted=True).feed(samples)
                self.assertEqual([(f.payload, f.crc_ok) for f in frames], [(payload, None)])
                self.assertAlmostEqual(frames[0].offset_hz, offset, delta=60)
                self.assertEqual(demodulate(samples, sf, 125000), [])

    def test_without_checksum(self):
        self.assertIsNone(self.check(8, 62500, has_crc=False).crc_ok)

    def test_noise(self):
        noise = noisy(np.zeros(OS * 62500 * 5), 0, self.rng)
        self.assertEqual(demodulate(noise, 8, 62500, 20), [])


class ReceiveTest(unittest.TestCase):
    def test_all_protocols_at_once(self):
        rate, center = 2_000_000, 433_525_000
        rng = np.random.default_rng(2)
        targets = [(name, *BANDS[433][name][0]) for name in ("meshcore", "meshtastic", "meshcom")]
        samples = 0.01 * (rng.normal(size=2 * rate) + 1j * rng.normal(size=2 * rate))
        sent = {}
        for i, (name, freq, bw, sf) in enumerate(targets):
            sent[name] = rng.bytes(20)
            part = modulate(sent[name], sf, bw * 1000, rate, offset_hz=freq * 1e6 - center + 3000)
            at = 200_000 + i * 600_000
            samples[at:at + len(part)] += 0.2 * part
        iq = np.stack((samples.real, samples.imag), 1).ravel() * 128 + 127.5
        got = []
        stream = io.BytesIO(iq.round().clip(0, 255).astype(np.uint8).tobytes())
        receive(read_blocks(stream, rate // 10), rate, center, targets,
                lambda target, frame, seconds: got.append((target[0], frame, seconds)))
        self.assertEqual({name: f.payload for name, f, _ in got}, sent)
        self.assertEqual(len(got), 3)
        for i, (_, frame, seconds) in enumerate(got):
            self.assertTrue(frame.crc_ok)
            self.assertAlmostEqual(seconds, 0.1 + 0.3 * i, delta=0.02)

    def test_known_clock_error(self):
        rate, center = 2_000_000, 869_000_000
        rng = np.random.default_rng(3)
        for bw, sf, ppm in ((62.5, 8, 40), (62.5, 8, -40), (250, 11, 40), (250, 11, -40)):
            freq = 869.45
            payload = rng.bytes(60)
            # A fast dongle sees the signal too low and too slow.
            part = modulate(payload, sf, bw * 1000, rate, preamble=16, delay=0.05, clock_ppm=-ppm,
                            offset_hz=freq * 1e6 - center - freq * ppm)
            part = np.concatenate((part, np.zeros(rate // 5)))
            samples = 0.2 * part + 0.02 * (rng.normal(size=len(part)) + 1j * rng.normal(size=len(part)))
            iq = np.stack((samples.real, samples.imag), 1).ravel() * 128 + 127.5
            data = iq.round().clip(0, 255).astype(np.uint8).tobytes()

            def run(known):
                got = []
                receive(read_blocks(io.BytesIO(data), rate // 10), rate, center, [("x", freq, bw, sf)],
                        lambda target, frame, seconds: got.append(frame), known)
                return got
            with self.subTest(bw=bw, ppm=ppm):
                frames = run(ppm)
                self.assertEqual([(f.payload, f.crc_ok) for f in frames], [(payload, True)])
                self.assertAlmostEqual(frames[0].offset_hz, -freq * ppm, delta=200)
                if bw == 62.5:  # too far off to be corrected automatically
                    self.assertFalse([f for f in run(0) if f.crc_ok])

    def test_neighbouring_channel(self):
        rate, center, bw = 1_000_000, 869_657_000, 62_500
        rng = np.random.default_rng(4)
        targets = [("low", 869.49375, 62.5, 8), ("high", 869.55625, 62.5, 8)]
        samples = 0.01 * (rng.normal(size=rate) + 1j * rng.normal(size=rate))
        sent = {}
        for (name, freq, _, sf), at, level in zip(targets, (30_000, 40_000), (0.09, 0.28)):
            sent[name] = rng.bytes(60)
            part = modulate(sent[name], sf, bw, rate, preamble=16, offset_hz=freq * 1e6 - center)
            samples[at:at + len(part)] += level * part  # the higher one is 10 dB stronger

        def run(ppm):
            got = []
            blocks = samples.reshape(10, -1)
            receive(blocks, rate, center, targets, lambda target, frame, seconds: got.append(
                (target[0], frame.payload)) if frame.crc_ok else None, ppm)
            return got
        self.assertIn(("low", sent["low"]), run(0))
        self.assertIn(("high", sent["high"]), run(0))
        self.assertIn(("high", sent["high"]), run(None))

    def test_signal_to_noise_ratio(self):
        rate, center, freq = 1_000_000, 869_657_000, 869.49375
        rng = np.random.default_rng(5)
        part = modulate(bytes(60), 8, 62500, rate, preamble=16, offset_hz=freq * 1e6 - center)
        part = np.concatenate((part, np.zeros(-len(part) % (rate // 10) + rate // 10)))
        level = 10 ** (-10 / 20) * (rate / 62500 / 2) ** 0.5  # 10 dB within the bandwidth
        samples = part + level * (rng.normal(size=len(part)) + 1j * rng.normal(size=len(part)))
        for ppm in (None, 0):
            with self.subTest(ppm=ppm):
                got = []
                receive(samples.reshape(-1, rate // 10), rate, center, [("x", freq, 62.5, 8)],
                        lambda target, frame, seconds: got.append(frame.snr_db), ppm)
                self.assertEqual(len(got), 1)
                self.assertAlmostEqual(got[0], 10, delta=1.5)

    def test_parse_ppm(self):
        self.assertEqual(parse_ppm("-1.5"), -1.5)
        for bad in ("fast", "nan", "869"):
            with self.subTest(bad=bad), self.assertRaises(argparse.ArgumentTypeError):
                parse_ppm(bad)

    def test_stop_while_samples_are_waiting(self):
        process = subprocess.Popen(
            [sys.executable, "-c", "import signal, sys\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
             "while True: sys.stdout.write('x' * 65536)"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        process.stdout.read(1)
        stop(process)
        self.assertIsNotNone(process.returncode)

    def test_pick_center(self):
        channels = [(433_875_000, 62_500), (433_875_000, 250_000), (433_175_000, 250_000)]
        center = pick_center(channels, 2_000_000)
        self.assertTrue(all(abs(f - center) > bw for f, bw in channels))
        with self.assertRaises(ValueError):
            pick_center([(433_000_000, 250_000), (868_000_000, 250_000)], 2_000_000)

    def test_everything_fits_one_dongle(self):
        for band in BANDS:
            for names in (ALL, ("lorawan-down",)):
                for ppm in (0, 50, -50):
                    with self.subTest(band=band, names=names, ppm=ppm):
                        targets = [t for name in names for t in parse_target(name, band)]
                        channels = find_channels(targets, ppm)
                        center = pick_center(channels, 2_000_000)
                        self.assertTrue(all(abs(f - center) > 0.6 * bw for f, bw in channels))
                        Channelizer(2_000_000, center, channels)

    def test_band_option(self):
        for options, freq in (([], 869.618), (["--band", "868"], 869.618), (["--band", "433"], 433.875)):
            with self.subTest(options=options):
                err = io.StringIO()
                with (mock.patch("sys.argv", ["receive.py", "--file", os.devnull, "--center", str(freq - 0.3),
                                              *options, "meshcore"]), contextlib.redirect_stderr(err)):
                    self.assertEqual(main(), 0)
                self.assertIn(f"listening for meshcore: {freq} MHz", err.getvalue())

    def test_parse_target(self):
        self.assertEqual(parse_target("meshcom", 433), [("meshcom", 433.175, 250, 11)])
        self.assertEqual(parse_target("meshcore=869.5/125/10"), [("meshcore", 869.5, 125.0, 10)])
        self.assertEqual(parse_target("lorawan=433.175/125/7-9"),
                         [("lorawan", 433.175, 125.0, sf) for sf in (7, 8, 9)])
        self.assertEqual(parse_target("meshcom"), [("meshcom", 869.525, 250, 11)])
        self.assertEqual({t[1:3] for t in parse_target("meshtastic")}, {(869.525, 250)})
        for band in BANDS:
            self.assertEqual(sorted(t[3] for t in parse_target("meshtastic", band)), [7, 8, 9, 10, 11])
        self.assertEqual(len(parse_target("lorawan")), 18)
        self.assertEqual(len(parse_target("lorawan-down")), 20)
        for bad in ("lora", "meshcore=869.5", "meshcore=869.5/100/10", "meshcore=869.5/125/13",
                    "lorawan=868.1/125/9-7", "lorawan=868.1/125/7-13"):
            with self.subTest(bad=bad), self.assertRaises(argparse.ArgumentTypeError):
                parse_target(bad)


if __name__ == "__main__":
    unittest.main()
