# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 loramesh-sniffer contributors
"""The SoapySDR source, against a made-up radio: no SoapySDR needed."""
import contextlib
import io
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

import numpy as np

from soapy_radio import SoapyRadio


def limits(low, high):
    return SimpleNamespace(minimum=lambda: low, maximum=lambda: high)


class FakeDevice:
    rates = (2_000_000, 6_000_000)
    automatic = True
    reads = ()  # a number of samples, or a negative error code

    def __init__(self, args):
        if args != "driver=fake":
            raise RuntimeError("no match")
        self.calls, self.sent, self.left = [], 0, list(self.reads)

    def __getattr__(self, name):  # remember every other call
        return lambda *args: self.calls.append((name, *args[2:]))

    def setSampleRate(self, rx, channel, rate):
        self.rate = rate if rate in self.rates else self.rates[0]

    def getSampleRate(self, rx, channel):
        return self.rate

    def getSampleRateRange(self, rx, channel):
        return [limits(r, r) for r in self.rates]

    def getGainRange(self, rx, channel):
        return limits(0, 45)

    def hasGainMode(self, rx, channel):
        return self.automatic

    def setupStream(self, rx, kind):
        return "stream"

    def readStream(self, stream, buffers, count, timeoutUs):
        step = self.left.pop(0) if self.left else -1
        if step > 0:
            step = min(step, count)
            buffers[0][:step] = np.arange(self.sent, self.sent + step)
            self.sent += step
        return SimpleNamespace(ret=step)


class SoapyRadioTest(unittest.TestCase):
    def open(self, args="driver=fake", rate=2_000_000, gain=49, **options):
        device = type("Device", (FakeDevice,), options)
        fake = SimpleNamespace(Device=device, SOAPY_SDR_RX=1, SOAPY_SDR_CF32="CF32",
                               SOAPY_SDR_TIMEOUT=-1, SOAPY_SDR_OVERFLOW=-4, errToStr=str)
        with mock.patch.dict(sys.modules, SoapySDR=fake):
            return SoapyRadio(args, rate, 433_500_000, gain)

    def read(self, *reads):
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            blocks = list(self.open(reads=reads).blocks(10))
        return [b.real.astype(int).tolist() for b in blocks], errors.getvalue()

    def test_settings(self):
        calls = self.open().device.calls
        self.assertIn(("setFrequency", 433_500_000.0), calls)
        self.assertIn(("setGainMode", False), calls)
        self.assertIn(("setGain", 45.0), calls)  # no more than the radio can do
        self.assertIn(("setGainMode", True), self.open(gain=0).device.calls)

    def test_unusable(self):
        for text, options in (("no match", {"args": "driver=other"}),
                              ("2000000, 6000000", {"rate": 2_500_000}),
                              ("no automatic gain", {"gain": 0, "automatic": False})):
            with self.subTest(text), self.assertRaisesRegex(ValueError, text):
                self.open(**options)

    def test_not_installed(self):
        with mock.patch.dict(sys.modules, SoapySDR=None):
            with self.assertRaisesRegex(ValueError, "python3-soapysdr"):
                SoapyRadio("driver=fake", 2_000_000, 433_500_000, 49)

    def test_blocks_from_small_pieces(self):
        blocks, errors = self.read(4, -1, -1, 9, 9, 9)
        self.assertEqual(blocks, [list(range(10)), list(range(10, 20))])
        self.assertEqual(errors, "SoapySDR: -1\n")

    def test_lost_samples(self):
        blocks, errors = self.read(4, -4, 6)
        self.assertEqual(blocks, [list(range(10))])
        self.assertIn("samples lost", errors)

    def test_radio_gone(self):
        self.assertEqual(self.read(10, -2, 10)[0], [list(range(10))])

    def test_close(self):
        radio = self.open()
        radio.close()
        radio.close()
        self.assertEqual([c[0] for c in radio.device.calls][-2:], ["deactivateStream", "closeStream"])


if __name__ == "__main__":
    unittest.main()
