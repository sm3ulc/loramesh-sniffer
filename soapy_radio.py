# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 loramesh-sniffer contributors
"""Samples from any radio that SoapySDR supports. Only needed for receive.py --soapy."""
import sys

import numpy as np

TIMEOUT_US = 1_000_000
MAX_TIMEOUTS = 3  # in a row, before the radio is considered gone


class SoapyRadio:
    def __init__(self, args, rate, center_hz, gain):
        """Raises ValueError if the radio can't be used like this."""
        try:
            import SoapySDR
        except ImportError:
            raise ValueError("SoapySDR for Python not found; install the python3-soapysdr package "
                             "(it belongs to the system's own Python)") from None
        self.sdr, self.rx = SoapySDR, SoapySDR.SOAPY_SDR_RX
        self.stream = None
        try:
            self.device = SoapySDR.Device(args)
            self.setup(rate, center_hz, gain)
        except RuntimeError as e:
            raise ValueError(f"SoapySDR: {e}") from None

    def setup(self, rate, center_hz, gain):
        device, rx = self.device, self.rx
        device.setSampleRate(rx, 0, float(rate))
        actual = device.getSampleRate(rx, 0)
        if abs(actual - rate) > rate * 1e-5:
            known = ", ".join(f"{r.minimum():.0f}" if r.minimum() == r.maximum()
                              else f"{r.minimum():.0f}-{r.maximum():.0f}"
                              for r in device.getSampleRateRange(rx, 0))
            raise ValueError(f"the radio can't do {rate} samples per second; choose --rate from: {known}")
        device.setFrequency(rx, 0, float(center_hz))
        automatic = device.hasGainMode(rx, 0)
        if gain:
            if automatic:
                device.setGainMode(rx, 0, False)
            limits = device.getGainRange(rx, 0)
            device.setGain(rx, 0, float(min(max(gain, limits.minimum()), limits.maximum())))
        elif automatic:
            device.setGainMode(rx, 0, True)
        else:
            raise ValueError("this radio has no automatic gain; choose one with -g")
        self.stream = device.setupStream(rx, self.sdr.SOAPY_SDR_CF32)
        device.activateStream(self.stream)

    def blocks(self, size):
        """Yield arrays of `size` complex samples until the radio stops."""
        while True:
            block = np.empty(size, np.complex64)
            filled = timeouts = 0
            while filled < size:
                part = block[filled:]
                count = self.device.readStream(self.stream, [part], len(part), timeoutUs=TIMEOUT_US).ret
                if count > 0:
                    filled += count
                    timeouts = 0
                elif count == self.sdr.SOAPY_SDR_OVERFLOW:
                    print("samples lost: the computer is too slow", file=sys.stderr)
                elif count in (0, self.sdr.SOAPY_SDR_TIMEOUT) and timeouts < MAX_TIMEOUTS - 1:
                    timeouts += 1
                else:
                    print(f"SoapySDR: {self.sdr.errToStr(count) if count else 'no samples'}", file=sys.stderr)
                    return
            yield block

    def close(self):
        if self.stream is not None:
            self.device.deactivateStream(self.stream)
            self.device.closeStream(self.stream)
            self.stream = None
