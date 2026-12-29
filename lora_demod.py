# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 loramesh-sniffer contributors
# Portions Copyright (c) 2026 CEMAXECUTER LLC (meshtastic-sniffer)
# Portions Copyright 2022 Tapparel Joachim @EPFL,TCL (gr-lora_sdr)
"""LoRa demodulator: radio samples in, raw packets out.

Everything from symbols to bytes is ported from lora.c in meshtastic-sniffer,
which in turn is based on gr-lora_sdr. The search for the start of a packet is
new: it checks the whole pattern of preamble, sync word and down-chirps.
"""
from dataclasses import dataclass

import numpy as np

OS = 2              # samples per chip expected by Demodulator
MIN_PREAMBLE = 5    # equal symbols in a row that count as a preamble
MAX_PREAMBLE = 80   # longer than this is interference
AFTER_PREAMBLE = 7  # symbols needed after the preamble to find the packet start


@dataclass
class Frame:
    payload: bytes
    crc_ok: bool | None   # None: sent without a checksum
    start: int            # sample number of the start of the preamble (roughly)
    cr: int               # 5..8, for coding rate 4/5..4/8
    sync_word: int
    snr_db: float
    offset_hz: float      # how far off frequency the signal was


def whitening():
    out, w = bytearray(), 0xFF
    for _ in range(255):
        out.append(w)
        w = (w << 1 & 0xFF) | ((w >> 7 ^ w >> 5 ^ w >> 4 ^ w >> 3) & 1)
    return bytes(out)


WHITENING = whitening()


def crc16(data):
    """CRC-16/CCITT over all but the last two bytes, which are XORed in instead."""
    crc = 0
    for byte in data[:-2]:
        crc ^= byte << 8
        for _ in range(8):
            crc = (crc << 1 ^ (0x1021 if crc & 0x8000 else 0)) & 0xFFFF
    return crc ^ int.from_bytes(data[-2:], "big")


def codeword(nibble, cr):
    """The cr bits sent for a nibble, first bit first."""
    a, b, c, d = (nibble >> i & 1 for i in range(4))
    if cr == 5:
        return [a, b, c, d, a ^ b ^ c ^ d]
    return [a, b, c, d, a ^ b ^ c, b ^ c ^ d, a ^ b ^ d, a ^ c ^ d][:cr]


CODEWORDS = {cr: np.array([codeword(n, cr) for n in range(16)]) * 2.0 - 1 for cr in range(5, 9)}


def header_checksum(n0, n1, n2):
    a, b, c = ([n >> i & 1 for i in range(4)] for n in (n0, n1, n2))
    return ((a[3] ^ a[2] ^ a[1] ^ a[0]) << 4
            | (a[3] ^ b[3] ^ b[2] ^ b[1] ^ c[0]) << 3
            | (a[2] ^ b[3] ^ b[0] ^ c[3] ^ c[1]) << 2
            | (a[1] ^ b[2] ^ b[0] ^ c[2] ^ c[1] ^ c[0]) << 1
            | (a[0] ^ b[1] ^ c[3] ^ c[2] ^ c[1] ^ c[0]))


def low_data_rate(sf, bw):
    """Symbols longer than 16 ms carry two bits less."""
    return (1 << sf) * 1000 / bw > 16


def payload_symbols(length, has_crc, cr, sf, ldro):
    nibbles = 2 * length + 4 * has_crc - (sf - 7)
    return -(-max(nibbles, 0) // (sf - 2 * ldro)) * cr


class Demodulator:
    """Finds packets with one spreading factor and bandwidth (Hz).

    feed() takes complex samples at OS * bw per second, centred on the channel.
    Signals up to almost half the bandwidth off frequency are found. If the samples
    are centred on another frequency, to make up for a known clock error, moved_hz
    says how much higher it is than freq_hz. inverted finds signals sent upside down in
    frequency (inverted I/Q), and no others.
    """

    def __init__(self, sf, bw, freq_hz, moved_hz=0.0, inverted=False):
        self.sf, self.bw, self.freq, self.moved = sf, bw, freq_hz, moved_hz
        self.inverted = inverted
        self.n = 1 << sf
        self.sps = self.n * OS
        self.ldro = low_data_rate(sf, bw)
        self.t = np.arange(self.sps) / self.sps
        self.up = np.exp(2j * np.pi * self.n * (self.t ** 2 / 2 - self.t / 2)).astype(np.complex64)
        self.down = self.up.conj()
        self.buf = np.zeros(0, np.complex64)
        self.base = 0  # sample number of buf[0]
        self.wait = 0  # don't search again before this sample number has arrived
        self.bits = {}
        for reduced in (False, True):
            value = (np.arange(self.n) - 1) % self.n
            if reduced:
                value >>= 2
            value ^= value >> 1
            width = sf - 2 * reduced
            self.bits[reduced] = [(value >> i & 1).astype(bool) for i in reversed(range(width))]

    def spectrum(self, windows, reference, shift=0.0):
        """Power per symbol value, after removing the chirp and a shift in bins."""
        if shift:
            reference = reference * np.exp(-2j * np.pi * shift * self.t)
        p = np.abs(np.fft.fft(windows * reference, axis=-1)) ** 2
        # The chirp wraps around once, so each value gives two tones, n bins apart.
        return p[..., :self.n] + p[..., -self.n:]

    def window(self, start):
        start = int(start)
        if start < 0 or start + self.sps > len(self.buf):
            return None
        return self.buf[start:start + self.sps]

    def feed(self, samples):
        if self.inverted:
            samples = samples.conj()
        self.buf = np.concatenate((self.buf, samples.astype(np.complex64)))
        frames = []
        while self.base + len(self.buf) >= self.wait:
            frame, used = self.search()
            self.buf = self.buf[used:]
            self.base += used
            if frame:
                frames.append(frame)
            elif not used:
                break
        return frames

    def search(self):
        """Look for one packet. Returns (frame or None, samples no longer needed)."""
        count = len(self.buf) // self.sps
        if count < MIN_PREAMBLE:
            return None, 0
        grid = self.buf[:count * self.sps].reshape(count, self.sps)
        bins = self.spectrum(grid, self.down).argmax(1)
        first = 0
        for i in range(1, count + 1):
            if i < count and abs((bins[i] - bins[i - 1] + self.n // 2) % self.n - self.n // 2) <= 1:
                continue
            if i - first < MIN_PREAMBLE:
                if i < count:
                    first = i
                continue
            if i - first > MAX_PREAMBLE:
                return None, i * self.sps
            if count < i + AFTER_PREAMBLE:  # wait for the rest
                return None, first * self.sps
            start = self.locate(grid, first, i, int(np.median(bins[first:i])))
            if start is None:
                return None, i * self.sps
            frame, end = self.demodulate(*start, first)
            if end is None:
                return None, first * self.sps
            return frame, max(end, i * self.sps)
        return None, first * self.sps

    def locate(self, grid, first, last, up_bin):
        """Find the first down-chirp after the preamble: (sample, offset of
        up-chirps in bins, frequency offset in bins, signal-to-noise ratio in dB)."""
        n, sps = self.n, self.sps
        # An up-chirp shows time + frequency error, a down-chirp frequency - time.
        after = np.arange(last - 1, last + AFTER_PREAMBLE - 1)
        spectra = self.spectrum(grid[after], self.up)
        best = int(spectra.max(1).argmax())
        down_bin = int(spectra[best].argmax())
        freq = ((up_bin + down_bin + n // 2) % n - n // 2) / 2
        # The sum only gives the frequency modulo n / 2, so try both possibilities.
        options = []
        for f in (freq, freq - n / 2 if freq > 0 else freq + n / 2):
            guess = after[best] * sps - round((up_bin - f) % n * OS)
            options += [(guess + i * sps, f) for i in range(-2, 2)]

        def purity(start, reference):
            w = self.window(start)
            if w is None:
                return 0.0
            p = self.spectrum(w, reference)
            return p.max() / (p.sum() or 1)

        def score(option):
            sfd = option[0]
            return sum(purity(sfd + i * sps, a) - purity(sfd + i * sps, b)
                       for i, a, b in ((-2, self.down, self.up), (-1, self.down, self.up),
                                       (0, self.up, self.down), (1, self.up, self.down)))
        option = max(options, key=score)
        if score(option) <= 0:
            return None
        sfd, freq = option

        # Now that the symbols are lined up, measure again in fractions of a bin.
        ups = self.dechirped(sfd, range(-3, -3 - min(last - first, 8), -1), self.down, freq)
        downs = self.dechirped(sfd, range(2), self.up, freq)
        if not len(ups) or not len(downs):
            return None
        up, down = self.fine_peak(ups, freq), self.fine_peak(downs, freq)
        move = round((up - down) / 2 * OS)
        # The preamble is a plain tone now, so whatever else is there is noise.
        power = np.sort(self.spectrum(ups, 1, up).mean(0))
        noise = power[:self.n * 3 // 4].mean()
        ratio = max(power[-1] - noise, 1e-12) / max(noise, 1e-12) * 2 / n
        return sfd - move, up - move / OS, (up + down) / 2, 10 * float(np.log10(ratio))

    def symbol_length(self, freq):
        """Samples per symbol. The clocks that shift the frequency also stretch the time."""
        return self.sps * (1 - self.offset_hz(freq) / self.freq)

    def offset_hz(self, freq):
        """The whole frequency error, for an offset in bins."""
        return (-freq if self.inverted else freq) * self.bw / self.n + self.moved

    def dechirped(self, sfd, numbers, reference, freq):
        """Symbols counted from sfd, chirp removed, corrected for drifting symbol starts."""
        out = []
        for i in numbers:
            exact = sfd + i * self.symbol_length(freq)
            w = self.window(round(exact))
            if w is not None:
                late = (round(exact) - exact) / OS * (1 if reference is self.down else -1)
                out.append(w * reference * np.exp(-2j * np.pi * late * self.t))
        return np.array(out)

    def fine_peak(self, tones, near):
        shifts = near + np.arange(-3, 3.01, 1 / 16)
        power = (np.abs(tones @ np.exp(-2j * np.pi * np.outer(self.t, shifts))) ** 2).sum(0)
        return float(shifts[power.argmax()])

    def demodulate(self, sfd, shift, freq, snr, first):
        """Returns (frame or None, end sample), or (None, None) to wait for more samples."""
        sps = self.sps
        needed = int(sfd + 10.25 * sps + 1) + sps
        if needed > len(self.buf):
            self.wait = self.base + needed
            return None, None
        step = self.symbol_length(freq)
        begin = sfd + 2.25 * sps

        def symbols(start, count, reduced):
            nonlocal shift
            llrs = []
            for k in range(start, start + count):
                exact = begin + k * step
                w = self.window(round(exact))
                at = shift + (round(exact) - exact) / OS
                p = self.spectrum(w, self.down, at)
                peak = int(p.argmax())
                # Follow slow drift by comparing the power half a bin to each side.
                tones = peak + np.array([[0.5], [-0.5]]) + np.array([[[0]], [[-self.n]]])
                x = w * self.down * np.exp(-2j * np.pi * at * self.t)
                hi, lo = (np.abs((x * np.exp(-2j * np.pi * tones * self.t)).sum(-1)) ** 2).sum(0)
                shift += 0.1 * (hi - lo) / (4 * (hi + lo) or 1)
                llrs.append([p[ones].max() - p[~ones].max() for ones in self.bits[reduced]])
            return np.array(llrs)

        nibbles = self.nibbles(symbols(0, 8, True), 8)
        n0, n1, n2, n3, n4 = nibbles[:5]
        length, cr = n0 << 4 | n1, (n2 >> 1) + 4
        if (header_checksum(n0, n1, n2) != ((n3 & 1) << 4 | n4) or not length or not 5 <= cr <= 8):
            return None, int(sfd)
        has_crc = bool(n2 & 1)
        count = payload_symbols(length, has_crc, cr, self.sf, self.ldro)
        end = int(begin + (8 + count) * step)
        if end + 2 > len(self.buf):
            self.wait = self.base + end + 2
            return None, None
        nibbles = nibbles[5:]
        llrs = symbols(8, count, self.ldro)
        for i in range(0, count, cr):
            nibbles += self.nibbles(llrs[i:i + cr], cr)
        data = bytes(lo | hi << 4 for lo, hi in zip(nibbles[::2], nibbles[1::2]))
        payload = bytes(a ^ b for a, b in zip(data[:length], WHITENING))
        crc_ok = None
        if has_crc:
            crc_ok = length >= 2 and crc16(payload) == int.from_bytes(data[length:length + 2], "little")
        return Frame(payload, crc_ok, self.base + first * sps, cr, self.sync_word(sfd, freq),
                     round(snr, 1), self.offset_hz(freq)), end

    def sync_word(self, sfd, freq):
        high, low = (round(int(self.spectrum(self.window(sfd - i * self.sps), self.down, freq)
                               .argmax()) / 8) & 15 for i in (2, 1))
        return high << 4 | low

    @staticmethod
    def nibbles(llrs, cr):
        """Undo the diagonal interleaving of cr symbols, then pick the likeliest nibbles."""
        rows = llrs.shape[1]
        i, j = np.indices(llrs.shape)
        words = np.zeros((rows, cr))
        words[(i - j - 1) % rows, i] = llrs
        return [int(n) for n in (words @ CODEWORDS[cr].T).argmax(1)]
