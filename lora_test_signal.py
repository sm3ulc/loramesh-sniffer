# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 loramesh-sniffer contributors
"""Computes the samples a LoRa radio would send. Used by the tests, never transmitted."""
import numpy as np

from lora_demod import (WHITENING, codeword, crc16, header_checksum, low_data_rate,
                        payload_symbols)


def block(nibbles, cr, sf, reduced):
    """Symbol values for sf (or sf - 2) nibbles."""
    rows = sf - 2 * reduced
    words = [codeword(n, cr) for n in nibbles]
    out = []
    for i in range(cr):
        value = 0
        for j in range(rows):
            value = value << 1 | words[(i - j - 1) % rows][i]
        shift = value >> 1
        while shift:
            value ^= shift
            shift >>= 1
        out.append(((value << 2 * reduced) + 1) % (1 << sf))
    return out


def symbols(payload, sf, bw, cr=5, has_crc=True):
    data = bytes(a ^ b for a, b in zip(payload, WHITENING))
    if has_crc:
        data += crc16(payload).to_bytes(2, "little")
    head = [len(payload) >> 4, len(payload) & 15, (cr - 4) << 1 | has_crc]
    check = header_checksum(*head)
    ldro = low_data_rate(sf, bw)
    count = 8 + payload_symbols(len(payload), has_crc, cr, sf, ldro)
    nibbles = head + [check >> 4, check & 15] + [n for b in data for n in (b & 15, b >> 4)]
    nibbles += [0] * (2 * sf)
    out = block(nibbles[:sf - 2], 8, sf, True)
    pos, rows = sf - 2, sf - 2 * ldro
    while len(out) < count:
        out += block(nibbles[pos:pos + rows], cr, sf, ldro)
        pos += rows
    return out


def modulate(payload, sf, bw, rate, cr=5, sync_word=0x12, preamble=8, offset_hz=0.0,
             clock_ppm=0.0, delay=0.0, has_crc=True):
    """Samples at the given rate, starting `delay` seconds before the packet."""
    n = 1 << sf
    values = ([0] * preamble + [(sync_word >> 4) * 8, (sync_word & 15) * 8, "down", "down", "quarter"]
              + symbols(payload, sf, bw, cr, has_crc))
    total = len(values) - 0.75
    chips = (np.arange(int((total * n / bw + 2 * delay) * rate)) / rate * (1 + clock_ppm * 1e-6)
             - delay) * bw
    out = np.zeros(len(chips), np.complex128)
    at = 0.0
    for v in values:
        length = n / 4 if v == "quarter" else n
        a, b = np.searchsorted(chips, (at, at + length))
        t = chips[a:b] - at
        if isinstance(v, str):
            cycles = -(t * t / (2 * n) - t / 2)
        else:
            # the frequency jumps back by the bandwidth when it reaches the top
            wrapped = np.maximum(t - (n - v), 0)
            cycles = t * t / (2 * n) + (v / n - 0.5) * t - wrapped
        out[a:b] = np.exp(2j * np.pi * cycles)
        at += length
    return out * np.exp(2j * np.pi * offset_hz * np.arange(len(out)) / rate)
