#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 loramesh-sniffer contributors
"""Receive MeshCore, Meshtastic, MeshCom and LoRaWAN packets with an RTL-SDR dongle or another radio.

    receive.py                        listen to everything on 868 MHz, like --band 868
    receive.py --band 433              the same on 433 MHz
    receive.py meshcore --json        one protocol, one JSON object per line
    receive.py meshcore=868.0/62.5/8  other radio settings: MHz/kHz/spreading factor
    receive.py lorawan                only LoRaWAN devices, on their three common channels
    receive.py lorawan-down           what LoRaWAN gateways send to them
    receive.py --soapy driver=airspy --rate 3000000   another radio, through SoapySDR
    receive.py --file x.cu8 --center 433.6     read a recording instead
"""
import argparse
import json
import sqlite3
import subprocess
import sys
import time
from datetime import datetime, timezone

import numpy as np

import keystore
import lorawan_decode
import meshcom_decode
import meshcore_decode
import meshtastic_decode
from lora_common import envelope
from lora_demod import OS, Demodulator
from packet_db import PacketDb
from soapy_radio import SoapyRadio



def lorawan(*channels, extra=()):
    """The channels every LoRaWAN device in the band knows, with all spreading factors."""
    return [(freq, 125, sf) for freq in channels for sf in range(7, 13)] + list(extra)


# MHz, kHz, spreading factor. Meshtastic: LongFast, MediumSlow, MediumFast, ShortSlow and
# ShortFast, on the channels the firmware picks for them in the regions EU_868 and EU_433.
# LoRaWAN gateways (lorawan-down) also answer on a channel of their own, with SF12 or, in some networks, SF9.
BANDS = {
    868: {
        "meshcore": [(869.618, 62.5, 8)],
        "meshtastic": [(869.525, 250, sf) for sf in (11, 10, 9, 8, 7)],
        "meshcom": [(869.525, 250, 11)],
        "lorawan": lorawan(868.1, 868.3, 868.5),
        "lorawan-down": lorawan(868.1, 868.3, 868.5, extra=[(869.525, 125, 9), (869.525, 125, 12)]),
    },
    433: {
        "meshcore": [(433.875, 62.5, 8)],  # there is no standard setting for this band
        "meshtastic": [(433.875, 250, 11), (433.875, 250, 10), (433.125, 250, 9),
                       (433.625, 250, 8), (433.875, 250, 7)],
        "meshcom": [(433.175, 250, 11)],
        "lorawan": lorawan(433.175, 433.375, 433.575),
        "lorawan-down": lorawan(433.175, 433.375, 433.575, extra=[(434.665, 125, 12)]),
    },
}
# Not lorawan-down: together with the others it is too much work for a slower computer.
ALL = ("meshcore", "meshtastic", "meshcom", "lorawan")
BLOCKS_PER_SECOND = 10
# How much to keep on each side of a channel's centre, in bandwidths: all of it up to the
# first number, nothing above the second. Wide enough for a dongle that is far off frequency,
# or, if its clock error is known, narrow enough to keep neighbouring channels out.
WIDE, NARROW = (0.85, 1.0), (0.55, 0.65)


class Channelizer:
    """Cuts narrow channels out of a wide recording, by filtering in the frequency domain."""

    def __init__(self, rate, center_hz, channels, passband=WIDE):
        self.hop = rate // BLOCKS_PER_SECOND
        self.overlap = self.hop // 4
        self.size = self.hop + self.overlap
        self.tail = np.zeros(self.overlap, np.complex64)
        self.blocks = 0
        self.plans = []
        for freq_hz, bw in channels:
            out_rate = bw * OS
            if rate % out_rate or self.size * out_rate % rate or self.overlap * out_rate % rate:
                raise ValueError(f"sample rate {rate} does not fit a bandwidth of {bw / 1000:g} kHz")
            shift = round((freq_hz - center_hz) * self.size / rate)
            if abs(freq_hz - center_hz) + bw > rate / 2:
                raise ValueError(f"{freq_hz / 1e6:g} MHz is too far from {center_hz / 1e6:g} MHz")
            count = self.size * out_rate // rate
            bins = np.fft.fftfreq(count, 1 / count).astype(int)
            flat, end = passband
            edge = np.clip((np.abs(bins) * rate / self.size / bw - flat) / (end - flat), 0, 1)
            taper = (np.cos(np.pi * edge) + 1) / 2 * count / self.size
            self.plans.append((shift, (bins + shift) % self.size, taper,
                               self.overlap * out_rate // rate))

    def process(self, samples):
        """Takes exactly `hop` samples, returns one array per channel."""
        block = np.concatenate((self.tail, samples))
        self.tail = block[-self.overlap:]
        spectrum = np.fft.fft(block)
        out = []
        for shift, bins, taper, skip in self.plans:
            turns = shift * self.hop * self.blocks % self.size / self.size
            out.append(np.fft.ifft(spectrum[bins] * taper)[skip:] * np.exp(-2j * np.pi * turns))
        self.blocks += 1
        return out


def find_channels(targets, ppm):
    """(Hz, Hz) of each channel as the dongle sees it: a fast clock makes it look lower."""
    return [(round(freq * (1e6 - ppm)), round(bw * 1000)) for _, freq, bw, _ in targets]


def pick_center(channels, rate):
    """A tuning frequency covering all channels, none of them on the dongle's centre spike."""
    for distance in (1, 0.6):  # in bandwidths; just outside a channel if there is no more room
        low = min(f - bw * distance for f, bw in channels)
        high = max(f + bw * distance for f, bw in channels)
        middle = round((low + high) / 2, -3)
        for step in range(0, int(rate / 2), 5000):
            for center in (middle + step, middle - step):
                if (all(abs(f - center) > bw * distance for f, bw in channels)
                        and max(high - center, center - low) < rate * 0.45):
                    return int(center)
    raise ValueError("the channels are too far apart for one dongle")


def parse_target(text, band=868):
    """A list of (name, MHz, kHz, spreading factor): one for each spreading factor."""
    name, _, radio = text.partition("=")
    presets = BANDS[band]
    if name not in presets:
        raise argparse.ArgumentTypeError(f"unknown protocol {name!r}; choose from {', '.join(presets)}")
    if not radio:
        return [(name, *r) for r in presets[name]]
    try:
        freq, bw, sf = radio.split("/")
        low, _, high = sf.partition("-")
        freq, bw, low, high = float(freq), float(bw), int(low), int(high or low)
    except ValueError:
        raise argparse.ArgumentTypeError("radio settings must look like 433.875/62.5/8 or 868.1/125/7-12")
    if bw not in (62.5, 125, 250, 500) or not 7 <= low <= high <= 12 or not 24 < freq < 1766:
        raise argparse.ArgumentTypeError("supported: 62.5, 125, 250 or 500 kHz, and SF 7 to 12")
    return [(name, freq, bw, sf) for sf in range(low, high + 1)]


def parse_ppm(text):
    try:
        ppm = float(text)
    except ValueError:
        ppm = None
    if ppm is None or not -200 <= ppm <= 200:
        raise argparse.ArgumentTypeError("the clock error must be a number from -200 to 200")
    return ppm


def is_meshcom(raw):
    """Meshtastic and MeshCom share a channel on 868 MHz. MeshCom has a checksum of its own."""
    try:
        return meshcom_decode.decode(raw).get("fcs_ok") is not False
    except ValueError:
        return False


def load_decoders(keys):
    core = {"Public": meshcore_decode.PUBLIC_KEY,
            **meshcore_decode.channels_from_store(keystore.load("meshcore", keys))}
    tastic = (meshtastic_decode.channels_from_store(keystore.load("meshtastic", keys))
              + meshtastic_decode.default_channels())
    return {
        "meshcore": (lambda raw: meshcore_decode.decode(raw, core), meshcore_decode.format_packet),
        "meshtastic": (lambda raw: meshtastic_decode.decode(raw, tastic),
                       meshtastic_decode.format_packet),
        "meshcom": (meshcom_decode.decode, meshcom_decode.format_packet),
        "lorawan": (lorawan_decode.decode, lorawan_decode.format_packet),
        "lorawan-down": (lorawan_decode.decode_downlink, lorawan_decode.format_packet),
    }


def read_blocks(stream, size):
    """Yield complex samples from unsigned 8-bit I/Q; the end is padded with silence."""
    while data := stream.read(2 * size):
        raw = np.frombuffer(data[:len(data) & ~1], np.uint8).astype(np.float32)
        raw = (raw - 127.5) / 128
        block = raw[::2] + 1j * raw[1::2]
        yield block if len(block) == size else np.pad(block, (0, size - len(block)))


def receive(blocks, rate, center_hz, targets, on_frame, ppm=None):
    """Call on_frame(target, frame, seconds since the first sample) for each packet.

    blocks: arrays of rate // BLOCKS_PER_SECOND complex samples.
    ppm: the clock error of the dongle, or None if it isn't known."""
    channels = find_channels(targets, ppm or 0)
    passband = WIDE if ppm is None else NARROW
    distinct = list(dict.fromkeys(channels))  # one channel can have several spreading factors
    splitter = Channelizer(rate, center_hz, distinct, passband)
    # The filter removes noise too, which would make signals look stronger than they are.
    correction = 10 * float(np.log10(sum(passband) / 2))
    demods = [Demodulator(t[3], bw, t[1] * 1e6, seen - t[1] * 1e6, t[0] == "lorawan-down")
              for t, (seen, bw) in zip(targets, channels)]

    def feed(block):
        parts = dict(zip(distinct, splitter.process(block)))
        for target, demod, channel in zip(targets, demods, channels):
            for frame in demod.feed(parts[channel]):
                frame.snr_db = round(frame.snr_db + correction, 1)
                on_frame(target, frame, frame.start / (demod.bw * OS))
    for block in blocks:
        feed(block)
    feed(np.zeros(splitter.hop, np.complex64))  # flush a packet at the very end


def stop(process):
    """Stop rtl_sdr, which hangs if it is still trying to hand over samples."""
    process.terminate()
    process.stdout.close()
    try:
        process.wait(3)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", nargs="*", metavar="PROTOCOL[=MHZ/KHZ/SF]",
                    help="meshcore, meshtastic, meshcom, lorawan or lorawan-down (default: all but the last)")
    ap.add_argument("--band", type=int, choices=BANDS, default=868,
                    help="frequency band in MHz, for protocols without radio settings (default: 868)")
    ap.add_argument("--json", action="store_true", help="print one JSON object per line")
    ap.add_argument("--db", metavar="FILE", help="also save the packets in this SQLite database")
    keystore.add_option(ap)
    ap.add_argument("-g", "--gain", type=float, default=49, help="gain in dB, 0 = automatic (default: 49, or the most the radio can do)")
    ap.add_argument("-d", "--device", default="0", help="dongle number (default: 0)")
    ap.add_argument("--ppm", type=parse_ppm,
                    help="clock error of the dongle, positive if it runs fast, as in rtl_test -p; "
                         "also keeps neighbouring channels out better")
    ap.add_argument("--rate", type=int, default=2_000_000, help="samples per second (default: 2000000)")
    ap.add_argument("--center", type=float, metavar="MHZ", help="frequency to tune to (default: automatic)")
    source = ap.add_mutually_exclusive_group()
    source.add_argument("--soapy", metavar="ARGS",
                        help="use a radio through SoapySDR, for example driver=rtlsdr (see SoapySDRUtil --find)")
    source.add_argument("--file", help="read a recording made by rtl_sdr; needs --center")
    args = ap.parse_args()
    if args.file and args.center is None:
        ap.error("--file needs --center, the frequency the recording was tuned to")
    try:
        targets = [t for text in args.target or ALL for t in parse_target(text, args.band)]
    except argparse.ArgumentTypeError as e:
        ap.error(str(e))
    shared = {t[1:] for t in targets if t[0] == "meshtastic"} & {t[1:] for t in targets if t[0] == "meshcom"}
    channels = find_channels(targets, args.ppm or 0)
    try:
        decoders = load_decoders(args.keys)
        center = round(args.center * 1e6) if args.center else pick_center(channels, args.rate)
        Channelizer(args.rate, center, channels)  # check the settings before starting
        db = PacketDb(args.db) if args.db else None
    except ValueError as e:
        ap.error(str(e))
    factors = {}
    for name, freq, bw, sf in targets:
        factors.setdefault((name, freq, bw), []).append(f"SF{sf}")
    for (name, freq, bw), sfs in factors.items():
        print(f"listening for {name}: {freq:g} MHz, {bw:g} kHz, {' '.join(sfs)}", file=sys.stderr)

    size = args.rate // BLOCKS_PER_SECOND
    started = None

    def on_frame(target, frame, seconds):
        name, freq, bw, sf = target
        radio = {"freq_mhz": freq, "bw_khz": bw, "sf": sf, "snr_db": frame.snr_db}
        what = f"{name}: {len(frame.payload)} bytes, SNR {frame.snr_db} dB"
        # Packets without a checksum are often just noise. Gateways never send one, so check
        # the network type instead, and below whether the packet makes sense.
        down = name == "lorawan-down"
        # Both protocols get every packet on a shared channel; only one of them handles it.
        if target[1:] in shared and (name == "meshcom") != (bool(frame.crc_ok) and is_meshcom(frame.payload)):
            return
        if not (frame.crc_ok is None and frame.sync_word == 0x34 if down else frame.crc_ok):
            print(f"skipped a damaged packet ({what})", file=sys.stderr)
            return
        when = None
        if started is not None:
            when = datetime.fromtimestamp(started + seconds, timezone.utc).isoformat(
                timespec="milliseconds").replace("+00:00", "Z")
        decode, format_packet = decoders[name]
        protocol = "lorawan" if down else name
        packet = problem = None
        try:
            packet = decode(frame.payload)
            if down:
                packet["uncertain"] = lorawan_decode.uncertain(sf, frame.snr_db)
        except ValueError as e:
            if down:
                print(f"skipped noise or a damaged packet ({what})", file=sys.stderr)
                return
            problem = e
        if db:
            try:
                db.add(protocol, frame.payload, packet, when, radio)
            except sqlite3.Error as e:  # keep listening, for example if the disk is full
                print(f"error: packet not saved in the database: {e}", file=sys.stderr)
        if problem:
            print(f"not a valid packet: {problem} ({what}): {frame.payload.hex()}", file=sys.stderr)
            return
        if args.json:
            print(json.dumps(envelope(protocol, frame.payload, packet, when, radio), ensure_ascii=False), flush=True)
        else:
            print(f"--- {when or f'{seconds:.2f} s'}  {what}\n{format_packet(packet)}\n", flush=True)

    if args.file:
        try:
            with open(args.file, "rb") as f:
                receive(read_blocks(f, size), args.rate, center, targets, on_frame, args.ppm)
        except OSError as e:
            ap.error(str(e))
        return 0
    if args.soapy is not None:
        try:
            radio = SoapyRadio(args.soapy, args.rate, center, args.gain)
        except ValueError as e:
            ap.error(str(e))
        blocks, close = radio.blocks(size), radio.close
    else:
        try:
            # rtl_sdr's own messages go to the terminal, so that problems are visible.
            process = subprocess.Popen(["rtl_sdr", "-d", args.device, "-f", str(center),
                                        "-s", str(args.rate), "-g", str(args.gain), "-"],
                                       stdout=subprocess.PIPE)
        except FileNotFoundError:
            ap.error("rtl_sdr not found; install the rtl-sdr package")
        blocks, close = read_blocks(process.stdout, size), lambda: stop(process)
    try:
        next(blocks, None)  # the radio is still settling
        started = time.time()
        receive(blocks, args.rate, center, targets, on_frame, args.ppm)
    finally:
        close()
    print("error: the radio stopped sending samples", file=sys.stderr)
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
