# loramesh-sniffer

Receive and decode MeshCore, Meshtastic, MeshCom and LoRaWAN packets, in simple Python,
with a cheap RTL-SDR dongle or another radio supported by SoapySDR.

```bash
sudo apt install libffi-dev pkg-config pip
python3 -m pip install -r requirements.txt
```

## Goals

| Protocol | Decode packets | Receive over the air |
| --- | --- | --- |
| MeshCore | done: `meshcore_decode.py` | done: `receive.py`, tested live |
| Meshtastic | done: `meshtastic_decode.py` | done: `receive.py`, tested live |
| MeshCom | done: `meshcom_decode.py` | done: `receive.py`, tested live |
| LoRaWAN | done: `lorawan_decode.py` | done: `receive.py`, tested live |
| Other LoRa types | maybe | maybe |

## Receiving

Needs an RTL-SDR dongle, an antenna for the right band and the `rtl_sdr` program
(package `rtl-sdr` on Debian and Ubuntu).

```bash
python3 receive.py                        # all protocols at once, on 868 MHz
python3 receive.py --band 868              # the same, spelled out
python3 receive.py --band 433              # all protocols on 433 MHz
python3 receive.py meshcore --json        # one protocol, as JSON
python3 receive.py meshcore=869.5/62.5/8  # other radio settings: MHz/kHz/spreading factor
python3 receive.py --file recording.cu8 --center 433.6   # a recording made by rtl_sdr
```

`--band` chooses the frequencies, 868 MHz unless you say otherwise. Check that they match
your own network, above all for MeshCore, which has no standard setting on 433 MHz:

| Protocol | 868 MHz | 433 MHz | Bandwidth | Spreading factor |
| --- | --- | --- | --- | --- |
| MeshCore | 869.618 | 433.875 | 62.5 kHz | 8 |
| Meshtastic: LongFast | 869.525 | 433.875 | 250 kHz | 11 |
| Meshtastic: MediumSlow | 869.525 | 433.875 | 250 kHz | 10 |
| Meshtastic: MediumFast | 869.525 | 433.125 | 250 kHz | 9 |
| Meshtastic: ShortSlow | 869.525 | 433.625 | 250 kHz | 8 |
| Meshtastic: ShortFast | 869.525 | 433.875 | 250 kHz | 7 |
| MeshCom | 869.525 | 433.175 | 250 kHz | 11 |
| LoRaWAN, devices | 868.1, 868.3, 868.5 | 433.175, 433.375, 433.575 | 125 kHz | 7 to 12 |

Other Meshtastic settings, or a frequency slot chosen by hand, have to be given, for example
`meshtastic=869.4625/125/12`. `lorawan-down`, for LoRaWAN gateways, is only used if you ask for it. Meshtastic and MeshCom
share a channel on 868 MHz; packets with a valid MeshCom checksum are shown as MeshCom.

All channels must fit within about 1.8 MHz. `PLL not locked!` from `rtl_sdr` can
usually be ignored. Damaged packets are only mentioned on stderr.

Small clock errors of the dongle are corrected automatically, up to almost half the
bandwidth. On 868 MHz with a narrow channel (62.5 kHz) that may not be enough: errors
above about 35 ppm make most packets look damaged. Give the error with `--ppm`, for
example `--ppm 38`. It is positive if the dongle runs fast, as in `rtl_test -p`, which
can measure it. The same value works on every band.

With `--ppm` the receiver also filters each channel more tightly. Without it, a packet
can be lost if a stronger one is sent at the same time on the channel right next to
it. This works best if the value is about right, but is no guarantee. The price is
that senders more than about a quarter of the bandwidth off frequency may be missed.
If you know that your dongle is accurate, use `--ppm 0`.

### LoRaWAN

LoRaWAN is what many sensors and meters use to reach a gateway. Its devices change
channel and spreading factor, so `lorawan` listens to the three channels that all
European devices in the band know, with SF7 to SF12. Networks often add more channels.
For those, give a range of spreading factors:

```bash
python3 receive.py --ppm 50 lorawan        # what devices send
python3 receive.py --ppm 50 lorawan-down   # what gateways send to them
python3 receive.py lorawan=867.1/125/7-12 lorawan=867.3/125/7-12
```

Gateways send with the signal inverted, so `lorawan-down` hears only them, and `lorawan`
only devices. It also listens to 869.525 MHz (434.665 MHz with `--band 433`), where many
answers are sent. Each setting is 18 to 20 receivers at once, which is a lot of work for an
old computer. Using both together may be too much: then packets get lost, not always with a
warning.

The type of message, device address, network, counter and port are shown. What the device
says is encrypted, and stays that way: the keys belong to its owner. Gateways send no
checksum, so a packet from them that was slightly damaged on the way can't be recognised.
Weak ones are therefore marked `UNCERTAIN`, or `"uncertain": true` in JSON and the database.

### Other radios

`--soapy` uses any radio supported by [SoapySDR](https://github.com/pothosware/SoapySDR),
such as Airspy or HackRF. This is optional: an RTL-SDR dongle works without it. On Debian
and Ubuntu, install `python3-soapysdr`, `soapysdr-tools` and the SoapySDR module for your
radio. The Python package belongs to the system's own Python, so a virtual environment
needs `--system-site-packages`.

```bash
SoapySDRUtil --find                                       # list the radios
python3 receive.py --soapy driver=rtlsdr
python3 receive.py --soapy driver=airspy --rate 3000000   # if it can't do 2000000
```

Rates must be a multiple of 500000. The higher the rate, the faster the computer has to
be; `samples lost` means that it can't keep up, and listening to fewer protocols helps.
So far, only an RTL-SDR dongle has been tested through SoapySDR.

To do, when the hardware is available: check reception, sample rate, gain and lost
samples with

- [ ] HackRF
- [ ] SDRplay, with [libmirisdr-6](https://github.com/BertoldVdb/libmirisdr-6), an open
      driver with its own SoapySDR module (`--soapy driver=mirisdr`)
- [ ] Airspy

### Weak signals

LoRa packets can be read even when they are weaker than the noise. To find the
limit, more and more noise was added to recordings of real packets:

| MeshCore (62.5 kHz, SF8) | Read | Meshtastic (250 kHz, SF11) | Read |
| --- | --- | --- | --- |
| -5 dB SNR | 88 of 88 | -13 dB SNR | 15 of 15 |
| -7 dB | 81 of 88 | -15 dB | 14 of 15 |
| -8 dB | 60 of 88 | -17 dB | 12 of 15 |
| -9 dB | 28 of 88 | -18 dB | 4 of 15 |
| -10 dB | 0 of 88 | -19 dB | 0 of 15 |

Only 2 different MeshCore and 3 different Meshtastic packets were used, so the
numbers are rough, above all for Meshtastic.

Live MeshCore tests agree. With the transmitter at low power or inside metal pots,
and the dongle's gain turned down, every packet was read down to about -5 dB SNR.
At -9 to -10.5 dB none of 8 were: 7 were noticed but damaged. Weak MeshCom signals
have not been tested; they use the same bandwidth and spreading factor as Meshtastic.

For LoRaWAN (125 kHz), noise was added to recordings of 4 device packets for each
spreading factor, 32 tries at each step of 1 dB. The last column is the limit of a common
radio chip (SX1276), according to its data sheet:

| LoRaWAN | All 32 read down to | About half read at | None read at | Radio chip |
| --- | --- | --- | --- | --- |
| SF7 | -3.5 dB SNR | -6.5 dB | -8.5 dB | -7.5 dB |
| SF8 | -7 dB | -9.5 dB | -12 dB | -10 dB |
| SF9 | -9.5 dB | -12.5 dB | -15.5 dB | -12.5 dB |
| SF10 | -13 dB | -15 dB | -17 dB | -15 dB |
| SF11 | -14.5 dB | -18 dB | -20.5 dB | -17.5 dB |
| SF12 | -17 dB | -20.5 dB | -23 dB | -20 dB |

Packets from gateways can be read about equally far down, but near the limit many of them
contain errors, since they have no checksum: at the radio chip's limit, a fifth to a half
were shown with errors. `receive.py` marks those less than 4 dB above it as uncertain.

Live, 12 of 12 LoRaWAN packets (SF7 to SF12, both directions) were read at -2.3 dB SNR,
with the dongle's gain turned down.

## Decoding

The decoders take raw packets as hex, as arguments or one per line on stdin.

```bash
# MeshCore: the public channel is built in
python3 meshcore_decode.py 150011C3C1354D619BAE9590E4D177DB7EEAF982F5BDCF78005D75157D9535FA90178F785D
python3 meshcore_decode.py -c '#test' -k <hexkey> < packets.txt

# Meshtastic: the default key is built in, for every preset name
python3 meshtastic_decode.py ffffffffefbeadde7856341200080000aba22993ee1d
python3 meshtastic_decode.py -k 'MyChannel:<base64 key>' < packets.txt
python3 meshtastic_decode.py -u 'https://meshtastic.org/e/#...' < packets.txt

# MeshCom: not encrypted, so there are no keys
python3 meshcom_decode.py < packets.txt

# LoRaWAN: the contents stay encrypted
python3 lorawan_decode.py 40F17DBE4900020001954378762B11FF0D
```

### Your own channels

Put the keys of your own MeshCore and Meshtastic channels in a key file, so they
don't end up in your shell history. Create an empty one that only you can read
with `python3 keystore.py --init`, then edit `~/.config/loramesh-sniffer/keys.json`:

```json
{
  "meshcore": {
    "hashtags": ["#test"],
    "channels": {"MyGroup": "<hex key>"}
  },
  "meshtastic": {
    "channels": {"MyChannel": "<base64 key>"},
    "urls": ["https://meshtastic.org/e/#..."]
  }
}
```

`receive.py` and both decoders read it automatically; `--keys FILE` uses another file. The keys
are stored as plain text, so never commit or share this file. Keys given with
`-c`, `-k` and `-u` are used as well, but are not saved.

### JSON output

`--json` prints one JSON object per line, with the same outer structure for every
protocol:

```json
{"protocol": "meshtastic", "raw": "ffffffffefbe...", "packet": {"type": "TEXT_MESSAGE_APP", "...": "..."}}
```

`raw` is the original packet in hex, so it can be decoded again later, for
example with a key you didn't have before. The contents of `packet` depend on the
protocol, but `type` and `payload` are always there. `receive.py` adds `received_at`
(UTC, not when reading a file) and `radio` (`freq_mhz`, `bw_khz`, `sf`, `snr_db`).

### Saving packets

`receive.py --db packets.db` also saves every undamaged packet in an SQLite database.
New packets are added if the file exists. To look at them (package `sqlite3`):

```bash
sqlite3 packets.db "SELECT received_at, protocol, type, snr_db FROM packets ORDER BY id DESC LIMIT 20"
sqlite3 packets.db "SELECT packet ->> '$.payload.text' FROM packets WHERE type = 'TEXT_MESSAGE_APP'"
```

The table `packets` has the columns `received_at`, `protocol`, `freq_mhz`, `bw_khz`, `sf`,
`snr_db`, `type`, `raw` (hex) and `packet` (the decoded packet as JSON). Packets that could
not be decoded are saved too, without `type` and `packet`.

The output and the database can contain other people's messages, names and positions. Think twice
before sharing it.

## Tests

Run them with `python3 -m unittest`.

## Limits

- Direct messages encrypted to a node's own key are shown, but not decrypted.
- Meshtastic channel encryption has no checksum. A wrong key is detected only
  because the result makes no sense, so a rare false match is possible.
- Meshtastic: text, position, node info, telemetry, routing, traceroute,
  neighbor info, waypoint and paxcounter are decoded. Other types are shown as hex.
- MeshCom packets with a wrong checksum are shown, but marked. Compressed
  LoRa-APRS positions and neighbor reports are shown as text.
- Live reception has been tested with the three mesh protocols, with two boards close to
  the dongle: all 23 MeshCore packets, 7 Meshtastic and 6 MeshCom messages sent in the
  final tests were received. For weak signals, see above. Long distances and
  interference have not been tested.
- On 868 MHz, the three mesh protocols have been received live, but only at close range from
  433 MHz boards, which send very weakly there: with `--ppm`, all 24 MeshCore packets on
  four neighbouring channels, 7 Meshtastic and 5 MeshCom messages were read.
- LoRaWAN has been received live at close range, with SF7 to SF12, from a board running
  RadioLib: 13 of 13 device packets on 433 MHz, 6 of 6 on 868 MHz, and 24 of 24 packets
  sent as a gateway would on 868 MHz. It has not been tested with commercial devices and
  gateways. The integrity code is shown but not checked, since that takes the device's key.
- `receive.py` gives no signal strength (RSSI), because the dongle isn't calibrated,
  and ignores packets sent without a checksum, except from LoRaWAN gateways.

## Credits

- **[meshtastic-sniffer](https://github.com/alphafox02/meshtastic-sniffer)**,
  Copyright (c) 2026 CEMAXECUTER LLC, GPL-3.0-or-later. `meshtastic_decode.py`
  is a Python port of parts of its packet, channel, share-link and payload
  decoding, and `test_meshtastic_decode.py` reuses its reference packet and
  test ideas. Based on commit `c4e2dd298193bfa58076bdf49f11f8db7b5c5a81`.
  Changes: rewritten in Python around field tables, and field types aligned with
  the official definitions (traceroute node IDs are fixed32, not varint).
  `lora_demod.py` is a Python port of its LoRa demodulator (`lora.c`), with a new
  search for the start of a packet.
- **[gr-lora_sdr](https://github.com/tapparelj/gr-lora_sdr)**, Copyright 2022
  Tapparel Joachim @EPFL, TCL, GPL-3.0-or-later. The demodulator in
  meshtastic-sniffer is based on it, and so is ours.
- **[Meshtastic](https://github.com/meshtastic)**: the protocol, firmware and
  protobuf definitions. Test packets were generated with its Python package.
- **[MeshCore](https://github.com/meshcore-dev/MeshCore)**: `meshcore_decode.py`
  was written from its documentation and source code.
- **[MeshCom firmware](https://github.com/icssw-org/MeshCom-Firmware)**,
  Copyright (c) 2024 icssw.org, MIT License (`LICENSES/MeshCom-MIT.txt`).
  `meshcom_decode.py` is a Python port of its frame, position and
  acknowledgement parsing, and the test packets come from its encoder. Based on
  commit `dbd8d065652f404660a638ed46b31a5d7a6abc10`.
- **[lora-packet](https://github.com/anthonykirby/lora-packet)** by Anthony Kirby: the two
  sample packets in `test_lorawan_decode.py`.
- **[meshcore-decoder](https://github.com/michaelhart/meshcore-decoder)** by
  Michael Hart: the two sample packets in `test_meshcore_decode.py`.

Meshtastic® is a registered trademark of Meshtastic LLC. This project is not
affiliated with any of the projects above.

## License

Copyright (c) 2026 loramesh-sniffer contributors. Portions copyright (c) 2026
CEMAXECUTER LLC, copyright 2022 Tapparel Joachim @EPFL, TCL, and copyright (c) 2024
icssw.org (see Credits).

This program is free software: you can redistribute it and/or modify it under
the terms of the GNU General Public License as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version. It is distributed WITHOUT ANY WARRANTY. See [LICENSE](LICENSE).
