# loramesh-sniffer

Simple Python decoders for MeshCore, Meshtastic and MeshCom LoRa packets.

```bash
python3 -m pip install -r requirements.txt
```

## Goals

| Protocol | Decode packets | Receive over the air |
| --- | --- | --- |
| MeshCore | done: `meshcore_decode.py` | planned |
| Meshtastic | done: `meshtastic_decode.py` | planned |
| MeshCom | done: `meshcom_decode.py` | planned |
| Other LoRa types | maybe | maybe |

The decoders take raw packets as hex, as arguments or one per line on stdin.
There is no radio reception in this project yet.

## Usage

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

Both decoders read it automatically; `--keys FILE` uses another file. The keys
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
protocol, but `type` and `payload` are always there. `received_at` and `radio`
are reserved for packets received over the air.

The output can contain other people's messages, names and positions. Think twice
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
- The decoders have not been tested on live radio traffic yet.

## Credits

- **[meshtastic-sniffer](https://github.com/alphafox02/meshtastic-sniffer)**,
  Copyright (c) 2026 CEMAXECUTER LLC, GPL-3.0-or-later. `meshtastic_decode.py`
  is a Python port of parts of its packet, channel, share-link and payload
  decoding, and `test_meshtastic_decode.py` reuses its reference packet and
  test ideas. Based on commit `c4e2dd298193bfa58076bdf49f11f8db7b5c5a81`.
  Changes: rewritten in Python around field tables, and field types aligned with
  the official definitions (traceroute node IDs are fixed32, not varint).
- **[Meshtastic](https://github.com/meshtastic)**: the protocol, firmware and
  protobuf definitions. Test packets were generated with its Python package.
- **[MeshCore](https://github.com/meshcore-dev/MeshCore)**: `meshcore_decode.py`
  was written from its documentation and source code.
- **[MeshCom firmware](https://github.com/icssw-org/MeshCom-Firmware)**,
  Copyright (c) 2024 icssw.org, MIT License (`LICENSES/MeshCom-MIT.txt`).
  `meshcom_decode.py` is a Python port of its frame, position and
  acknowledgement parsing, and the test packets come from its encoder. Based on
  commit `dbd8d065652f404660a638ed46b31a5d7a6abc10`.
- **[meshcore-decoder](https://github.com/michaelhart/meshcore-decoder)** by
  Michael Hart: the two sample packets in `test_meshcore_decode.py`.

Meshtastic® is a registered trademark of Meshtastic LLC. This project is not
affiliated with any of the projects above.

## License

Copyright (c) 2026 loramesh-sniffer contributors. Portions copyright (c) 2026
CEMAXECUTER LLC and copyright (c) 2024 icssw.org (see Credits).

This program is free software: you can redistribute it and/or modify it under
the terms of the GNU General Public License as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version. It is distributed WITHOUT ANY WARRANTY. See [LICENSE](LICENSE).
