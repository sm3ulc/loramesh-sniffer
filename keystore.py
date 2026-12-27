#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 loramesh-sniffer contributors
"""Channel keys shared by the decoders, kept in a JSON file outside the project.

    keystore.py --init      create an empty key file that only you can read

Error messages never contain the keys themselves.
"""
import argparse
import json
import os
import sys
from pathlib import Path

EMPTY = {
    "meshcore": {"hashtags": [], "channels": {}},
    "meshtastic": {"channels": {}, "urls": []},
}


class KeyStoreError(ValueError):
    pass


def default_path():
    base = os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config"
    return Path(base) / "loramesh-sniffer" / "keys.json"


def load(protocol, path=None):
    """Return one protocol's section, with every expected entry present.

    Without a path the default file is used, and it may be missing.
    """
    file = Path(path) if path else default_path()
    try:
        with open(file, encoding="utf-8") as f:
            if os.name == "posix" and os.fstat(f.fileno()).st_mode & 0o077:
                print(f"warning: other users can access {file}; run: chmod 600 '{file}'",
                      file=sys.stderr)
            data = json.load(f)
    except FileNotFoundError:
        if path:
            raise KeyStoreError(f"{file}: no such file")
        data = {}
    except OSError as e:
        raise KeyStoreError(f"{file}: {e.strerror}")
    except json.JSONDecodeError as e:
        raise KeyStoreError(f"{file}: invalid JSON at line {e.lineno}, column {e.colno}")
    except UnicodeDecodeError:
        raise KeyStoreError(f"{file}: not a UTF-8 text file")
    check(data, EMPTY, file)
    return {**EMPTY[protocol], **data.get(protocol, {})}


def check(data, expected, where):
    """Check names and types, so that a typo is reported instead of ignored."""
    if not isinstance(data, dict):
        raise KeyStoreError(f"{where}: expected an object")
    for name, value in data.items():
        if name not in expected:
            raise KeyStoreError(f"{where}: unknown entry {name!r}")
        here = f"{where}: {name}"
        if expected is EMPTY:
            check(value, EMPTY[name], here)
        elif type(value) is not type(expected[name]):
            raise KeyStoreError(f"{here}: expected {'a list' if expected[name] == [] else 'an object'}")
        elif not all(isinstance(v, str) for v in (value.values() if isinstance(value, dict) else value)):
            raise KeyStoreError(f"{here}: all values must be text")


def init(path=None):
    file = Path(path) if path else default_path()
    file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    # O_EXCL: never overwrite existing keys
    fd = os.open(file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with open(fd, "w", encoding="utf-8") as f:
        json.dump(EMPTY, f, indent=2)
        f.write("\n")
    return file


def add_option(parser):
    parser.add_argument("--keys", metavar="FILE",
                        help=f"key file (default: {str(default_path()).replace('%', '%%')})")


def main():
    ap = argparse.ArgumentParser(description="Create the key file for the decoders.")
    ap.add_argument("--init", action="store_true", required=True, help="create an empty key file")
    add_option(ap)
    args = ap.parse_args()
    try:
        print(f"created {init(args.keys)}")
    except FileExistsError as e:
        print(f"error: {e.filename} already exists", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
