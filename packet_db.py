# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 loramesh-sniffer contributors
"""Saves received packets in an SQLite database."""
import json
import os
import sqlite3

VERSION = 1
SCHEMA = """
CREATE TABLE packets (
    id INTEGER PRIMARY KEY,
    received_at TEXT,          -- UTC, ISO 8601; empty if read from a recording
    protocol TEXT NOT NULL,
    freq_mhz REAL, bw_khz REAL, sf INTEGER, snr_db REAL,
    type TEXT,                 -- empty if the packet could not be decoded
    raw TEXT NOT NULL,         -- the original packet, in hex
    packet TEXT                -- the decoded packet, as JSON
);
CREATE INDEX packets_received_at ON packets (received_at);
"""


class PacketDb:
    """Creates the file if needed; new packets are added to an existing one."""

    def __init__(self, path):
        try:
            # Only for the owner: it can hold other people's messages.
            os.close(os.open(path, os.O_RDWR | os.O_CREAT, 0o600))
            self.db = sqlite3.connect(path)
        except (OSError, sqlite3.Error) as e:
            raise ValueError(f"can't open the database {path}: {e}")
        try:
            version = self.db.execute("PRAGMA user_version").fetchone()[0]
            tables = self.db.execute("SELECT count(*) FROM sqlite_master").fetchone()[0]
            if not version and not tables:
                self.db.executescript(f"BEGIN; {SCHEMA} PRAGMA user_version = {VERSION}; COMMIT;")
            elif version != VERSION or not self.db.execute(
                    "SELECT 1 FROM sqlite_master WHERE name = 'packets'").fetchone():
                raise ValueError(f"{path} is a database of another program or version")
        except sqlite3.Error as e:
            self.close()
            raise ValueError(f"can't use the database {path}: {e}")
        except ValueError:
            self.close()
            raise

    def add(self, protocol, raw, packet, received_at, radio):
        """Saved at once, so nothing is lost if the program is stopped."""
        with self.db:
            self.db.execute(
                "INSERT INTO packets (received_at, protocol, freq_mhz, bw_khz, sf, snr_db, type, raw, packet)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (received_at, protocol, radio["freq_mhz"], radio["bw_khz"], radio["sf"],
                 radio["snr_db"], packet and packet["type"], raw.hex(),
                 packet and json.dumps(packet, ensure_ascii=False)))

    def close(self):
        self.db.close()
