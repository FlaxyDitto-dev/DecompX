"""SQLite project files (.dcx). Addresses are stored as hex text to survive 64-bit values."""
from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS renames(address TEXT PRIMARY KEY, name TEXT);
CREATE TABLE IF NOT EXISTS comments(address TEXT PRIMARY KEY, text TEXT);
CREATE TABLE IF NOT EXISTS structs(name TEXT PRIMARY KEY, definition TEXT);
CREATE TABLE IF NOT EXISTS patches(seq INTEGER PRIMARY KEY, offset INTEGER, old BLOB, new BLOB, note TEXT);
CREATE TABLE IF NOT EXISTS lifted(address TEXT PRIMARY KEY, code TEXT, model TEXT);
CREATE TABLE IF NOT EXISTS baseline(address TEXT PRIMARY KEY, code TEXT);
"""


class ProjectDB:
    def __init__(self, path: str | Path = ":memory:"):
        self.path = str(path)
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(self.path, check_same_thread=False)
        self.conn.executescript(SCHEMA)
        if "grp" not in [c[1] for c in self.conn.execute("PRAGMA table_info(patches)")]:
            self.conn.execute("ALTER TABLE patches ADD COLUMN grp INTEGER DEFAULT 0")
        self.conn.commit()

    def close(self):
        self.conn.close()

    def _write(self, sql: str, args=()):
        with self._lock, self.conn:
            self.conn.execute(sql, args)

    def _all(self, sql: str):
        with self._lock:
            return self.conn.execute(sql).fetchall()

    def set_meta(self, key: str, value: str):
        self._write("INSERT OR REPLACE INTO meta VALUES(?,?)", (key, value))

    def meta(self) -> dict[str, str]:
        return dict(self._all("SELECT * FROM meta"))

    def _set(self, table: str, column: str, address: int, value: str):
        if value:
            self._write(f"INSERT OR REPLACE INTO {table}(address,{column}) VALUES(?,?)", (hex(address), value))
        else:
            self._write(f"DELETE FROM {table} WHERE address=?", (hex(address),))

    def rename(self, address: int, name: str):
        self._set("renames", "name", address, name)

    def renames(self) -> dict[int, str]:
        return {int(a, 16): n for a, n in self._all("SELECT * FROM renames")}

    def comment(self, address: int, text: str):
        self._set("comments", "text", address, text)

    def comments(self) -> dict[int, str]:
        return {int(a, 16): t for a, t in self._all("SELECT * FROM comments")}

    def save_struct(self, name: str, definition: dict):
        self._write("INSERT OR REPLACE INTO structs VALUES(?,?)", (name, json.dumps(definition)))

    def delete_struct(self, name: str):
        self._write("DELETE FROM structs WHERE name=?", (name,))

    def structs(self) -> dict[str, dict]:
        return {n: json.loads(d) for n, d in self._all("SELECT * FROM structs")}

    def save_patches(self, patches):
        with self._lock, self.conn:
            self.conn.execute("DELETE FROM patches")
            self.conn.executemany("INSERT INTO patches VALUES(?,?,?,?,?,?)",
                                  [(i, p.offset, p.old, p.new, p.note, p.group) for i, p in enumerate(patches)])

    def patches(self) -> list[tuple[int, bytes, bytes, str, int]]:
        return self._all("SELECT offset, old, new, note, grp FROM patches ORDER BY seq")

    def save_lifted(self, address: int, code: str, model: str = ""):
        self._write("INSERT OR REPLACE INTO lifted VALUES(?,?,?)", (hex(address), code, model))

    def lifted(self) -> dict[int, str]:
        return {int(a, 16): c for a, c, _ in self._all("SELECT * FROM lifted")}

    # The code as the model first produced it, so later hand edits can be recognised.
    def save_baseline(self, address: int, code: str):
        self._set("baseline", "code", address, code)

    def baselines(self) -> dict[int, str]:
        return {int(a, 16): c for a, c in self._all("SELECT * FROM baseline")}
