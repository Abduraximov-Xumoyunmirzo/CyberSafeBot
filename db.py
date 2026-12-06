"""SQLite ma'lumotlar bazasi: sozlamalar, ro'yxatlar, hodisalar."""
from __future__ import annotations

import json
import re
import sqlite3
import time
from pathlib import Path


def norm_entry(value: str) -> str:
    """Domen yoki @bot nomini normallashtiradi."""
    v = (value or "").strip().lower()
    if v.startswith("@"):
        return "@" + v[1:].strip()
    v = re.sub(r"^[a-z][a-z0-9+.-]*://", "", v)
    v = v.split("/")[0].split("?")[0].split(":")[0]
    if v.startswith("www."):
        v = v[4:]
    return v.strip(".")


class DB:
    def __init__(self, path: str) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS whitelist(entry TEXT PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS blacklist(entry TEXT PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS trusted(user_id INTEGER PRIMARY KEY, ts INTEGER);
            CREATE TABLE IF NOT EXISTS chats(
                chat_id INTEGER PRIMARY KEY, title TEXT, type TEXT, last_seen INTEGER);
            CREATE TABLE IF NOT EXISTS incidents(
                id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
                chat_id INTEGER, chat_title TEXT,
                user_id INTEGER, username TEXT, full_name TEXT,
                score INTEGER, reasons TEXT, urls TEXT, files TEXT, via_bot TEXT,
                action TEXT, deleted INTEGER);
            CREATE INDEX IF NOT EXISTS ix_inc_ts ON incidents(ts);
            """
        )
        self.conn.commit()

    # --- sozlamalar ------------------------------------------------------- #
    def get(self, key: str, default: str | None = None) -> str | None:
        r = self.conn.execute("SELECT v FROM settings WHERE k=?", (key,)).fetchone()
        return r["v"] if r else default

    def set(self, key: str, value: str) -> None:
        self.conn.execute(
            "INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
            (key, value),
        )
        self.conn.commit()

    # --- ro'yxatlar ------------------------------------------------------- #
    def _list(self, table: str) -> set[str]:
        return {r["entry"] for r in self.conn.execute(f"SELECT entry FROM {table}")}

    def whitelist(self) -> set[str]:
        return self._list("whitelist")

    def blacklist(self) -> set[str]:
        return self._list("blacklist")

    def list_add(self, table: str, value: str) -> str:
        assert table in ("whitelist", "blacklist")
        e = norm_entry(value)
        if not e or e == "@":
            raise ValueError("bo'sh qiymat")
        self.conn.execute(f"INSERT OR IGNORE INTO {table}(entry) VALUES(?)", (e,))
        self.conn.commit()
        return e

    def list_del(self, table: str, value: str) -> bool:
        assert table in ("whitelist", "blacklist")
        cur = self.conn.execute(f"DELETE FROM {table} WHERE entry=?", (norm_entry(value),))
        self.conn.commit()
        return cur.rowcount > 0

    # --- ishonchli foydalanuvchilar -------------------------------------- #
    def is_trusted(self, user_id: int) -> bool:
        return self.conn.execute(
            "SELECT 1 FROM trusted WHERE user_id=?", (user_id,)).fetchone() is not None

    def trust(self, user_id: int) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO trusted(user_id, ts) VALUES(?,?)", (user_id, int(time.time())))
        self.conn.commit()

    def untrust(self, user_id: int) -> bool:
        cur = self.conn.execute("DELETE FROM trusted WHERE user_id=?", (user_id,))
        self.conn.commit()
        return cur.rowcount > 0

    # --- guruhlar --------------------------------------------------------- #
    def touch_chat(self, chat_id: int, title: str, ctype: str) -> None:
        self.conn.execute(
            "INSERT INTO chats(chat_id,title,type,last_seen) VALUES(?,?,?,?) "
            "ON CONFLICT(chat_id) DO UPDATE SET title=excluded.title, last_seen=excluded.last_seen",
            (chat_id, title, ctype, int(time.time())),
        )
        self.conn.commit()

    def chats(self) -> list[sqlite3.Row]:
        return list(self.conn.execute("SELECT * FROM chats ORDER BY last_seen DESC"))

    # --- hodisalar -------------------------------------------------------- #
    def log_incident(self, **kw) -> int:
        cur = self.conn.execute(
            "INSERT INTO incidents(ts,chat_id,chat_title,user_id,username,full_name,score,"
            "reasons,urls,files,via_bot,action,deleted) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                int(time.time()), kw.get("chat_id"), kw.get("chat_title"), kw.get("user_id"),
                kw.get("username"), kw.get("full_name"), kw.get("score"),
                json.dumps(kw.get("reasons", []), ensure_ascii=False),
                json.dumps(kw.get("urls", []), ensure_ascii=False),
                json.dumps(kw.get("files", []), ensure_ascii=False),
                kw.get("via_bot"), kw.get("action"), 1 if kw.get("deleted") else 0,
            ),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def stats(self) -> dict:
        now = int(time.time())
        q = self.conn.execute

        def count(since: int) -> int:
            return q("SELECT COUNT(*) c FROM incidents WHERE ts>=?", (since,)).fetchone()["c"]

        top = [
            dict(r) for r in q(
                "SELECT user_id, MAX(username) username, MAX(full_name) full_name, COUNT(*) n "
                "FROM incidents GROUP BY user_id ORDER BY n DESC LIMIT 5")
        ]
        return {
            "total": count(0),
            "day": count(now - 86400),
            "week": count(now - 7 * 86400),
            "chats": q("SELECT COUNT(*) c FROM chats").fetchone()["c"],
            "top": top,
        }
