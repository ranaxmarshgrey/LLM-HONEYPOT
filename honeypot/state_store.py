"""Persistent state scopes (P4b, plan Â§3.9, decision_log D2/D3).

SQLite-backed so per-IP state survives honeypot restarts.

Scopes:
  - canonical: the persona bundle (read-only; not stored here).
  - per-IP overlay: attacker-created files, keyed by source IP, with a 7-day
    INACTIVITY TTL (refreshed on any activity), a per-IP quota (max files /
    bytes â†’ realistic "No space left on device"), and a global LRU cap on the
    number of stored overlays. Create/modify/expire events are logged.
  - per-IP LLM memo (v1 facts layer): validated LLM outputs keyed by
    (src_ip, normalized command), grouped by command family. Append-only, with
    provenance; the operator can reset it.
  - session scope (cwd/env/history) stays in memory (not here).
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple


class QuotaExceeded(Exception):
    """Raised when a per-IP overlay write would exceed the file/byte quota."""


def _default_db_path() -> str:
    # Default to an in-memory DB so unconfigured callers (and the test suite)
    # get an isolated, non-persistent store. Production/demo sets
    # HONEYPOT_STATE_DB to a file to persist per-IP state across restarts.
    return os.environ.get("HONEYPOT_STATE_DB") or ":memory:"


def runtime_state_db_path() -> str:
    """Return the database shared by live launchers and operator tooling."""
    return os.environ.get("HONEYPOT_STATE_DB") or str(
        Path(__file__).resolve().parent.parent / "event_logging" / "logs" / "state.sqlite3")


class StateStore:
    def __init__(
        self,
        db_path: Optional[str] = None,
        clock: Callable[[], float] = time.time,
        max_files: int = 200,
        max_bytes: int = 1_000_000,
        max_ips: int = 500,
        ttl_days: int = 7,
    ) -> None:
        self._path = db_path or _default_db_path()
        if self._path != ":memory:":
            Path(self._path).parent.mkdir(parents=True, exist_ok=True)
        self._clock = clock
        self.max_files = max_files
        self.max_bytes = max_bytes
        self.max_ips = max_ips
        self.ttl = ttl_days * 86400
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self._path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock, self._db:
            self._db.executescript(
                """
                CREATE TABLE IF NOT EXISTS overlay_entries(
                    ip TEXT, path TEXT, type TEXT, content TEXT, owner TEXT,
                    grp TEXT, permissions TEXT, created TEXT, modified TEXT,
                    PRIMARY KEY(ip, path));
                CREATE TABLE IF NOT EXISTS overlay_deleted(
                    ip TEXT, path TEXT, PRIMARY KEY(ip, path));
                CREATE TABLE IF NOT EXISTS overlay_meta(
                    ip TEXT PRIMARY KEY, last_activity REAL);
                CREATE TABLE IF NOT EXISTS memo(
                    id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT, family TEXT,
                    norm_cmd TEXT, output TEXT, provenance TEXT, created REAL);
                CREATE TABLE IF NOT EXISTS events(
                    id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, ip TEXT,
                    kind TEXT, detail TEXT);
                CREATE TABLE IF NOT EXISTS canonical_cache(
                    bundle_hash TEXT, cache_key TEXT, output TEXT,
                    provenance TEXT, created REAL,
                    PRIMARY KEY(bundle_hash, cache_key));
                CREATE TABLE IF NOT EXISTS honeytokens(
                    ip TEXT, slot TEXT, path TEXT, kind TEXT, value TEXT,
                    issued_ts REAL, PRIMARY KEY(ip, slot));
                """
            )

    # -- honeytokens (per-IP; P6 part 3) ------------------------------------

    def honeytokens_for_ip(self, ip: str) -> List[dict]:
        with self._lock:
            rows = self._db.execute("SELECT * FROM honeytokens WHERE ip=?", (ip,)).fetchall()
            return [dict(r) for r in rows]

    def issue_honeytoken(self, ip: str, slot: str, path: str, kind: str, value: str) -> str:
        """Idempotent per (ip, slot): the same IP always gets the same value."""
        with self._lock, self._db:
            row = self._db.execute(
                "SELECT value FROM honeytokens WHERE ip=? AND slot=?", (ip, slot)).fetchone()
            if row:
                return row["value"]
            self._db.execute(
                "INSERT INTO honeytokens(ip,slot,path,kind,value,issued_ts) VALUES(?,?,?,?,?,?)",
                (ip, slot, path, kind, value, self._clock()))
        self.log_event(ip, "honeytoken_issue", f"{kind}:{path}")
        return value

    def find_token_owner(self, value: str) -> Optional[dict]:
        """Return the honeytoken row whose value appears in ``value`` (a command
        string) — the first issued token that is a substring. None if none."""
        if not value:
            return None
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM honeytokens WHERE length(value) >= 6").fetchall()
        for r in rows:
            if r["value"] and r["value"] in value:
                return dict(r)
        return None

    def find_token_by_exact(self, value: str) -> Optional[dict]:
        with self._lock:
            r = self._db.execute(
                "SELECT * FROM honeytokens WHERE value=?", (value,)).fetchone()
            return dict(r) if r else None

    # -- canonical cache (deployment-wide, bound to bundle content_hash) ----
    # Decision_log D2: "cache scope follows fact scope". Only PRE-WARMED,
    # validated outputs live here (shared across all attackers). Runtime
    # LLM outputs never land here — they go to the per-IP memo only.

    def cache_get(self, bundle_hash: str, cache_key: str) -> Optional[str]:
        with self._lock:
            row = self._db.execute(
                "SELECT output FROM canonical_cache WHERE bundle_hash=? AND cache_key=?",
                (bundle_hash, cache_key)).fetchone()
            return row["output"] if row else None

    def cache_put(self, bundle_hash: str, cache_key: str, output: str,
                  provenance: Optional[dict] = None) -> None:
        with self._lock, self._db:
            self._db.execute(
                "INSERT INTO canonical_cache(bundle_hash,cache_key,output,provenance,created) "
                "VALUES(?,?,?,?,?) ON CONFLICT(bundle_hash,cache_key) DO UPDATE SET "
                "output=excluded.output, provenance=excluded.provenance, created=excluded.created",
                (bundle_hash, cache_key, output, json.dumps(provenance or {}), self._clock()))

    def cache_clear(self, bundle_hash: Optional[str] = None) -> int:
        with self._lock, self._db:
            if bundle_hash is None:
                n = self._db.execute("SELECT COUNT(*) c FROM canonical_cache").fetchone()["c"]
                self._db.execute("DELETE FROM canonical_cache")
            else:
                n = self._db.execute("SELECT COUNT(*) c FROM canonical_cache WHERE bundle_hash=?",
                                     (bundle_hash,)).fetchone()["c"]
                self._db.execute("DELETE FROM canonical_cache WHERE bundle_hash=?", (bundle_hash,))
        return n

    def cache_stats(self, bundle_hash: Optional[str] = None) -> dict:
        with self._lock:
            if bundle_hash is None:
                total = self._db.execute("SELECT COUNT(*) c FROM canonical_cache").fetchone()["c"]
                by = self._db.execute(
                    "SELECT bundle_hash, COUNT(*) c FROM canonical_cache GROUP BY bundle_hash").fetchall()
                return {"total": total, "by_bundle": {r["bundle_hash"]: r["c"] for r in by}}
            c = self._db.execute("SELECT COUNT(*) c FROM canonical_cache WHERE bundle_hash=?",
                                 (bundle_hash,)).fetchone()["c"]
            return {"total": c, "by_bundle": {bundle_hash: c}}

    # -- events -------------------------------------------------------------

    def log_event(self, ip: str, kind: str, detail: str = "") -> None:
        with self._lock, self._db:
            self._db.execute("INSERT INTO events(ts,ip,kind,detail) VALUES(?,?,?,?)",
                             (self._clock(), ip, kind, detail))

    def events(self, ip: Optional[str] = None) -> List[dict]:
        with self._lock:
            if ip is None:
                rows = self._db.execute("SELECT * FROM events ORDER BY id").fetchall()
            else:
                rows = self._db.execute("SELECT * FROM events WHERE ip=? ORDER BY id", (ip,)).fetchall()
            return [dict(r) for r in rows]

    # -- overlay ------------------------------------------------------------

    def touch_activity(self, ip: str) -> None:
        with self._lock, self._db:
            self._db.execute("UPDATE overlay_meta SET last_activity=? WHERE ip=?", (self._clock(), ip))

    def last_activity(self, ip: str) -> Optional[float]:
        with self._lock:
            row = self._db.execute("SELECT last_activity FROM overlay_meta WHERE ip=?", (ip,)).fetchone()
            return row["last_activity"] if row else None

    def overlay_usage(self, ip: str) -> Tuple[int, int]:
        with self._lock:
            rows = self._db.execute(
                "SELECT content FROM overlay_entries WHERE ip=? AND type='file'", (ip,)).fetchall()
            files = len(rows)
            nbytes = sum(len((r["content"] or "").encode("utf-8")) for r in rows)
            return files, nbytes

    def load_overlay(self, ip: str, now: Optional[float] = None) -> Tuple[List[dict], List[str]]:
        """Return (entries, deleted_paths) for an IP, after TTL expiry.

        If the overlay is past its inactivity TTL it is expired first, so a
        returning attacker after the TTL sees a clean base persona.
        """
        self.expire(now=now)
        with self._lock:
            erows = self._db.execute("SELECT * FROM overlay_entries WHERE ip=?", (ip,)).fetchall()
            drows = self._db.execute("SELECT path FROM overlay_deleted WHERE ip=?", (ip,)).fetchall()
            return [dict(r) for r in erows], [r["path"] for r in drows]

    def put_entry(self, ip: str, path: str, *, type: str, content: str,
                  owner: str, grp: str, permissions: str, created: str, modified: str) -> None:
        with self._lock, self._db:
            self._db.execute("BEGIN IMMEDIATE")
            # quota check (files + bytes), counting this write
            files, nbytes = self.overlay_usage(ip)
            existing = self._db.execute(
                "SELECT content, type FROM overlay_entries WHERE ip=? AND path=?",
                (ip, path)).fetchone()
            new_is_file = type == "file"
            old_is_file = bool(existing) and existing["type"] == "file"
            new_files = files + (1 if new_is_file and not old_is_file else 0)
            old_bytes = len((existing["content"] or "").encode("utf-8")) if old_is_file else 0
            new_bytes = nbytes - old_bytes + (len((content or "").encode("utf-8")) if new_is_file else 0)
            if new_files > self.max_files or new_bytes > self.max_bytes:
                raise QuotaExceeded(path)

            self._evict_lru_if_needed(keep_ip=ip)
            self._db.execute(
                "INSERT INTO overlay_entries(ip,path,type,content,owner,grp,permissions,created,modified) "
                "VALUES(?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(ip,path) DO UPDATE SET type=excluded.type, content=excluded.content, "
                "owner=excluded.owner, grp=excluded.grp, permissions=excluded.permissions, "
                "modified=excluded.modified",
                (ip, path, type, content, owner, grp, permissions, created, modified))
            self._db.execute("DELETE FROM overlay_deleted WHERE ip=? AND path=?", (ip, path))
            self._db.execute(
                "INSERT INTO overlay_meta(ip,last_activity) VALUES(?,?) "
                "ON CONFLICT(ip) DO UPDATE SET last_activity=excluded.last_activity",
                (ip, self._clock()))
            kind = "overlay_modify" if existing else "overlay_create"
            self._db.execute("INSERT INTO events(ts,ip,kind,detail) VALUES(?,?,?,?)",
                             (self._clock(), ip, kind, path))

    def del_entry(self, ip: str, path: str) -> None:
        with self._lock, self._db:
            self._evict_lru_if_needed(keep_ip=ip)
            self._db.execute("DELETE FROM overlay_entries WHERE ip=? AND path=?", (ip, path))
            self._db.execute(
                "INSERT OR IGNORE INTO overlay_deleted(ip,path) VALUES(?,?)", (ip, path))
            self._db.execute(
                "INSERT INTO overlay_meta(ip,last_activity) VALUES(?,?) "
                "ON CONFLICT(ip) DO UPDATE SET last_activity=excluded.last_activity",
                (ip, self._clock()))
        self.log_event(ip, "overlay_delete", path)

    def expire(self, now: Optional[float] = None) -> List[str]:
        now = self._clock() if now is None else now
        cutoff = now - self.ttl
        with self._lock, self._db:
            stale = [r["ip"] for r in self._db.execute(
                "SELECT ip FROM overlay_meta WHERE last_activity <= ?", (cutoff,)).fetchall()]
            for ip in stale:
                self._purge_ip(ip)
        for ip in stale:
            self.log_event(ip, "overlay_expire", "ttl")
        return stale

    def _purge_ip(self, ip: str) -> None:
        self._db.execute("DELETE FROM overlay_entries WHERE ip=?", (ip,))
        self._db.execute("DELETE FROM overlay_deleted WHERE ip=?", (ip,))
        self._db.execute("DELETE FROM overlay_meta WHERE ip=?", (ip,))

    def _evict_lru_if_needed(self, keep_ip: str) -> None:
        rows = self._db.execute("SELECT ip FROM overlay_meta").fetchall()
        ips = {r["ip"] for r in rows}
        ips.add(keep_ip)
        if len(ips) <= self.max_ips:
            return
        # evict least-recently-active IPs (never the one we are writing)
        victims = self._db.execute(
            "SELECT ip FROM overlay_meta WHERE ip != ? ORDER BY last_activity ASC "
            "LIMIT ?", (keep_ip, len(ips) - self.max_ips)).fetchall()
        for r in victims:
            self._purge_ip(r["ip"])
            self._db.execute("INSERT INTO events(ts,ip,kind,detail) VALUES(?,?,?,?)",
                             (self._clock(), r["ip"], "overlay_evict", "lru"))

    # -- memo (per-IP LLM facts layer) -------------------------------------

    def memo_lookup(self, ip: str, norm_cmd: str) -> Optional[str]:
        with self._lock:
            row = self._db.execute(
                "SELECT output FROM memo WHERE ip=? AND norm_cmd=? ORDER BY id DESC LIMIT 1",
                (ip, norm_cmd)).fetchone()
            return row["output"] if row else None

    def memo_family(self, ip: str, family: str) -> List[Tuple[str, str]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT norm_cmd, output FROM memo WHERE ip=? AND family=? ORDER BY id",
                (ip, family)).fetchall()
            return [(r["norm_cmd"], r["output"]) for r in rows]

    def memo_add(self, ip: str, family: str, norm_cmd: str, output: str,
                 provenance: Optional[dict] = None) -> str:
        """Keep the first accepted output even if sessions generate concurrently."""
        with self._lock, self._db:
            self._db.execute("BEGIN IMMEDIATE")
            existing = self.memo_lookup(ip, norm_cmd)
            if existing is not None:
                return existing
            now = self._clock()
            self._db.execute(
                "INSERT INTO memo(ip,family,norm_cmd,output,provenance,created) VALUES(?,?,?,?,?,?)",
                (ip, family, norm_cmd, output, json.dumps(provenance or {}), now))
            self._db.execute("INSERT INTO events(ts,ip,kind,detail) VALUES(?,?,?,?)",
                             (now, ip, "memo_add", norm_cmd))
        return output

    def memo_reset(self, ip: Optional[str] = None) -> int:
        with self._lock, self._db:
            if ip is None:
                n = self._db.execute("SELECT COUNT(*) c FROM memo").fetchone()["c"]
                self._db.execute("DELETE FROM memo")
            else:
                n = self._db.execute("SELECT COUNT(*) c FROM memo WHERE ip=?", (ip,)).fetchone()["c"]
                self._db.execute("DELETE FROM memo WHERE ip=?", (ip,))
        return n

    # -- L4 call quota (denial-of-wallet) ----------------------------------

    def llm_calls_last_hour(self, ip: str, now: Optional[float] = None) -> int:
        now = self._clock() if now is None else now
        with self._lock:
            row = self._db.execute(
                "SELECT COUNT(*) c FROM events WHERE ip=? AND kind='llm_call' AND ts >= ?",
                (ip, now - 3600)).fetchone()
            return row["c"]

    def reserve_llm_call(self, ip: str, limit: int) -> bool:
        """Atomically reserve one call against the IP's hourly budget."""
        now = self._clock()
        with self._lock, self._db:
            cursor = self._db.execute(
                "INSERT INTO events(ts,ip,kind,detail) "
                "SELECT ?,?, 'llm_call', '' WHERE (SELECT COUNT(*) FROM events "
                "WHERE ip=? AND kind='llm_call' AND ts>=?) < ?",
                (now, ip, ip, now - 3600, limit))
            return cursor.rowcount == 1

    def close(self) -> None:
        with self._lock:
            self._db.close()
