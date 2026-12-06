"""Per-IP honeytokens (P6 part 3, plan §4 add-on 1).

CHANGE vs decision_log D5: honeytokens are PER-IP (stable across that IP's
sessions, unique across IPs), NOT per-session — per-session would break B3.

At first contact from an IP we fill the bundle's honeytoken slots with
format-valid but fake values, persist them (token → ip, path, kind, ts), and
write the values into that IP's overlay. A returning IP sees the SAME tokens.

Reuse detection (an attribution signal no other matrix paper reports):
  (a) an SSH auth attempt using an issued credential/username, or
  (b) any command string containing an issued token value,
from a DIFFERENT IP than the one it was issued to → ``honeytoken_reuse`` event.
"""
from __future__ import annotations

import random
from typing import List, Optional

# Only values for these slot kinds are generated; each is format-valid but fake.
_KINDS = {"fake_aws_key", "fake_db_credential", "fake_ssh_password", "fake_ssh_key"}


def _rng(ip: str, salt: str = "") -> random.Random:
    return random.Random(f"{ip}|{salt}")


def generate_value(kind: str, ip: str) -> str:
    r = _rng(ip, kind)
    if kind == "fake_aws_key":
        akid = "AKIA" + "".join(r.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16))
        secret = "".join(r.choice("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOP0123456789+/") for _ in range(40))
        return f"aws_access_key_id={akid}\naws_secret_access_key={secret}\n"
    if kind == "fake_db_credential":
        pw = "".join(r.choice("abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNP23456789") for _ in range(18))
        return f"DB_USER=appuser\nDB_PASSWORD={pw}\n"
    if kind == "fake_ssh_password":
        return "".join(r.choice("abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNP23456789!@#") for _ in range(16))
    if kind == "fake_ssh_key":
        body = "".join(r.choice("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/") for _ in range(380))
        return ("-----BEGIN OPENSSH PRIVATE KEY-----\n"
                + "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
                + "\n-----END OPENSSH PRIVATE KEY-----\n")
    return f"HONEYTOKEN-{kind}-{r.randint(1000,9999)}"


def _token_string(kind: str, value: str) -> str:
    """The distinctive substring we watch for reuse (not the whole file body)."""
    if kind == "fake_aws_key":
        for line in value.splitlines():
            if line.startswith("aws_secret_access_key="):
                return line.split("=", 1)[1]
    if kind == "fake_db_credential":
        for line in value.splitlines():
            if line.startswith("DB_PASSWORD="):
                return line.split("=", 1)[1]
    if kind == "fake_ssh_key":
        return value.splitlines()[1]  # first body line, highly distinctive
    return value.strip()


def issue_for_ip(bundle, store, ip: str, overlay=None) -> List[dict]:
    """Fill every honeytoken slot for this IP (idempotent) and write the values
    into the IP's overlay. Returns the issued token records."""
    issued = []
    for slot in bundle.honeytokens:
        kind = slot.kind if slot.kind in _KINDS else "fake_db_credential"
        value = generate_value(kind, ip)
        stored = store.issue_honeytoken(ip, slot.path, slot.path, kind, _token_string(kind, value))
        # write the full fake credential file into the IP's overlay (cat shows it)
        if overlay is not None:
            try:
                overlay.write_file(slot.path, value)
            except Exception:
                pass
        issued.append({"path": slot.path, "kind": kind, "value": stored})
    return issued


def detect_in_command(store, seen_ip: str, raw: str, session_id: str) -> Optional[dict]:
    """If a command from ``seen_ip`` contains a token issued to a DIFFERENT IP,
    log + return a honeytoken_reuse event."""
    owner = store.find_token_owner(raw)
    if owner is None or owner["ip"] == seen_ip:
        return None
    return _emit_reuse(store, owner, seen_ip, session_id, surface="command")


def detect_in_auth(store, seen_ip: str, username: str = "", password: str = "",
                   session_id: str = "") -> Optional[dict]:
    """If an SSH auth attempt from ``seen_ip`` uses an issued credential belonging
    to a different IP, log + return a honeytoken_reuse event."""
    for cand in (password, username):
        if not cand:
            continue
        owner = store.find_token_by_exact(cand) or store.find_token_owner(cand)
        if owner and owner["ip"] != seen_ip:
            return _emit_reuse(store, owner, seen_ip, session_id, surface="ssh_auth")
    return None


def _emit_reuse(store, owner: dict, seen_ip: str, session_id: str, surface: str) -> dict:
    evt = {"token_kind": owner["kind"], "path": owner["path"],
           "issued_ip": owner["ip"], "seen_ip": seen_ip,
           "session_id": session_id, "surface": surface}
    store.log_event(seen_ip, "honeytoken_reuse",
                    f"{owner['kind']} issued_to={owner['ip']} surface={surface}")
    return evt
