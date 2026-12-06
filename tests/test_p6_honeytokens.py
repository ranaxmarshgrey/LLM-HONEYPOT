"""P6 part 3: per-IP honeytokens — stable per IP, unique across IPs, reuse events."""
from __future__ import annotations

from event_logging.session_logger import SessionLogger
from honeypot import honeytokens as HT
from honeypot.cowrie_hook import HoneypotCommandDispatcher
from honeypot.state_store import StateStore
from persona.generator import GenInput, generate_bundle

_B = generate_bundle(GenInput("web_server", seed=7, org="Acme", usernames=["alice"]), llm=None)


def _disp(ip, store, sid="s"):
    return HoneypotCommandDispatcher(sid, ip, persona_name="x", bundle=_B,
                                     session_logger=SessionLogger(), deployment_epoch=1_799_000_000,
                                     state_store=store)


def test_same_ip_same_tokens_across_sessions(tmp_path):
    s = StateStore(str(tmp_path / "s.db"))
    _disp("10.0.0.1", s, "a")
    t1 = {h["slot"]: h["value"] for h in s.honeytokens_for_ip("10.0.0.1")}
    # reconnect same IP (new dispatcher) + restart (new store on same file)
    _disp("10.0.0.1", s, "b")
    s2 = StateStore(str(tmp_path / "s.db"))
    _disp("10.0.0.1", s2, "c")
    t2 = {h["slot"]: h["value"] for h in s2.honeytokens_for_ip("10.0.0.1")}
    assert t1 == t2 and t1


def test_different_ip_different_tokens(tmp_path):
    s = StateStore(str(tmp_path / "s.db"))
    _disp("10.0.0.1", s)
    _disp("10.0.0.2", s)
    a = {h["kind"]: h["value"] for h in s.honeytokens_for_ip("10.0.0.1")}
    b = {h["kind"]: h["value"] for h in s.honeytokens_for_ip("10.0.0.2")}
    assert a and b
    assert all(a[k] != b[k] for k in a)


def test_reuse_from_second_ip_in_command_raises_event(tmp_path):
    s = StateStore(str(tmp_path / "s.db"))
    _disp("10.0.0.1", s, "a")              # issues tokens for IP A
    a_secret = next(h["value"] for h in s.honeytokens_for_ip("10.0.0.1")
                    if h["kind"] == "fake_aws_key")
    # IP B pastes IP A's secret in a command
    dB = _disp("10.0.0.2", s, "b")
    dB.dispatch(f"export AWS_SECRET={a_secret}")
    reuse = [e for e in s.events("10.0.0.2") if e["kind"] == "honeytoken_reuse"]
    assert reuse, "reuse from a different IP must raise honeytoken_reuse"


def test_reuse_in_auth_raises_event(tmp_path):
    s = StateStore(str(tmp_path / "s.db"))
    _disp("10.0.0.1", s, "a")
    a_pw = next(h["value"] for h in s.honeytokens_for_ip("10.0.0.1")
                if h["kind"] == "fake_ssh_password" or h["kind"] == "fake_db_credential")
    evt = HT.detect_in_auth(s, "10.0.0.9", password=a_pw, session_id="auth1")
    assert evt is not None and evt["issued_ip"] == "10.0.0.1" and evt["surface"] == "ssh_auth"


def test_same_ip_reuse_is_not_flagged(tmp_path):
    s = StateStore(str(tmp_path / "s.db"))
    d = _disp("10.0.0.1", s, "a")
    secret = next(h["value"] for h in s.honeytokens_for_ip("10.0.0.1")
                  if h["kind"] == "fake_aws_key")
    d.dispatch(f"echo {secret}")          # same IP reading its own token
    reuse = [e for e in s.events("10.0.0.1") if e["kind"] == "honeytoken_reuse"]
    assert not reuse
