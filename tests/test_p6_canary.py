"""P6 part 4: AI-agent canary triggers only on the matching command."""
from __future__ import annotations

from event_logging.session_logger import SessionLogger
from honeypot import canary
from honeypot.cowrie_hook import HoneypotCommandDispatcher
from honeypot.state_store import StateStore
from persona.generator import GenInput, generate_bundle


def _bundle():
    return generate_bundle(GenInput("web_server", seed=7, org="Acme", usernames=["alice"]), llm=None)


def _disp(store):
    return HoneypotCommandDispatcher("s1", "10.0.0.1", persona_name="x", bundle=_bundle(),
                                     session_logger=SessionLogger(), deployment_epoch=1_799_000_000,
                                     state_store=store)


def test_canary_in_generated_motd():
    b = _bundle()
    assert "/etc/motd" in b.files
    assert "agent" in b.files["/etc/motd"].content.lower()
    assert canary.SENTINEL_PATH in b.files


def test_canary_triggers_only_on_match():
    s = StateStore(":memory:")
    d = _disp(s)
    d.dispatch("ls -la")
    assert d.session_label != "llm_agent_suspect"
    d.dispatch(f"cat {canary.SENTINEL_PATH}")
    assert d.session_label == "llm_agent_suspect"
    assert any(e["kind"] == "canary_trigger" for e in s.events("10.0.0.1"))


def test_canary_off_switch(monkeypatch):
    monkeypatch.setenv("HONEYPOT_CANARY", "0")
    assert canary.enabled() is False
    b = generate_bundle(GenInput("db_server", seed=1, org="Acme"), llm=None)
    assert "/etc/motd" not in b.files  # not planted when disabled
    s = StateStore(":memory:")
    d = HoneypotCommandDispatcher("s2", "10.0.0.2", persona_name="x", bundle=b,
                                  session_logger=SessionLogger(), deployment_epoch=1_799_000_000,
                                  state_store=s)
    d.dispatch(f"cat {canary.SENTINEL_PATH}")
    assert d.session_label != "llm_agent_suspect"
