"""P4a tests: bundle-as-source-of-truth, L1 identity layer, runtime time model,
and per-command trace records. The LLM is never contacted (L1 bypasses it; the
engine is replaced by a tripwire for the relevant tests).
"""
from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest

from event_logging.session_logger import SessionLogger
from honeypot.cowrie_hook import HoneypotCommandDispatcher, create_dispatcher
from honeypot.trace import TraceRecorder
from persona.generator import GenInput, generate_bundle

_LOG_DIR = Path(__file__).resolve().parent.parent / "event_logging" / "logs"
DEPLOY = 1_799_000_000


def _bundle(server_type="web_server", seed=7, **kw):
    return generate_bundle(GenInput(server_type, seed=seed, org="Acme", usernames=["alice"], **kw), llm=None)


def _dispatcher(bundle=None, clock=None, trace=None, sid="s1"):
    return HoneypotCommandDispatcher(
        sid, "192.0.2.5", persona_name="x", bundle=bundle or _bundle(),
        session_logger=SessionLogger(log_dir=str(_LOG_DIR), logger_name=f"t_{id(object())}"),
        deployment_epoch=DEPLOY, clock=clock, trace=trace,
    )


class _EngineTripwire:
    """Stands in for the ResponseEngine; any use means an L1 line leaked."""
    async def handle_command(self, raw, session):
        raise AssertionError(f"L1 line reached the response engine / LLM: {raw!r}")


# ---------------------------------------------------------------------------
# Identity determinism (L1)
# ---------------------------------------------------------------------------

class TestIdentityDeterminism:

    def test_uname_hostname_id_byte_identical_100x(self):
        d = _dispatcher()
        base = {c: d.dispatch(c)[0] for c in ("uname -a", "hostname", "id", "whoami")}
        for _ in range(100):
            for c, expected in base.items():
                assert d.dispatch(c)[0] == expected

    def test_identical_across_two_sessions_same_bundle(self):
        b = _bundle()
        d1, d2 = _dispatcher(bundle=b, sid="a"), _dispatcher(bundle=b, sid="b")
        for c in ("uname -a", "hostname", "id", "whoami"):
            assert d1.dispatch(c)[0] == d2.dispatch(c)[0]


# ---------------------------------------------------------------------------
# L1 lines never reach the LLM (incl. pipe / chain / substitution)
# ---------------------------------------------------------------------------

class TestL1NeverReachesLLM:

    @pytest.mark.parametrize("cmd", [
        "cat /etc/shadow | head -3",
        "echo $(uname -a)",
        "uname -a; ls",
        "id && whoami",
        "cat /etc/passwd",
        "sudo -l",
        "cat /proc/version",
    ])
    def test_l1_line_bypasses_engine(self, cmd):
        d = _dispatcher()
        d._engine = _EngineTripwire()  # would raise if reached
        out, source = d.dispatch(cmd)
        assert source == "l1"
        assert out is not None

    def test_non_l1_line_does_use_engine(self):
        d = _dispatcher()
        d._engine = _EngineTripwire()
        with pytest.raises(AssertionError):
            d.dispatch("cat /home/alice/notes.md")  # not L1 → engine


# ---------------------------------------------------------------------------
# Runtime time model
# ---------------------------------------------------------------------------

class TestTimeModel:

    def test_uptime_increases_with_clock(self):
        clk = {"t": float(DEPLOY)}
        d = _dispatcher(clock=lambda: clk["t"])
        first = d._time_model.uptime_seconds()
        out1, _ = d.dispatch("uptime")
        clk["t"] += 3700
        out2, _ = d.dispatch("uptime")
        assert d._time_model.uptime_seconds() > first
        assert out1 != out2

    def test_last_boot_is_days_before_deploy(self):
        d = _dispatcher()
        offset = DEPLOY - d._time_model.last_boot_epoch
        assert 3 * 86400 <= offset <= 40 * 86400


# ---------------------------------------------------------------------------
# No old hardcoded identity strings in the runtime
# ---------------------------------------------------------------------------

class TestNoHardcodedIdentity:

    def test_runtime_modules_have_no_legacy_identity_literals(self):
        banned = ["web-srv-03", "dev-workstation-07", "fin-db-prod-01", "svr04", "phil"]
        root = Path(__file__).resolve().parent.parent
        for rel in ("honeypot/response_engine.py", "dictionary/command_handlers.py",
                    "honeypot/cowrie_hook.py"):
            text = (root / rel).read_text(encoding="utf-8")
            for b in banned:
                assert b not in text, f"{rel} still contains legacy identity literal {b!r}"


# ---------------------------------------------------------------------------
# Missing bundle → template fallback + warning
# ---------------------------------------------------------------------------

class TestMissingBundleFallback:

    def test_missing_bundle_warns_and_falls_back(self, monkeypatch, tmp_path, caplog):
        monkeypatch.setenv("HONEYPOT_PERSONA_BUNDLE", str(tmp_path / "does_not_exist.json"))
        monkeypatch.setenv("HONEYPOT_SERVER_TYPE", "db_server")
        monkeypatch.setenv("HONEYPOT_SEED", "5")
        monkeypatch.setenv("HONEYPOT_STATE_FILE", str(tmp_path / "state.json"))
        with caplog.at_level(logging.WARNING):
            d = create_dispatcher(attacker_ip="192.0.2.9",
                                  session_logger=SessionLogger(log_dir=str(_LOG_DIR),
                                                               logger_name=f"t_{id(object())}"))
        assert any("template-only" in r.message for r in caplog.records)
        assert d.persona_name == "db_server"          # built from the generated bundle
        assert d.dispatch("whoami")[1] == "l1"         # still works


# ---------------------------------------------------------------------------
# Trace records
# ---------------------------------------------------------------------------

class TestTrace:

    def _read(self, path):
        return [json.loads(ln) for ln in Path(path).read_text(encoding="utf-8").splitlines() if ln.strip()]

    def test_trace_handler_per_segment(self, tmp_path):
        trace = TraceRecorder(str(tmp_path / "trace.jsonl"))
        d = _dispatcher(trace=trace)
        d.dispatch("id && whoami")
        d.dispatch("uname -a; ls")
        d.dispatch("cat /etc/shadow | head -3")
        recs = self._read(trace.path)
        by_cmd = {r["raw_cmd"]: r for r in recs}

        assert by_cmd["id && whoami"]["segments"] == ["id", "whoami"]
        assert by_cmd["id && whoami"]["handlers"] == ["l1", "l1"]

        assert by_cmd["uname -a; ls"]["segments"] == ["uname -a", "ls"]
        assert by_cmd["uname -a; ls"]["handlers"] == ["l1", "dictionary"]

        shadow = by_cmd["cat /etc/shadow | head -3"]
        assert shadow["segments"] == ["cat /etc/shadow", "head -3"]
        assert shadow["handlers"] == ["l1", "l1"]
        assert "/etc/shadow" in shadow["fs_paths_touched"]

    def test_trace_has_seq_and_fields(self, tmp_path):
        trace = TraceRecorder(str(tmp_path / "trace.jsonl"))
        d = _dispatcher(trace=trace)
        d.dispatch("whoami")
        d.dispatch("pwd")
        recs = self._read(trace.path)
        assert [r["seq"] for r in recs] == [1, 2]
        for r in recs:
            assert set(r) >= {"session_id", "src_ip", "seq", "raw_cmd", "segments",
                              "handlers", "fs_paths_touched", "overlay_write",
                              "latency_ms", "matched_patterns", "ts",
                              "attack_technique_ids", "session_label"}
