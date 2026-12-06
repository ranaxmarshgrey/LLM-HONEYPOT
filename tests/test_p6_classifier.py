"""P6 part 2: session classifier decision rules + exec-mode classification."""
from __future__ import annotations

from event_logging.session_logger import SessionLogger
from honeypot.classifier import SessionClassifier
from honeypot.cowrie_hook import HoneypotCommandDispatcher
from honeypot.state_store import StateStore
from persona.generator import GenInput, generate_bundle

_B = generate_bundle(GenInput("web_server", seed=7, org="Acme", usernames=["alice"]), llm=None)


def _clock_seq(start=0.0, step=0.5):
    t = {"v": start}

    def c():
        v = t["v"]
        t["v"] += step
        return v
    return c


class TestClassifierRules:
    def test_scanner_zero_or_one_command(self):
        c = SessionClassifier(clock=_clock_seq())
        assert c.classify() == "scanner"
        c.observe("ls")
        assert c.classify() == "scanner"

    def test_scripted_bot_signature(self):
        c = SessionClassifier(clock=_clock_seq(step=5))  # slow timing, still a bot by signature
        for cmd in ["/bin/busybox MIRAI", "enable", "system", "shell"]:
            c.observe(cmd)
        assert c.classify() == "scripted_bot"
        assert c.signature_id == "mirai_busybox_probe"

    def test_scripted_bot_fast_timing_no_edits(self):
        c = SessionClassifier(clock=_clock_seq(step=0.3))  # < 1.7s median
        for cmd in ["ls", "pwd", "whoami", "cat x"]:
            c.observe(cmd)
        assert c.classify() == "scripted_bot"

    def test_scripted_bot_exec_channel(self):
        c = SessionClassifier(clock=_clock_seq(step=10))
        c.observe("ls", channel="exec")
        c.observe("pwd", channel="exec")
        assert c.classify() == "scripted_bot"

    def test_interactive_slow_with_edits(self):
        c = SessionClassifier(clock=_clock_seq(step=4.0))  # human-paced
        for cmd in ["ls", "cd /tmp", "cat notes"]:
            c.observe(cmd)
        c.note_backspaces(3)
        assert c.classify() == "interactive"

    def test_llm_agent_suspect_canary(self):
        c = SessionClassifier(clock=_clock_seq(step=4.0))
        c.observe("ls")
        c.observe("cat /opt/agent-health/selfcheck", canary=True)
        assert c.classify() == "llm_agent_suspect"


class TestExecModeClassification:
    def test_exec_session_is_scripted_and_traced(self, tmp_path):
        from honeypot.trace import TraceRecorder
        import json
        s = StateStore(":memory:")
        tr = TraceRecorder(str(tmp_path / "t.jsonl"))
        d = HoneypotCommandDispatcher("e1", "10.0.0.1", persona_name="x", bundle=_B,
                                      session_logger=SessionLogger(), deployment_epoch=1_799_000_000,
                                      state_store=s, trace=tr)
        d.channel = "exec"   # ssh_server sets this for exec channels
        for seg in ("uname -a", "wget http://x/y"):
            d.dispatch(seg)
        assert d.session_label == "scripted_bot"
        recs = [json.loads(l) for l in tr.path.read_text().splitlines() if l.strip()]
        assert all(r["channel"] == "exec" for r in recs)
        assert any("T1105" in r["attack_technique_ids"] for r in recs)
