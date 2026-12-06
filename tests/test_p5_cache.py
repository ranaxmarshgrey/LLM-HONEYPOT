"""P5 tests: canonical cache (deployment-wide, pre-warmed), read-set/bundle-hash
invalidation, cache/memo scope separation, and dry-run L4 routing. Mock LLM only.
"""
from __future__ import annotations

import pytest

from event_logging.session_logger import SessionLogger
from honeypot.cowrie_hook import HoneypotCommandDispatcher
from honeypot.prewarm import dry_run, load_corpus, prewarm
from honeypot.router import route
from honeypot.state_store import StateStore
from persona.generator import GenInput, generate_bundle

DEPLOY = 1_799_000_000
_B = generate_bundle(GenInput("web_server", seed=7, org="Acme", usernames=["alice"]), llm=None)


def _disp(ip, store, llm=None, sid="s"):
    return HoneypotCommandDispatcher(sid, ip, persona_name="x", bundle=_B,
                                     session_logger=SessionLogger(), deployment_epoch=DEPLOY,
                                     state_store=store, l4_llm=llm)


class _Counter:
    def __init__(self, out="simulated output line"):
        self.out, self.n = out, 0

    def __call__(self, s, u):
        self.n += 1
        return self.out


class TestCanonicalCache:
    def test_prewarm_then_hit_without_llm(self):
        s = StateStore(":memory:")
        warm = _Counter()
        stats = prewarm(_B, s, warm)
        assert stats["prewarmed"] > 0
        # a fresh IP, replay llm must NOT be called for a pre-warmed command
        replay = _Counter()
        d = _disp("9.9.9.1", s, llm=replay)
        out, src = d.dispatch("lscpu")
        assert src == "cache"
        assert replay.n == 0

    def test_overlay_change_on_read_path_misses(self):
        s = StateStore(":memory:")
        warm = _Counter("BASE")
        # 'statusof /tmp/note.txt' is L4-bound (no dict handler) and reads a path.
        cmd = "statusof /tmp/note.txt"
        d0 = _disp("9.9.9.2", s, llm=warm)
        # seed the canonical entry for the base read-set (no overlay yet)
        s.cache_put(_B.content_hash, d0._l4.cache_key(cmd, d0.session), "BASE")
        out1, src1 = d0.dispatch(cmd)
        assert src1 == "cache" and out1 == "BASE"
        # change the read path via the overlay → read-set hash changes → miss
        d0.dispatch("echo changed > /tmp/note.txt")   # overlay write (redirect)
        out2, src2 = d0.dispatch(cmd)
        assert src2 != "cache"

    def test_bundle_hash_change_invalidates(self):
        s = StateStore(":memory:")
        prewarm(_B, s, _Counter())
        assert s.cache_stats(_B.content_hash)["total"] > 0
        other = generate_bundle(GenInput("db_server", seed=1, org="Acme"), llm=None)
        # a different bundle shares no canonical entries
        assert s.cache_stats(other.content_hash)["total"] == 0
        replay = _Counter()
        d = _disp("9.9.9.3", s, llm=replay)
        d2 = HoneypotCommandDispatcher("x", "9.9.9.4", persona_name="x", bundle=other,
                                       session_logger=SessionLogger(), deployment_epoch=DEPLOY,
                                       state_store=s, l4_llm=replay)
        out, src = d2.dispatch("lscpu")
        assert src != "cache"  # other bundle → no canonical hit → llm/fallback


class TestScopeSeparation:
    def test_runtime_llm_output_never_in_canonical(self):
        s = StateStore(":memory:")
        replay = _Counter("RUNTIME")
        d = _disp("9.9.9.5", s, llm=replay)
        out, src = d.dispatch("lscpu")
        assert src == "llm" and replay.n == 1
        # it went to the per-IP memo, NOT the canonical cache
        assert s.cache_stats(_B.content_hash)["total"] == 0
        assert s.memo_lookup("9.9.9.5", "lscpu") == "RUNTIME"

    def test_memo_isolation_still_holds(self):
        s = StateStore(":memory:")
        a = _Counter("A-OUT")
        _disp("10.0.0.1", s, llm=a).dispatch("lscpu")
        b = _Counter("B-OUT")
        _disp("10.0.0.2", s, llm=b).dispatch("lscpu")
        assert a.n == 1 and b.n == 1  # B did not reuse A's memo
        assert s.memo_lookup("10.0.0.1", "lscpu") == "A-OUT"
        assert s.memo_lookup("10.0.0.2", "lscpu") == "B-OUT"


class TestDryRun:
    def test_dry_run_identifies_l4_bound(self):
        corpus = load_corpus()
        layers = dry_run(corpus)
        # identity commands are L1; passwd-listing etc. are dict; recon tools L4
        assert "uname -a" in layers["l1"]
        assert "ls -la" in layers["dict"]
        assert "lscpu" in layers["l4"]
        assert route("cat /etc/shadow") == "l1"
        assert route("ps aux") == "dict"
        assert route("frobnicate") == "l4"
