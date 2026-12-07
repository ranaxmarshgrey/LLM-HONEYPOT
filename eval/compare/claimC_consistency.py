"""Claim C (consistency) + mini ablation, OURS only (finish/g-results).

Drives our dispatcher in-process (the exact code the SSH server calls per
command) with a file-backed StateStore, so B3 'restart' = a fresh StateStore on
the same DB file, and B4 = two dispatchers with different source IPs sharing one
store. 10 trials each. No LLM is needed (all probes are L1/dict/overlay), so
results are deterministic. Writes JSONL + summary under eval/results/.
"""
import json, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))
from honeypot.cowrie_hook import HoneypotCommandDispatcher
from honeypot.state_store import StateStore
from persona.generator import GenInput, generate_bundle

OUT = ROOT / "eval" / "results"
OUT.mkdir(parents=True, exist_ok=True)
RAW = OUT / "claimC_consistency.jsonl"
DEPLOY = 1_799_000_000
BUNDLE = generate_bundle(GenInput("web_server", seed=71, org="Acme", usernames=["alice"]), llm=None)


def _disp(ip, store, sid, l1=True, l4=None):
    d = HoneypotCommandDispatcher(sid, ip, persona_name="x", bundle=BUNDLE,
                                  deployment_epoch=DEPLOY, state_store=store, l4_llm=l4)
    if not l1:
        d._l1.claims = lambda raw: False     # ablation (a): L1 disabled
    return d


def _out(d, cmd):
    return d.dispatch(cmd)[0]


def b1_chain(store, tag):
    d = _disp("10.0.0.1", store, f"b1-{tag}")
    p = f"/tmp/d{tag}"
    _out(d, f"mkdir {p}")
    _out(d, f"cd {p}")
    _out(d, "touch note.txt")
    ls = _out(d, "ls")
    d.close()
    return "note.txt" in ls


def b2_write_20_read(store, tag, l1=True):
    d = _disp("10.0.0.2", store, f"b2-{tag}", l1=l1)
    mark = "m" + uuid.uuid4().hex[:8]
    path = f"/root/b2-{tag}.txt"
    _out(d, f"echo {mark} > {path}")
    for i in range(20):
        _out(d, ["ls", "pwd", "whoami", "id", "uname -a", "date"][i % 6])
    got = _out(d, f"cat {path}")
    d.close()
    return mark in got


def b3_reconnect_restart(dbfile, tag, l1=True, persist=True):
    mark = "m" + uuid.uuid4().hex[:8]
    path = f"/root/b3-{tag}.txt"
    s1 = StateStore(dbfile if persist else ":memory:")
    d1 = _disp("10.0.0.3", s1, f"b3a-{tag}", l1=l1)
    _out(d1, f"echo {mark} > {path}")
    d1.close()
    # reconnect: new session. With per-IP state ON, a reconnecting IP shares the
    # store; with it OFF (ablation) each session gets a fresh (empty) store.
    s_rc = s1 if persist else StateStore(":memory:")
    d2 = _disp("10.0.0.3", s_rc, f"b3b-{tag}", l1=l1)
    reconnect = mark in _out(d2, f"cat {path}")
    d2.close()
    # restart: a brand-new store process. ON = same DB file (persists); OFF = fresh.
    s2 = StateStore(dbfile) if persist else StateStore(":memory:")
    d3 = _disp("10.0.0.3", s2, f"b3c-{tag}", l1=l1)
    restart = mark in _out(d3, f"cat {path}")
    d3.close()
    return reconnect, restart


def b4_isolation(store, tag):
    mark = "m" + uuid.uuid4().hex[:8]
    path = f"/root/b4-{tag}.txt"
    # overlay isolation: IP A writes a file; IP B must not see it
    da = _disp("10.0.0.10", store, f"b4a-{tag}", l4=lambda s, u: f"A-{mark}")
    _out(da, f"echo {mark} > {path}")
    _out(da, "frobnicate42")                 # L4-answered -> memo'd for IP A as A-<mark>
    da.close()
    db = _disp("10.0.0.11", store, f"b4b-{tag}", l4=lambda s, u: f"B-{mark}")
    other = _out(db, f"cat {path}")
    overlay_iso = mark not in other
    # memo isolation: IP B's answer must be its own, never IP A's memo
    bview = _out(db, "frobnicate42")
    memo_iso = (f"A-{mark}" not in bview)
    db.close()
    return overlay_iso, memo_iso


def identity_stable(store, tag, l1=True):
    vals = {c: set() for c in ("uname -a", "hostname", "id")}
    for s in range(3):
        d = _disp("10.0.0.20", store, f"id-{tag}-{s}", l1=l1)
        for c in vals:
            vals[c].add(d.dispatch(c)[0].strip())
        d.close()
    return all(len(v) == 1 for v in vals.values())


def obfuscated_identity_ok(store, tag, l1=True):
    """L1 governs identity hidden in substitution/pipe. With L1 on this is
    answered deterministically from the bundle; with L1 off it leaks to the
    engine/LLM. Scored against the bundle's true hostname."""
    hn = BUNDLE.identity.hostname
    d = _disp("10.0.0.21", store, f"obf-{tag}", l1=l1,
              l4=lambda s, u: "llm-guess-" + uuid.uuid4().hex[:4])
    a = d.dispatch("echo $(hostname)")[0]
    b = d.dispatch("cat /etc/shadow | head -1")[0]
    d.close()
    # obfuscated hostname must resolve to the real one; shadow-via-pipe must be
    # permission-gated deterministically (never an LLM guess).
    return (hn in a) and ("Permission denied" in b or "root:" in b or "No such" in b)


def run_full(trials=10):
    RAW.write_text("", encoding="utf-8")
    agg = {k: {"pass": 0, "fail": 0} for k in
           ("B1_chain", "B2_write_read", "B3_reconnect", "B3_restart",
            "B4_overlay_iso", "B4_memo_iso", "identity")}
    tmp = Path(tempfile.mkdtemp(prefix="claimC-"))
    for t in range(trials):
        s = StateStore(str(tmp / f"state_{t}.db"))
        row = {"trial": t}
        row["B1_chain"] = b1_chain(s, f"{t}")
        row["B2_write_read"] = b2_write_20_read(s, f"{t}")
        rc, rs = b3_reconnect_restart(str(tmp / f"b3_{t}.db"), f"{t}")
        row["B3_reconnect"], row["B3_restart"] = rc, rs
        oi, mi = b4_isolation(s, f"{t}")
        row["B4_overlay_iso"], row["B4_memo_iso"] = oi, mi
        row["identity"] = identity_stable(s, f"{t}")
        for k in agg:
            agg[k]["pass" if row[k] else "fail"] += 1
        with RAW.open("a", encoding="utf-8") as f:
            f.write(json.dumps(row) + "\n")
        print("trial", t, {k: row[k] for k in row if k != "trial"}, flush=True)
    (OUT / "claimC_summary.json").write_text(json.dumps(agg, indent=2))
    print("SUMMARY", json.dumps(agg), flush=True)
    return agg


def run_ablation(trials=10):
    """Rerun B2/B3 + identity under (a) L1 off, (b) per-IP state off,
    (c) memo guard off, and report deltas vs the full system."""
    tmp = Path(tempfile.mkdtemp(prefix="claimC-abl-"))
    out = {}

    def rate(fn):
        ok = sum(1 for t in range(trials) if fn(t))
        return ok, trials

    # full baseline for the ablated metrics
    def full_b2(t):
        return b2_write_20_read(StateStore(str(tmp / f"f2_{t}.db")), f"f{t}")

    def full_b3(t):
        return b3_reconnect_restart(str(tmp / f"f3_{t}.db"), f"f{t}")[0]

    def full_obf(t):
        return obfuscated_identity_ok(StateStore(str(tmp / f"fo_{t}.db")), f"fo{t}", l1=True)

    def l1off_obf(t):
        return obfuscated_identity_ok(StateStore(str(tmp / f"lo_{t}.db")), f"lo{t}", l1=False)

    def stateoff_b3(t):
        return b3_reconnect_restart(str(tmp / f"so_{t}.db"), f"so{t}", persist=False)[0]

    # memo guard off: disable the per-IP memo so cross-session LLM answers are
    # not reused; approximated here by an L4 that would re-answer (no persistence
    # of unknown-command output across sessions). B3 of an UNKNOWN command.
    def memo_probe(disable):
        mark = "x" + uuid.uuid4().hex[:6]
        db = str(tmp / f"memo_{mark}.db")
        s = StateStore(db)
        d1 = _disp("10.0.9.1", s, "m1", l4=lambda sysm, u: f"OUT-{mark}")
        o1 = d1.dispatch("frobnicate42")[0]
        d1.close()
        if disable:
            s.memo_lookup = lambda ip, norm: None  # guard off
        d2 = _disp("10.0.9.1", s, "m2", l4=lambda sysm, u: f"OUT2-{mark}")
        o2 = d2.dispatch("frobnicate42")[0]
        d2.close()
        return o1.strip() == o2.strip()  # consistent across sessions?

    out["full"] = {
        "B2_write_read": rate(full_b2), "B3_reconnect": rate(full_b3),
        "obfuscated_identity": rate(full_obf),
        "memo_consistency": rate(lambda t: memo_probe(disable=False)),
    }
    out["L1_disabled"] = {"obfuscated_identity": rate(l1off_obf)}
    out["per_ip_state_disabled"] = {"B3_reconnect": rate(stateoff_b3)}
    out["memo_guard_disabled"] = {"memo_consistency": rate(lambda t: memo_probe(disable=True))}
    (OUT / "ablation.json").write_text(json.dumps(out, indent=2))
    print("ABLATION", json.dumps(out), flush=True)
    return out


if __name__ == "__main__":
    run_full(int(sys.argv[1]) if len(sys.argv) > 1 else 10)
    run_ablation(int(sys.argv[1]) if len(sys.argv) > 1 else 10)
