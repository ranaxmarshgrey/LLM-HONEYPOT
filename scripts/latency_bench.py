#!/usr/bin/env python3
"""Latency harness (P5).

Replays a command list through the honeypot in-process AND over an SSH loopback
connection, in two modes:

    cache_off          fresh canonical cache (nothing pre-warmed)
    cache_on           canonical cache pre-warmed from the corpus first

Reports, per mode: per-layer p50/p95 (grouped by the handler that answered),
end-to-end p50/p95, cache/memo hit rate, and the number of LLM calls. Writes
eval/results/latency_<date>_<model>.csv.

Run with a REAL API key for meaningful L4/pre-warm numbers. Without one (or with
--no-llm) it uses a fast deterministic mock, and the CSV model column is
``mock`` so such runs are unmistakable.
"""
from __future__ import annotations

import argparse
import csv
import os
import sys
import time
from datetime import date
from pathlib import Path
from statistics import median

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

try:
    from dotenv import load_dotenv
    load_dotenv(PROJECT_ROOT / ".env")
except Exception:
    pass

from event_logging.session_logger import SessionLogger
from honeypot.cowrie_hook import HoneypotCommandDispatcher
from honeypot.prewarm import load_corpus, prewarm
from honeypot.state_store import StateStore
from persona.generator import GenInput, default_llm, generate_bundle, load_bundle

FIELDS = ["transport", "cache", "layer", "count", "p50_ms", "p95_ms"]


def _pct(vals, q):
    if not vals:
        return 0.0
    s = sorted(vals)
    k = max(0, min(len(s) - 1, int(round(q * (len(s) - 1)))))
    return round(s[k], 2)


class _Counter:
    def __init__(self, fn):
        self.fn, self.n = fn, 0

    def __call__(self, s, u):
        self.n += 1
        return self.fn(s, u)


def _mock_llm(system, user):
    return "simulated deterministic output for latency benchmark\nline two"


def _commands(path):
    return [c for c, _src in load_corpus(path)]


def _run_inproc(bundle, commands, cache_on, base_llm):
    store = StateStore(":memory:")
    llm = _Counter(base_llm)
    if cache_on:
        prewarm(bundle, store, llm, corpus_path=None)  # default corpus
    llm.n = 0  # count only replay-time calls
    d = HoneypotCommandDispatcher("bench", "198.51.100.5", persona_name="x",
                                  bundle=bundle, session_logger=SessionLogger(),
                                  deployment_epoch=1_799_000_000, state_store=store,
                                  l4_llm=llm)
    per_layer = {}
    e2e = []
    hits = 0
    for cmd in commands:
        t0 = time.perf_counter()
        _out, source = d.dispatch(cmd)
        dt = (time.perf_counter() - t0) * 1000
        per_layer.setdefault(source, []).append(dt)
        e2e.append(dt)
        if source in ("cache", "memo"):
            hits += 1
    return per_layer, e2e, hits, llm.n


def _run_ssh(bundle_path, commands, cache_on):
    """Best-effort SSH-loopback e2e timing. Returns (e2e_list) or None."""
    try:
        import paramiko  # noqa: F401
    except Exception:
        return None
    import socket
    import subprocess
    env = dict(os.environ)
    env["HONEYPOT_PERSONA_BUNDLE"] = str(bundle_path)
    db = str(PROJECT_ROOT / "event_logging" / "logs" / "bench_state.db")
    Path(db).unlink(missing_ok=True)
    env["HONEYPOT_STATE_DB"] = db
    if cache_on:
        subprocess.run([sys.executable, str(PROJECT_ROOT / "scripts" / "persona_cli.py"),
                        "cache", "prewarm", "--bundle", str(bundle_path), "--db", db],
                       env=env, cwd=str(PROJECT_ROOT), capture_output=True)
    port = 2299
    srv = subprocess.Popen([sys.executable, str(PROJECT_ROOT / "scripts" / "ssh_server.py"),
                            "--host", "127.0.0.1", "--port", str(port)],
                           env=env, cwd=str(PROJECT_ROOT),
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close()
                break
            except OSError:
                time.sleep(0.2)
        import paramiko
        cli = paramiko.SSHClient()
        cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        cli.connect("127.0.0.1", port=port, username="root", password="x",
                    allow_agent=False, look_for_keys=False, timeout=5)
        e2e = []
        for cmd in commands:
            t0 = time.perf_counter()
            _in, out, _err = cli.exec_command(cmd, timeout=10)
            out.read()
            e2e.append((time.perf_counter() - t0) * 1000)
        cli.close()
        return e2e
    except Exception:
        return None
    finally:
        srv.terminate()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="latency benchmark")
    ap.add_argument("--bundle", default=None, help="persona.json (else generated from --type)")
    ap.add_argument("--type", default="web_server")
    ap.add_argument("--commands", default=None, help="command file (default: prewarm corpus)")
    ap.add_argument("--transport", default="both", choices=["inproc", "ssh", "both"])
    ap.add_argument("--no-llm", action="store_true")
    ap.add_argument("--out", default=None)
    args = ap.parse_args(argv)

    if args.bundle:
        bundle = load_bundle(args.bundle)
        bundle_path = args.bundle
    else:
        bundle = generate_bundle(GenInput(args.type, seed=7, org="Acme"), llm=None)
        from persona.generator import write_bundle
        bundle_path = PROJECT_ROOT / "personas" / "generated" / "bench_bundle.json"
        write_bundle(bundle, bundle_path)

    base_llm = None if args.no_llm else default_llm()
    model = "mock" if base_llm is None else os.environ.get("GEMINI_MODEL", "llm")
    if base_llm is None:
        base_llm = _mock_llm
    commands = _commands(args.commands)

    rows = []
    summary = []
    for cache_on in (False, True):
        cache = "on" if cache_on else "off"
        if args.transport in ("inproc", "both"):
            per_layer, e2e, hits, calls = _run_inproc(bundle, commands, cache_on, base_llm)
            for layer, vals in sorted(per_layer.items()):
                rows.append({"transport": "inproc", "cache": cache, "layer": layer,
                             "count": len(vals), "p50_ms": _pct(vals, .5), "p95_ms": _pct(vals, .95)})
            rows.append({"transport": "inproc", "cache": cache, "layer": "END_TO_END",
                         "count": len(e2e), "p50_ms": _pct(e2e, .5), "p95_ms": _pct(e2e, .95)})
            summary.append(f"inproc/{cache}: e2e p50={_pct(e2e,.5)}ms p95={_pct(e2e,.95)}ms "
                           f"hit_rate={hits}/{len(commands)} llm_calls={calls}")
        if args.transport in ("ssh", "both"):
            e2e = _run_ssh(bundle_path, commands, cache_on)
            if e2e:
                rows.append({"transport": "ssh", "cache": cache, "layer": "END_TO_END",
                             "count": len(e2e), "p50_ms": _pct(e2e, .5), "p95_ms": _pct(e2e, .95)})
                summary.append(f"ssh/{cache}: e2e p50={_pct(e2e,.5)}ms p95={_pct(e2e,.95)}ms")
            else:
                summary.append(f"ssh/{cache}: skipped (paramiko/port unavailable)")

    out_path = Path(args.out) if args.out else (
        PROJECT_ROOT / "eval" / "results" / f"latency_{date.today():%Y%m%d}_{model.replace('/','-')}.csv")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS)
        w.writeheader()
        for r in rows:
            w.writerow(r)
        fh.write(f"# model={model} commands={len(commands)}\n")
        for line in summary:
            fh.write(f"# {line}\n")
    print(f"wrote {out_path}  (model={model})")
    for line in summary:
        print("  " + line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
