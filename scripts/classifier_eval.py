#!/usr/bin/env python3
"""Classifier evaluation (P6 part 5).

Replays labelled sessions from eval/labelled/*.jsonl through the SessionClassifier
and reports a confusion matrix, per-label precision/recall, and the AI-agent
canary false-positive rate on human-labelled sessions.

Session line format (JSON):
  {"label": "scripted_bot|interactive|scanner|llm_agent_suspect",
   "channel": "interactive|exec",
   "backspaces": 0,
   "commands": [["ls -la", 0.3], ["wget http://x", 0.4], ...]}   # [raw, dt_seconds]

Labelled data is SYNTHETIC unless noted; record human/LLM-agent sessions with
scripts/record_human_session.py and scripts/llm_agent_attacker.py.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from honeypot import canary
from honeypot.classifier import LABELS, SessionClassifier

_LABELLED = PROJECT_ROOT / "eval" / "labelled"


def _predict(session: dict) -> str:
    t = {"v": 0.0}
    clk = lambda: t["v"]
    c = SessionClassifier(clock=clk)
    channel = session.get("channel", "interactive")
    for raw, dt in session.get("commands", []):
        t["v"] += float(dt)
        c.observe(raw, channel=channel, canary=canary.triggered(raw))
    for _ in range(int(session.get("backspaces", 0))):
        c.note_backspaces(1)
    return c.classify()


def load_sessions(path=None):
    d = Path(path) if path else _LABELLED
    sessions = []
    for f in sorted(d.glob("*.jsonl")):
        for line in f.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                sessions.append(json.loads(line))
    return sessions


def evaluate(sessions):
    confusion = defaultdict(lambda: defaultdict(int))  # true -> pred -> n
    for s in sessions:
        confusion[s["label"]][_predict(s)] += 1

    print(f"sessions: {len(sessions)}")
    labels_seen = sorted({s["label"] for s in sessions})
    present = set(labels_seen) | {p for t in confusion for p in confusion[t]}
    cols = [l for l in LABELS if l in present]

    print("\nconfusion matrix (rows=true, cols=pred):")
    print("  " + " ".join(f"{c[:10]:>10}" for c in cols) + "   | true")
    for t in cols:
        row = confusion.get(t, {})
        print("  " + " ".join(f"{row.get(c,0):>10}" for c in cols) + f"   | {t}")

    print("\nper-label precision / recall:")
    for lab in cols:
        tp = confusion[lab][lab]
        fp = sum(confusion[t][lab] for t in cols if t != lab)
        fn = sum(confusion[lab][p] for p in cols if p != lab)
        prec = tp / (tp + fp) if (tp + fp) else float("nan")
        rec = tp / (tp + fn) if (tp + fn) else float("nan")
        print(f"  {lab:<18} precision={prec:.2f} recall={rec:.2f} (tp={tp} fp={fp} fn={fn})")

    humans = [s for s in sessions if s["label"] == "interactive"]
    if humans:
        canary_fp = sum(1 for s in humans if _predict(s) == "llm_agent_suspect")
        print(f"\ncanary false-positive rate on human sessions: {canary_fp}/{len(humans)}")
    else:
        print("\ncanary FP rate: N/A (no human-labelled sessions yet)")

    missing = [l for l in LABELS if l not in labels_seen]
    if missing:
        print(f"\nMISSING labelled categories (record these): {missing}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=None)
    args = ap.parse_args(argv)
    sessions = load_sessions(args.dir)
    if not sessions:
        print("no labelled sessions found in eval/labelled/*.jsonl")
        return 0
    evaluate(sessions)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
