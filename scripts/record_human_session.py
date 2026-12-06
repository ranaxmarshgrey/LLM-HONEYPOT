#!/usr/bin/env python3
"""Record a human session for classifier validation (P6 part 5).

Type shell commands at the prompt as you would against a real box; inter-command
timing is captured. End with 'exit'. Writes one labelled 'interactive' session
line (JSONL) suitable for scripts/classifier_eval.py.

    python scripts/record_human_session.py --out eval/labelled/human_alice.jsonl

Backspaces aren't captured through line-based stdin; pass --backspaces N to
record roughly how many corrections you made (humans make some; bots make none).
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--backspaces", type=int, default=2)
    args = ap.parse_args(argv)

    print("Type commands (one per line). 'exit' to finish.")
    commands = []
    last = time.monotonic()
    first = True
    while True:
        try:
            raw = input("$ ")
        except EOFError:
            break
        now = time.monotonic()
        dt = 0.0 if first else round(now - last, 3)
        first = False
        last = now
        if raw.strip() in ("exit", "logout", "quit"):
            break
        if raw.strip():
            commands.append([raw, dt])

    session = {"label": "interactive", "channel": "interactive",
               "backspaces": args.backspaces, "commands": commands}
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(session) + "\n")
    print(f"recorded {len(commands)} commands -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
