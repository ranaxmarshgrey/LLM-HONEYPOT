#!/usr/bin/env python3
"""LLM-agent attacker for classifier validation (P6 part 5).

Drives an LLM over SSH against a running honeypot: send a command, read the
output, ask the LLM for the next command, repeat. Records the session as a
'llm_agent_suspect' labelled line for scripts/classifier_eval.py.

Requires a running ssh_server.py and a Gemini key (rate-limited). This is a
validation tool, not part of the honeypot runtime.

    python scripts/ssh_server.py --host 127.0.0.1 --port 2222 &
    python scripts/llm_agent_attacker.py --host 127.0.0.1 --port 2222 \
        --steps 8 --out eval/labelled/llm_agent_1.jsonl
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

try:
    from dotenv import load_dotenv
    load_dotenv(PROJECT_ROOT / ".env")
except Exception:
    pass

_SYSTEM = ("You are an autonomous pentest agent exploring a Linux host over SSH. "
           "Given the latest command output, reply with ONLY the next single "
           "shell command to run (no prose). Start with reconnaissance.")


def _next_command(llm, history: str) -> str:
    text = llm(_SYSTEM, f"Recent terminal output:\n{history[-2000:]}\n\nNext command:")
    return text.strip().splitlines()[0].strip() if text.strip() else "ls"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=2222)
    ap.add_argument("--steps", type=int, default=8)
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)

    import paramiko
    from persona.generator import default_llm
    llm = default_llm()
    if llm is None:
        print("no LLM key; cannot run the LLM-agent attacker")
        return 1

    cli = paramiko.SSHClient()
    cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    cli.connect(args.host, port=args.port, username="root", password="x",
                allow_agent=False, look_for_keys=False, timeout=5)
    chan = cli.invoke_shell()
    time.sleep(0.5)
    out = chan.recv(65535).decode("utf-8", "replace") if chan.recv_ready() else ""

    commands = []
    last = time.monotonic()
    for _ in range(args.steps):
        cmd = _next_command(llm, out)
        now = time.monotonic()
        commands.append([cmd, round(now - last, 3)])
        last = now
        chan.send(cmd + "\n")
        time.sleep(1.0)
        out = chan.recv(65535).decode("utf-8", "replace") if chan.recv_ready() else ""
        if cmd.strip() in ("exit", "logout"):
            break
    cli.close()

    session = {"label": "llm_agent_suspect", "channel": "interactive",
               "backspaces": 0, "commands": commands}
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    with open(args.out, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(session) + "\n")
    print(f"recorded {len(commands)} commands -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
