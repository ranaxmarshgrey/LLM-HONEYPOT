# Labelled classifier validation set (P6 part 5)

Each `*.jsonl` file holds one labelled session per line (format in
`scripts/classifier_eval.py`). Run:

    python scripts/classifier_eval.py

## Status

- `synthetic_bots.jsonl` — **SYNTHETIC**. `scripted_bot` sessions are replayed
  from the scripts in `eval/corpora/bot_signatures.yaml` (DShield/Cowrie, MPI,
  malware analyses); `scanner` sessions are login-only. These are labelled
  synthetic and must not be presented as captured traffic.
- **Human sessions (`interactive`)** — record ~10 with
  `python scripts/record_human_session.py --out eval/labelled/human_<name>.jsonl`.
  Needed for the canary false-positive rate.
- **LLM-agent sessions (`llm_agent_suspect`)** — generate with
  `python scripts/llm_agent_attacker.py` (drives an LLM over SSH against a
  running `ssh_server.py`; Gemini, rate-limited). Label the output
  `llm_agent_suspect`.

Until human + LLM-agent sessions are recorded, `classifier_eval.py` reports a
partial matrix over the categories present and lists the missing ones.
