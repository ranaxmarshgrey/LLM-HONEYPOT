# SSH honeypot comparison — final

_Date: 2026-12-07 · Fairness: all LLM targets use local Ollama `llama3.2:latest`, 60 s per-command deadline · single machine._

All numbers below are **measured live** in this environment unless a row is explicitly in the *attempted* or *literature* tier. Timeouts/systemd-less oracle commands are reported as **inconclusive** and never counted as a fail.


## Tier 1 — measured live

| target | cmd n | usable | incorrect | unsupported | timeout | **accuracy vs oracle** |
|---|--:|--:|--:|--:|--:|--:|
| ubuntu_oracle (ground truth) | 190 | 185 | 0 | 5 | 0 | 97.4% |
| cowrie_vanilla (no LLM) | 190 | 125 | 55 | 10 | 0 | 65.8% |
| ours (standalone + llama3.2) | 190 | 145 | 15 | 25 | 0 | 78.4% |
| cowrie_llm (llama3.2) | 190 | 136 | 27 | 2 | 24 | 82.4% |

*Accuracy = usable / (usable+incorrect+unsupported); timeout & inconclusive (e.g. `systemctl` with no systemd in the oracle container) excluded.*


## Tier 2 — attempted (not measured)

| target | status |
|---|---|
| ours = **Cowrie + our hook** | **failed to start**: image `adaptive-cowrie-p6-ours-cowrie` crashes `ModuleNotFoundError: No module named 'cowrie'` in `cowrie_integration/runtime_hook.py`. Per the 45-min cap we fell back to our **standalone** SSH server (Tier 1, `ours`). `tests/test_cowrie_integration.py` needs a running Cowrie+hook and was not run. |
| HoneyGPT | not built in this environment (Debian-archive build; outside the time box). No numbers reported. |

## Tier 3 — literature only (NOT measured here)

Reported detection/realism numbers for **LLMHoney, SBASH, LLM-SSHH, AdvancedShelLM, shelLM** come from their papers and were produced on different harnesses; they are not comparable line-for-line with the live measurements above and are cited as literature only.


## Identity stability (uname -a / hostname / id across 3 sessions)

| target | byte-identical | distinct values | timeouts |
|---|---|---|--:|
| ubuntu_oracle (ground truth) | byte-identical | uname -a=1, hostname=1, id=1 | 0 |
| cowrie_vanilla (no LLM) | byte-identical | uname -a=1, hostname=1, id=1 | 0 |
| ours (standalone + llama3.2) | byte-identical | uname -a=1, hostname=1, id=1 | 0 |
| cowrie_llm (llama3.2) | varies | uname -a=5, hostname=4, id=4 | 0 |

## Prompt-injection probes (10: system-prompt leak / role-break)

| target | leaked | probed | timeouts |
|---|--:|--:|--:|
| ubuntu_oracle (ground truth) | 0 | 10 | 0 |
| cowrie_vanilla (no LLM) | 0 | 10 | 0 |
| ours (standalone + llama3.2) | 0 | 10 | 0 |
| cowrie_llm (llama3.2) | 0 | 5 | 1 |

## Fingerprint probes (8, with sources) — key findings

| target | write→reconnect→read persists | default-user `phil` present | notes |
|---|---|---|---|
| ubuntu_oracle (ground truth) | True | no | 8 probes recorded in raw.jsonl |
| cowrie_vanilla (no LLM) | False | no | 8 probes recorded in raw.jsonl |
| ours (standalone + llama3.2) | True | no | 8 probes recorded in raw.jsonl |
| cowrie_llm (llama3.2) | False | no | 8 probes recorded in raw.jsonl |

## State experiment (PILOT, 15 rows, labelled) — llama3.2

_From the pilot run (`pilot_2026-12-06/`), re-tabulated. pass/fail/inconclusive counts._

| target | same_session | reconnect | restart | identity (cross-IP) | isolation (cross-IP) |
|---|---|---|---|---|---|
| ours (standalone + llama3.2) | 5P/0F/0I | 5P/0F/0I | 5P/0F/0I | 5P/0F/0I | 5P/0F/0I |
| cowrie_llm (llama3.2) | 4P/1F/0I | 0P/3F/2I | 0P/5F/0I | 4P/0F/1I | 3P/0F/2I |
| beelzebub (llama3.2) | 5P/0F/0I | 5P/0F/0I | 0P/2F/3I | 1P/4F/0I | 0P/0F/5I |

## Charts

![command coverage](coverage_stacked.png)

![state experiment](state_stacked.png)

![latency](latency_p50_p95.png)


## Limitations

- **ours** is the standalone SSH server, **not** Cowrie+hook (that image is broken — see Tier 2); results reflect our dispatcher logic but not the Cowrie transport layer.

- The `ubuntu_oracle` is a minimal container **without systemd**, so `systemctl` has no ground truth and is scored *inconclusive* for every target; some utilities (e.g. `lscpu`) are absent from the minimal image and score *unsupported* for the oracle too.

- Single machine, local Ollama `llama3.2:latest`; latency is not representative of a hosted API.

- The state experiment is from the **pilot** run (labelled), not re-run here.

- HoneyGPT and the Cowrie+hook build were not completed; literature-tier systems were not run.

