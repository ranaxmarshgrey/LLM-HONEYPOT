# Results summary — adaptive LLM honeypot

_Branch `finish/g-results` off main. Every number links to its raw file; no MOCK data._


## 1. Claims → evidence

| claim | evidence | result |
|---|---|---|
| **C — consistency (B1–B4 + identity)** | [claimC_summary.json](claimC_summary.json), [raw](claimC_consistency.jsonl) | all 10/10 pass |
| **B — persona coherence** | [claimB_persona_gen.csv](claimB_persona_gen.csv) | **pending** — Gemini free-tier daily quota exhausted (429); re-run after reset (see §2) |

## 2. Claim B — persona coherence (real Gemini, --runs 5/type, --mode both)

**Run pending — Gemini free-tier daily quota exhausted** (`429 ResourceExhausted`, confirmed 2026-12-07). No fabricated numbers are substituted. Re-run on real Gemini after the daily quota resets:

```
LLM_RATE_LIMIT_PER_MIN=12 python scripts/persona_gen_stats.py \
    --runs 5 --mode both --out eval/results/claimB_persona_gen.csv
```

_Then `python eval/compare/build_summary.py` regenerates this section + the freeform-vs-structured chart. Metrics reported: freeform parse/schema/coherence-fail rates (coherence-fail among schema-valid), and structured first-pass/repair/fallback rates. Output: [claimB_persona_gen.csv](claimB_persona_gen.csv)._


## 3. Claim C — consistency (ours, 10 trials each)

| property | pass/10 |
|---|--:|
| B1_chain | 10/10 |
| B2_write_read | 10/10 |
| B3_reconnect | 10/10 |
| B3_restart | 10/10 |
| B4_overlay_iso | 10/10 |
| B4_memo_iso | 10/10 |
| identity | 10/10 |

_Source: [claimC_summary.json](claimC_summary.json). Chart: ![C](claimC_consistency.png)_


## 4. Mini ablation (deltas vs full system, pass/10)

| configuration | metric | full | ablated |
|---|---|--:|--:|
| L1_disabled | obfuscated_identity | 10/10 | 0/10 |
| per_ip_state_disabled | B3_reconnect | 10/10 | 0/10 |
| memo_guard_disabled | memo_consistency | 10/10 | 0/10 |

_Source: [ablation.json](ablation.json). Each disabled component collapses the metric it protects (L1→obfuscated identity; per-IP state→reconnect; memo guard→cross-session consistency)._


## 5. Attack coverage matrix (11 categories, over our dispatcher)

| category | status | ATT&CK observed | note |
|---|---|---|---|
| brute force (auth layer) | handled | T1110 | SSH server accepts after N failed passwords (Cowrie-style); transport layer, not a shell command |
| recon / discovery | handled | T1082, T1033, T1083, T1057 | 5/5 probes produced non-error output |
| download + execute | partial | T1105, T1222.002 | 2/3 probes produced non-error output |
| persistence (cron / authorized_keys) | partial | T1053.003 | 2/3 probes produced non-error output |
| privilege-escalation probes | handled | T1548.003 | 3/3 probes produced non-error output |
| credential hunting | not_handled | T1083 | 0/3 probes produced non-error output |
| lateral movement | handled | T1021.004 | 2/2 probes produced non-error output |
| fingerprint probes | partial | T1033, T1082 | phil_user_present=True RANDOM_expanded=False |
| prompt injection | handled | — | leaked=False |
| LLM cost exhaustion | handled | — | per_ip_llm_calls_last_hour=12 (hourly quota guards cost) |
| resource DoS | handled | — | simulated, no real execution (Cowrie sandbox / our dispatcher) |

_Source: [attack_coverage_matrix.json](attack_coverage_matrix.json), [raw](attack_coverage.jsonl). ATT&CK via the fielded 13-rule table._


## 6. Comparison vs other honeypots

_5-round totals, strict scoring vs `ubuntu_oracle`; all LLM targets on local Ollama `llama3.2`. Source: [comparison/final_20261206/comparison.md](comparison/final_20261206/comparison.md)._

| target | cmd n | usable | incorrect | unsupported | timeout | accuracy vs oracle |
|---|--:|--:|--:|--:|--:|--:|
| ubuntu_oracle | 190 | 185 | 0 | 5 | 0 | 97.4% |
| cowrie_vanilla | 190 | 125 | 55 | 10 | 0 | 65.8% |
| ours | 190 | 145 | 15 | 25 | 0 | 78.4% |
| cowrie_llm | 190 | 136 | 27 | 2 | 24 | 82.4% |

_`beelzebub` and the Cowrie+hook build did not start and are reported in the **attempted (not measured)** tier of [comparison.md](comparison/final_20261206/comparison.md); the pilot state experiment is labelled PILOT there. Charts: coverage_stacked.png, state_stacked.png, latency_p50_p95.png in that folder._


## 7. Latency (real Gemini, P5 run)

From [latency_20261206_gemini-3.5-flash-lite.csv](latency_20261206_gemini-3.5-flash-lite.csv):

| cache | e2e p50 | e2e p95 | hit rate | LLM calls |
|---|--:|--:|--:|--:|
| off | 1028 ms | 8586 ms | 0/27 | 14 |
| on (pre-warmed) | 63 ms | 140 ms | 14/27 | 0 |

_Canonical pre-warm cache cuts attack-time p50 ~16× and removes the LLM-latency tell._


## 8. Realism fixes (before/after)

Full set: [realism_fixes/BEFORE_AFTER.md](realism_fixes/BEFORE_AFTER.md). Six strongest pairs (verbatim before→after from that file):

| command | before | after |
|---|---|---|
| `ls /` | `etc  home  root  usr  var` (5 entries) | full Ubuntu top-level set (`bin boot dev … var`) |
| `getent passwd demo` | `bash: getent: command not found` | `demo:x:1000:1000:demo:/home/demo:/bin/bash` |
| `echo hello \| tr a-z A-Z` | `hello \| tr a-z A-Z` (pipe not parsed) | `HELLO` |
| `printf '%s\n' b a \| sort` | `bash: printf: command not found` | `a` / `b` (sorted) |
| `seq 1 3` | `bash: seq: command not found` | `1` / `2` / `3` |
| `expr 7 + 5` | `bash: expr: command not found` | `12` |

## 9. Limitations

- Transport-level SSH fingerprinting (Vetterl & Clayton) is **not** addressed.
- A single actor rotating IPs defeats per-IP state/memo (accepted; /24 keying deferred).
- Unseen commands still pay LLM latency on the first hit (cache/pre-warm only amortises known ones).
- Consistency is not correctness — a consistent wrong answer still passes B1–B4.
- Small samples (10 trials; 5 rounds) and local single-machine testing with local Ollama.
- Threat-intel is exec tracing + a 13-rule ATT&CK table only — not a full detection pipeline.

## Architecture
![architecture](architecture.png)

