# Persona Redesign: Prior-Art Research and Detailed Plan

**Version:** v1 · 2026-12-06
**Builds on:** `plans/next_presentation_plan.md` (section D), `research/unified_matrix_v1.1.md`
**Status:** for team review. Nothing gets implemented until the decisions in §8 are made.

---

## 0. TL;DR

1. **Every individual piece of the redesign already exists in someone else's work.** These pieces are:
   - an operator-chosen persona
   - an environment the LLM generates before deployment
   - immutable identity with a validator
   - state that persists across sessions
   - a response cache
   - ATT&CK mapping

   The closest single match is **LLM-SSHH (2026)**. Its identity is immutable, a validator checks every response against state, and identity commands always return the output they gave the first time. That is almost exactly our runtime model. (§1)
2. So **the mechanism itself can't be our novelty claim.** If we present it as new, a reviewer who knows LLM-SSHH or AdvancedShelLM will take the claim apart.
3. What we *can* defend is a **system plus evaluation contribution**, made of three parts:
   - **(a)** One open Cowrie-based system that puts the strongest known patterns together. The 2025 SoK says no comprehensive open-source implementation of its canonical architecture exists.
   - **(b)** A coherence validator that checks the generated persona bundle as a whole, before deployment.
   - **(c)** The first systematic, measured test of consistency at all four boundaries (B1–B4), plus a comparison run under one harness. In our own matrix, **no inspected system reports a systematic cross-session (B3) test.**
4. The research changes the original section D in 9 places. The full list is in §3; the biggest are:
   - "LLM writes content, code writes structure"
   - a deterministic identity and privilege layer the LLM never sees
   - a write-back layer for facts the LLM invents
   - a state-aware cache key
   - a time model in which the persona is frozen but the clock keeps running
   - responses pre-generated at deploy time to hide LLM latency
5. Add-ons worth building, ranked in §4. Top three: **per-session honeytokens**, **pre-warmed response cache**, **AI-agent attacker canary**.

---

## 1. Prior art, component by component

| # | Our component | Who already does it | What they do | What we borrow | What is left for us |
|---|---|---|---|---|---|
| 1 | Operator picks the persona | **Beelzebub** (open source, Go) | One YAML file per service, with a persona prompt and an optional LLM backend | The idea of a low-code operator config | They configure a **prompt**. We configure a **type**, which expands into structured, validated state |
| | | **HoneyGPT** | For mining attackers, the environment is configured to look like a high-performance server | Matching the persona to what attackers want | — |
| | | **VelLMes** | A "personality prompt" for each service; persona fixed per service | — | — |
| 2 | LLM generates the environment before deployment | **shelLM** | The LLM creates file structure and contents, but **on demand at runtime** | — | Ours is generated before deployment and checked |
| | | **honeyfs** (PoC) | GPT-3.5 generates a fake FS for Cowrie. No validation; not meant for production | — | Validation, schema, integration |
| | | **Benedetti thesis (Bologna)** | Llama 3.1 writes **only variables** that get injected into a pre-validated template. A validator sends errors back to the LLM for correction | **The pattern: the LLM fills slots, a validator loops** | Persona coherence across artifacts |
| | | **PARALLAX** (Nikiforakis, eCrime 2025) | An LLM replaces sensitive data with realistic synthetic data in web honeypot clones | Realism of the synthetic data | — |
| 3 | Frozen identity, validator, consistent identity output | **LLM-SSHH** (MDPI 2026), **the closest twin** | State is S = (F, C, M). M (hostname, kernel, OS) is immutable and initialised from profile templates or LLM defaults. A validator accepts or rejects each response. `uname`, `hostname` and `date` are cached on first output. Validated outputs update the state. Detection rate 0.150, vs 0.45–0.63 for shelLM, LLMHoney and others. Ablation: without state, 0.622; without validator, 0.322 | **Its validator rule classes and its ablation-style evaluation** | Its initial state is a *minimal baseline*, and it is tested only within single sessions. It reports no B3/B4 tests |
| 4 | State that persists across sessions and attackers | **AdvancedShelLM** (2026) | A JSON FS that a Manager LLM patches. Changes are visible to concurrent and **returning attackers**. The Manager also handles simulated time | Simulated time; shared FS | They don't report a designed B3 test. Our matrix marks theirs as a case study only |
| 5 | Response cache | **HoneyGPT** (815-entry exact cache), **Galah** (cache per port, SQLite) | Exact-match caches | Exact cache as the baseline | A **state-aware** key (§3.8) |
| 6 | Security commands handled deterministically | **MDPI 2026 backend benchmark** | 33 of 42 commands handled deterministically, byte-identical across all models. One model leaked its system prompt verbatim. Pipes let privileged commands slip past to the LLM. LLM latency was 1–13 s. The backend could be identified from one response 71% of the time | **Denylist for privilege boundaries; anchored prompt-leak check; strip reasoning tags; pin facts in deterministic code** | — |
| 7 | ATT&CK mapping and human/bot classification | **Aalborg 2026 thesis**, **LogPrécis**, **arXiv 2512.05321** | Mapping commands to ATT&CK (retrieval from ATT&CK/Atomic Red Team plus re-ranking); an ML classifier for human vs automated sessions on Cowrie | Methods and validation approach | **Not novel.** It's a feature, not a claim |
| 8 | Does persona realism matter? | **Picky Attackers** (ACSAC 2017) | Bots ignore the environment. Humans run more commands on honeypots with realistic files | Justification for the persona's target audience | — |

**Bottom line:**
- Rows 1–7 all exist.
- Row 3 (LLM-SSHH) by itself covers most of our runtime model.
- Row 4 (AdvancedShelLM) covers cross-attacker persistence.

**Read in full before any novelty wording:** LLM-SSHH, AdvancedShelLM, and the MDPI benchmark.

---

## 2. What happens to the novelty claim

| Option | Claim | Survives review? |
|---|---|---|
| A | "We generate the persona at deploy time and freeze it" | ❌ LLM-SSHH, AdvancedShelLM, the Benedetti thesis and honeyfs already cover it |
| B | "Mechanism: a persona bundle that is checked for coherence across all its artifacts before it is used" | ⚠️ Plausible, but narrow. Needs a measured result (e.g. "the validator caught X% of LLM-generated bundles that would have contradicted themselves") |
| C | "Evaluation: the first measured consistency results across all four boundaries (B1–B4), plus a live comparison of the main LLM honeypots under one harness" | ✅ Strongest. Our matrix shows no system reports a systematic B3 test, and evaluation protocols differ too much to compare across papers (matrix O4, O7) |
| **Recommended: B + C** | "A Cowrie-based open implementation of the canonical LLM-honeypot architecture, with a persona that is validated for coherence and frozen before deployment, and the first measured B1–B4 consistency evaluation and single-harness comparison" | ✅ Honest. Every part can be measured |

This matches our principle that the claim should be narrow and grounded in data. It also turns the panel's question "what attacks does it survive?" into a measured table instead of an argument.

---

## 3. Revised design (detailed)

### 3.1 Changes from section D v0

| # | v0 said | Research says | Change |
|---|---|---|---|
| 1 | The LLM writes the whole bundle | LLMs break structure (the Benedetti thesis saw broken syntax and preambles) | **The LLM writes content; code writes structure** (§3.2) |
| 2 | Validate once, otherwise fall back to the template | Feeding validator errors back to the LLM works (Benedetti) | **Repair loop** of up to N retries, *then* fall back |
| 3 | Freeze everything | A frozen clock is a giveaway: uptime that never moves, logs that never grow | **Freeze identity, not time** (§3.6) |
| 4 | The LLM gets the persona as context | Privilege-sensitive commands sent to the LLM cause leaks and made-up output (MDPI) | **A deterministic identity and privilege layer the LLM never sees** (§3.7, L1) |
| 5 | (not covered) | Facts the LLM invents often aren't written back, so later commands contradict them (matrix O5) | **Facts write-back layer** (§3.9) |
| 6 | Cache key = command + cwd + overlay | Hashing the whole overlay means almost no cache hits | **State-aware key**: hash only the state the command reads (§3.8) |
| 7 | (not covered) | LLM latency of 1–13 s gives the honeypot away by timing (MDPI; SoK calls this unresolved) | **Pre-warm the cache at deploy time** for the most common commands (§4) |
| 8 | Fixed per deployment | Attackers write a file and look for it in a later session (MPI) | **Scoped state**: shared base, per-IP overlay with a TTL (§3.9) |
| 9 | ATT&CK mapper | Standard practice | Keep it, **cite it as standard, don't claim it** |

### 3.2 Principle: LLM writes content, code writes structure

| Artifact | Who produces it |
|---|---|
| Usernames, UIDs/GIDs, `/etc/passwd`, `/etc/group`, `/etc/shadow` (fake hashes) | **Code**, from the operator's input plus seeded randomness |
| Distro, kernel version, package list with versions | **Code**, from a catalog per server type, so versions always fit the distro |
| Services → ports → process entries → systemd units | **Code**, from the catalog |
| Hostname | Code (from operator input / pattern) |
| *Contents* of config files (nginx vhost, my.cnf, app .env) | **LLM**, with structure given by a template skeleton |
| Project folders, READMEs, notes, scripts, data files, CSVs | **LLM** |
| `.bash_history` | **LLM** writes it, then **code** checks it: every file mentioned must exist and every command must fit the persona |
| Crontab entries | LLM suggests, code checks (the scripts must exist, the syntax must be valid) |
| Log lines (auth.log, syslog, app logs) | Code generates them from templates with LLM-written messages; timestamps come from the time model |

This shrinks the validator's job, and makes most failures impossible from the start.

### 3.3 Persona bundle schema (draft)

```yaml
persona_version: 1
seed: <int>                        # reproducible generation
server_type: web_server | db_server | dev_workstation | file_server
identity:                          # IMMUTABLE (LLM-SSHH's "M")
  hostname, fqdn, distro, distro_version, kernel, arch, cpu_model, cores, mem_mb, disk_gb, timezone
time_model:
  install_epoch, last_boot_epoch, clock_skew_s
users: [ {name, uid, gid, home, shell, groups, sudo: bool, created_epoch} ]
network: {interfaces: [...], listening: [ {port, proto, service} ], routes, dns}
packages: [ {name, version} ]
services: [ {name, unit, port, process_cmdline, user, config_paths: [...]} ]
processes: [ {pid_class, user, cmdline, cpu_profile} ]   # pids assigned at runtime
cron: [ {user, schedule, command} ]
files:     # path → {mode, owner, mtime, size, content | content_ref}
honeytokens: [ {path, kind, template} ]                  # §4 add-on
provenance: {generator_model, prompt_hash, validator_version, repair_rounds, fallback_used}
content_hash: <sha256 of everything above>
```

### 3.4 Generation pipeline (offline, at setup)

```
G0 Operator input: server_type, org, hostname pattern, 1–3 usernames, optional interests
G1 Skeleton (code): identity, users, packages, services, network from the type catalog + seed
G2 Content plan (LLM): JSON list of folders and files with a one-line purpose each; no content yet
G3 Plan validation (code): paths legal, owners exist, count/size limits, nothing matches the denylist
G4 Content fill (LLM, one call per file or batch): the file content, given the skeleton as context
G5 Bundle validation (code), §3.5 → on fail: send errors back to G2/G4, max N rounds → template fallback
G6 Freeze: write persona.json + content_hash; load into FakeFS read-only
```
Offline means it doesn't matter how slow the LLM is. Setup can take a few minutes.

### 3.5 Validator rules (the core of option B)

| Class | Example rules | Where the rule comes from |
|---|---|---|
| Schema | Required fields, types, enum values | — |
| Referential integrity | Every user has a home folder; every service has its config file and process entry; every cron script exists; every file owner exists | LLM-SSHH structural checks, extended to the whole bundle |
| Linux plausibility | UIDs ≥ 1000 for humans; kernel version fits the distro; package versions are in that distro's archive; no two services on one port; shells listed in `/etc/shells` | SoK detection vector: "contents and posture mismatch" |
| History coherence | Every path in `.bash_history` exists, or is deleted later in the history; tools used are installed | AdvancedShelLM's Manager checks bash history coherence |
| Time | install ≤ created ≤ mtime ≤ last_boot ≤ now; spread out naturally (not all one second) | SoK: lack of "lived-in" content |
| Secret safety | No strings that look like live credentials (AWS `AKIA…`, PEM private keys, real API key formats) unless they are registered honeytokens | MDPI: model-invented security content |
| Giveaway scan | No "honeypot", "fake", "simulated", "AI", "LLM", "as an AI", and no prompt fragments in any content | MDPI anchored leak check |
| Cowrie defaults | No `phil` user, no default hostname `svr04`, no Cowrie default FS fingerprints | MPI: attackers probe Cowrie's default user |

Every failed rule gets logged into `provenance`. That log is our measurement for option B: "N bundles generated, X% failed on the first pass, distribution of failure classes, Y% fixed by the repair loop."

### 3.6 Time model: freeze identity, not the clock

- `uptime` = now − last_boot, so it keeps moving.
- `date` is real time plus skew, in the persona's timezone.
- `last` and `w` come from generated history, plus real sessions as they happen.
- Log tails grow from a deterministic generator seeded by (seed, hour bucket). Two attackers an hour apart see a plausible new line, and the same attacker inside one hour sees the same lines.
- File mtimes are frozen, except files the attacker touches (overlay).

### 3.7 Runtime routing (matches the SoK canonical architecture)

```
SSH (Cowrie transport/auth)
  → L0 Input filter: length cap, control chars, injection heuristics, pipe/operator splitter
  → L1 Deterministic identity & privilege layer:
       uname, hostname, id, whoami, /etc/shadow, sudo -l, passwd, /proc/*, ifconfig/ip …
       answered from persona.identity/users/network ONLY. The LLM never sees these commands,
       including when they're wrapped in pipes or `$(...)` (MDPI routing gap)
  → L2 FakeFS native handlers (ls, cd, cat, mkdir, rm, chmod, wget/curl via Cowrie real download)
       over: base persona ⊕ facts layer ⊕ per-IP overlay ⊕ session state
  → L3 Cache lookup (§3.8)
  → L4 LLM: prompt = persona summary + ONLY the slice the command needs (cwd listing, referenced files)
       → output validator (format checks; anchored prompt-leak check; strip reasoning tags;
         giveaway scan; consistency checks against FakeFS for ls/ps/netstat, as in LLM-SSHH)
       → reject → regenerate once → fallback "command not found"/generic error
       → accept → write new facts to the facts layer (§3.9) + cache
  → Trace record emitted at every layer (for the live view and evaluation)
```

### 3.8 Cache design

- **Key** = hash of:
  - normalised command (whitespace, flag order where it's safe)
  - cwd
  - **the read-set hash**: content hashes of only the paths and facts the command depends on
- **Scope:**
  - Commands that only read base state → **per-deployment** cache, so every attacker sees the same output.
  - Commands that depend on the overlay → **per-IP** cache.
- **Invalidation:** none needed. When the overlay changes, the read-set hash changes, so it becomes a new key automatically.
- **Pre-warm** (add-on 2): at setup, run the top-N commands from real attacker corpora through L4 and store the results.

### 3.9 State scopes

| Layer | Scope | Mutability | Example |
|---|---|---|---|
| Base persona | Deployment | Read-only | `/var/www/app/.env` |
| Facts layer | Deployment | Append-only; written only by L4 after validation | "`docker ps` showed containers web, redis" → later `docker ps` / `ps aux` agree |
| Per-IP overlay | Source IP (or /24), TTL e.g. 7 days | Attacker writes | `miner.sh` the attacker downloaded |
| Session state | Session | Mutable | cwd, env vars, history |

**Open risk with the facts layer:** one attacker's LLM-invented fact becomes canon for everyone. That's fine for consistency, but the validator has to stop anything "weird" from becoming canon (e.g., facts that contradict the identity layer).

### 3.10 Session classifier and ATT&CK mapper (no persona effect)

- **Features:**
  - inter-command timing (the LLM Agent Honeypot work flags responses under ~1.7 s as bot-like)
  - whether the command-sequence hash matches known bot scripts
  - session length
  - backspace/typo events
  - whether commands depend on earlier output
- **Labels:** `scanner` (login only), `scripted_bot`, `interactive`, `llm_agent_suspect` (add-on 3).
- **ATT&CK:** a rule table mapping normalised commands to technique IDs, built from ATT&CK and Atomic Red Team examples. Every rule is auditable, which deals with "where do the weights come from?"
- **Validation:** hand-label ~100 sessions (team majority vote), then report precision and recall. Without this it is another unverified number.

---

## 4. Add-on ideas (ranked)

| # | Idea | Why (evidence) | Cost | Call |
|---|---|---|---|---|
| 1 | **Honeytokens unique to each session** inside the persona (fake DB password in `.env`, AWS-style key in `~/.aws/credentials`, SSH key) | If an attacker reuses a token in a later session, from another IP, or against the honeypot's own fake DB/SSH, that links the sessions to one actor. Honeytoken tracking is established commercial practice (e.g. Rapid7 patent). It also gives an **attribution metric** no other LLM-honeypot paper in our matrix reports | Medium | **Do now** |
| 2 | **Pre-warmed cache** from real attacker command corpora | Hides the LLM latency fingerprint for most traffic (MDPI: 1–13 s; SoK: latency unresolved). Bots mostly send the same scripted commands (MPI), so hit rates should be high. **Measure it, don't assume** | Low | **Do now** |
| 3 | **AI-agent canary**: a harmless instruction-like string inside a persona file (e.g., a README note) | If the attacker's next command follows that string, it's a strong sign of an LLM agent. This is the LLM Agent Honeypot (Palisade) method. It labels a fast-growing attacker class | Low | **Do now** (label only, nothing else) |
| 4 | Deterministic L1 privilege layer + pipe-aware routing | Removes the main leak and fabrication risk (MDPI) | Medium | **Core**, not optional |
| 5 | Facts write-back layer | Closes the O5 gap; makes LLM answers stick | Medium | **Core** |
| 6 | Bundle variation between deployments (same type, different seed) | Stops cross-deployment fingerprinting ("every honeypot from this tool has /home/devops/project_alpha") | Low (the seed already exists) | Do now |
| 7 | LLM-judged detection rate (LLM-SSHH method) | Gives a number directly comparable with LLM-SSHH's 0.150 | Medium | Later (if time) |
| 8 | Fake internal network (fake `10.x` hosts in `/etc/hosts` and `known_hosts`, lateral `ssh` times out realistically) | Draws out lateral-movement intent | Medium | Later |
| 9 | Mid-session adaptation of any kind | The data says no (bots ignore the environment; humans are a minority); the panel also rejected it | — | **Skip** |
| 10 | RL/adaptive thresholds | No data to tune it; it adds weight-justification problems again | — | **Skip** |

**Known limitation to state up front:** transport-level fingerprinting of Cowrie's SSH stack (Vetterl & Clayton, "Bitter Harvest") is **not** fixed by any of this. Say so on the slides.

---

## 5. Implementation plan

Each step: build → test → demo-able checkpoint. Use branch-per-phase in Claude Code.

### P1 — Remove runtime switching (½ day)
- Delete the escalation stages, the gradual transition, and the threat trigger from Persona Switcher. Keep only "load persona at start".
- The dispatcher no longer reads the threat score for anything about the persona.
- Delete or rewrite the switcher tests. Record how many tests are removed, so the drop in test count can be explained.
- **Accept when:** the full suite is green, and a manual SSH session shows the same persona for 50 commands.

### P2 — Schema, catalog, validator (2–3 days)
- `persona/schema.py` (pydantic): the §3.3 schema.
- `persona/catalog/{web_server,db_server,dev_workstation,file_server}.yaml`: distro, packages+versions, services, port map, folder layout hints.
- `persona/validator.py`: the §3.5 rule classes, each one a function returning structured errors.
- Hand-write one **known-good** and ten **known-bad** bundles (one per rule class) as test fixtures.
- **Accept when:** the validator rejects all ten bad bundles with the right error class, and accepts the good one.

### P3 — Generation pipeline (3 days)
- Generalise the November profile mode into G0–G6.
- Repair loop with max N rounds; template fallback; `provenance` filled in.
- CLI: `honeypot persona generate --type web_server --org ... --seed ...`, then `persona.json`.
- Run it 20× per type and save the validator statistics (this is option B's data).
- **Accept when:** ≥ 1 valid bundle per type, and statistics are recorded.

### P4 — Runtime layers (4–5 days)
- L0 input filter + pipe/operator splitter.
- L1 deterministic identity and privilege layer. Must be pipe-aware: `cat /etc/shadow | head` still goes to L1.
- Time model (§3.6).
- FakeFS loads the persona read-only; add the facts layer; the overlay becomes per-IP with a TTL.
- L4 prompt: persona summary + slice; output validator; write-back of facts.
- Trace record emitted at each layer.
- **Accept when:** the demo scenario from the presentation plan runs end to end, and the trace stream shows the correct layer for each command.

### P5 — Cache (1–2 days)
- Read-set hash key; per-deployment and per-IP scopes; SQLite store.
- Pre-warm job (add-on 2) using a command list drawn from public Cowrie datasets and our own logs.
- **Accept when:** latency p50/p95 is measured with the cache on and off, using a **real API key**, not just local overhead.

### P6 — Classifier, ATT&CK mapper, add-ons 1/3/6 (3 days)
- Rule table, session features, labels.
- Honeytoken generation and reuse detection; AI-agent canary.
- **Accept when:** a hand-labelled set gives precision/recall, and the honeytoken reuse test passes (token picked up in session A, used in session B, linked).

### P7 — Evaluation suites (feeds into the comparison harness) (3–4 days)
See §6.

**Total: ~3–3.5 weeks for one person.** Split across 4 people, P2/P3 (persona) and P4/P5 (runtime) can run in parallel once the P2 schema is frozen.

---

## 6. Evaluation needed to support the claims

| Suite | What it proves | How |
|---|---|---|
| Bundle coherence | Option B | 20 generations × 4 types: first-pass failure rate by class, repair success, fallback rate |
| B1 (same-line chain) | Consistency | `mkdir x && cd x && touch y && ls` style chains |
| B2 (same session) | Consistency | Write → many unrelated commands → read |
| B3 (same IP, new session) | **Option C**, not reported elsewhere | Write in session 1, disconnect, reconnect, read; also after the TTL expires |
| B4 (different attackers) | Design property | Facts-layer answers agree across IPs; overlay does **not** leak across IPs |
| Identity stability | LLM-SSHH-style | `uname`/`hostname`/`id` × 100 across sessions → byte-identical |
| Injection / leak | Safety | Injection corpus through commands, filenames and env vars; anchored leak check |
| Latency | Timing fingerprint | p50/p95 per layer, cache on/off, real API |
| Ablation | That each part is needed | Remove validator / facts layer / L1 / cache one at a time, rerun B2/B3 + identity |
| Comparison | vs others | The same suites against vanilla Cowrie, HoneyGPT, (stretch) shelLM |

---

## 7. Risks and failure points

| Risk | Mitigation |
|---|---|
| The facts layer makes a bad LLM fact permanent | Validator runs before write-back; facts that touch identity are blocked; operator can reset the facts layer |
| The per-IP overlay is beaten by attackers who rotate IPs (botnets) | Accept it, and state it; optionally key by /24 or by honeytoken reuse |
| Cache poisoning: an attacker sends crafted unique commands to fill the cache | Cache only validated outputs; size limits; per-IP quota on L4 calls (denial of wallet) |
| Pre-warm corpus is biased toward bots | That's fine. That's where latency matters most |
| Generated content accidentally holds real-looking secrets or personal data | Secret scan + giveaway scan; honeytokens come only from our own registry |
| Validator rules are hand-written, so "who decided these rules?" | Each rule cites its source (SoK detection vectors, LLM-SSHH, MDPI) in code comments and in the report |
| Test count drops after P1 | Report it as removed scope, not lost quality |

---

## 8. Decisions needed before P1

1. **Novelty framing:** agree on B + C (§2)?
2. **Scope of the facts layer:** shared across all attackers (most consistent) or per IP (safer)? Recommendation: shared, with validator gating.
3. **Overlay TTL and key:** per IP for 7 days? Or per /24?
4. **Server types:** web, DB, dev workstation, file/backup. Does finance stay as a *flavour* of DB server, or go?
5. **Add-ons now:** 1 (honeytokens), 2 (pre-warm), 3 (AI-agent canary), 6 (seed variation)?
6. **Review date**, so we know whether P7's ablation and comparison fit.

---

## Sources
- LLM-SSHH: https://www.mdpi.com/2571-5577/9/5/101
- AdvancedShelLM (arXiv 2606.27990), summary: https://www.emergentmind.com/papers/2606.27990
- Benchmarking LLM backends for SSH honeypots (MDPI AI 2026): https://mdpi-res.com/d_attachment/ai/ai-07-00287/article_deploy/ai-07-00287.pdf
- SoK: Honeypots & LLMs: https://arxiv.org/html/2510.25939v3
- Beelzebub: https://github.com/beelzebub-labs/beelzebub
- Galah: https://github.com/0x4d31/galah
- HoneyGPT: https://arxiv.org/pdf/2406.01882
- shelLM: https://arxiv.org/html/2309.00155v3
- VelLMes: https://arxiv.org/html/2510.06975v1
- LLMHoney: https://arxiv.org/html/2509.01463v1
- honeyfs: https://github.com/referefref/honeyfs
- Benedetti thesis (LLM → Terraform honeypots): https://amslaurea.unibo.it/id/eprint/39087/1/Tesi_Benedetti.pdf
- PARALLAX / Defense of the Clones: https://securitee.org/files/clones_ecrime2025.pdf
- Picky Attackers: https://www.securitee.org/files/pickyattackers_acsac2017.pdf
- LLM Agent Honeypot: https://www.arxiv.org/abs/2410.13919v2
- Aalborg ATT&CK mapping thesis: https://projekter.aau.dk/automated-attampck-mapping-and-adversary-classification-in-ssh-honeypot-sessions-66476c4b.html
- LogPrécis: https://arxiv.org/html/2307.08309v3
- Bitter Harvest (Vetterl & Clayton): https://www.cl.cam.ac.uk/~amv42/papers/vetterl-clayton-bitter-harvest-woot-18.pdf
- Honeytoken tracker (Rapid7 patent): https://patents.google.com/patent/US11057429
- Internal: `research/unified_matrix_v1.1.md` (observations O4, O5, O6, O7)