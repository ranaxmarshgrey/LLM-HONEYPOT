# Decision Log: Persona Redesign (v1)

**Date:** 2026-12-06
**Applies to:** `plans/persona_redesign_research_and_plan.md` (this replaces its §8; where they differ, this log wins)
**Status:** proposed. Needs team sign-off before P1 starts.

---

## D1. Novelty framing: B + C ✅ approved
- **B (technical):** a coherence validator that checks the whole generated environment as one connected system before it is used. It has to show results: first-pass failure rate, repair success rate, fallback rate, and failures broken down by rule class.
- **C (experimental):** a consistency evaluation at all four boundaries.
  - B1: within one command chain.
  - B2: across one session.
  - B3: across sessions from the same attacker.
  - B4: consistency of shared state **and** isolation of per-attacker state across different attackers.
- **Wording rule:** say "the first systematic evaluation identified in our surveyed literature", backed by `research/unified_matrix_v1.1`. Never say "the first ever".

## D2. Facts layer: hybrid scopes ✅ approved, with one rule added
| Scope | Contents | Written by |
|---|---|---|
| Canonical (deployment-wide) | Persona bundle + anything generated and validated **before the first attacker connects** (setup + pre-warm) | Setup pipeline only |
| Attacker-derived (per IP) | Facts the LLM invents while an attacker is connected, plus that attacker's overlay | Runtime L4 after validation |
| Session | cwd, env vars, history | Runtime |

**Added rule: the cache scope follows the fact scope.**
- Pre-warmed responses are canonical, so every attacker gets them.
- A response the LLM generates during an attacker's session is cached **only for that IP**.
- Without this rule, the shared deployment-wide cache would quietly turn attacker-time inventions into global truth, which is exactly what D2 is meant to stop.

**Consequence:** the bundle and the pre-warm step need to cover the commonly probed runtime state, such as `docker ps`, `systemctl`, `ps aux`, `ss -tlnp` and `crontab -l`. Then runtime invention is rare, and two attackers asking the same common question get the same canonical answer.

**Known limitation:** one actor rotating IPs can ask the same rare question twice and get different invented answers. We accept this and will state it.

All facts are append-only after validation. Each records its provenance (scope, source layer, session, timestamp). The operator can reset them.

## D3. Overlay: per IP, 7-day inactivity TTL ✅ approved, with limits added
- Activity refreshes the TTL. Expiry never touches the base persona. Creation, modification and expiry are all logged.
- **Added: a size quota per IP** (max files and bytes) and **a global cap on stored overlays**, evicting least recently used. A botnet with thousands of IPs would otherwise fill the disk.
- Keying by /24 is deferred. It may come back later as an experimental variant, not the default.

## D4. Server types ✅ approved
- Four types: web, database, developer workstation, file/backup.
- **Finance is a flavour** that changes the content theme, database and folder names, the synthetic records, and the honeytoken types. It can be applied to web and DB servers; applying it to file/backup is optional, e.g. a finance backup archive.
- Catalog structure: `catalog/types/*.yaml` and `catalog/flavours/finance.yaml`. A flavour only fills in content. It never changes structure: services, ports and packages always come from the type.

## D5. Add-ons ✅ all four approved
| Add-on | Priority | Scope constraint added |
|---|---|---|
| Per-session honeytokens | High | **Tokens must be usable only against surfaces we control:** SSH credentials for another user on this honeypot, a fake DB login on a port we emulate, a key file whose later `cat` or `scp` we log. No external callback tokens (e.g. canary services that phone home) in v1, because of network allowlist and ethics questions; that goes to the supervisor first. The metric is reuse detected across sessions or IPs. |
| Pre-warmed cache | High | Report hit/miss rate and p50/p95 latency with the cache on and off, using a real API key |
| AI-agent canary | Medium | A label only (`llm_agent_suspect`). The instruction should be one a human operator would have no reason to follow, so false positives stay low. Measure false positives on the team's own human test sessions |
| Seed variation | High | Test: the same type with different seeds must give different hostnames, users, projects and data, and every bundle must still pass the validator |

**Explicitly excluded:** switching persona mid-session; RL or adaptive thresholds.

## D6. Phase 1 promise (threat-intel-driven persona) ⚠️ the proposed option needs revising
The proposal was option 1: use threat intelligence to choose the initial persona when each attacker connects. **Not recommended as stated:**
1. **It contradicts D2/D3.** If the persona is chosen per attacker, different IPs see different machines behind the same IP:port. A real server doesn't change hostname depending on who logs in. Anyone scanning from several IPs gets a cheap fingerprint, and the base persona shared across attackers (the thing B4 tests) disappears.
2. **There's almost no intel before the session starts.** All we have is source IP reputation, the SSH client version and the login credentials. Reputation tells us "known bad", not what the attacker wants, and most of those IPs are bots that ignore the environment anyway.
3. **The supervisor asked for the switching to go.** Rebuilding it at connect time could look like the same idea under a new name.

**Recommended instead: threat intel drives the choice *at deployment level*, not per session.**
- **Intel-driven persona recommendation (stretch goal, after P6):** a report built from the honeypot's own logged sessions, using ATT&CK techniques seen, intent classes (mining, credential hunting, DB scanning) and honeytoken reuse. It recommends which server type and flavour to deploy or redeploy next. The operator decides.
- That keeps "threat-intelligence-driven persona selection" true, keeps every deployment consistent, and is honest.
- **Also:** formally revise the stated objectives in the Phase 2 report, recording that the change was made after the supervisor's review, with the reasons. We don't hide it.
- **"Behavioural mimicry" stays,** delivered by lived-in content, the time model (§3.6 of the plan) and logs that keep growing.

**Action:** someone pastes the exact Phase 1 objective wording into the project, so the revision can be checked against it line by line. The Phase 1 report is not in the project docs yet.

## D7. P7 estimate ✅ revised
- P7 (evaluation suites + comparison harness + ablations): **3–4 days → 7–10 days.** Bringing HoneyGPT up live, normalising outputs across systems and running the ablations will take longer than first estimated.
- **Revised total: about 4.5–5 weeks for one person.** With the team in parallel (persona P2/P3 alongside runtime P4/P5), roughly 3 weeks.
- **Priority rule:** if time runs short, cut add-on scope before evaluation. The B3 test and the validator statistics are the claims; the rest is features.

## Gate before P1
- [ ] Team signs off on D1–D7
- [ ] Phase 1 objective wording added to the project, and the D6 revision drafted
- [ ] Supervisor informed of the scope change: removing switching, plus deployment-level intel
- [ ] Review date fixed