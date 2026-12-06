# Adaptive LLM-Powered Honeypot

**B.Tech Capstone Phase 2 · PW26_SVM_03 · PES University, Bengaluru**
**Guide** · Dr. Sapna V M
**Team** · Kavya R Chengalath (PES1UG23CS295), Kiran Kumar B D (PES1UG23CS306), Keerthi A H (PES1UG23CS296), Jayanth Gowda (PES1UG23CS263)

## Project overview

This SSH honeypot simulates a Linux server so defenders can observe and study suspicious activity. Each deployment presents one consistent machine identity. A validated persona bundle defines its users, files, packages, processes, services, listening ports, and scheduled jobs. The shell simulates command responses against this state.

The revised design replaces threat-triggered persona switching with a fixed deployment persona. Threat scores and detected patterns inform telemetry. The machine feels lived in through seeded content and an advancing runtime clock.

**Implementation status** · P1 through P4a are committed. P4b is implemented and tested on the current phase branch. Read-set caching and pre-warming (P5), session classification and honeytoken issuance (P6), and formal comparative evaluation (P7) are planned.

## Architecture

```mermaid
flowchart TD
    A["Operator input + type catalog + seed"] --> B["Build structure and optionally generate content"]
    B --> C["Coherence validation, repair or template fallback"]
    C --> D["Validated, hash-verified persona bundle"]
    E["Cowrie SSH / standalone SSH / local shell"] --> F["L0 · Sanitize input and flag suspected injection"]
    D --> G["FakeFS · Shared deployment state"]
    F --> H{"Dispatcher"}
    H --> I["L1 · Deterministic identity and privilege answers"]
    H --> J["L2 · Native command handlers"]
    H --> K["L4 · Per-IP memo or validated LLM response"]
    G --> I
    G --> J
    G --> K
    J <--> L["SQLite · Per-IP filesystem overlay"]
    K <--> M["SQLite · Per-IP validated output memo"]
    I --> N["Shell response + threat telemetry + trace"]
    J --> N
    K --> N
```

### Persona generation

The operator selects a server type and seed. The catalog supplies the machine structure, including package versions, users, and service-to-process and port relationships. An optional LLM writes selected content within that structure. The generator validates the result, attempts bounded repairs, and uses templates as a fallback. The bundle includes a content hash and provenance for measuring validation failures, repairs, and fallback.

Available types are **web server**, **database server**, **developer workstation**, and **file/backup server**. **Finance** is an optional content flavour for web and database deployments. The selected server type supplies the services, packages, and ports.

### Command routing and state

- **L0** caps length, removes control characters, and flags suspected prompt injection in the trace while the command continues through shell routing.
- **L1** answers identity and privilege-sensitive queries deterministically, including sensitive reads embedded in command chains or pipes.
- **L2** reads the bundle-backed FakeFS and applies writes to the source IP’s overlay. For example, a service’s process and listener PID agree across `ps`, socket listings, and `systemctl status`.
- **L4** handles unknown commands. It checks the source IP’s memo, then uses a bounded provider call when configured. The prompt includes the persona summary, relevant filesystem context, and prior results from the same IP and command family. Accepted responses pass output checks before write-back. Rejected responses get one retry within the hourly quota, followed by a deterministic shell error.

| Scope | Contents | Lifetime |
| --- | --- | --- |
| Deployment | Read-only persona bundle | Shared by every session on that deployment |
| Source IP | Filesystem overlay and accepted LLM outputs, stored in SQLite | Survives reconnect and process restart. Overlays expire after seven days of inactivity and have quotas and LRU eviction |
| Session | Current directory, environment, command history, and threat score | One connection |

Source IP is the isolation key. Clients sharing an IP share its persistent state, and a client changing IP may see different memoized answers to uncommon commands.

## Run locally

Install with Python 3.11 or newer. The commands below use PowerShell and run a template-only demo.

```powershell
python -m pip install -r requirements.txt
python scripts/persona_cli.py persona generate --type web_server --org "Example Lab" --seed 42 --no-llm --out personas/generated/web_seed42.json
$env:HONEYPOT_PERSONA_BUNDLE = (Resolve-Path personas/generated/web_seed42.json).Path
python scripts/interactive_honeypot.py
```

For the standalone SSH demo, start the server and connect from a second terminal. The demo server accepts arbitrary credentials.

```powershell
python scripts/ssh_server.py --host 127.0.0.1 --port 2222
ssh -p 2222 demo@127.0.0.1
```

- **Optional LLM** · Set a valid `GEMINI_API_KEY`, `OPENROUTER_API_KEY`, or `ANTHROPIC_API_KEY` in the environment or local `.env`. Runtime provider selection follows that order. With no provider configured, native commands still work and uncached unknown commands return a shell error. Remove `--no-llm` to enable optional generation-time content writing.
- **Bundle selection** · Set `HONEYPOT_PERSONA_BUNDLE` to use a generated bundle. The live launchers can generate a template bundle using `HONEYPOT_SERVER_TYPE` and `HONEYPOT_SEED` when needed.
- **Persistence and logs** · Live state defaults to `event_logging/logs/state.sqlite3`. Set `HONEYPOT_STATE_DB` for a separate database per demo or deployment. Session events and command traces are JSON Lines under `event_logging/logs/` by default. `python -m monitor` opens the terminal monitor.
- **Operator memo reset** · Run `python scripts/persona_cli.py state reset-memo --ip <address>` to clear memo entries for one source IP.

## Evidence for presentations

**Technical contribution** · The coherence validator checks the generated environment as one system. It checks relationships among users, files, services, ports, processes, scheduled jobs, and shell history before that environment is used.

**Evaluation contribution** · The redesign defines four consistency boundaries. B1 covers a single command chain, B2 covers one session, B3 covers reconnects from the same source IP, and B4 covers shared canonical state and isolation across different source IPs.

| Check | Observed result |
| --- | --- |
| Local test suite | 1,442 passed and 2 skipped in the P4b verification run |
| Focused P4b tests | 31 passed after final trace cleanup, including command fidelity for all four server types |
| B3 SSH demo | A simulated file written from `127.0.0.1` was visible after reconnect and after restarting the server process |
| B4 SSH demo | The file was absent when connecting from `127.0.0.2` |
| LLM runtime verification | Used a mocked provider to verify routing, validation, per-IP memo behavior, and operator reset |

The SSH demo used the standalone server on loopback. The default suite skipped live Cowrie acceptance because Cowrie was unavailable and skipped one legacy transition test with no planted files. The test and demo results above are local verification. Field deployment results, comparative baselines, and real-provider latency measurements are planned evaluation work.

```powershell
python -m pytest -q
python -m pytest -q tests/test_p4b_fidelity.py tests/test_p4b_scopes.py
```

## Code and design references

| Area | Files |
| --- | --- |
| Approved redesign | [Decision log](docs/design/decision_log_v1.md) and [phased design plan](docs/design/persona_redesign_research_and_plan.md) |
| Persona schema, generation, and validation | [Schema](persona/schema.py), [generator](persona/generator.py), [validator](persona/validator.py), [catalog](persona/catalog/) |
| Runtime shell and state | [Dispatcher](honeypot/cowrie_hook.py), [FakeFS](honeypot/fakefs.py), [bundle adapter](persona/bundle_adapter.py), [SQLite state](honeypot/state_store.py) |
| Telemetry | [Threat scorer](honeypot/threat_scorer.py), [session logger](event_logging/session_logger.py), [per-command trace](honeypot/trace.py) |
| Integration and demo | [Cowrie integration](cowrie_integration/), [local shell](scripts/interactive_honeypot.py), [standalone SSH](scripts/ssh_server.py) |
