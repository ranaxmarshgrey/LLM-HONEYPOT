# Evaluation progress

## 2026-12-06 · Phase A checkpoint

Implemented the bundle-backed Ubuntu root inventory, numeric group output,
deterministic getent, common native utility and pipeline forms, an L4 memo
guard, and seeded resource displays. The work is isolated from the existing
P6 checkout.

- Full suite `python -m pytest -q -rs` returned **1,480 passed, 1 skipped**.
  The live Cowrie test skipped because the listener was unavailable.
- Captured **40 matching command invocations** before and after the changes.
  See [before and after](realism_fixes/BEFORE_AFTER.md) and the [run evidence](realism_fixes/2026-12-06_no-llm/).
- **8 exact Ubuntu stdout comparisons** matched for the selected pure-utility
  fixtures. See [Ubuntu reference](realism_fixes/2026-12-06_no-llm/ubuntu_reference.jsonl).

Open items include GNU option and stream fidelity outside the recorded forms,
conditional semantics in L1-routed chains, and live integration. Phase A has
not been merged. Later phases remain pending under the phase-order gate.

## 2026-12-06 · Phase A.1 acceptance

Added procps-style top output, shared process timestamps and resource counters,
GNU-style human-readable mount figures, and an expanded Ubuntu directory tree.
L1 conditional chains now respect the tested short-circuit behavior.

- Full suite: **1,484 passed, 1 skipped**. Live Cowrie acceptance requires a running listener.
- **12 matched before-and-after cases** and **27 matching Ubuntu utility fixtures**.
  See [A.1 capture](realism_fixes/2026-12-06_no-llm_a1/) and [before and after](realism_fixes/BEFORE_AFTER.md).
- The utility comparisons cover the recorded command forms. History uses command-order comparison and the environment check uses an identical explicit fixture.

## 2026-12-06 · Phase B checkpoint

Standalone SSH exec channels dispatch through the simulated pipeline and
record exec mode. Added the initial sourced ATT&CK annotation table.

- **1,486 passed, 1 skipped** in the full suite.
- Two non-PTY SSH fixtures passed, including the MOCK provider path. See
  [exec fixture results](intel/2026-12-06_MOCK/).
- See the [local defensive rule smoke test](intel/2026-12-06_no-llm/).
- Live Cowrie exec routing, the rest of the rule and authentication coverage,
  session classification, honeytokens and evaluation remain open.
