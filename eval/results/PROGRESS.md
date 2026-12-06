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
