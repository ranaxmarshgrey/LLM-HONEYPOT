# P1 Test Removal Log — Remove Runtime Persona Switching

**Branch:** `p1-remove-persona-switching`
**Date:** 2026-12-06
**Scope:** P1 only (remove runtime persona switching). See
`persona_redesign_research_and_plan.md` §5 P1 and `decision_log_v1.md` (D6, "Explicitly
excluded: switching persona mid-session").

Test suite count: **1418 collected → 1339 collected** (1337 passed, 2 skipped; net **−79**).
The drop is removed scope, not lost quality — every removed test exercised the
mid-session switching mechanism, which no longer exists.

---

## Files deleted whole

| File | Tests removed | Why |
|---|---|---|
| `tests/test_persona_switcher.py` | **56** | Tested the deleted `PersonaSwitcher` state machine end to end (change-queue builders, drain-over-5-steps, phase progression, double-switch queueing, gradual-drift ordering, full two-transition session). The module `honeypot/persona_switcher.py` is gone, so the whole file goes. |

## Test classes / functions removed (file kept)

| File | Removed | Count | Why |
|---|---|---|---|
| `tests/test_threat_scorer.py` | `TestPersonaSwitchDecision` (all methods) | 17 | Tested `PersonaSwitchDecider.should_switch` (51/81 thresholds, no-backward, max-2, force-patterns, 3-tuple contract). The decider and the `trigger_persona_switch`/`switch_to_persona`/`switch_reason` fields were removed from the scorer. |
| `tests/test_threat_scorer.py` | one assert in `TestThreatDecisionModel.test_all_fields_populated` | — | Dropped `assert isinstance(d.trigger_persona_switch, bool)` — that field no longer exists. Test kept. |
| `tests/test_session_manager.py` | `TestPersonaSwitching` (all methods) | 11 | Tested `record_persona_switch`/`complete_transition` and the `persona_transition_*` session fields, all removed. |
| `tests/test_session_manager.py` | `test_persona_switch_triggered` | 1 | Asserted `decision.trigger_persona_switch` fires during escalation — field removed. |
| `tests/test_consistency.py` | `TestPersonaSwitch` (4 methods) | 4 | Tested `FakeFS.switch_persona`/`apply_transition_step`/`transition_pending` — all removed from FakeFS. |

**Subtotal removed:** 56 + 17 + 11 + 1 + 4 = **89 tests** (plus one assertion line).

## Tests rewritten (kept, now assert the opposite invariant)

| File | Was | Now |
|---|---|---|
| `tests/test_consistency.py` | `TestPersonaSwitch` (switch + stay-consistent) | `TestPersonaImmutable` (2 tests): generic persona loads a fixed identity; `FakeFS` no longer exposes `switch_persona`/`apply_transition_step`/`transition_pending`. |
| `tests/test_live_path_persona.py` | `TestPersonaSwitchingLivePath` (8 tests: trigger at threshold, transition progresses, max-two-no-backward, etc.) | `TestPersonaStableLivePath` (8 tests): score still rises; persona + hostname never change past the old 51/81 thresholds; persona stable across 50 commands; attacker file persists; ls additive-only; session_id/history preserved; `session.active_persona` matches the fixed persona. |
| `tests/test_session_manager.py` | `test_summary_persona_switch_count` | `test_summary_final_persona`: persona stays `generic_linux`; summary no longer carries `persona_switch_count`. |
| `tests/test_session_manager.py` | switch block in `test_full_attack_lifecycle` | Same lifecycle, minus the switch calls; asserts `active_persona == "generic_linux"` at the end. |
| `tests/test_threat_integration.py` | `test_persona_switch_triggered_during_session` | `test_persona_never_switches_during_session`: persona + hostname fixed through the 20-command attack; score still crosses 51. |
| `tests/test_event_enrichment.py` | `test_dispatcher_emits_transition_during_switch` | `test_dispatcher_never_emits_transition`: driving the score past the old threshold emits **no** `persona_transition` log event. |
| `tests/test_profile_mode.py` | `TestEscalation` (6 tests, drive-to-stage escalation) | `TestProfilePersonaStable` (5 tests): hostname/username/persona-name unchanged after a heavy session; nothing disappears; attacker file survives. |

## Tests left intact but adjusted for the new API

| File | Change |
|---|---|
| `tests/test_profile_mode.py` | `student_paths`/`developer_paths` fixtures and `TestReproducibility.test_same_seed_same_output` no longer create/compare `profile_escalation.json` (generator no longer writes it). Identity, no-leakage and timestamp suites unchanged. |
| `tests/test_profile_llm_content.py` | All `generate_profile_persona(...)` call sites drop the `escalation_path` argument; `test_no_llm_produces_identical_output` no longer compares escalation files. Content/validator suites unchanged. |

## Deliberately left in place (observational logging, still valid)

- `tests/test_session_logger.py::test_log_command_counts_persona_switches` and
  `tests/test_event_enrichment.py::TestPersonaTransitionEvent` (direct
  `log_persona_transition` tests), plus `tests/test_monitor.py` `persona_transition`
  cases. `SessionLogger.log_persona_transition` and the `persona_transition` log
  event type were **kept** as logging infrastructure — the dispatcher simply never
  calls them any more. These tests exercise the logger/monitor directly, so they
  still pass and still document the event schema.
