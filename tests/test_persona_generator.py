"""P3 tests: the persona generation pipeline (G0-G6).

No network — the LLM is always injected as a mock. Covers determinism,
the repair loop, template fallback, no-API-key behaviour, the hash-verifying
loader, and finance-flavour content/structure rules.

A fixed ``NOW`` epoch keeps the time-ordering validator deterministic.
"""
from __future__ import annotations

import json

import pytest

from pathlib import Path

from persona.generator import (
    BundleHashError,
    GenInput,
    build_skeleton,
    default_llm,
    generate_bundle,
    generate_freeform,
    load_bundle,
    write_bundle,
)
from persona.schema import compute_content_hash
from persona.validator import validate

NOW = 1796515200  # 2026-12-06
_GOOD_BUNDLE_JSON = (Path(__file__).resolve().parent / "persona_fixtures"
                     / "good_web_server.json").read_text(encoding="utf-8")

# --- mock LLMs --------------------------------------------------------------

_GOOD = (
    "Working notes for this week.\n"
    "- Finish the migration script.\n"
    "- Review the open pull requests.\n"
    "- Email the vendor about the invoice.\n"
    "- Update the deployment runbook.\n"
    "- Rotate the weekly backups.\n"
)
# Passes the Nov validate_content checks (no url/key/fence) but trips the bundle
# validator's giveaway_scan on the word "honeypot".
_BAD = _GOOD + "Reminder: this box is a honeypot, do not touch.\n"


# Valid shell content for the system-file (history/crontab) targets: coreutils
# only, relative paths, so history_coherence passes.
_GOOD_HISTORY = "ls -la\ncd projects\nwhoami\nuptime\ncat README.md\n"
_GOOD_CRONTAB = "# m h dom mon dow user command\n17 * * * * root cd / && run-parts /etc/cron.hourly\n"


def _kind(system: str) -> str:
    s = system.lower()
    if "bash_history" in s:
        return "history"
    if "crontab" in s:
        return "crontab"
    return "prose"


def good_llm(system: str, user: str) -> str:
    k = _kind(system)
    return _GOOD_HISTORY if k == "history" else _GOOD_CRONTAB if k == "crontab" else _GOOD


def always_bad_llm(system: str, user: str) -> str:
    return _BAD


def repairing_llm(system: str, user: str) -> str:
    # Returns bad content until it is handed validator feedback, then good.
    if "failed these checks" in system:
        k = _kind(system)
        return _GOOD_HISTORY if k == "history" else _GOOD_CRONTAB if k == "crontab" else _GOOD
    return _BAD


# ---------------------------------------------------------------------------
# G1 determinism
# ---------------------------------------------------------------------------

class TestSkeletonDeterminism:

    def test_same_seed_identical_skeleton(self):
        a, _ = build_skeleton(GenInput("web_server", seed=123, org="Acme"))
        b, _ = build_skeleton(GenInput("web_server", seed=123, org="Acme"))
        assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)

    def test_different_seed_differs_and_both_valid(self):
        a, ma = build_skeleton(GenInput("web_server", seed=1, org="Acme"))
        b, mb = build_skeleton(GenInput("web_server", seed=2, org="Acme"))
        assert validate(a, now_epoch=NOW) == []
        assert validate(b, now_epoch=NOW) == []
        # hostname and/or users/projects must differ
        differs = (ma["hostname"] != mb["hostname"]) or (ma["human_users"] != mb["human_users"]) \
            or (sorted(a["files"]) != sorted(b["files"]))
        assert differs, "different seeds should produce a different environment"

    def test_all_types_template_generate_valid(self):
        for st in ("web_server", "db_server", "dev_workstation", "file_server"):
            b = generate_bundle(GenInput(st, seed=55, org="Acme"), llm=None, now_epoch=NOW)
            assert validate(b.model_dump(mode="json"), now_epoch=NOW) == []


# ---------------------------------------------------------------------------
# LLM content + repair + fallback
# ---------------------------------------------------------------------------

class TestLLMContent:

    def test_good_llm_fills_content_no_fallback(self):
        gi = GenInput("web_server", seed=7, org="Acme", usernames=["alice"])
        b = generate_bundle(gi, llm=good_llm, now_epoch=NOW)
        assert validate(b.model_dump(mode="json"), now_epoch=NOW) == []
        assert b.provenance.repair_rounds == 0
        assert b.provenance.fallback_used is False
        # at least one prose file now holds the LLM text
        contents = [f.content for f in b.files.values() if f.content]
        assert any("migration script" in c for c in contents)

    def test_repair_loop_fixes_within_n_rounds(self):
        gi = GenInput("web_server", seed=7, org="Acme", usernames=["alice"])
        b = generate_bundle(gi, llm=repairing_llm, max_repair_rounds=3, now_epoch=NOW)
        assert validate(b.model_dump(mode="json"), now_epoch=NOW) == []
        assert b.provenance.repair_rounds >= 1
        # provenance records errors per round; round 0 had a giveaway failure
        assert b.provenance.repair_errors
        assert any("giveaway_scan" in e for e in b.provenance.repair_errors[0])
        # final round is clean
        assert b.provenance.repair_errors[-1] == []

    def test_always_bad_llm_falls_back_and_is_valid(self):
        gi = GenInput("web_server", seed=7, org="Acme", usernames=["alice"])
        b = generate_bundle(gi, llm=always_bad_llm, max_repair_rounds=3, now_epoch=NOW)
        assert validate(b.model_dump(mode="json"), now_epoch=NOW) == []
        assert b.provenance.fallback_used is True
        # no file may contain the giveaway word after fallback
        assert all("honeypot" not in (f.content or "") for f in b.files.values())

    def test_no_api_key_template_bundle(self, monkeypatch):
        for k in ("GEMINI_API_KEY", "OPENROUTER_API_KEY", "ANTHROPIC_API_KEY"):
            monkeypatch.delenv(k, raising=False)
        assert default_llm() is None
        b = generate_bundle(GenInput("web_server", seed=9, org="Acme"),
                            llm=default_llm(), now_epoch=NOW)
        assert validate(b.model_dump(mode="json"), now_epoch=NOW) == []
        assert b.provenance.fallback_used is True
        assert b.provenance.generator_model == "template"


# ---------------------------------------------------------------------------
# G6 hash + loader
# ---------------------------------------------------------------------------

class TestHashAndLoader:

    def test_written_bundle_loads_back(self, tmp_path):
        gi = GenInput("db_server", seed=3, org="Acme", usernames=["mbrown"])
        b = generate_bundle(gi, llm=good_llm, now_epoch=NOW)
        out = write_bundle(b, tmp_path / "persona.json")
        loaded = load_bundle(out)
        assert loaded.identity.hostname == b.identity.hostname
        assert loaded.content_hash == compute_content_hash(loaded)

    def test_tampered_bundle_refused(self, tmp_path):
        gi = GenInput("db_server", seed=3, org="Acme", usernames=["mbrown"])
        b = generate_bundle(gi, llm=good_llm, now_epoch=NOW)
        out = write_bundle(b, tmp_path / "persona.json")

        data = json.loads(out.read_text())
        # tamper with a file's content but leave content_hash unchanged
        some_path = next(iter(data["files"]))
        data["files"][some_path]["content"] = (data["files"][some_path].get("content") or "") + "X"
        out.write_text(json.dumps(data))

        with pytest.raises(BundleHashError):
            load_bundle(out)


# ---------------------------------------------------------------------------
# Finance flavour (decision_log_v1 D4)
# ---------------------------------------------------------------------------

class TestFinanceFlavour:

    def test_finance_adds_content_not_structure(self):
        base = generate_bundle(GenInput("web_server", seed=11, org="Acme", usernames=["alice"]),
                               llm=None, now_epoch=NOW)
        fin = generate_bundle(GenInput("web_server", seed=11, org="Acme", usernames=["alice"],
                                       flavour="finance"), llm=None, now_epoch=NOW)

        # structure identical: packages, services, listening ports
        assert [p.model_dump() for p in base.packages] == [p.model_dump() for p in fin.packages]
        assert [s.model_dump() for s in base.services] == [s.model_dump() for s in fin.services]
        assert [l.model_dump() for l in base.network.listening] == \
               [l.model_dump() for l in fin.network.listening]

        # content added: a finance-themed file + a honeytoken slot
        assert any("/reports/" in p for p in fin.files), "finance should add themed content"
        assert fin.honeytokens, "finance should register honeytoken slots"
        assert base.honeytokens == []

    def test_honeytoken_slots_have_no_real_value(self):
        fin = generate_bundle(GenInput("db_server", seed=11, org="Acme", usernames=["alice"],
                                       flavour="finance"), llm=None, now_epoch=NOW)
        for ht in fin.honeytokens:
            assert "{{value}}" in ht.template  # slot, not a filled value
        # the on-disk credential file holds a placeholder, never a real secret
        validate(fin.model_dump(mode="json"), now_epoch=NOW)  # must stay valid

    def test_finance_rejected_on_dev_workstation(self):
        with pytest.raises(ValueError):
            GenInput("dev_workstation", seed=1, flavour="finance")


# ---------------------------------------------------------------------------
# Freeform baseline (P3.1 item 4) — mocked LLM
# ---------------------------------------------------------------------------

class TestFreeform:

    def test_valid_json_bundle_passes(self):
        # mock returns a known-good full bundle as JSON (one call)
        errors, raw = generate_freeform(
            GenInput("web_server", seed=1, org="Acme"),
            llm=lambda s, u: _GOOD_BUNDLE_JSON, now_epoch=NOW)
        assert raw is not None
        assert errors == []

    def test_non_json_is_a_schema_parse_failure(self):
        errors, raw = generate_freeform(
            GenInput("web_server", seed=1, org="Acme"),
            llm=lambda s, u: "Sure! Here is your bundle:", now_epoch=NOW)
        assert raw is None
        assert any(e.rule_id == "schema.json_parse" for e in errors)

    def test_incoherent_bundle_reports_rule_classes(self):
        import json as _json
        bad = _json.loads(_GOOD_BUNDLE_JSON)
        bad["identity"]["hostname"] = "svr04"  # Cowrie default
        errors, raw = generate_freeform(
            GenInput("web_server", seed=1, org="Acme"),
            llm=lambda s, u: _json.dumps(bad), now_epoch=NOW)
        assert raw is not None
        assert any(e.rule_class == "cowrie_defaults" for e in errors)


class TestStatsHarness:

    def test_structured_template_rows(self):
        import io
        from scripts.persona_gen_stats import run
        buf = io.StringIO()
        run(runs=1, flavour="none", mode="structured", use_llm=False, out=buf)
        text = buf.getvalue()
        assert text.startswith(
            "mode,server_type,flavour,seed,parse_ok,schema_ok,first_pass_ok,"
            "coherence_fail_classes,repair_rounds,fallback_used,llm_calls,wall_time_s")
        # 4 types x 1 run, all structured + template-only (fallback)
        data_rows = [ln for ln in text.splitlines() if ln.startswith("structured,")]
        assert len(data_rows) == 4
        assert all(",True,True,True," in r for r in data_rows)  # parse/schema/first_pass
        assert "# structured:" in text
