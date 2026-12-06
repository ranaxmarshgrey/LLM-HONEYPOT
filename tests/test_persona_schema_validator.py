"""P2 tests: persona bundle schema, catalog, and coherence validator.

Covers the plan §3.3 schema, §3.5 rule classes, and decision_log_v1 D4 (finance
is a flavour, allowed only on web/db; a flavour may not change structure).

A fixed ``NOW`` epoch is used so the time-ordering rule is deterministic
regardless of when the suite runs.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from persona.schema import (
    FlavourCatalog,
    PersonaBundle,
    ServerType,
    TypeCatalog,
    compute_content_hash,
    load_flavour_catalog,
    load_type_catalog,
)
from persona.validator import validate, validate_flavour_catalog

_FIX = Path(__file__).resolve().parent / "persona_fixtures"
_BAD = _FIX / "bad"

# Fixed "now": 2026-12-06 UTC. After the good bundle's last_boot and all its
# mtimes, before the deliberately-future mtime in bad_time_ordering.json.
NOW = 1796515200

# (fixture filename, expected rule_class)
BAD_CASES = [
    ("bad_schema.json", "schema"),
    ("bad_referential_integrity.json", "referential_integrity"),
    ("bad_linux_plausibility.json", "linux_plausibility"),
    ("bad_history_coherence.json", "history_coherence"),
    ("bad_time_ordering.json", "time_ordering"),
    ("bad_secret_safety.json", "secret_safety"),
    ("bad_giveaway_scan.json", "giveaway_scan"),
    ("bad_cowrie_defaults.json", "cowrie_defaults"),
]


def _load(path: Path) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


@pytest.fixture(scope="module")
def good_bundle() -> dict:
    return _load(_FIX / "good_web_server.json")


# ---------------------------------------------------------------------------
# Known-good bundle
# ---------------------------------------------------------------------------

class TestGoodBundle:

    def test_good_bundle_passes_validator(self, good_bundle):
        errors = validate(good_bundle, now_epoch=NOW)
        assert errors == [], (
            "good bundle should have no errors, got:\n"
            + "\n".join(f"  {e.rule_class}/{e.rule_id} @ {e.path}: {e.message}" for e in errors)
        )

    def test_good_bundle_builds_model(self, good_bundle):
        bundle = PersonaBundle.model_validate(good_bundle)
        assert bundle.server_type is ServerType.WEB_SERVER
        assert bundle.identity.hostname == "web-prod-01"

    def test_content_hash_is_deterministic(self, good_bundle):
        bundle = PersonaBundle.model_validate(good_bundle)
        h1 = compute_content_hash(bundle)
        h2 = compute_content_hash(bundle)
        assert h1 == h2
        assert len(h1) == 64  # sha256 hex


# ---------------------------------------------------------------------------
# Known-bad bundles — one per rule class
# ---------------------------------------------------------------------------

class TestBadBundles:

    @pytest.mark.parametrize("filename,expected_class", BAD_CASES)
    def test_bad_bundle_flags_its_rule_class(self, filename, expected_class):
        raw = _load(_BAD / filename)
        errors = validate(raw, now_epoch=NOW)
        classes = {e.rule_class for e in errors}
        assert expected_class in classes, (
            f"{filename} should raise a '{expected_class}' error; got {sorted(classes)}"
        )

    @pytest.mark.parametrize("filename,expected_class", BAD_CASES)
    def test_errors_are_structured(self, filename, expected_class):
        raw = _load(_BAD / filename)
        errors = validate(raw, now_epoch=NOW)
        assert errors, f"{filename} should produce at least one error"
        for e in errors:
            d = e.to_dict()
            assert set(d) == {"rule_class", "rule_id", "path", "message"}
            assert all(isinstance(v, str) and v for v in d.values())

    def test_schema_failure_short_circuits(self):
        """A schema-invalid bundle returns only schema errors (other rules need
        a well-typed bundle)."""
        raw = _load(_BAD / "bad_schema.json")
        errors = validate(raw, now_epoch=NOW)
        assert {e.rule_class for e in errors} == {"schema"}


# ---------------------------------------------------------------------------
# Flavour rules (decision_log_v1 D4)
# ---------------------------------------------------------------------------

class TestFlavourConstraints:

    def test_finance_on_dev_workstation_rejected_by_model(self, good_bundle):
        raw = dict(good_bundle)
        raw["server_type"] = "dev_workstation"
        raw["flavour"] = "finance"
        with pytest.raises(ValidationError):
            PersonaBundle.model_validate(raw)

    def test_finance_on_dev_workstation_rejected_by_validate(self, good_bundle):
        raw = dict(good_bundle)
        raw["server_type"] = "dev_workstation"
        raw["flavour"] = "finance"
        errors = validate(raw, now_epoch=NOW)
        assert any(e.rule_class == "schema" for e in errors)
        assert any("finance" in e.message for e in errors)

    def test_finance_on_web_and_db_allowed(self, good_bundle):
        for server_type in ("web_server", "db_server"):
            raw = dict(good_bundle)
            raw["server_type"] = server_type
            raw["flavour"] = "finance"
            # Should build without a flavour/type error (other coherence rules
            # may or may not apply, but the model constraint must pass).
            bundle = PersonaBundle.model_validate(raw)
            assert bundle.flavour.value == "finance"

    def test_flavour_changing_ports_rejected(self):
        """A flavour that declares structure (ports) is rejected (D4)."""
        bad_flavour = {
            "name": "finance",
            "applies_to": ["web_server"],
            "content_themes": ["ledgers"],
            "ports": [8443],  # <-- structural key a flavour must never carry
        }
        errors = validate_flavour_catalog(bad_flavour)
        assert errors, "a flavour declaring ports must be rejected"
        assert all(e.rule_class == "flavour_structure" for e in errors)

    def test_flavour_changing_services_rejected(self):
        bad_flavour = {
            "name": "finance",
            "applies_to": ["db_server"],
            "services": [{"name": "evil"}],  # structural key
        }
        errors = validate_flavour_catalog(bad_flavour)
        assert errors
        assert all(e.rule_class == "flavour_structure" for e in errors)


# ---------------------------------------------------------------------------
# Catalog files on disk
# ---------------------------------------------------------------------------

class TestCatalogFiles:

    @pytest.mark.parametrize("server_type", [
        "web_server", "db_server", "dev_workstation", "file_server",
    ])
    def test_type_catalog_loads_and_validates(self, server_type):
        cat = load_type_catalog(server_type)
        assert isinstance(cat, TypeCatalog)
        assert cat.server_type.value == server_type
        assert cat.packages, "a type must list packages"
        assert cat.services, "a type must list services"
        # every service with a port must have a unique port within the type
        ports = [s.port for s in cat.services if s.port is not None]
        assert len(ports) == len(set(ports)), f"{server_type} has duplicate service ports"

    def test_finance_flavour_loads_and_is_content_only(self):
        flav = load_flavour_catalog("finance")
        assert isinstance(flav, FlavourCatalog)
        assert flav.name == "finance"
        assert set(st.value for st in flav.applies_to) <= {"web_server", "db_server"}
        assert flav.honeytoken_kinds, "finance flavour should define honeytoken kinds"
