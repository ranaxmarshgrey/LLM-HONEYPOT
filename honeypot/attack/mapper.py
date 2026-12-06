"""Tag observed commands with ATT&CK technique candidates."""
from functools import lru_cache
from pathlib import Path
import re

import yaml
from pydantic import BaseModel, ConfigDict


class AttackRule(BaseModel):
    """One sourced defensive detection rule."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    id: str
    pattern: str
    technique_id: str
    tactic: str
    source: str


@lru_cache(maxsize=1)
def load_rules() -> tuple[tuple[AttackRule, re.Pattern[str]], ...]:
    """Validate and compile the operator-reviewed rule table once."""
    path = Path(__file__).with_name("rules.yaml")
    rules = tuple(AttackRule.model_validate(row) for row in yaml.safe_load(path.read_text(encoding="utf-8")))
    return tuple((rule, re.compile(rule.pattern, re.IGNORECASE)) for rule in rules)


def technique_ids(segments: list[str]) -> list[str]:
    """Return a stable de-duplicated list of technique candidates."""
    normalized = [" ".join(segment.strip().split()) for segment in segments]
    return sorted({rule.technique_id for rule, pattern in load_rules()
                   if any(pattern.search(segment) for segment in normalized)})
