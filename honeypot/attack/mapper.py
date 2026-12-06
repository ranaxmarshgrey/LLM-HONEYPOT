"""Map command segments to ATT&CK technique IDs from a rule table (P6 §3.10).

Every mapping is an auditable regex rule (``rules.yaml``) that cites its source,
which answers the panel's "where do the weights come from?" — there are no
weights, just transparent rules.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import yaml

_RULES_PATH = Path(__file__).resolve().parent / "rules.yaml"

# The 9 Threat Scorer PatternDetector patterns mapped onto ATT&CK techniques
# (the scorer stays for backward compat; its findings also feed technique ids).
SCORER_PATTERN_TECHNIQUES: Dict[str, List[str]] = {
    "rapid_recon_burst": ["T1082", "T1033"],
    "privilege_escalation_chain": ["T1548.003"],
    "credential_harvesting": ["T1552.001"],
    "ssh_key_theft_attempt": ["T1552.004"],
    "download_and_execute": ["T1105", "T1059.004"],
    "network_mapping": ["T1049"],
    "active_network_scan": ["T1049"],       # closest technique in our table
    "persistence_attempt": ["T1053.003"],
    "data_staging": ["T1105"],              # staged for exfil/transfer
}

_SEGMENT_SPLIT = re.compile(r"\|\||&&|[|;&]")


class _Rule:
    __slots__ = ("id", "regex", "technique_id", "tactic", "source")

    def __init__(self, d: dict):
        self.id = d["id"]
        self.regex = re.compile(d["pattern"])
        self.technique_id = d["technique_id"]
        self.tactic = d.get("tactic", "")
        self.source = d.get("source", "")


class AttackMapper:
    def __init__(self, rules_path: Optional[str] = None) -> None:
        data = yaml.safe_load(Path(rules_path or _RULES_PATH).read_text(encoding="utf-8"))
        self.rules: List[_Rule] = [_Rule(r) for r in data.get("rules", [])]

    def technique_ids(self) -> List[str]:
        return sorted({r.technique_id for r in self.rules})

    def rules_for_segment(self, segment: str) -> List[Tuple[str, str]]:
        """(rule_id, technique_id) for every rule matching this segment."""
        seg = " ".join(segment.split())
        return [(r.id, r.technique_id) for r in self.rules if r.regex.search(seg)]

    def techniques_for_command(self, raw: str) -> List[str]:
        """Deduplicated technique ids for a whole command line (all segments)."""
        found: List[str] = []
        for seg in _SEGMENT_SPLIT.split(raw):
            for _rid, tid in self.rules_for_segment(seg):
                if tid not in found:
                    found.append(tid)
        return found

    def rule_ids_for_command(self, raw: str) -> List[str]:
        ids: List[str] = []
        for seg in _SEGMENT_SPLIT.split(raw):
            for rid, _tid in self.rules_for_segment(seg):
                if rid not in ids:
                    ids.append(rid)
        return ids

    @staticmethod
    def map_scorer_patterns(pattern_names) -> List[str]:
        out: List[str] = []
        for name in pattern_names or []:
            for tid in SCORER_PATTERN_TECHNIQUES.get(name, []):
                if tid not in out:
                    out.append(tid)
        return out

    def coverage(self, commands) -> dict:
        """Which rules fire over a command list (for the coverage report)."""
        fired = {r.id: 0 for r in self.rules}
        techniques = set()
        unmatched = []
        for cmd in commands:
            rids = self.rule_ids_for_command(cmd)
            if not rids:
                unmatched.append(cmd)
            for rid in rids:
                fired[rid] += 1
            techniques.update(self.techniques_for_command(cmd))
        return {
            "rules_total": len(self.rules),
            "techniques_total": len(self.technique_ids()),
            "fired": {k: v for k, v in fired.items() if v},
            "never_fired": [k for k, v in fired.items() if v == 0],
            "techniques_seen": sorted(techniques),
            "unmatched_commands": unmatched,
        }


_DEFAULT: Optional[AttackMapper] = None


def default_mapper() -> AttackMapper:
    global _DEFAULT
    if _DEFAULT is None:
        _DEFAULT = AttackMapper()
    return _DEFAULT
