#!/usr/bin/env python3
"""Persona generation statistics (P3 / P3.1, option-B measurement).

Runs the generator N times per server type and writes a CSV to
``eval/results/persona_gen_<date>_<model>_<validator_version>.csv`` (override
with --out). Two modes:

  structured  the real G0-G6 pipeline (skeleton by code, LLM content, repair
              loop, template fallback).
  freeform    baseline: ONE LLM prompt (given the schema) asks for the entire
              bundle as JSON, no skeleton/templates/repair/fallback; the
              validator runs once. Shows how much the structured pipeline buys.

CSV columns:
    mode, server_type, flavour, seed, parse_ok, schema_ok, first_pass_ok,
    coherence_fail_classes, repair_rounds, fallback_used, llm_calls, wall_time_s

Usage:
    python scripts/persona_gen_stats.py --runs 3 --mode both [--flavour none|finance]
        [--no-llm] [--out stats.csv]
"""
from __future__ import annotations

import argparse
import csv
import sys
import time
from datetime import date
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

try:
    from dotenv import load_dotenv
    load_dotenv(PROJECT_ROOT / ".env")
except Exception:
    pass

import os

from persona.generator import GenInput, default_llm, generate_bundle, generate_freeform
from persona.validator import VALIDATOR_VERSION

TYPES = ["web_server", "db_server", "dev_workstation", "file_server"]
FIELDS = ["mode", "server_type", "flavour", "seed", "parse_ok", "schema_ok",
          "first_pass_ok", "coherence_fail_classes", "repair_rounds",
          "fallback_used", "llm_calls", "wall_time_s"]


class _Counter:
    """Wraps an LLM fn to count calls."""
    def __init__(self, fn):
        self.fn = fn
        self.n = 0

    def __call__(self, system, user):
        self.n += 1
        return self.fn(system, user)


def _eff_flavour(flavour: str, server_type: str) -> str:
    if flavour == "finance" and server_type in ("dev_workstation", "file_server"):
        return "none"  # finance not allowed here
    return flavour


def _coherence_classes(err_strings) -> str:
    classes = sorted({e.split("/")[0] for e in err_strings if not e.startswith("schema/")})
    return "|".join(classes)


def _run_structured(server_type, flavour, seed, base_llm) -> dict:
    counter = _Counter(base_llm) if base_llm is not None else None
    t0 = time.monotonic()
    bundle = generate_bundle(GenInput(server_type, seed=seed, flavour=flavour, org="Acme Corp"),
                             llm=counter)
    wall = time.monotonic() - t0
    p = bundle.provenance
    first = p.repair_errors[0] if p.repair_errors else []
    # the skeleton is always schema-valid, so a structured first pass can only
    # fail coherence rules.
    return {
        "mode": "structured", "server_type": server_type, "flavour": flavour, "seed": seed,
        "parse_ok": True, "schema_ok": True,
        "first_pass_ok": not first,
        "coherence_fail_classes": _coherence_classes(first),
        "repair_rounds": p.repair_rounds, "fallback_used": p.fallback_used,
        "llm_calls": counter.n if counter else 0,
        "wall_time_s": round(wall, 2),
    }


def _run_freeform(server_type, flavour, seed, base_llm) -> dict:
    counter = _Counter(base_llm)
    t0 = time.monotonic()
    try:
        errors, raw = generate_freeform(
            GenInput(server_type, seed=seed, flavour=flavour, org="Acme Corp"), llm=counter)
    except Exception:  # rate-limit exhaustion after retries, etc.
        wall = time.monotonic() - t0
        return {
            "mode": "freeform", "server_type": server_type, "flavour": flavour, "seed": seed,
            "parse_ok": False, "schema_ok": False, "first_pass_ok": False,
            "coherence_fail_classes": "llm_error", "repair_rounds": 0, "fallback_used": False,
            "llm_calls": counter.n, "wall_time_s": round(wall, 2),
        }
    wall = time.monotonic() - t0
    estr = [f"{e.rule_class}/{e.rule_id}" for e in errors]
    parse_ok = raw is not None
    schema_ok = parse_ok and not any(e.rule_class == "schema" for e in errors)
    return {
        "mode": "freeform", "server_type": server_type, "flavour": flavour, "seed": seed,
        "parse_ok": parse_ok, "schema_ok": schema_ok,
        "first_pass_ok": not errors,
        "coherence_fail_classes": _coherence_classes(estr) if schema_ok else "",
        "repair_rounds": 0, "fallback_used": False,
        "llm_calls": counter.n, "wall_time_s": round(wall, 2),
    }


def run(runs: int, flavour: str, mode: str, use_llm: bool, out) -> None:
    base_llm = default_llm() if use_llm else None
    writer = csv.DictWriter(out, fieldnames=FIELDS)
    writer.writeheader()

    rows = []
    modes = ["structured", "freeform"] if mode == "both" else [mode]
    for server_type in TYPES:
        eff = _eff_flavour(flavour, server_type)
        for i in range(runs):
            seed = 1000 + i
            if "structured" in modes:
                row = _run_structured(server_type, eff, seed, base_llm)
                rows.append(row); writer.writerow(row)
            if "freeform" in modes:
                if base_llm is None:
                    continue  # freeform needs a live LLM
                row = _run_freeform(server_type, eff, seed, base_llm)
                rows.append(row); writer.writerow(row)

    _write_summary(rows, out)


def _write_summary(rows, out) -> None:
    from collections import Counter as _C
    for m in sorted({r["mode"] for r in rows}):
        mr = [r for r in rows if r["mode"] == m]
        n = len(mr)
        if not n:
            continue
        passed = sum(1 for r in mr if r["first_pass_ok"])
        fb = sum(1 for r in mr if r["fallback_used"])
        cls = _C()
        for r in mr:
            for c in filter(None, r["coherence_fail_classes"].split("|")):
                cls[c] += 1
        top = ", ".join(f"{c}:{k}" for c, k in cls.most_common(5)) or "none"
        line = (f"# {m}: runs={n} first_pass_pass_rate={passed/n:.0%} "
                f"fallback_rate={fb/n:.0%} top_coherence_fail=[{top}]")
        if m == "freeform":
            schema_valid = [r for r in mr if r["schema_ok"]]
            parse_rate = sum(1 for r in mr if r["parse_ok"]) / n
            sv = len(schema_valid)
            coh_fail = sum(1 for r in schema_valid if r["coherence_fail_classes"])
            coh_rate = (coh_fail / sv) if sv else 0.0
            line += (f" parse_rate={parse_rate:.0%} schema_valid={sv}/{n} "
                     f"coherence_fail_rate_among_schema_valid={coh_rate:.0%}")
        out.write(line + "\n")


def _default_out_path(use_llm: bool) -> Path:
    model = os.environ.get("GEMINI_MODEL", "llm") if use_llm else "template"
    model = model.replace("/", "-")
    fname = f"persona_gen_{date.today():%Y%m%d}_{model}_{VALIDATOR_VERSION}.csv"
    return PROJECT_ROOT / "eval" / "results" / fname


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="persona generation stats")
    ap.add_argument("--runs", type=int, default=5, help="runs per server type (default 5)")
    ap.add_argument("--mode", default="both", choices=["structured", "freeform", "both"])
    ap.add_argument("--flavour", default="none", choices=["none", "finance"])
    ap.add_argument("--no-llm", action="store_true", help="force template-only (structured only)")
    ap.add_argument("--out", default=None, help="CSV output path (default: eval/results/...)")
    args = ap.parse_args(argv)

    use_llm = not args.no_llm
    out_path = Path(args.out) if args.out else _default_out_path(use_llm)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", newline="", encoding="utf-8") as fh:
        run(args.runs, args.flavour, args.mode, use_llm, fh)
    print(f"wrote {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
