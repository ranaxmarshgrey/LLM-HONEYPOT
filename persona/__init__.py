"""Persona redesign package (P2+).

This package holds the *new* persona bundle model introduced by the persona
redesign (see ``docs/design/persona_redesign_research_and_plan.md`` and
``docs/design/decision_log_v1.md``). It is deliberately independent of the
legacy runtime persona format in ``honeypot/fakefs.py`` + ``personas/*.json``.

P2 delivers three things only — schema, catalog, validator — and wires into
nothing at runtime:

    persona/schema.py      -- the §3.3 bundle schema (pydantic) + catalog models
    persona/catalog/       -- server-type and flavour definitions (YAML)
    persona/validator.py   -- the §3.5 coherence rule classes

Generation (P3) and runtime loading (P4) are explicitly out of scope here.
"""
