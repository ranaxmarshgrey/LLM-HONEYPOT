"""Adaptive honeypot core package.

Houses the five modules defined in CLAUDE.md section 4:
    Module 2 — session_manager
    Module 3 — response_engine
    Module 4 — fakefs
    Module 5 — threat_scorer
and the Cowrie glue layer (cowrie_hook).

Note (P1): runtime persona switching has been removed. The persona is loaded
once at session start and never changes; the threat scorer still runs but no
longer drives the persona.
"""
