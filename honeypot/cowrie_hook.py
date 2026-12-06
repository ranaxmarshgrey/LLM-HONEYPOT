"""Cowrie glue layer (Sprint 3).

Hooks our system into Cowrie's command handler so that commands are
intercepted BEFORE Cowrie's default processing, routed through our
Response Engine, and our output returned to the attacker in place of
Cowrie's.

Two public entry points:

    ``HoneypotCommandDispatcher``
        Drop-in replacement for Cowrie's ``HoneyPotCommand.call()`` loop.
        Instantiated once per SSH session by ``create_dispatcher()``.

    ``create_dispatcher(session_id, attacker_ip, persona_name)``
        Factory used by the Cowrie session-setup hook.

Touch points in Cowrie (per CLAUDE.md §5 Module 1):
    cowrie/shell/command.py — import ``create_dispatcher``, call
        ``dispatcher.dispatch(cmd)`` instead of Cowrie's built-in handler.

Do NOT modify Cowrie's SSH handshake, auth flow, or session tracking —
keep this hook as small as possible (§12 risk table).

Sprint target: Sprint 3.
"""
from __future__ import annotations

import asyncio
import logging
import os
import time
import uuid
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from dictionary.command_handlers import SimpleSession
from dictionary.command_registry import lookup as _registry_lookup
from event_logging.session_logger import SessionLogger
from honeypot.command_parser import parse_command
from honeypot.fakefs import FakeFS
from honeypot.l0_filter import l0_filter
from honeypot.l1_identity import L1Layer, chain_parts, pipeline_stages
from honeypot.l4_llm import L4Layer
from honeypot.response_engine import ResponseEngine
from honeypot.session_overlay import SessionOverlay
from honeypot.state_store import StateStore, runtime_state_db_path
from honeypot.threat_scorer import ThreatScorer
from honeypot.time_model import RuntimeTimeModel, resolve_deployment_epoch
from honeypot.trace import TraceRecorder

logger = logging.getLogger(__name__)

_FILE_READ_COMMANDS = {"cat", "head", "tail", "less", "more"}
_DECOY_CHECK_COMMANDS = {"cat", "less", "head", "tail", "ls", "find", "grep", "strings"}

_SOURCE_TO_LOG_SOURCE = {
    "fast_path": "dict",
    "llm": "llm_primary",
    "fallback": "llm_fallback",
    "error": "error",
}




class HoneypotCommandDispatcher:
    """Per-session command dispatcher bridging Cowrie to our Response Engine.

    Owns the session's FakeFS instance, SimpleSession state, ResponseEngine,
    and SessionLogger reference. Each SSH connection gets one dispatcher via
    ``create_dispatcher()``.

    Args:
        session_id: Unique session identifier (from Cowrie or auto-generated).
        attacker_ip: Source IP of the SSH connection.
        attacker_port: Source port of the SSH connection.
        persona_name: Initial persona to load (default ``"generic_linux"``).
        session_logger: Shared logger instance (created if not provided).
    """

    def __init__(
        self,
        session_id: str,
        attacker_ip: str,
        attacker_port: int = 0,
        persona_name: str = "generic_linux",
        session_logger: Optional[SessionLogger] = None,
        login_user: Optional[str] = None,
        bundle=None,
        deployment_epoch: Optional[int] = None,
        clock=None,
        trace: Optional[TraceRecorder] = None,
        state_store: Optional[StateStore] = None,
        l4_llm=None,
        persistent: bool = False,
    ) -> None:
        self._session_id = session_id
        self._attacker_ip = attacker_ip
        self._attacker_port = attacker_port
        self._bundle = bundle
        self._closed = False
        self._owns_store = state_store is None
        self._store = state_store if state_store is not None else StateStore(
            db_path=runtime_state_db_path() if persistent else None)

        # P4a: the bundle is the single source of truth. If a bundle is given,
        # FakeFS is built from it; otherwise the legacy persona file is loaded.
        if bundle is not None:
            from persona.bundle_adapter import fakefs_from_bundle
            self._fakefs = fakefs_from_bundle(bundle)
            self._persona_name = bundle.server_type.value
            seed = bundle.seed
            tz_name = bundle.identity.timezone
            cpu_model, cores, mem_mb = (bundle.identity.cpu_model,
                                        bundle.identity.cores, bundle.identity.mem_mb)
        else:
            self._fakefs = FakeFS(persona_name)
            self._persona_name = persona_name
            seed = 0
            tz_name = self._fakefs.get_system_info().get("timezone", "UTC")
            cpu_model, cores, mem_mb = "", 0, 0

        # Runtime time model (plan §3.6): deployment epoch persisted on first start.
        import time as _time
        clock = clock or _time.time
        if deployment_epoch is None:
            deployment_epoch = resolve_deployment_epoch(clock=clock)
        self._time_model = RuntimeTimeModel(deployment_epoch, seed, tz_name, clock=clock)

        # L1 deterministic identity & privilege layer (plan §3.7).
        self._l1 = L1Layer(self._fakefs, self._time_model, _registry_lookup,
                           cpu_model=cpu_model, cores=cores, mem_mb=mem_mb)
        self._scorer = ThreatScorer()
        self._owns_trace = trace is None
        self._trace = trace or TraceRecorder()
        self._seq = 0
        # L4 LLM path with per-IP memo + validator + quota (built after the
        # session exists so it can read cwd/overlay).
        self._l4 = L4Layer(self._fakefs, self._store, attacker_ip, l4_llm, clock=clock,
                           bundle_hash=(self._bundle.content_hash if self._bundle else None))

        async def handle_unknown(raw: str, session: SimpleSession) -> Tuple[str, str]:
            return await self._l4.handle(raw, session, self._session_id)

        self._engine = ResponseEngine(self._fakefs, unknown_handler=handle_unknown)

        if login_user:
            user_info = self._fakefs.get_user(login_user)
            if user_info is None:
                user_info = self._pick_primary_user()
        else:
            user_info = self._pick_primary_user()

        env = self._fakefs.get_environment(user_info.username)
        # P4b: the write overlay is per source-IP and persisted in the state
        # store, so attacker-created files survive reconnects and restarts.
        overlay = SessionOverlay(default_owner=user_info.username,
                                 default_group=user_info.username,
                                 store=self._store, ip=attacker_ip)
        self._store.touch_activity(attacker_ip)
        self._session = SimpleSession(
            current_directory=user_info.home,
            current_user=user_info.username,
            command_history=[],
            environment=dict(env),
            overlay=overlay,
        )

        # P1: the persona is loaded once at session start and never changes.
        # The threat scorer still runs, but it no longer drives the persona.
        # (self._persona_name was set above from the bundle or persona name.)
        self._threat_score = 0
        self._start_time = time.monotonic()
        self._planted_paths: set = set()

        self._logger = session_logger or SessionLogger()
        self._logger.log_session_start(
            session_id=session_id,
            attacker_ip=attacker_ip,
            attacker_port=attacker_port,
        )

        # P6: ATT&CK mapper, session classifier, per-IP honeytokens, canary.
        from honeypot.attack import default_mapper
        from honeypot.classifier import SessionClassifier
        from honeypot import honeytokens as _honeytokens
        self._mapper = default_mapper()
        self._classifier = SessionClassifier(clock=clock)
        self.channel = "interactive"          # ssh_server sets "exec" for exec channels
        self._session_label = ""
        if self._bundle is not None and self._bundle.honeytokens:
            try:
                _honeytokens.issue_for_ip(self._bundle, self._store, attacker_ip,
                                          self._session.overlay)
            except Exception:
                logger.debug("honeytoken issue failed", exc_info=True)

    def _pick_primary_user(self):
        """Select the first interactive (non-system) non-root user."""
        for u in self._fakefs.persona.users:
            if (
                not u.shell.endswith("nologin")
                and not u.shell.endswith("false")
                and u.username != "root"
            ):
                return u
        return self._fakefs.persona.users[0]

    @property
    def session_id(self) -> str:
        return self._session_id

    @property
    def session(self) -> SimpleSession:
        return self._session

    @property
    def fakefs(self) -> FakeFS:
        return self._fakefs

    @property
    def persona_name(self) -> str:
        return self._persona_name

    @property
    def prompt(self) -> str:
        """Current shell prompt string (PS1-style)."""
        user = self._session.current_user
        host = self._fakefs.hostname
        cwd = self._session.current_directory
        home = None
        u = self._fakefs.get_user(user)
        if u:
            home = u.home
        if home and cwd == home:
            cwd_display = "~"
        elif home and cwd.startswith(home + "/"):
            cwd_display = "~" + cwd[len(home):]
        else:
            cwd_display = cwd
        prefix = "#" if user == "root" else "$"
        return f"{user}@{host}:{cwd_display}{prefix} "

    def dispatch(self, raw_input: str) -> Tuple[str, str]:
        """Synchronous entry point Cowrie calls for each command line.

        Args:
            raw_input: Exactly what the attacker typed.

        Returns:
            A ``(response_text, source)`` tuple. ``source`` is one of
            ``"fast_path"``, ``"llm"``, or ``"fallback"``.
        """
        loop = _get_or_create_event_loop()
        return loop.run_until_complete(self.dispatch_async(raw_input))

    async def dispatch_async(self, raw_input: str) -> Tuple[str, str]:
        """Async entry point for environments with a running event loop.

        Pipeline per command:
            1. ResponseEngine produces (response, source, threat_decision)
            2. Update session state (history, score, patterns)
            3. Log the command with threat data
            4. Return response to attacker

        Note (P1): the persona is fixed for the whole session. The threat
        score is still computed and logged, but it no longer triggers any
        persona change.

        Args:
            raw_input: Exactly what the attacker typed.

        Returns:
            A ``(response_text, source)`` tuple.
        """
        # 0. L0 input filter: sanitize + FLAG injection attempts (never block).
        self._session.overlay.refresh()
        self._store.touch_activity(self._attacker_ip)
        raw_input, l0_flags = l0_filter(raw_input)

        # 1. Route (with latency timing):
        #    L1   — identity/privilege lines, answered deterministically, never LLM.
        #    fast — registered dictionary commands via the response engine.
        #    L4   — everything else: per-IP memo → LLM (validated) → fallback.
        t0 = time.monotonic()
        self._seq += 1
        l1_segments: Optional[list] = None
        l1_handlers: Optional[list] = None
        l1_paths: list = []
        if self._l1.claims(raw_input):
            l1 = self._l1.handle(raw_input, self._session)
            response, source = l1.text, "l1"
            l1_segments, l1_handlers, l1_paths = l1.segments, l1.handlers, l1.fs_paths_touched
            decision = self._scorer.score_command(raw_input.strip(), self._session)
        else:
            response, source, decision = await self._engine.handle_command(
                raw_input, self._session,
            )
        latency_ms = round((time.monotonic() - t0) * 1000)

        # 2. Update session state
        self._threat_score = max(self._threat_score, decision.new_total_score)

        # Keep the session's persona name in sync (fixed for the session).
        self._session.active_persona = self._persona_name

        self._session.command_history.append({
            "raw": raw_input.strip(),
            "output": response[:200],
            "source": source,
            "cwd": self._session.current_directory,
            "category": decision.command_category.value,
            "score_delta": decision.score_delta,
        })

        for p in decision.patterns_detected:
            self._session.patterns_detected.add(p)
        self._session.threat_score = self._threat_score

        # 3. Map finer-grained log source
        parsed = parse_command(raw_input.strip())
        if source == "l1":
            log_source = "l1"
        elif source in ("memo", "cache"):
            log_source = source
        else:
            log_source = _SOURCE_TO_LOG_SOURCE.get(source, "error")
            if source == "fast_path" and parsed.binary in _FILE_READ_COMMANDS:
                log_source = "fakefs"

        # 4. Log command with latency
        self._logger.log_command(
            session_id=self._session_id,
            command=raw_input.strip(),
            cwd=self._session.current_directory,
            threat_score_after=self._threat_score,
            persona=self._persona_name,
            response_source=log_source,
            latency_ms=latency_ms,
            threat_category=decision.command_category.value,
            threat_score_delta=decision.score_delta,
            threat_level=decision.threat_level.value,
            patterns_detected=decision.patterns_detected or None,
        )

        # 5. Detect decoy/honeytoken access (no paths are planted in P1, but
        #    the mechanism stays for the honeytoken add-on in a later phase)
        if self._planted_paths and parsed.binary in _DECOY_CHECK_COMMANDS:
            decoy_hit = self._check_decoy_access(parsed)
            if decoy_hit:
                self._logger.log_decoy_access(
                    session_id=self._session_id,
                    path=decoy_hit,
                    command=raw_input.strip(),
                )

        # 6. P6: ATT&CK techniques, honeytoken reuse, AI-agent canary, classify.
        from honeypot import canary as _canary, honeytokens as _honeytokens
        technique_ids = self._mapper.techniques_for_command(raw_input)
        for tid in self._mapper.map_scorer_patterns(decision.patterns_detected):
            if tid not in technique_ids:
                technique_ids.append(tid)

        canary_hit = _canary.enabled() and _canary.triggered(raw_input)
        if canary_hit:
            self._store.log_event(self._attacker_ip, "canary_trigger", raw_input.strip()[:80])

        reuse = _honeytokens.detect_in_command(
            self._store, self._attacker_ip, raw_input, self._session_id)
        if reuse:
            self._logger.log_decoy_access(
                session_id=self._session_id, path=reuse["path"],
                command=raw_input.strip())

        self._classifier.observe(raw_input, channel=self.channel, canary=canary_hit)
        self._session_label = self._classifier.classify()

        # 7. Emit the per-command trace record.
        if l1_segments is not None:
            segments, handlers = l1_segments, l1_handlers
        else:
            segments = [s for part in chain_parts(raw_input) for s in pipeline_stages(part)]
            if not segments:
                segments = [raw_input.strip()]
            handlers = [log_source] * len(segments)
        self._trace.emit(
            session_id=self._session_id,
            src_ip=self._attacker_ip,
            seq=self._seq,
            raw_cmd=raw_input.strip(),
            segments=segments,
            handlers=handlers,
            channel=self.channel,
            fs_paths_touched=l1_paths,
            overlay_write=parsed.binary in ("touch", "mkdir", "rm", "cp", "mv"),
            latency_ms=latency_ms,
            matched_patterns=list(decision.patterns_detected or []),
            l0_flags=l0_flags,
            attack_technique_ids=technique_ids,
            session_label=self._session_label,
        )

        return response, source

    def _check_decoy_access(self, parsed) -> Optional[str]:
        """Return the planted path accessed by this command, or None."""
        for arg in parsed.args:
            if arg.startswith("-"):
                continue
            resolved = self._fakefs.resolve_path(
                self._session.current_directory, arg,
            )
            if resolved in self._planted_paths:
                return resolved
            if parsed.binary in ("ls", "find"):
                prefix = resolved.rstrip("/") + "/"
                for pp in self._planted_paths:
                    if pp.startswith(prefix):
                        return pp
        return None

    @property
    def session_label(self) -> str:
        """Current classifier label (P6). Deprecated numeric threat score is not
        surfaced here."""
        return self._classifier.classify()

    def close(self) -> None:
        """End this session. Emits a session_end log event + the final label."""
        if self._closed:
            return
        self._closed = True
        label = self._classifier.classify()
        self._session_label = label
        self._store.log_event(self._attacker_ip, "session_label", label)
        self._logger.log_session_end(session_id=self._session_id)
        if self._owns_trace:
            self._trace.close()
        if self._owns_store:
            self._store.close()


    def get_summary(self) -> dict:
        """Return the session logger's summary for this session."""
        return self._logger.get_session_summary(self._session_id)


def _load_runtime_bundle():
    """P4a: load the persona bundle that is the runtime source of truth.

    ``HONEYPOT_PERSONA_BUNDLE`` points at a persona.json (hash-verified loader
    from P3). If it is unset, no bundle is used (legacy persona path). If it is
    set but missing/invalid, a template-only bundle is generated from
    ``HONEYPOT_SERVER_TYPE`` (+ ``HONEYPOT_SEED``) and a WARNING is logged — the
    demo must never fail to start.
    """
    bundle_path = os.environ.get("HONEYPOT_PERSONA_BUNDLE", "").strip()
    if not bundle_path:
        return None
    from persona.generator import GenInput, generate_bundle, load_bundle
    try:
        return load_bundle(bundle_path)
    except Exception as exc:
        server_type = os.environ.get("HONEYPOT_SERVER_TYPE", "web_server").strip() or "web_server"
        seed = int(os.environ.get("HONEYPOT_SEED", "1") or "1")
        logger.warning(
            "persona bundle %r could not be loaded (%s); generating a "
            "template-only %s bundle so the honeypot still starts",
            bundle_path, exc, server_type,
        )
        return generate_bundle(GenInput(server_type, seed=seed), llm=None)


def create_dispatcher(
    session_id: Optional[str] = None,
    attacker_ip: str = "0.0.0.0",
    attacker_port: int = 0,
    persona_name: str = "generic_linux",
    session_logger: Optional[SessionLogger] = None,
    login_user: Optional[str] = None,
    bundle=None,
    runtime: bool = False,
) -> HoneypotCommandDispatcher:
    """Factory: create a per-session dispatcher.

    If ``bundle`` is given (or ``HONEYPOT_PERSONA_BUNDLE`` is set), the bundle is
    the single source of truth and FakeFS is built from it. Otherwise the legacy
    ``persona_name`` file is loaded (kept for existing tests/tools).
    """
    if session_id is None:
        session_id = uuid.uuid4().hex[:12]

    if bundle is None:
        bundle = _load_runtime_bundle()

    if bundle is None and runtime:
        from persona.generator import GenInput, generate_bundle
        bundle = generate_bundle(GenInput(
            os.environ.get("HONEYPOT_SERVER_TYPE") or "web_server",
            seed=int(os.environ.get("HONEYPOT_SEED") or "1")), llm=None)

    if bundle is None and os.environ.get("HONEYPOT_REQUIRE_BUNDLE", "").strip() == "1":
        raise RuntimeError(
            "HONEYPOT_REQUIRE_BUNDLE=1: refusing to load a legacy persona JSON; "
            "set HONEYPOT_PERSONA_BUNDLE (or HONEYPOT_SERVER_TYPE for a template "
            "bundle). Legacy personas are for tests only."
        )

    if bundle is None:
        # Legacy path: profile mode may swap in the generated profile persona.
        if persona_name == "generic_linux":
            profile_json = Path(__file__).resolve().parent.parent / "personas" / "profile.json"
            if os.environ.get("HONEYPOT_PROFILE", "").strip() == "1" and profile_json.exists():
                persona_name = "profile"

    l4_llm = None
    if runtime or bundle is not None:
        from honeypot.response_engine import _detect_llm_provider, call_llm_with_fallback

        async def call_runtime_llm(system: str, user: str) -> str:
            output, source = await call_llm_with_fallback(system, user, "command")
            if source != "llm":
                raise RuntimeError("Runtime LLM unavailable")
            return output

        if _detect_llm_provider()[0] != "none":
            l4_llm = call_runtime_llm

    return HoneypotCommandDispatcher(
        session_id=session_id,
        attacker_ip=attacker_ip,
        attacker_port=attacker_port,
        persona_name=persona_name,
        session_logger=session_logger,
        login_user=login_user,
        bundle=bundle,
        l4_llm=l4_llm,
        persistent=runtime,
    )


def _get_or_create_event_loop() -> asyncio.AbstractEventLoop:
    """Get the current event loop or create one if none exists."""
    try:
        loop = asyncio.get_event_loop()
        if loop.is_closed():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
        return loop
    except RuntimeError:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        return loop
