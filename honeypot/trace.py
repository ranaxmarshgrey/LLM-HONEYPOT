"""Per-command trace records (P4a, trace record in next_presentation_plan §B).

One JSON object per command, appended to a JSON-lines file (path configurable
via ``HONEYPOT_TRACE_LOG`` or the ``trace_path`` argument). Fields:

    session_id, src_ip, seq, raw_cmd, segments, handlers (per segment:
    l1|dictionary|fakefs|overlay|llm), fs_paths_touched, overlay_write,
    latency_ms, matched_patterns, attack_technique_ids, session_label, ts

``attack_technique_ids`` and ``session_label`` stay empty until P6.
"""
from __future__ import annotations

import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional


class TraceRecorder:
    """Appends one JSON line per command to the trace log."""

    def __init__(self, trace_path: Optional[str] = None) -> None:
        if trace_path is None:
            trace_path = os.environ.get("HONEYPOT_TRACE_LOG") or str(
                Path(__file__).resolve().parent.parent / "event_logging" / "logs" / "trace.jsonl")
        self._path = Path(trace_path)
        self._fh = None
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            # Keep one append handle open: re-opening per command is very slow on
            # Windows (each open triggers an AV scan).
            self._fh = open(self._path, "a", encoding="utf-8")
        except Exception:
            self._fh = None

    @property
    def path(self) -> Path:
        return self._path

    def emit(
        self,
        *,
        session_id: str,
        src_ip: str,
        seq: int,
        raw_cmd: str,
        segments: List[str],
        handlers: List[str],
        fs_paths_touched: Optional[List[str]] = None,
        overlay_write: bool = False,
        latency_ms: int = 0,
        matched_patterns: Optional[List[str]] = None,
        l0_flags: Optional[List[str]] = None,
        channel: str = "interactive",
        attack_technique_ids: Optional[List[str]] = None,
        session_label: str = "",
    ) -> dict:
        record = {
            "ts": datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "session_id": session_id,
            "src_ip": src_ip,
            "seq": seq,
            "raw_cmd": raw_cmd,
            "segments": segments,
            "handlers": handlers,
            "channel": channel,
            "fs_paths_touched": fs_paths_touched or [],
            "overlay_write": overlay_write,
            "latency_ms": latency_ms,
            "matched_patterns": matched_patterns or [],
            "l0_flags": l0_flags or [],
            "attack_technique_ids": attack_technique_ids or [],   # P6 part 1
            "session_label": session_label,                       # P6 part 2
        }
        try:
            if self._fh is not None:
                self._fh.write(json.dumps(record) + "\n")
                self._fh.flush()
        except Exception:
            pass
        return record

    def close(self) -> None:
        if self._fh is not None:
            try:
                self._fh.close()
            finally:
                self._fh = None
