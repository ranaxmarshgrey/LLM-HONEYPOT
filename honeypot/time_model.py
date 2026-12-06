"""Runtime time model (P4a, plan §3.6: "freeze identity, not the clock").

The persona's identity is frozen, but the clock keeps running:
  - ``deployment_epoch`` is persisted on first start and never changes.
  - ``last_boot`` = deployment_epoch - a seeded offset of 3-40 days, so at
    deploy time uptime already reads a few days and then grows with the real
    clock.
  - uptime / w / last / date are computed from the real clock in the persona's
    timezone.
  - file mtimes come from the bundle; files the attacker touches get a real
    (now) mtime via the session overlay.
"""
from __future__ import annotations

import json
import os
import random
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Optional

try:
    from zoneinfo import ZoneInfo
except Exception:  # pragma: no cover
    ZoneInfo = None  # type: ignore


def resolve_deployment_epoch(state_path: Optional[str] = None,
                             clock: Callable[[], float] = time.time) -> int:
    """Return the persisted deployment epoch, creating it on first start.

    Path precedence: explicit ``state_path`` → ``HONEYPOT_STATE_FILE`` →
    ``<project>/.honeypot_state.json``.
    """
    if state_path is None:
        # Default under event_logging/logs/ (already gitignored) so it never
        # pollutes the repo root.
        state_path = os.environ.get("HONEYPOT_STATE_FILE") or str(
            Path(__file__).resolve().parent.parent / "event_logging" / "logs" / "deployment_state.json")
    p = Path(state_path)
    if p.exists():
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data.get("deployment_epoch"), int):
                return data["deployment_epoch"]
        except Exception:
            pass
    dep = int(clock())
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps({"deployment_epoch": dep}), encoding="utf-8")
    except Exception:
        pass
    return dep


class RuntimeTimeModel:
    """Live clock derived from a fixed deployment epoch + the persona timezone."""

    def __init__(self, deployment_epoch: int, seed: int, tz_name: str = "UTC",
                 clock: Callable[[], float] = time.time) -> None:
        self.deployment_epoch = int(deployment_epoch)
        rng = random.Random(seed)
        offset = rng.randint(3, 40) * 86400 + rng.randint(1, 1439) * 60
        self.last_boot_epoch = self.deployment_epoch - offset
        self._seed = seed
        self.tz_name = tz_name or "UTC"
        self._clock = clock

    def now_epoch(self) -> float:
        return self._clock()

    def _tz(self):
        if ZoneInfo is not None:
            try:
                return ZoneInfo(self.tz_name)
            except Exception:
                pass
        return timezone.utc

    def now_local(self) -> datetime:
        return self.at_epoch(self.now_epoch())

    def at_epoch(self, epoch: float) -> datetime:
        """Render an epoch in the deployment's timezone."""
        return datetime.fromtimestamp(epoch, tz=self._tz())

    def uptime_seconds(self) -> int:
        return max(1, int(self.now_epoch() - self.last_boot_epoch))

    def uptime_string(self) -> str:
        """``uptime``-style output, computed live."""
        secs = self.uptime_seconds()
        days = secs // 86400
        hours = (secs % 86400) // 3600
        mins = (secs % 3600) // 60
        if days > 0:
            up = f"{days} day{'s' if days != 1 else ''}, {hours:2d}:{mins:02d}"
        else:
            up = f"{hours:2d}:{mins:02d}"
        clock = self.now_local().strftime("%H:%M:%S")
        la = ", ".join(f"{value:.2f}" for value in self.load_average())
        return f" {clock} up {up},  1 user,  load average: {la}"

    def load_average(self) -> tuple[float, float, float]:
        """Return bounded load estimates that drift smoothly between time buckets."""
        bucket, elapsed = divmod(max(0.0, self.now_epoch() - self.deployment_epoch), 300)
        weight = elapsed / 300
        left = random.Random(f"{self._seed}:{int(bucket)}")
        right = random.Random(f"{self._seed}:{int(bucket) + 1}")
        return tuple((1 - weight) * left.uniform(0.05, 0.8) + weight * right.uniform(0.05, 0.8)
                     for _ in range(3))

    def date_string(self) -> str:
        """``date``-style output in the persona timezone."""
        tzabbr = self.now_local().strftime("%Z") or "UTC"
        return self.now_local().strftime(f"%a %b %e %H:%M:%S {tzabbr} %Y")
