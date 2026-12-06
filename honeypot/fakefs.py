"""Module 4 — FakeFS (Fake File System).

The single source of truth for all simulated system state: directory tree,
file contents, process list, users/groups, network state, and the active
persona. Every other module MUST query FakeFS before responding — nothing
invents facts (CLAUDE.md §9 Rule 1).

Backed by per-persona JSON files in ``personas/``. Enforces the 8
consistency rules defined in ``honeypot/persona_validator.py`` at load time
and on every persona switch.

Sprint target: Sprint 2.
"""
from __future__ import annotations

import copy
import json
import logging
import os
import stat as stat_mod
from math import ceil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from pydantic import BaseModel, Field, field_validator, model_validator

from honeypot.persona_validator import validate as _validate_persona

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from honeypot.session_overlay import SessionOverlay

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Pydantic models — every JSON persona is validated against these on load.
# ---------------------------------------------------------------------------

class SystemInfo(BaseModel):
    hostname: str
    fqdn: Optional[str] = None
    os: str
    kernel: str
    arch: str
    uptime_seconds: int
    boot_time: str
    timezone: str
    locale: str


class NetworkInterface(BaseModel):
    name: str
    ip: str
    mac: str
    netmask: str
    broadcast: Optional[str] = None
    state: str
    rx_bytes: int
    tx_bytes: int


class ActiveConnection(BaseModel):
    proto: str
    local_addr: str
    foreign_addr: str
    state: str
    pid: int
    program: str


class NetworkInfo(BaseModel):
    interfaces: List[NetworkInterface]
    open_ports: List[int]
    active_connections: List[ActiveConnection]


class UserInfo(BaseModel):
    username: str
    uid: int
    gid: int
    home: str
    shell: str
    groups: List[str]
    password_hash: str
    last_login: Optional[str] = None
    last_login_from: Optional[str] = None


class ProcessInfo(BaseModel):
    pid: int
    ppid: int
    user: str
    cpu_percent: float
    mem_percent: float
    vsz: int
    rss: int
    tty: str
    stat: str
    start: str
    time: str
    command: str
    start_epoch: Optional[int] = None


class FileEntry(BaseModel):
    type: str  # "file" or "directory"
    owner: str
    group: str
    permissions: str
    created: str
    modified: str
    size_bytes: Optional[int] = None
    content: Optional[str] = None
    children: Optional[List[str]] = None
    link_target: Optional[str] = None
    link_count: Optional[int] = None


class DiskInfo(BaseModel):
    total_gb: Union[int, float]
    used_gb: Union[int, float]
    available_gb: Union[int, float]
    use_percent: int
    filesystem: str
    mount: str


class MemoryInfo(BaseModel):
    total_mb: int
    used_mb: int
    free_mb: int
    shared_mb: int
    buff_cache_mb: int
    available_mb: int


class PackageInfo(BaseModel):
    name: str
    version: str


class ServiceInfo(BaseModel):
    name: str
    unit: str
    port: Optional[int] = None
    process_cmdline: str = ""
    user: str = "root"
    config_paths: List[str] = Field(default_factory=list)


class CronInfo(BaseModel):
    user: str
    schedule: str
    command: str


class Persona(BaseModel):
    """Top-level Pydantic model matching the persona JSON schema."""

    persona_id: str
    display_name: str
    threat_trigger_level: str
    schema_version: int = 1

    system: SystemInfo
    network: NetworkInfo
    users: List[UserInfo]
    processes: List[ProcessInfo]
    filesystem: Dict[str, FileEntry]
    disk: DiskInfo
    memory: MemoryInfo
    environment_defaults: Dict[str, Dict[str, str]]

    # P4b: carried from the persona bundle so dpkg/systemctl/ss/crontab can be
    # bundle-sourced. Optional with defaults so legacy persona JSONs still load.
    packages: List[PackageInfo] = Field(default_factory=list)
    services: List[ServiceInfo] = Field(default_factory=list)
    cron: List[CronInfo] = Field(default_factory=list)

    model_config = {"extra": "forbid"}

    @field_validator("filesystem", mode="before")
    @classmethod
    def _parse_filesystem(cls, v: Any) -> Any:
        if isinstance(v, dict):
            return {path: FileEntry(**entry) if isinstance(entry, dict) else entry
                    for path, entry in v.items()}
        return v


# ---------------------------------------------------------------------------
# Persona directory discovery
# ---------------------------------------------------------------------------

_PERSONAS_DIR = Path(__file__).resolve().parent.parent / "personas"


def _find_persona_path(name: str) -> Path:
    path = _PERSONAS_DIR / f"{name}.json"
    if not path.exists():
        raise FileNotFoundError(f"persona file not found: {path}")
    return path


# ---------------------------------------------------------------------------
# FakeFS
# ---------------------------------------------------------------------------

class FakeFS:
    """Single source of truth for all simulated Linux system state.

    Constructed from a persona JSON file, validated with Pydantic on load.
    All query methods return strings formatted exactly as a real Linux
    command would — the Response Engine calls these directly.
    """

    def __init__(self, persona_name: str = "generic_linux") -> None:
        """Load and validate a persona by name.

        Args:
            persona_name: Basename (no extension) of a file under ``personas/``.

        Raises:
            FileNotFoundError: persona JSON does not exist.
            pydantic.ValidationError: JSON doesn't match the schema.
            ValueError: persona violates one or more consistency rules.
        """
        self._persona_name = persona_name
        self._persona: Persona = self._load(persona_name)
        self._raw: dict = self._load_raw(persona_name)
        self._session_processes: List[ProcessInfo] = []
        self._session_hostname: Optional[str] = None

    @classmethod
    def from_raw(cls, raw: dict, name: str = "bundle") -> "FakeFS":
        """Construct a FakeFS from an in-memory legacy-format raw dict.

        Used by the bundle adapter (P4a) so the runtime FakeFS can be built from
        a persona *bundle* instead of a ``personas/*.json`` file. Validates the
        same way ``__init__`` does.
        """
        self = cls.__new__(cls)
        self._persona_name = name
        self._persona = Persona.model_validate(raw)
        now = datetime.now(tz=timezone.utc)
        errors = _validate_persona(raw, now)
        if errors:
            raise ValueError("persona consistency violations:\n"
                             + "\n".join(f"  - {e}" for e in errors))
        self._raw = raw
        self._session_processes = []
        self._session_hostname = None
        return self

    # ------------------------------------------------------------------
    # Internal loaders
    # ------------------------------------------------------------------

    @staticmethod
    def _load_raw(name: str) -> dict:
        path = _find_persona_path(name)
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)

    @staticmethod
    def _load(name: str) -> Persona:
        raw = FakeFS._load_raw(name)
        persona = Persona.model_validate(raw)

        now = datetime.now(tz=timezone.utc)
        errors = _validate_persona(raw, now)
        if errors:
            msg = "persona consistency violations:\n" + "\n".join(f"  - {e}" for e in errors)
            raise ValueError(msg)

        return persona

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def persona_name(self) -> str:
        return self._persona_name

    @property
    def hostname(self) -> str:
        if self._session_hostname is not None:
            return self._session_hostname
        return self._persona.system.hostname

    @property
    def persona(self) -> Persona:
        return self._persona

    # ------------------------------------------------------------------
    # Query methods — all return terminal-ready strings
    # ------------------------------------------------------------------

    def get_directory_listing(
        self,
        path: str,
        flags: Optional[List[str]] = None,
        overlay: Optional[SessionOverlay] = None,
    ) -> str:
        """Simulate ``ls`` for a given path.

        Supports flags: ``-a`` (show dotfiles), ``-l`` (long format),
        ``-la``/``-al`` (both).

        Args:
            overlay: Optional session overlay. When provided, overlay
                entries are merged with FakeFS and deletions are respected.

        Raises:
            FileNotFoundError: path does not exist in the filesystem.
            PermissionError: caller would not be able to read the directory.
        """
        flags = flags or []
        flag_str = " ".join(flags)
        show_hidden = any(f in flag_str for f in ("-a", "-la", "-al", "-lah", "-alh"))
        long_fmt = any(f in flag_str for f in ("-l", "-la", "-al", "-lah", "-alh"))

        # Check overlay for deleted paths
        if overlay and path in overlay.deleted_paths:
            raise FileNotFoundError(f"ls: cannot access '{path}': No such file or directory")

        entry = self._persona.filesystem.get(path)
        overlay_entry = overlay.entries.get(path) if overlay else None

        if entry is None and overlay_entry is None:
            raise FileNotFoundError(f"ls: cannot access '{path}': No such file or directory")

        # If it's a file (overlay or FakeFS)
        if overlay_entry and overlay_entry.type == "file":
            if long_fmt:
                return self._format_long_entry(path, entry) if entry else path.rsplit("/", 1)[-1]
            return path.rsplit("/", 1)[-1]
        if entry is not None and entry.type == "file" and overlay_entry is None:
            if long_fmt:
                return self._format_long_entry(path, entry)
            return path.rsplit("/", 1)[-1]

        # Directory listing — merge overlay children if available
        if overlay:
            children = overlay.get_merged_children(path, self)
        else:
            children = list(entry.children or []) if entry else []

        if not show_hidden:
            children = [c for c in children if not c.startswith(".")]

        if not long_fmt:
            if show_hidden:
                children = [".", ".."] + children
            return "  ".join(children) if children else ""

        lines: List[str] = []
        total_blocks = 0

        listing_items: List[Tuple[str, Optional[FileEntry]]] = []
        if show_hidden:
            listing_items.append((".", entry))
            parent_path = path.rsplit("/", 1)[0] or "/"
            parent_entry = self._persona.filesystem.get(parent_path, entry)
            listing_items.append(("..", parent_entry))

        for child_name in children:
            child_path = f"{path.rstrip('/')}/{child_name}"
            child_entry = self._persona.filesystem.get(child_path)
            listing_items.append((child_name, child_entry))

        for name, ent in listing_items:
            if ent is None:
                continue
            size = ent.size_bytes if ent.size_bytes is not None else 4096
            total_blocks += (size + 1023) // 1024 * 2
            lines.append(self._format_long_line(name, ent))

        header = f"total {total_blocks}"
        return header + "\n" + "\n".join(lines) if lines else header

    def get_file_content(
        self, path: str, overlay: Optional[SessionOverlay] = None,
    ) -> str:
        """Return the content of a fake file.

        Args:
            overlay: Optional session overlay checked before FakeFS.

        Raises:
            FileNotFoundError: path does not exist.
            IsADirectoryError: path is a directory.
            PermissionError: file permissions would block the read.
        """
        if overlay:
            if path in overlay.deleted_paths:
                raise FileNotFoundError(f"cat: {path}: No such file or directory")
            if path in overlay.entries:
                oe = overlay.entries[path]
                if oe.type == "directory":
                    raise IsADirectoryError(f"cat: {path}: Is a directory")
                return oe.content

        entry = self._persona.filesystem.get(path)
        if entry is None:
            raise FileNotFoundError(f"cat: {path}: No such file or directory")
        if entry.type == "directory":
            raise IsADirectoryError(f"cat: {path}: Is a directory")
        if entry.content is None:
            raise PermissionError(f"cat: {path}: Permission denied")
        return entry.content

    def get_process_list(self, flags: Optional[List[str]] = None) -> str:
        """Simulate ``ps`` output.

        Supports ``aux`` (BSD-style full listing, the default) and ``-ef``
        (System V style).  Includes session-injected processes from
        ``add_session_process()``.
        """
        flags = flags or ["aux"]
        flag_str = " ".join(flags)
        all_procs = self.get_process_snapshot()

        if "-ef" in flag_str or "-e" in flag_str:
            lines = ["UID          PID    PPID  C STIME TTY          TIME CMD"]
            for p in all_procs:
                lines.append(
                    f"{p.user:<12s} {p.pid:>5d} {p.ppid:>7d}  {int(p.cpu_percent)} "
                    f"{p.start:>5s} {p.tty:<8s} {p.time:>8s} {p.command}"
                )
        else:
            lines = ["USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND"]
            for p in all_procs:
                lines.append(
                    f"{p.user:<12s} {p.pid:>5d} {p.cpu_percent:>4.1f} {p.mem_percent:>4.1f} "
                    f"{p.vsz:>6d} {p.rss:>5d} {p.tty:<8s} {p.stat:<4s} {p.start:>5s} "
                    f"{p.time:>6s} {p.command}"
                )
        return "\n".join(lines)

    def get_user_list(self) -> str:
        """Return a formatted list of interactive users (like ``cut -d: -f1 /etc/passwd``)."""
        passwd = self._persona.filesystem.get("/etc/passwd")
        if passwd and passwd.content:
            return "\n".join(
                line.split(":")[0] for line in passwd.content.splitlines() if line
            )
        return "\n".join(u.username for u in self._persona.users)

    def get_user(self, username: str) -> Optional[UserInfo]:
        """Look up a structured user by name."""
        for u in self._persona.users:
            if u.username == username:
                return u
        return None

    def add_session_process(self, process_dict: dict) -> None:
        """Add a process visible only in this FakeFS instance.

        Does not modify the persona JSON.  The process appears in
        ``get_process_list()`` output alongside the persona's processes.
        """
        existing_pids = {p.pid for p in self._persona.processes}
        existing_pids.update(p.pid for p in self._session_processes)
        pid = max(existing_pids, default=1000) + 1

        defaults = {
            "pid": pid,
            "ppid": 1,
            "user": "root",
            "cpu_percent": 0.1,
            "mem_percent": 0.3,
            "vsz": 256000,
            "rss": 12000,
            "tty": "?",
            "stat": "Ssl",
            "start": "Apr20",
            "time": "0:02",
            "command": "",
        }
        defaults.update(process_dict)
        self._session_processes.append(ProcessInfo(**defaults))

    def set_session_hostname(self, hostname: str) -> None:
        """Override hostname for this session only.

        Does not modify the persona JSON.  Affects ``hostname``,
        ``get_hostname()``, and the shell prompt.
        """
        self._session_hostname = hostname

    def get_environment(self, user: str) -> Dict[str, str]:
        """Return the environment variable dict for a user.

        Falls back to a minimal set derived from the user record if the
        persona does not define ``environment_defaults`` for this user.
        """
        if user in self._persona.environment_defaults:
            return dict(self._persona.environment_defaults[user])

        u = self.get_user(user)
        if u is None:
            return {
                "USER": user,
                "HOME": f"/home/{user}",
                "SHELL": "/bin/bash",
                "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "LANG": self._persona.system.locale,
                "PWD": f"/home/{user}",
            }
        return {
            "USER": u.username,
            "HOME": u.home,
            "SHELL": u.shell,
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "LANG": self._persona.system.locale,
            "PWD": u.home,
            "PS1": f"{u.username}@{self._persona.system.hostname}:~$ ",
        }

    def get_system_info(self) -> dict:
        """Return a dict of system facts for prompt construction."""
        s = self._persona.system
        return {
            "hostname": s.hostname,
            "fqdn": s.fqdn or f"{s.hostname}.localdomain",
            "os": s.os,
            "kernel": s.kernel,
            "arch": s.arch,
            "uptime_seconds": s.uptime_seconds,
            "boot_time": s.boot_time,
            "timezone": s.timezone,
            "locale": s.locale,
        }

    def get_uptime_string(self) -> str:
        """Simulate ``uptime`` output."""
        secs = self._persona.system.uptime_seconds
        days = secs // 86400
        hours = (secs % 86400) // 3600
        minutes = (secs % 3600) // 60

        if days > 0:
            up_str = f"up {days} days, {hours:2d}:{minutes:02d}"
        elif hours > 0:
            up_str = f"up {hours:2d}:{minutes:02d}"
        else:
            up_str = f"up {minutes} min"

        user_count = sum(
            1 for u in self._persona.users
            if not u.shell.endswith("nologin") and not u.shell.endswith("false")
        )
        load = "0.08, 0.03, 0.01"

        now_str = datetime.now(tz=timezone.utc).strftime("%H:%M:%S")
        return f" {now_str} {up_str},  {user_count} user,  load average: {load}"

    def set_runtime_time_model(self, model) -> None:
        """Bind the deployment clock and refresh virtual mount timestamps."""
        self._runtime_time_model = model
        stamp = datetime.fromtimestamp(model.last_boot_epoch, timezone.utc).isoformat()
        for path in ("/proc", "/sys", "/dev", "/run", "/dev/shm"):
            entry = self._persona.filesystem.get(path)
            if entry is not None:
                entry.modified = stamp

    def get_process_snapshot(self) -> List[ProcessInfo]:
        """Compute shared ps, top and systemd process fields."""
        processes = list(self._persona.processes) + self._session_processes
        model = getattr(self, "_runtime_time_model", None)
        if model is None:
            return processes
        now = model.now_epoch()
        result = []
        for proc in processes:
            delay = 0 if proc.pid == 1 else 2 + proc.pid % 50
            start = int(max(model.last_boot_epoch, min(now, model.last_boot_epoch + delay)))
            age = max(0, now - start)
            cpu_secs = int(age * min(100, max(0, proc.cpu_percent)) / 100)
            minutes, seconds = divmod(cpu_secs, 60)
            local = model.at_epoch(start)
            result.append(proc.model_copy(update={
                "start_epoch": start,
                "start": local.strftime("%H:%M" if age < 86400 else "%b%d"),
                "time": f"{minutes}:{seconds:02d}",
                "mem_percent": 100 * proc.rss / max(1, self._persona.memory.total_mb * 1024),
            }))
        return result

    def process_since(self, proc: Optional[ProcessInfo]) -> str:
        """Describe the same start instant that ps uses."""
        model = getattr(self, "_runtime_time_model", None)
        if model is None or proc is None or proc.start_epoch is None:
            return ""
        started = model.at_epoch(proc.start_epoch)
        days, left = divmod(max(0, int(model.now_epoch() - proc.start_epoch)), 86400)
        hours, left = divmod(left, 3600)
        minutes, seconds = divmod(left, 60)
        elapsed = (f"{days} days {hours}h" if days else f"{hours}h {minutes}min"
                   if hours else f"{minutes}min {seconds}s" if minutes else f"{seconds}s")
        return f" since {started:%a %Y-%m-%d %H:%M:%S %Z}; {elapsed} ago"

    def get_memory_snapshot(self) -> tuple[int, int, int, int, int, int]:
        """Return total, used, free, shared, cache and available MiB."""
        m = self._persona.memory
        model = getattr(self, "_runtime_time_model", None)
        load = model.load_average()[0] if model else 0.0
        delta = min(m.free_mb, int(m.total_mb * load * 0.015))
        return (m.total_mb, m.used_mb + delta, m.free_mb - delta,
                m.shared_mb, m.buff_cache_mb, max(0, m.available_mb - delta))

    def get_top_snapshot(self) -> str:
        """Render a finite procps-style display from the shared snapshots."""
        model = getattr(self, "_runtime_time_model", None)
        processes = self.get_process_snapshot()
        total, used, free, _, cache, available = self.get_memory_snapshot()
        running, stopped, zombies = (sum(p.stat.startswith(state) for p in processes) for state in "RTZ")
        sleeping = len(processes) - running - stopped - zombies
        cpu = min(100, sum(p.cpu_percent for p in processes))
        uptime = model.uptime_string() if model else self.get_uptime_string()
        lines = [
            f"top -{uptime}",
            f"Tasks: {len(processes):3} total, {running:3} running, {sleeping:3} sleeping,"
            f" {stopped:3} stopped, {zombies:3} zombie",
            f"%Cpu(s): {cpu:5.1f} us,  0.0 sy,  0.0 ni, {100 - cpu:5.1f} id,"
            "  0.0 wa,  0.0 hi,  0.0 si,  0.0 st",
            f"MiB Mem : {total:8.1f} total, {free:8.1f} free, {used:8.1f} used, {cache:8.1f} buff/cache",
            f"MiB Swap: {0:8.1f} total, {0:8.1f} free, {0:8.1f} used. {available:8.1f} avail Mem",
            "",
            "    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND",
        ]
        for p in sorted(processes, key=lambda proc: (-proc.cpu_percent, proc.pid)):
            timer = p.time if ":" in p.time else f"0:{p.time}"
            name = p.command.split(maxsplit=1)[0].rsplit("/", 1)[-1].rstrip(":")
            lines.append(f"{p.pid:7d} {p.user[:8]:8s}  20   0 {p.vsz:7d} {p.rss:6d}"
                         f" {p.rss // 4:6d} {p.stat[:1] or 'S'} {p.cpu_percent:5.1f}"
                         f" {p.mem_percent:5.1f} {timer:>8}.00 {name}")
        return "\n".join(lines)

    @staticmethod
    def human_size(size: int) -> str:
        """Format bytes as GNU-style binary magnitudes rounded upward."""
        if size <= 0:
            return "0"
        amount = float(size)
        for unit in ("", "K", "M", "G", "T", "P"):
            if amount < 1024 or unit == "P":
                if unit and amount < 10:
                    rounded = ceil(amount * 10) / 10
                    return f"{rounded:.1f}{unit}" if rounded < 10 else f"10{unit}"
                return f"{ceil(amount)}{unit}"
            amount /= 1024
        raise AssertionError("unreachable")

    def get_mount_snapshot(self) -> list[tuple[str, int, int, int, str]]:
        """Return filesystem, total, used, available, and mount in bytes."""
        d = self._persona.disk
        model = getattr(self, "_runtime_time_model", None)
        days = max(0, (model.now_epoch() - model.deployment_epoch) / 86400) if model else 0
        growth = min(d.available_gb * 0.1, days * 0.025)
        gib = 1024 ** 3
        root = (d.filesystem, int(d.total_gb * gib), int((d.used_gb + growth) * gib),
                int((d.available_gb - growth) * gib), d.mount)
        if model is None:
            return [root]
        mib = 1024 ** 2
        mem = self._persona.memory.total_mb * mib
        shared = self._persona.memory.shared_mb * mib
        run_cap, shm_cap = mem // 10, mem // 2
        run_used = min(run_cap, shared // 16)
        shm_used = min(shm_cap, shared - run_used)
        return [("tmpfs", run_cap, run_used, run_cap - run_used, "/run"), root,
                ("tmpfs", shm_cap, shm_used, shm_cap - shm_used, "/dev/shm"),
                ("/dev/sda15", 512 * mib, 6 * mib, 506 * mib, "/boot/efi")]

    def get_disk_usage(self) -> str:
        """Render df -h from the shared mount snapshot."""
        if getattr(self, "_runtime_time_model", None) is None:
            return self._legacy_disk_usage()
        lines = ["Filesystem      Size  Used Avail Use% Mounted on"]
        for fs, total, used, avail, mount in self.get_mount_snapshot():
            large, consumed, left = map(self.human_size, (total, used, avail))
            percent = ceil(100 * used / (used + avail)) if used + avail else 0
            lines.append(f"{fs:15} {large:>5} {consumed:>5} {left:>5} {percent:>4}% {mount}")
        return "\n".join(lines)

    def _legacy_disk_usage(self) -> str:
        """Simulate ``df -h`` output."""
        d = self._persona.disk
        model = getattr(self, "_runtime_time_model", None)
        elapsed_days = max(0.0, (model.now_epoch() - model.deployment_epoch) / 86400) if model else 0
        growth = min(d.available_gb * 0.1, elapsed_days * 0.025)
        used, available = d.used_gb + growth, d.available_gb - growth
        percent = int(used / d.total_gb * 100) if growth and d.total_gb else d.use_percent
        return (
            "Filesystem      Size  Used Avail Use% Mounted on\n"
            f"{d.filesystem:<15s} {d.total_gb:>4.0f}G  {used:>4.1f}G  "
            f"{available:>5.1f}G  {percent:>3d}% {d.mount}"
        )

    def get_memory_usage(self) -> str:
        """Simulate free -m with the same memory counters as top."""
        total, used, free, shared, cache, avail = self.get_memory_snapshot()
        return (
            "              total        used        free      shared  buff/cache   available\n"
            f"Mem:    {total:>10d}   {used:>10d}   {free:>10d}   "
            f"{shared:>10d}   {cache:>10d}   {avail:>10d}\n"
            f"Swap:   {0:>10d}   {0:>10d}   {0:>10d}"
        )

    def get_network_interfaces(self) -> str:
        """Simulate a simplified ``ip addr`` / ``ifconfig`` output."""
        lines: List[str] = []
        for idx, iface in enumerate(self._persona.network.interfaces, 1):
            lines.append(f"{idx}: {iface.name}: <BROADCAST,MULTICAST,{iface.state}> mtu 1500")
            lines.append(f"    link/ether {iface.mac} brd ff:ff:ff:ff:ff:ff")
            brd = f" brd {iface.broadcast}" if iface.broadcast else ""
            lines.append(f"    inet {iface.ip}/{self._netmask_to_cidr(iface.netmask)}{brd} scope global {iface.name}")
        return "\n".join(lines)

    def get_network_state(self) -> str:
        """Simulate ``netstat -tlnp`` output."""
        return self.get_netstat()

    def get_netstat(self, flags: Optional[List[str]] = None) -> str:
        """Simulate ``netstat`` output.

        Default flags behave like ``-tlnp`` (TCP listening, numeric, show PID).
        """
        lines = [
            "Active Internet connections (only servers)",
            "Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name",
        ]
        for conn in self._persona.network.active_connections:
            lines.append(
                f"{conn.proto:<6s} {0:>6d} {0:>6d} {conn.local_addr:<24s}"
                f"{conn.foreign_addr:<24s}{conn.state:<12s}{conn.pid}/{conn.program}"
            )
        return "\n".join(lines)

    def get_passwd_file(self) -> str:
        """Return the content of ``/etc/passwd``."""
        entry = self._persona.filesystem.get("/etc/passwd")
        if entry and entry.content:
            return entry.content
        return ""

    def get_shadow_file(self) -> str:
        """Return the content of ``/etc/shadow``."""
        entry = self._persona.filesystem.get("/etc/shadow")
        if entry and entry.content:
            return entry.content
        return ""

    def get_hostname(self) -> str:
        """Return the system hostname."""
        return self._persona.system.hostname

    def get_id_output(self, username: str) -> str:
        """Simulate ``id <username>`` output."""
        u = self.get_user(username)
        if u is None:
            return f"id: '{username}': no such user"
        groups = self.get_user_groups(username)
        primary = groups[0][1]
        groups_str = ",".join(f"{gid}({name})" for gid, name in groups)
        return f"uid={u.uid}({u.username}) gid={u.gid}({primary}) groups={groups_str}"

    def get_user_groups(self, username: str) -> List[tuple[int, str]]:
        """Return primary and supplementary groups using the simulated group database."""
        user = self.get_user(username)
        if user is None:
            return []
        database = {}
        group_file = self._persona.filesystem.get("/etc/group")
        for line in ((group_file.content or "") if group_file else "").splitlines():
            parts = line.split(":")
            if len(parts) == 4 and parts[2].isdecimal():
                database[parts[0]] = int(parts[2])
        primary = next((name for name in user.groups if database.get(name) == user.gid), username)
        groups = [(user.gid, primary)]
        groups.extend((database[name], name) for name in dict.fromkeys(user.groups)
                      if name in database and database[name] != user.gid)
        return groups

    def get_whoami(self, username: str) -> str:
        """Simulate ``whoami`` output."""
        return username

    def get_uname(self, flags: Optional[List[str]] = None) -> str:
        """Simulate ``uname`` with optional flags."""
        flags = flags or ["-a"]
        s = self._persona.system
        if "-a" in flags:
            return f"Linux {s.hostname} {s.kernel} #1 SMP {s.arch} GNU/Linux"
        if "-r" in flags:
            return s.kernel
        if "-n" in flags:
            return s.hostname
        if "-s" in flags:
            return "Linux"
        if "-m" in flags:
            return s.arch
        return "Linux"

    # ------------------------------------------------------------------
    # Consistency validation
    # ------------------------------------------------------------------

    def validate_consistency(self) -> List[str]:
        """Run all 8 consistency rules against the current persona state.

        Returns:
            Empty list if fully consistent, otherwise a list of violation
            description strings (each prefixed with ``Rule N:``).
        """
        now = datetime.now(tz=timezone.utc)
        return _validate_persona(self._raw, now)

    # ------------------------------------------------------------------
    # LLM context summary — used by the Response Engine prompt builder
    # ------------------------------------------------------------------

    def get_llm_context_summary(self) -> dict:
        """Build a compact dict the Response Engine embeds into every LLM prompt.

        Covers: system facts, current user list, running processes (names
        only), network summary, and persona type. Intentionally small so it
        fits within the LLM context budget.
        """
        s = self._persona.system
        users = [u.username for u in self._persona.users]
        process_cmds = [p.command.split()[0].rsplit("/", 1)[-1] for p in self._persona.processes]
        ifaces = {i.name: i.ip for i in self._persona.network.interfaces}

        return {
            "hostname": s.hostname,
            "os_version": s.os,
            "kernel": s.kernel,
            "current_users": users,
            "process_summary": ", ".join(sorted(set(process_cmds))),
            "network_summary": ifaces,
            "open_ports": self._persona.network.open_ports,
            "persona_type": self._persona.persona_id,
            "persona_display": self._persona.display_name,
        }

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _netmask_to_cidr(netmask: str) -> int:
        parts = [int(p) for p in netmask.split(".")]
        return sum(bin(p).count("1") for p in parts)

    @staticmethod
    def _perm_string(perm_octal: str, is_dir: bool) -> str:
        mapping = {
            "0": "---", "1": "--x", "2": "-w-", "3": "-wx",
            "4": "r--", "5": "r-x", "6": "rw-", "7": "rwx",
        }
        prefix = "d" if is_dir else "-"
        digits = perm_octal.zfill(4)
        owner, group, other = digits[-3], digits[-2], digits[-1]
        special = int(digits[-4]) if len(digits) >= 4 else 0

        result = prefix + mapping[owner] + mapping[group] + mapping[other]

        r = list(result)
        if special & 4:
            r[3] = "s" if r[3] == "x" else "S"
        if special & 2:
            r[6] = "s" if r[6] == "x" else "S"
        if special & 1:
            r[9] = "t" if r[9] == "x" else "T"
        return "".join(r)

    def _format_long_line(self, name: str, entry: FileEntry) -> str:
        perm = self._perm_string(entry.permissions, entry.type == "directory")
        if entry.type == "symlink":
            perm = "l" + perm[1:]
            name = f"{name} -> {entry.link_target}"
        nlinks = entry.link_count or (2 if entry.type == "directory" else 1)
        size = entry.size_bytes if entry.size_bytes is not None else 4096
        mod = entry.modified
        try:
            dt = datetime.fromisoformat(mod.replace("Z", "+00:00"))
            date_str = dt.strftime("%b %d %H:%M")
        except (ValueError, AttributeError):
            date_str = "Jan  1 00:00"

        return (
            f"{perm} {nlinks:>2d} {entry.owner:<8s} {entry.group:<8s} "
            f"{size:>8d} {date_str} {name}"
        )

    def _format_long_entry(self, path: str, entry: FileEntry) -> str:
        name = path.rsplit("/", 1)[-1] or "/"
        return self._format_long_line(name, entry)

    # ------------------------------------------------------------------
    # Filesystem path helpers used by command handlers
    # ------------------------------------------------------------------

    def path_exists(
        self, path: str, overlay: Optional[SessionOverlay] = None,
    ) -> bool:
        if overlay:
            return overlay.exists(path, self)
        return path in self._persona.filesystem

    def is_directory(
        self, path: str, overlay: Optional[SessionOverlay] = None,
    ) -> bool:
        if overlay:
            return overlay.is_directory(path, self)
        entry = self._persona.filesystem.get(path)
        return entry is not None and entry.type == "directory"

    def is_file(
        self, path: str, overlay: Optional[SessionOverlay] = None,
    ) -> bool:
        if overlay:
            return overlay.is_file(path, self)
        entry = self._persona.filesystem.get(path)
        return entry is not None and entry.type == "file"

    def resolve_path(self, cwd: str, path: str) -> str:
        """Resolve a relative or absolute path against a working directory."""
        if path.startswith("/"):
            parts = path.split("/")
        else:
            parts = (cwd.rstrip("/") + "/" + path).split("/")

        resolved: List[str] = []
        for p in parts:
            if p == "" or p == ".":
                continue
            elif p == "..":
                if resolved:
                    resolved.pop()
            else:
                resolved.append(p)
        return "/" + "/".join(resolved) if resolved else "/"

    def find_files(
        self,
        path: str,
        name: Optional[str] = None,
        max_depth: int = 3,
        overlay: Optional[SessionOverlay] = None,
    ) -> List[str]:
        """Simulate a shallow ``find`` command.

        Args:
            overlay: Optional session overlay. Overlay entries are included
                and deleted paths are excluded from results.
        """
        results: set[str] = set()
        prefix = path.rstrip("/")
        deleted = overlay.deleted_paths if overlay else set()

        for fpath in self._persona.filesystem.keys():
            if fpath in deleted:
                continue
            if not fpath.startswith(prefix):
                continue
            depth = fpath[len(prefix):].count("/")
            if depth > max_depth:
                continue
            if name is not None:
                basename = fpath.rsplit("/", 1)[-1]
                if name.startswith("*"):
                    if not basename.endswith(name[1:]):
                        continue
                elif basename != name:
                    continue
            results.add(fpath)

        if overlay:
            for fpath in overlay.entries:
                if fpath in deleted:
                    continue
                if not fpath.startswith(prefix):
                    continue
                depth = fpath[len(prefix):].count("/")
                if depth > max_depth:
                    continue
                if name is not None:
                    basename = fpath.rsplit("/", 1)[-1]
                    if name.startswith("*"):
                        if not basename.endswith(name[1:]):
                            continue
                    elif basename != name:
                        continue
                results.add(fpath)

        return sorted(results)
