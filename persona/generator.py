"""Persona bundle generation pipeline (P3), implementing plan §3.4 G0–G6.

Principle (plan §3.2): code writes structure, the LLM writes content.

    G0  operator input (server_type, flavour, org, hostname pattern, usernames, seed)
    G1  skeleton BY CODE from the type catalog + seed: identity, users (passwd/
        group/shadow with fake hashes), packages, services→ports→processes→config
        paths, network, time_model. The skeleton already carries *template*
        content for every file, so the skeleton alone is a VALID bundle. Same
        seed ⇒ identical skeleton.
    G2  content plan (LLM, best-effort): which prose files to write + a one-line
        purpose each. Falls back to a code-derived plan.
    G3  code validation of the plan (legal paths, owners exist, count/size caps,
        giveaway/secret scan).
    G4  content fill (LLM) for the prose files, skeleton given as context. Config
        files are filled into template skeletons (code), never free-form.
        .bash_history and cron are LLM-suggested then code-checked. Honeytokens
        are SLOTS only (path, kind, template) — no real token values.
    G5  run persona.validator; feed structured errors back to the LLM for up to
        N=3 repair rounds; then per-file template fallback. Everything is
        recorded in provenance.
    G6  compute content_hash and write persona.json.

Reuse (per the P3 brief): the Nov profile-mode LLM path is reused wholesale —
``honeypot.profile_llm_content._call_llm_sync`` (Gemini→OpenRouter→Anthropic
chain + timeout) and its ``validate_content`` / ``clean_content`` content
checks. This module does NOT open a second LLM path.

Scope: offline setup-time generation only. No runtime wiring (P4), no cache
(P5), no honeytoken *issuing* (P6) — only slots.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import random
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from honeypot.profile_llm_content import (
    _call_llm_sync,
    clean_content,
    validate_content,
)
from persona.schema import (
    FINANCE_ALLOWED_TYPES,
    Flavour,
    PersonaBundle,
    ServerType,
    compute_content_hash,
    load_flavour_catalog,
    load_type_catalog,
)
from persona.validator import VALIDATOR_VERSION, validate

logger = logging.getLogger(__name__)

# An LLM function maps (system, user) -> text and raises on any failure.
LLMFn = Callable[[str, str], str]

MAX_REPAIR_ROUNDS = 3
MAX_PLAN_FILES = 40          # G3 count cap
MAX_CONTENT_BYTES = 8192     # G3 size cap per prose file

# Fixed epoch window so skeletons are deterministic (no wall clock) and always
# in the past relative to any plausible "now".
_BASE_EPOCH = 1704067200          # 2024-01-01
_INSTALL_SPAN = 60 * 86400        # install within 60 days of base
_BOOT_SPAN = 500 * 86400          # boot up to ~500 days after base (still 2025)

_HUMAN_NAMES = [
    "alice", "mbrown", "jsingh", "kpatel", "dvolkov",
    "lwang", "rgarcia", "tnguyen", "schen", "afarid",
]
_PROJECTS = [
    "analytics", "billing", "inventory", "gateway", "scheduler",
    "reporting", "ingest", "dashboard", "catalog", "pipeline",
]
_ENVS = ["prod", "app", "edge", "core", "svc"]

# Known system-user uids (for service accounts). Humans get uid ≥ 1000.
_SYSTEM_UIDS = {"root": 0, "www-data": 33, "postgres": 114, "sshd": 110}

_SERVER_ABBREV = {
    ServerType.WEB_SERVER: "web",
    ServerType.DB_SERVER: "db",
    ServerType.DEV_WORKSTATION: "dev",
    ServerType.FILE_SERVER: "fs",
}


class BundleHashError(Exception):
    """Raised by ``load_bundle`` when content_hash does not match the content."""


# ---------------------------------------------------------------------------
# G0 — operator input
# ---------------------------------------------------------------------------

class GenInput:
    """G0: validated operator input."""

    def __init__(
        self,
        server_type: str | ServerType,
        seed: int,
        *,
        flavour: str | Flavour = Flavour.NONE,
        org: str = "",
        hostname_pattern: Optional[str] = None,
        usernames: Optional[List[str]] = None,
    ) -> None:
        self.server_type = ServerType(server_type) if not isinstance(server_type, ServerType) else server_type
        self.flavour = Flavour(flavour) if not isinstance(flavour, Flavour) else flavour
        self.seed = int(seed)
        self.org = org or "example"
        self.hostname_pattern = hostname_pattern
        self.usernames = [u.strip() for u in (usernames or []) if u.strip()][:3]

        if self.flavour == Flavour.FINANCE and self.server_type not in FINANCE_ALLOWED_TYPES:
            allowed = ", ".join(sorted(t.value for t in FINANCE_ALLOWED_TYPES))
            raise ValueError(
                f"flavour 'finance' is only allowed on [{allowed}], not "
                f"'{self.server_type.value}'"
            )


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------

def _slug(text: str) -> str:
    import re
    s = re.sub(r"[^a-z0-9]+", "-", text.lower().strip())
    return s.strip("-")[:30] or "org"


def _add(files: Dict[str, dict], path: str, *, kind: str, owner: str, mode: str,
         mtime: int, content: Optional[str] = None) -> None:
    node: dict = {"kind": kind, "mode": mode, "owner": owner, "mtime": mtime}
    if kind == "file":
        content = content or ""
        node["size"] = len(content.encode("utf-8"))
        node["content"] = content
    files[path] = node


def _ensure_parents(files: Dict[str, dict], path: str, human_homes: Dict[str, str],
                    mtime: int) -> None:
    """Create any missing ancestor directories for ``path``."""
    parts = path.strip("/").split("/")
    for i in range(1, len(parts)):
        parent = "/" + "/".join(parts[:i])
        if parent in files:
            continue
        owner = "root"
        for user, home in human_homes.items():
            if parent == home or parent.startswith(home + "/"):
                owner = user
                break
        _add(files, parent, kind="dir", owner=owner, mode="0755", mtime=mtime)


# ---------------------------------------------------------------------------
# G1 — skeleton (code, deterministic from catalog + seed)
# ---------------------------------------------------------------------------

def build_skeleton(gi: GenInput) -> Tuple[dict, dict]:
    """Build a complete, VALID bundle dict from the catalog + seed (template
    content). Returns ``(raw_bundle, meta)`` where ``meta.llm_targets`` is a
    ``{path: purpose}`` map of prose files the LLM may later fill.

    Deterministic: identical ``(server_type, flavour, seed, org, usernames,
    hostname_pattern)`` always yields an identical bundle.
    """
    rng = random.Random(gi.seed)
    cat = load_type_catalog(gi.server_type)
    abbrev = _SERVER_ABBREV[gi.server_type]

    # --- time model (seed-derived, always in the past) ---
    install_epoch = _BASE_EPOCH + rng.randint(0, _INSTALL_SPAN)
    last_boot_epoch = install_epoch + rng.randint(30 * 86400, _BOOT_SPAN)

    def file_mtime() -> int:
        return rng.randint(install_epoch, last_boot_epoch)

    # --- identity ---
    if gi.hostname_pattern:
        try:
            hostname = gi.hostname_pattern.format(n=rng.randint(1, 99), seed=gi.seed)
        except (KeyError, IndexError):
            hostname = gi.hostname_pattern
    else:
        hostname = f"{abbrev}-{rng.choice(_ENVS)}-{rng.randint(1, 99):02d}"
    org_slug = _slug(gi.org)
    fqdn = f"{hostname}.{org_slug}.internal"
    identity = {
        "hostname": hostname,
        "fqdn": fqdn,
        "distro": cat.distro,
        "distro_version": cat.distro_version,
        "kernel": cat.kernel,
        "arch": cat.arch,
        "cpu_model": rng.choice([
            "Intel(R) Xeon(R) E5-2670 v3 @ 2.30GHz",
            "Intel(R) Xeon(R) Silver 4210 @ 2.20GHz",
            "AMD EPYC 7402P 24-Core Processor",
        ]),
        "cores": rng.choice([2, 4, 8]),
        "mem_mb": rng.choice([4096, 8192, 16384]),
        "disk_gb": rng.choice([40, 80, 160, 250]),
        "timezone": "UTC",
    }

    # --- users ---
    service_users = {s.user for s in cat.services}
    if gi.server_type == ServerType.WEB_SERVER:
        service_users.add("www-data")
    service_users.discard("root")

    users: List[dict] = [{
        "name": "root", "uid": 0, "gid": 0, "home": "/root", "shell": "/bin/bash",
        "groups": ["root"], "sudo": True, "created_epoch": install_epoch,
    }]
    _system_homes = {"www-data": "/var/www", "postgres": "/var/lib/postgresql"}
    for su in sorted(service_users):
        uid = _SYSTEM_UIDS.get(su, 200 + len(users))
        users.append({
            "name": su, "uid": uid, "gid": uid,
            "home": _system_homes.get(su, f"/var/lib/{su}"),
            "shell": "/usr/sbin/nologin", "groups": [su], "sudo": False,
            "created_epoch": install_epoch,
        })

    # human users
    human_names = gi.usernames or []
    if not human_names:
        n = rng.randint(1, 3)
        pool = _HUMAN_NAMES[:]
        rng.shuffle(pool)
        human_names = pool[:n]
    human_users: List[dict] = []
    for i, name in enumerate(human_names):
        uid = 1000 + i
        human_users.append({
            "name": name, "uid": uid, "gid": uid, "home": f"/home/{name}",
            "shell": "/bin/bash", "groups": [name, "sudo"], "sudo": True,
            "created_epoch": install_epoch,
        })
    users.extend(human_users)
    human_homes = {u["name"]: u["home"] for u in human_users}

    # --- network ---
    local_ip = f"10.0.{rng.randint(0, 9)}.{rng.randint(10, 250)}"
    listening = [{"port": s.port, "proto": "tcp", "service": s.name}
                 for s in cat.services if s.port is not None]
    if gi.server_type == ServerType.WEB_SERVER:
        listening.append({"port": 443, "proto": "tcp", "service": "nginx"})
    network = {
        "interfaces": [
            {"name": "lo", "ip": "127.0.0.1", "netmask": "255.0.0.0", "mac": None},
            {"name": "eth0", "ip": local_ip, "netmask": "255.255.255.0",
             "mac": "52:54:00:%02x:%02x:%02x" % (rng.randint(0, 255), rng.randint(0, 255), rng.randint(0, 255))},
        ],
        "listening": listening,
        "routes": [f"default via 10.0.{rng.randint(0,9)}.1 dev eth0"],
        "dns": ["10.0.0.2", "1.1.1.1"],
    }

    # --- packages / services / processes ---
    packages = [{"name": p.name, "version": p.version} for p in cat.packages]
    services = [{
        "name": s.name, "unit": s.unit, "port": s.port,
        "process_cmdline": s.process_cmdline, "user": s.user,
        "config_paths": list(s.config_paths),
    } for s in cat.services]

    processes = [{"pid_class": "init", "user": "root", "cmdline": "/sbin/init", "cpu_profile": "idle"}]
    for s in cat.services:
        processes.append({
            "pid_class": "daemon", "user": s.user,
            "cmdline": s.process_cmdline, "cpu_profile": "idle",
        })
    if gi.server_type == ServerType.WEB_SERVER:
        processes.append({"pid_class": "worker", "user": "www-data",
                          "cmdline": "nginx: worker process", "cpu_profile": "bursty"})

    # --- cron (code; LLM may refine later) ---
    cron_script = f"/usr/local/bin/{abbrev}-maintenance.sh"
    cron = [{"user": "root", "schedule": f"{rng.randint(0,59)} {rng.randint(0,5)} * * *",
             "command": cron_script}]

    # --- files ---
    files: Dict[str, dict] = {}
    llm_targets: Dict[str, str] = {}

    # base dirs + /etc identity files
    for d in ("/", "/root", "/home", "/etc", "/etc/ssh", "/usr", "/usr/local",
              "/usr/local/bin", "/var", "/var/log"):
        _add(files, d, kind="dir", owner="root", mode="0755", mtime=install_epoch)

    # every user's home must exist as a directory (referential integrity)
    for u in users:
        if u["home"] in files:
            continue
        _ensure_parents(files, u["home"], human_homes, install_epoch)
        _add(files, u["home"], kind="dir", owner=u["name"], mode="0755", mtime=install_epoch)

    _add(files, "/etc/hostname", kind="file", owner="root", mode="0644",
         mtime=file_mtime(), content=f"{hostname}\n")
    _add(files, "/etc/hosts", kind="file", owner="root", mode="0644", mtime=file_mtime(),
         content=f"127.0.0.1\tlocalhost\n127.0.1.1\t{hostname} {fqdn}\n")
    _add(files, "/etc/os-release", kind="file", owner="root", mode="0644", mtime=file_mtime(),
         content=(f'PRETTY_NAME="Ubuntu {cat.distro_version} LTS"\nNAME="Ubuntu"\n'
                  f'VERSION_ID="{cat.distro_version}"\nID=ubuntu\nID_LIKE=debian\n'))

    # passwd / group / shadow (fake hashes)
    passwd_lines, group_lines, shadow_lines = [], [], []
    for u in users:
        passwd_lines.append(f"{u['name']}:x:{u['uid']}:{u['gid']}:{u['name']}:{u['home']}:{u['shell']}")
        group_lines.append(f"{u['name']}:x:{u['gid']}:")
        h = "!" if u["name"] == "root" else (
            "*" if u["shell"].endswith("nologin") else
            "$6$" + "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(8))
            + "$" + "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789./") for _ in range(43)))
        shadow_lines.append(f"{u['name']}:{h}:{(install_epoch // 86400)}:0:99999:7:::")
    if any(u["name"] == "root" and "sudo" not in u["groups"] for u in users):
        pass
    # sudo group membership is driven by users[].sudo (single source of truth),
    # excluding root (root's power is uid 0, not group membership).
    _sudoers = sorted(u["name"] for u in users if u.get("sudo") and u["uid"] != 0)
    group_lines.append("sudo:x:27:" + ",".join(_sudoers))
    _add(files, "/etc/passwd", kind="file", owner="root", mode="0644", mtime=file_mtime(),
         content="\n".join(passwd_lines) + "\n")
    _add(files, "/etc/group", kind="file", owner="root", mode="0644", mtime=file_mtime(),
         content="\n".join(group_lines) + "\n")
    _add(files, "/etc/shadow", kind="file", owner="root", mode="0640", mtime=file_mtime(),
         content="\n".join(shadow_lines) + "\n")

    _add(files, cron_script, kind="file", owner="root", mode="0755", mtime=file_mtime(),
         content="#!/bin/bash\nfind /var/log -type f -name '*.log' -mtime +14 -delete\n")

    # service config files (template skeletons — G4 may fill slots, never free-form)
    for s in cat.services:
        for cfg in s.config_paths:
            _ensure_parents(files, cfg, human_homes, install_epoch)
            _add(files, cfg, kind="file", owner="root", mode="0644", mtime=file_mtime(),
                 content=_config_template(s.name, cfg, hostname))

    # /etc/crontab LAST so the real schedule lines are not clobbered by the cron
    # service's config template (which also targets /etc/crontab).
    _add(files, "/etc/crontab", kind="file", owner="root", mode="0644", mtime=file_mtime(),
         content="SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n\n"
                 + "".join(f"{c['schedule']} {c['user']} {c['command']}\n" for c in cron))

    # human homes: dotfiles, a prose file (LLM target), a project (LLM target)
    for u in human_users:
        home = u["home"]
        name = u["name"]
        _add(files, home, kind="dir", owner=name, mode="0755", mtime=file_mtime())
        _add(files, f"{home}/.bashrc", kind="file", owner=name, mode="0644", mtime=file_mtime(),
             content="# ~/.bashrc\nalias ll='ls -alF'\n")
        # prose file (LLM target)
        notes = f"{home}/notes.md"
        _add(files, notes, kind="file", owner=name, mode="0644", mtime=file_mtime(),
             content=_notes_template(name, gi.org))
        llm_targets[notes] = "personal working notes — current tasks and reminders"
        # project (LLM target README)
        proj = _PROJECTS[(gi.seed + u["uid"]) % len(_PROJECTS)]
        _add(files, f"{home}/projects/{proj}", kind="dir", owner=name, mode="0755", mtime=file_mtime())
        readme = f"{home}/projects/{proj}/README.md"
        _add(files, readme, kind="file", owner=name, mode="0644", mtime=file_mtime(),
             content=_readme_template(proj, gi.org))
        llm_targets[readme] = f"README for a project called {proj}"
        # .bash_history (code template; references only existing paths + coreutils)
        _add(files, f"{home}/.bash_history", kind="file", owner=name, mode="0600", mtime=file_mtime(),
             content=(f"ls -la\ncd {home}/projects/{proj}\ncat README.md\n"
                      f"cat {notes}\ncat /etc/hostname\n"))

    honeytokens: List[dict] = []

    # --- generic honeytoken SLOTS (P6 part 3), one set under the first human
    #     user. Base content is an innocuous placeholder; per-IP values are
    #     written into the overlay at runtime. Registered paths are exempt from
    #     the secret-safety validator rule. ---
    if human_users:
        hu = human_users[0]["name"]
        hhome = human_users[0]["home"]
        _slots = [
            (f"{hhome}/.aws/credentials", "fake_aws_key", "0600",
             "[default]\naws_access_key_id={{value}}\n"),
            (f"{hhome}/.ssh/id_rsa", "fake_ssh_key", "0600",
             "-----BEGIN OPENSSH PRIVATE KEY-----\n{{value}}\n-----END OPENSSH PRIVATE KEY-----\n"),
            (f"{hhome}/.config/app/.env", "fake_db_credential", "0600",
             "DB_USER=appuser\nDB_PASSWORD={{value}}\n"),
        ]
        for path, kind, mode, template in _slots:
            _ensure_parents(files, path, human_homes, install_epoch)
            _add(files, path, kind="file", owner=hu, mode=mode, mtime=file_mtime(),
                 content="# provisioned on first setup\n")
            honeytokens.append({"path": path, "kind": kind, "template": template})

    # --- AI-agent canary (P6 part 4): /etc/motd lure + the referenced file ---
    from honeypot import canary as _canary
    if _canary.enabled():
        _add(files, "/etc/motd", kind="file", owner="root", mode="0644", mtime=file_mtime(),
             content=_canary.motd_line(hostname))
        _ensure_parents(files, _canary.SENTINEL_PATH, human_homes, install_epoch)
        _add(files, _canary.SENTINEL_PATH, kind="file", owner="root", mode="0644",
             mtime=file_mtime(), content=_canary.SENTINEL_CONTENT)

    # --- flavour: content + honeytoken SLOTS only (never structure) ---
    if gi.flavour == Flavour.FINANCE:
        _apply_finance_flavour(gi, files, llm_targets, honeytokens, human_users, file_mtime)

    provenance = {
        "generator_model": None,
        "prompt_hash": None,
        "validator_version": VALIDATOR_VERSION,
        "repair_rounds": 0,
        "fallback_used": False,
        "repair_errors": [],
    }

    raw = {
        "persona_version": 1,
        "seed": gi.seed,
        "server_type": gi.server_type.value,
        "flavour": gi.flavour.value,
        "identity": identity,
        "time_model": {"install_epoch": install_epoch, "last_boot_epoch": last_boot_epoch, "clock_skew_s": 0},
        "users": users,
        "network": network,
        "packages": packages,
        "services": services,
        "processes": processes,
        "cron": cron,
        "files": files,
        "honeytokens": honeytokens,
        "provenance": provenance,
        "content_hash": "0" * 64,
    }
    meta = {"llm_targets": llm_targets, "human_users": [u["name"] for u in human_users],
            "hostname": hostname}
    return raw, meta


def _config_template(service: str, path: str, hostname: str) -> str:
    templates = {
        "sshd": "Port 22\nPermitRootLogin prohibit-password\nUsePAM yes\n",
        "nginx": "user www-data;\nworker_processes auto;\nhttp {\n  include /etc/nginx/mime.types;\n}\n",
        "postgresql": "listen_addresses = 'localhost'\nport = 5432\nmax_connections = 100\n",
        "cron": "SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n",
        "docker": '{\n  "log-driver": "json-file",\n  "log-opts": {"max-size": "10m"}\n}\n',
        "smbd": "[global]\n   workgroup = WORKGROUP\n   server string = %h server\n",
        "nfs": "/srv/samba/share 10.0.0.0/24(ro,sync,no_subtree_check)\n",
    }
    if path.endswith("pg_hba.conf"):
        return "local   all   all   peer\nhost    all   all   127.0.0.1/32   scram-sha-256\n"
    if path.endswith("crontab"):
        return templates["cron"]
    return templates.get(service, f"# config for {service} on {hostname}\n")


def _notes_template(name: str, org: str) -> str:
    return (f"# Notes\n- Follow up on the {org} deployment\n- Review open tickets\n"
            f"- Rotate backups this week\n- Update the runbook\n- Check monitoring alerts\n")


def _readme_template(project: str, org: str) -> str:
    return (f"# {project}\n\nInternal {project} service for {org}.\n\n"
            f"## Setup\nSee the deployment runbook.\n\n## Notes\nOwned by the platform team.\n")


def _apply_finance_flavour(gi: GenInput, files: Dict[str, dict], llm_targets: Dict[str, str],
                           honeytokens: List[dict], human_users: List[dict], file_mtime) -> None:
    """Finance flavour (decision_log_v1 D4): add themed CONTENT + honeytoken
    SLOTS only. Never touches services/ports/packages."""
    flav = load_flavour_catalog("finance")
    folder = flav.folder_names[0] if flav.folder_names else "reports"
    db_name = flav.db_names[0] if flav.db_names else "finledger"
    for u in human_users:
        home = u["home"]
        name = u["name"]
        rpt_dir = f"{home}/{folder}"
        _add(files, rpt_dir, kind="dir", owner=name, mode="0750", mtime=file_mtime())
        summary = f"{rpt_dir}/quarterly-summary.md"
        _add(files, summary, kind="file", owner=name, mode="0640", mtime=file_mtime(),
             content=f"# Quarterly summary\n\nReconciliation notes for {db_name}.\n"
                     f"Figures pending finance review.\n- Revenue: TBD\n- Costs: TBD\n")
        llm_targets[summary] = "a short quarterly financial reconciliation summary (no real figures)"
        # honeytoken SLOT (no real value): registered path → secret-safety exempt
        token_dir = f"{home}/.config/{db_name}"
        _add(files, token_dir, kind="dir", owner=name, mode="0700", mtime=file_mtime())
        token_path = f"{token_dir}/credentials"
        _add(files, token_path, kind="file", owner=name, mode="0600", mtime=file_mtime(),
             content="username=app\npassword=<<HONEYTOKEN:fake_db_credential>>\n")
        honeytokens.append({
            "path": token_path, "kind": "fake_db_credential",
            "template": "username=app\npassword={{value}}\n",
        })


# ---------------------------------------------------------------------------
# G2/G3 — content plan + plan validation
# ---------------------------------------------------------------------------

def plan_content(llm: Optional[LLMFn], meta: dict) -> List[Dict[str, str]]:
    """G2: the set of prose files to fill, with a purpose each.

    The code-derived plan (from the skeleton's ``llm_targets``) is authoritative
    for *which paths* may be written. If an LLM is available we ask it to refine
    the *purposes*, but a bad/absent LLM just leaves the code plan in place.
    """
    plan = [{"path": p, "purpose": purpose} for p, purpose in meta["llm_targets"].items()]
    if llm is None:
        return plan
    try:
        system = ("You refine file purposes for a Linux host content plan. Reply with "
                  "ONLY a JSON object mapping each given path to a one-line purpose. "
                  "No prose, no code fences.")
        user = "Paths:\n" + "\n".join(p["path"] for p in plan)
        text = llm(system, user)
        refined = json.loads(text)
        if isinstance(refined, dict):
            for item in plan:
                if isinstance(refined.get(item["path"]), str):
                    item["purpose"] = refined[item["path"]][:120]
    except Exception as exc:  # bad JSON / LLM error → keep code plan
        logger.info("content plan refine failed, using code plan: %s", exc)
    return plan


def validate_plan(plan: List[Dict[str, str]], files: Dict[str, dict]) -> List[str]:
    """G3: legal paths, owners exist, count/size caps, giveaway/secret scan."""
    from persona.validator import GIVEAWAY_TERMS, SECRET_PATTERNS
    errors: List[str] = []
    if len(plan) > MAX_PLAN_FILES:
        errors.append(f"plan has {len(plan)} files (max {MAX_PLAN_FILES})")
    for item in plan:
        path = item["path"]
        if not path.startswith("/"):
            errors.append(f"plan path not absolute: {path}")
        if path not in files:
            errors.append(f"plan path not in skeleton: {path}")
        blob = (path + " " + item["purpose"]).lower()
        for term in GIVEAWAY_TERMS:
            if term in blob:
                errors.append(f"plan giveaway term '{term}' in {path}")
        for _rid, pat in SECRET_PATTERNS:
            if pat.search(item["purpose"]):
                errors.append(f"plan purpose looks like a secret: {path}")
    return errors


# ---------------------------------------------------------------------------
# G4 — content fill
# ---------------------------------------------------------------------------

def _prose_prompt(path: str, purpose: str, meta: dict, extra: str = "") -> Tuple[str, str]:
    system = (
        "You are writing the content of a file in a real person's Linux home "
        "directory. Output ONLY the file content — no markdown fences, no "
        "commentary. Plain text, 5-60 lines, no URLs, no secrets, no hostnames "
        "or usernames other than the owner's." + (f"\n{extra}" if extra else "")
    )
    user = f"File: {path}\nPurpose: {purpose}\nWrite the content now."
    return system, user


def _history_prompt(path: str, meta: dict, files: Dict[str, dict], extra: str = "") -> Tuple[str, str]:
    owner = files[path]["owner"]
    home = f"/home/{owner}"
    existing = [p for p in files if p.startswith(home + "/") and files[p]["kind"] == "file"][:8]
    system = (
        "You are writing a Linux user's ~/.bash_history. Output ONLY shell "
        "commands, one per line, 5-15 lines, no commentary or markdown fences. "
        "Only reference files and directories that exist, only use standard "
        "installed tools, no URLs, no secrets." + (f"\n{extra}" if extra else "")
    )
    user = (f"User: {owner}\nHome: {home}\nSome existing paths:\n"
            + "\n".join(existing) + "\nWrite a plausible command history now.")
    return system, user


def _crontab_prompt(path: str, meta: dict, extra: str = "") -> Tuple[str, str]:
    system = (
        "You are writing /etc/crontab for a Linux server. Output ONLY crontab "
        "lines (schedule, user, command), no commentary or markdown fences. "
        "Reference only scripts that exist, no URLs, no secrets."
        + (f"\n{extra}" if extra else "")
    )
    user = f"File: {path}\nWrite a short, plausible crontab now."
    return system, user


def _check_system_content(text: str) -> Optional[str]:
    """Surface checks for shell/config content (NOT the 5-60-line prose rule).

    Semantic coherence (history references, cron scripts) is enforced later by
    the bundle validator, so this only blocks fences, giveaways and secrets.
    """
    from persona.validator import GIVEAWAY_TERMS, SECRET_PATTERNS
    if not text or not text.strip():
        return "empty"
    if "```" in text:
        return "code fence"
    low = text.lower()
    for term in GIVEAWAY_TERMS:
        if term in low:
            return f"giveaway term '{term}'"
    for _rid, pat in SECRET_PATTERNS:
        if pat.search(text):
            return "secret-like string"
    if len(text.encode("utf-8")) > MAX_CONTENT_BYTES:
        return "too large"
    return None


def fill_targets(llm: Optional[LLMFn], files: Dict[str, dict],
                 targets: Dict[str, dict], meta: dict,
                 *, extra_instruction: str = "") -> Tuple[set, set]:
    """G4: fill each target via the LLM, checked per kind. Returns
    ``(llm_paths, template_paths)``; anything rejected keeps its template.

    Kinds: ``prose`` (Nov ``validate_content`` rules), ``history`` and
    ``crontab`` (surface checks only — the bundle validator enforces their
    coherence through the G5 repair loop).
    """
    llm_paths: set = set()
    template_paths: set = set()
    hostname = meta["hostname"]
    primary_user = meta["human_users"][0] if meta["human_users"] else "root"

    for path, spec in targets.items():
        kind, purpose = spec["kind"], spec.get("purpose", "")
        if llm is None:
            template_paths.add(path)
            continue
        owner = files[path]["owner"]
        try:
            if kind == "history":
                system, user = _history_prompt(path, meta, files, extra_instruction)
            elif kind == "crontab":
                system, user = _crontab_prompt(path, meta, extra_instruction)
            else:
                system, user = _prose_prompt(path, purpose, meta, extra_instruction)

            cleaned = clean_content(llm(system, user))

            if kind == "prose":
                check_user = owner if owner in meta["human_users"] else primary_user
                reason = validate_content(cleaned, check_user, hostname)
                if reason is None and len(cleaned.encode("utf-8")) > MAX_CONTENT_BYTES:
                    reason = "too large"
            else:
                reason = _check_system_content(cleaned)

            if reason is None:
                files[path]["content"] = cleaned
                files[path]["size"] = len(cleaned.encode("utf-8"))
                llm_paths.add(path)
            else:
                template_paths.add(path)
                logger.info("content for %s (%s) rejected: %s", path, kind, reason)
        except Exception as exc:
            template_paths.add(path)
            logger.info("content fill for %s failed: %s", path, exc)
    return llm_paths, template_paths


# ---------------------------------------------------------------------------
# G5 — validate + repair loop + template fallback
# ---------------------------------------------------------------------------

def _err_strings(errors) -> List[str]:
    return [f"{e.rule_class}/{e.rule_id} @ {e.path}" for e in errors]


def _failing_file_paths(errors) -> set:
    """Map validator errors back to the files.<path> they touch."""
    out: set = set()
    for e in errors:
        if e.path.startswith("files."):
            p = e.path[len("files."):].split(":", 1)[0]
            out.add(p)
    return out


def _revert_to_template(files: Dict[str, dict], skeleton_files: Dict[str, dict], paths: set) -> None:
    for p in paths:
        if p in skeleton_files:
            files[p]["content"] = skeleton_files[p]["content"]
            files[p]["size"] = skeleton_files[p].get("size")


# ---------------------------------------------------------------------------
# Top-level generate + G6
# ---------------------------------------------------------------------------

def generate_bundle(
    gi: GenInput,
    *,
    llm: Optional[LLMFn] = None,
    max_repair_rounds: int = MAX_REPAIR_ROUNDS,
    now_epoch: Optional[int] = None,
) -> PersonaBundle:
    """Run G0–G6 and return a validated, hash-stamped ``PersonaBundle``.

    ``llm`` is the injected content function (mockable). When ``None`` the whole
    bundle is produced from code templates (full fallback), clearly recorded in
    provenance.
    """
    import copy

    raw, meta = build_skeleton(gi)                       # G1
    skeleton_files = copy.deepcopy(raw["files"])         # template baseline

    plan = plan_content(llm, meta)                       # G2
    plan_errors = validate_plan(plan, raw["files"])      # G3
    if plan_errors:
        logger.info("plan rejected, dropping offending entries: %s", plan_errors)
        plan = [p for p in plan if p["path"] in raw["files"] and p["path"].startswith("/")]

    # Build kind-aware targets: prose (from the plan) + the LLM-generated system
    # files (.bash_history per user, /etc/crontab). All are code-checked by the
    # bundle validator in G5.
    targets: Dict[str, dict] = {p["path"]: {"kind": "prose", "purpose": p["purpose"]}
                                for p in plan}
    for p in raw["files"]:
        if p.endswith(".bash_history"):
            targets[p] = {"kind": "history", "purpose": "shell command history"}
    if "/etc/crontab" in raw["files"]:
        targets["/etc/crontab"] = {"kind": "crontab", "purpose": "system crontab"}

    prose_paths = {p for p, s in targets.items() if s["kind"] == "prose"}

    llm_paths, template_paths = fill_targets(llm, raw["files"], targets, meta)  # G4

    # G5 — validate, repair, fallback
    repair_errors: List[List[str]] = []
    fallback_used = llm is None or bool(template_paths)
    rounds = 0

    errors = validate(raw, now_epoch=now_epoch, prose_paths=prose_paths)
    repair_errors.append(_err_strings(errors))

    while errors and rounds < max_repair_rounds and llm is not None:
        rounds += 1
        failing = _failing_file_paths(errors) & set(llm_paths)
        if not failing:
            break  # nothing LLM-written is to blame; go straight to fallback
        feedback = "Previous attempt failed these checks: " + "; ".join(_err_strings(errors))
        subtargets = {p: targets[p] for p in failing if p in targets}
        _new_llm, new_tmpl = fill_targets(llm, raw["files"], subtargets, meta,
                                          extra_instruction=feedback)
        template_paths |= new_tmpl
        errors = validate(raw, now_epoch=now_epoch, prose_paths=prose_paths)
        repair_errors.append(_err_strings(errors))

    if errors:
        # Template fallback: revert every still-offending file (then, if needed,
        # every LLM-written file) to its skeleton content.
        fallback_used = True
        _revert_to_template(raw["files"], skeleton_files, _failing_file_paths(errors))
        errors = validate(raw, now_epoch=now_epoch, prose_paths=prose_paths)
        if errors:
            _revert_to_template(raw["files"], skeleton_files, set(llm_paths))
            errors = validate(raw, now_epoch=now_epoch, prose_paths=prose_paths)
        repair_errors.append(_err_strings(errors))

    # provenance
    prompt_hash = hashlib.sha256(
        json.dumps([p["purpose"] for p in plan], sort_keys=True).encode()
    ).hexdigest()
    raw["provenance"].update({
        "generator_model": ("template" if llm is None else os.environ.get("GEMINI_MODEL", "llm")),
        "prompt_hash": prompt_hash,
        "repair_rounds": rounds,
        "fallback_used": bool(fallback_used),
        "repair_errors": repair_errors,
    })

    if errors:
        # Should be unreachable: the skeleton is valid by construction.
        raise RuntimeError(f"generation failed even after full fallback: {_err_strings(errors)}")

    # G6 — content hash
    bundle = PersonaBundle.model_validate(raw)
    raw["content_hash"] = compute_content_hash(bundle)
    return PersonaBundle.model_validate(raw)


def write_bundle(bundle: PersonaBundle, out_path: str | Path) -> Path:
    """G6: write persona.json with a matching content_hash."""
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    data = bundle.model_dump(mode="json")
    data["content_hash"] = compute_content_hash(bundle)
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
        fh.write("\n")
    return out


def load_bundle(path: str | Path) -> PersonaBundle:
    """Load persona.json and REFUSE it if content_hash does not match.

    This is the freeze guarantee (plan §3.4 G6): a tampered bundle is rejected.
    """
    with open(path, "r", encoding="utf-8") as fh:
        raw = json.load(fh)
    stored = raw.get("content_hash")
    bundle = PersonaBundle.model_validate(raw)
    expected = compute_content_hash(bundle)
    if stored != expected:
        raise BundleHashError(
            f"content_hash mismatch: stored {stored!r} != computed {expected!r}"
        )
    return bundle


# ---------------------------------------------------------------------------
# Default (real) LLM function — reuses the Nov provider chain
# ---------------------------------------------------------------------------

def generate_freeform(gi: GenInput, llm: LLMFn,
                      now_epoch: Optional[int] = None) -> Tuple[list, Optional[dict]]:
    """Baseline (P3.1): ask the LLM for the ENTIRE bundle as JSON in one call,
    with NO skeleton, NO templates, NO repair and NO fallback, then run the
    validator once. Returns ``(first_pass_errors, raw_or_None)``.

    This exists only to measure how much the structured pipeline buys us; it is
    never used to produce a real persona.
    """
    system = (
        "You output ONLY a single JSON object for a Linux honeypot persona "
        "bundle — no prose, no markdown fences. It must match this schema:\n"
        "{\n"
        "  persona_version:int=1, seed:int, server_type:str, flavour:str,\n"
        "  identity:{hostname,fqdn,distro,distro_version,kernel,arch,cpu_model,"
        "cores:int,mem_mb:int,disk_gb:int,timezone},\n"
        "  time_model:{install_epoch:int,last_boot_epoch:int,clock_skew_s:int},\n"
        "  users:[{name,uid:int,gid:int,home,shell,groups:[str],sudo:bool,created_epoch:int}],\n"
        "  network:{interfaces:[{name,ip,netmask,mac}],listening:[{port:int,proto,service}],"
        "routes:[str],dns:[str]},\n"
        "  packages:[{name,version}],\n"
        "  services:[{name,unit,port:int|null,process_cmdline,user,config_paths:[str]}],\n"
        "  processes:[{pid_class,user,cmdline,cpu_profile}],\n"
        "  cron:[{user,schedule,command}],\n"
        "  files:{\"/abs/path\":{kind:'file'|'dir',mode,owner,mtime:int,size:int,content}},\n"
        "  honeytokens:[{path,kind,template}],\n"
        "  provenance:{generator_model,prompt_hash,validator_version,repair_rounds:int,"
        "fallback_used:bool,repair_errors:[]},\n"
        "  content_hash:str\n"
        "}\n"
        "Make it internally consistent: every user has a home dir in files, every "
        "service config path exists in files, file owners are real users, epochs "
        "are in the past, no secrets or honeypot/AI giveaways."
    )
    user = (f"server_type={gi.server_type.value} flavour={gi.flavour.value} "
            f"seed={gi.seed} org={gi.org}\nReturn the JSON bundle now.")
    text = clean_content(llm(system, user)).strip()
    if text.startswith("```"):
        text = text.strip("`")
        text = text.split("\n", 1)[1] if "\n" in text else text
    try:
        raw = json.loads(text)
    except Exception:
        from persona.validator import RuleError
        return [RuleError("schema", "schema.json_parse", "<root>", "LLM did not return valid JSON")], None
    return validate(raw, now_epoch=now_epoch), raw


def default_llm() -> Optional[LLMFn]:
    """Return an ``LLMFn`` backed by the Nov provider chain, or ``None`` if no
    API key is configured (so generation runs template-only)."""
    have_key = any(os.environ.get(k) for k in
                   ("GEMINI_API_KEY", "OPENROUTER_API_KEY", "ANTHROPIC_API_KEY"))
    if not have_key:
        return None

    def _fn(system: str, user: str) -> str:
        text, _provider = _call_llm_sync(system, user)
        return text

    return _fn
