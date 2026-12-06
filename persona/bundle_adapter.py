"""Adapt a new-format persona *bundle* (P2/P3 schema) into the legacy FakeFS
persona raw dict, so the existing runtime (FakeFS, dictionary handlers, response
engine) can be driven by a bundle (P4a: "bundle as single source of truth").

Code writes structure (plan §3.2): the mapping is deterministic given the
bundle's seed. The output is validated by the legacy consistency validator when
``fakefs_from_bundle`` builds the FakeFS.
"""
from __future__ import annotations

import random
import time
from datetime import datetime, timezone
from typing import Any, Dict, List

from honeypot.fakefs import FakeFS
from persona.schema import PersonaBundle, Process


def _iso(epoch: int) -> str:
    return datetime.fromtimestamp(int(epoch), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _mon_day(epoch: int) -> str:
    return datetime.fromtimestamp(int(epoch), tz=timezone.utc).strftime("%b%d")


def bundle_to_legacy_raw(bundle: PersonaBundle, now_epoch: int | None = None) -> Dict[str, Any]:
    """Map a ``PersonaBundle`` to the legacy persona raw dict shape."""
    if now_epoch is None:
        now_epoch = int(time.time())
    rng = random.Random(bundle.seed)
    idn = bundle.identity
    tm = bundle.time_model

    # --- system ---
    os_str = (f"Ubuntu {idn.distro_version} LTS" if idn.distro.lower() == "ubuntu"
              else f"{idn.distro.capitalize()} {idn.distro_version}")
    uptime_seconds = max(60, now_epoch - tm.last_boot_epoch)
    system = {
        "hostname": idn.hostname,
        "fqdn": idn.fqdn,
        "os": os_str,
        "kernel": idn.kernel,
        "arch": idn.arch,
        "uptime_seconds": uptime_seconds,
        "boot_time": _iso(tm.last_boot_epoch),
        "timezone": idn.timezone,
        "locale": "en_US.UTF-8",
    }

    # --- users ---
    users: List[dict] = []
    for u in bundle.users:
        if u.name == "root":
            pw = "!"
        elif u.shell.endswith("nologin") or u.shell.endswith("false"):
            pw = "*"
        else:
            pw = "$6$" + "".join(rng.choice("abcdefghijklmnop0123456789") for _ in range(8)) \
                 + "$" + "".join(rng.choice("abcdefghijklmnop0123456789./") for _ in range(43))
        users.append({
            "username": u.name, "uid": u.uid, "gid": u.gid, "home": u.home,
            "shell": u.shell, "groups": list(u.groups), "password_hash": pw,
            "last_login": None, "last_login_from": None,
        })
    user_names = {u["username"] for u in users}

    # --- network ---
    interfaces = []
    have_lo = any(i.name == "lo" for i in bundle.network.interfaces)
    if not have_lo:
        interfaces.append({"name": "lo", "ip": "127.0.0.1", "mac": "00:00:00:00:00:00",
                           "netmask": "255.0.0.0", "broadcast": None, "state": "UP",
                           "rx_bytes": rng.randint(5000, 50000), "tx_bytes": rng.randint(5000, 50000)})
    for i in bundle.network.interfaces:
        is_lo = i.name == "lo"
        interfaces.append({
            "name": i.name, "ip": i.ip,
            "mac": i.mac or ("00:00:00:00:00:00" if is_lo else
                             "52:54:00:%02x:%02x:%02x" % (rng.randint(0, 255), rng.randint(0, 255), rng.randint(0, 255))),
            "netmask": i.netmask or ("255.0.0.0" if is_lo else "255.255.255.0"),
            "broadcast": None if is_lo else (i.ip.rsplit(".", 1)[0] + ".255"),
            "state": "UP",
            "rx_bytes": rng.randint(50000, 9_000_000),
            "tx_bytes": rng.randint(50000, 5_000_000),
        })
    open_ports = sorted({lp.port for lp in bundle.network.listening})
    active_connections = [{
        "proto": lp.proto, "local_addr": f"0.0.0.0:{lp.port}", "foreign_addr": "0.0.0.0:*",
        "state": "LISTEN", "pid": 0, "program": lp.service,
    } for lp in bundle.network.listening]

    # --- processes ---
    processes = []
    pid = 800
    inventory = list(bundle.processes)
    for service in bundle.services:
        if not any(p.cmdline == service.process_cmdline and p.user == service.user for p in inventory):
            inventory.append(Process(pid_class=service.name, user=service.user,
                                     cmdline=service.process_cmdline))
    for p in inventory:
        if p.cmdline == "/sbin/init":
            this_pid, ppid = 1, 0
        else:
            pid += rng.randint(3, 40)
            this_pid, ppid = pid, 1
        if p.cpu_profile == "idle":
            cpu, mem = 0.0, round(rng.uniform(0.1, 0.6), 1)
        elif p.cpu_profile == "bursty":
            cpu, mem = round(rng.uniform(0.2, 2.0), 1), round(rng.uniform(1.0, 4.0), 1)
        else:
            cpu, mem = round(rng.uniform(0.0, 0.5), 1), round(rng.uniform(0.3, 1.5), 1)
        processes.append({
            "pid": this_pid, "ppid": ppid, "user": p.user,
            "cpu_percent": cpu, "mem_percent": mem,
            "vsz": rng.randint(8000, 900000), "rss": rng.randint(2000, 180000),
            "tty": "?", "stat": "Ss" if ppid == 0 or p.cpu_profile == "idle" else "Sl",
            "start": _mon_day(tm.last_boot_epoch), "time": f"0:{rng.randint(0, 59):02d}",
            "command": p.cmdline,
        })

    service_pids = {
        service.name: next(p["pid"] for p in processes
                           if p["command"] == service.process_cmdline and p["user"] == service.user)
        for service in bundle.services
    }
    for conn in active_connections:
        conn["pid"] = service_pids.get(conn["program"], conn["pid"])

    # --- filesystem ---
    fs: Dict[str, dict] = {}
    for path, node in bundle.files.items():
        owner = node.owner if node.owner in user_names else "root"
        entry: dict = {
            "type": "directory" if node.kind.value == "dir" else "file",
            "owner": owner, "group": owner, "permissions": node.mode,
            "created": _iso(node.mtime), "modified": _iso(node.mtime),
        }
        if node.kind.value == "file":
            content = node.content or ""
            entry["size_bytes"] = len(content.encode("utf-8"))
            entry["content"] = content
        fs[path] = entry

    for user in bundle.users:
        if user.home.startswith("/home/"):
            fs.setdefault(user.home, {
                "type": "directory", "owner": user.name, "group": user.name,
                "permissions": "0755", "created": _iso(user.created_epoch),
                "modified": _iso(user.created_epoch),
            })
    crontab = fs.get("/etc/crontab")
    if crontab is not None or bundle.cron:
        existing = (crontab or {}).get("content", "")
        headers = [line for line in existing.splitlines()
                   if not line.strip() or line.lstrip().startswith("#")
                   or "=" in line.split(maxsplit=1)[0]]
        content = "".join(f"{line}\n" for line in headers)
        content += "".join(f"{c.schedule} {c.user} {c.command}\n" for c in bundle.cron)
        if crontab is None:
            crontab = fs["/etc/crontab"] = {
                "type": "file", "owner": "root", "group": "root",
                "permissions": "0644", "created": _iso(tm.install_epoch),
                "modified": _iso(tm.install_epoch),
            }
        crontab.update(content=content, size_bytes=len(content.encode("utf-8")))

    # /etc/resolv.conf from network.dns (P5 step 0)
    dns = list(bundle.network.dns or [])
    if dns:
        resolv = "".join(f"nameserver {ns}\n" for ns in dns) + "options edns0 trust-ad\n"
        fs["/etc/resolv.conf"] = {
            "type": "file", "owner": "root", "group": "root", "permissions": "0644",
            "created": _iso(tm.install_epoch), "modified": _iso(tm.install_epoch),
            "size_bytes": len(resolv.encode("utf-8")), "content": resolv,
        }

    _add_root_layout(fs, tm.install_epoch)
    _ensure_identity_files(fs, system, users, now_epoch)
    _ensure_parent_dirs(fs, now_epoch)
    _build_children(fs)

    # --- disk / memory ---
    total_gb = idn.disk_gb
    used_gb = round(total_gb * 0.22, 1)
    disk = {"total_gb": total_gb, "used_gb": used_gb,
            "available_gb": round(total_gb - used_gb, 1),
            "use_percent": int(used_gb / total_gb * 100),
            "filesystem": "/dev/sda1", "mount": "/"}
    total_mb = idn.mem_mb
    used_mb = int(total_mb * 0.35)
    buff = int(total_mb * 0.25)
    memory = {"total_mb": total_mb, "used_mb": used_mb,
              "free_mb": total_mb - used_mb - buff, "shared_mb": int(total_mb * 0.01),
              "buff_cache_mb": buff, "available_mb": (total_mb - used_mb - buff) + buff}

    # --- environment defaults ---
    env_defaults: Dict[str, dict] = {}
    for u in bundle.users:
        if u.name != "root" and u.uid < 1000:
            continue  # skip system accounts
        prompt_suffix = "#" if u.name == "root" else "$"
        env_defaults[u.name] = {
            "HOME": u.home, "USER": u.name, "LOGNAME": u.name, "SHELL": u.shell,
            "PATH": ("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
                     + ("" if u.name == "root" else ":/snap/bin")),
            "PS1": f"{u.name}@{idn.hostname}:~{prompt_suffix} ",
            "LANG": "en_US.UTF-8", "TERM": "xterm-256color",
        }

    return {
        "persona_id": bundle.server_type.value,
        "display_name": f"{bundle.server_type.value}"
                        + (f" ({bundle.flavour.value})" if bundle.flavour.value != "none" else ""),
        "threat_trigger_level": "default",
        "schema_version": 1,
        "system": system, "network": {"interfaces": interfaces, "open_ports": open_ports,
                                       "active_connections": active_connections},
        "users": users, "processes": processes, "filesystem": fs,
        "disk": disk, "memory": memory, "environment_defaults": env_defaults,
        # P4b: carry structured inventory so dpkg/systemctl/ss/crontab are
        # bundle-sourced (code writes structure, plan §3.2).
        "packages": [{"name": p.name, "version": p.version} for p in bundle.packages],
        "services": [{"name": s.name, "unit": s.unit, "port": s.port,
                      "process_cmdline": s.process_cmdline, "user": s.user,
                      "config_paths": list(s.config_paths)} for s in bundle.services],
        "cron": [{"user": c.user, "schedule": c.schedule, "command": c.command}
                 for c in bundle.cron],
    }


def _add_root_layout(fs: Dict[str, dict], install_epoch: int) -> None:
    """Supply the Ubuntu base tree while preserving bundle-defined paths."""
    stamp = _iso(install_epoch)
    directories = (
        "/", "/boot", "/dev", "/etc", "/home", "/lib32", "/lib64", "/libx32",
        "/lost+found", "/media", "/mnt", "/opt", "/proc", "/root", "/run",
        "/snap", "/srv", "/sys", "/tmp", "/usr", "/usr/bin", "/usr/lib",
        "/usr/sbin", "/var",
    )
    modes = {"/tmp": "1777", "/root": "0700", "/lost+found": "0700",
             "/proc": "0555", "/sys": "0555"}
    for path in directories:
        fs.setdefault(path, {"type": "directory", "owner": "root", "group": "root",
                             "permissions": modes.get(path, "0755"),
                             "created": stamp, "modified": stamp})
    for name in ("bin", "lib", "sbin"):
        target = f"usr/{name}"
        fs.setdefault(f"/{name}", {"type": "symlink", "owner": "root", "group": "root",
                                   "permissions": "0777", "created": stamp, "modified": stamp,
                                   "size_bytes": len(target), "link_target": target})


def _ensure_identity_files(fs: Dict[str, dict], system: dict, users: List[dict], now_epoch: int) -> None:
    """Guarantee /etc/{hostname,hosts,passwd,group,shadow} for legacy Rules 4 & 8."""
    hn = system["hostname"]
    ts = _iso(now_epoch - 86400)

    def put(path: str, content: str, mode: str = "0644") -> None:
        fs[path] = {"type": "file", "owner": "root", "group": "root", "permissions": mode,
                    "created": ts, "modified": ts,
                    "size_bytes": len(content.encode("utf-8")), "content": content}

    if fs.get("/etc/hostname", {}).get("content", "").strip() != hn:
        put("/etc/hostname", f"{hn}\n")
    hosts = fs.get("/etc/hosts", {}).get("content", "")
    if hn not in hosts:
        put("/etc/hosts", f"127.0.0.1\tlocalhost\n127.0.1.1\t{hn}\n")

    if not fs.get("/etc/passwd", {}).get("content"):
        put("/etc/passwd", "".join(
            f"{u['username']}:x:{u['uid']}:{u['gid']}:{u['username']}:{u['home']}:{u['shell']}\n"
            for u in users))
    group_ids = {"adm": 4, "sudo": 27}
    group_ids.update({u["username"]: u["gid"] for u in users})
    for line in (fs.get("/etc/group", {}).get("content") or "").splitlines():
        fields = line.split(":")
        if len(fields) == 4 and fields[2].isdecimal():
            group_ids.setdefault(fields[0], int(fields[2]))
    members = {name: [] for name in group_ids}
    for u in users:
        for group in u["groups"]:
            if group not in group_ids:
                gid = next(gid for gid in range(100, 65534) if gid not in group_ids.values())
                group_ids[group] = gid
                members[group] = []
            if group_ids[group] != u["gid"]:
                members[group].append(u["username"])
    put("/etc/group", "".join(f"{group}:x:{gid}:{','.join(members[group])}\n"
                               for group, gid in group_ids.items()))
    if not fs.get("/etc/shadow", {}).get("content"):
        put("/etc/shadow", "".join(
            f"{u['username']}:{u['password_hash']}:{now_epoch // 86400}:0:99999:7:::\n"
            for u in users), mode="0640")


def _ensure_parent_dirs(fs: Dict[str, dict], now_epoch: int) -> None:
    ts = _iso(now_epoch - 86400)
    for path in list(fs):
        parts = path.strip("/").split("/")
        for i in range(len(parts)):
            parent = "/" + "/".join(parts[:i]) if i else "/"
            if parent not in fs:
                fs[parent] = {"type": "directory", "owner": "root", "group": "root",
                              "permissions": "0755", "created": ts, "modified": ts}


def _build_children(fs: Dict[str, dict]) -> None:
    for entry in fs.values():
        if entry.get("type") == "directory":
            entry["children"] = []
    for path in fs:
        if path == "/":
            continue
        parent = path.rsplit("/", 1)[0] or "/"
        base = path.rsplit("/", 1)[1]
        if parent in fs and fs[parent].get("type") == "directory":
            fs[parent]["children"].append(base)
    for entry in fs.values():
        if entry.get("type") == "directory":
            entry["children"] = sorted(set(entry["children"]))


def fakefs_from_bundle(bundle: PersonaBundle, now_epoch: int | None = None) -> FakeFS:
    """Build a validated runtime ``FakeFS`` from a persona bundle."""
    raw = bundle_to_legacy_raw(bundle, now_epoch=now_epoch)
    return FakeFS.from_raw(raw, name=bundle.server_type.value)
