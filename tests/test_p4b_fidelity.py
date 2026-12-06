"""P4b Part 0: adapter fidelity — bundle inventory is exposed consistently
through the runtime commands (ps, ss, systemctl, dpkg, apt, crontab, /etc/crontab,
ls -l, /home/*). Plus: runtime refuses legacy persona JSONs when required.
"""
from __future__ import annotations

from datetime import datetime, timezone

import pytest

from dictionary.command_handlers import SimpleSession
from dictionary.command_registry import lookup
from honeypot.command_parser import parse_command
from persona.bundle_adapter import fakefs_from_bundle
from persona.generator import GenInput, generate_bundle

TYPES = ["web_server", "db_server", "dev_workstation", "file_server"]


def _fs_and_bundle(server_type):
    b = generate_bundle(GenInput(server_type, seed=5, org="Acme", usernames=["alice"]), llm=None)
    return fakefs_from_bundle(b), b


def _run(fs, cmd, user="root", cwd="/root"):
    sess = SimpleSession(current_user=user, current_directory=cwd, environment={})
    p = parse_command(cmd)
    h = lookup(p.binary)
    assert h is not None, f"no handler for {cmd!r}"
    return h(fs, sess, p)


class TestServiceFidelity:
    @pytest.mark.parametrize("server_type", TYPES)
    def test_services_in_ps_ss_systemctl(self, server_type):
        fs, b = _fs_and_bundle(server_type)
        ps = _run(fs, "ps aux")
        units = _run(fs, "systemctl list-units")
        ss = _run(fs, "ss -tlnp")
        netstat = _run(fs, "netstat -tulpn")
        ps_ef = _run(fs, "ps -ef")
        for s in b.services:
            assert s.process_cmdline in ps, f"{s.name} process missing from ps ({server_type})"
            assert s.process_cmdline in ps_ef
            pid = next(p.pid for p in fs.persona.processes if p.command == s.process_cmdline)
            assert f"Main PID: {pid}" in _run(fs, f"systemctl status {s.unit}")
            assert s.unit in units, f"{s.name} unit missing from systemctl ({server_type})"
            if s.port is not None:
                assert any(f":{s.port} " in row and f'("{s.name}",pid={pid},' in row
                           for row in ss.splitlines())
                assert any(f":{s.port} " in row and f"{pid}/{s.name}" in row
                           for row in netstat.splitlines())


class TestPackageFidelity:
    @pytest.mark.parametrize("server_type", TYPES)
    def test_packages_in_dpkg_and_apt(self, server_type):
        fs, b = _fs_and_bundle(server_type)
        dpkg = _run(fs, "dpkg -l")
        apt = _run(fs, "apt list --installed")
        for p in b.packages:
            assert p.name in dpkg and p.version in dpkg, f"{p.name} missing from dpkg"
            assert any(row.startswith(f"{p.name}/") and row.split()[1] == p.version
                       for row in apt.splitlines())


class TestCronFidelity:
    @pytest.mark.parametrize("server_type", TYPES)
    def test_cron_in_crontab_and_etc(self, server_type):
        fs, b = _fs_and_bundle(server_type)
        etc = _run(fs, "cat /etc/crontab")
        for c in b.cron:
            assert f"{c.schedule} {c.user} {c.command}" in etc.splitlines()
            assert f"{c.schedule} {c.command}" in _run(fs, "crontab -l", user=c.user).splitlines()


class TestUserAndFileFidelity:
    @pytest.mark.parametrize("server_type", TYPES)
    def test_home_dirs_and_ls_metadata(self, server_type):
        fs, b = _fs_and_bundle(server_type)
        home_listing = _run(fs, "ls /home")
        for u in b.users:
            if u.uid >= 1000:
                assert u.name in home_listing, f"{u.name} home missing from /home ({server_type})"
        # ls -l metadata: owner + mode come from the bundle files
        ls_l = _run(fs, "ls -l /home")
        humans = [u for u in b.users if u.uid >= 1000]
        if humans:
            user = humans[0]
            entry = fs.persona.filesystem[user.home]
            source = b.files[user.home]
            assert entry.owner == source.owner
            assert entry.group == source.owner
            assert entry.permissions == source.mode
            assert entry.modified.startswith(datetime.fromtimestamp(
                source.mtime, timezone.utc).strftime("%Y-%m-%d"))
            assert any(row.split()[2:4] == [source.owner, source.owner]
                       and row.endswith(f" {user.name}") for row in ls_l.splitlines())


class TestLegacyRefusal:
    def test_runtime_refuses_legacy_persona(self, monkeypatch):
        from honeypot.cowrie_hook import create_dispatcher
        monkeypatch.delenv("HONEYPOT_PERSONA_BUNDLE", raising=False)
        monkeypatch.setenv("HONEYPOT_REQUIRE_BUNDLE", "1")
        with pytest.raises(RuntimeError):
            create_dispatcher(persona_name="generic_linux")

    def test_legacy_allowed_without_flag(self, monkeypatch):
        from honeypot.cowrie_hook import create_dispatcher
        from event_logging.session_logger import SessionLogger
        monkeypatch.delenv("HONEYPOT_PERSONA_BUNDLE", raising=False)
        monkeypatch.delenv("HONEYPOT_REQUIRE_BUNDLE", raising=False)
        monkeypatch.delenv("HONEYPOT_PROFILE", raising=False)
        d = create_dispatcher(persona_name="generic_linux",
                              session_logger=SessionLogger())
        # Without the flag, a legacy persona still loads (tests rely on this).
        assert d.persona_name == "generic_linux"
        assert d.fakefs.hostname  # usable
