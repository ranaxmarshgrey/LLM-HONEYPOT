"""P5 step-0 small fixes: sudo/group coherence, /etc/resolv.conf from dns,
content_ref removed from the schema.
"""
from __future__ import annotations

import pytest
from pydantic import ValidationError

from dictionary.command_handlers import SimpleSession
from dictionary.command_registry import lookup
from honeypot.command_parser import parse_command
from persona.bundle_adapter import fakefs_from_bundle
from persona.generator import GenInput, generate_bundle
from persona.schema import FileNode

TYPES = ["web_server", "db_server", "dev_workstation", "file_server"]


def _run(fs, cmd, user):
    p = parse_command(cmd)
    return lookup(p.binary)(fs, SimpleSession(current_user=user, current_directory="/", environment={}), p)


def _sudo_group_members(fs) -> set:
    content = fs._raw["filesystem"]["/etc/group"]["content"]
    for line in content.splitlines():
        if line.startswith("sudo:"):
            members = line.split(":")[3]
            return set(m for m in members.split(",") if m)
    return set()


class TestSudoCoherence:
    @pytest.mark.parametrize("server_type", TYPES)
    def test_sudo_l_agrees_with_etc_group(self, server_type):
        b = generate_bundle(GenInput(server_type, seed=5, org="Acme", usernames=["alice"]), llm=None)
        fs = fakefs_from_bundle(b)
        members = _sudo_group_members(fs)

        # the single source of truth: users[].sudo (non-root)
        expected = {u.name for u in b.users if u.sudo and u.uid != 0}
        assert members == expected, f"{server_type}: group sudo {members} != users[].sudo {expected}"

        for u in b.users:
            if u.uid == 0:
                continue
            out = _run(fs, "sudo -l", u.name)
            allowed = "may run the following commands" in out
            assert allowed == (u.name in members), (
                f"{server_type}: sudo -l for {u.name} says allowed={allowed} "
                f"but group membership={u.name in members}"
            )
            assert allowed == u.sudo


class TestResolvConf:
    @pytest.mark.parametrize("server_type", TYPES)
    def test_resolv_conf_from_dns(self, server_type):
        b = generate_bundle(GenInput(server_type, seed=5, org="Acme"), llm=None)
        fs = fakefs_from_bundle(b)
        out = _run(fs, "cat /etc/resolv.conf", "root")
        assert b.network.dns, "bundle should define dns servers"
        for ns in b.network.dns:
            assert ns in out, f"resolv.conf missing nameserver {ns}"


class TestContentRefRemoved:
    def test_filenode_rejects_content_ref(self):
        with pytest.raises(ValidationError):
            FileNode(mode="0644", owner="root", mtime=1, content_ref="x")

    def test_generator_never_emits_content_ref(self):
        b = generate_bundle(GenInput("web_server", seed=1, org="Acme"), llm=None)
        for node in b.files.values():
            assert not hasattr(node, "content_ref")
