"""Regression tests for bundle-backed display and native utility routing."""
from unittest.mock import Mock

import pytest

from honeypot.cowrie_hook import HoneypotCommandDispatcher
from honeypot.time_model import RuntimeTimeModel
from persona.generator import GenInput, generate_bundle


@pytest.fixture(scope="module")
def bundle():
    return generate_bundle(GenInput("web_server", seed=71, usernames=["demo"]), llm=None)


@pytest.fixture
def dispatcher(bundle):
    model = Mock(return_value="wrong model reply")
    dispatcher = HoneypotCommandDispatcher("realism", "192.0.2.99", bundle=bundle, l4_llm=model)
    yield dispatcher, model
    dispatcher.close()


@pytest.mark.parametrize(("command", "expected"), [
    ("printf '%s\\n' bench-ready", "bench-ready"),
    ("seq 1 3", "1\n2\n3"),
    ("seq 3 -1 1", "3\n2\n1"),
    ("expr 7 + 5", "12"),
    ("basename /tmp/lab.txt .txt", "lab"),
    ("dirname /tmp/lab.txt", "/tmp"),
    ("factor 12", "12: 2 2 3"),
    ("yes | head -n 2", "y\ny"),
    ("echo hello | tr a-z A-Z", "HELLO"),
    ("echo hello | rev", "olleh"),
    ("type ls", "ls is /usr/bin/ls"),
    ("type printf", "printf is a shell builtin"),
    ("false && echo wrong || echo right", "right"),
    ("test -d /tmp && echo present", "present"),
    ("[ 3 -gt 2 ] && echo yes", "yes"),
    ("printf '%s\\n' a:b | cut -d: -f2 | tr a-z A-Z", "B"),
    ("printf '%s\\n' hello | rev; seq 1 2", "olleh\n1\n2"),
])
def test_native_output(dispatcher, command, expected):
    d, model = dispatcher
    assert d.dispatch(command)[0] == expected
    model.assert_not_called()


def test_bundle_identity_matches_group_database(dispatcher):
    d, model = dispatcher
    assert "gid=1000(demo) groups=1000(demo),27(sudo)" in d.dispatch("id")[0]
    assert d.dispatch("groups")[0] == "demo sudo"
    assert d.dispatch("getent group sudo")[0] == "sudo:x:27:demo"
    assert d.dispatch("getent passwd demo")[0] in d.dispatch("cat /etc/passwd")[0].splitlines()
    model.assert_not_called()


def test_linux_root_layout(dispatcher):
    d, _ = dispatcher
    assert set(d.dispatch("ls /")[0].split()) == set(
        "bin boot dev etc home lib lib32 lib64 libx32 lost+found media mnt opt proc "
        "root run sbin snap srv sys tmp usr var".split())
    listing = d.dispatch("ls -la /")[0]
    assert "bin -> usr/bin" in listing
    assert any(line.startswith("drwxrwxrwt") and line.endswith("tmp")
               for line in listing.splitlines())
    assert all(path + ":" in d.dispatch("ls /usr /var /etc")[0]
               for path in ("/usr", "/var", "/etc"))


def test_export_changes_only_session_environment(dispatcher):
    d, model = dispatcher
    assert d.dispatch("export DEMO=value")[0] == ""
    assert d.dispatch("echo $DEMO")[0] == "value"
    model.assert_not_called()


@pytest.mark.asyncio
async def test_deterministic_command_bypasses_memo_and_model(dispatcher):
    d, model = dispatcher
    d._store.memo_add("192.0.2.99", "seq", "seq 1 3", "wrong memo")
    assert (await d.dispatch_async("seq 1 3"))[0] == "1\n2\n3"
    assert await d._l4.handle("seq 1 3", d._session, "realism") == (
        "bash: seq: command not found", "fallback")
    model.assert_not_called()


def test_boot_and_load_are_seeded_and_bounded():
    epoch = 1796500000
    clock = [epoch]
    model = RuntimeTimeModel(epoch, 71, clock=lambda: clock[0])
    assert (epoch - model.last_boot_epoch) % 86400 > 0
    before = model.load_average()
    clock[0] += 150
    after = model.load_average()
    assert before != after
    assert max(abs(a - b) for a, b in zip(before, after)) <= .375
    assert all(.05 <= value <= .8 for value in after)


def test_time_varying_resource_displays(bundle):
    from persona.bundle_adapter import fakefs_from_bundle

    epoch = 1796500000
    clock = [epoch]
    fs = fakefs_from_bundle(bundle)
    fs.set_runtime_time_model(RuntimeTimeModel(epoch, 71, clock=lambda: clock[0]))
    before_disk = fs.get_disk_usage()
    before_memory = fs.get_memory_usage()
    clock[0] += 11 * 86400 + 300
    assert fs.get_disk_usage() != before_disk
    assert fs.get_memory_usage() != before_memory
    assert "load average:" in fs.get_top_snapshot()
    assert fs.get_memory_usage() in fs.get_top_snapshot()


def test_sleep_duration_is_bounded():
    from dictionary.pure_commands import sleep_duration

    assert sleep_duration(["0.2", ".3s"]) == .5
    assert sleep_duration(["1m"]) == 2
    with pytest.raises(ValueError, match="invalid time interval"):
        sleep_duration(["-1"])
