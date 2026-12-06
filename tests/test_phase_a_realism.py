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
    total, used, free, _, _, _ = fs.get_memory_snapshot()
    memory = fs.get_top_snapshot().splitlines()[3]
    assert f"{total:.1f} total" in memory
    assert f"{used:.1f} used" in memory
    assert f"{free:.1f} free" in memory
    assert list(map(int, fs.get_memory_usage().splitlines()[1].split()[1:4])) == [total, used, free]


def test_sleep_duration_is_bounded():
    from dictionary.pure_commands import sleep_duration

    assert sleep_duration(["0.2", ".3s"]) == .5
    assert sleep_duration(["1m"]) == 2
    with pytest.raises(ValueError, match="invalid time interval"):
        sleep_duration(["-1"])


def test_export_visible_via_env_and_conditionals_via_l1(dispatcher):
    d, model = dispatcher
    assert "X=1" in d.dispatch("export X=1; env")[0].splitlines()
    output, source = d.dispatch("id && false || echo x")
    assert source == "l1"
    assert output.splitlines()[-1] == "x"
    assert "wrong" not in d.dispatch("id && false && echo wrong")[0]
    model.assert_not_called()


def test_procps_and_systemd_use_same_process(dispatcher):
    d, _ = dispatcher
    fs, clock = d.fakefs, d._time_model
    proc = next(p for p in fs.get_process_snapshot() if "sshd" in p.command)
    assert clock.last_boot_epoch <= proc.start_epoch <= clock.now_epoch()
    assert proc.mem_percent == pytest.approx(100 * proc.rss / (fs.persona.memory.total_mb * 1024))
    top = d.dispatch("top -bn1")[0].splitlines()
    for line, label in zip(top, ("top -", "Tasks:", "%Cpu(s):", "MiB Mem :", "MiB Swap:")):
        assert line.startswith(label)
    assert top[6].split() == "PID USER PR NI VIRT RES SHR S %CPU %MEM TIME+ COMMAND".split()
    row = next(line.split() for line in top[7:] if line.split()[0] == str(proc.pid))
    assert (int(row[5]), row[9]) == (proc.rss, f"{proc.mem_percent:.1f}")
    assert row[10].removesuffix(".00") == proc.time
    ps_row = next(line.split() for line in d.dispatch("ps aux")[0].splitlines()[1:]
                  if line.split()[1] == str(proc.pid))
    assert (ps_row[3], int(ps_row[5]), ps_row[8], ps_row[9]) == (
        row[9], proc.rss, proc.start, proc.time)
    when = clock.at_epoch(proc.start_epoch)
    assert f"since {when:%a %Y-%m-%d %H:%M:%S %Z}" in d.dispatch("systemctl status ssh")[0]


def test_mounts_and_du_share_model(dispatcher):
    d, _ = dispatcher
    rows = {line.split()[-1]: line.split() for line in d.dispatch("df -h")[0].splitlines()[1:]}
    assert {"/", "/run", "/dev/shm", "/boot/efi"} <= rows.keys()
    assert rows["/run"][0] == rows["/dev/shm"][0] == "tmpfs"
    assert "." not in rows["/"][1]
    assert "." not in rows["/"][2]
    for path in rows:
        assert d.dispatch(f"du -sh {path}")[0].split()[0] == rows[path][2]


def test_boot_mount_metadata_and_seeded_skeleton(dispatcher, bundle):
    from datetime import datetime
    from persona.bundle_adapter import fakefs_from_bundle

    d, _ = dispatcher
    fs = d.fakefs.persona.filesystem
    for path in ("/proc", "/sys", "/dev", "/run"):
        assert int(datetime.fromisoformat(fs[path].modified).timestamp()) == d._time_model.last_boot_epoch
    for path in ("/etc", "/usr", "/var"):
        assert fs[path].link_count == 2 + sum(fs[f"{path}/{child}"].type == "directory"
                                               for child in fs[path].children)
        assert int(datetime.fromisoformat(fs[path].modified.replace("Z","+00:00")).timestamp()) >= bundle.time_model.install_epoch
    other = fakefs_from_bundle(generate_bundle(GenInput("web_server", seed=72), llm=None)).persona.filesystem
    assert any(fs[path].modified != other[path].modified for path in ("/usr","/var"))
    assert {"apt","systemd","pam.d","nsswitch.conf","resolv.conf","passwd"} <= set(d.dispatch("ls /etc")[0].split())
