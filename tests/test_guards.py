"""The tests' own safety net (tests/conftest.py): no test asks for administrator access on this computer."""

from __future__ import annotations

import subprocess

import pytest

from conftest import _RootGuard

ASKS = [["pkexec", "true"], ["/usr/bin/pkexec", "true"], ["sudo", "-n", "true"], ["pkcheck", "--help"], "pkexec true"]


@pytest.mark.parametrize("argv", ASKS, ids=str)
def test_a_program_that_asks_for_root_is_refused_before_it_starts(argv, monkeypatch, tmp_path):
    """The system's own is refused and recorded, whichever way it is named (a password prompt came up on the
    developer's screen from a test that called every route of the server)."""
    system = tmp_path / "usr" / "bin"
    system.mkdir(parents=True)
    for name in ("pkexec", "sudo", "pkcheck"):
        (system / name).write_text("#!/bin/sh\ntouch started\n")
        (system / name).chmod(0o755)
    monkeypatch.setattr("conftest._SYSTEM_BIN", (system,))
    monkeypatch.setenv("PATH", str(system))
    if argv[0].startswith("/"):
        argv = [str(system / "pkexec"), *argv[1:]]
    guard = _RootGuard()
    guard.install(monkeypatch)
    with pytest.raises(PermissionError, match="never ask for administrator access"):
        subprocess.run(argv, cwd=tmp_path, shell=isinstance(argv, str))
    assert guard.tried and not (tmp_path / "started").exists()


def test_a_stand_in_and_other_programs_start(monkeypatch, tmp_path):
    fake = tmp_path / "pkexec"
    fake.write_text("#!/bin/sh\necho stand-in\n")
    fake.chmod(0o755)
    guard = _RootGuard()
    guard.install(monkeypatch)
    assert subprocess.run([str(fake)], capture_output=True, text=True).stdout == "stand-in\n"
    env = {"PATH": f"{tmp_path}:/usr/bin:/bin"}
    assert subprocess.run(["pkexec"], capture_output=True, text=True, env=env).stdout == "stand-in\n"
    assert subprocess.run(["true"]).returncode == 0
    assert not guard.tried
