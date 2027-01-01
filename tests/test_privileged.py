"""The privileged helper: its parsers, its own argument checks, its protocol, and how the app
starts it. pkexec is replaced with a stand-in, so nothing here runs as root."""

import json
import os
import shutil
import stat
import subprocess
import sys
import threading
import time

import pytest

from daprivacyscanner import helper, privileged
from daprivacyscanner.privileged import HelperDeclined, HelperUnavailable, PkexecHelper

from conftest import sample

HELPER = helper.__file__


# ------------------------------------------------------------------ parsing

def test_parse_luks2_dump():
    d = helper.parse_luks_dump(sample("luksdump/luks2-tpm2-no-pin.txt"))
    assert d["version"] == 2
    assert d["keyslots"] == [{"id": 0, "type": "luks2", "pbkdf": "argon2id"}, {"id": 1, "type": "luks2", "pbkdf": "pbkdf2"}]
    # "described": systemd's token plugin printed the token (without it only Keyslot is, and no tpm2-pin line)
    assert d["tokens"] == [{"id": 0, "type": "systemd-tpm2", "keyslots": [1], "tpm2_pin": False, "described": True}]
    assert "Salt" not in json.dumps(d)                    # nothing beyond what detection needs


def test_parse_luks1_dump():
    d = helper.parse_luks_dump(sample("luksdump/luks1.txt"))
    # LUKS1 has no persistent flags ("flags", LUKS2's, for the TRIM guide since the review of 2026-10-17)
    assert d == {"version": 1, "keyslots": [{"id": 0, "type": "luks1", "pbkdf": "pbkdf2"}], "tokens": [], "flags": None}


def test_parse_clevis_list():
    assert helper.parse_clevis_list(sample("clevis/tpm2.txt"))[0]["pin"] == "tpm2"


# ------------------------------------------------------------------ the helper's own checks

@pytest.mark.parametrize("device", ["/etc/passwd", "/dev/../etc/passwd", "dev/sda", "/dev/sda; rm -rf /", 7, None])
def test_refuses_non_device_paths(device):
    with pytest.raises(helper.Refused):
        helper._block_device(device)


def test_refuses_character_devices():
    with pytest.raises(helper.Refused, match="not a block device"):
        helper._block_device("/dev/null")


@pytest.mark.parametrize("path", ["/etc/shadow", "/etc/sddm.conf.d/../../shadow", "etc/crypttab", "/root/.ssh/id_rsa", 3])
def test_refuses_files_not_on_its_list(path):
    with pytest.raises(helper.Refused):
        helper.read_file({"path": path})


def test_reads_listed_files_but_not_through_symlinks(tmp_path, monkeypatch):
    real = tmp_path / "crypttab"
    real.write_text("root UUID=x none luks\n")
    link = tmp_path / "linked.conf"
    link.symlink_to("/etc/passwd")
    monkeypatch.setattr(helper, "READABLE", (str(real), str(tmp_path / "*.conf"), str(tmp_path / "missing")))
    assert helper.read_file({"path": str(real)}) == {"text": "root UUID=x none luks\n"}
    assert helper.read_file({"path": str(tmp_path / "missing")}) == {"missing": True}
    with pytest.raises(helper.Refused, match="symlinks"):
        helper.read_file({"path": str(link)})


def test_handle_protocol():
    assert helper.handle('{"id": 1, "action": "hello"}')["result"]["version"] == helper.PROTOCOL
    assert helper.handle('{"id": 2, "action": "rm", "args": {}}') == {"id": 2, "ok": False, "error": "unknown action"}
    assert helper.handle('{"id": 3, "action": "read_file", "args": {"path": "/etc/shadow"}}')["ok"] is False
    assert helper.handle("not json")["ok"] is False
    assert helper.handle('[1, 2]')["ok"] is False


def test_helper_runs_standalone_in_isolated_mode():
    """As pkexec runs it: `python3 -I helper.py`, no package on the path."""
    p = subprocess.run([sys.executable, "-I", HELPER], input='{"id": 1, "action": "hello"}\n',
                       capture_output=True, text=True, timeout=20, cwd="/")
    reply = json.loads(p.stdout)
    assert reply == {"id": 1, "ok": True, "result": {"version": helper.PROTOCOL, "uid": os.geteuid(), "mode": "session"}}


# ------------------------------------------------------------------ starting it

def fake_pkexec(tmp_path, monkeypatch, body: str):
    """A `pkexec` on PATH that runs `body` (a shell script) instead of asking for root."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    script = bindir / "pkexec"
    script.write_text("#!/bin/sh\n" + body)
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bindir}:{os.environ['PATH']}")
    monkeypatch.setattr(privileged, "SYSTEM_PYTHON", sys.executable)


def test_declined(tmp_path, monkeypatch):
    fake_pkexec(tmp_path, monkeypatch, "echo 'Error executing command as another user: Request dismissed' >&2\nexit 126\n")
    with pytest.raises(HelperDeclined):
        PkexecHelper.start(timeout=10, argv=privileged.fallback_command(), mode="install")


def test_no_polkit_agent(tmp_path, monkeypatch):
    fake_pkexec(tmp_path, monkeypatch, "echo 'Error executing command as another user: No authentication agent found.' >&2\nexit 127\n")
    with pytest.raises(HelperUnavailable, match="authentication agent") as e:
        PkexecHelper.start(timeout=10, argv=privileged.fallback_command(), mode="install")
    assert not isinstance(e.value, HelperDeclined)


@pytest.mark.skipif(os.geteuid() == 0, reason="the stand-in would really be root")
def test_a_helper_that_is_not_root_is_refused(tmp_path, monkeypatch):
    fake_pkexec(tmp_path, monkeypatch, 'exec "$@"\n')           # runs the helper as this user
    with pytest.raises(HelperUnavailable, match="did not start as root"):
        PkexecHelper.start(timeout=20, argv=privileged.fallback_command(), mode="install")


def test_a_session_needs_the_installed_helper(tmp_path, monkeypatch):
    """Never the fallback for a session: its file is the user's to change. Without the installed helper (or with one
    of another version) there is no session, and the message says to install it."""
    fake_pkexec(tmp_path, monkeypatch, 'exec "$@"\n')
    monkeypatch.setattr(privileged, "installed_helper", lambda: None)
    with pytest.raises(privileged.HelperNotInstalled, match="isn't installed"):
        PkexecHelper.start(timeout=10)
    installed = tmp_path / "daprivacyscanner-helper"
    installed.write_text("#!/usr/bin/python3 -I\nPROTOCOL = 3\n")
    monkeypatch.setattr(privileged, "installed_helper", lambda: installed)
    with pytest.raises(privileged.HelperNotInstalled, match="another version"):
        PkexecHelper.start(timeout=10)


def test_talks_to_a_running_helper(tmp_path, monkeypatch):
    import socket
    mine, theirs = socket.socketpair()
    proc = subprocess.Popen([sys.executable, "-I", HELPER], stdin=theirs.fileno(), stdout=theirs.fileno(),
                            stderr=subprocess.PIPE)
    theirs.close()
    h = PkexecHelper(proc, [sys.executable, HELPER], mine)
    try:
        if os.geteuid() != 0:
            with pytest.raises(privileged.HelperError, match="changes need root"):
                h.call("write_dropin", {"name": "sleep", "settings": {"AllowHibernation": "no"}})
        with pytest.raises(privileged.HelperError, match="not on the helper's list"):
            h.read_file("/etc/shadow")
        with pytest.raises(privileged.HelperError, match="not a block device"):
            h.luks_dump("/dev/null")
        assert h._call("hello", {})["version"] == helper.PROTOCOL
    finally:
        h.close()
    assert proc.returncode == 0


def test_installed_helper_must_be_root_owned(tmp_path, monkeypatch):
    fake = tmp_path / "daprivacyscanner-helper"
    fake.write_text("#!/usr/bin/python3 -I\n")
    fake.chmod(0o755)
    monkeypatch.setattr(privileged, "INSTALLED_HELPER", fake)
    if os.geteuid() != 0:
        assert privileged.installed_helper() is None                  # owned by this user: not trusted
        with pytest.raises(privileged.HelperNotInstalled):
            privileged.helper_command()


# ------------------------------------------------------------------ an installed helper from another version

def helper_surface() -> str:
    """What an installed helper must have to serve this app: its actions and allowlists."""
    import hashlib
    surface = {"actions": sorted(helper.ACTIONS), "readable": sorted(map(str, helper.READABLE)),
               "dropins": sorted(helper.DROPINS), "edits": sorted(helper.EDITS), "services": sorted(helper.SERVICES),
               "sysctls": sorted(helper.SYSCTLS), "policies": {k: sorted(v) for k, v in helper.POLICIES.items()},
               "in_memory": list(helper.IN_MEMORY), "unit_dir": helper.UNIT_DIR}
    return hashlib.sha256(json.dumps(surface, sort_keys=True).encode()).hexdigest()[:16]


# the surface each protocol version stands for
SURFACES = {4: "afe8f5a5be1c5b48", 5: "87c08bf809a1a000", 6: "f74cc3bd8d4bdd5f", 7: "e5030f7f229d9b28", 8: "07b86ce070388f82", 9: "47adc7186ce4674e",
            10: "6eda0bae1887c092", 11: "7308893a8ed980b7", 12: "8572e84fd6bda23a", 13: "3ad984a35bada39f",
            14: "fd55a46e5596d111", 15: "fd55a46e5596d111",     # 15: names_check counts by block (same surface)
            16: "73e2b548e7e8ffd2", 17: "73e2b548e7e8ffd2",     # 17: ramdisk_open/close take a name (TempBrowser)
            18: "483d10ebb3b07a38",                             # 18: swap_off and swap_on
            19: "95948b383a5008fb",                             # 19: Plasma Login Manager's autologin files
            20: "95948b383a5008fb",                             # 20: changes say what they ran ("ran") and wrote
            21: "95948b383a5008fb",                             # 21: reverts remove the folders a change made
            22: "95948b383a5008fb",                             # 22: and the .wants folders enabling a unit made
            23: "5a2261b2fc5d7e85",                             # 23: clear_syslog, syslog daemons, NetworkManager defaults
            24: "3dc70eec096a02f8",                             # 24: OpenSnitch: its rules, settings, log and service
            25: "6a0cdefc1e1dd2ec",                             # 25: names from the ext4 journal, and clearing it
            26: "2df0660e730b9b6a",                             # 26: the watch of one app (What does this app keep?)
            27: "2df0660e730b9b6a",                             # 27: install_self installs the code read at start; ramdisk_open's answer
            28: "eeefe6d32bd215ed",                             # 28: set_service takes units together and records a partial failure; reverts say what they put back; the SecureBoot variable's right GUID; clear_journal_files; SafeBrowsingProtectionLevel
            29: "eeefe6d32bd215ed",                             # 29: the watch: a bounded queue, renames, mounts in the home and during it, its folders removed however it ends; the RAM disks' mount unit out of the journal, a restart's record kept
            30: "eeefe6d32bd215ed",                             # 30: the watch's child runs the code read at start, its folders its own, its words numbered, network shares not watched, its tallies bounded; deleted folders named only when the caller could have opened them, btrfs entries older than their folder left out, a crafted journal map refused; mount points' escapes all undone; the traffic monitor writes to a file; snapper/Timeshift limits only lowered; set_service's unit names checked as text
            31: "69c71130e06756e4",                                  # 31: a socket pair, bounded lines, idle end, keepalive, cancel; consent for what can't be undone or reaches others' data; install-only fallback; units only their directions; intent journal with the app's change ids, list_changes; mounts through the folder opened; btrfs blocks tied to their chunks; the dnf-countme drop-in (DNF5's repository overrides)
            32: "69c71130e06756e4",                                  # 32: the same actions; the helper undumpable and its JSON read to 200 levels, so an installed 31 is replaced
            33: "69c71130e06756e4",                                  # 33: the same actions; no command waited for without a limit after its kill, a request's "until" (nothing begun, no change's command started, once the app has stopped waiting), fstrim and the password prompt ended at the app's cancel, cancels looked for between a failing drive's pieces and in the folder walk, a watch's end within a minute: so an installed 32, which could wedge for good, is replaced; the quit's own prompt (an action of its own, --closing-ram-disk, a helper that only closes ~/TempBrowser)
            34: "c9e544ab3ebbac5c",                                  # 34: key_places, and the disk ramdisk_close is for; the other actions' answers corrected: SSH turned off where sshd.service is its second name (it was recorded as failed), the user's own ufw rules kept, sshd asked without its /run/sshd, a large file's change listed and put back, Firefox's policies begun from its distribution's, ACLs kept, what journalctl freed
            35: "c9e544ab3ebbac5c"}                                  # 35: ramdisk_close asks for all three of disk, left and shut: two 34s, on the way to a release, had them by other names, and each left the other's out
SURFACES[36] = SURFACES[35]      # 36: the same actions; a shorter time limit for the system journal, set or put back, asks for the password again
SURFACES[37] = SURFACES[36]      # 37: the same actions; a deletion's consent covers the limit of its own plan only (`plan`), and a revert is asked for where journald may not have read its files yet
SURFACES[38] = SURFACES[37]      # 38: the same actions; 37 was several helpers on the way: the commands shown for OpenSnitch's log and the journal stop where the helper does, a DNS monitor that ended is said to have, the journal's limit is recorded once journald has restarted, and its files stay where journald's open ones can't be listed
SURFACES[39] = SURFACES[38]      # 39: the same actions; the journal's files stay where a process's name or an open file's place can't be read either, and its limit isn't recorded after a restart of a unit that isn't there, which is now said


def test_changing_what_the_helper_does_bumps_its_protocol():
    """An installed helper is a copy made at install time. If actions or allowlists change while
    PROTOCOL stays, this app would accept an older copy and fail on what it lacks."""
    assert SURFACES.get(helper.PROTOCOL) == helper_surface(), \
        "The helper's actions or allowlists changed: bump helper.PROTOCOL and record the new surface in SURFACES."


# the polkit actions each protocol version installs (install_self writes POLICY): changed, the protocol is bumped, or an
# installed helper of the same protocol keeps the old actions (33: the quit's own prompt, each action's argument)
POLICIES = {33: "b293e6b5cbe49a1c", 34: "b293e6b5cbe49a1c", 35: "b293e6b5cbe49a1c", 36: "b293e6b5cbe49a1c",
            37: "b293e6b5cbe49a1c", 38: "b293e6b5cbe49a1c", 39: "b293e6b5cbe49a1c"}


def test_changing_the_polkit_actions_bumps_the_protocol():
    import hashlib
    assert POLICIES.get(helper.PROTOCOL) == hashlib.sha256(helper.POLICY.encode()).hexdigest()[:16], \
        "The helper's polkit actions changed: bump helper.PROTOCOL and record them in POLICIES."


def policy_actions() -> dict[str, dict]:
    """POLICY's actions: {id: {"message", "defaults", annotation key: value}}."""
    import xml.etree.ElementTree as ET
    actions = {}
    for a in ET.fromstring(helper.POLICY).iter("action"):
        d = a.find("defaults")
        actions[a.get("id")] = {"message": a.findtext("message"), "defaults": [x.text for x in d] if d is not None else [],
                                **{x.get("key"): x.text for x in a.iter("annotate")}}
    return actions


def pkexec_picks(actions: list[tuple[str, dict]], path: str, argv1: str | None) -> str:
    """The action pkexec takes for `pkexec PATH ARGV1...`, its own way (pkexec.c, find_action_for_path): the first, in the
    order polkitd lists them, whose exec.path is PATH and whose exec.argv1, if it has one, is ARGV1."""
    for action_id, a in actions:
        if a.get("org.freedesktop.policykit.exec.path") != path:
            continue
        if a.get("org.freedesktop.policykit.exec.argv1") not in (None, argv1):
            continue
        return action_id
    return "org.freedesktop.policykit.exec"


def test_the_quit_prompt_is_an_action_of_its_own_whatever_order_polkit_lists_them_in():
    """The prompt as the app closed ~/TempBrowser was the session's, whose message says nothing of why it asks then.
    pkexec takes the first action that matches, in polkitd's hash-table order (differing between systems): the
    session's action named no argument, so it would match the quit's start too, and win or not by chance."""
    import itertools
    actions = policy_actions()
    closing = actions["au.com.digitalarchon.daprivacyscanner.close-ram-disk"]
    assert "closing" in closing["message"] and "~/TempBrowser" in closing["message"]
    assert closing["defaults"] == ["auth_admin"] * 3                    # asked every time, as the session's is
    assert actions["au.com.digitalarchon.daprivacyscanner.helper"]["defaults"] == ["auth_admin"] * 3
    for order in itertools.permutations(actions.items()):
        for mode, action_id in (("session", "au.com.digitalarchon.daprivacyscanner.helper"),
                                ("closing", "au.com.digitalarchon.daprivacyscanner.close-ram-disk")):
            assert pkexec_picks(list(order), helper.INSTALLED, helper.START_ARGS[mode]) == action_id
        # anything else run as the helper gets pkexec's own prompt, never one of the app's messages
        assert pkexec_picks(list(order), helper.INSTALLED, None) == "org.freedesktop.policykit.exec"


def test_the_app_starts_the_installed_helper_with_its_actions_argument(tmp_path, monkeypatch):
    installed = tmp_path / "daprivacyscanner-helper"
    installed.write_text(f"PROTOCOL = {helper.PROTOCOL}\n")
    monkeypatch.setattr(privileged, "installed_helper", lambda: installed)
    assert privileged.helper_command() == ["pkexec", str(installed), "--session"]
    assert privileged.helper_command("closing") == ["pkexec", str(installed), "--closing-ram-disk"]
    started = []

    def start(timeout=privileged.AUTH_TIMEOUT, argv=None, mode="session"):
        started.append(mode)
    monkeypatch.setattr(privileged.PkexecHelper, "start", staticmethod(start))
    privileged.start_closing()
    assert started == ["closing"]


def test_a_closing_start_must_be_answered_by_a_closing_helper(tmp_path, monkeypatch):
    """pkexec INSTALLED --closing-ram-disk: the helper says it is the one that only closes ~/TempBrowser; an installed
    helper that doesn't know the argument (it would run a whole session under the quit's prompt) is refused."""
    installed = tmp_path / "daprivacyscanner-helper"
    installed.write_text(f"PROTOCOL = {helper.PROTOCOL}\n")
    monkeypatch.setattr(privileged, "installed_helper", lambda: installed)

    def stand_in(mode):
        """A pkexec that notes its arguments, then answers hello as a helper of that mode would."""
        fake_pkexec(tmp_path / mode, monkeypatch, f'echo "$@" >> {tmp_path}/argv\nread line\n'
                    f"echo '{{\"id\": 1, \"ok\": true, \"result\": {{\"version\": {helper.PROTOCOL}, "
                    f"\"uid\": 0, \"mode\": \"{mode}\"}}}}'\nread line\nexit 0\n")
    (tmp_path / "closing").mkdir()
    stand_in("closing")
    h = privileged.start_closing(timeout=10)
    h.close()
    (tmp_path / "session").mkdir()
    stand_in("session")
    with pytest.raises(HelperUnavailable, match="didn't start the way it was asked"):
        privileged.start_closing(timeout=10)
    seen = (tmp_path / "argv").read_text().split("\n")
    assert seen[:2] == [f"{installed} --closing-ram-disk"] * 2


def test_the_closing_helper_does_nothing_but_close_tempbrowser():
    """As pkexec runs it for the quit's close: `python3 -I helper.py --closing-ram-disk`."""
    lines = [{"id": 1, "action": "hello"}, {"id": 2, "action": "read_file", "args": {"path": "/etc/crypttab"}},
             {"id": 3, "action": "ramdisk_close", "args": {"name": "RAMDisk"}},
             {"id": 4, "action": "ramdisk_open", "args": {"name": "TempBrowser", "size_mb": 64}},
             {"id": 5, "action": "ramdisk_close", "args": {"name": "TempBrowser"}}]
    p = subprocess.run([sys.executable, "-I", HELPER, "--closing-ram-disk"],
                       input="".join(json.dumps(x) + "\n" for x in lines), capture_output=True, text=True,
                       timeout=20, cwd="/")
    replies = [json.loads(line) for line in p.stdout.splitlines()]
    assert replies[0]["result"] == {"version": helper.PROTOCOL, "uid": os.geteuid(), "mode": "closing"}
    for r in replies[1:4]:
        assert r["error"] == "this copy of the helper only closes ~/TempBrowser"
    if os.geteuid() != 0:
        assert "need root" in replies[4]["error"]                    # past the mode's own check
    p = subprocess.run([sys.executable, "-I", HELPER, "--session"], input=json.dumps(lines[0]) + "\n",
                       capture_output=True, text=True, timeout=20, cwd="/")
    assert json.loads(p.stdout)["result"]["mode"] == "session"


def test_an_installed_helper_from_another_version_is_named_as_such(tmp_path, monkeypatch):
    installed = tmp_path / "daprivacyscanner-helper"
    installed.write_text("#!/usr/bin/python3 -I\nPROTOCOL = 3\n")
    monkeypatch.setattr(privileged, "installed_helper", lambda: installed)
    assert privileged.installed_helper_protocol() == 3 and privileged.installed_helper_stale()
    installed.write_text(f"PROTOCOL = {helper.PROTOCOL}\n")
    assert not privileged.installed_helper_stale()
    monkeypatch.setattr(privileged, "installed_helper", lambda: None)
    assert not privileged.installed_helper_stale()


def test_without_a_runtime_folder_the_helper_copy_goes_in_a_private_folder_of_its_own(tmp_path, monkeypatch):
    """Never a fixed name in /tmp, which another account could make first: a folder under a random name of this
    process's own, 0700, the copy 0600 in it."""
    import stat
    import tempfile
    from daprivacyscanner import hostenv, privileged

    appdir = tmp_path / "squashfs-root"
    (appdir / "x").mkdir(parents=True)
    src = appdir / "x/helper.py"
    src.write_text("print(1)\n")
    monkeypatch.setattr(hostenv, "appdir", lambda: str(appdir))
    monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
    monkeypatch.setattr(privileged, "_TMP", None)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    dest = privileged._readable_by_root(src)
    assert dest.read_text() == "print(1)\n" and dest.parent.parent == tmp_path
    assert dest.parent.name.startswith("daprivacyscanner-") and dest.parent.name != "daprivacyscanner"
    assert stat.S_IMODE(dest.parent.stat().st_mode) == 0o700 and stat.S_IMODE(dest.stat().st_mode) == 0o600
    assert privileged._readable_by_root(src).parent == dest.parent             # the same folder for this process
    # with a runtime folder: the user's own folder in it, as before
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "run"))
    (tmp_path / "run").mkdir()
    assert privileged._readable_by_root(src).parent == tmp_path / "run/daprivacyscanner"


def test_a_copy_that_cant_be_made_is_said_not_raised(monkeypatch):
    import shutil
    from daprivacyscanner import privileged

    def fail():
        raise PermissionError(13, "Permission denied")
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/pkexec")
    monkeypatch.setattr(privileged, "fallback_command", fail)
    with pytest.raises(privileged.HelperUnavailable, match="where root can read it"):
        privileged.install_helper()


# ------------------------------------------------------------------ never waiting without a limit (the helper's side:
# test_helper_never_freeze.py)

needs_sleep = pytest.mark.skipif(not shutil.which("sleep") or not shutil.which("sh"), reason="needs sh and sleep")


def test_the_app_says_when_it_stops_waiting(monkeypatch):
    written = []
    h = privileged.PkexecHelper.__new__(privileged.PkexecHelper)
    h._lock, h._wlock, h._next, h._inflight = threading.Lock(), threading.Lock(), 0, None
    import queue
    h._lines = queue.Queue()
    h._lines.put('{"id": 1, "ok": true, "result": {}}')
    h._write = written.append
    before = time.monotonic()
    h._call("keepalive", {}, 42)
    assert before + 42 <= written[0]["until"] <= time.monotonic() + 42


@needs_sleep
def test_ending_a_watch_that_doesnt_answer_takes_less_than_a_minute(monkeypatch, tmp_path):
    """watch_end waited 120 s for the watch's answer and the app 180 s for the helper's: ending a watch that didn't
    answer took about five minutes. Now the helper's limit is within the app's, both under a minute."""
    assert privileged.WATCH_END_TIMEOUT < 60
    assert helper.WATCH_END_WAIT + helper.WATCH_GONE_WAIT + helper.END_WAIT < privileged.WATCH_END_TIMEOUT
    monkeypatch.setattr(helper, "WATCH_MOUNT_DIR", str(tmp_path / "watch"))
    monkeypatch.setattr(helper, "WATCH_END_WAIT", 0.5)
    monkeypatch.setattr(helper, "CALLER", (os.getuid(), os.getgid(), str(tmp_path)))
    proc = subprocess.Popen(["sleep", "30"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    monkeypatch.setitem(helper._WATCH, "proc", proc)
    monkeypatch.setitem(helper._WATCH, "uid", os.getuid())
    started = time.monotonic()
    with pytest.raises(helper.Refused, match="didn't answer"):
        helper.watch_end({})
    assert time.monotonic() - started < 0.5 + helper.WATCH_GONE_WAIT + helper.END_WAIT + 3 and not helper._WATCH


def test_a_request_waits_a_limited_time_for_the_helper_to_be_free(monkeypatch):
    """_call took the helper's one-request lock with no limit before its own timeout began, behind fstrim (900 s) or
    a listing of deleted names (600 s). Now it is refused, with words for the page, and nothing is sent."""
    monkeypatch.setattr(privileged, "BUSY_WAIT", 0.3)
    h = privileged.PkexecHelper.__new__(privileged.PkexecHelper)
    h._lock = threading.Lock()
    h._lock.acquire()
    threading.Timer(8, h._lock.release).start()          # the old code returns then instead of hanging the suite
    h._exchange = lambda action, args, timeout: {"done": True}
    started = time.monotonic()
    with pytest.raises(privileged.HelperBusy, match="busy with other work"):
        h._call("read_file", {"path": "/etc/crypttab"}, 60)
    assert time.monotonic() - started < 2
    assert h._call("keepalive", {}, 10, wait=False) is None   # keepalive never waits, as before
    assert isinstance(privileged.HelperBusy("x"), privileged.HelperError)


@needs_sleep
def test_a_password_prompt_nobody_answers_can_be_withdrawn(monkeypatch, tmp_path):
    """PkexecHelper.start waited up to 300 s for the user's answer, and nothing could end it: quitting waited for it."""
    fake = tmp_path / "pkexec"
    fake.write_text("#!/bin/sh\nexec sleep 30\n")
    fake.chmod(0o755)
    monkeypatch.setattr(privileged.shutil, "which", lambda name: str(fake))
    got: dict = {}

    def start():
        try:
            privileged.PkexecHelper.start(timeout=30, argv=[str(fake), "--prompt"])
        except Exception as e:  # noqa: BLE001
            got["error"] = e
    t = threading.Thread(target=start)
    started = time.monotonic()
    t.start()
    deadline = time.monotonic() + 5
    while not privileged._PROMPTS and time.monotonic() < deadline:
        time.sleep(0.05)
    assert privileged.cancel_prompts() == 1
    t.join(10)
    assert isinstance(got.get("error"), privileged.HelperDeclined) and "withdrawn" in str(got["error"])
    assert time.monotonic() - started < 8 and not privileged._PROMPTS


def test_the_session_withdraws_prompts_and_the_helpers_own_password_question(monkeypatch):
    from daprivacyscanner.server import AdminSession
    asked = []

    class Fake(privileged.Privileged):
        def cancel(self, actions):
            asked.append(set(actions))
            return True
    admin = AdminSession(lambda: Fake())
    admin.get(prompt=True)
    assert admin.cancel_consent() and asked == [set(helper.CONSENT_ACTIONS)]
    monkeypatch.setattr(privileged, "cancel_prompts", lambda: 2)
    assert admin.cancel_prompt() == 2
    admin.drop()


def test_a_fix_step_the_busy_helper_wasnt_asked_says_so_plainly(tmp_path):
    from daprivacyscanner import fix
    from daprivacyscanner.host import FakeRunner, Host

    class Busy(privileged.Privileged):
        def call(self, action, args, timeout=None):
            raise privileged.HelperBusy(privileged.BUSY, {"busy": True})
    host = Host(tmp_path, {}, FakeRunner(), privileged=Busy())
    with pytest.raises(fix.FixError) as e:
        fix._call(fix.FixContext(host, tmp_path), "set_service", {})
    assert str(e.value) == privileged.BUSY and "refused" not in str(e.value) and e.value.data == {"busy": True}
