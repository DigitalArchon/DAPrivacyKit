"""What was last known, kept while it can't be read (the review of 43020bf, group 7): the entries of what starts at
login across scans that couldn't read them, and what packaging/uninstall.sh says and leaves of the changes that can
still be undone, this account's and the others'."""

from __future__ import annotations

import json
import os
import re
import subprocess
import uuid
from pathlib import Path

import pytest
from conftest import make_host, make_scan
from test_ramdisk import bwrap_runs
from test_uninstall_script import SCRIPT, _home, _run

from daprivacyscanner import fix, helper
from daprivacyscanner.history import Baseline
from daprivacyscanner.host import CommandResult
from daprivacyscanner.report import render_text
from daprivacyscanner.runner import Runner
from daprivacyscanner.undo import UndoLog

LOGIN = "app.login_items"
CRON = "0 3 * * * /home/u/bin/backup\n"


# ------------------------------------------------------------------ what starts at login

class Logins:
    """A home whose login entries change between scans, each recorded as the app records them."""

    def __init__(self, cat, tmp_path):
        self.host, self.cat = make_host(tmp_path, commands={"crontab -l": ""}), cat
        self.baseline = Baseline(make_scan(self.host).paths)

    def entry(self, name: str) -> Path:
        return self.host.home / f".config/autostart/{name}.desktop"

    def add(self, name: str) -> str:
        self.entry(name).parent.mkdir(parents=True, exist_ok=True)
        self.entry(name).write_text(f"[Desktop Entry]\nType=Application\nName={name}\nExec={name}\n")
        return self.host.display(self.entry(name))

    def crontab(self, answer: str | None) -> None:
        """None: it doesn't answer."""
        cmd = ("crontab", "-l")
        self.host.runner.outputs[cmd] = CommandResult(cmd, 124 if answer is None else 0, answer or "")

    def scan(self) -> list[str]:
        """The entries said to be new."""
        report = Runner(self.cat, self.host).scan(only=[LOGIN]).to_dict()
        self.status = report["results"][LOGIN]["status"]
        report["changes"] = self.baseline.record(report) or {}
        self.first, self.text = report["changes"].get("read_first"), render_text(report, self.cat, {})
        return (report["changes"].get("new_items") or {}).get(LOGIN, [])

    def no_answer(self, status="unknown") -> None:
        """The check ran out of time, or failed: a result without entries."""
        gap = {"results": {LOGIN: {"status": status, "effective_severity": 1, "kind": "info"}}}
        assert not (self.baseline.record(gap) or {}).get("new_items")

    def saved(self) -> str:
        return self.baseline.file.read_text(encoding="utf-8")


@pytest.fixture
def logins(cat, tmp_path):
    return Logins(cat, tmp_path)


@pytest.mark.parametrize("gaps", [["unknown"], ["error"], ["unknown", "error", "unknown"]])
@pytest.mark.parametrize("before", [[], ["old"]])
def test_an_entry_added_while_it_couldnt_be_read_is_new(logins, gaps, before):
    for name in before:
        logins.add(name)
    logins.scan()
    for status in gaps:
        logins.no_answer(status)
    added = logins.add("fixture")
    assert logins.scan() == [added] and logins.scan() == []
    assert "fixture" not in logins.saved() and "autostart" not in logins.saved()


def test_what_was_there_all_along_is_not_new_when_it_is_read_again(logins):
    logins.add("old")
    logins.crontab(CRON)
    logins.scan()
    logins.crontab(None)
    assert logins.scan() == [] and logins.status == "warn"          # the entries it did read
    logins.crontab(CRON)
    assert logins.scan() == []


def test_an_entry_the_crontab_got_meanwhile_is_new(logins):
    logins.crontab(CRON)
    logins.scan()
    logins.crontab(None)
    logins.scan()
    logins.crontab(CRON + "@reboot /tmp/x\n")
    [new] = logins.scan()
    assert new.startswith("crontab entry")


def test_one_removed_and_back_is_new_though_the_crontab_never_answers(logins):
    """Only what the last whole reading held is carried over: not every entry any scan in between had seen."""
    logins.scan()
    logins.crontab(None)
    added = logins.add("fixture")
    assert logins.scan() == [added] and logins.scan() == []
    logins.entry("fixture").unlink()
    logins.add("other")
    assert len(logins.scan()) == 1
    logins.add("fixture")
    assert logins.scan() == [added]


def test_one_seen_in_part_isnt_new_again_after_a_scan_that_saw_nothing(logins):
    logins.scan()
    logins.crontab(None)
    added = logins.add("fixture")
    assert logins.scan() == [added]
    logins.no_answer()
    assert logins.scan() == []
    logins.crontab("")
    assert logins.scan() == []


def test_one_that_no_scan_could_read_before_may_have_been_there(logins):
    """The first scan couldn't read the crontab, the next one can: its line isn't said to be new, only that it may be."""
    logins.add("old")
    logins.crontab(None)
    assert logins.scan() == []
    added = logins.add("fixture")
    # (it can't tell which of them: only that not all had been read, when this one may have been there)
    assert logins.scan() == [added] and logins.first == [LOGIN]
    logins.crontab(CRON)
    [line] = logins.scan()
    assert line.startswith("crontab entry") and logins.first == [LOGIN]
    assert 'New since the last scan, or not readable until now, in "What starts when you log in":' in logins.text
    logins.crontab(None)
    assert logins.scan() == []
    logins.crontab(CRON + "@reboot /tmp/x\n")
    assert len(logins.scan()) == 1 and logins.first == [] and "not readable until now" not in logins.text


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads it all the same")
def test_nor_is_one_said_to_be_new_by_a_scan_that_read_it_but_not_all(logins):
    logins.crontab(None)
    logins.add("old")
    logins.entry("closed").write_text("x")
    logins.entry("closed").chmod(0)
    logins.scan()
    logins.crontab(CRON)                                    # read now, where the other still isn't
    [line] = logins.scan()
    assert line.startswith("crontab entry") and logins.first == [LOGIN]


def test_a_scan_that_read_it_whole_and_found_none_clears_it(logins):
    added = logins.add("fixture")
    logins.scan()
    logins.no_answer()
    logins.entry("fixture").unlink()
    assert logins.scan() == [] and logins.status == "pass"
    kept = json.loads(logins.saved())["results"][LOGIN]
    assert kept["items"] == [] and "whole" not in kept
    logins.add("fixture")
    assert logins.scan() == [added]


def test_nothing_is_new_before_it_was_read_once(logins):
    logins.no_answer()
    logins.add("fixture")
    assert logins.scan() == []
    assert logins.add("second") and len(logins.scan()) == 1


# ------------------------------------------------------------------ what uninstalling warns of

SETTING = dict(kind="gsettings", schema="org.gnome.desktop.privacy", key="remember-recent-files", before="true",
               after="false", text="change")
ROOT = dict(kind="root", change_id="0" * 32, text="change")
DELETED = dict(kind="delete", text="deleted")


def an_entry(state: str, *records: dict) -> dict:
    return dict(id="fixture", state=state, applied=1, check_id="desk.recent_files", title="Change", records=list(records))


def said(tmp_path, text: str | None, *args) -> str:
    home, env, _ = _home(tmp_path)
    log = home / ".local/state/daprivacyscanner/undo.json"
    log.unlink()
    if text is not None:
        log.write_text(text)
    r = _run(env, "--dry-run", *args)
    assert r.returncode == 0 and "this was a dry run" in r.stdout and not r.stderr
    return r.stdout.split("Scheduled scans")[0]


@pytest.mark.parametrize("state", ["applied", "failed", "partly reverted", "applying"])
@pytest.mark.parametrize("records", [
    [SETTING], [ROOT], [DELETED], [DELETED, SETTING], [{**SETTING, "reverted": True}], [{**SETTING, "reverted": True}, ROOT],
    [{**SETTING, "backup_dropped": True}], [{**ROOT, "change_id": None}], []], ids=lambda r: "+".join(
        f"{x['kind']}{'-put back' if x.get('reverted') else ''}{'-dropped' if x.get('backup_dropped') else ''}"
        f"{'-never made' if x.get('change_id', '') is None else ''}" for x in r) or "none")
def test_what_history_can_still_undo_is_warned_of(tmp_path, state, records):
    entry = an_entry(state, *records)
    out = said(tmp_path, json.dumps({"entries": [entry]}))
    # one under way when the app stopped can be reverted once it is known to have stopped: its step isn't known
    can = UndoLog.summary({**entry, "state": "failed"})["can_revert"] or state == "applying"
    can = can or not records and state != "failed"                      # not one the app writes: never "nothing"
    assert ("still in place" in out and "only be undone by hand" in out) == bool(can)
    if can:
        assert ("1 change(s) you applied" in out) == (state == "applied") and ("only in part" in out) == (state != "applied")


@pytest.mark.parametrize("text", ["", "{", "[]", "{}", '{"entries": 3}', '{"entries": ["x"]}',
                                  '{"entries": [{"state": "failed", "records": ["x"]}]}',
                                  '{"entries": [{"state": "failed", "records": [{"text": "no kind"}]}]}'])
def test_history_that_cant_be_read_is_said(tmp_path, text):
    out = said(tmp_path, text)
    assert "couldn't be read: this can't say which changes are still in place" in out and "undo.json" in out


def test_history_nobody_may_read_or_kept_aside_is_said(tmp_path):
    home, env, _ = _home(tmp_path)
    state = home / ".local/state/daprivacyscanner"
    assert "couldn't be read" not in _run(env, "--dry-run").stdout
    (state / "undo.json.unreadable-1").write_text("{")
    assert "undo.json.unreadable-1" in _run(env, "--dry-run").stdout
    assert "couldn't be read" not in _run(env, "--dry-run", "--keep-data").stdout                 # it stays: nothing is lost
    (state / "undo.json.unreadable-1").unlink()
    (state / "undo.json").chmod(0)
    if os.geteuid():
        assert "couldn't be read" in _run(env, "--dry-run").stdout
    r = _run(env, stdin="n\n")
    assert r.returncode == 1 and "Nothing was removed." in r.stdout and (state / "undo.json").exists()


@pytest.mark.parametrize("text", [None, json.dumps({"entries": []})])
def test_no_history_and_nothing_left_say_nothing(tmp_path, text):
    assert said(tmp_path, text) == ""


def test_the_kinds_with_nothing_to_put_back_are_the_apps():
    [gone] = re.findall(r"^GONE = \((.*?)\)", SCRIPT.read_text(), re.M)
    assert set(re.findall(r'"([\w-]+)"', gone)) == set(fix.IRREVERSIBLE_KINDS) and fix.ROOT_KINDS == {"root"}


# ------------------------------------------------------------------ the helper's record, which every account's changes are in

def recorded(folder: Path, uid) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    f = folder / f"{uuid.uuid4().hex}.json"
    f.write_text(json.dumps({"id": f.stem, "state": "applied", "uid": uid}))
    return f


def root_part(*args) -> subprocess.CompletedProcess:
    """What the script runs as administrator, here on folders of the test's own."""
    [code] = re.findall(r"^own_records='\n(.*?)^'$", SCRIPT.read_text(), re.M | re.S)
    return subprocess.run(["/usr/bin/python3", "-I", "-c", code, *map(str, args)], capture_output=True, text=True)


def test_only_this_accounts_records_go(tmp_path):
    changes, done = tmp_path / "lib/changes", tmp_path / "run/done"
    mine = [recorded(changes, 1000), recorded(changes, 1000), recorded(done, 1000)]
    theirs = [recorded(changes, 1001), recorded(done, 1001)]
    nobodys = [recorded(changes, None), recorded(changes, True), recorded(changes, "1000"), changes / f"{'a' * 32}.json", changes / "x.tmp"]
    nobodys[3].write_text("{")
    nobodys[4].write_text(json.dumps({"uid": 1000}))
    link = changes / f"{'b' * 32}.json"
    link.symlink_to(mine[0])
    r = root_part(1000, changes, done)
    assert r.returncode == 0, r.stderr
    assert not any(f.exists() for f in mine) and all(f.exists() for f in theirs + nobodys) and link.is_symlink()
    assert "removed 3 of this account" in r.stdout and "1 change(s) made from other accounts stay" in r.stdout
    assert "6 file(s)" in r.stdout and "do not say which account" in r.stdout


def test_the_folders_go_once_nothing_is_left_in_them(tmp_path):
    changes, done = tmp_path / "lib/app/changes", tmp_path / "run/app/done"
    recorded(changes, 1000), recorded(done, 1000)
    r = root_part(1000, changes, done)
    assert r.returncode == 0 and "stay" not in r.stdout and not (tmp_path / "lib/app").exists() and not (tmp_path / "run/app").exists()
    assert (tmp_path / "lib").is_dir() and (tmp_path / "run").is_dir()
    assert root_part(1000, changes, done).returncode == 0                                                    # nothing there
    os.symlink(tmp_path, tmp_path / "link")
    assert root_part(1000, tmp_path / "link").returncode != 0                                                # never through a link


@pytest.mark.skipif(not bwrap_runs(), reason="bubblewrap can't run here")
def test_the_whole_script_on_a_computer_of_its_own(tmp_path):
    """The helper, its action and its record as they are installed, on in-memory folders in a namespace, with a sudo that
    only runs the command: what goes is the helper and this account's records, and nothing in a dry run or with
    --keep-data."""
    home, env, _ = _home(tmp_path)
    (tmp_path / "bin/sudo").write_text('#!/bin/sh\nexec "$@"\n')
    (tmp_path / "bin/sudo").chmod(0o755)
    helper_dir, policy = os.path.dirname(helper.INSTALLED), helper.POLICY_PATH
    me, other = json.dumps({"uid": os.getuid()}), json.dumps({"uid": os.getuid() + 1})

    def run(*args, stdin="") -> tuple[str, list[str]]:
        inside = f"""
mkdir -p {helper_dir} {os.path.dirname(policy)} {helper.CHANGES_DIR} {helper.DONE_DIR}
touch {helper.INSTALLED} {policy}
echo '{me}' | tee {helper.CHANGES_DIR}/{'1' * 32}.json > {helper.DONE_DIR}/{'2' * 32}.json
echo '{other}' > {helper.CHANGES_DIR}/{'3' * 32}.json
bash {SCRIPT} {' '.join(args)}
echo LEFT
find {helper_dir} {policy} {helper.STATE_DIR} {helper.RUN_DIR} -type f 2>/dev/null | sort
"""
        over = [a for d in ("/var/lib", "/usr/libexec", "/usr/share/polkit-1", "/run") for a in ("--tmpfs", d)]
        r = subprocess.run(["bwrap", "--ro-bind", "/", "/", *over, "--bind", str(tmp_path), str(tmp_path), "--dev", "/dev",
                            "--", "bash", "-c", inside], env=env, input=stdin, capture_output=True, text=True)
        assert "LEFT\n" in r.stdout, r.stderr
        out, _, files = r.stdout.partition("LEFT\n")
        return out, files.split()

    mine = [f"{helper.CHANGES_DIR}/{'1' * 32}.json", f"{helper.DONE_DIR}/{'2' * 32}.json"]
    theirs = f"{helper.CHANGES_DIR}/{'3' * 32}.json"
    out, files = run("--dry-run")
    assert sorted(files) == sorted([helper.INSTALLED, policy, theirs, *mine]) and helper.STATE_DIR in out
    assert "those of other accounts stay" in out
    out, files = run("--yes", "--keep-data")
    assert sorted(files) == sorted([theirs, *mine])
    out, files = run("--yes")
    assert files == [theirs] and "removed 2 of this account" in out and "1 change(s) made from other accounts stay" in out
