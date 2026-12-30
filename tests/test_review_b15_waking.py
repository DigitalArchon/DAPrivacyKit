"""The review of 9a60707, on the daily clean-up: turned on for one rule, it goes by every rule there is; what was put in a folder since the plan was shown, or since a rule was
taken back, isn't deleted by it; and screenshots filed by date are found."""

from __future__ import annotations

import functools
import json
import os
import threading
import time

import pytest
from conftest import make_host, make_scan, skip_if_root
from daprivacyscanner import remote
from daprivacyscanner.checks import _util, desktop, guides, load_all
from daprivacyscanner.checks.guides import TMPFILES_TIMER, rule_put_back
from daprivacyscanner.fix import OPEN_AGAIN, FixPlan, WriteFile, apply_plan, outdated, revert_entry
from daprivacyscanner.model import Status
from fakes import FakeUserSystemctl
from test_review_b15_shown import RULE, go, log_for, looked, shots

OFF = ({TMPFILES_TIMER: "disabled"}, {TMPFILES_TIMER: "inactive"})
NEXT_LOGIN = ({TMPFILES_TIMER: "enabled"}, {TMPFILES_TIMER: "inactive"})
THUMBNAILS = RULE.replace("screenshots", "thumbnails")
KEEP, DROP = "Keep screenshots for 30 days", "Delete thumbnails not used for 30 days"
RECORDINGS = "e ~/Music/Recordings - - - cmM:30d\n"


def computer(tmp_path, tree=(), timer=OFF, saves="Music/Recordings", rule=RECORDINGS):
    h = shots(tmp_path, {"Pictures/Screenshots/a.png": "x", "Music/Recordings/take.webm": "x", ".cache/thumbnails/normal/a.png": "x", **dict(tree)}, saves, rule)
    h.runner.handlers["systemctl"] = FakeUserSystemctl(*timer)
    return h


def option(cat, h, label):
    key = "desk.thumbnails" if label == DROP else "desk.screenshots"
    scan = make_scan(h, desktop=("kde",), plasma_major=6)
    check = load_all()[key](cat[key])
    return next(o.plan for st in check.plan_guide(scan, check.detect(scan)).steps for o in st.options if o.label == label)


@pytest.mark.parametrize("label", [KEEP, DROP])
@pytest.mark.parametrize("timer", [OFF, NEXT_LOGIN])
def test_what_else_the_clean_up_begins_with_is_said_or_stops_it(tmp_path, cat, label, timer):
    h = computer(tmp_path, timer=timer)
    plan = option(cat, h, label)
    assert not plan.blockers and [s.count("daily clean-up on for good") for s in plan.side_effects if "~/Music/Recordings (after 30 days)" in s] == [1], plan.side_effects
    # a file that is no recording is put there after the plan was shown: nothing is done
    (h.home / "Music/Recordings/original.wav").write_text("x")
    res = go(h, plan)
    assert not res.ok and "original.wav" in res.error, res
    assert h.runner.handlers["systemctl"].units == timer[0] and not (h.home / THUMBNAILS).exists() and "Pictures" not in (h.home / RULE).read_text()
    again = option(cat, h, label)
    assert any("“Stop deleting what is in ~/Music/Recordings”" in b for b in again.blockers), again.blockers


def test_one_that_runs_already_isnt_turned_on(tmp_path, cat):
    """What it does is said by the check, and the rule for thumbnails is none of it."""
    h = computer(tmp_path, {"Music/Recordings/original.wav": "x"}, ({TMPFILES_TIMER: "enabled"}, None))
    plan = option(cat, h, DROP)
    assert not plan.blockers and not any("clean-up on" in s for s in plan.side_effects) and go(h, plan).ok


def test_the_rule_for_thumbnails_comes_into_force_with_the_other(tmp_path, cat):
    h = computer(tmp_path, saves="", rule="")
    assert go(h, option(cat, h, DROP)).ok
    h.runner.handlers["systemctl"] = FakeUserSystemctl(*OFF)
    plan = option(cat, h, KEEP)
    assert not plan.blockers and any("deletes thumbnails not used for 30 days too" in s for s in plan.side_effects), (plan.blockers, plan.side_effects)
    # a line in it that isn't the app's own can name anything
    with (h.home / THUMBNAILS).open("a") as f:
        f.write(f"e {h.home}/Music - - - 1d\n")
    assert any("which has a line that the app didn't write" in b and "/Music" in b for b in option(cat, h, KEEP).blockers)


def test_a_line_nobody_can_judge_stops_it(tmp_path, cat):
    h = computer(tmp_path, rule="e ~/Music/* - - - cmM:30d\n", saves="")
    [b] = option(cat, h, DROP).blockers
    assert "names a folder in a way that reaches others beside it" in b and "in the guide about screenshots, or change ~/.config/user-tmpfiles.d/60-" in b, b
    (h.home / RULE).write_text(f"x {h.home}/Music/keep-*\n")
    [b] = option(cat, h, DROP).blockers
    assert "which has a line that the app can't judge" in b, b


def test_rules_of_others_are_named(tmp_path, cat):
    h = computer(tmp_path, {".config/user-tmpfiles.d/mine.conf": "e %h/Downloads - - - 7d\n", ".local/share/user-tmpfiles.d/app.conf": "e %h/x - - - 7d\n"}, saves="", rule="")
    for label in (KEEP, DROP):
        said = " ".join(option(cat, h, label).side_effects)
        assert "~/.config/user-tmpfiles.d/mine.conf" in said and "~/.local/share/user-tmpfiles.d/app.conf" in said, said
    h.runner.handlers["systemctl"] = FakeUserSystemctl({TMPFILES_TIMER: "enabled"})
    assert "mine.conf" not in " ".join(option(cat, h, KEEP).side_effects)


def test_a_file_put_there_between_two_steps(tmp_path):
    """Asked again right before each step, as before the first."""
    h = make_host(tmp_path)
    said = []

    def write(name):
        return WriteFile(h.home / name, lambda old: b"x\n".decode(), "x", f"~/{name}")
    first, second = write("one").provided(lambda host: ""), write("two").provided(lambda host: said.pop(0) if said else "")
    said += ["", "Something was put there."]
    res = apply_plan(FixPlan("x", "t", [first, second]), h, log_for(h))
    assert not res.ok and "Something was put there." in res.error and OPEN_AGAIN in res.error, res
    assert not (h.home / "one").exists() and not (h.home / "two").exists()              # the first was put back


def test_a_rule_of_others_is_found_wherever_systemd_reads_one(tmp_path, cat):
    """The folders `systemd-tmpfiles --user --cat-config` reads (systemd 255), each name once."""
    h = computer(tmp_path, saves="", rule="")
    h.environ |= {"XDG_RUNTIME_DIR": "/run/user/1000", "XDG_DATA_DIRS": f"{h.home}/.local/share/flatpak/exports/share:/usr/share"}
    for i, d in enumerate(("etc/xdg", "run/user/1000", "usr/share", "usr/local/share", "home")):
        d = h.home / ".local/share/flatpak/exports/share" if d == "home" else h.root / d
        (d / "user-tmpfiles.d").mkdir(parents=True)
        (d / "user-tmpfiles.d" / f"r{i}.conf").write_text("e %h/Downloads - - - 7d\n")
        (d / "user-tmpfiles.d" / "same.conf").write_text("" if i == 0 else "e %h/Downloads - - - 7d\n")         # (turned off by the first)
    [said] = [s for s in option(cat, h, DROP).side_effects if "clean-up" in s]
    assert said.endswith("other programs apply as well: /etc/xdg/user-tmpfiles.d/r0.conf, /run/user/1000/user-tmpfiles.d/r1.conf, "
                         "~/.local/share/flatpak/exports/share/user-tmpfiles.d/r4.conf, /usr/share/user-tmpfiles.d/r2.conf."), said


def test_what_stops_a_plan_is_looked_for_once_and_its_names_arent_kept(tmp_path, cat, monkeypatch):
    h = computer(tmp_path)
    plan = option(cat, h, DROP)
    assert len(plan.actions) == 2
    looks, real, write = [], desktop.not_captures, WriteFile.apply
    monkeypatch.setattr(desktop, "not_captures", lambda d: (looks.append(d), real(d))[1])
    assert not outdated(plan, h) and len(looks) == 1

    def apply(self, ctx):               # a file is put there between the two steps
        (h.home / "Music/Recordings/Therapy with Dr Marker.wav").write_text("x")
        return write(self, ctx)
    monkeypatch.setattr(WriteFile, "apply", apply)
    res = go(h, plan)
    assert not res.ok and "Dr Marker" in res.error
    e = log_for(h).get(res.entry_id)
    assert e["state"] == "failed" and "What it was planned on had changed by then" in e["error"] and "Marker" not in json.dumps(e), e


@pytest.fixture
def gone(monkeypatch):
    """Folders that, from when they are added on, are on a network share that has gone: any look at one waits, and the app's own question isn't answered."""
    end, away = threading.Event(), []

    def at(p):
        return isinstance(p, (str, os.PathLike)) and any(os.fspath(p).startswith(a) for a in away)

    def waits(real):
        def look(path=".", *a, **k):
            if at(path):
                end.wait(30)
                raise OSError(5, "gone")
            return real(path, *a, **k)
        return look
    for n in ("lstat", "stat", "scandir", "readlink"):
        monkeypatch.setattr(os, n, waits(getattr(os, n)))
    is_remote = remote.is_remote
    monkeypatch.setattr(remote, "is_remote", lambda p, m=None: at(p) or is_remote(p, m))
    monkeypatch.setattr(remote, "answers", lambda p, t=0: not at(p))
    monkeypatch.setattr(remote, "SHARE_WAIT", 0.3)
    yield away
    end.set()


@pytest.mark.parametrize("what", ["guide", "apply", "undo"])
def test_a_rule_for_a_folder_on_a_share_that_is_gone_holds_nothing_up(tmp_path, cat, gone, monkeypatch, what):
    h = computer(tmp_path, {"NAS/media/Recordings/take.webm": "x"}, saves="", rule="e ~/NAS/media/Recordings - - - cmM:30d\n",
                 timer=({TMPFILES_TIMER: "enabled"}, None) if what == "undo" else OFF)
    if what == "undo":
        res = go(h, option(cat, h, KEEP))
        (h.home / RULE).write_text((h.home / RULE).read_text().replace("NAS/media/Recordings - - - cmM:30d", "NAS/media/Recordings - - - cmM:90d"))
    else:
        plan = option(cat, h, DROP)
    gone.append(str(h.home / "NAS/media"))
    asked, emptied = [], guides._emptied
    monkeypatch.setattr(guides, "_emptied", lambda *a: (asked.append(a), emptied(*a))[1])
    begun = time.monotonic()
    if what == "guide":
        said = " ".join(option(cat, h, DROP).blockers)
    elif what == "apply":
        res = go(h, plan)
        said = res.error
        assert not res.ok
    else:
        [r] = revert_entry(log_for(h).get(res.entry_id), h, log_for(h))
        said = r.message
        assert not r.ok and r.conflict
    assert "~/NAS/media/Recordings didn't answer within 0.3 seconds (a network share that has gone away?)" in said, said
    assert time.monotonic() - begun < 10 and len(asked) == 1            # (what to say beforehand and what stops it: waited for once)


def test_nor_does_one_beside_the_folder_that_is_looked_through(tmp_path, cat, gone):
    """Whose a file is that was put into a folder of screenshots since is told by following every folder of the rule."""
    h = computer(tmp_path, {"NAS/media/Recordings/take.webm": "x"}, saves="", rule="e ~/NAS/media/Recordings - - - cmM:30d\n")
    plan = option(cat, h, KEEP)
    assert not plan.blockers
    gone.append(str(h.home / "NAS/media"))
    (h.home / "Pictures/Screenshots/notes.txt").write_text("x")
    begun = time.monotonic()
    res = go(h, plan)
    assert not res.ok and time.monotonic() - begun < 10, res
    assert "~/Pictures/Screenshots also holds files that aren't screenshots or recordings, and which of them the rule would delete couldn't be told" in res.error, res
    assert (h.home / RULE).read_text() == f"e {h.home}/NAS/media/Recordings - - - cmM:30d\n"


# ------------------------------------------------------------------ a rule put back

@pytest.mark.parametrize("timer, asks", [(({TMPFILES_TIMER: "enabled"}, None), True), (NEXT_LOGIN, True), (OFF, False)])
def test_undo_asks_before_it_empties_a_folder_that_holds_something_else_by_now(tmp_path, cat, timer, asks):
    h = computer(tmp_path, timer=({TMPFILES_TIMER: "enabled"}, None))
    before = (h.home / RULE).read_text()
    plan = option(cat, h, "Stop deleting what is in ~/Music/Recordings")
    res = go(h, plan)
    assert res.ok and "Recordings" not in (h.home / RULE).read_text().replace("# ", "")
    (h.home / "Music/Recordings/original.wav").write_text("x")
    h.runner.handlers["systemctl"] = FakeUserSystemctl(*timer)
    log = log_for(h)
    [r] = revert_entry(log.get(res.entry_id), h, log)
    assert r.ok is not asks and (not asks or r.conflict and "original.wav" in r.message and "deleted by age" in r.force_does), r
    if asks:
        assert (h.home / RULE).read_text() != before
        [r] = revert_entry(log.get(res.entry_id), h, log, force=True)
    assert r.ok and (h.home / RULE).read_text() == before


@pytest.mark.parametrize("was, then, asks", [(30, 90, True), (90, 30, False)])
def test_undo_to_an_earlier_day_asks(tmp_path, cat, was, then, asks):
    """What goes after 90 days now, and went after 30 before: at the next clean-up instead of in two months."""
    h = shots(tmp_path, {"Pictures/Screenshots/a.png": "x"}, "", f"e ~/Pictures/Screenshots - - - cmM:{was}d\n")
    res = go(h, option(cat, h, f"Keep screenshots for {then} days"))
    assert res.ok, res
    (h.home / "Pictures/Screenshots/letter.odt").write_text("x")
    [r] = revert_entry(log_for(h).get(res.entry_id), h, log_for(h))
    assert r.ok is not asks and ("letter.odt" in r.message) is asks, r


def test_undo_asks_for_a_line_that_was_made_a_remark(tmp_path):
    h = shots(tmp_path, {"Music/Recordings/x.wav": "x"})
    line = f"e {h.home}/Music/* - - - cmM:30d"
    assert "can't judge" in rule_put_back(h, h.home / RULE, line + "\n", f"# {line}\n")
    assert not rule_put_back(h, h.home / RULE, line + "\n", f"# mine\n{line}\n")
    odd = f"q {h.home}/Music"
    assert "can't judge" in rule_put_back(h, h.home / RULE, odd + "\n", f"# {odd}\n") and not rule_put_back(h, h.home / RULE, odd + "\n", odd + "\n")


def test_undo_of_a_rule_for_a_folder_of_screenshots_alone_just_puts_it_back(tmp_path, cat):
    h = computer(tmp_path, timer=({TMPFILES_TIMER: "enabled"}, None))
    before = (h.home / RULE).read_text()
    res = go(h, option(cat, h, "Stop deleting what is in ~/Music/Recordings"))
    [r] = revert_entry(log_for(h).get(res.entry_id), h, log_for(h))
    assert r.ok and (h.home / RULE).read_text() == before


def test_undo_asks_for_a_folder_inside_that_loses_the_line_that_kept_it(tmp_path, cat):
    """~/Pictures/Screenshots is emptied all along; the change undone had a folder in it left alone."""
    h = computer(tmp_path, {"Pictures/Screenshots/WorkRecordings/a.png": "x"}, ({TMPFILES_TIMER: "enabled"}, None), saves="Pictures/Screenshots/WorkRecordings", rule="e ~/Pictures/Screenshots - - - cmM:30d\n")
    before = (h.home / RULE).read_text()
    res = go(h, option(cat, h, "Stop deleting what is in ~/Pictures/Screenshots/WorkRecordings"))
    assert res.ok and "x " in (h.home / RULE).read_text()
    log = log_for(h)
    (h.home / "Pictures/Screenshots/notes.txt").write_text("x")          # (goes by the rule as it is too: nothing to ask about)
    (h.home / "Pictures/Screenshots/WorkRecordings/contract.odt").write_text("x")
    [r] = revert_entry(log.get(res.entry_id), h, log)
    assert not r.ok and r.conflict and "1 file that isn't" in r.message and "WorkRecordings/contract.odt" in r.message and "notes" not in r.message, r
    (h.home / "Pictures/Screenshots/WorkRecordings/contract.odt").unlink()
    [r] = revert_entry(log.get(res.entry_id), h, log)
    assert r.ok and (h.home / RULE).read_text() == before, r


@pytest.mark.parametrize("since", ["edited", "deleted"])
def test_revert_anyway_says_what_the_rule_then_deletes(tmp_path, cat, since):
    h = computer(tmp_path, timer=({TMPFILES_TIMER: "enabled"}, None))
    res = go(h, option(cat, h, "Stop deleting what is in ~/Music/Recordings"))
    rule, log = h.home / RULE, log_for(h)
    rule.unlink() if since == "deleted" else rule.write_text(f"e {h.home}/Pictures/Screenshots - - - cmM:7d\n")
    (h.home / "Music/Recordings/original.wav").write_text("x")
    [r] = revert_entry(log.get(res.entry_id), h, log)
    assert not r.ok and r.conflict and since in r.message and "original.wav" in r.message and "is then deleted by age" in r.force_does, r


def test_undo_asks_where_a_line_of_the_rule_cant_be_judged(tmp_path):
    h = computer(tmp_path, timer=NEXT_LOGIN)
    now = f"e {h.home}/a - - - cmM:30d\n"
    for line in (f"e {h.home}/b/* - - - cmM:30d", f"x {h.home}/b/keep-*"):
        assert line.split()[1] in rule_put_back(h, h.home / RULE, now + line + "\n", now)
        assert not rule_put_back(h, h.home / RULE, now + line + "\n", line + "\n" + now)


# ------------------------------------------------------------------ what the check says

def test_a_rule_that_waits_for_the_next_login_is_warned_of(tmp_path, cat):
    h = computer(tmp_path, {"Music/Recordings/original.wav": "x"}, NEXT_LOGIN)
    o = looked(cat, h)[0]
    assert o.status is Status.WARN and "is again from your next login on" in o.summary and "1 file that isn't" in o.summary
    assert [e.value for e in o.evidence if e.label == "In a folder it names"] == ["~/Music/Recordings/original.wav"]
    # one that runs without being enabled deletes them now
    h.runner.handlers["systemctl"] = FakeUserSystemctl({TMPFILES_TIMER: "disabled"}, {TMPFILES_TIMER: "active"})
    o = looked(cat, h)[0]
    assert o.status is Status.WARN and "is applied until you log out, and also deletes 1 file that isn't" in o.summary, o
    assert [e.value for e in o.evidence if e.label.startswith("This app's rule")] == ["is applied only until you log out"]
    # not where it stays off
    h.runner.handlers["systemctl"] = FakeUserSystemctl(*OFF)
    assert "next login" not in looked(cat, h)[0].summary


@pytest.mark.parametrize("depth", [1, 3, 9])
def test_screenshots_filed_by_date_are_found(tmp_path, cat, depth):
    h = shots(tmp_path, {"Pictures/Screenshots/" + "2026/" * depth + f"{i}.png": "x" for i in range(3)})
    o = looked(cat, h)[0]
    assert o.status is Status.WARN and o.summary.startswith("3 screenshots"), o


def test_a_folder_of_any_name_that_holds_other_things_isnt_counted_far_down(tmp_path, cat):
    """Spectacle can save in ~/Documents, among projects with pictures of their own."""
    h = shots(tmp_path, {"Documents/a.png": "x", "Documents/2026/b.png": "x", "Documents/2026/12/30/c.png": "x", "Documents/site/src/assets/icons/d.png": "x"})
    (h.home / ".config").mkdir(exist_ok=True)
    (h.home / ".config/spectaclerc").write_text(f"[ImageSave]\nimageSaveLocation={(h.home / 'Documents').as_uri()}\n")
    assert looked(cat, h)[0].summary.startswith("4 screenshots")                      # nothing else there: filed by date
    (h.home / "Documents/letter.odt").write_text("x")
    o = looked(cat, h)[0]
    assert o.summary.startswith("At least 3 screenshots"), o                            # (the ones filed by date are, however deep)
    assert [e.value for e in o.evidence if e.label == "1 more picture or recording further down in"] == ["~/Documents"], o


@pytest.mark.parametrize("deep, words", [({}, None), ({"site/src/assets/d.png": "x"}, "1 picture or recording is further down"),
                                         ({f"site/src/assets/{i}.png": "x" for i in range(3)}, "3 pictures or recordings are further down")])
def test_pictures_further_down_are_no_pass(tmp_path, cat, deep, words):
    """Whether they are screenshots can't be told: "none are piling up" was said beside fifty of them."""
    h = shots(tmp_path, {f"Shots/{k}": v for k, v in {"notes.txt": "x", **deep}.items()})
    (h.home / ".config").mkdir(exist_ok=True)
    (h.home / ".config/spectaclerc").write_text(f"[ImageSave]\nimageSaveLocation={(h.home / 'Shots').as_uri()}\n")
    o = looked(cat, h)[0]
    assert o.status is (Status.UNKNOWN if words else Status.PASS) and (words or "No screenshots") in o.summary, o
    # and beside ones that a rule deletes, that all of them go isn't said
    folder = h.home / "Pictures/Screenshots"
    folder.mkdir(parents=True)
    (folder / "a.png").write_text("x")
    (h.home / RULE).parent.mkdir(parents=True, exist_ok=True)
    (h.home / RULE).write_text(f"e {folder} - - - cmM:30d\n")
    o = looked(cat, h)[0]
    assert o.status is (Status.UNKNOWN if words else Status.PASS) and (words or "each for at most 30 days") in o.summary, o


def test_a_share_mounted_far_down_isnt_gone_into_for_that(tmp_path, cat, monkeypatch):
    seen = []
    tally = _util.tally
    monkeypatch.setattr(desktop, "tally", lambda *a, **k: (seen.append(k), tally(*a, **k))[1])
    h = shots(tmp_path, {"Shots/notes.txt": "x", "Shots/a/b/c/d.png": "x"})
    (h.home / ".config").mkdir(exist_ok=True)
    (h.home / ".config/spectaclerc").write_text(f"[ImageSave]\nimageSaveLocation={(h.home / 'Shots').as_uri()}\n")
    looked(cat, h)
    assert [k["one_fs"] for k in seen if k.get("max_depth") is None and k.get("one_fs")] == [True]


@skip_if_root
def test_a_folder_that_cant_be_looked_into_is_no_pass(tmp_path, cat):
    h = shots(tmp_path, {"Pictures/Screenshots/2026/a.png": "x"})
    shut = h.home / "Pictures/Screenshots/2026"
    os.chmod(shut, 0)
    try:
        o = looked(cat, h)[0]
        assert o.status is Status.UNKNOWN and "couldn't be looked into" in o.summary, o
        (h.home / "Pictures/Screenshots/b.png").write_text("x")
        o = looked(cat, h)[0]
        assert o.status is Status.WARN and o.summary.startswith("At least 1 screenshot"), o
    finally:
        os.chmod(shut, 0o700)


def test_more_than_is_looked_through_is_no_pass(tmp_path, cat, monkeypatch):
    h = shots(tmp_path, {f"Pictures/Screenshots/{i}.txt": "x" for i in range(9)})
    assert looked(cat, h)[0].status is Status.PASS
    monkeypatch.setattr(desktop, "tally", functools.partial(_util.tally, limit=5))
    o = looked(cat, h)[0]
    assert o.status is Status.UNKNOWN and "holds more than the app looks through" in o.summary
