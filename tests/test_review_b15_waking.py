"""The review of 9a60707, on the daily clean-up: turned on for one rule, it goes by every rule there is; what was put in a folder since the plan was shown, or since a rule was
taken back, isn't deleted by it; and screenshots filed by date are found."""

from __future__ import annotations

import functools
import os

import pytest
from conftest import make_host, make_scan, skip_if_root
from daprivacyscanner.checks import _util, desktop, load_all
from daprivacyscanner.checks.guides import TMPFILES_TIMER
from daprivacyscanner.fix import OPEN_AGAIN, FixPlan, WriteFile, apply_plan, revert_entry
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
    assert not plan.blockers and any("this turns it on" in s and "~/Music/Recordings (after 30 days)" in s for s in plan.side_effects), plan.side_effects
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
    assert not plan.blockers and not any("turns it on" in s for s in plan.side_effects) and go(h, plan).ok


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
    assert any("which has a line that the app can't judge" in b for b in option(cat, h, DROP).blockers)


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


def test_undo_of_a_rule_for_a_folder_of_screenshots_alone_just_puts_it_back(tmp_path, cat):
    h = computer(tmp_path, timer=({TMPFILES_TIMER: "enabled"}, None))
    before = (h.home / RULE).read_text()
    res = go(h, option(cat, h, "Stop deleting what is in ~/Music/Recordings"))
    [r] = revert_entry(log_for(h).get(res.entry_id), h, log_for(h))
    assert r.ok and (h.home / RULE).read_text() == before


# ------------------------------------------------------------------ what the check says

def test_a_rule_that_waits_for_the_next_login_is_warned_of(tmp_path, cat):
    h = computer(tmp_path, {"Music/Recordings/original.wav": "x"}, NEXT_LOGIN)
    o = looked(cat, h)[0]
    assert o.status is Status.WARN and "is again from your next login on" in o.summary and "1 file that isn't" in o.summary
    assert [e.value for e in o.evidence if e.label == "In a folder it names"] == ["~/Music/Recordings/original.wav"]
    # not where it stays off
    h.runner.handlers["systemctl"] = FakeUserSystemctl(*OFF)
    assert "next login" not in looked(cat, h)[0].summary


@pytest.mark.parametrize("depth", [1, 3, 9])
def test_screenshots_filed_by_date_are_found(tmp_path, cat, depth):
    h = shots(tmp_path, {"Pictures/Screenshots/" + "2026/" * depth + f"{i}.png": "x" for i in range(3)})
    o = looked(cat, h)[0]
    assert o.status is Status.WARN and o.summary.startswith("3 screenshots"), o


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
