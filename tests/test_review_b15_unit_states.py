"""The review of 9a60707, on the user's own units and the Outbox: a unit that couldn't be put back as it was isn't changed, one that was on until the logout is that again; and
the Outbox is said to work only where what is put in it is cleaned."""

from __future__ import annotations

import os

import pytest
from conftest import make_host, make_scan, skip_if_root
from daprivacyscanner.checks import load_all
from daprivacyscanner.checks.guides import TMPFILES_TIMER
from daprivacyscanner.fix import FixPlan, UserUnitSet, apply_plan, revert_entry
from daprivacyscanner.model import Status
from daprivacyscanner.tools import metadata as M
from fakes import FakeUserSystemctl
from test_metadata_tools import fake_mat2
from test_review_b15_shown import go, log_for, shots
from test_review_b15_verified import UNIT, outbox


def changed(tmp_path, before, enable):
    h = make_host(tmp_path)
    h.runner.handlers["systemctl"] = sc = FakeUserSystemctl({UNIT: before[0]}, {UNIT: before[1]})
    return h, sc, go(h, FixPlan("x", "t", [UserUnitSet(UNIT, enable)]))


@pytest.mark.parametrize("active", ["active", "inactive"])
def test_one_that_was_on_until_the_logout_is_that_again(tmp_path, active):
    h, sc, res = changed(tmp_path, ("enabled-runtime", active), True)
    assert res.ok and (sc.units[UNIT], sc.active[UNIT]) == ("enabled", "active")
    record = log_for(h).get(res.entry_id)["records"][0]
    assert UserUnitSet.undo_hint(record).startswith("systemctl --user disable")
    [r] = revert_entry(log_for(h).get(res.entry_id), h, log_for(h))
    assert r.ok and (sc.units[UNIT], sc.active[UNIT]) == ("enabled-runtime", active), r


def test_and_off_once_there_was_a_logout(tmp_path):
    h, sc, res = changed(tmp_path, ("enabled-runtime", "active"), True)
    sc.until_logout.clear()                                     # what was to last until then is over
    [r] = revert_entry(log_for(h).get(res.entry_id), h, log_for(h))
    assert r.ok and sc.units[UNIT] == "disabled", r


@pytest.mark.parametrize("state", ["static", "linked", "indirect", "generated", "masked", "masked-runtime"])
@pytest.mark.parametrize("enable", [True, False])
def test_one_that_couldnt_be_put_back_isnt_changed(tmp_path, state, enable):
    h, sc, res = changed(tmp_path, (state, "inactive"), enable)
    assert not res.ok and f"{UNIT} is {state}" in res.error and (sc.units[UNIT], sc.active[UNIT]) == (state, "inactive"), res
    assert not any(v in c for c in sc.calls for v in ("enable", "disable", "start", "stop", "--now"))
    way = {"masked": "unmask", "masked-runtime": "unmask --runtime", "linked": "enable --now" if enable else "disable --now"}.get(state, "start" if enable else "stop")
    assert f"`systemctl --user {way} {UNIT}`" in res.error


def test_one_masked_for_every_user_is_unmasked_for_every_user(tmp_path):
    h = make_host(tmp_path)
    h.runner.handlers["systemctl"] = FakeUserSystemctl({UNIT: "masked"}, {UNIT: "inactive"})
    (h.root / "etc/systemd/user").mkdir(parents=True)
    (h.root / "etc/systemd/user" / UNIT).symlink_to("/dev/null")
    assert f"`sudo systemctl --global unmask {UNIT}`" in UserUnitSet(UNIT, True).stuck(h)


def test_one_that_has_been_on_until_the_logout_since_is_off_again(tmp_path):
    h, sc, res = changed(tmp_path, ("disabled", "inactive"), True)
    sc.units[UNIT] = "enabled-runtime"
    sc.until_logout.add(UNIT)
    [r] = revert_entry(log_for(h).get(res.entry_id), h, log_for(h))
    assert not r.ok and r.conflict and "now enabled-runtime, and running" in r.message, r
    [r] = revert_entry(log_for(h).get(res.entry_id), h, log_for(h), force=True)
    assert r.ok and (sc.units[UNIT], sc.active[UNIT]) == ("disabled", "inactive"), r


@pytest.mark.parametrize("state, words", [("enabled-runtime", "enabled-runtime, and not running"), ("disabled", "disabled"), ("enabled", "enabled, and not running")])
def test_how_one_is_is_said_in_full(state, words):
    assert UserUnitSet._words((state, "inactive")) == words


def test_an_entry_of_an_earlier_version_had_it_run(tmp_path):
    """What `--now` made go together is all it recorded: enabled, until the logout or for good, and running."""
    assert UserUnitSet._was({"before": "enabled-runtime", "after": "enabled"}, "before") == ("enabled-runtime", "active")


def test_undoing_the_clean_ups_timer_by_force_says_what_it_goes_by(tmp_path):
    h = make_host(tmp_path)
    h.runner.handlers["systemctl"] = sc = FakeUserSystemctl({TMPFILES_TIMER: "enabled"}, {TMPFILES_TIMER: "inactive"})
    res = go(h, FixPlan("x", "t", [UserUnitSet(TMPFILES_TIMER, True)]))
    sc.units[TMPFILES_TIMER], sc.active[TMPFILES_TIMER] = "disabled", "inactive"
    [r] = revert_entry(log_for(h).get(res.entry_id), h, log_for(h))
    assert r.conflict and "goes by every rule there is" in r.force_does, r


def test_nor_what_comes_before_it_in_the_plan(tmp_path, cat, monkeypatch):
    h, sc = outbox(tmp_path, cat, monkeypatch, "masked", "inactive")
    (h.home / "Outbox").rmdir()
    plan = plan_of(cat, h)
    assert any(f"`systemctl --user unmask {UNIT}`" in b for b in plan.blockers)           # said before it is tried
    plan.blockers.clear()
    res = apply_plan(plan, h, log_for(h))
    assert not res.ok and "is masked" in res.error and not (h.home / "Outbox").exists(), res


@pytest.mark.parametrize("key, label", [("desk.screenshots", "Keep screenshots for 30 days"), ("desk.thumbnails", "Delete thumbnails not used for 30 days")])
def test_a_clean_up_that_is_masked_is_said_beforehand(tmp_path, cat, key, label):
    h = shots(tmp_path, {"Pictures/Screenshots/a.png": "x", ".cache/thumbnails/normal/a.png": "x"})
    h.runner.handlers["systemctl"] = FakeUserSystemctl({TMPFILES_TIMER: "masked"}, {TMPFILES_TIMER: "inactive"})
    scan = make_scan(h, desktop=("kde",), plasma_major=6)
    c = load_all()[key](cat[key])
    plan = next(o.plan for s in c.plan_guide(scan, c.detect(scan)).steps for o in s.options if o.label == label)
    assert any(f"`systemctl --user unmask {TMPFILES_TIMER}`" in b for b in plan.blockers), plan.blockers
    if key == "desk.screenshots":                   # with whatever else stands in the way
        (h.home / "Pictures/Screenshots/notes.txt").write_text("x")
        plan = next(o.plan for s in c.plan_guide(scan, c.detect(scan)).steps for o in s.options if o.label == label)
        assert len(plan.blockers) == 2 and "notes.txt" in plan.blockers[1], plan.blockers


# ------------------------------------------------------------------ the Outbox

def check(cat):
    return load_all()["app.metadata_outbox"](cat["app.metadata_outbox"])


def guide(cat, h):
    scan = make_scan(h)
    return check(cat).plan_guide(scan, check(cat).detect(scan))


def plan_of(cat, h):
    return next(p for p in guide(cat, h).plans if p.title == "Set it up")


def turn(box, into: str) -> None:
    box.rmdir()
    if into == "link":
        (box.parent / "Elsewhere").mkdir()
        box.symlink_to("Elsewhere", target_is_directory=True)
    elif into == "dangling":
        box.symlink_to("Nowhere")
    elif into == "file":
        box.write_text("x")
    elif into == "shut":
        box.mkdir(mode=0o500)


@pytest.mark.parametrize("into, state, words, command", [
    ("missing", "missing", "~/Outbox isn't there", None), ("link", "link", "~/Outbox is a link", "unlink ~/Outbox"), ("dangling", "link", "~/Outbox is a link", "unlink ~/Outbox"),
    ("file", "file", "~/Outbox is a file", "mv -i ~/Outbox ~/Outbox-old"), pytest.param("shut", "shut", "can't be opened", "chmod u+rwx ~/Outbox", marks=skip_if_root)])
def test_the_outbox_is_set_up_only_where_it_cleans(tmp_path, cat, monkeypatch, into, state, words, command):
    h, _ = outbox(tmp_path, cat, monkeypatch, "enabled", "active")
    box = h.home / "Outbox"
    assert M.outbox_not_ready(box) == "" and check(cat).detect(make_scan(h)).status is Status.PASS
    turn(box, into)
    assert M.outbox_not_ready(box) == state
    r = check(cat).detect(make_scan(h))
    assert r.status is Status.WARN and words in r.summary and "nothing is cleaned" in r.summary, r
    g, plan = guide(cat, h), plan_of(cat, h)
    if command is None:                                         # the app makes the folder
        assert not plan.blockers and apply_plan(plan, h, log_for(h)).ok
        assert M.outbox_not_ready(box) == "" and check(cat).detect(make_scan(h)).status is Status.PASS
        return
    assert any(words in b for b in plan.blockers) and not apply_plan(plan, h, log_for(h)).ok
    assert [c for s in g.steps for c in s.commands] == [command] and not any(s.done for s in g.steps if s.title == "Set up ~/Outbox")
    if state == "link":
        assert box.is_symlink() and (into == "dangling" or (h.home / "Elsewhere").is_dir())


@pytest.mark.parametrize("name", ["Cleaned", "Originals"])
@pytest.mark.parametrize("into, words, command", [("dangling", "isn't a folder", "mv -i ~/Outbox/{0} ~/Outbox-{0}-old"),
                                                  pytest.param("shut", "Nothing can be put in", "chmod u+rwx ~/Outbox/{0}", marks=skip_if_root)])
def test_an_outbox_that_cant_put_anything_away(tmp_path, cat, monkeypatch, name, into, words, command):
    """The worker needs both folders for each file; what it can't clean it says."""
    h, _ = outbox(tmp_path, cat, monkeypatch, "enabled", "active")
    h.runner.handlers["mat2"] = fake_mat2()
    box = h.home / "Outbox"
    assert check(cat).detect(make_scan(h)).status is Status.PASS                         # (it makes them itself)
    (box / name).mkdir(exist_ok=True)
    assert check(cat).detect(make_scan(h)).status is Status.PASS
    turn(box / name, into)
    assert M.outbox_not_ready(box) == "inside"
    r = check(cat).detect(make_scan(h))
    assert r.status is Status.WARN and "Cleaned or Originals can't be used, so nothing is cleaned" in r.summary, r
    g, plan = guide(cat, h), plan_of(cat, h)
    assert any(words in b and f"~/Outbox/{name}" in b for b in plan.blockers) and [c for s in g.steps for c in s.commands] == [command.format(name)], plan.blockers
    (box / "pic.jpg").write_text("x")
    run = M.run_outbox(h, settle=0)
    assert not run.cleaned and [n for n, _ in run.not_cleaned] == ["pic.jpg"]


@pytest.mark.parametrize("name", ["Cleaned", "Originals"])
def test_a_file_called_as_one_of_its_folders_is_moved_out_of_the_way(tmp_path, cat, monkeypatch, name):
    h, _ = outbox(tmp_path, cat, monkeypatch, "enabled", "active")
    h.runner.handlers["mat2"] = fake_mat2()
    box = h.home / "Outbox"
    for n in (name, "A.jpg", "pic.jpg"):
        (box / n).write_text("x")
    assert check(cat).detect(make_scan(h)).status is Status.PASS
    run = M.run_outbox(h, settle=0)
    assert sorted(run.cleaned) == ["A.jpg", "pic.jpg"] and [n for n, _ in run.not_cleaned] == [name] and (box / "Not cleaned" / name).read_text() == "x"


@skip_if_root
def test_another_accounts_outbox_is_given_another_name(tmp_path, cat, monkeypatch):
    """Nobody but its owner can change what may be done with it."""
    h, _ = outbox(tmp_path, cat, monkeypatch, "enabled", "active")
    box = h.home / "Outbox"
    os.chmod(box, 0o500)
    monkeypatch.setattr(M.os, "geteuid", lambda: box.stat().st_uid + 1)
    assert M.outbox_not_ready(box) == "theirs"
    r = check(cat).detect(make_scan(h))
    assert r.status is Status.WARN and "belongs to another account" in r.summary, r
    assert [c for s in guide(cat, h).steps for c in s.commands] == ["mv -i ~/Outbox ~/Outbox-old"]


def test_one_that_watches_nothing_is_said_first(tmp_path, cat, monkeypatch):
    """Whether its unit runs matters only where it could clean."""
    h, _ = outbox(tmp_path, cat, monkeypatch, "disabled", "inactive")
    turn(h.home / "Outbox", "link")
    assert "~/Outbox is a link" in check(cat).detect(make_scan(h)).summary


def test_a_link_put_there_after_the_plan_was_shown(tmp_path, cat, monkeypatch):
    h, sc = outbox(tmp_path, cat, monkeypatch, "disabled", "inactive")
    plan = plan_of(cat, h)
    assert plan.actions and not plan.blockers
    turn(h.home / "Outbox", "link")
    res = apply_plan(plan, h, log_for(h))
    assert not res.ok and "is a link to another place" in res.error and sc.units[UNIT] == "disabled", res


@skip_if_root
def test_what_cant_be_read_is_said_by_the_worker(tmp_path, cat, monkeypatch):
    """Not the same as nothing to clean."""
    h, _ = outbox(tmp_path, cat, monkeypatch, "enabled", "active")
    h.runner.handlers["mat2"] = fake_mat2()
    box = h.home / "Outbox"
    (box / "pic.jpg").write_text("x")
    os.chmod(box, 0)
    try:
        assert M.outbox_not_ready(box) == "shut"
        try:
            run = M.run_outbox(h, settle=0)
        except OSError:
            return
        assert not run.cleaned
    finally:
        os.chmod(box, 0o700)
