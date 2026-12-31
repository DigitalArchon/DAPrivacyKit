"""What the review of 43020bf found in what a fix does after it was shown: what is deleted or written over is what the
user saw, or nothing is (an item of the trash replaced since, a rule edited since), a rule for screenshots names one folder
and only a folder of screenshots, and what couldn't be looked at on a drive is said."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time

import pytest
from fastapi.testclient import TestClient

from conftest import make_host, make_scan, skip_if_root
from daprivacyscanner import trees
from daprivacyscanner.checks import load_all
from daprivacyscanner.checks.desktop import chosen_screenshot_dirs, not_captures, screenshot_dirs
from daprivacyscanner.checks.guides import TMPFILES_TIMER, tmpfiles_folders, tmpfiles_path
from daprivacyscanner.fix import DeleteFiles, FixPlan, WriteFile, apply_plan
from daprivacyscanner.model import Status
from daprivacyscanner.server import create_app
from daprivacyscanner.tools import handover
from daprivacyscanner.undo import UndoLog
from fakes import FakeUserSystemctl
from test_handover import H, STICK, host  # noqa: F401


def log_for(h):
    return UndoLog(h.home / ".local/state/daprivacyscanner")


def deletion(tmp_path, tree: dict, **kw):
    """A plan deleting the items at the top of a folder that holds `tree`."""
    h = make_host(tmp_path, home_files={f"box/{k}": v for k, v in tree.items()})
    box = h.home / "box"
    kw.setdefault("whole", True)
    return h, box, FixPlan("x", "t", [DeleteFiles(box, sorted(box.iterdir()), "things", "~/box", **kw)])


def go(h, plan):
    return apply_plan(plan, h, log_for(h), confirmed_irreversible=True)


# ------------------------------------------------------------------ what is deleted is what was listed

def edit(p):
    p.write_text("longer than it was")


def same_size(p):
    p.write_text("NEW")


def replace(p):
    p.rename(p.parent.parent / "elsewhere")
    p.write_text("another")


def copy_over(p):
    """Another file of the same size, dated as the first was."""
    st = p.stat()
    p.rename(p.parent.parent / "elsewhere")
    p.write_text("odd")
    os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))


def become_link(p):
    p.unlink()
    p.symlink_to("/etc/hostname")


def become_folder(p):
    p.unlink()
    (p / "kept").mkdir(parents=True)


@pytest.mark.parametrize("change", [edit, same_size, replace, copy_over, become_link, become_folder])
def test_an_item_changed_since_it_was_listed_stops_the_plan(tmp_path, change):
    h, box, plan = deletion(tmp_path, {"a.txt": "old", "b.txt": "old"})
    assert "Delete 2 items" in plan.dry_run()
    time.sleep(0.01)
    change(box / "a.txt")
    res = go(h, plan)
    assert not res.ok and "1 of the 2 items of things in ~/box has been changed or replaced" in res.error
    assert "Open the fix again" in res.error and res.entry_id is None
    assert os.path.lexists(box / "a.txt") and (box / "b.txt").exists()


def test_the_same_items_go_and_one_gone_already_is_no_reason_to_stop(tmp_path):
    h, box, plan = deletion(tmp_path, {"a.txt": "old", "b.txt": "old", "c/d/e": "x"})
    (box / "a.txt").rename(h.home / "restored.txt")
    os.utime(box / "b.txt", ns=(1, (box / "b.txt").stat().st_mtime_ns))     # looked at since
    assert go(h, plan).ok and os.listdir(box) == [] and (h.home / "restored.txt").exists()


@pytest.mark.parametrize("change", ["new", "new below", "edit", "rename", "link", "swap"])
def test_a_folder_that_isnt_as_it_was_listed_stops_the_plan(tmp_path, change):
    h, box, plan = deletion(tmp_path, {"album/one.jpg": "1", "album/sub/two.jpg": "2"})
    album = box / "album"
    time.sleep(0.01)
    if change == "new":
        (album / "three.jpg").write_text("3")
    elif change == "new below":
        (album / "sub/three.jpg").write_text("3")
    elif change == "edit":
        (album / "sub/two.jpg").write_text("22")
    elif change == "rename":
        (album / "one.jpg").rename(album / "uno.jpg")
    elif change == "link":
        (album / "sub/l").symlink_to("two.jpg")
    else:
        album.rename(h.home / "album")
        shutil.copytree(h.home / "album", album)
    res = go(h, plan)
    assert not res.ok and "The item of things in ~/box has been changed" in res.error and (album / "sub/two.jpg").exists()


@skip_if_root
def test_what_couldnt_be_seen_in_a_folder_is_said_and_holds_the_plan_to_it(tmp_path):
    h, box, plan = deletion(tmp_path, {"album/shut/a": "1", "album/b": "2"})
    shut = box / "album/shut"
    shut.chmod(0)
    plan = FixPlan("x", "t", [DeleteFiles(box, [box / "album"], "things", "~/box", whole=True)])
    assert "and what couldn't be looked into" in plan.actions[0].preview()[0]
    shut.chmod(0o700)
    res = go(h, plan)
    assert not res.ok and (shut / "a").exists()


def test_two_names_of_one_file_both_go(tmp_path):
    """Deleting one changes the other's own times (its number of names): that isn't a change of the user's."""
    h, box, _ = deletion(tmp_path, {"a": "x", "clone/obj": "y"})
    os.link(box / "a", box / "b")
    (box / "clone2").mkdir()
    os.link(box / "clone/obj", box / "clone2/obj")
    plan = FixPlan("x", "t", [DeleteFiles(box, sorted(box.iterdir()), "things", "~/box", whole=True)])
    res = go(h, plan)
    assert res.ok and not res.left and os.listdir(box) == []


def test_one_changed_while_the_plan_runs_stays_and_is_said(tmp_path, monkeypatch):
    h, box, plan = deletion(tmp_path, {"a.txt": "old", "b/c": "old"})
    monkeypatch.setattr(DeleteFiles, "outdated", lambda self, host: "")
    time.sleep(0.01)
    (box / "b/c").write_text("newer")
    res = go(h, plan)
    assert (box / "b/c").read_text() == "newer" and not (box / "a.txt").exists()
    assert res.left and "Deleted 1 item of things in ~/box. 1 item changed or replaced since the list was made: left as it is" in res.left[0]
    assert "couldn't be deleted" not in res.left[0]


def test_a_programs_own_store_goes_with_what_it_wrote_since(tmp_path):
    h, box, _ = deletion(tmp_path, {"history": "one"})
    plan = FixPlan("x", "t", [DeleteFiles(box, [box / "history"], "history", "~/box", live=True)])
    replace(box / "history")
    assert go(h, plan).ok and not (box / "history").exists()


def test_the_record_of_a_trashed_item_that_was_kept_is_kept(tmp_path, cat, monkeypatch):
    h = make_host(tmp_path, home_files={".local/share/Trash/files/draft.txt": "old", ".local/share/Trash/files/b": "b",
                                        ".local/share/Trash/info/draft.txt.trashinfo": "[Trash Info]\n",
                                        ".local/share/Trash/info/b.trashinfo": "[Trash Info]\n"})
    trash = h.home / ".local/share/Trash"
    check = load_all()["enc.trash"](cat["enc.trash"])
    scan = make_scan(h, desktop=("kde",))
    plan = check.plan_fix(scan, check.detect(scan))
    (trash / "files/draft.txt").rename(h.home / "recovered.txt")
    (trash / "files/draft.txt").write_text("new trash")
    res = go(h, plan)
    assert not res.ok and "trashed files" in res.error and sorted(os.listdir(trash / "info")) == ["b.trashinfo", "draft.txt.trashinfo"]
    monkeypatch.setattr(DeleteFiles, "outdated", lambda self, host: "")
    go(h, plan)
    assert (trash / "files/draft.txt").read_text() == "new trash" and os.listdir(trash / "info") == ["draft.txt.trashinfo"]


# ------------------------------------------------------------------ what is written is what was shown

def writing(tmp_path, content, text: str | None = "a = 1\nb = 2\n"):
    h = make_host(tmp_path, home_files={"conf": text} if text is not None else {})
    return h, h.home / "conf", FixPlan("x", "t", [WriteFile(h.home / "conf", content, "Write it", "~/conf")])


def b_to_3(old):
    return (old or "").replace("b = 2\n", "b = 3\n")


def test_an_edit_the_change_leaves_alone_is_kept(tmp_path):
    h, conf, plan = writing(tmp_path, b_to_3)
    conf.write_text("a = 1\nb = 2\nmine = yes\n")
    assert go(h, plan).ok and conf.read_text() == "a = 1\nb = 3\nmine = yes\n"


@pytest.mark.parametrize("since", ["a = 1\nb = 9\n", "a = 1\nb = 2\nb = 2\n"])
def test_an_edit_where_the_change_is_stops_it(tmp_path, since):
    h, conf, plan = writing(tmp_path, b_to_3)
    conf.write_text(since)
    res = go(h, plan)
    assert not res.ok and "~/conf has been changed since this was shown" in res.error and conf.read_text() == since


@pytest.mark.parametrize("before, since", [(None, "mine\n"), ("theirs\n", "theirs\nmine\n"), ("theirs\n", None)])
def test_a_whole_file_isnt_written_over_what_wasnt_shown(tmp_path, before, since):
    h, conf, plan = writing(tmp_path, lambda old: "ours\n", before)
    assert "+ ours" in plan.dry_run()
    if since is None:
        conf.unlink()
    else:
        conf.write_text(since)
    res = go(h, plan)
    assert not res.ok and (conf.read_text() if since else None) == since


def test_a_link_pointed_elsewhere_since_isnt_followed_there(tmp_path):
    h, conf, _ = writing(tmp_path, b_to_3)
    (h.home / "other").write_text("a = 1\nb = 2\n")
    conf.rename(h.home / "real")
    conf.symlink_to("real")
    plan = FixPlan("x", "t", [WriteFile(conf, b_to_3, "Write it", "~/conf")])
    conf.unlink()
    conf.symlink_to("other")
    assert not go(h, plan).ok and (h.home / "other").read_text() == "a = 1\nb = 2\n"


def test_it_is_asked_again_as_the_file_is_written(tmp_path, monkeypatch):
    h, conf, plan = writing(tmp_path, lambda old: "ours\n")
    monkeypatch.setattr(WriteFile, "outdated", lambda self, host: "")
    conf.write_text("mine\n")
    res = go(h, plan)
    assert not res.ok and "Open the fix again" in res.error and conf.read_text() == "mine\n"


@pytest.mark.parametrize("text", ["a = 1\n", None])
def test_the_copy_history_keeps_is_said_where_there_is_a_file(tmp_path, text):
    _, _, plan = writing(tmp_path, lambda old: "b = 3\n", text)
    assert ("kept in History's backups" in plan.actions[0].describe()) is (text is not None)


def test_a_line_that_starts_with_dashes_is_shown(tmp_path):
    _h, _conf, plan = writing(tmp_path, lambda old: "a = 1\n--x\n", "a = 1\n--password-store=basic\n")
    assert plan.actions[0].preview() == ["- --password-store=basic", "+ --x"]


# ------------------------------------------------------------------ a rule names one folder

ODD = {"Project[12]": ["Project1", "Project2"], "a*": ["ab"], "a?": ["ab"], "{x,y}": ["x", "y"], "[!a]": ["b"], "a\\b": ["ab"],
       "with space": ["with"], 'q"uote': [], "ap'os": ["apos"], "100%": ["100"], "%h": [], "\\[z]": ["[z]", "z"], "#hash": [],
       "Képernyőképek": [], " lead": ["lead"], "\\": [], "[a-c]": ["a", "b"], "\\n": ["n"], "~": [], "a}b": []}


@pytest.mark.parametrize("name", ODD)
def test_a_rule_read_back_names_its_folder(name):
    line = f"e {tmpfiles_path('/home/a/' + name)} - - - cmM:30d"
    assert tmpfiles_folders(f"# DA\n\n{line}\n") == ({"/home/a/" + name: line}, [])


@pytest.mark.skipif(not shutil.which("systemd-tmpfiles"), reason="needs systemd-tmpfiles")
def test_the_real_clean_up_empties_that_folder_and_no_other(tmp_path):
    rules = []
    for i, (name, beside) in enumerate(ODD.items()):
        for n in (name, *beside):
            (tmp_path / str(i) / n).mkdir(parents=True)
            (tmp_path / str(i) / n / "file").write_text("x")
        rules.append(f"e {tmpfiles_path(tmp_path / str(i) / name)} - - - 0\n")
    (tmp_path / "rules.conf").write_text("".join(rules))
    subprocess.run(["systemd-tmpfiles", "--user", "--clean", str(tmp_path / "rules.conf")], capture_output=True, timeout=60)
    for i, (name, beside) in enumerate(ODD.items()):
        assert [n for n in (name, *beside) if (tmp_path / str(i) / n / "file").exists()] == beside, name


@pytest.mark.parametrize("path", ["/home/a/line\nbreak", "/home/a/\udcff", "relative"])
def test_a_name_no_rule_can_be_trusted_with(path):
    assert tmpfiles_path(path) is None


# ------------------------------------------------------------------ which folders a rule for screenshots may empty

RULE = ".config/user-tmpfiles.d/60-daprivacyscanner-screenshots.conf"


def shots(tmp_path, tree: dict, saves: str = "", rule: str = ""):
    h = make_host(tmp_path, home_files=tree, installed=["systemd-tmpfiles"])
    conf = ("[VideoSave]\nvideoSaveLocation=" + (h.home / saves).as_uri() + "\n") if saves else ""
    for name, text in ((".config/spectaclerc", conf), (RULE, rule.replace("~", str(h.home)))):
        if text:
            (h.home / name).parent.mkdir(parents=True, exist_ok=True)
            (h.home / name).write_text(text)
    h.runner.handlers["systemctl"] = FakeUserSystemctl({TMPFILES_TIMER: "enabled"})
    return h


def looked(cat, h):
    """The check's answer and the guide's options, by their labels."""
    scan = make_scan(h, desktop=("kde",), plasma_major=6)
    check = load_all()["desk.screenshots"](cat["desk.screenshots"])
    o = check.detect(scan)
    return o, {op.label: op.plan for st in check.plan_guide(scan, o).steps for op in st.options}


def test_a_folder_the_user_chose_is_asked_for_by_itself(tmp_path, cat):
    h = shots(tmp_path, {"Pictures/Screenshots/a.png": "x", "Music/Studio recordings/take.webm": "x"}, "Music/Studio recordings")
    _, opts = looked(cat, h)
    assert [*opts] == ["Delete everything in ~/Music/Studio recordings after 30 days", "Delete everything in ~/Music/Studio "
                       "recordings after 90 days", "Keep screenshots for 30 days", "Keep screenshots for 90 days"]
    own = opts["Keep screenshots for 30 days"]
    assert not own.blockers and "Studio" not in own.dry_run()
    chosen = opts["Delete everything in ~/Music/Studio recordings after 30 days"]
    assert not chosen.blockers and "whatever it is" in " ".join(chosen.side_effects)
    # the rule of one keeps the other's
    assert go(h, own).ok
    chosen = looked(cat, h)[1]["Delete everything in ~/Music/Studio recordings after 90 days"]
    assert go(h, chosen).ok
    lines = [ln for ln in (h.home / RULE).read_text().splitlines() if ln.startswith("e ")]
    assert lines == [f"e {h.home}/Pictures/Screenshots - - - cmM:30d", f'e "{h.home}/Music/Studio recordings" - - - cmM:90d']
    assert looked(cat, h)[0].status.value == "pass"


@pytest.mark.parametrize("where, saves", [("Music/Studio recordings", "Music/Studio recordings"), ("Pictures/Screenshots", "")])
def test_a_folder_with_anything_else_in_it_isnt_emptied(tmp_path, cat, where, saves):
    h = shots(tmp_path, {f"{where}/take.webm": "x", f"{where}/.directory": "[Dolphin]", f"{where}/old/original.wav": "x"}, saves)
    _, opts = looked(cat, h)
    assert opts and all("also holds 1 file that isn't screenshots or recordings (old/original.wav)" in p.blockers[0]
                        and not p.actions for p in opts.values())
    (h.home / where / "old/original.wav").unlink()
    assert not any(p.blockers for p in looked(cat, h)[1].values())


def test_what_the_rule_would_delete_besides_is_said_by_the_check(tmp_path, cat):
    h = shots(tmp_path, {"Pictures/Screenshots/a.png": "x", "Pictures/Screenshots/notes.txt": "x"}, rule="e ~/Pictures/Screenshots - - - cmM:30d\n")
    o, _ = looked(cat, h)
    assert o.status.value == "warn" and "also deletes 1 file in the same folder that isn't screenshots" in o.summary
    (h.home / "Pictures/Screenshots/notes.txt").unlink()
    assert looked(cat, h)[0].status.value == "pass"


def test_a_rule_an_older_version_wrote_as_a_pattern_is_said_and_set_again(tmp_path, cat):
    h = shots(tmp_path, {"Project[12]/Screenshots/a.png": "x", "Project1/Screenshots/b.png": "x"},
              rule="e ~/Project[12]/Screenshots - - - cmM:30d\n")
    (h.home / ".config/user-dirs.dirs").write_text('XDG_PICTURES_DIR="$HOME/Project[12]"\n')
    o, opts = looked(cat, h)
    assert o.status.value == "warn" and "reaches others beside it" in o.summary
    assert go(h, opts["Keep screenshots for 30 days"]).ok
    assert f'e "{h.home}/Project\\\\[12\\\\]/Screenshots" - - - cmM:30d' in (h.home / RULE).read_text()
    assert looked(cat, h)[0].status.value == "pass"


def test_a_folder_that_is_a_link_isnt_covered_by_a_rule(tmp_path, cat):
    """systemd-tmpfiles goes into no folder that is itself a link."""
    h = shots(tmp_path, {"big/Shots/a.png": "x", "Pictures/x": "x"}, rule="e ~/Pictures/Screenshots - - - cmM:30d\n")
    (h.home / "Pictures/Screenshots").symlink_to(h.home / "big/Shots")
    o, opts = looked(cat, h)
    assert o.status.value == "warn" and "is a link" in opts["Keep screenshots for 30 days"].blockers[0]


@skip_if_root
def test_a_folder_that_cant_all_be_looked_through_isnt_emptied(tmp_path, cat):
    h = shots(tmp_path, {"Pictures/Screenshots/a.png": "x", "Pictures/Screenshots/shut/b": "x"})
    shut = h.home / "Pictures/Screenshots/shut"
    shut.chmod(0)
    try:
        assert not_captures(shut.parent) == ([], True)
        assert "can't be looked through" in looked(cat, h)[1]["Keep screenshots for 30 days"].blockers[0]
    finally:
        shut.chmod(0o700)


def test_the_desktops_own_folders_arent_the_users_choice(tmp_path):
    h = shots(tmp_path, {}, "Videos/Screencasts")
    scan = make_scan(h, desktop=("kde",), plasma_major=6)
    assert h.home / "Videos/Screencasts" in screenshot_dirs(scan) and chosen_screenshot_dirs(scan) == []


# ------------------------------------------------------------------ before you hand over a drive

def test_a_file_that_isnt_macos_any_more_is_kept(host, monkeypatch):  # noqa: F811
    monkeypatch.setattr(handover.os, "sync", lambda: None)
    p = handover.plan(host, STICK)
    item = p.top / "Photos/._img.jpg"
    item.write_text("ordinary file to keep")
    with pytest.raises(handover.Refused, match="1 of the 1|has been changed"):
        handover.clean(host, p)
    assert item.exists() and (p.top / "Thumbs.db").exists()
    p = handover.plan(host, STICK)
    handover.clean(host, p)
    assert item.exists() and not (p.top / "Thumbs.db").exists()


@skip_if_root
@pytest.mark.parametrize("shut, said", [("Photos", ["Photos"]), (".Trash-1001", [".Trash-1001"]), (".Trash/1002", [".Trash/1002"]),
                                        (".Trash", [".Trash"]), (".Trash-1000/files", [".Trash-1000/files"])])
def test_what_couldnt_be_looked_into_is_listed(host, shut, said):  # noqa: F811
    whole = handover.plan(host, STICK)
    assert whole.unread == [] and not whole.truncated
    folder = whole.top / shut
    folder.chmod(0)
    try:
        p = handover.plan(host, STICK)
        d = p.to_dict()
        assert d["unreadable"] == said and d["unreadable_count"] == 1 and d["files"] < whole.to_dict()["files"]
        assert not any("holds no files" in s for s in d["steps"])               # as was said of another account's trash
        handover.clean(host, p)
    finally:
        folder.chmod(0o700)
    assert folder.exists()


@pytest.mark.parametrize("what", ["WALK_LIMIT", "WALK_TIME"])
def test_a_drive_too_big_or_slow_to_go_through_is_shown_in_part(host, monkeypatch, what):  # noqa: F811
    monkeypatch.setattr(handover, what, 5 if what == "WALK_LIMIT" else -1)
    monkeypatch.setattr(handover, "WALK_LEAST", -1)
    p = handover.plan(host, STICK)
    assert p.truncated and p.to_dict()["files"] < 16
    left = {f for g in p.groups for f in g.files}
    handover.clean(host, p)
    assert not any(f.exists() for f in left)


def test_drives_that_couldnt_be_listed_arent_none(tmp_path, cat):
    h = make_host(tmp_path, installed=["lsblk"])
    with TestClient(create_app("t0ken", cat, make_host=lambda: h)) as c:
        r = c.get("/api/tools/handover", headers=H)
    assert r.status_code == 400 and "couldn't be listed" in r.json()["error"]


def test_a_drive_that_doesnt_answer_holds_up_nothing(host, cat, monkeypatch):  # noqa: F811
    """The plan is waited for off the request loop, and only so long."""
    import threading

    from daprivacyscanner import server
    stuck, asked = threading.Event(), threading.Event()

    def plan(*_a):
        asked.set()
        stuck.wait(30)
    monkeypatch.setattr(handover, "plan", plan)
    monkeypatch.setattr(server, "VIEW_WAIT", 1.0)
    got = []
    with TestClient(create_app("t0ken", cat, make_host=lambda: host)) as c:
        t = threading.Thread(target=lambda: got.append(c.post("/api/tools/handover/plan", headers=H, json={"mount": STICK})))
        t.start()
        assert asked.wait(10)
        t0 = time.monotonic()
        assert c.get("/api/state", headers=H).status_code == 200 and time.monotonic() - t0 < 0.9
        t.join(20)
        stuck.set()
    assert got[0].status_code == 400 and "didn't answer" in got[0].json()["error"]


def test_a_survey_leaves_out_what_it_is_told_to_at_the_top_only(tmp_path):
    for n in ("mark", "d/mark", "d/x"):
        (tmp_path / "s" / n).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "s" / n).write_text(n)
    but = lambda name, _fd, _st: name == "mark"  # noqa: E731
    s = trees.survey(tmp_path / "s", but=but)
    assert s.files == 2
    (tmp_path / "s/mark").write_text("changed")
    assert trees.survey(tmp_path / "s", but=but).sign == s.sign != trees.survey(tmp_path / "s").sign
    (tmp_path / "s/d/mark").write_text("changed")
    assert trees.survey(tmp_path / "s", but=but).sign != s.sign


# ------------------------------------------------------------------ what the readers of these fixes found (2026-12-30)

@pytest.mark.parametrize("name", ["Mes\u00a0images", "\u0639\u06a9\u0633\u200c\u0647\u0627", "a\u2009b", "\u202eodd", "caf\u00e9 \u00ad"])
def test_a_name_with_a_character_that_isnt_printed_is_a_name(tmp_path, cat, name):
    """French's no-break space, Persian's joiner: such a folder was refused, and a good rule for it called a pattern."""
    h = shots(tmp_path, {f"{name}/Screenshots/a.png": "x", ".config/user-dirs.dirs": f'XDG_PICTURES_DIR="$HOME/{name}"\n'})
    o, opts = looked(cat, h)
    assert not opts["Keep screenshots for 30 days"].blockers and go(h, opts["Keep screenshots for 30 days"]).ok
    assert [*tmpfiles_folders((h.home / RULE).read_text())[0]] == [str(h.home / name / "Screenshots")]
    assert looked(cat, h)[0].status.value == "pass"
    (h.home / RULE).write_text(f"e {h.home}/{name}/Screenshots - - - cmM:30d\n" if " " not in name else (h.home / RULE).read_text())
    assert looked(cat, h)[0].status.value == "pass"                 # as it was written before names were escaped


@pytest.mark.parametrize("name", ["a\nb", "a\tb", "a\x7fb", "a\x85b", "a\u2028b", "a\udce9b", "a\rb"])
def test_one_no_rule_can_be_trusted_with_is_refused(name):
    assert tmpfiles_path("/home/alice/" + name) is None and tmpfiles_path("relative") is None


def test_a_line_python_would_break_is_one_line():
    assert tmpfiles_folders("e /a\u2028b - - - cmM:30d\n# e /c - - - cmM:30d\n; no\n\ne /d - - - cmM:1d") == ({"/d": "e /d - - - cmM:1d"}, ["/a\u2028b"])


TWO = {"Pictures/Screenshots/a.png": "x", "Music/Studio recordings/take.webm": "x"}
STUDIO = "Music/Studio recordings"


def rule(h) -> str:
    return (h.home / RULE).read_text().replace(str(h.home), "~")


def test_what_was_applied_isnt_offered_again(tmp_path, cat):
    """Every folder's line stays where it is in the rule: written in another order, each option was new again for good."""
    h = shots(tmp_path, TWO, STUDIO)
    assert go(h, looked(cat, h)[1]["Delete everything in ~/Music/Studio recordings after 90 days"]).ok
    assert go(h, looked(cat, h)[1]["Keep screenshots for 30 days"]).ok
    was = rule(h)
    opts = looked(cat, h)[1]
    assert [*opts] == ["Delete everything in ~/Music/Studio recordings after 30 days", "Stop deleting what is in ~/Music/Studio recordings",
                       "Keep screenshots for 90 days", "Stop deleting what is in ~/Pictures/Screenshots"]        # (one with nothing to do isn't)
    assert go(h, opts["Keep screenshots for 90 days"]).ok and rule(h) == was.replace("cmM:30d", "cmM:90d")


def test_each_folder_is_said_with_its_own_time(tmp_path, cat):
    h = shots(tmp_path, TWO, STUDIO, rule='e "~/Music/Studio recordings" - - - cmM:90d\ne ~/Pictures/Screenshots - - - cmM:30d\n')
    o, _ = looked(cat, h)
    says = [(e.label, e.value) for e in o.evidence]
    assert "each for at most 90 days" in o.summary and ("The rule empties, after 90 days", "~/Music/Studio recordings") in says
    assert ("The rule empties, after 30 days", "~/Pictures/Screenshots") in says and "Deleted after" not in dict(says)
    (h.home / "Pictures/Screenshots/notes.txt").write_text("mine")
    o, _ = looked(cat, h)
    assert next(e.value for e in o.evidence if e.label == "Deleted after") == "30 days (a rule of this app's, daily)"
    (h.home / STUDIO / "original.wav").write_text("mine")
    o, _ = looked(cat, h)
    assert "deletes 2 files" in o.summary and ("The rule empties, after 90 days", "~/Music/Studio recordings") in [(e.label, e.value) for e in o.evidence]


def test_a_folder_the_rule_goes_on_emptying_is_said_and_can_be_taken_out(tmp_path, cat):
    """An older version's rule for a folder with the user's own files in it: kept without a word whenever another option was used."""
    h = shots(tmp_path, TWO | {STUDIO + "/original.wav": "x"}, STUDIO, rule='e ~/Pictures/Screenshots - - - cmM:30d\ne "~/Music/Studio recordings" - - - cmM:30d\n')
    _, opts = looked(cat, h)
    assert opts["Keep screenshots for 90 days"].side_effects[0].startswith("The rule goes on emptying ~/Music/Studio recordings (after 30 days) too")
    log = go(h, opts["Stop deleting what is in ~/Music/Studio recordings"])
    assert log.ok and "Studio" not in rule(h) and "e ~/Pictures/Screenshots - - - cmM:30d" in rule(h)
    o, opts = looked(cat, h)
    assert "Stop deleting what is in ~/Music/Studio recordings" not in opts and "also deletes" not in o.summary
    assert "goes on emptying" not in " ".join(opts["Keep screenshots for 90 days"].side_effects)
    assert go(h, opts["Stop deleting what is in ~/Pictures/Screenshots"]).ok        # the last of them: no rule is left
    o, opts = looked(cat, h)
    assert "Deleted after" not in [e.label for e in o.evidence] and not any(k.startswith("Stop") for k in opts)


def test_stopping_one_folder_doesnt_start_the_others(tmp_path, cat):
    """The clean-up timer is off: taking a folder out of the rule isn't to turn it on for the rest."""
    h = shots(tmp_path, TWO, STUDIO, rule='e ~/Pictures/Screenshots - - - cmM:30d\ne "~/Music/Studio recordings" - - - cmM:30d\n')
    h.runner.handlers["systemctl"] = FakeUserSystemctl({TMPFILES_TIMER: "disabled"})
    _, opts = looked(cat, h)
    assert [a.kind for a in opts["Stop deleting what is in ~/Music/Studio recordings"].actions] == ["file"]
    assert [a.kind for a in opts["Keep screenshots for 30 days"].actions] == ["file", "userunit"]      # that one does


def test_a_folder_no_program_saves_to_any_more_can_still_be_taken_out(tmp_path, cat):
    h = shots(tmp_path, TWO, rule='e ~/Pictures/Screenshots - - - cmM:30d\ne "~/Music/Studio recordings" - - - cmM:60d\n')
    steps = guided(cat, h)
    step = next(s for s in steps if s.title == "Another folder the rule empties: ~/Music/Studio recordings")
    assert "after 60 days" in step.text and [o.label for o in step.options] == ["Stop deleting what is in ~/Music/Studio recordings"]


def guided(cat, h):
    scan = make_scan(h, desktop=("kde",), plasma_major=6)
    check = load_all()["desk.screenshots"](cat["desk.screenshots"])
    return check.plan_guide(scan, check.detect(scan)).steps


def test_a_folder_of_the_users_choosing_is_a_folder_of_their_own(tmp_path, cat):
    """Spectacle saving to ~/Screenshots: "aren't saved in a folder of their own" was said beside the options for it, and others named to
    look through."""
    h = shots(tmp_path, {"Screenshots/a.png": "x", "Pictures/me.jpg": "x"}, "Screenshots")
    steps = guided(cat, h)
    assert "aren't saved in a folder" not in " ".join(s.text for s in steps) and "look through ~/Screenshots for" in steps[-1].text
    h = shots(tmp_path / "none", {"Pictures/me.jpg": "x"})
    steps = guided(cat, h)
    assert "aren't saved in a folder" in " ".join(s.text for s in steps) and "~/Pictures/Screenshots" in steps[-1].text


@pytest.mark.parametrize("text, there", [("", False), ("# DA Privacy Kit\n\n; e /home/a/x - - - 30d\n  # no\n", False), ("# DA\n  e /home/a/x - - - 30d\n", True)])
def test_a_rule_file_with_no_line_left_is_no_rule(tmp_path, text, there):
    from daprivacyscanner.checks.guides import expire_rule
    h = make_host(tmp_path, home_files={RULE: text})
    assert (expire_rule(make_scan(h), "screenshots") == text) is there and expire_rule(make_scan(h), "thumbnails") is None


# ------------------------------------------------------------------ a folder of the rule inside another
# (each line and what it leaves, tried with systemd-tmpfiles 255: the nearest folder's decides, in whatever order they are)

INNER = "Pictures/Screenshots/Screencasts"
OUTER_30, INNER_90, KEPT = "e ~/Pictures/Screenshots - - - cmM:30d", f"e ~/{INNER} - - - cmM:90d", f"x ~/{INNER}"
NESTED = {"Pictures/Screenshots/a.png": "x", INNER + "/take.webm": "x", INNER + "/more/b.webm": "x"}


@pytest.mark.skipif(not shutil.which("systemd-tmpfiles"), reason="needs systemd-tmpfiles")
@pytest.mark.parametrize("lines, gone", [
    (["e ~/a - - - cmM:0"], ["a/1", "a/b/2", "a/b/c/3"]), (["e ~/a - - - cmM:0", "e ~/a/b - - - cmM:90d"], ["a/1"]), (["x ~/a/b", "e ~/a - - - cmM:0"], ["a/1"]),
    (["e ~/a/b/c - - - cmM:0", "x ~/a/b", "e ~/a - - - cmM:0"], ["a/1", "a/b/c/3"]), (["x ~/a/b"], [])])
def test_the_real_clean_up_goes_by_the_nearest_folders_line(tmp_path, lines, gone):
    from daprivacyscanner.checks.guides import empties, rule_over
    files = ["a/1", "a/b/2", "a/b/c/3"]
    (tmp_path / "a/b/c").mkdir(parents=True)
    for f in files:
        (tmp_path / f).write_text("x")
    text = "".join(ln.replace("~", str(tmp_path)) + "\n" for ln in lines)
    (tmp_path / "rules.conf").write_text(text)
    folders = tmpfiles_folders(text)[0]
    over = {f: rule_over(folders, (tmp_path / f).parent) for f in files}
    assert [f for f in files if over[f] and empties(folders[over[f]]) and "90d" not in folders[over[f]]] == gone
    subprocess.run(["systemd-tmpfiles", "--user", "--clean", str(tmp_path / "rules.conf")], capture_output=True, timeout=60)
    assert [f for f in files if not (tmp_path / f).exists()] == gone


def test_a_folder_that_is_a_link_or_a_mount_is_reached_by_no_line_around_it(tmp_path, monkeypatch):
    from daprivacyscanner.checks.guides import rule_over
    (tmp_path / "a/b/c").mkdir(parents=True)
    (tmp_path / "a/link").symlink_to("b")
    a, linked = str(tmp_path / "a"), str(tmp_path / "a/link/c")
    assert rule_over({a: "e"}, tmp_path / "a/b/c") == rule_over({a: "e"}, linked) == a       # (the same folder, by two paths)
    assert rule_over({a: "e"}, tmp_path / "a/link") is None and rule_over({a: "e"}, tmp_path) is None
    # a line for the folder by another path isn't known for the inner one's: both reach it, and the one that empties it soonest decides
    for one, other, over in (("30", "7", linked), ("7", "30", a)):
        folders = {a: f"e x - - - cmM:{one}d", linked: f"e x - - - cmM:{other}d"}
        assert rule_over(folders, tmp_path / "a/b/c") == rule_over(folders, linked) == over
    assert rule_over({a: "e", linked: "x"}, linked) == a and rule_over({linked: "x"}, tmp_path / "a/b/c") == linked
    monkeypatch.setattr(os.path, "ismount", lambda p: str(p) == str(tmp_path / "a/b"))
    assert rule_over({a: "e"}, tmp_path / "a/b/c") is None and rule_over({str(tmp_path / "a/b"): "e"}, tmp_path / "a/b/c")


def test_what_is_taken_out_of_the_rule_is_kept_though_the_folder_around_it_is_emptied(tmp_path, cat):
    """Its line was dropped, and the outer folder's took it on: "kept from then on" went after 30 days instead of 90."""
    h = shots(tmp_path, NESTED, INNER, rule=f"{OUTER_30}\n{INNER_90}\n")
    o, opts = looked(cat, h)
    assert "3 screenshots" in o.summary and "at most 90 days" in o.summary       # (each file counted once)
    stop = opts[f"Stop deleting what is in ~/{INNER}"]
    assert "kept from then on" in stop.side_effects[0] and go(h, stop).ok
    assert rule(h).splitlines()[1:] == [OUTER_30, KEPT]
    o, opts = looked(cat, h)
    assert o.summary.startswith("2 screenshots and screen recordings are kept for good")
    assert ("The rule leaves alone", "~/" + INNER) in [(e.label, e.value) for e in o.evidence]
    assert f"Stop deleting what is in ~/{INNER}" not in opts
    step = next(s for s in guided(cat, h) if s.title.startswith("The folder Spectacle saves to"))
    assert step.text.endswith("The rule leaves it alone now.")
    keep = opts["Keep screenshots for 90 days"]
    assert f"What is in ~/{INNER} is still left alone." in keep.side_effects
    assert go(h, keep).ok and rule(h).splitlines()[1:] == [OUTER_30.replace("30", "90"), KEPT]
    assert go(h, looked(cat, h)[1][f"Delete everything in ~/{INNER} after 30 days"]).ok
    assert rule(h).splitlines()[1:] == [OUTER_30.replace("30", "90"), INNER_90.replace("90", "30")]


def test_one_the_rule_reaches_through_the_folder_around_it_is_said_and_can_be_taken_out(tmp_path, cat):
    """With no line of its own it was said to be "kept for good outside the folder the rule empties"."""
    h = shots(tmp_path, NESTED, INNER)
    keep = looked(cat, h)[1]["Keep screenshots for 30 days"]
    assert keep.side_effects[0] == f"What is in ~/{INNER}, where Spectacle saves, goes too: it is inside."
    assert go(h, keep).ok
    o, opts = looked(cat, h)
    assert o.status is Status.PASS and o.summary.startswith("3 screenshots") and "at most 30 days" in o.summary
    step = next(s for s in guided(cat, h) if s.title.startswith("The folder Spectacle saves to"))
    assert step.text.endswith("The rule empties it now: ~/Pictures/Screenshots (after 30 days), which it is in.")
    assert go(h, opts[f"Stop deleting what is in ~/{INNER}"]).ok and rule(h).splitlines()[1:] == [OUTER_30, KEPT]
    # and the outer one taken out as well: the line that keeps the inner one stays, for when the outer one is emptied again
    assert go(h, looked(cat, h)[1]["Stop deleting what is in ~/Pictures/Screenshots"]).ok
    o, opts = looked(cat, h)
    assert rule(h).splitlines()[1:] == [KEPT] and o.summary.startswith("3 screenshots and screen recordings are kept; the oldest")
    assert not [e for e in o.evidence if "rule" in e.label.lower()]                    # (a rule that deletes nothing)
    h.runner.handlers["systemctl"] = FakeUserSystemctl({TMPFILES_TIMER: "disabled"})
    assert "isn't applied" not in looked(cat, h)[0].summary
    assert "What is in ~/" + INNER + " is still left alone." in opts["Keep screenshots for 30 days"].side_effects
    assert go(h, opts["Keep screenshots for 30 days"]).ok and rule(h).splitlines()[1:] == [KEPT, OUTER_30]


def test_a_folder_with_a_time_of_its_own_isnt_emptied_now_by_the_one_around_it(tmp_path, cat, monkeypatch):
    """"Keep screenshots for 30 days" deleted the 60-day-old recordings at once that the rule keeps for 90."""
    import time
    h = shots(tmp_path, NESTED | {INNER + "/notes.txt": "x"}, INNER, rule=INNER_90 + "\n")
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 60 * 86400)
    _, opts = looked(cat, h)
    keep = opts["Keep screenshots for 30 days"]             # (nor is it held up by what only the inner line takes)
    assert keep.side_effects[0].startswith(f"The rule goes on emptying ~/{INNER} (after 90 days) too")
    log = go(h, keep)
    assert log.ok and not (h.home / "Pictures/Screenshots/a.png").exists() and (h.home / INNER / "take.webm").exists()
    assert (h.home / INNER / "more/b.webm").exists() and rule(h).splitlines()[1:] == [INNER_90, OUTER_30]
    stop = looked(cat, h)[1]["Stop deleting what is in ~/Pictures/Screenshots"]
    assert stop.side_effects == [f"What is in ~/Pictures/Screenshots is kept from then on, for as long as you keep it, except what is in "
                                 f"~/{INNER} (after 90 days), which the rule goes on emptying."]
    assert go(h, stop).ok and rule(h).splitlines()[1:] == [INNER_90]


def test_a_folder_left_alone_that_no_program_saves_to_has_a_step(tmp_path, cat):
    h = shots(tmp_path, NESTED, rule=f"{OUTER_30}\n{KEPT}\n")
    step = next(s for s in guided(cat, h) if s.title == f"A folder the rule leaves alone: ~/{INNER}")
    assert [o.label for o in step.options] == [f"Delete everything in ~/{INNER} after {n} days" for n in (30, 90)]
    assert not any("Another folder" in s.title for s in guided(cat, h))


def test_what_was_to_be_kept_stays_though_the_folder_around_it_is_taken_out_and_put_back(tmp_path, cat, monkeypatch):
    """The line that keeps it was dropped with the outer one's, and "Keep screenshots for 30 days", chosen again, deleted what "is kept from then on"."""
    h = shots(tmp_path, NESTED, rule=f"{OUTER_30}\n{KEPT}\n")                         # (no program saves there now)
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 60 * 86400)
    assert go(h, looked(cat, h)[1]["Stop deleting what is in ~/Pictures/Screenshots"]).ok
    assert go(h, looked(cat, h)[1]["Keep screenshots for 30 days"]).ok
    assert (h.home / INNER / "take.webm").exists() and (h.home / INNER / "more/b.webm").exists() and not (h.home / "Pictures/Screenshots/a.png").exists()


def linked(tmp_path, saves: str, rule: str = ""):
    """Pictures is a link to another drive's, say."""
    h = shots(tmp_path, {"data/Pictures/Screenshots/a.png": "x", "data/Pictures/Screenshots/Recordings/take.webm": "x"}, saves, rule)
    (h.home / "Pictures").symlink_to(h.home / "data/Pictures")
    return h


REC = "data/Pictures/Screenshots/Recordings"


@pytest.mark.skipif(not shutil.which("systemd-tmpfiles"), reason="needs systemd-tmpfiles")
@pytest.mark.parametrize("saves", [REC, "Pictures/Screenshots/Recordings"])
@pytest.mark.parametrize("stopped", [False, True])
def test_a_folder_by_two_paths_is_one_to_the_rule(tmp_path, cat, saves, stopped):
    """Spectacle saves by the path that Pictures leads to. The inner folder's line had that one and the outer's the other: systemd took them for two folders,
    and the recordings to be kept for 90 days, or for good, went with the screenshots after 30."""
    h = linked(tmp_path, saves)
    opts = looked(cat, h)[1]
    assert go(h, opts[f"Delete everything in ~/{REC} after 90 days"]).ok
    assert go(h, looked(cat, h)[1]["Keep screenshots for 30 days"]).ok
    if stopped:
        assert go(h, looked(cat, h)[1][f"Stop deleting what is in ~/{REC}"]).ok
    outer = "e ~/data/Pictures/Screenshots - - - cmM:30d"
    # (what is kept has a line by each path it is known by: which of them is a link can change)
    assert rule(h).splitlines()[1:] == ([f"x ~/{REC}", outer, "x ~/Pictures/Screenshots/Recordings"] if stopped else [f"e ~/{REC} - - - cmM:90d", outer])
    o, _ = looked(cat, h)
    assert o.summary.startswith("1 screenshot or screen recording is kept for good outside" if stopped else "2 screenshots and screen recordings are kept, each for at most 90"), o.summary
    copy = tmp_path / "copy.conf"
    copy.write_text((h.home / RULE).read_text().replace(":30d", ":0"))
    subprocess.run(["systemd-tmpfiles", "--user", "--clean", str(copy)], capture_output=True, timeout=60)
    assert (h.home / REC / "take.webm").exists() and not (h.home / "data/Pictures/Screenshots/a.png").exists()


@pytest.mark.skipif(not shutil.which("systemd-tmpfiles"), reason="needs systemd-tmpfiles")
def test_a_rule_that_has_two_paths_for_one_is_said_as_it_works_and_put_right(tmp_path, cat):
    """As 0.1.0b13 and before wrote it."""
    h = linked(tmp_path, REC, rule=f"e ~/{REC} - - - cmM:90d\n{OUTER_30}\n")
    o, opts = looked(cat, h)
    assert o.status is Status.PASS and o.summary.startswith("2 screenshots") and "at most 30 days" in o.summary            # (both go after 30)
    assert "90" not in " ".join(str(e.value) for e in o.evidence)
    copy = tmp_path / "copy.conf"
    copy.write_text((h.home / RULE).read_text().replace(":30d", ":0"))
    (h.home / REC / "two.webm").write_text("x")
    subprocess.run(["systemd-tmpfiles", "--user", "--clean", str(copy)], capture_output=True, timeout=60)
    assert not (h.home / REC / "two.webm").exists()
    for f in ("a.png", "Recordings/take.webm"):
        (h.home / "data/Pictures/Screenshots" / f).parent.mkdir(exist_ok=True)
        (h.home / "data/Pictures/Screenshots" / f).write_text("x")
    assert go(h, opts["Keep screenshots for 90 days"]).ok
    assert rule(h).splitlines()[1:] == [f"e ~/{REC} - - - cmM:90d", OUTER_30.replace("30", "90")]             # (each by the words it had)
    assert go(h, looked(cat, h)[1]["Keep screenshots for 30 days"]).ok
    assert rule(h).splitlines()[1:] == [f"e ~/{REC} - - - cmM:90d", OUTER_30, "e ~/Pictures/Screenshots/Recordings - - - cmM:90d"]
    applied_now(h, tmp_path)
    assert (h.home / REC / "take.webm").exists() and not (h.home / "data/Pictures/Screenshots/a.png").exists()
    # only the outer line: what is in the inner one goes by it too
    h = linked(tmp_path / "2", REC, rule=OUTER_30 + "\n")
    assert "at most 30 days" in looked(cat, h)[0].summary


def test_one_folder_that_is_the_desktops_and_the_users_choice_counts_once(tmp_path, cat):
    h = linked(tmp_path, "data/Pictures/Screenshots")
    o, opts = looked(cat, h)
    assert o.summary.startswith("2 screenshots") and [*opts] == ["Keep screenshots for 30 days", "Keep screenshots for 90 days"]


def test_a_rules_lines_keep_their_words(tmp_path):
    from pathlib import Path

    from daprivacyscanner.checks.guides import rule_with
    (tmp_path / "real/in it/deep").mkdir(parents=True)
    (tmp_path / "link").symlink_to("real")
    a, b = f"{tmp_path}/link/in it", f"{tmp_path}/real/in it"
    was = tmpfiles_folders(f'e "{a}" - - - cmM:90d\nx "{b}/deep"\n')[0]
    # the folder's line is changed by the words it has, no second one is made, and what is in it is kept by those too
    now = rule_with(was, Path(b), 30)
    assert now == {a: f'e "{a}" - - - cmM:30d', b + "/deep": f'x "{b}/deep"', a + "/deep": f'x "{a}/deep"'} and rule_with(now, Path(b), 30) == now
    # one kept has a line by its own path, by the words there are, and by those it is known by
    assert rule_with({}, Path(b), None, [Path(a)]) == {b: f'x "{b}"', a: f'x "{a}"'}
    # a sooner line inside needs none by the outer one's words: it decides by its own
    was = tmpfiles_folders(f'e "{a}" - - - cmM:90d\ne "{b}/deep" - - - cmM:7d\n')[0]
    assert [*rule_with(was, Path(b), 60)] == [a, b + "/deep"]


def test_a_file_the_rule_leaves_alone_is_left_alone(tmp_path, cat, monkeypatch):
    """A line somebody wrote for one file: "is still left alone", and the option deleted it."""
    h = shots(tmp_path, {"Pictures/Screenshots/a.png": "x", "Pictures/Screenshots/best.png": "x", "Pictures/Screenshots/letter.odt": "x"},
              rule=f"{OUTER_30}\nx ~/Pictures/Screenshots/best.png\nx ~/Pictures/Screenshots/letter.odt\n")
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 100 * 86400)
    o, opts = looked(cat, h)
    assert o.status is Status.PASS and "isn't screenshots" not in o.summary            # (nor does it take the letter)
    assert "A file the rule leaves alone: ~/Pictures/Screenshots/best.png" in [s.title for s in guided(cat, h)]
    assert go(h, opts["Keep screenshots for 90 days"]).ok
    assert sorted(os.listdir(h.home / "Pictures/Screenshots")) == ["best.png", "letter.odt"]


def test_a_line_with_a_slash_at_its_end_names_the_same_folder(tmp_path, cat):
    """systemd takes it off. The warning of what else is deleted was gone, and the guide ended in an error."""
    h = shots(tmp_path, {"Pictures/Screenshots/a.png": "x", "Pictures/Screenshots/letter.odt": "x"}, rule="e ~/Pictures//Screenshots/ - - - cmM:30d\n")
    assert "also deletes 1 file in the same folder that isn't" in looked(cat, h)[0].summary
    h = shots(tmp_path / "2", {"Pictures/Screenshots/a.png": "x", "Pictures/Old/b.png": "x"}, rule="e ~/Pictures/Old/ - - - cmM:30d\n")
    assert go(h, looked(cat, h)[1]["Stop deleting what is in ~/Pictures/Old"]).ok and rule(h).splitlines()[1:] == []
    # the first of two lines for one folder counts, but for one that keeps it, which keeps it from an outer one alone
    assert tmpfiles_folders("e /a/b - - - cmM:30d\ne /a/b/ - - - cmM:7d\n")[0] == {"/a/b": "e /a/b - - - cmM:30d"}
    assert tmpfiles_folders("x /a/b\ne /a/b - - - cmM:7d\nx /a/b\n")[0] == {"/a/b": "e /a/b - - - cmM:7d"}


def test_a_folder_of_the_rule_that_is_a_link_by_now_can_be_taken_out(tmp_path, cat):
    """"Still deletes what is in it", which it doesn't, with nothing to do about it."""
    h = shots(tmp_path, {"Data/shots/a.png": "x", "Pictures/Screenshots/a.png": "x"}, rule=f"{OUTER_30}\ne ~/Pictures/Old - - - cmM:30d\n")
    (h.home / "Pictures/Old").symlink_to(h.home / "Data/shots")
    step = next(s for s in guided(cat, h) if "~/Pictures/Old" in s.title)
    assert step.title == "A link the rule names: ~/Pictures/Old" and "so this line deletes nothing now" in step.text
    assert go(h, step.options[0].plan).ok and rule(h).splitlines()[1:] == [OUTER_30]
    assert "Old" not in " ".join(looked(cat, h)[1]["Keep screenshots for 90 days"].side_effects)


def applied_now(h, tmp_path, days="30d"):
    """The rule of the app's, run by systemd as if that many days had gone by."""
    copy = tmp_path / "copy.conf"
    copy.write_text((h.home / RULE).read_text().replace(f":{days}", ":0"))
    subprocess.run(["systemd-tmpfiles", "--user", "--clean", str(copy)], capture_output=True, timeout=60)


STOP_INNER, STOP_OUTER = f"Stop deleting what is in ~/{INNER}", "Stop deleting what is in ~/Pictures/Screenshots"


@pytest.mark.skipif(not shutil.which("systemd-tmpfiles"), reason="needs systemd-tmpfiles")
@pytest.mark.parametrize("now", ["link", "mount"])
def test_what_was_taken_out_as_a_link_or_a_mount_is_kept_once_it_is_a_folder_again(tmp_path, cat, monkeypatch, now):
    """No line reached it then, so none was written to keep it: as a folder again it went with the one around it."""
    h = shots(tmp_path, NESTED if now == "mount" else {"Pictures/Screenshots/a.png": "x", "Data/Rec/take.webm": "x"}, rule=f"{OUTER_30}\n{INNER_90}\n")
    real = os.path.ismount
    with monkeypatch.context() as m:
        if now == "mount":
            m.setattr(os.path, "ismount", lambda p: str(p) == str(h.home / INNER) or real(p))
        else:
            (h.home / INNER).symlink_to(h.home / "Data/Rec")
        o, opts = looked(cat, h)
        # (a link's line empties nothing: it isn't said to go on doing so)
        assert ("goes on emptying" in " ".join(opts["Keep screenshots for 90 days"].side_effects)) is (now == "mount")
        assert go(h, opts[STOP_INNER]).ok
    assert rule(h).splitlines()[1:] == [OUTER_30, f"x ~/{INNER}"]
    if now == "link":
        applied_now(h, tmp_path)
        assert (h.home / INNER).is_symlink()                            # (nor is the link itself taken for an old file)
        (h.home / INNER).unlink()
        os.rename(h.home / "Data/Rec", h.home / INNER)
    applied_now(h, tmp_path)
    assert (h.home / INNER / "take.webm").exists()


@pytest.mark.parametrize("saves", ["", INNER])
@pytest.mark.parametrize("first, then", [(STOP_OUTER, STOP_INNER), (STOP_INNER, STOP_OUTER)])
def test_what_is_kept_is_kept_whichever_is_taken_out_first(tmp_path, cat, monkeypatch, saves, first, then):
    h = shots(tmp_path, NESTED, saves, rule=f"{OUTER_30}\n{INNER_90}\n")
    for label in (first, then):
        plan = looked(cat, h)[1][label]
        assert "kept from then on" in plan.side_effects[0] and go(h, plan).ok
    assert rule(h).splitlines()[1:] == [f"x ~/{INNER}"]
    now = time.time
    monkeypatch.setattr(time, "time", lambda: now() + 40 * 86400)
    again = looked(cat, h)[1]["Keep screenshots for 30 days"]
    assert f"What is in ~/{INNER} is still left alone." in again.side_effects and go(h, again).ok
    assert (h.home / INNER / "take.webm").exists() and not (h.home / "Pictures/Screenshots/a.png").exists()
    shutil.rmtree(h.home / INNER)                                       # gone: nothing to choose about it
    assert not [s for s in guided(cat, h) if INNER in s.title]


@pytest.mark.parametrize("how", ["pictures", "home"])
def test_a_folder_that_is_elsewhere_is_shown_and_shared_by_the_name_it_has_at_home(tmp_path, cat, how):
    """~/Pictures, or home itself, a link: the rule needs the folder's one path, and the page and a redacted report had it too, client and all."""
    from daprivacyscanner.report import Redactor, export_all
    h = shots(tmp_path, {"x": ""}, "Pictures/PrivateClient divorce screenshots")
    away = tmp_path / "data/pics"
    away.mkdir(parents=True)
    if how == "pictures":
        (h.home / "Pictures").symlink_to(away)
    else:
        (h.home / "Pictures").mkdir()
        os.rename(h.home, tmp_path / "data/alice")
        h.home.symlink_to(tmp_path / "data/alice")
    (h.home / "Pictures/PrivateClient divorce screenshots").mkdir()
    (h.home / "Pictures/PrivateClient divorce screenshots/a.png").write_text("x")
    shown = "~/Pictures/PrivateClient divorce screenshots"
    assert go(h, looked(cat, h)[1][f"Delete everything in {shown} after 30 days"]).ok
    assert os.path.realpath(h.home / "Pictures") in (h.home / RULE).read_text()
    o, opts = looked(cat, h)
    assert ("The rule empties", shown) in [(e.label, e.value) for e in o.evidence] and str(tmp_path) not in " ".join([*opts, *(str(e.value) for e in o.evidence)])
    red = Redactor(h)
    assert "PrivateClient" not in json.dumps([red.evidence(e.to_dict()) for e in o.evidence] + [red.text(k) for k in opts])
    entries = log_for(h).entries()
    assert "PrivateClient" in json.dumps(entries)
    for fmt in ("text", "json"):
        assert "PrivateClient" not in export_all(None, cat, entries, {}, fmt, h, redact=True)


@pytest.mark.parametrize("saves", ["Pictures", "data/Pictures"])
def test_photos_in_pictures_arent_counted_by_another_path_of_it(tmp_path, cat, saves):
    h = shots(tmp_path, {"data/Pictures/me.jpg": "x", "data/Pictures/cat.jpg": "x", "data/Pictures/Screenshot_1.png": "x"})
    (h.home / "Pictures").symlink_to(h.home / "data/Pictures")
    (h.home / ".config").mkdir(exist_ok=True)
    (h.home / ".config/spectaclerc").write_text(f"[ImageSave]\nimageSaveLocation={(h.home / saves).as_uri()}\n")
    assert looked(cat, h)[0].summary.startswith("1 screenshot or screen recording is kept")
    assert "Spectacle saves there now" in next(s for s in guided(cat, h) if s.title == "Screenshots saved straight into Pictures").text


def test_a_link_to_the_other_folder_counts_nothing_twice(tmp_path, cat):
    h = shots(tmp_path, {"data/Screenshots/a.png": "x", "Pictures/me.jpg": "x"}, "data/Screenshots", rule="e ~/data/Screenshots - - - cmM:30d\n")
    (h.home / "Pictures/Screenshots").symlink_to(h.home / "data/Screenshots")
    assert looked(cat, h)[0].summary == "1 screenshot or screen recording is kept, each for at most 30 days."


def test_one_file_the_rule_keeps_isnt_said_to_go(tmp_path, cat):
    h = shots(tmp_path, {"Pictures/Screenshots/best.png": "x"}, rule=f"{OUTER_30}\nx ~/Pictures/Screenshots/best.png\n")
    o, _ = looked(cat, h)
    assert o.status is Status.PASS and "at most" not in o.summary
    assert ("The rule leaves alone", "~/Pictures/Screenshots/best.png") in [(e.label, e.value) for e in o.evidence]


HAND = ["x ~/Pictures/Screenshots/keep-*.png", "x ~/Pictures/Screenshots/*", "x ~/Pictures/Screenshots/Screencasts   # my recordings", "X ~/Pictures/Screenshots",
        "e! ~/Pictures/Screenshots - - - cmM:30d", "e ~/Pictures/Screenshots - - - 30d", "e ~/Pictures/Screenshots - - - a:30d", "r ~/Pictures/x", "x", "x~/Pictures/Screenshots",
        'e "~/Pictures/Screenshots - - - cmM:30d', "e ~/Pictures/Screenshots", "e ~/Pictures/Screenshots 0700 me me cmM:30d"]


@pytest.mark.parametrize("line", HAND)
def test_a_line_the_app_cant_judge_is_neither_lost_nor_taken_for_what_it_isnt(tmp_path, cat, line):
    """A pattern that keeps files was no reason not to pass ("each for at most 30 days", with "keep-1.png" there for good); one with a remark at its
    end keeps nothing, for systemd passes it over; one that says "x" alone ended the check in an error."""
    h = shots(tmp_path, NESTED | {"Pictures/Screenshots/keep-1.png": "x"}, rule=f"{OUTER_30}\n{line}\n")
    o, opts = looked(cat, h)
    assert o.status is Status.UNKNOWN and "has a line that the app didn't write and can't judge" in o.summary and "at most" not in o.summary
    assert ("Lines of the rule that the app didn't write", 1) in [(e.label, e.value) for e in o.evidence]
    for label in ("Keep screenshots for 90 days", STOP_OUTER):
        assert not opts[label].actions and "a line that the app didn't write" in opts[label].blockers[0]


@pytest.mark.parametrize("age, days", [("4w", 28), ("1w2d", 9), ("36h", 2), ("0", 0), ("90min", 1), ("2592000", 30), ("30d", 30)])
def test_an_age_somebody_wrote_another_way_is_read(tmp_path, cat, age, days):
    h = shots(tmp_path, NESTED, rule=f"e ~/Pictures/Screenshots - - - cmM:{age}\n")
    assert f"each for at most {days} days" in looked(cat, h)[0].summary


OUT = "~/Pictures/Screenshots"


def moved(h, folder: str, to: str):
    """A folder that is on another drive now, a link in its place."""
    (h.home / to).parent.mkdir(parents=True, exist_ok=True)
    os.rename(h.home / folder, h.home / to)
    (h.home / folder).symlink_to(h.home / to)


def back(h, folder: str):
    at = os.readlink(h.home / folder)
    (h.home / folder).unlink()
    os.rename(at, h.home / folder)


@pytest.mark.skipif(not shutil.which("systemd-tmpfiles"), reason="needs systemd-tmpfiles")
@pytest.mark.parametrize("way", ["screenshots", "pictures", "stopped as a link", "its own days", "an age of the user's"])
def test_what_is_kept_stays_kept_while_folders_become_links_and_folders_again(tmp_path, cat, way):
    """The rule's lines were written anew by where the links led: once ~/Pictures/Screenshots was a folder again, no line kept what was "kept from then on"."""
    extra, link = "Shots recordings", "Pictures" if way in ("pictures", "an age of the user's") else "Pictures/Screenshots"
    outer = OUTER_30.replace("30d", "4w") if way == "an age of the user's" else OUTER_30
    h = shots(tmp_path, NESTED | {extra + "/b.webm": "x"}, INNER if way == "stopped as a link" else extra, rule=f"{outer}\n{INNER_90}\n")
    if way in ("screenshots", "pictures"):
        assert go(h, looked(cat, h)[1][STOP_INNER]).ok
    moved(h, link, "drive/" + link)
    if way in ("stopped as a link", "an age of the user's"):
        opts = looked(cat, h)[1]
        stop = next(o for k, o in opts.items() if k.startswith("Stop") and k.endswith("/Screencasts"))
        assert "is kept from then on" in stop.side_effects[0] and go(h, stop).ok
    else:
        other = next(o for k, o in looked(cat, h)[1].items() if k.startswith("Delete everything in ~/Shots") and k.endswith("90 days"))
        assert go(h, other).ok
    if way != "an age of the user's":
        back(h, link)
    if way == "pictures":
        assert go(h, looked(cat, h)[1]["Keep screenshots for 90 days"]).ok and go(h, looked(cat, h)[1]["Keep screenshots for 30 days"]).ok
    applied_now(h, tmp_path, "4w" if way == "an age of the user's" else "30d")
    assert (h.home / INNER / "take.webm").exists() and not (h.home / "Pictures/Screenshots/a.png").exists()


def test_a_folder_that_is_a_link_by_now_is_said_to_keep_only_what_isnt_emptied_where_it_leads(tmp_path, cat):
    h = shots(tmp_path, NESTED, rule=f"{OUTER_30}\n{INNER_90}\n")
    moved(h, "Pictures/Screenshots", "drive/Screenshots")
    stop = next(o for k, o in looked(cat, h)[1].items() if k == STOP_OUTER)
    assert stop.side_effects[0].endswith("except what is in ~/drive/Screenshots/Screencasts (after 90 days), which the rule goes on emptying.")
    h = shots(tmp_path / "2", NESTED, rule=f"{OUTER_30}\ne ~/drive - - - cmM:7d\n")
    moved(h, "Pictures/Screenshots", "drive/Screenshots")
    assert looked(cat, h)[1][STOP_OUTER].side_effects[0].endswith("except what is in ~/drive (after 7 days), which the rule goes on emptying.")


@pytest.mark.parametrize("line", [f"x {OUT}/My\\ keep", f'x "{OUT}/Keep \\[a\\]"', f"x {OUT}/../Screenshots/Keep", f"x {OUT}/My\\x20keep", "e ~/Pictures/My\\ Shots - - - cmM:30d"])
def test_a_path_escaped_as_in_a_shell_isnt_read_as_systemd_doesnt(tmp_path, cat, line):
    """`My\\ keep` was "still left alone", and systemd passes such a line over ("Failed to parse line") and deletes what is in it; `\\x20` it reads, and the app didn't."""
    h = shots(tmp_path, NESTED | {"Pictures/Screenshots/My keep/b.png": "x"}, rule=f"{OUTER_30}\n{line}\n")
    o, opts = looked(cat, h)
    assert o.status is Status.UNKNOWN and "can't judge" in o.summary, o.summary
    assert all(p.blockers and not p.actions for p in opts.values())


@pytest.mark.parametrize("line", ['x "%s/My keep"', "x '%s/My keep'", "x %s/Keep/"])
def test_a_plain_path_somebody_wrote_is_read(tmp_path, cat, line):
    h = shots(tmp_path, NESTED | {"Pictures/Screenshots/My keep/b.png": "x", "Pictures/Screenshots/Keep/c.png": "x"}, rule=f"{OUTER_30}\n{line % OUT}\n")
    o, opts = looked(cat, h)
    assert o.status is not Status.UNKNOWN and any("is still left alone" in t for t in opts["Keep screenshots for 90 days"].side_effects)


def test_a_folder_of_an_earlier_links_is_named_when_one_is_taken_out(tmp_path, cat):
    """~/Pictures was a link when the rule was made, and is a folder again: the line by where it led stays, and would delete what is kept from now on if it ever led there again."""
    h = shots(tmp_path, {OUT.removeprefix("~/") + "/a.png": "x"}, rule=f"{OUTER_30}\ne {tmp_path}/drive/Pictures/Screenshots - - - cmM:30d\ne ~/Videos/Screencasts - - - cmM:30d\n")
    stop = looked(cat, h)[1][STOP_OUTER]
    named, = [t for t in stop.side_effects if "still names" in t]
    assert named.startswith(f"The rule still names {tmp_path}/drive/Pictures/Screenshots (after 30 days), which isn't there now: should ~/Pictures/Screenshots ever lead there")
    assert f"Stop deleting what is in {tmp_path}/drive/Pictures/Screenshots" in looked(cat, h)[1]


def test_one_of_the_desktops_folders_taken_out_isnt_put_back_with_the_other(tmp_path, cat):
    """"Keep screenshots for 90 days" had ~/Videos/Screencasts emptied again, "kept from then on" a moment before: named in the dry run's step alone."""
    casts = "Videos/Screencasts"
    h = shots(tmp_path, {"Pictures/Screenshots/a.png": "x", casts + "/b.webm": "x"})
    both = looked(cat, h)[1]["Keep screenshots for 30 days"]
    assert any(t.startswith("Only ~/Pictures/Screenshots and ~/Videos/Screencasts, and everything put in them") for t in both.side_effects)
    assert go(h, both).ok and go(h, looked(cat, h)[1][f"Stop deleting what is in ~/{casts}"]).ok
    opts = looked(cat, h)[1]
    again = opts["Keep screenshots for 90 days"]
    assert any(t.startswith("Only ~/Pictures/Screenshots, and everything put in it") for t in again.side_effects) and go(h, again).ok
    assert rule(h).splitlines()[1:] == [OUTER_30.replace("30", "90"), f"x ~/{casts}"]
    # it is put back by its own step, and once every one is taken out they are offered together again
    step = next(s for s in guided(cat, h) if s.title == f"A folder the rule leaves alone: ~/{casts}")
    assert [o.label for o in step.options] == [f"Delete everything in ~/{casts} after {n} days" for n in (30, 90)]
    assert go(h, looked(cat, h)[1][STOP_OUTER]).ok and rule(h).splitlines()[1:] == [f"x {OUT}", f"x ~/{casts}"]
    assert go(h, looked(cat, h)[1]["Keep screenshots for 30 days"]).ok and rule(h).splitlines()[1:] == [OUTER_30, f"e ~/{casts} - - - cmM:30d"]


def test_a_drive_mounted_in_the_folder_is_kept_for_good(tmp_path, cat, monkeypatch):
    h = shots(tmp_path, NESTED, rule=OUTER_30 + "\n")
    real = os.path.ismount
    monkeypatch.setattr(os.path, "ismount", lambda p: str(p) == str(h.home / INNER) or real(p))
    assert looked(cat, h)[0].summary.startswith("2 screenshots and screen recordings are kept for good outside")


def test_long_names_and_many_times_are_said(tmp_path, cat):
    """In one line of evidence they were more than it may hold, and the check ended in an error."""
    names = [f"Pictures/Screenshots/{c * 120}/{c * 120}" for c in "abc"]
    h = shots(tmp_path, {n + "/a.png": "x" for n in names}, rule="".join(f"e ~/{n} - - - cmM:{30 + i}d\n" for i, n in enumerate(names)))
    o, _ = looked(cat, h)
    assert "at most 32 days" in o.summary and [e.label for e in o.evidence if "after" in e.label] == [f"The rule empties, after {30 + i} days" for i in range(3)]


def test_many_files_are_counted_in_a_moment(tmp_path, cat):
    """Each file's line was looked for anew: 20,000 files took nine seconds."""
    h = shots(tmp_path, NESTED, rule=f"{OUTER_30}\n{KEPT}\n")
    for i in range(4000):
        (h.home / f"Pictures/Screenshots/{i}.txt").touch()
    asked = []
    from daprivacyscanner.checks import guides
    real = guides.rule_over
    guides.rule_over = lambda *a: asked.append(1) or real(*a)
    try:
        assert "deletes 4000 files" in looked(cat, h)[0].summary and len(asked) < 50
    finally:
        guides.rule_over = real
