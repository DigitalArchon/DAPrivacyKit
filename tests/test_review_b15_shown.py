"""What the review of 43020bf found in what a fix does after it was shown: what is deleted or written over is what the
user saw, or nothing is (an item of the trash replaced since, a rule edited since), a rule for screenshots names one folder
and only a folder of screenshots, and what couldn't be looked at on a drive is said."""

from __future__ import annotations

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
    line = f"e {tmpfiles_path('/home/a/' + name)} - - - 30d"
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
    assert lines == [f'e "{h.home}/Music/Studio recordings" - - - cmM:90d', f"e {h.home}/Pictures/Screenshots - - - cmM:30d"]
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
