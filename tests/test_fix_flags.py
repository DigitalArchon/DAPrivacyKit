"""The catalogue's `deletes`, `undo_days`, `root_fixes` and `by_hand`: what a card says of its fix. The copy said a clean-up
could be undone, and that a fix which goes through the helper "Runs as you": each flag is held here to what the fixes and
guides do in the source."""

import ast
from pathlib import Path

import pytest

from daprivacyscanner import catalogue
from daprivacyscanner.catalogue import CatalogueError, Scope, Tier
from daprivacyscanner.fix import Action, HashKnownHosts


def _actions(cls=Action) -> set:
    return {cls} | {c for sub in cls.__subclasses__() for c in _actions(sub)}


GONE = {c.__name__ for c in _actions() if c.destructive}                             # deletes: can't be undone
KEPT = {c.__name__ for c in _actions() if c.reversible} - {"Action"}                 # changes: can be undone
ROOT = {c.__name__ for c in _actions() if c.needs_root}


def _reached() -> dict[str, set[str]]:
    """What each fix and guide calls, directly or through a function beside it: found by reading the source, by name (an
    over-approximation, as test_catalogue's _checks_that_can_warn)."""
    import daprivacyscanner.checks as pkg
    calls, entries = {}, {}
    base = Path(pkg.__file__).parent
    for f in [base / "fixes.py", *sorted((base / "guides").glob("*.py"))]:
        for node in ast.parse(f.read_text()).body:
            if not isinstance(node, ast.FunctionDef):
                continue
            called = {n.func.id if isinstance(n.func, ast.Name) else n.func.attr for n in ast.walk(node)
                      if isinstance(n, ast.Call) and isinstance(n.func, (ast.Name, ast.Attribute))}
            calls.setdefault(node.name, set()).update(called)
            for d in node.decorator_list:
                if isinstance(d, ast.Call) and isinstance(d.func, ast.Name) and d.func.id in ("fix", "guide"):
                    assert isinstance(d.args[0], ast.Constant)
                    entries[str(d.args[0].value)] = called
    out = {}
    for cid, called in entries.items():
        seen, todo = set(), set(called)
        while todo:
            name = todo.pop()
            seen.add(name)
            todo |= calls.get(name, set()) - seen
        out[cid] = seen
    return out


@pytest.fixture(scope="module")
def reached():
    r = _reached()
    assert len(r) > 80 and {"DeleteFiles", "RootClear"} <= GONE and {"RootChange", "RootClear"} <= ROOT
    assert {"GSettingsSet", "WriteFile", "NmSet", "RootChange"} <= KEPT
    return r


def test_a_one_step_fix_that_deletes_says_so(cat, reached):
    want = {}
    for s in cat:
        if s.tier is Tier.AUTO:
            does = reached[s.id]
            want[s.id] = "" if not does & GONE else "also" if does & KEPT else "only"
    assert {s.id: s.deletes for s in cat if s.tier is Tier.AUTO} == want
    assert sum(1 for v in want.values() if v == "only") >= 4 and sum(1 for v in want.values() if v == "also") >= 10


def test_a_fix_undone_for_a_while_says_for_how_long(cat, reached):
    """known_hosts' plain copy goes after a week: the names can't be put back then."""
    assert {s.id: s.undo_days for s in cat if s.undo_days} == {
        s.id: HashKnownHosts.BACKUP_DAYS for s in cat if s.tier is Tier.AUTO and "HashKnownHosts" in reached[s.id]}
    assert cat["auth.ssh_known_hosts_plain"].undo_days == 7


# whose own changes all go through the helper, beside steps the user takes that need no administrator access
STEPS_WITHOUT_ROOT = {"net.exposed_services", "kern.suspend_keys_in_ram"}


def test_a_fix_that_needs_administrator_access_says_so(cat, reached):
    """`scope` is how the check runs: a `user` one's card said "Runs as you" whatever its fix needed. A set-up (feature)
    is under Tools, with no such card, and a `system` check's guide has the badge by its scope."""
    want = {}
    for s in cat:
        if s.id in reached and (s.tier is Tier.AUTO or s.tier is Tier.GUIDED and s.scope is Scope.USER):
            does = reached[s.id]
            want[s.id] = "" if not does & ROOT else "some" if does & (KEPT | GONE) - ROOT or s.id in STEPS_WITHOUT_ROOT \
                else "all"
    assert {s.id: s.root_fixes for s in cat if s.id in want} == want
    assert not [s.id for s in cat if s.root_fixes and s.id not in want]
    assert want["enc.swap_unencrypted"] == want["kern.dmesg_restrict"] == "all" and want["br.webrtc"] == "some"
    assert want["br.crashpad_dumps"] == ""                    # the user's own folders: the system's dumps are another check


def test_a_guide_that_only_gives_instructions_says_so(cat, reached):
    assert {s.id for s in cat if s.by_hand} == {s.id for s in cat if s.tier is Tier.GUIDED and "option" not in reached[s.id]}
    assert cat["auth.sudo_nopasswd"].by_hand and not cat["enc.swap_unencrypted"].by_hand


def test_the_page_gets_the_flags(cat):
    d = cat["enc.trash"].to_dict()
    assert (d["deletes"], d["undo_days"], d["root_fixes"], d["by_hand"]) == ("also", 0, "", False)
    assert cat["auth.sudo_nopasswd"].to_dict()["by_hand"] is True


BASE = {"id": "enc.x", "title": "X", "category": "encryption", "severity": 3, "scope": "user", "detect": ["d"],
        "fix": "f", "remedy": "r"}


@pytest.mark.parametrize("extra, error", [
    ({"tier": "auto", "deletes": True}, "deletes must be only or also"),
    ({"tier": "guided", "deletes": "only"}, "deletes and undo_days are for auto checks only"),
    ({"tier": "guided", "undo_days": 7}, "deletes and undo_days are for auto checks only"),
    ({"tier": "auto", "undo_days": 0}, "undo_days must be a whole number of days"),
    ({"tier": "auto", "undo_days": True}, "undo_days must be a whole number of days"),
    ({"tier": "auto", "undo_days": 7, "deletes": "also"}, "for a fix that deletes nothing"),
    ({"tier": "auto", "root_fixes": "yes"}, "root_fixes must be all or some"),
    ({"tier": "advice", "root_fixes": "all"}, "root_fixes is for auto and guided checks only"),
    ({"tier": "feature", "root_fixes": "all"}, "root_fixes is for auto and guided checks only"),
    ({"tier": "guided", "by_hand": False}, "by_hand is true or left out"),
    ({"tier": "advice", "by_hand": True}, "by_hand is for guided checks only"),
    ({"tier": "guided", "by_hand": True, "root_fixes": "some"}, "it takes no root_fixes"),
])
def test_flags_that_can_not_hold_are_refused(extra, error):
    with pytest.raises(CatalogueError, match=error):
        catalogue.parse({"schema_version": 1, "checks": [{**BASE, **extra}]})
