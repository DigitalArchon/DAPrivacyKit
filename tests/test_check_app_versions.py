"""packaging/check-app-versions.py, the maintainer's side of apps.yaml: the parts that need no network."""

import datetime as dt
import sys

import pytest

from daprivacyscanner import appversions


def _tool():
    import importlib.util
    from pathlib import Path
    path = Path(__file__).resolve().parents[1] / "packaging" / "check-app-versions.py"
    spec = importlib.util.spec_from_file_location("check_app_versions", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod                    # its dataclasses look themselves up there
    spec.loader.exec_module(mod)
    return mod


def test_mark_changes_one_app_and_nothing_else():
    from pathlib import Path
    tool = _tool()
    text = (Path(__file__).resolve().parents[1] / "apps.yaml").read_text(encoding="utf-8")
    out = tool.mark(text, "vlc", "4.0.1", True, dt.date(2026, 12, 1))
    changed = [(a, b) for a, b in zip(text.splitlines(), out.splitlines()) if a != b]
    assert len(out.splitlines()) == len(text.splitlines())
    assert [b for _, b in changed] == ['    checked: "4.0.1"', "    basis: tested", "    checked_on: 2026-12-01"]
    vlc = appversions.parse(__import__("yaml").safe_load(out))["vlc"]
    assert vlc.checked == (4, 0, 1) and vlc.basis == "tested"
    with pytest.raises(SystemExit):
        tool.mark(text, "nope", "1.0", False, dt.date(2026, 12, 1))


def test_the_brief_lists_new_majors_with_their_checks():
    tool = _tool()
    apps = appversions.load()
    rows = [tool.Row(apps["firefox"], "170.0", 30), tool.Row(apps["vlc"], "3.0.99", 40), tool.Row(apps["discord"])]
    assert [r.state for r in rows] == ["new major", "newer", "untracked"]
    text = tool.brief(rows)
    assert f"## Firefox (firefox): {apps['firefox'].checked_text} -> 170.0" in text and "## VLC" not in text
    assert "- br.webrtc: WebRTC shows websites your local address (src/daprivacyscanner/checks/browser.py" in text
    assert "Discord (discord)" in text.split("## Latest version not known")[1]


def test_repology_versions_it_does_not_call_the_newest_are_named_never_taken():
    tool = _tool()
    assert tool.pick_newest([{"repo": "a", "status": "newest", "version": "2.1"},
                             {"repo": "b", "status": "newest", "version": "2.1"},
                             {"repo": "c", "status": "devel", "version": "3.0"}]) == ("2.1", 2, "")
    # Ubuntu Insights, 2026-12-27: nothing "newest", its real latest "incorrect"
    insights = [{"repo": "ubuntu_27_04", "status": "incorrect", "version": "1.0.1ubuntu"},
                {"repo": "ubuntu_26_10", "status": "incorrect", "version": "1.0.1ubuntu"},
                {"repo": "ubuntu_26_04", "status": "incorrect", "version": "0.9.3ubuntu"},
                {"repo": "ubuntu_25_10", "status": "unique", "version": "0.6.2"},
                {"repo": "ubuntu_25_10", "status": "legacy", "version": "0.6.2ubuntu0.1"}]
    latest, repos, others = tool.pick_newest(insights)
    assert (latest, repos) == ("", 0) and others.startswith("1.0.1ubuntu (incorrect), 0.9.3ubuntu (incorrect), ")
    assert tool.pick_newest([]) == ("", 0, "")


def test_apps_whose_latest_version_is_not_known_are_in_the_brief_with_their_links():
    tool = _tool()
    apps = appversions.load()
    rows = [tool.Row(apps["ubuntu-insights"], others="1.0.1ubuntu (incorrect)"),
            tool.Row(apps["ark"]), tool.Row(apps["vlc"], error="timed out"), tool.Row(apps["discord"]),
            tool.Row(apps["firefox"], apps["firefox"].checked_text, 30)]
    assert [r.state for r in rows] == ["unknown", "unknown", "error", "untracked", "same"]
    text = tool.brief(rows)
    assert "**This brief is incomplete.** The latest version of 4 of the 5 apps isn't known" in text
    assert "(vlc, ark, ubuntu-insights, discord)" in text
    assert "among those that could be looked up" in text and "nothing to review" not in text
    by_hand = text.split("## Latest version not known")[1]
    for app, why in (("ubuntu-insights", "it lists 1.0.1ubuntu (incorrect)"), ("ark", "no package under 'ark-archiver'"),
                     ("vlc", "the lookup failed (timed out)"), ("discord", "not tracked on Repology")):
        entry = by_hand.split(f"({app}): ")[1].split("\n### ")[0]
        assert why in entry and apps[app].up("notes") in entry and f"- {apps[app].checks[0]}: " in entry
        assert (f"https://repology.org/project/{apps[app].up('repology')}/versions" in entry) == (app != "discord")
    assert "Firefox (firefox)" not in text


def test_a_brief_with_every_version_known_is_not_called_incomplete():
    tool = _tool()
    apps = appversions.load()
    text = tool.brief([tool.Row(apps["firefox"], apps["firefox"].checked_text, 30)])
    assert "incomplete" not in text and "not known" not in text and "nothing to review" in text


@pytest.mark.parametrize("found,code", [({}, 0), ({"vlc": "9.0"}, 1), ({"vlc": ""}, 2), ({"vlc": "", "mpv": "9.0"}, 1)])
def test_the_exit_code_says_when_a_version_could_not_be_found(monkeypatch, capsys, found, code):
    tool = _tool()
    apps = appversions.load()
    monkeypatch.setattr(tool, "PAUSE", 0)
    monkeypatch.setattr(tool, "repology_newest", lambda name: (found.get(name, apps[name].checked_text), 1, ""))
    assert tool.main(["--only", "vlc,mpv,discord"]) == code
    out = capsys.readouterr().out
    assert "Incomplete: " in out and "discord" in out.split("Incomplete: ")[1]


def test_a_failed_lookup_is_an_error_not_a_version(monkeypatch):
    import urllib.error
    tool = _tool()
    monkeypatch.setattr(tool, "PAUSE", 0)

    def refused(name):
        raise urllib.error.URLError("refused")
    monkeypatch.setattr(tool, "repology_newest", refused)
    (row,) = tool.upstream([appversions.load()["vlc"]])
    assert (row.state, row.error, row.latest) == ("error", "refused", "")


def test_links_in_the_shipped_notes_are_whole():
    """A folded YAML note puts a space where its line breaks: a link broken over two lines loses its end."""
    import re
    from pathlib import Path

    import yaml
    root = Path(__file__).resolve().parents[1]
    broken = []
    for name in ("signing-keys.yaml", "apps.yaml", "browsers.yaml", "vpn-providers.yaml", "privacy-checks.yaml"):
        def walk(node, name=name):
            if isinstance(node, dict):
                for v in node.values():
                    walk(v)
            elif isinstance(node, list):
                for v in node:
                    walk(v)
            elif isinstance(node, str):
                broken.extend(f"{name}: {m}" for m in re.findall(r"https?://\S+[-_/=&?] [a-z0-9][\w.-]*/", node))
        walk(yaml.safe_load((root / name).read_text(encoding="utf-8")))
    assert broken == []
