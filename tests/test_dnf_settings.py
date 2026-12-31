"""DNF's settings read as DNF itself puts them together (checks/_dnf.py), against what the real DNF5 5.4.10 answered on
Fedora 45 (samples/fedora-45/dnf5-layouts.json: random layouts of its folders, with `dnf --dump-repo-config`'s answers;
2026-12-31), and the three checks that rest on it. Fedora 45 keeps its repository files in /usr/share/dnf5/repos.d and
/etc/yum.repos.d empty: tel.countme said DNF isn't used there, tel.http_repos that there are no repositories."""

import json
import os
import shlex
from pathlib import Path

import pytest
from conftest import detect, ev, make_host, make_scan, skip_if_root

from daprivacyscanner import ini
from daprivacyscanner.checks import load_all
from daprivacyscanner.checks._dnf import dnf_settings
from daprivacyscanner.model import Status

SAMPLES = Path(__file__).parent / "samples" / "fedora-45"
LAYOUTS = json.loads((SAMPLES / "dnf5-layouts.json").read_text())
FEDORA_45 = {f"/usr/share/dnf5/repos.d/{f.name}": f.read_text() for f in sorted((SAMPLES / "repos.d").iterdir())}
OVERRIDE = "/etc/dnf/repos.override.d/99-config_manager.repo"


def dnf5_host(tmp_path, files):
    host = make_host(tmp_path, installed=["dnf5"], files={"/usr/bin/dnf5": "", "/etc/os-release": "ID=fedora\nVERSION_ID=45\n",
                                                          **files})
    os.symlink("dnf5", host.sys_path("/usr/bin/dnf"))
    return host


def how_to(cat, host, check_id):
    check = load_all()[check_id](cat[check_id])
    scan = make_scan(host)
    return check.plan_guide(scan, check.detect(scan))


def as_dnf(conf, repo) -> dict[str, str]:
    """A repository's settings, written the way dnf --dump-repo-config prints them."""
    def flag(option, default):
        s = conf.effective(repo, option)
        return default if s is None else "1" if ini.truthy(s.value) else "0"
    address = repo.settings.get("baseurl")
    return {"name": repo.settings["name"].value, "enabled": "1" if repo.enabled else "0", "countme": flag("countme", "0"),
            "pkg_gpgcheck": flag("pkg_gpgcheck", ""), "baseurl": ",".join(address.value.split()) if address else ""}


@pytest.mark.parametrize("n", range(len(LAYOUTS)))
def test_settings_are_what_dnf5_makes_of_them(tmp_path, n):
    conf = dnf_settings(make_scan(dnf5_host(tmp_path, LAYOUTS[n]["files"])))
    real = LAYOUTS[n]["dnf5"]
    assert set(conf.repositories) == set(real)
    for repo in conf.repositories.values():
        mine = as_dnf(conf, repo)
        if not mine["pkg_gpgcheck"]:                    # not set anywhere: DNF5's own default, which isn't read here
            del mine["pkg_gpgcheck"]
        assert mine == {k: real[repo.id].get(k, "") for k in mine}, repo.id


# ------------------------------------------------------------------ the weekly counter

def test_fedora_45s_counter_is_found(cat, tmp_path):
    o = detect(cat, "tel.countme", make_scan(dnf5_host(tmp_path, FEDORA_45)))
    assert o.status is Status.FAIL and {e.value for e in o.evidence} == {"fedora", "updates"}


def test_the_apps_override_turns_it_off_on_fedora_45(cat, tmp_path):
    from daprivacyscanner.checks.guides.telemetry import COUNTME_OVERRIDE
    host = dnf5_host(tmp_path, {**FEDORA_45, COUNTME_OVERRIDE: "[*]\ncountme=0\n"})
    assert detect(cat, "tel.countme", make_scan(host)).status is Status.PASS


@pytest.mark.parametrize("files, counting", [
    ({"/etc/dnf/dnf.conf": "[main]\ncountme=1\n"}, {"v"}),
    ({"/usr/share/dnf5/libdnf.conf.d/50-x.conf": "[main]\ncountme=True\n"}, {"v"}),
    ({"/etc/dnf/libdnf5.conf.d/50-x.conf": "[main]\ncountme=1\n", "/etc/dnf/dnf.conf": "[main]\ncountme=0\n"}, set()),
    ({"/etc/dnf/dnf.conf": "[main]\ncountme=1\n", "/etc/dnf/repos.override.d/60-x.repo": "[*]\ncountme=0\n"}, set()),
], ids=["dnf.conf", "a drop-in", "dnf.conf over a drop-in", "an override over dnf.conf"])
def test_a_counter_turned_on_for_every_repository_counts(cat, tmp_path, files, counting):
    """[main] countme is the default of every repository that doesn't set it: with it on there alone, DNF counts."""
    repos = {"/etc/yum.repos.d/v.repo": "[v]\nbaseurl=https://v/\n[never]\nbaseurl=https://n/\ncountme=0\n"
                                        "[off]\nbaseurl=https://o/\nenabled=0\n"}
    o = detect(cat, "tel.countme", make_scan(dnf5_host(tmp_path, {**repos, **files})))
    assert o.status is (Status.FAIL if counting else Status.PASS) and {e.value for e in o.evidence} == counting


def test_dnf4s_main_default_counts_too(cat, tmp_path):
    """Asked of DNF 4.14 (AlmaLinux 9): a repository that doesn't set countme has [main]'s."""
    host = make_host(tmp_path, files={"/etc/yum.repos.d/v.repo": "[v]\nbaseurl=https://v/\n",
                                      "/etc/dnf/dnf.conf": "[main]\ncountme=1\n"})
    o = detect(cat, "tel.countme", make_scan(host))
    assert o.status is Status.FAIL and ev(o) == {"countme=1": "v"}


def test_the_first_folders_definition_is_the_one(cat, tmp_path):
    """/etc's own copy of a repository, without countme: the /usr one's isn't added to it."""
    host = dnf5_host(tmp_path, {**FEDORA_45, "/etc/yum.repos.d/mine.repo": "[fedora]\nmetalink=https://m/?a=b&protocol=https\n"})
    assert [e.value for e in detect(cat, "tel.countme", make_scan(host)).evidence] == ["updates"]


def test_no_repository_files_at_all(cat, tmp_path):
    host = dnf5_host(tmp_path, {})
    assert detect(cat, "tel.countme", make_scan(host)).status is Status.NOT_APPLICABLE
    assert detect(cat, "tel.http_repos", make_scan(host)).status is Status.NOT_APPLICABLE


# ------------------------------------------------------------------ addresses

def test_fedora_45s_mirror_lists_are_read(cat, tmp_path):
    o = detect(cat, "tel.http_repos", make_scan(dnf5_host(tmp_path, FEDORA_45)))
    assert o.status is Status.WARN and "3 repository files" in o.summary
    where = ev(o)["Mirror list from mirrors.fedoraproject.org (HTTP mirrors not ruled out)"]
    assert "/usr/share/dnf5/repos.d/fedora.repo" in where and "updates-testing" not in where        # that one is off


def _setopt_applied(commands: list[str]) -> str:
    """The override file `dnf config-manager setopt` makes of these commands (seen on Fedora 45)."""
    out = ""
    for c in commands:
        words = shlex.split(c)
        assert words[:4] == ["sudo", "dnf", "config-manager", "setopt"], c
        for word in words[4:]:
            repo, _, setting = word.partition(".")
            out += f"[{repo}]\n{setting}\n"
    return out


def test_what_a_package_owns_in_usr_is_changed_by_an_override(cat, tmp_path):
    """A file in /usr is its package's: an update puts it back, so no command edits one there. What the how-to gives
    instead leaves the check with nothing to say, and each address as it was but for the parameter."""
    g = how_to(cat, dnf5_host(tmp_path / "a", FEDORA_45), "tel.http_repos")
    commands = [c for s in g.steps for c in s.commands]
    assert commands and not any("/usr/" in c for c in commands)
    step = next(s for s in g.steps if s.title == "Ask the mirror lists for HTTPS mirrors only")
    assert len(step.commands) == 3 and "sudo dnf config-manager setopt 'fedora.metalink=https://mirrors.fedoraproject.org/" \
        "metalink?repo=fedora-$releasever&arch=$basearch&protocol=https'" in step.commands
    after = dnf5_host(tmp_path / "b", {**FEDORA_45, OVERRIDE: _setopt_applied(step.commands)})
    o = detect(cat, "tel.http_repos", make_scan(after))
    assert o.status is Status.PASS, (o.summary, ev(o))


def test_plain_http_in_usr_is_found_and_changed_by_an_override(cat, tmp_path):
    files = {"/usr/share/dnf5/repos.d/v.repo": "[v]\nbaseurl=https://a.example/r\n  http://b.example/r?x=y\n",
             "/etc/yum.repos.d/w.repo": "[w]\nbaseurl=http://c.example/r\n"}
    host = dnf5_host(tmp_path / "a", files)
    o = detect(cat, "tel.http_repos", make_scan(host))
    assert o.status is Status.FAIL and set(ev(o)) == {"b.example", "c.example"}      # the second line's address too
    g = how_to(cat, host, "tel.http_repos")
    usr = next(s for s in g.steps if s.title == "Use HTTPS in /usr/share/dnf5/repos.d/v.repo")
    assert usr.commands == ["sudo dnf config-manager setopt 'v.baseurl=https://a.example/r https://b.example/r?x=y'"]
    etc = next(s for s in g.steps if s.title == "Use HTTPS in /etc/yum.repos.d/w.repo")
    assert etc.commands == ["sudo sed -i 's|http://c.example|https://c.example|g' /etc/yum.repos.d/w.repo"]
    after = dnf5_host(tmp_path / "b", {**files, OVERRIDE: _setopt_applied(usr.commands),
                                       "/etc/yum.repos.d/w.repo": "[w]\nbaseurl=https://c.example/r\n"})
    assert detect(cat, "tel.http_repos", make_scan(after)).status is Status.PASS


def test_an_address_an_override_sets_is_the_one_used(cat, tmp_path):
    host = dnf5_host(tmp_path, {"/usr/share/dnf5/repos.d/v.repo": "[v]\nbaseurl=https://v.example/\n",
                                OVERRIDE: "[v]\nbaseurl=http://v.example/\n"})
    o = detect(cat, "tel.http_repos", make_scan(host))
    assert o.status is Status.FAIL and ev(o) == {"v.example": OVERRIDE}


def test_a_list_fetched_over_plain_http_gets_a_command(cat, tmp_path):
    """mirrorlist=http://… was a finding whose how-to had only "Refresh the package lists"."""
    host = make_host(tmp_path, files={"/etc/yum.repos.d/x.repo": "[x]\nmirrorlist=http://mirror.example/list\n"})
    assert any("s|http://mirror.example|https://mirror.example|g" in c
               for s in how_to(cat, host, "tel.http_repos").steps for c in s.commands)


@skip_if_root
@pytest.mark.parametrize("check_id, path", [("tel.countme", "/etc/yum.repos.d/secret.repo"),
                                            ("tel.http_repos", "/etc/yum.repos.d/secret.repo"),
                                            ("tel.http_repos", "/etc/apt/sources.list.d/secret.sources")])
def test_a_repository_file_only_root_can_read_is_never_a_pass(cat, tmp_path, check_id, path):
    """One with a password in its address is often 0600."""
    host = make_host(tmp_path, files={path: "x", "/etc/yum.repos.d/a.repo": "[a]\nbaseurl=https://a/\n"})
    host.sys_path(path).chmod(0)
    o = detect(cat, check_id, make_scan(host))
    assert o.status is Status.UNKNOWN and "couldn't be read" in o.summary


# ------------------------------------------------------------------ signatures

def test_signatures_go_by_the_first_definition_too(cat, tmp_path):
    """The folders were taken in the wrong order: /usr's gpgcheck won over /etc's own copy of the repository."""
    etc, usr = "/etc/yum.repos.d/v.repo", "/usr/share/dnf5/repos.d/v.repo"
    on, off = "[v]\nbaseurl=https://v/\ngpgcheck=1\n", "[v]\nbaseurl=https://v/\ngpgcheck=0\n"
    o = detect(cat, "kern.package_signatures", make_scan(dnf5_host(tmp_path / "a", {etc: off, usr: on})))
    assert o.status is Status.FAIL and ev(o) == {f"{etc} (v)": "gpgcheck=0"}
    o = detect(cat, "kern.package_signatures", make_scan(dnf5_host(tmp_path / "b", {etc: on, usr: off})))
    assert o.status is Status.PASS


def test_signatures_off_in_usr_are_turned_on_by_an_override(cat, tmp_path):
    host = dnf5_host(tmp_path, {**FEDORA_45, "/usr/share/dnf5/repos.d/v.repo": "[v]\nbaseurl=https://v/\ngpgcheck=0\n"})
    o = detect(cat, "kern.package_signatures", make_scan(host))
    assert o.status is Status.FAIL and len(o.evidence) == 1
    g = how_to(cat, host, "kern.package_signatures")
    assert "sudo dnf config-manager setopt v.gpgcheck=1" in g.steps[0].commands
    assert not any("sudoedit /usr" in c for s in g.steps for c in s.commands)


def test_the_check_by_hand_reads_fedora_45s_folder_and_not_its_metadata_setting(cat, tmp_path):
    """Fedora's files all say repo_gpgcheck=0 (the lists' signature, not the packages'): "nothing printed means none is
    left" couldn't come true there."""
    import re
    host = dnf5_host(tmp_path, {**FEDORA_45, "/usr/share/dnf5/repos.d/v.repo": "[v]\nbaseurl=https://v/\npkg_gpgcheck=0\n"})
    command = how_to(cat, host, "kern.package_signatures").steps[-1].commands[0]
    assert " /usr/share/dnf5 " in command
    pattern = re.compile(shlex.split(command)[2])
    shipped = "".join(FEDORA_45.values())
    assert "repo_gpgcheck=0" in shipped and not [ln for ln in shipped.splitlines() if pattern.search(ln)]
    assert all(pattern.search(ln) for ln in ("gpgcheck=0", "pkg_gpgcheck = no", " gpgcheck=False".lower()))
