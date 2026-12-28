"""The review of 0.1.0b13 (2026-12-27): each finding as it was reproduced, then what the correction holds to."""

from __future__ import annotations

import sqlite3

import pytest

from daprivacyscanner.checks import load_all
from daprivacyscanner.fix import apply_plan
from daprivacyscanner.model import Status
from daprivacyscanner.undo import UndoLog

from conftest import detect, ev, make_host, make_scan, skip_if_root
from test_fixes import redetect, run_fix, zathura_db, zathura_rows

ZDB = ".local/share/zathura/bookmarks.sqlite"


def planned(cat, host, check_id, **scan_kw):
    """The plan as the app keeps it between showing and applying it, and the log it is applied with."""
    check = load_all()[check_id](cat[check_id])
    scan = make_scan(host, **scan_kw)
    return check.plan_fix(scan, check.detect(scan)), UndoLog(host.home / ".local/state/daprivacyscanner")


# ------------------------------------------------------------------ 1: Zathura's history and the user's bookmarks

def add_bookmark(path, wal=False):
    """What Zathura does as the user marks a page; `wal`: left in the write-ahead log, as a running program leaves it
    (the connection is returned, open)."""
    db = sqlite3.connect(path)
    if wal:
        db.execute("PRAGMA journal_mode = WAL")
        db.execute("PRAGMA wal_autocheckpoint = 0")
    db.execute(f"INSERT INTO {'quickmarks' if wal else 'bookmarks'} VALUES ('/home/alice/Documents/secret.pdf', 'q')")
    db.commit()
    if wal:
        return db
    db.close()


@pytest.mark.parametrize("wal", [False, True])
def test_a_bookmark_made_after_the_plan_was_shown_is_kept(cat, tmp_path, wal):
    host = make_host(tmp_path)
    zathura_db(host.home / ZDB)
    plan, log = planned(cat, host, "app.pdf_readers")
    con = add_bookmark(host.home / ZDB, wal)
    res = apply_plan(plan, host, log, confirmed_irreversible=True)
    # nothing is done on a database that has changed since it was shown; opened again, the fix keeps the mark
    assert not res.ok and not res.blocked and "has changed since this was shown" in res.error and not log.entries()
    assert sum(zathura_rows(host.home / ZDB).values()) == 4
    plan, res, _ = run_fix(cat, host, "app.pdf_readers")
    rows = zathura_rows(host.home / ZDB)
    assert res.ok and rows["fileinfo"] == rows["jumplist"] == rows["history"] == 0
    assert rows["bookmarks"] + rows["quickmarks"] == 1
    if con:
        con.close()


def test_a_bookmark_made_as_the_fix_is_applied_is_kept(cat, tmp_path):
    """After the plan's last look, before the deletion: the step looks again itself, and takes nothing."""
    host = make_host(tmp_path)
    zathura_db(host.home / ZDB)
    plan, log = planned(cat, host, "app.pdf_readers")
    step, = plan.actions
    step.outdated = lambda host: add_bookmark(host.home / ZDB) or ""
    res = apply_plan(plan, host, log, confirmed_irreversible=True)
    assert not res.ok and "has changed since this was shown" in res.error and not log.entries()
    assert zathura_rows(host.home / ZDB) == {"fileinfo": 1, "jumplist": 1, "history": 1, "bookmarks": 1, "quickmarks": 0}


def test_a_zathura_database_that_cant_be_read_is_unknown_and_left(cat, tmp_path):
    host = make_host(tmp_path)
    zathura_db(host.home / ZDB, marks=1)
    before = (host.home / ZDB).read_bytes()
    (host.home / ZDB).chmod(0)
    o = detect(cat, "app.pdf_readers", make_scan(host))
    assert o.status is Status.UNKNOWN and o.partial and "~/" + ZDB in str(o.evidence)
    # the older plain history beside it is readable: what it lists is found, and is all that goes
    (host.home / ".local/share/zathura/history").write_text("[test.pdf]\npage=1\n")
    o = detect(cat, "app.pdf_readers", make_scan(host))
    assert o.status is Status.FAIL and o.partial and ev(o)["Documents Zathura remembers"] == 1
    plan, res, _ = run_fix(cat, host, "app.pdf_readers")
    assert res.ok and not (host.home / ".local/share/zathura/history").exists()
    assert any("left alone" in e for e in plan.side_effects)
    (host.home / ZDB).chmod(0o600)
    assert (host.home / ZDB).read_bytes() == before


def test_a_zathura_database_of_another_form_is_left(cat, tmp_path):
    host = make_host(tmp_path)
    (host.home / ZDB).parent.mkdir(parents=True)
    db = sqlite3.connect(host.home / ZDB)
    db.execute("CREATE TABLE documents (uri TEXT)")
    db.commit()
    db.close()
    o = detect(cat, "app.pdf_readers", make_scan(host))
    assert o.status is Status.UNKNOWN and "fileinfo" in o.notes[-1].text


def test_a_zathura_database_in_use_is_left_as_it_was(cat, tmp_path, monkeypatch):
    from daprivacyscanner.fix import ClearRows
    monkeypatch.setattr(ClearRows, "BUSY_SECONDS", 0.05)
    host = make_host(tmp_path)
    zathura_db(host.home / ZDB)
    plan, log = planned(cat, host, "app.pdf_readers")
    con = sqlite3.connect(host.home / ZDB, isolation_level=None)
    con.execute("BEGIN IMMEDIATE")
    res = apply_plan(plan, host, log, confirmed_irreversible=True)
    con.execute("ROLLBACK")
    con.close()
    assert not res.ok and "is as it was" in res.error and zathura_rows(host.home / ZDB)["fileinfo"] == 1
    assert redetect(cat, host, "app.pdf_readers").status is Status.FAIL


def test_a_zathura_database_reached_through_a_link_is_left(cat, tmp_path):
    host = make_host(tmp_path)
    zathura_db(host.home / "Sync/bookmarks.sqlite")
    (host.home / ZDB).parent.mkdir(parents=True)
    (host.home / ZDB).symlink_to(host.home / "Sync/bookmarks.sqlite")
    plan, _ = planned(cat, host, "app.pdf_readers")
    assert not plan.actions and any("through a link" in e for e in plan.side_effects)


# ------------------------------------------------------------------ 2: a saved network's name in a redacted export

def wifi_report(cat, tmp_path, name, listed=""):
    """net.mac_permanent's result for a network called `name`, and the machine as it is when the report is exported:
    nmcli then lists `listed` (None: NetworkManager doesn't answer)."""
    from daprivacyscanner.host import CommandResult
    from daprivacyscanner.runner import Runner
    from fakes import FakeNmcli, fail
    host = make_host(tmp_path)
    nm = FakeNmcli({"u1": {"type": "802-11-wireless", "connection.id": name,
                           "802-11-wireless.cloned-mac-address": "permanent"}})
    host.runner.handlers["nmcli"] = nm
    report = Runner(cat, host).scan(only=["net.mac_permanent"]).to_dict()
    names = ["nmcli", "-g", "NAME", "connection", "show"]
    host.runner.handlers["nmcli"] = lambda argv: nm(argv) if list(argv) != names else \
        fail("NetworkManager is not running") if listed is None else CommandResult(argv, 0, listed)
    return host, report


@pytest.mark.parametrize("name, listed", [("Orchid Partners", ""), ("Orchid Partners", "Renamed\n"),
                                          ("Orchid Partners", None), ("Orchid (guest)", ""), ("Qz", "Qz\n"), ("Qz", None)])
def test_a_saved_networks_name_is_redacted_whatever_nmcli_lists_now(cat, tmp_path, name, listed):
    from daprivacyscanner.report import export, export_all
    host, report = wifi_report(cat, tmp_path, name, listed)
    report["results"]["net.mac_permanent"]["notes"].append(
        {"kind": "info", "title": "", "text": "Orchid Partners came up again."})
    for fmt in ("text", "json"):
        for out in (export(report, cat, fmt, host, True), export_all(report, cat, [], {}, fmt, host, True)):
            assert "Qz" not in out and (name != "Orchid Partners" or "Orchid" not in out) and "guest" not in out
            assert "permanent: 1" in out                            # what it is set to stays: that is the finding
        assert name in export(report, cat, fmt, host, False)


# ------------------------------------------------------------------ 3: addresses in a sentence

@pytest.mark.parametrize("text, redacted", [
    ("Only used at 203.0.113.9.", "Only used at [ipv4]."),
    ("203.0.113.9...", "[ipv4]..."),
    ("from...203.0.113.9, or (203.0.113.9)?", "from...[ipv4], or ([ipv4])?"),
    ("203.0.113.9:8443 and 203.0.113.0/24.", "[ipv4]:8443 and [ipv4]/24."),
    ("at 2001:db8::1. Then 2001:db8::2: refused", "at [ipv6]. Then [ipv6]: refused"),
    ("DNS:2001:db8::1, interface:2001:db8::2", "DNS:[ipv6], interface:[ipv6]"),
    ("2001:db8:1:2:3:4:5:6: refused", "[ipv6]: refused"),
    ("[2001:db8::1]:22 and fe80::1%wlan0", "[[ipv6]]:22 and [ipv6]%wlan0"),
    ("mapped ::ffff:203.0.113.9.", "mapped [ipv6]."),
    ("::ffff:127.0.0.1 is this computer", "::ffff:127.0.0.1 is this computer"),
    # what isn't an address, or says nothing of the machine, stays
    ("version 1.2.3.4.5, 1.2.3 and 155.0.7390.54.", "version 1.2.3.4.5, 1.2.3 and 155.0.7390.54."),
    ("at 14:26:05. On 127.0.0.1. or 0.0.0.0:631, [::]:22, ::1.", "at 14:26:05. On 127.0.0.1. or 0.0.0.0:631, [::]:22, ::1."),
    ("std::add and foo::bad", "std::add and foo::bad")])
def test_addresses_in_a_sentence(text, redacted):
    from daprivacyscanner.report import replace_addresses
    assert replace_addresses(text, "[ipv4]", "[ipv6]") == redacted


def test_an_address_ending_an_accepted_findings_note_is_redacted(cat, tmp_path):
    from daprivacyscanner.report import export, export_all
    host = make_host(tmp_path)
    report = {"started": 1, "context": {"values": {}, "desktop": {"label": "GNOME"}},
              "results": {"auth.screen_lock": {"status": "fail", "effective_severity": 7, "kind": "finding",
                                               "is_finding": True, "summary": "", "evidence": [], "notes": []}}}
    accepted = {"auth.screen_lock": {"note": "Only used at 203.0.113.9.", "when": 1, "severity": 7}}
    for fmt in ("text", "json"):
        for out in (export(report, cat, fmt, host, True, accepted), export_all(report, cat, [], accepted, fmt, host, True)):
            assert "203.0.113.9" not in out and "Only used at [ipv4]." in out


# ------------------------------------------------------------------ 4: what the state folder holds, whole files

def online_result(cat, host, check_id, fake, settings=None, **ctx):
    from daprivacyscanner.runner import Runner
    from test_online import run
    o = run(cat, check_id, host, fake, settings, **ctx)
    return Runner(cat, host).run_check(load_all()[check_id](cat[check_id]), make_scan(host, **ctx), given=o).to_dict()


def state_folder(host):
    """Everything the app keeps between runs, as text."""
    root = host.home / ".local/state/daprivacyscanner"
    return "\n".join(p.read_text() for p in root.rglob("*") if p.is_file())


def saved(host, report):
    """The report saved, then what the next start shows of it."""
    from daprivacyscanner.history import LastReport
    from daprivacyscanner.paths import PathResolver
    last = LastReport(PathResolver(host.home, host.environ))
    last.save({"started": 1, "context": {"values": {}}, **report})
    return last.load()


def test_addresses_an_online_test_puts_in_words_arent_saved(cat, tmp_path):
    from daprivacyscanner.history import ADDRESS_NOT_KEPT
    from test_online import FakeNet, exit_net, lan_host
    from daprivacyscanner.network import Listener
    host = lan_host(tmp_path)
    disagree = online_result(cat, host, "net.vpn_exit", exit_net("198.51.100.7", v4b="203.0.113.9"))
    unnamed = online_result(cat, host, "net.vpn_exit", exit_net("198.51.100.8"))
    assert "198.51.100.7" in disagree["summary"] and "203.0.113.9" in disagree["summary"]     # shown, not saved
    host6 = make_host(tmp_path / "six", files={
        "/proc/net/if_inet6": "20010db8000000010000000000000007 02 40 00 00     eth0\n"})
    reachable = online_result(cat, host6, "net.ipv6_reachable", FakeNet(), ipv6_global=True, listeners=[
        Listener("tcp", "[::]", 22, "sshd")])
    assert "2001:db8:0:1::7" in reachable["notes"][0]["text"]
    for r in (disagree, unnamed, reachable):
        back = saved(host, {"results": {r["id"]: r}})
        kept = state_folder(host)
        assert not any(a in kept for a in ("198.51.100", "203.0.113", "2001:db8"))
        assert ADDRESS_NOT_KEPT in str(back) or "not kept between runs" in str(back)
        assert back["not_kept"] == [f"the addresses {r['id']} saw"]
        assert [n["title"] for n in back["results"][r["id"]]["notes"]].count("Not kept between runs") == 1


OPEN_NET = {"type": "802-11-wireless", "connection.id": "Orchid Partners", "connection.autoconnect": "yes"}


def wifi_host(tmp_path, **more):
    from fakes import FakeNmcli
    host = make_host(tmp_path)
    nm = FakeNmcli({"u1": {**OPEN_NET, **more}})
    host.runner.handlers["nmcli"] = nm
    return host, nm


def test_a_network_changed_back_is_named_on_the_page_and_never_saved(cat, tmp_path):
    host, nm = wifi_host(tmp_path)
    plan, res, log = run_fix(cat, host, "net.open_autoconnect")
    assert res.ok and nm.connections["u1"]["connection.autoconnect"] == "no"
    log.set_outcome(res.entry_id, {"status": "pass", "effective_severity": 0})
    nm.connections["u1"]["connection.autoconnect"] = "yes"
    [u] = log.undone({"net.open_autoconnect": {"status": "fail", "effective_severity": 4}}, {}, host)
    assert u["changed_back"] == ["Orchid Partners: connection.autoconnect is yes again (the fix set no)"]
    back = saved(host, {"results": {}, "undone": [u]})
    assert back["undone"][0]["changed_back"] == ["Saved connection: connection.autoconnect is yes again (the fix set no)"]
    assert "Orchid" not in state_folder(host)


def test_a_step_under_way_or_failed_leaves_no_network_name_in_history(cat, tmp_path):
    from fakes import fail
    host, nm = wifi_host(tmp_path)
    seen = []

    def nmcli(argv):
        if argv[1:3] == ["connection", "modify"] or tuple(argv[1:3]) == ("connection", "modify"):
            seen.append(state_folder(host))                 # what a power cut now would leave on the disk
            if len(seen) == 2:
                return fail("Error: Failed to modify connection 'Orchid Partners': Insufficient privileges")
        return nm(argv)
    host.runner.handlers["nmcli"] = nmcli
    from daprivacyscanner.fix import FixPlan, NmSet
    log = UndoLog(host.home / ".local/state/daprivacyscanner")
    plan = FixPlan("net.open_autoconnect", "t", [NmSet("u1", "Orchid Partners", "connection.autoconnect", "no"),
                                                 NmSet("u1", "Orchid Partners", "ipv6.ip6-privacy", "2")])
    assert "Orchid Partners" in plan.dry_run()              # the user sees which network
    res = apply_plan(plan, host, log)
    assert not res.ok and "Insufficient privileges" in res.error
    [entry] = log.entries()
    assert entry["failed_step"] == "nmcli connection modify u1 ipv6.ip6-privacy 2" and entry["records"][0]["reverted"]
    assert "nmcli connection modify u1" in seen[0] and "Orchid" not in "".join([*seen, state_folder(host)])


def test_a_hidden_networks_option_leaves_no_name_in_history(cat, tmp_path):
    from daprivacyscanner.runner import _stamp
    from test_guides import apply, build, options
    host, nm = wifi_host(tmp_path, **{"802-11-wireless.hidden": "yes"})
    guide = build(cat, host, "net.hidden_ssid")
    _stamp(guide)                                           # as the runner does before the guide is shown
    log, res = apply(host, options(guide)["Orchid Partners: stop probing for it"])
    assert res.ok and nm.connections["u1"]["802-11-wireless.hidden"] == "no"
    [entry] = log.entries()
    assert entry["title"] == entry["via"]["option"] == "Stop probing for a hidden network"
    assert "Orchid" not in log.file.read_text()
    # History looks the name up as it is shown
    assert "Orchid Partners" in UndoLog.summary(entry, host)["steps"][0]["text"]


def test_names_an_older_version_saved_are_taken_out(cat, tmp_path):
    import json
    from daprivacyscanner.history import LastReport
    from daprivacyscanner.paths import PathResolver
    host = make_host(tmp_path)
    folder = host.home / ".local/state/daprivacyscanner"
    folder.mkdir(parents=True)
    step = "nmcli connection modify u1 connection.autoconnect no   (Orchid (guest) Partners)"
    entry = {"id": "e1", "check_id": "net.open_autoconnect", "title": "Stop open networks", "applied": 1, "state": "failed",
             "records": [{"kind": "pending", "step_kind": "nmcli", "text": step}], "failed_step": step,
             "error": "nmcli … failed: Error: Failed to modify connection 'Orchid Partners': Insufficient privileges"}
    hidden = {"id": "e2", "check_id": "net.hidden_ssid", "title": "Orchid: stop probing for it", "applied": 1,
              "state": "applied", "records": [], "via": {"guide": "g", "step": 1, "option": "Orchid: stop probing for it"}}
    (folder / "undo.json").write_text(json.dumps({"version": 1, "entries": [entry, hidden]}))
    log = UndoLog(folder)
    assert log.forget_names() == 2 and log.forget_names() == 0
    assert "Orchid" not in state_folder(host) and "Insufficient privileges" in log.get("e1")["error"]
    assert log.get("e1")["failed_step"] == "nmcli connection modify u1 connection.autoconnect no"
    (folder / "last-report.json").write_text(json.dumps({
        "started": 1, "context": {"values": {}}, "not_kept": ["the entries of app.login_items"], "undone": [
            {"check_id": "net.open_autoconnect", "title": "t", "changed_back": [
                "Orchid: a Partners: connection.autoconnect is yes again (the fix set no)", "~/conf was edited since"]}],
        "results": {"net.vpn_exit": {"status": "unknown", "summary": "gave different answers (198.51.100.7 and 203.0.113.9)"},
                    "net.ipv6_privacy": {"status": "fail", "no_fix": "netplan-wlp2s0-Orchid is set up by netplan, …"},
                    "net.dns_unencrypted": {"status": "fail", "summary": "Lookups go to 9.9.9.9 in the clear."}}}))
    last = LastReport(PathResolver(host.home, host.environ))
    r = last.load()
    kept = state_folder(host)
    assert "Orchid" not in kept and "198.51.100.7" not in kept and "203.0.113.9" not in kept
    assert r["undone"][0]["changed_back"] == ["Saved connection: connection.autoconnect is yes again (the fix set no)",
                                              "~/conf was edited since"]
    assert "9.9.9.9" in r["results"]["net.dns_unencrypted"]["summary"]              # a setting a scan read, not a test
    before = last.file.stat().st_mtime_ns
    assert last.load() == r and last.file.stat().st_mtime_ns == before


# ------------------------------------------------------------------ 5: Podman is never asked over its connection

PODMAN = "podman version 5.6.2\n"
ROOT_CONMON = {"/proc/4242/status": "Name:\tconmon\nUid:\t0\t0\t0\t0\n"}


def podman_host(tmp_path, shim=True, commands=None, **kw):
    """`docker` is Podman's shim (or only podman is installed), and a remote connection is configured: every podman
    command but --version would go there."""
    return make_host(tmp_path, installed=("podman",), env={"CONTAINER_HOST": "tcp://203.0.113.9:8080"},
                     commands={**({("docker", "--version"): PODMAN} if shim else {}), **(commands or {})}, **kw)


def asked_containers(host):
    return [c for c in host.runner.calls if c[0] in ("docker", "podman")]


@pytest.mark.parametrize("shim", [True, False])
@pytest.mark.parametrize("files, status, containers", [
    ({"/proc/1/status": "Name:\tsystemd\nUid:\t0\t0\t0\t0\n"}, Status.PASS, "none"),
    (ROOT_CONMON, Status.UNKNOWN, "yes"),
    ({"/proc/mounts": "proc /proc proc rw,nosuid,hidepid=invisible 0 0\n", "/proc/77/status": "Name:\tbash\nUid:\t1000\n"},
     Status.UNKNOWN, "unknown"),
])
def test_podman_is_judged_from_this_computers_processes(cat, tmp_path, shim, files, status, containers):
    host = podman_host(tmp_path, shim, files=files)
    o = detect(cat, "net.docker_bypass", make_scan(host))
    assert o.status is status and ev(o)["Containers running as root"] == containers
    assert asked_containers(host) in ([], [("docker", "--version")])


@pytest.mark.parametrize("shim", [True, False])
def test_the_open_ports_check_asks_podman_nothing_and_never_says_its_ports_are_blocked(cat, tmp_path, shim):
    """The other caller (docker_published). With containers running as root, a port the firewall seems to block may
    be one Podman forwards past it: it was "Blocked by ufw"."""
    from daprivacyscanner.network import Listener
    from test_network_reachable import FakePrivileged, exposed
    for root in (False, True):
        host = podman_host(tmp_path / str(root), shim, {("systemctl", "is-active", "ufw"): "active\n"}, files={
            "/etc/ufw/ufw.conf": "ENABLED=yes\n", "/proc/1/status": "Name:\tsystemd\nUid:\t0\n", **(ROOT_CONMON if root else {})})
        host.privileged = FakePrivileged(ufw="Status: active\nDefault: deny (incoming), allow (outgoing)\n\n"
                                             "To  Action  From\n--  ------  ----\n")
        ls = [Listener("tcp", "0.0.0.0", 8080), Listener("tcp", "0.0.0.0", 4000, "node")]
        o = detect(cat, "net.exposed_services", make_scan(host, listeners=ls, exposed_services=exposed()))
        assert o.findings == {"firewall_blocks_exposed": None if root else True}
        assert "4000" in ev(o)["Blocked by ufw"] and ("8080" in ev(o)["Blocked by ufw"]) is not root
        assert asked_containers(host) in ([], [("docker", "--version")])


# ------------------------------------------------------------------ 6: the app's own opt-outs aren't the user's

def sealed_scan(tmp_path, env):
    """tel.devtools in a process of its own that starts as every run does, with the real seal(): its result, what its
    fix would write, and the environment the programs it runs get. The .NET SDK and Next.js are "installed"."""
    import json
    import subprocess
    import sys
    from pathlib import Path
    src, home = Path(__file__).parents[1] / "src", tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    code = f"""
import sys; sys.path[:0] = [{str(src)!r}, {str(Path(__file__).parent)!r}]
from daprivacyscanner.no_telemetry import seal
seal()
import json, os
from pathlib import Path
from daprivacyscanner import catalogue
from daprivacyscanner.checks import load_all
from daprivacyscanner.host import Host
from conftest import FakeRunner, make_scan
host = Host.local()
child = host.run(sys.executable, "-I", "-c", "import os; print(os.environ.get('DOTNET_CLI_TELEMETRY_OPTOUT'))").stdout.strip()
host.runner = FakeRunner({{"dotnet --list-sdks": "10.0.100 [/usr/share/dotnet/sdk]\\n"}}, ("next",))
host.root = Path({str(tmp_path / "root")!r})
check = load_all()["tel.devtools"](catalogue.load(Path({str(src.parent)!r}) / catalogue.CATALOGUE_NAME)["tel.devtools"])
scan = make_scan(host)
o = check.detect(scan)
plan = check.plan_fix(scan, o)
print(json.dumps([o.status.value, {{e.label: e.value for e in o.evidence}}, plan.dry_run() if plan else "", child,
                  os.environ["DO_NOT_TRACK"]]))
"""
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60, cwd=tmp_path,
                       env={"HOME": str(home), "PATH": "/usr/bin:/bin", **env})
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def test_the_apps_own_telemetry_opt_outs_never_count_as_the_users(tmp_path):
    status, evidence, dry_run, child, sealed = sealed_scan(tmp_path, {})
    assert status == "fail" and evidence[".NET SDK"].endswith("not set") and evidence["Next.js"].endswith("not set")
    assert "DO_NOT_TRACK" not in evidence
    assert "DOTNET_CLI_TELEMETRY_OPTOUT=1" in dry_run and "NEXT_TELEMETRY_DISABLED=1" in dry_run
    assert child == sealed == "1"                   # the app, and what it runs for its work, stay opted out


def test_the_users_own_opt_outs_are_read_as_they_set_them(tmp_path):
    status, evidence, dry_run, child, _ = sealed_scan(tmp_path, {
        "DOTNET_CLI_TELEMETRY_OPTOUT": "true", "NEXT_TELEMETRY_DISABLED": "0", "DO_NOT_TRACK": "1"})
    assert status == "fail" and evidence["DO_NOT_TRACK"] == "1"
    assert evidence[".NET SDK"].endswith("=1 set") and evidence["Next.js"].endswith("not set")
    assert "NEXT_TELEMETRY_DISABLED=1" in dry_run and "DOTNET" not in dry_run and child == "1"
    status, *_ = sealed_scan(tmp_path, {"DOTNET_CLI_TELEMETRY_OPTOUT": "1", "NEXT_TELEMETRY_DISABLED": "1"})
    assert status == "pass"


# ------------------------------------------------------------------ 7: a saved network is read whole, or not at all

SAVED_CHECKS = ("net.open_autoconnect", "net.hidden_ssid", "net.mac_permanent", "net.wifi_history", "net.ipv6_privacy",
                "net.hostname_broadcast")
IPV6 = {"/proc/sys/net/ipv6/conf/default/use_tempaddr": "2\n", "/sys/class/net/wlan0/device/vendor": "x",
        "/proc/sys/kernel/hostname": "t14-7q2\n"}
NM_CONFIG = {"NetworkManager --version": "1.58.1\n", "NetworkManager --print-config":
             "[connection]\nwifi.cloned-mac-address=stable\nipv4.dhcp-send-hostname=0\nipv6.dhcp-send-hostname=0\n"}


def fine_network(name):
    """A saved network none of the checks above has anything against."""
    import time
    return {"type": "802-11-wireless", "connection.id": name, "connection.timestamp": str(int(time.time())),
            "802-11-wireless-security.key-mgmt": "sae", "802-11-wireless.cloned-mac-address": "stable",
            "ipv6.ip6-privacy": "2", "ipv4.dhcp-send-hostname": "no", "ipv6.dhcp-send-hostname": "no"}


def nm_host(tmp_path, *names, **more):
    from fakes import FakeNmcli
    host = make_host(tmp_path, files=IPV6, commands=NM_CONFIG)
    nm = FakeNmcli({f"u{i}": {**fine_network(n), **more} for i, n in enumerate(names or ("Home",))})
    host.runner.handlers["nmcli"] = nm
    return host, nm


def answers(host, nm, change):
    """nmcli's answers about u0 go through `change`."""
    def run(argv):
        r = nm(argv)
        return change(r) if argv[-1] == "u0" and "show" in argv else r
    host.runner.handlers["nmcli"] = run


def timed_out(r):
    from daprivacyscanner.host import TIMED_OUT, CommandResult
    return CommandResult(r.argv, TIMED_OUT, "", "timed out")


def cut_short(r):
    from daprivacyscanner.host import CommandResult
    return CommandResult(r.argv, 0, r.stdout[:-3])


def without_its_end(r):
    from daprivacyscanner.host import CommandResult
    return CommandResult(r.argv, 0, "".join(r.stdout.splitlines(True)[:-2]))


def test_a_setting_without_a_line_never_takes_anothers_value(cat, tmp_path):
    """An open network has no security setting, and nmcli prints no line for it: "yes" (it connects by itself) was
    read as its key management, so no open network was ever found (NetworkManager 1.46, 1.54 and 1.58)."""
    from daprivacyscanner.nm import nm_get
    host, nm = nm_host(tmp_path)
    del nm.connections["u0"]["802-11-wireless-security.key-mgmt"]
    assert nm(["nmcli", "-g", "802-11-wireless-security.key-mgmt,connection.autoconnect", "connection", "show", "u0"]
              ).stdout == "yes\n"
    assert nm_get(host, "u0", "802-11-wireless-security.key-mgmt", "connection.autoconnect") == {
        "802-11-wireless-security.key-mgmt": "", "connection.autoconnect": "yes", "connection.id": "Home"}
    o = detect(cat, "net.open_autoconnect", make_scan(host))
    assert o.status is Status.FAIL and ev(o)["Open network that reconnects by itself"] == "Home"


def test_a_networks_name_sets_nothing(cat, tmp_path):
    """Whoever runs a hotspot names it, and nmcli 1.58 prints the name's own newlines."""
    from daprivacyscanner.nm import nm_get
    name = "Cafe\nconnection.autoconnect:no\n802-11-wireless-security.key-mgmt:sae\nconnection.uuid:u0\nconnection.id:x"
    host, nm = nm_host(tmp_path, name)
    del nm.connections["u0"]["802-11-wireless-security.key-mgmt"]
    v = nm_get(host, "u0", "connection.autoconnect", "802-11-wireless-security.key-mgmt")
    assert v["connection.autoconnect"] == "yes" and v["802-11-wireless-security.key-mgmt"] == ""
    assert v["connection.id"].startswith("Cafe connection.autoconnect:no ") and "\n" not in v["connection.id"]
    assert detect(cat, "net.open_autoconnect", make_scan(host)).status is Status.FAIL


@pytest.mark.parametrize("change", [timed_out, cut_short, without_its_end])
@pytest.mark.parametrize("check_id", SAVED_CHECKS)
def test_a_saved_network_that_couldnt_be_read_is_never_a_pass(cat, tmp_path, check_id, change):
    host, nm = nm_host(tmp_path, "Home", "Office")
    assert detect(cat, check_id, make_scan(host)).status is Status.PASS
    answers(host, nm, change)
    o = detect(cat, check_id, make_scan(host))
    assert o.status is Status.UNKNOWN and "couldn't be read" in o.summary
    assert any("couldn't be read" in n.title for n in o.notes)


def test_a_network_deleted_during_the_scan_isnt_one_that_couldnt_be_read(cat, tmp_path):
    from daprivacyscanner.host import CommandResult
    host, nm = nm_host(tmp_path, "Home", "Office")
    answers(host, nm, lambda r: CommandResult(r.argv, 10, "", "Error: u0 - no such connection profile."))
    for check_id in SAVED_CHECKS:
        assert detect(cat, check_id, make_scan(host)).status is Status.PASS


@pytest.mark.parametrize("check_id, problem", [
    ("net.open_autoconnect", {"802-11-wireless-security.key-mgmt": ""}), ("net.hidden_ssid", {"802-11-wireless.hidden": "yes"}),
    ("net.mac_permanent", {"802-11-wireless.cloned-mac-address": "permanent"}), ("net.wifi_history", {"connection.timestamp": "1"}),
    ("net.ipv6_privacy", {"ipv6.ip6-privacy": "0"}), ("net.hostname_broadcast", {"ipv4.dhcp-send-hostname": "yes"})])
def test_what_was_found_stays_beside_what_couldnt_be_read(cat, tmp_path, check_id, problem):
    from test_guides import build, options
    host, nm = nm_host(tmp_path, "Home", "Office", **problem)
    answers(host, nm, timed_out)
    o = detect(cat, check_id, make_scan(host))
    assert o.status in (Status.FAIL, Status.WARN) and o.partial and any("couldn't be read" in n.title for n in o.notes)
    if check_id in ("net.open_autoconnect", "net.ipv6_privacy"):
        plan, _ = planned(cat, host, check_id)
        plans = [plan]
    else:
        plans = list(options(build(cat, host, check_id)).values())
    changed = {a.uuid for p in plans for a in p.actions if a.kind == "nmcli"}
    assert changed == (set() if check_id == "net.wifi_history" else {"u1"})             # never the one not read
    if check_id != "net.wifi_history" and check_id != "net.mac_permanent" and check_id != "net.hidden_ssid":
        assert any("couldn't be read" in e for p in plans for e in p.side_effects)


@pytest.mark.parametrize("since", [
    {"802-11-wireless-security.key-mgmt": "sae"},           # given a password: not an open network any more
    {"connection.autoconnect": "no"},
])
def test_a_network_changed_since_the_fix_was_shown_is_left_alone(cat, tmp_path, since):
    host, nm = nm_host(tmp_path)
    del nm.connections["u0"]["802-11-wireless-security.key-mgmt"]
    plan, log = planned(cat, host, "net.open_autoconnect")
    nm.connections["u0"].update(since)
    now = dict(nm.connections["u0"])
    res = apply_plan(plan, host, log)
    assert not res.ok and "set differently since" in res.error and "Home" not in res.error
    assert nm.connections["u0"] == now and not log.entries()


@pytest.mark.parametrize("change", [timed_out, cut_short, without_its_end])
def test_a_network_that_cant_be_read_again_is_left_alone(cat, tmp_path, change):
    host, nm = nm_host(tmp_path)
    del nm.connections["u0"]["802-11-wireless-security.key-mgmt"]
    plan, log = planned(cat, host, "net.open_autoconnect")
    answers(host, nm, change)
    res = apply_plan(plan, host, log)
    assert not res.ok and "couldn't be read again" in res.error and not log.entries()
    assert nm.connections["u0"].get("connection.autoconnect", "yes") == "yes"


def test_every_nmcli_change_the_app_offers_is_checked_again_before_it_is_made(cat, tmp_path):
    from test_guides import build, options
    host, nm = nm_host(tmp_path, **{"802-11-wireless.hidden": "yes", "802-11-wireless.cloned-mac-address": "permanent",
                                    "ipv6.ip6-privacy": "0", "ipv4.dhcp-send-hostname": "yes"})
    del nm.connections["u0"]["802-11-wireless-security.key-mgmt"]
    plans = [planned(cat, host, c)[0] for c in ("net.open_autoconnect", "net.ipv6_privacy")]
    for c in ("net.hidden_ssid", "net.mac_permanent", "net.hostname_broadcast"):
        plans += options(build(cat, host, c)).values()
    steps = [a for p in plans for a in p.actions if a.kind == "nmcli"]
    assert {a.prop for a in steps} == {"connection.autoconnect", "ipv6.ip6-privacy", "802-11-wireless.hidden",
                                       "802-11-wireless.cloned-mac-address", "ipv4.dhcp-send-hostname"}
    assert all(a.seen and a.prop in a.seen and a.outdated(host) == "" for a in steps)


# ------------------------------------------------------------------ 8: sites a policy allows

FF_POLICIES = "/etc/firefox/policies/policies.json"
CHROME_POLICIES = "/etc/opt/chrome/policies/managed/corp.json"


def ff_policy(**permissions):
    import json
    return {FF_POLICIES: json.dumps({"policies": {"Permissions": permissions}})}


def test_sites_a_firefox_policy_allows_are_counted_and_never_named(cat, tmp_path):
    """Kept out of the profile's database (EXPIRE_POLICY), they were nowhere: with every other request blocked, the
    check passed. A site both allow is one."""
    from test_checks_telemetry_browser import firefox
    from test_site_permissions import CHECK, perms_db
    camera = {"Allow": ["https://meet.example", "https://MEET.example:443/", "https://meet.example:1234"],
              "Block": ["https://no.example"], "BlockNewRequests": True, "Locked": True}
    host = make_host(tmp_path, files=ff_policy(Camera=camera, Location={"Allow": ["https://maps.example/"]}))
    prof = firefox(host.home)
    o = detect(cat, CHECK, make_scan(host))
    assert o.status is Status.FAIL and "3 permissions" in o.summary and "set by a policy" in o.summary
    assert ev(o)["Firefox profile abcd.default-release"] == ("camera: 2 sites (by a policy), new requests blocked; "
                                                             "microphone: 0 sites; location: 1 site (by a policy)")
    perms_db(prof, [("https://meet.example", "camera", 1, 0, 0), ("https://own.example", "camera", 1, 0, 0)])
    o = detect(cat, CHECK, make_scan(host))
    assert "4 permissions" in o.summary and "3 of them set by a policy" in o.summary
    assert ev(o)["Firefox profile abcd.default-release"].startswith("camera: 3 sites (2 by a policy), new requests blocked")
    assert "example" not in o.summary + str(o.evidence) + str(o.notes) and o.findings == {"site_default_allow": False}


def test_an_unlocked_policys_default_gives_way_to_the_profiles(cat, tmp_path):
    from test_checks_telemetry_browser import firefox, pref
    from test_site_permissions import CHECK
    for locked in (False, True):
        host = make_host(tmp_path / str(locked), files=ff_policy(Camera={"BlockNewRequests": True, "Locked": locked}))
        firefox(host.home, prefs=pref("permissions.default.camera", 1))
        assert detect(cat, CHECK, make_scan(host)).status is (Status.PASS if locked else Status.FAIL)


@pytest.mark.parametrize("policy, summary, everyone", [
    ({"VideoCaptureAllowedUrls": ["https://meet.example/"], "AudioCaptureAllowedUrls": ["https://meet.example/", "https://[*.]b.example"],
      "VideoCaptureAllowed": False, "AudioCaptureAllowed": False, "DefaultGeolocationSetting": 2},
     "camera: 1 site (by a policy), new requests blocked; microphone: 2 sites (by a policy), new requests blocked; "
     "location: 0 sites, new requests blocked", False),
    ({"PreciseGeolocationAllowedForUrls": ["https://maps.example"], "DefaultGeolocationSetting": 2},
     "camera: 0 sites; microphone: 0 sites; location: 1 site (by a policy), new requests blocked", False),
    ({"PreciseGeolocationAllowedForUrls": ["*"]}, "camera: 0 sites; microphone: 0 sites; "
     "location: 1 site (by a policy), and every other site without asking", True),
    ({"VideoCaptureAllowedUrls": ["*"], "AudioCaptureAllowedUrls": "https://meet.example"}, None, False),   # not valid
])
def test_sites_a_chromium_policy_allows(cat, tmp_path, policy, summary, everyone):
    import json
    from test_checks_telemetry_browser import chrome
    from test_site_permissions import CHECK
    host = make_host(tmp_path, files={CHROME_POLICIES: json.dumps(policy)})
    (chrome(host.home).parent / "Last Version").write_text("159.0.0.0")
    o = detect(cat, CHECK, make_scan(host))
    assert o.status is (Status.FAIL if summary else Status.PASS) and o.findings == {"site_default_allow": everyone}
    if summary:
        assert ev(o)["Google Chrome, Default"] == summary and any("policy" in n.title for n in o.notes)
    assert "example" not in o.summary + str(o.evidence) + str(o.notes)


def test_a_site_both_chrome_and_its_policy_allow_is_one(cat, tmp_path):
    import json
    from test_checks_telemetry_browser import chrome
    from test_guides import build
    from test_site_permissions import CHECK
    host = make_host(tmp_path, files={CHROME_POLICIES: json.dumps({"VideoCaptureAllowedUrls": ["https://a.example"]})})
    chrome(host.home, prefs={"profile": {"content_settings": {"exceptions": {"media_stream_camera": {
        "https://a.example:443,*": {"setting": 1}, "https://b.example:443,*": {"setting": 1}}}}}})
    o = detect(cat, CHECK, make_scan(host))
    assert "2 permissions" in o.summary and "1 of them set by a policy" in o.summary
    text = build(cat, host, CHECK).steps[0].text
    assert "camera: 2 sites (1 by a policy)" in text and "only whoever looks after the file can" in text


# ------------------------------------------------------------------ 9: a file that can't be read is never a pass

def scanned(cat, host, *ids):
    """What the app itself would show: the runner's results."""
    from daprivacyscanner.runner import Runner
    return Runner(cat, host).scan(only=list(ids)).results


def cameras(home, name="Default", sites=1):
    import json
    from test_checks_telemetry_browser import chrome
    chrome(home, prefs={"profile": {"content_settings": {"exceptions": {"media_stream_camera": {
        f"https://s{i}.example:443,*": {"setting": 1} for i in range(sites)}}}}})
    prefs = home / ".config/google-chrome/Default/Preferences"
    if name != "Default":
        other = home / ".config/google-chrome" / name / "Preferences"
        other.parent.mkdir()
        other.write_text(json.dumps({}))
        return other
    return prefs


@skip_if_root
def test_chrome_settings_that_cant_be_read_dont_clear_a_finding(cat, tmp_path):
    host = make_host(tmp_path)
    prefs = cameras(host.home)
    for mode, status in ((0o600, Status.FAIL), (0, Status.UNKNOWN), (0o600, Status.FAIL)):
        prefs.chmod(mode)
        r = scanned(cat, host, "br.site_permissions")["br.site_permissions"]
        assert r.status is status
        assert ("Couldn't read the settings of Google Chrome, Default" in r.summary) is (mode == 0)


@skip_if_root
def test_what_another_profile_allows_stays_a_finding(cat, tmp_path):
    host = make_host(tmp_path)
    cameras(host.home, "Profile 1").chmod(0)
    o = detect(cat, "br.site_permissions", make_scan(host))
    assert o.status is Status.FAIL and o.partial and "1 permission " in o.summary
    assert ev(o)["Google Chrome, Profile 1"] == "couldn't be read" and "camera: 1 site" in ev(o)["Google Chrome, Default"]
    from test_guides import build
    assert "Google Chrome, Profile 1 (camera: ? sites" in build(cat, host, "br.site_permissions").steps[0].text


@skip_if_root
@pytest.mark.parametrize("check_id", ["br.history_retention", "br.tracking_protection", "br.webrtc", "br.https_only",
                                      "br.site_permissions", "br.extensions_broad", "br.vpn_extensions",
                                      "br.account_sync", "br.ad_features"])
def test_no_profile_check_takes_unread_settings_for_the_defaults(cat, tmp_path, check_id):
    """Read as empty they were a profile with every setting at its default: some checks passed it, and others made a
    finding of it."""
    from test_checks_telemetry_browser import chrome, firefox
    host = make_host(tmp_path)
    prof = firefox(host.home)
    (prof / "extensions.json").write_text("{}")
    chrome(host.home)
    for f in (prof / "prefs.js", prof / "extensions.json", host.home / ".config/google-chrome/Default/Preferences"):
        f.chmod(0)
    o = detect(cat, check_id, make_scan(host))
    assert o.status is Status.UNKNOWN and o.summary.startswith("Couldn't read the settings of")


@skip_if_root
def test_an_unread_file_in_the_home_is_never_a_pass_in_any_check(cat, tmp_path):
    """read_text says None for a missing file and for one it may not read, and dozens of checks take None for "nothing
    there": the runner tells them apart. ~/.python_history left by a program run with sudo, here ~/.config/rclone's."""
    import json
    host = make_host(tmp_path, home_files={".config/Code/User/settings.json": json.dumps({"telemetry.telemetryLevel": "off"})})
    settings = host.home / ".config/Code/User/settings.json"
    r = scanned(cat, host, "tel.devtools")["tel.devtools"]
    assert r.status is Status.PASS and not r.partial
    host.home.joinpath(".profile").write_text("export X=1\n")
    host.home.joinpath(".profile").chmod(0)
    r = scanned(cat, host, "tel.devtools")["tel.devtools"]
    assert r.status is Status.UNKNOWN and r.partial and "1 file this looks in couldn't be read" in r.summary
    assert ("Couldn't be read", "~/.profile") in [(e.label, e.value) for e in r.evidence]
    settings.write_text("{}")                                       # a finding stays one, said to be partial
    r = scanned(cat, host, "tel.devtools")["tel.devtools"]
    assert r.status is Status.FAIL and r.partial and any("couldn't be read" in n.title for n in r.notes)


@skip_if_root
@pytest.mark.parametrize("check_id,folder,files,status", [
    ("desk.thumbnails", ".cache/thumbnails", ("normal/a.png",), Status.WARN),       # for a cache on the disk at all
    ("enc.trash", ".local/share/Trash", ("files/letter.odt",), Status.UNKNOWN),
    ("app.pdf_readers", ".local/share/okular", ("docdata/1.xml",), Status.UNKNOWN),
    ("app.cups_spool", "", (), None),
])
def test_a_folder_in_the_home_that_cant_be_opened_is_never_an_empty_one(cat, tmp_path, check_id, folder, files, status):
    """A program run with sudo leaves ~/.cache/thumbnails root's alone: opened by nobody else, it isn't empty."""
    host = make_host(tmp_path, env={"XDG_CURRENT_DESKTOP": "GNOME"}, home_files={f"{folder}/{f}": "x" for f in files})
    if not folder:                                                  # a check that never asked for it is as it was
        private = host.home / "private"
        private.mkdir(mode=0)
        assert not scanned(cat, host, check_id)[check_id].partial
        private.chmod(0o700)                                        # pytest can't delete one it can't open
        return
    shut = host.home / folder
    shut.chmod(0)
    try:
        r = scanned(cat, host, check_id)[check_id]
    finally:
        shut.chmod(0o700)
    assert r.status is status and r.partial and any(n.title.startswith("1 folder in your home") for n in r.notes)
    assert status is Status.WARN or "1 folder this looks in couldn't be read" in r.summary
    assert ("Couldn't be read", f"~/{folder}") in [(e.label, e.value) for e in r.evidence]


@skip_if_root
def test_a_folder_shut_deep_inside_one_a_check_walks_is_left_out_without_a_word(tmp_path):
    """Rootless Podman's containers hold folders of other user ids: their owner's business, and no news."""
    from daprivacyscanner.checks._util import collecting_unread, files_under, tally
    (tmp_path / "store/overlay/x").mkdir(parents=True)
    (tmp_path / "store/a").write_text("a")
    (tmp_path / "store/overlay/x").chmod(0)
    with collecting_unread(tmp_path) as unread:
        assert tally(tmp_path / "store").files == 1 and files_under(tmp_path / "store")[0] == [tmp_path / "store/a"]
        assert unread.asked == unread.passed == []
        tally(tmp_path / "store/overlay/x"), files_under(tmp_path / "store/overlay/x")
        assert unread.asked == [tmp_path / "store/overlay/x"] and not unread.passed        # asked for by name, and once
    with collecting_unread(tmp_path / "home") as unread:
        tally(tmp_path / "store/overlay/x")
    assert unread.asked == unread.passed == []                          # not in the home
    (tmp_path / "store/overlay/x").chmod(0o700)


@skip_if_root
@pytest.mark.parametrize("check_id", ["auth.plaintext_credentials", "app.editor_residue"])
def test_a_shut_folder_met_on_a_walk_of_the_home_is_said_and_changes_nothing(cat, tmp_path, check_id):
    """A database container's data, in a project's folder, belongs to another account (seen on a lab machine's home)."""
    host = make_host(tmp_path, home_files={"Projects/shop/readme.md": "x", "Projects/shop/pgdata/PG_VERSION": "17"})
    shut = host.home / "Projects/shop/pgdata"
    shut.chmod(0)
    try:
        r = scanned(cat, host, check_id)[check_id]
    finally:
        shut.chmod(0o700)
    assert r.status is Status.PASS and not r.partial
    note, = [n for n in r.notes if "couldn't be opened" in n.title]
    assert note.title.startswith("1 folder ") and "~/Projects/shop/pgdata" in note.text


# ------------------------------------------------------------------ 10: Ubuntu Insights' consent, read as TOML

INSIGHTS = ".config/ubuntu-insights/linux-consent.toml"
SYSTEM_INSIGHTS = "/etc/ubuntu-insights/system-config.toml"


def insights_host(tmp_path, consent, system=None):
    return make_host(tmp_path, files={"/usr/lib/systemd/user/ubuntu-insights-upload.timer": "[Timer]\n",
                                      **({SYSTEM_INSIGHTS: system} if system is not None else {})},
                     home_files={INSIGHTS: consent} if consent is not None else {})


@pytest.mark.parametrize("consent, system, status", [
    ("consent_state = true\n", None, Status.FAIL),
    ('"consent_state" = true\n', None, Status.FAIL),                    # the same key, quoted
    ("consent_state=true # yes\n", "system_opt_out = false\n", Status.FAIL),
    ("Consent_State = true\n", None, Status.FAIL),                      # Go's toml takes it whatever its case
    ("consent_state = false\n", None, Status.PASS),
    ("[other]\nconsent_state = true\n", None, Status.PASS),             # another table's key: not this one
    ("# consent_state = true\n", None, Status.PASS),
    ('consent_state = "true"\n', None, Status.UNKNOWN),                 # not a boolean: the program refuses it
    ("consent_state = \n", None, Status.UNKNOWN),
    ("consent_state = true\n", "system_opt_out = true\n", Status.PASS),
    ("consent_state = true\n", '"system_opt_out" = true\n', Status.PASS),
    ("consent_state = true\n", "[x]\nsystem_opt_out = true\n", Status.FAIL),
    ("consent_state = true\n", "system_opt_out = 1\n", Status.UNKNOWN),
    ("consent_state = false\n", "system_opt_out = 1\n", Status.PASS),   # no consent, whatever the other says
    ('consent_state = "?"\n', "system_opt_out = true\n", Status.PASS),
])
def test_ubuntu_insights_settings_are_read_as_toml(cat, tmp_path, consent, system, status):
    o = detect(cat, "tel.crash_reporters", make_scan(insights_host(tmp_path, consent, system)))
    assert o.status is status, (o.summary, ev(o))
    assert any("Ubuntu Insights" in n.title for n in o.notes) is (status is Status.UNKNOWN)


@skip_if_root
@pytest.mark.parametrize("unread", [INSIGHTS, SYSTEM_INSIGHTS])
def test_ubuntu_insights_settings_that_cant_be_read(cat, tmp_path, unread):
    host = insights_host(tmp_path, "consent_state = true\n", "system_opt_out = false\n")
    (host.home / unread if unread is INSIGHTS else host.sys_path(unread)).chmod(0)
    o = detect(cat, "tel.crash_reporters", make_scan(host))
    assert o.status is Status.UNKNOWN and "couldn't be told" in o.summary
    host.sys_path("/etc/default").mkdir(parents=True)
    host.sys_path("/etc/popularity-contest.conf").write_text('PARTICIPATE="yes"\n')
    o = detect(cat, "tel.crash_reporters", make_scan(host))                 # another one's reporting stays a finding
    assert o.status is Status.FAIL and o.partial and "popularity-contest" in o.summary


# ------------------------------------------------------------------ 11: git's own order

@pytest.mark.parametrize("xdg, home, kind", [
    ("[user]\n\temail = 1+a@users.noreply.github.com\n", "[user]\n\temail = alice@example.org\n", "own"),
    ("[user]\n\temail = alice@example.org\n", "[user]\n\temail = 1+a@users.noreply.github.com\n", "noreply"),
    ("[user]\n\temail = alice@example.org", "[core]\n\teditor = vim\n", "own"),         # no newline at its end
    ("[core]\n\teditor = vim", "[user]\n\temail = alice@example.org", "own"),
    ("[user]\n\temail = alice@example.org\n", None, "own"),
    ("", '[User]\n\tEMail = "1+a@users.noreply.github.com" ; mine\n', "noreply"),
    ("", "[user] email = alice@example.org\n[user \"work\"]\n\temail = x@noreply.example\n", "own"),
    ("", "[user]\n\tname = Alice\n", None),
    ("[user]\n\temail = alice@example.org\n", "[user]\n\temail =\n", None),             # emptied: git asks for one
])
def test_the_global_git_email_is_the_one_git_uses(cat, tmp_path, xdg, home, kind):
    import re
    import shutil
    import subprocess
    from daprivacyscanner.checks.apps import git_email
    host = make_host(tmp_path, home_files={".config/git/config": xdg, **({".gitconfig": home} if home is not None else {})})
    assert git_email(make_scan(host)) == kind
    if shutil.which("git"):                             # and what git says of the same files, outside any repository
        said = subprocess.run(["git", "config", "--get", "user.email"], capture_output=True, text=True, timeout=20, cwd=host.home,
                              env={"HOME": str(host.home), "PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1",
                                   "GIT_CEILING_DIRECTORIES": str(tmp_path)}).stdout.strip()
        assert (None if not said else "noreply" if re.search("noreply", said) else "own") == kind


# ------------------------------------------------------------------ 12: Omarchy's clipboard list and $XDG_STATE_HOME

@pytest.mark.parametrize("files, counted", [
    ({".local/state/omarchy/clipboard-history.json": '[{"type": "text"}]'}, "1 file"),      # where 4.6.3 keeps it
    ({"elsewhere/omarchy/clipboard-history.json": '[{"type": "text"}]'}, "1 file"),
    ({".local/state/omarchy/clipboard-history.json": '[{"type": "text"}]',
      "elsewhere/omarchy/clipboard-images/a.png": "png"}, "2 files"),
    ({".local/state/omarchy/clipboard-history.json": "[]"}, None),
])
@pytest.mark.parametrize("moved", [True, False])
def test_omarchys_clipboard_list_is_found_wherever_the_state_folder_is(cat, tmp_path, files, counted, moved):
    from daprivacyscanner.model import Outcome
    if not moved:
        files = {k.replace("elsewhere/", ".local/state/"): v for k, v in files.items()}
    host = make_host(tmp_path, home_files=files)
    if moved:
        host.environ = {**host.environ, "XDG_STATE_HOME": str(host.home / "elsewhere")}
    o = detect(cat, "desk.clipboard_history", make_scan(host, desktop=("hyprland",)))
    if counted is None:
        assert o.status is Status.UNKNOWN
        return
    assert o.status is Status.FAIL and ev(o)["Omarchy's clipboard"].startswith(counted)     # each file once
    check = load_all()["desk.clipboard_history"](cat["desk.clipboard_history"])
    plan = check.plan_fix(make_scan(host, desktop=("hyprland",)), Outcome(Status.FAIL, "x"))
    assert sum("Omarchy's clipboard isn't cleared by this fix" in e for e in plan.side_effects) == 1
