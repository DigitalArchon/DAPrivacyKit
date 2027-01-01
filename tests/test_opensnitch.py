"""OpenSnitch, the outgoing firewall (net.outgoing_firewall): what the helper writes (rule files from its own lists,
one line of the daemon's settings, the log emptied), the window's settings changed one key at a time, the feature's
detection, and its guide applied and reverted, root steps through the real helper code against the fixture tree."""

import json
import os

import pytest
from fastapi.testclient import TestClient

from daprivacyscanner import helper, ini
from daprivacyscanner import opensnitch as osn
from daprivacyscanner.checks import load_all
from daprivacyscanner.checks.online import PHONE_HOME
from daprivacyscanner.fix import apply_plan, revert_entry
from daprivacyscanner.model import Status
from daprivacyscanner.privileged import FakePrivileged
from daprivacyscanner.server import create_app
from daprivacyscanner.undo import UndoLog

from conftest import detect, ev, make_host, make_scan
from fakes import FakeSystem

CONFIG_172 = """{
    "Server":
    {
        "Address":"unix:///tmp/osui.sock",
        "LogFile":"/var/log/opensnitchd.log"
    },
    "DefaultAction": "allow",
    "DefaultDuration": "once",
    "InterceptUnknown": false,
    "ProcMonitorMethod": "ebpf",
    "LogLevel": 2,
    "LogUTC": true,
    "Firewall": "nftables",
    "FwOptions": {
        "ConfigPath": "/etc/opensnitchd/system-fw.json",
        "QueueBypass": true
    },
    "Rules": {
        "Path": "/etc/opensnitchd/rules/",
        "EnableChecksums": false
    }
}
"""
# the window's settings as 1.7.2 writes them on its first start (tested)
WINDOW_172 = "[database]\nfile=file::memory:\njrnl_wal=false\ntype=0\n\n[global]\ndefault_action=0\ndefault_duration=6\n" \
             "default_target=0\ndefault_timeout=30\n\n[statsDialog]\ngeometry=@ByteArray(x)\n"
PROGRAMS = {"/usr/lib/systemd/systemd-resolved": "", "/usr/bin/NetworkManager": "", "/usr/bin/pacman": "",
            "/usr/lib/apt/methods/http": ""}


def installed_host(tmp_path, config=CONFIG_172, window=None, rules=(), running=False, files=None):
    fs = {"/usr/bin/opensnitchd": "", "/usr/bin/opensnitch-ui": "", "/usr/lib/systemd/system/opensnitchd.service": "",
          "/usr/lib/python3.14/site-packages/opensnitch/version.py": "version = '1.7.2'\n",
          "/var/log/opensnitchd.log": "", **PROGRAMS, **(files or {})}
    if config is not None:
        fs["/etc/opensnitchd/default-config.json"] = config
    for name in rules:
        fs[f"/etc/opensnitchd/rules/{name}.json"] = "{}"
    if running:
        fs["/proc/4242/comm"] = "opensnitch-ui\n"
    host = make_host(tmp_path, files=fs, home_files={".config/opensnitch/settings.conf": window} if window else None,
                     links={"/usr/lib/apt/methods/https": "http", "/usr/sbin": "bin"})
    (host.root / "etc/opensnitchd/rules").mkdir(parents=True, exist_ok=True)
    return host


@pytest.fixture
def system(monkeypatch):
    s = FakeSystem(units={"opensnitchd.service": ["enabled", "active"]})
    monkeypatch.setattr(helper, "RUN", s)
    return s


def rooted(host, system, monkeypatch):
    monkeypatch.setattr(helper, "ROOT", str(host.root))
    host.privileged = FakePrivileged()
    host.runner.handlers["systemctl"] = system.handler
    return host


def call(action, **args):
    reply = helper.handle(json.dumps({"id": 1, "action": action, "args": args}))
    if not reply["ok"]:
        raise helper.Refused(reply["error"])
    return reply["result"]


def guide(cat, host, **kw):
    check = load_all()["net.outgoing_firewall"](cat["net.outgoing_firewall"])
    scan = make_scan(host, **kw)
    return check.plan_guide(scan, check.detect(scan))


def step(g, title):
    return next(s for s in g.steps if s.title.startswith(title))


# ------------------------------------------------------------------ the helper

def test_starter_rules_from_the_helpers_own_lists(tmp_path, system, monkeypatch):
    host = rooted(installed_host(tmp_path), system, monkeypatch)
    r = call("opensnitch_rules", set="starter")
    rules = host.root / "etc/opensnitchd/rules"
    allow = json.loads((rules / "000-daprivacyscanner-allow-system.json").read_text())
    deny = json.loads((rules / "000-daprivacyscanner-deny-telemetry.json").read_text())
    # each program by its real path (links resolved, as /proc/PID/exe names it), each once
    assert allow["operator"]["data"] == ("^(/usr/lib/systemd/systemd-resolved|/usr/bin/NetworkManager|"
                                         "/usr/lib/apt/methods/http|/usr/bin/pacman|Kernel connection)$")
    assert allow["action"] == "allow" and allow["precedence"] is False and allow["duration"] == "always"
    assert deny["action"] == "deny" and deny["operator"]["operand"] == "dest.host"
    assert r"incoming\.telemetry\.mozilla\.org" in deny["operator"]["data"] and r".+\.p3a\.brave\.com" in deny["operator"]["data"]
    assert ["systemctl", "try-restart", "opensnitchd.service"] in system.calls
    assert call("revert", change_id=r["change_id"])["ok"] and not list(rules.iterdir())


def test_rule_sets_are_named_never_sent(tmp_path, system, monkeypatch):
    rooted(installed_host(tmp_path), system, monkeypatch)
    with pytest.raises(helper.Refused, match="unknown rule set"):
        call("opensnitch_rules", set="../../etc/shadow")
    with pytest.raises(helper.Refused, match="unknown rule set"):
        call("opensnitch_rules")
    # what the request carries besides the set's name is never used: the rules come from the helper's lists
    r = call("opensnitch_rules", set="connectivity", hosts=["example.com"])
    assert "example" not in json.dumps([json.loads(c) for c in helper.opensnitch_rule_files("connectivity").values()])
    assert r["changed"]


def test_rules_refused_where_opensnitch_isnt_installed(tmp_path, system, monkeypatch):
    rooted(make_host(tmp_path), system, monkeypatch)
    with pytest.raises(helper.Refused, match="isn't installed"):
        call("opensnitch_rules", set="connectivity")


def test_rule_regexps_match_what_they_name():
    import re
    for which, names in (("starter", [h for h, _ in helper.OPENSNITCH_TELEMETRY]),
                         ("connectivity", [h for h, _ in helper.OPENSNITCH_CONNECTIVITY])):
        files = helper.opensnitch_rule_files(which, root="/nonexistent")
        rule = next(json.loads(c) for p, c in files.items() if "deny" in p)
        pattern = re.compile(rule["operator"]["data"])
        for name in names:
            assert pattern.match("x" + name if name.startswith(".") else name)
        assert not pattern.match("example.com") and not pattern.match("telemetry.mozilla.org.evil.example")


def test_blocked_hosts_are_the_traffic_tests_phone_home_hosts():
    known = {name: check for name, _, check in PHONE_HOME}
    assert all(h in known and known[h] != "net.connectivity_check" for h, _ in helper.OPENSNITCH_TELEMETRY)
    assert all(known.get(h) == "net.connectivity_check" for h, _ in helper.OPENSNITCH_CONNECTIVITY)


def test_log_level_changed_on_its_own_line(tmp_path, system, monkeypatch):
    host = rooted(installed_host(tmp_path), system, monkeypatch)
    r = call("edit_config", target="opensnitch", values={"LogLevel": "3"})
    f = host.root / "etc/opensnitchd/default-config.json"
    assert f.read_text() == CONFIG_172.replace('"LogLevel": 2,', '"LogLevel": 3,')
    assert ["systemctl", "try-restart", "opensnitchd.service"] in system.calls
    assert call("revert", change_id=r["change_id"])["ok"] and f.read_text() == CONFIG_172


def test_default_action_and_a_missing_key(tmp_path, system, monkeypatch):
    host = rooted(installed_host(tmp_path, config='{"DefaultAction": "allow",\n "Firewall": "iptables"}\n'), system,
                  monkeypatch)
    call("edit_config", target="opensnitch", values={"DefaultAction": "deny", "LogLevel": "3"})
    data = json.loads((host.root / "etc/opensnitchd/default-config.json").read_text())
    assert data == {"DefaultAction": "deny", "Firewall": "iptables", "LogLevel": 3}


def test_logging_is_never_made_worse(tmp_path, system, monkeypatch):
    rooted(installed_host(tmp_path), system, monkeypatch)
    for level in ("0", "1", "3\n", "3, \"x\": 1"):
        with pytest.raises(helper.Refused, match="aren't allowed"):
            call("edit_config", target="opensnitch", values={"LogLevel": level})
    with pytest.raises(helper.Refused, match="aren't allowed"):
        call("edit_config", target="opensnitch", values={"Server": "x"})


def test_log_emptied_and_rotated_copies_deleted(tmp_path, system, monkeypatch):
    host = rooted(installed_host(tmp_path, files={
        "/var/log/opensnitchd.log": "Saved new rule: deny if dest.host is 'example.org'\n",
        "/var/log/opensnitchd.log.1": "x", "/var/log/opensnitchd.log.2.gz": "x", "/var/log/syslog": "keep"}), system,
        monkeypatch)
    os.symlink("/etc/shadow", host.root / "var/log/opensnitchd.log.3")
    r = call("clear_opensnitch_log")
    log = host.root / "var/log"
    assert r["emptied"] == 1 and r["deleted"] == 2 and (log / "opensnitchd.log").read_text() == ""
    assert sorted(p.name for p in log.iterdir()) == ["opensnitchd.log", "opensnitchd.log.3", "syslog"]
    empty, delete = helper._opensnitch_log_commands()
    assert r["ran"] == [empty, delete]
    (log / "opensnitchd.log").write_text("x")
    assert call("clear_opensnitch_log")["ran"] == [empty], "no copies were there: none is said to have been deleted"


# ------------------------------------------------------------------ the window's settings, one key at a time

def test_qsettings_set():
    text = "[global]\ndefault_action=0\ndefault_timeout=30\n\n[statsDialog]\ngeometry=@ByteArray(x)\n"
    assert ini.qsettings_set(text, "global", "default_action", "1") == text.replace("default_action=0", "default_action=1")
    added = ini.qsettings_set(text, "global", "default_duration", "6")
    assert added == text.replace("default_timeout=30\n", "default_timeout=30\ndefault_duration=6\n")
    assert ini.qsettings_set(text, "database", "type", "0").endswith("geometry=@ByteArray(x)\n\n[database]\ntype=0\n")
    assert ini.qsettings_set(None, "global", "default_action", "1") == "[global]\ndefault_action=1\n"
    assert ini.qsettings_set("[global]\ndefault_action=1\n", "global", "default_action", None) == ""
    assert ini.qsettings_set(text, "global", "nothing", None) == text


# ------------------------------------------------------------------ the feature

def test_not_installed(cat, tmp_path):
    o = detect(cat, "net.outgoing_firewall", make_scan(make_host(tmp_path)))
    assert o.status is Status.WARN and o.summary.startswith("Not set up") and [n.kind for n in o.notes] == ["info"]


def test_installed_but_not_running(cat, tmp_path, system):
    system.units["opensnitchd.service"] = ["disabled", "inactive"]
    host = installed_host(tmp_path)
    host.runner.handlers["systemctl"] = system.handler
    o = detect(cat, "net.outgoing_firewall", make_scan(host))
    assert o.status is Status.WARN and "isn't running" in o.summary
    assert ev(o)["Version"] == "1.7.2" and ev(o)["Daemon"] == "not running, doesn't start at boot"


def test_allow_mode_is_warned_about_with_the_log(cat, tmp_path, system):
    # the two loopback rules upstream's package comes with (1.8.0) aren't the user's own
    host = installed_host(tmp_path, window=WINDOW_172, running=True,
                          rules=["deny-always-simple-www-secret-example-org", "000-allow-localhost", "000-allow-localhost6"])
    host.runner.handlers["systemctl"] = system.handler
    o = detect(cat, "net.outgoing_firewall", make_scan(host))
    assert o.status is Status.WARN and "allow mode" in o.summary
    assert [n.title for n in o.notes if n.kind == "risk"] == ["Allow mode", "Your answers are written to a log"]
    e = ev(o)
    # the window's 0 is deny; the daemon's allow applies while it isn't running: allow mode either way
    assert e["A question nobody answers"] == "deny" and e["A connection while the window isn't running"] == "allow"
    # and says which of the two lets connections through: a question left unanswered is denied here
    assert "what you don't answer for is let through" not in o.summary
    assert "window's default (deny now)" in o.notes[0].text and "daemon's default (allow now)" in o.notes[0].text
    assert e["Rules of your own"] == 1 and e["Log level"] == 2
    assert "secret" not in json.dumps([x.to_dict() for x in o.evidence] + [n.to_dict() for n in o.notes])


def test_deny_mode_and_level_three_pass(cat, tmp_path, system):
    config = CONFIG_172.replace('"LogLevel": 2', '"LogLevel": 3').replace('"DefaultAction": "allow"', '"DefaultAction": "deny"')
    host = installed_host(tmp_path, config=config, window=WINDOW_172, running=True)
    host.runner.handlers["systemctl"] = system.handler
    o = detect(cat, "net.outgoing_firewall", make_scan(host))
    assert o.status is Status.PASS and not [n for n in o.notes if n.kind == "risk"]


def test_window_allow_written_as_text_is_deny(cat, tmp_path, system):
    """1.5.8 writes "allow" on its first start, then reads it as a number, fails and takes 0 (tested with Qt)."""
    host = installed_host(tmp_path, window="[global]\ndefault_action=allow\n")
    host.runner.handlers["systemctl"] = system.handler
    assert ev(detect(cat, "net.outgoing_firewall", make_scan(host)))["A question nobody answers"] == "deny"


def test_connection_list_in_a_file_and_forwarded_logs(cat, tmp_path, system):
    window = WINDOW_172.replace("file=file::memory:", "file=/home/alice/os.db").replace("type=0", "type=1")
    config = CONFIG_172.replace('"LogFile"', '"Loggers": [{"Name": "syslog"}],\n        "LogFile"')
    host = installed_host(tmp_path, config=config, window=window)
    host.runner.handlers["systemctl"] = system.handler
    o = detect(cat, "net.outgoing_firewall", make_scan(host))
    titles = [n.title for n in o.notes if n.kind == "risk"]
    assert "Every connection is saved to a file" in titles and "Connections are sent to another log" in titles


# ------------------------------------------------------------------ the guide

def test_guide_says_which_default_decides_while_a_question_is_open(cat, tmp_path, system):
    """It said "in allow mode" of what the window's default alone decides: a window that denies beside a daemon that
    allows is allow mode, and lets nothing new through while it asks."""
    def texts(name, window, daemon="allow"):
        host = installed_host(tmp_path / name, window=window, running=True, config=CONFIG_172.replace(
            '"DefaultAction": "allow"', f'"DefaultAction": "{daemon}"'))
        host.runner.handlers["systemctl"] = system.handler
        g = guide(cat, host)
        return g.intro, dict(step(g, "Open OpenSnitch's window").parts)["While a question is open"], \
            dict(step(g, "Try it").parts)["A command that connects"]
    intro, asked, curl = texts("deny", WINDOW_172)
    assert "gets the window's default straight away" in asked and "Here it is deny now." in asked
    assert "where the window's default is allow, curl gets through" in curl and "where it is deny, curl waits for you" in curl
    assert "allow mode now: while its window isn't running, connections are let through" in intro
    assert not any("in allow mode it goes" in t or "in allow mode curl" in t for t in (asked, curl))
    intro, asked, _ = texts("allow", WINDOW_172.replace("default_action=0", "default_action=1"))
    assert "Here it is allow now." in asked and "allow mode now: some connections are let through" in intro
    intro, asked, _ = texts("both", WINDOW_172, daemon="deny")
    assert "It is in deny mode now." in intro
    intro, asked, _ = texts("unset", "[statsDialog]\ngeometry=x\n")
    assert "Nothing is set here, which the window takes as deny." in asked


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read any file")
@pytest.mark.parametrize("daemon", ["allow", "deny"])
def test_the_windows_default_isnt_said_where_it_couldnt_be_read(cat, tmp_path, system, daemon):
    """Settings that can't be read (root's, after the window was once started with sudo) were taken for its default: "Here
    it is deny now", and a pass for deny mode."""
    host = installed_host(tmp_path, window=WINDOW_172.replace("default_action=0", "default_action=1"), config=CONFIG_172.replace(
        '"DefaultAction": "allow"', f'"DefaultAction": "{daemon}"'))
    host.runner.handlers["systemctl"] = system.handler
    (host.home / ".config/opensnitch/settings.conf").chmod(0)
    o, g = detect(cat, "net.outgoing_firewall", make_scan(host)), guide(cat, host)
    asked, deny = dict(step(g, "Open OpenSnitch's window").parts)["While a question is open"], step(g, "Deny mode")
    assert "can't be told: the window's settings (~/.config/opensnitch/settings.conf) can't be read" in asked and "Here it is" not in asked
    assert "if its window's default is to allow (the window's settings can't be read)" in deny.text and "denied already" not in deny.text
    assert not deny.done and "Deny mode is on" not in deny.text and "in deny mode now" not in g.intro
    assert ev(o)["A question nobody answers"] == "unknown (the window's settings can't be read)"
    assert ev(o)["Its list of connections"] == "unknown (the window's settings can't be read)"
    assert "deny now" not in json.dumps([n.to_dict() for n in o.notes if n.title != "Allow mode"])
    assert [n.text.count("The window's default (unknown: its settings can't be read)") for n in o.notes if n.title == "Allow mode"] == [1] * (daemon == "allow")
    assert o.status is (Status.UNKNOWN if daemon == "deny" else Status.WARN)
    assert ("can't be told" in g.intro) is (daemon == "deny")
    assert ("It is in allow mode now: some connections are" in g.intro) is (daemon == "allow")


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read any file")
@pytest.mark.parametrize("daemon", ["allow", "deny"])
def test_the_guide_opens_where_the_windows_settings_cant_be_read(cat, tmp_path, system, monkeypatch, daemon):
    """Opened from the page, it failed: the starter option's dry run read the file again to show its line, and with a
    daemon that denies the check's "couldn't be told" left no guide at all. The rules are offered without it."""
    host = rooted(installed_host(tmp_path, window=WINDOW_172, config=CONFIG_172.replace(
        '"DefaultAction": "allow"', f'"DefaultAction": "{daemon}"')), system, monkeypatch)
    settings = host.home / ".config/opensnitch/settings.conf"
    settings.chmod(0)
    headers = {"X-Token": "t"}
    with TestClient(create_app("t", cat, make_host=lambda: host, start_helper=FakePrivileged)) as c:
        def opened():
            r = c.post("/api/fix/net.outgoing_firewall/plan", headers=headers)
            assert r.status_code == 200, r.json()
            return r.json()["result"]["status"], {s["title"]: s for s in r.json()["guide"]["steps"]}
        status, steps = opened()
        assert status == ("unknown" if daemon == "deny" else "warn")
        starter, deny = steps["Start with rules that keep the computer working"], steps["Deny mode, once you're confident"]
        [option] = starter["options"]
        assert option["label"] == "Add the starter rules" and [s["kind"] for s in option["plan"]["steps"]] == ["root"]
        assert not option["plan"]["blockers"] and any("isn't changed" in x for x in option["plan"]["side_effects"])
        about = dict(starter["parts"])
        assert "isn't allowed to read the window's settings, ~/.config/opensnitch/settings.conf" in about["A question you don't answer"]
        # its own file, shut to itself, as another account's: both commands, and nothing said of a setting that isn't changed
        assert 'sudo chown -R "$USER": ~/.config/opensnitch, then chmod -R u+rwX ~/.config/opensnitch.' in about["A question you don't answer"]
        assert "This step makes it allow" not in about["A question you don't answer"] and "window's setting" not in about["Undoing it"]
        assert not starter["done"] and not deny["done"]
        # deny mode needs both: not offered as done by the daemon's alone
        assert all(any("can't be read" in b for b in o["plan"]["blockers"]) for o in deny["options"]) and len(deny["options"]) == (daemon == "allow")
        r = c.post("/api/fix/apply", headers=headers, json={"plan_id": option["plan"]["id"]})
        assert r.json()["ok"], r.json()
        starter = opened()[1][starter["title"]]
        assert not starter["options"] and not starter["done"]
        # readable again, the rest of it is offered
        settings.chmod(0o600)
        status, steps = opened()
        assert [s["kind"] for s in steps[starter["title"]]["options"][0]["plan"]["steps"]] == ["qsettings"]
    assert settings.read_text() == WINDOW_172


@pytest.mark.parametrize("config", ["not json", None])
def test_the_guide_doesnt_say_allow_mode_where_the_daemons_settings_couldnt_be_read(cat, tmp_path, system, config):
    """It opens for a check that couldn't tell since 0.1.0b15, and said "It is in allow mode now" of what nobody had read."""
    host = installed_host(tmp_path, window=WINDOW_172, config=config or CONFIG_172)
    if config is None:
        (host.root / osn.CONFIG.lstrip("/")).unlink()
    host.runner.handlers["systemctl"] = system.handler
    o, g = detect(cat, "net.outgoing_firewall", make_scan(host)), guide(cat, host)
    assert o.status is Status.UNKNOWN
    deny = step(g, "Deny mode")
    for text in (g.intro, deny.text):
        assert f"can't be told: OpenSnitch's settings ({osn.CONFIG}) can't be read, or aren't valid." in text
        assert "allow mode now" not in text and "Now: allow mode" not in text and "Deny mode is on" not in text
    assert not deny.done and all(opt.plan.blockers for opt in deny.options)


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read any file")
def test_a_file_that_cant_be_read_any_more_leaves_the_dry_run_unshown(cat, tmp_path, system, monkeypatch):
    """Shut between the guide being built and its dry run being shown: an answer that says so, not a failed request."""
    from daprivacyscanner.runner import Runner
    host = rooted(installed_host(tmp_path, window=WINDOW_172), system, monkeypatch)
    plan_fix = Runner.plan_fix

    def shut_after(self, *args, **kwargs):
        planned = plan_fix(self, *args, **kwargs)
        (host.home / ".config/opensnitch/settings.conf").chmod(0)
        return planned
    monkeypatch.setattr(Runner, "plan_fix", shut_after)
    with TestClient(create_app("t", cat, make_host=lambda: host)) as c:
        r = c.post("/api/fix/net.outgoing_firewall/plan", headers={"X-Token": "t"})
    assert r.status_code == 400 and "~/.config/opensnitch/settings.conf can't be read. Nothing was changed." in r.json()["error"]


@pytest.mark.parametrize("daemon", ["allow", "deny"])
def test_the_windows_default_isnt_said_without_a_window(cat, tmp_path, system, daemon):
    host = installed_host(tmp_path, config=CONFIG_172.replace('"DefaultAction": "allow"', f'"DefaultAction": "{daemon}"'))
    (host.root / "usr/bin/opensnitch-ui").unlink()
    host.runner.handlers["systemctl"] = system.handler
    o, g = detect(cat, "net.outgoing_firewall", make_scan(host)), guide(cat, host)
    asked = dict(step(g, "Open OpenSnitch's window").parts)["While a question is open"]
    assert "The window isn't installed here yet." in asked and "Here it is" not in asked
    assert "denied already" not in step(g, "Deny mode").text
    # the scan said "deny" and "The window's default (deny now)" of one that isn't there
    assert ev(o)["A question nobody answers"] == "nobody is asked: the window isn't installed"
    if daemon == "allow":
        assert "The window's default (the window isn't installed here) is for" in o.notes[0].text
    else:
        assert o.status is Status.PASS and o.summary.endswith("nothing without a rule gets out. Its window isn't installed, so you aren't asked.")
        assert "deny mode now. Its window isn't installed" in g.intro and "Its window isn't installed" in step(g, "Deny mode").text


@pytest.mark.parametrize("daemon", ["allow", "deny"])
@pytest.mark.parametrize("window", [None, "[statsDialog]\ngeometry=x\n"])
def test_a_default_that_isnt_set_is_said_to_be_the_windows_own(cat, tmp_path, system, daemon, window):
    """Nothing set, the evidence, the risk note and "deny mode" all gave the window's own default as if it had been read."""
    host = installed_host(tmp_path, window=window, config=CONFIG_172.replace('"DefaultAction": "allow"', f'"DefaultAction": "{daemon}"'))
    host.runner.handlers["systemctl"] = system.handler
    o, g = detect(cat, "net.outgoing_firewall", make_scan(host)), guide(cat, host)
    how = "nothing is set for its window's default, which the window takes as deny"
    assert ev(o)["A question nobody answers"] == "deny (nothing is set: the window's own default)"
    if daemon == "allow":
        assert "The window's default (nothing is set, which it takes as deny) is for" in o.notes[0].text
        assert f"denied already: {how}." in step(g, "Deny mode").text
    else:
        assert o.status is Status.PASS and o.summary.endswith(f"unless you allow it ({how}).")
        assert f"It is in deny mode now. N{how[1:]}." in g.intro and f"N{how[1:]}." in step(g, "Deny mode").text
    # read, it is said as it is
    for said, word in (("0", "deny"), ("1", "allow")):
        host = installed_host(tmp_path / said, window=f"[global]\ndefault_action={said}\n")
        host.runner.handlers["systemctl"] = system.handler
        o = detect(cat, "net.outgoing_firewall", make_scan(host))
        assert ev(o)["A question nobody answers"] == word and f"The window's default ({word} now) is for" in o.notes[0].text


def test_guide_on_a_machine_without_opensnitch(cat, tmp_path):
    g = guide(cat, make_host(tmp_path, files={"/etc/os-release": "ID=arch\n"}))
    assert step(g, "Install OpenSnitch").commands == ["sudo pacman -Syu opensnitch"]
    starter = step(g, "Start with rules").options[0].plan
    assert any("Install OpenSnitch first" in b for b in starter.blockers)
    assert all(o.plan.blockers for s in g.steps for o in s.options)
    assert step(g, "Delete what the log").text == "OpenSnitch isn't installed, and no log of it was found."


def test_logs_an_earlier_installation_left_are_said_and_offered(cat, tmp_path):
    """The step said the log "holds nothing yet" whenever the daemon was gone, beside its offer to delete what was there."""
    g = guide(cat, make_host(tmp_path, files={"/etc/os-release": "ID=arch\n", "/var/log/opensnitchd.log": "Added new rule\n",
                                              "/var/log/opensnitchd.log.1": "x"}))
    s = step(g, "Delete what the log")
    assert "an earlier installation left" in s.text and "1 older copy" in s.text and not s.done
    assert not any("keeps writing" in x for x in s.options[0].plan.side_effects)


def test_starter_rules_and_allow_mode_applied_and_reverted(cat, tmp_path, system, monkeypatch):
    host = rooted(installed_host(tmp_path, window=WINDOW_172), system, monkeypatch)
    plan = step(guide(cat, host), "Start with rules").options[0].plan
    assert [a.kind for a in plan.actions] == ["root", "qsettings"] and not plan.blockers
    log = UndoLog(host.home / ".local/state/daprivacyscanner")
    res = apply_plan(plan, host, log)
    assert res.ok
    settings = host.home / ".config/opensnitch/settings.conf"
    assert "default_action=1\n" in settings.read_text() and "geometry=@ByteArray(x)" in settings.read_text()
    o = detect(cat, "net.outgoing_firewall", make_scan(host))
    assert ev(o)["The app's starter rules"] == "in place" and ev(o)["A question nobody answers"] == "allow"
    assert step(guide(cat, host), "Start with rules").done
    # the window rewrites the rest of its file as it runs: that doesn't stop the revert
    settings.write_text(settings.read_text().replace("geometry=@ByteArray(x)", "geometry=@ByteArray(y)"))
    assert all(r.ok for r in revert_entry(log.get(res.entry_id), host, log))
    assert not list((host.root / "etc/opensnitchd/rules").iterdir())
    assert settings.read_text() == WINDOW_172.replace("geometry=@ByteArray(x)", "geometry=@ByteArray(y)")


def test_window_settings_wait_until_it_is_closed(cat, tmp_path, system, monkeypatch):
    host = rooted(installed_host(tmp_path, window=WINDOW_172, running=True), system, monkeypatch)
    plan = step(guide(cat, host), "Start with rules").options[0].plan
    assert any(b.startswith("Close OpenSnitch's window first") for b in plan.blockers)


def test_deny_mode_waits_for_the_starter_rules(cat, tmp_path, system, monkeypatch):
    host = rooted(installed_host(tmp_path, window=WINDOW_172.replace("default_action=0", "default_action=1")), system,
                  monkeypatch)
    deny = step(guide(cat, host), "Deny mode").options[0].plan
    assert any(b.startswith("Add the starter rules first") for b in deny.blockers)
    log = UndoLog(host.home / ".local/state/daprivacyscanner")
    assert apply_plan(step(guide(cat, host), "Start with rules").options[0].plan, host, log).ok
    deny = step(guide(cat, host), "Deny mode").options[0].plan
    assert not deny.blockers and [a.kind for a in deny.actions] == ["root", "qsettings"]
    assert apply_plan(deny, host, log).ok
    o = detect(cat, "net.outgoing_firewall", make_scan(host))
    assert o.status is Status.PASS and "deny mode" in o.summary and step(guide(cat, host), "Deny mode").done


def test_a_vpn_installed_since_holds_deny_mode_back(cat, tmp_path, system, monkeypatch):
    # tested with Mullvad VPN: deny mode without a rule for its service (and the kernel's WireGuard tunnel) left the
    # computer offline, its kill switch blocking while it retried
    host = rooted(installed_host(tmp_path, window=WINDOW_172.replace("default_action=0", "default_action=1")), system,
                  monkeypatch)
    log = UndoLog(host.home / ".local/state/daprivacyscanner")
    assert apply_plan(step(guide(cat, host), "Start with rules").options[0].plan, host, log).ok
    (host.root / "usr/bin/mullvad-daemon").write_text("")
    g = guide(cat, host)
    assert any(b.startswith("Bring the starter rules up to date first") for b in step(g, "Deny mode").options[0].plan.blockers)
    assert "VPN (Mullvad VPN's service): /usr/bin/mullvad-daemon" in dict(step(g, "Start with rules").parts)[
        "Allowed, by program (found on this computer)"]
    assert apply_plan(step(g, "Start with rules").options[0].plan, host, log).ok
    allow = json.loads((host.root / "etc/opensnitchd/rules/000-daprivacyscanner-allow-system.json").read_text())
    assert "|/usr/bin/mullvad-daemon|Kernel connection)$" in allow["operator"]["data"]
    assert not step(guide(cat, host), "Deny mode").options[0].plan.blockers


def test_log_level_step_and_the_old_log(cat, tmp_path, system, monkeypatch):
    host = rooted(installed_host(tmp_path, files={"/var/log/opensnitchd.log": "Added new rule: deny if ...\n"}), system,
                  monkeypatch)
    g = guide(cat, host)
    level = step(g, "What OpenSnitch keeps")
    assert "log level is 2 (important)" in level.text and level.commands[0] == "sudoedit /etc/opensnitchd/default-config.json"
    log = UndoLog(host.home / ".local/state/daprivacyscanner")
    res = apply_plan(level.options[0].plan, host, log)
    assert res.ok and '"LogLevel": 3,' in (host.root / "etc/opensnitchd/default-config.json").read_text()
    clear = step(guide(cat, host), "Delete what the log").options[0].plan
    assert clear.irreversible and apply_plan(clear, host, log, confirmed_irreversible=True).ok
    g = guide(cat, host)
    assert step(g, "What OpenSnitch keeps").done and step(g, "Delete what the log").done
    assert all(r.ok for r in revert_entry(log.get(res.entry_id), host, log))
    assert '"LogLevel": 2,' in (host.root / "etc/opensnitchd/default-config.json").read_text()


def test_connectivity_checks_blocked_only_when_chosen(cat, tmp_path, system, monkeypatch):
    host = rooted(installed_host(tmp_path), system, monkeypatch)
    conn = step(guide(cat, host), "Connectivity checks")
    assert not conn.options[0].recommended and any("limited connectivity" in x for x in conn.options[0].plan.side_effects)
    log = UndoLog(host.home / ".local/state/daprivacyscanner")
    assert apply_plan(conn.options[0].plan, host, log).ok
    assert (host.root / "etc/opensnitchd/rules/000-daprivacyscanner-deny-connectivity-checks.json").is_file()
    assert step(guide(cat, host), "Connectivity checks").done
    o = detect(cat, "net.outgoing_firewall", make_scan(host))
    assert ev(o)["Connectivity checks"] == "blocked"
