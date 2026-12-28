"""What the review of 7acb1d8 found around ufw: commands to run by hand that replaced a rule the helper keeps, ENABLED taken
for no because one read of it failed, and a masked ufw.service said to be on for good."""

from __future__ import annotations

import errno
import json
import os
import subprocess
import sys

import pytest

from daprivacyscanner import helper
from daprivacyscanner.checks.guides.network import ufw_by_hand
from daprivacyscanner.network import Listener
from test_review_b14_helper import call, request, write
from test_review_b15_helper import UFW_ON, root, states, ufw  # noqa: F401 - fixtures
from test_review_b15_network import listening, turn_on

MANY = ["22/tcp", *(f"{p}/tcp" for p in range(8000, 8020))]                 # one more than the app lets in

# ufw 0.36.2 as far as these commands go: one rule for each port, replaced by `allow` (backend_iptables.py, set_rule)
FAKE_UFW = r'''#!%s -I
import json, re, sys
path, a = %r, sys.argv[1:]
s = json.load(open(path))
conf = path[:-4] + "conf"
say = (lambda en, de: print(en)) if __import__("os").environ.get("LC_ALL") == "C" else lambda en, de: print(de)
if s["fails"] and " ".join(a).startswith(s["fails"]):
    sys.exit("ERROR: problem running")
if a == ["show", "added"]:
    print("Added user rules (see 'ufw status' for running firewall):", *(s["rules"] or ["(None)"]), sep="\n")
elif a == ["status"]:
    say("Status: active", "Status: Aktiv") if s["on"] else say("Status: inactive", "Status: Inaktiv")
elif a[:1] == ["allow"]:
    if not s["on"] and "ENABLED=yes" in open(conf).read():
        sys.exit("ERROR: problem running")                      # it takes itself for loaded
    rule = re.compile(r"ufw \w+( log| log-all)? " + re.escape(a[1]) + "( comment .*)?")
    s["rules"] = [f"ufw allow {a[1]}" if rule.fullmatch(r) else r for r in s["rules"]]
    s["rules"] += [f"ufw allow {a[1]}"] * (f"ufw allow {a[1]}" not in s["rules"])
elif a[-1:] in (["enable"], ["disable"]):
    if a[0] == "enable" and not s["on"] and s["declined"]:
        sys.exit(print("Aborted"))
    s["on"] = a[-1] == "enable"
    open(conf, "w").write("LOGLEVEL=low\nENABLED=" + ("yes" if s["on"] else "no") + "\n")
else:
    sys.exit("what? " + " ".join(a))
json.dump(s, open(path, "w"))
'''


def by_hand(tmp_path, rules, ports=MANY, on=False, enabled=False, declined=False, fails="", lang="C.UTF-8"):
    """The guide's own commands, run with this ufw and a sudo that only runs: (ufw's rules, whether it is on, what was said)."""
    (tmp_path / "bin").mkdir()
    (tmp_path / "ufw.json").write_text(json.dumps({"rules": rules, "on": on, "declined": declined, "fails": fails}))
    (tmp_path / "ufw.conf").write_text("# kept\nENABLED=yes\nLOGLEVEL=low\n" if enabled else "# kept\nENABLED=no\nLOGLEVEL=low\n")
    for name, text in (("ufw", FAKE_UFW % (sys.executable, str(tmp_path / "ufw.json"))), ("sudo", '#!/bin/sh\nexec "$@"\n')):
        (tmp_path / "bin" / name).write_text(text)
        (tmp_path / "bin" / name).chmod(0o755)
    env = {"PATH": f"{tmp_path}/bin:/usr/bin:/bin", "LANG": lang}
    said = ""
    for command in ufw_by_hand(ports):
        assert "'" not in command.removeprefix("sudo bash -c '").rstrip("'")        # or the shell would end it there
        r = subprocess.run(["bash", "-c", command.replace("/etc/ufw", str(tmp_path))], capture_output=True, text=True, timeout=30, env=env)
        said += r.stdout + r.stderr
    s = json.loads((tmp_path / "ufw.json").read_text())
    return s["rules"], s["on"], said


# what `ufw allow PROFILE` and `ufw deny PROFILE` leave in user.rules (0.36.2): the profile's ports as they were then
KEPT = {"OpenSSH": ["tcp 22"], "Nginx Full": ["tcp 80,443", "tcp 8000:8010"], "other": ["any 53"]}


def keeps(root, *rules, files=(4, 6)):  # noqa: F811
    """ufw's own files, with the rules for a profile among `rules` (allow OpenSSH); its ports in KEPT."""
    for v in (4, 6):
        every = "0.0.0.0/0" if v == 4 else "::/0"
        lines = [f"### tuple ### allow tcp 80 {every} any {every} in", f"### tuple ### deny tcp 1:65535 {every} any 10.0.0.0/8 OpenSSH - in",
                 f"### tuple ### deny any 22 {every} any {every} OpenSSH - out", f"### tuple ### deny tcp 22 {every} any {every} OpenSSH - in_wlan0"]
        for rule in rules if v in files else ():
            action, _, name = rule.partition(" ")
            for port in KEPT.get(name.strip("'"), ()):
                lines += [f"### tuple ### {action} {port} {every} any {every} {name.strip(chr(39)).replace(' ', '%20')} - in comment=6869",
                          "-A ufw-user-input -p tcp --dport 22 -j ACCEPT -m comment --comment 'dapp_x'"]
        write(root, f"/etc/ufw/user{'' if v == 4 else 6}.rules", "*filter\n### RULES ###\n\n" + "\n".join(lines) + "\n\n### END RULES ###\n")


@pytest.mark.parametrize("rule", ["limit 22/tcp", "allow 22/tcp", "allow 22/tcp comment 'SSH from the laptop'", "allow log 22/tcp",
                                  "limit log-all 22/tcp comment 'x'", "limit 22", "allow 22 comment 'any'"])
def test_a_port_let_in_already_keeps_its_rule_by_hand_too(tmp_path, ufw, rule):  # noqa: F811
    rules, on, _ = by_hand(tmp_path, [f"ufw {rule}"])
    assert on and rules == [f"ufw {rule}", *(f"ufw allow {p}" for p in MANY[1:])]
    s = ufw(rules=[rule])
    call("ufw_enable", allow=["22/tcp"])
    assert s.ufw_active and s.rules == [f"ufw {rule}"]


@pytest.mark.parametrize("rule, covered", [
    ("deny 22/tcp", True), ("reject 22/tcp comment 'not from outside'", True), ("deny log 22/tcp", True), ("deny 22", True),
    ("deny 20:30/tcp", True), ("reject 21,22,23/tcp", True), ("deny 1:65535/tcp", True), ("deny to any", True),
    ("deny to any proto tcp", True), ("deny OpenSSH", True), ("reject 'Nginx Full'", True), ("deny gone-by-now", True),
])
def test_a_port_kept_closed_stops_both_before_anything_changes(tmp_path, ufw, root, rule, covered):  # noqa: F811
    """A rule for the number alone, a range, a list or a profile keeps it closed as well: one for the port after it is never
    asked, and a connection over it was said to be kept."""
    before = [f"ufw {rule}", "ufw allow 2222/tcp"]
    rules, on, said = by_hand(tmp_path, before)
    assert not on and rules == before and f"ufw {rule}\n" in said and "Nothing was changed" in said
    keeps(root, rule)
    s = ufw(rules=[r[4:] for r in before])
    reply = request("ufw_enable", allow=["22/tcp", "8000/tcp"])
    assert not reply["ok"] and s.rules == before and not s.ufw_active and states() == []
    assert f"sudo ufw delete {rule.split(' comment')[0]}" in reply["error"]    # (ufw deletes a rule that logs only by that too)


@pytest.mark.parametrize("rule", ["deny from 10.0.0.5", "deny 22/udp", "deny out 22/tcp", "deny 2222/tcp", "allow 2222/tcp",
                                  "deny in on wlan0 to any port 22 proto tcp", "limit from 10.0.0.0/8 to any port 22 proto tcp",
                                  "route deny in on eth0 out on eth1"])
def test_a_rule_for_something_else_stops_neither(tmp_path, ufw, rule):  # noqa: F811
    rules, on, _ = by_hand(tmp_path, [f"ufw {rule}"])
    assert on and rules == [f"ufw {rule}", *(f"ufw allow {p}" for p in MANY)]
    s = ufw(rules=[rule])
    call("ufw_enable", allow=["22/tcp"])
    assert s.ufw_active and s.rules == [f"ufw {rule}", "ufw allow 22/tcp"]


@pytest.mark.parametrize("rules, added", [
    (["allow 22/tcp", "deny 22"], []), (["deny 22", "allow 22/tcp"], None), (["allow 20:30/tcp"], []), (["limit OpenSSH"], []),
    (["deny other"], ["22/tcp"]), (["allow gone-by-now"], ["22/tcp"]), (["deny 135:139/tcp"], ["22/tcp"])])
def test_the_first_rule_for_a_port_decides(ufw, root, rules, added):  # noqa: F811
    keeps(root, *rules)
    s = ufw(rules=rules)
    reply = request("ufw_enable", allow=["22/tcp"])
    if added is None:
        assert not reply["ok"] and not s.ufw_active
    else:
        assert reply["ok"] and s.rules == [f"ufw {r}" for r in rules] + [f"ufw allow {a}" for a in added]
        assert call("revert", change_id=reply["result"]["change_id"])["ok"] and s.rules == [f"ufw {r}" for r in rules]


@pytest.mark.parametrize("now", ["ports=2222/tcp", "ports=22/tcp"])
@pytest.mark.parametrize("name", ["openssh", "openssh.dpkg-old"])
@pytest.mark.parametrize("rule, kept, added", [
    ("allow OpenSSH", ["tcp 22"], []), ("allow OpenSSH", ["tcp 2222"], ["22/tcp"]), ("limit OpenSSH", ["udp 22"], ["22/tcp"]),
    ("deny OpenSSH", ["tcp 22"], None), ("deny OpenSSH", ["tcp 2222"], ["22/tcp"])])
def test_a_profile_is_what_it_was_when_its_rule_was_made(ufw, root, monkeypatch, rule, kept, added, name, now):  # noqa: F811
    """ufw keeps the ports of then until `ufw app update` is run: what the profile's file says now was gone by, and by one that
    ufw doesn't read, so SSH was said to be let in and wasn't."""
    write(root, f"/etc/ufw/applications.d/{name}", f"[OpenSSH]\ntitle=x\ndescription=y\n{now}\n")
    monkeypatch.setitem(KEPT, "OpenSSH", kept)
    keeps(root, rule)
    s = ufw(rules=[rule])
    reply = request("ufw_enable", allow=["22/tcp"])
    assert reply["ok"] is s.ufw_active is (added is not None)
    assert s.rules == [f"ufw {rule}", *(f"ufw allow {a}" for a in added or [])]


@pytest.mark.parametrize("how", ["neither", "IPv4 alone", "IPv6 alone", "unreadable"])
def test_a_profile_that_isnt_known_for_both_is_no_proof(ufw, root, how):  # noqa: F811
    """Let in for IPv4 alone, a connection over IPv6 is cut; the port's own rule beside it takes the place of none."""
    for i, (rule, ok) in enumerate((("allow OpenSSH", True), ("deny OpenSSH", False), ("deny other", how == "IPv4 alone"))):
        keeps(root, rule, files={"IPv4 alone": (4,), "IPv6 alone": (6,)}.get(how, ()))
        if how == "unreadable":
            for f in ("user.rules", "user6.rules"):
                (root / "etc/ufw" / f).unlink()
                (root / "etc/ufw" / f).mkdir()
        s = ufw(rules=[rule])
        reply = request("ufw_enable", allow=["22/tcp"])
        assert reply["ok"] is (ok or how == "IPv6 alone" and i == 2), (rule, reply)
        assert s.rules == [f"ufw {rule}", *(["ufw allow 22/tcp"] if reply["ok"] else [])]
        for f in ("user.rules", "user6.rules") if how == "unreadable" else ():
            (root / "etc/ufw" / f).rmdir()


@pytest.mark.parametrize("lang", ["C.UTF-8", "de_DE.UTF-8"])
@pytest.mark.parametrize("on, enabled", [(True, True), (False, True), (False, False)])
def test_by_hand_it_is_on_in_the_end_whatever_the_language(tmp_path, on, enabled, lang):
    """A firewall that was on was taken for off where ufw answers in another language, and turned off first."""
    rules, now, said = by_hand(tmp_path, ["ufw limit 22/tcp"], on=on, enabled=enabled, lang=lang)
    assert now and rules == ["ufw limit 22/tcp", *(f"ufw allow {p}" for p in MANY[1:])] and "not on" not in said
    assert "ENABLED=yes" in (tmp_path / "ufw.conf").read_text()


@pytest.mark.parametrize("on, enabled", [(True, True), (False, True), (False, False)])
@pytest.mark.parametrize("fails", ["status", "show added", "allow 8000", "enable", "declined"])
def test_by_hand_ufw_is_left_as_it_was_when_it_cant_be_turned_on(tmp_path, on, enabled, fails):
    """Set to come on at the next start and not loaded, it was turned off first, and stayed so."""
    before = (tmp_path / "ufw.conf", "# kept\nENABLED=yes\nLOGLEVEL=low\n" if enabled else "# kept\nENABLED=no\nLOGLEVEL=low\n")
    rules, now, said = by_hand(tmp_path, ["ufw limit 22/tcp"], on=on, enabled=enabled, **{"declined": True} if fails == "declined" else {"fails": fails})
    assert now is on and before[0].read_text() == before[1]
    if fails in ("status", "show added"):
        assert rules == ["ufw limit 22/tcp"] and ("Nothing was changed: ufw does not say" in said) is (fails == "status")
    elif not on:
        assert "ufw is not on." in said


def test_the_guide_shows_them_with_what_to_look_at(cat, tmp_path, monkeypatch):
    _, _, step = turn_on(cat, tmp_path, monkeypatch, listening([22, *range(8000, 8020)]))
    assert step.commands == ufw_by_hand(MANY) and "look at the rules you have first" in step.text
    assert not any(c.startswith("sudo ufw allow") for c in step.commands)


def test_an_unknown_port_is_let_in_after_a_look_at_the_rules(cat, tmp_path, monkeypatch):
    from daprivacyscanner.checks import guides
    from daprivacyscanner.checks.guides import network as guide
    monkeypatch.setattr(guide, "remote_access", lambda scan: [guides.RemoteAccess("x", "Some program", (), unknown=True)])
    _, _, step = turn_on(cat, tmp_path, monkeypatch, [Listener("tcp", "0.0.0.0", 22)])
    why = " ".join(step.options[0].plan.blockers)
    assert "sudo ufw show added" in why and "takes the place of a rule you have" in why


# ------------------------------------------------------------------ ufw.conf that can't be read

@pytest.fixture
def unread(monkeypatch):
    """The nth, and each later, opening of ufw.conf fails: `unread(1)`, only the first; `unread(3, always=True)`."""
    real, seen = os.open, []

    def fails(at, always=False):
        def opening(path, *a, **k):
            if str(path).endswith("/etc/ufw/ufw.conf"):
                seen.append(path)
                if len(seen) == at or always and len(seen) > at:
                    raise OSError(errno.EIO, "Input/output error")
            return real(path, *a, **k)
        seen.clear()
        monkeypatch.setattr(helper.os, "open", opening)
    return fails


@pytest.mark.parametrize("allow", [[], ["22/tcp"]])
def test_nothing_is_begun_when_ufws_setting_cant_be_read(ufw, unread, allow):  # noqa: F811
    """It was taken for "not set to come on", and the revert, or the way back from a failure, left it so for the next start."""
    s = ufw(active=False, enabled=True)
    unread(1)
    reply = request("ufw_enable", allow=allow)
    assert not reply["ok"] and "couldn't be read" in reply["error"] and "nothing was changed" in reply["error"]
    assert s.at_boot() and not s.ufw_active and s.rules == [] and states() == []
    r = call("ufw_enable", allow=allow)                                     # and again, once it can be
    assert s.ufw_active and call("revert", change_id=r["change_id"])["ok"]
    assert s.at_boot() and not s.ufw_active and s.rules == []


@pytest.mark.parametrize("at", range(1, 7))
@pytest.mark.parametrize("always", [False, True])
@pytest.mark.parametrize("enabled", [True, False])
def test_a_revert_that_cant_read_it_says_so_and_stays(ufw, unread, enabled, at, always):  # noqa: F811
    s = ufw(active=False, enabled=enabled)
    r = call("ufw_enable", allow=["22/tcp"])
    unread(at, always)
    back = request("revert", change_id=r["change_id"])
    done = back["ok"] and back["result"]["ok"]
    if s.at_boot() is not enabled or s.ufw_active:                          # not as it was: never called put back
        assert not done and states() != ["reverted"]
    if done:
        assert states() == ["reverted"] and s.rules == []
    unread(0)
    if not done:
        assert call("revert", change_id=r["change_id"])["ok"]
    assert s.at_boot() is enabled and not s.ufw_active and s.rules == [] and states() == ["reverted"]


@pytest.mark.parametrize("text, enabled", [(None, False), ("LOGLEVEL=low\n", False), ("ENABLED=no\n", False), ('ENABLED="yes"\n', True)])
def test_without_the_file_or_the_line_it_isnt_set_to_come_on(root, text, enabled):  # noqa: F811
    if text is not None:
        write(root, "/etc/ufw/ufw.conf", text)
    assert helper._ufw_set_on() is enabled
    (root / "etc/ufw").mkdir(parents=True, exist_ok=True)
    (root / "etc/ufw/ufw.conf").unlink(missing_ok=True)
    os.mkfifo(root / "etc/ufw/ufw.conf")                                    # nor is something else in its place no
    assert helper._ufw_set_on() is None


# ------------------------------------------------------------------ ufw.service masked

@pytest.mark.parametrize("masked", ["masked", "masked-runtime"])
def test_a_masked_unit_isnt_said_to_keep_it_on(cat, tmp_path, ufw, root, monkeypatch, masked):  # noqa: F811
    s = ufw(units={"ufw.service": [masked, "inactive"]})
    reply = request("ufw_enable", allow=["22/tcp"])
    command = "sudo systemctl unmask " + ("ufw.service" if masked == "masked" else "--runtime ufw.service")
    assert not reply["ok"] and reply["error"].endswith(command) and "nothing was changed" in reply["error"]
    assert ("until the computer restarts" in reply["error"]) is (masked != "masked")
    assert s.rules == [] and not s.ufw_active and not s.at_boot() and s.units["ufw.service"] == [masked, "inactive"]
    s.ufw_active = True                                                     # on already: a port more, and what was left as it is
    s.set(True)
    r = call("ufw_enable", allow=["22/tcp"])
    assert s.rules == ["ufw allow 22/tcp"] and [f"is {masked} and was left so" in w and command in w for w in r["warnings"]] == [True]
    assert s.units["ufw.service"] == [masked, "inactive"]


def test_the_guide_says_a_masked_unit_first(cat, tmp_path, monkeypatch):
    from conftest import make_host
    from daprivacyscanner.host import CommandResult
    from fakes import FakeSystem
    from test_guides import build, rooted
    for state, blocked in (("masked", True), ("masked-runtime", True), ("enabled", False)):
        command = "sudo systemctl unmask " + ("--runtime " if state == "masked-runtime" else "") + "ufw.service"
        system = FakeSystem({"ufw.service": [state, "inactive"]})
        host = rooted(make_host(tmp_path / state, files={"/etc/ufw/ufw.conf": "ENABLED=no\n"}, commands={
            ("systemctl", "is-enabled", "ufw.service"): CommandResult((), 0 if state == "enabled" else 1, f"{state}\n", "")}), system, monkeypatch)
        step = next(s for s in build(cat, host, "net.firewall_off", listeners=listening([22, *range(8000, 8020)])).steps)
        assert all(any("is masked" in b and command in b for b in o.plan.blockers) is blocked for o in step.options)
        assert (step.commands[0] == command) is blocked
        assert (step.commands[-1] == "sudo systemctl enable --now ufw") is True
