"""What the review of 7acb1d8 found around ufw: commands to run by hand that replaced a rule the helper keeps, ENABLED taken
for no because one read of it failed, and a masked ufw.service said to be on for good. And that of d98ddb0: rules the commands had
added stayed when they didn't get to their end, and an answer that isn't ufw's list was taken for no rules."""

from __future__ import annotations

import errno
import json
import os
import re
import subprocess
import sys

import pytest

from daprivacyscanner import helper
from daprivacyscanner.checks.guides.network import ufw_by_hand
from daprivacyscanner.network import Listener
from fakes import ufw_files
from test_review_b14_helper import call, request, write
from test_review_b15_helper import UFW_ON, root, states, ufw  # noqa: F401 - fixtures
from test_review_b15_network import listening, turn_on

MANY = ["22/tcp", *(f"{p}/tcp" for p in range(8000, 8020))]                 # one more than the app lets in

FEW = MANY[:7]                                                              # enough for what goes wrong on the way: 22, 8000-8005

# ufw 0.36.2 as far as these commands go: one rule for each port, replaced by `allow` (backend_iptables.py, set_rule)
FAKE_UFW = r'''#!%s -IS
import json, re, sys
path, a = %r, sys.argv[1:]
s = json.load(open(path))
conf = path[:-4] + "conf"
env = __import__("os").environ                                      # as Python's gettext chooses: LANGUAGE before LC_ALL
say = (lambda en, de: print(en)) if (env.get("LANGUAGE") or env.get("LC_ALL")) == "C" else lambda en, de: print(de)
s["ran"].append(" ".join(a))
json.dump(s, open(path, "w"))
fails = any(re.match(f, " ".join(a).removeprefix("--force ")) for f in s["fails"]) and "ERROR: problem running"
if fails and a[0] != "allow" and not (a[-1] == "enable" and s["half"]):
    sys.exit(fails)
if a == ["show", "added"] and s["shows"] is not None:
    print(end=s["shows"])
elif a == ["show", "added"]:
    print("Added user rules (see 'ufw status' for running firewall):", *(s["rules"] or ["(None)"]), sep="\n")
elif a == ["status"]:
    say("Status: active", "Status: Aktiv") if s["on"] else say("Status: inactive", "Status: Inaktiv")
elif a[:1] == ["allow"]:
    if not s["on"] and "ENABLED=yes" in open(conf).read():
        sys.exit("ERROR: problem running")                      # it takes itself for loaded
    if fails and not s["half"]:
        sys.exit(fails)
    rule = re.compile(r"ufw \w+( log| log-all)? " + re.escape(a[1]) + "( comment .*)?")
    s["rules"] = [f"ufw allow {a[1]}" if rule.fullmatch(r) else r for r in s["rules"]]
    s["rules"] += [f"ufw allow {a[1]}"] * (f"ufw allow {a[1]}" not in s["rules"])
elif a[:2] == ["delete", "allow"]:
    if not s["on"] and "ENABLED=yes" in open(conf).read():
        sys.exit("ERROR: problem running")
    if "ufw " + " ".join(a[1:]) not in s["rules"]:
        sys.exit("Could not delete non-existent rule")
    s["rules"].remove("ufw " + " ".join(a[1:]))
elif a[-1:] in (["enable"], ["disable"]):
    if a[0] == "enable" and not s["on"]:
        sys.exit("it would ask here, with the rules in already")
    if s["on"] and s["stuck"]:
        sys.exit("ERROR: problem running")
    s["on"] = a[-1] == "enable"
    open(conf, "w").write("LOGLEVEL=low\nENABLED=" + ("yes" if s["on"] else "no") + "\n")
else:
    sys.exit("what? " + " ".join(a))
json.dump(s, open(path, "w"))
sys.exit(fails or 0)
'''


# ufw.service: started, it loads the rules of a ufw set to be on
FAKE_SYSTEMCTL = '''#!%s -IS
import json, sys
path, a = %r, sys.argv[1:]
s = json.load(open(path))
s["ran"].append("systemctl " + " ".join(a))
if any("systemctl " + " ".join(a) == f for f in s["fails"]):
    json.dump(s, open(path, "w")); sys.exit("Failed to do it")
if a[0] == "enable":
    s["on"] = s["on"] or "ENABLED=yes" in open(path[:-4] + "conf").read()
json.dump(s, open(path, "w"))
'''


def by_hand(tmp_path, rules, ports=MANY, on=False, enabled=False, answer="y\n", fails=(), half=False, stuck=False, shows=None, lang="C.UTF-8",
            unit=None, ipv6="no"):
    """The guide's own commands, run with this ufw and a sudo that only runs: (ufw's rules, whether it is on, what was said).
    `fails`: the calls of ufw that do, `half` when what they were for is done; `stuck`: it can't be turned off again;
    `shows`: what it says for its rules; `unit`: the commands for its service; `ipv6`: whether ufw is set to have it."""
    (tmp_path / "bin").mkdir()
    (tmp_path / "ufw.json").write_text(json.dumps({
        "rules": rules, "on": on, "fails": [fails] if isinstance(fails, str) else fails, "half": half, "stuck": stuck, "shows": shows, "ran": []}))
    (tmp_path / "ufw.conf").write_text("# kept\nENABLED=yes\nLOGLEVEL=low\n" if enabled else "# kept\nENABLED=no\nLOGLEVEL=low\n")
    (tmp_path / "default").write_text(f"IPV6={ipv6}\n")
    ufw_files(tmp_path / "as ufw", rules)
    for name in ("user.rules", "user6.rules"):
        if not (tmp_path / name).exists():
            (tmp_path / name).write_text((tmp_path / "as ufw/etc/ufw" / name).read_text())
    for name, text in (("ufw", FAKE_UFW % (sys.executable, str(tmp_path / "ufw.json"))), ("sudo", '#!/bin/sh\nexec "$@"\n'),
                       ("systemctl", FAKE_SYSTEMCTL % (sys.executable, str(tmp_path / "ufw.json")))):
        (tmp_path / "bin" / name).write_text(text)
        (tmp_path / "bin" / name).chmod(0o755)
    env = {"PATH": f"{tmp_path}/bin:/usr/bin:/bin", "LANG": lang, "LANGUAGE": lang[:2]}
    said = ""
    for command in ufw_by_hand(ports, unit):
        assert "'" not in command.removeprefix("sudo bash -c '").rstrip("'")        # or the shell would end it there
        r = subprocess.run(["bash", "-c", command.replace("/etc/ufw", str(tmp_path)).replace("/etc/default/ufw", f"{tmp_path}/default")], capture_output=True, text=True, timeout=30, env=env, input=answer)
        said += r.stdout + r.stderr
    s = json.loads((tmp_path / "ufw.json").read_text())
    return s["rules"], s["on"], said


# what `ufw allow PROFILE` and `ufw deny PROFILE` leave in user.rules (0.36.2): the profile's ports as they were then
KEPT = {"OpenSSH": ["tcp 22"], "Nginx Full": ["tcp 80,443", "tcp 8000:8010"], "other": ["any 53"]}


def keeps(root, *rules, files=(4, 6)):  # noqa: F811
    """ufw's own files, with `rules`; the ports of one for a profile (allow OpenSSH) are in KEPT."""
    for v in (4, 6):
        every = "0.0.0.0/0" if v == 4 else "::/0"
        lines = [f"### tuple ### allow tcp 80 {every} any {every} in", f"### tuple ### deny tcp 1:65535 {every} any 10.0.0.0/8 OpenSSH - in",
                 f"### tuple ### deny any 22 {every} any {every} OpenSSH - out", f"### tuple ### deny tcp 22 {every} any {every} OpenSSH - in_wlan0"]
        for rule in rules if v in files else ():
            action, _, name = rule.partition(" ")
            if m := re.fullmatch(r"([0-9:,]+)(?:/(\w+))?|to any", name):
                lines.append(f"### tuple ### {action} {m[2] or 'any'} {m[1] or 'any'} {every} any {every} in")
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
                                  "deny in on wlan0 to any port 22 proto tcp", "limit from 10.0.0.0/8", "limit from 10.0.0.0/8 to any port 23 proto tcp",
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
        assert reply["ok"] is (how != "unreadable" and (ok or how == "IPv6 alone" and i == 2)), (rule, reply)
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


STATES = pytest.mark.parametrize("on, enabled", [(True, True), (False, True), (False, False)])
MINE = ["ufw limit 22/tcp", "ufw allow 8003/udp", "ufw allow 9000/tcp comment 'mine'"]


def as_it_was(tmp_path, enabled) -> bool:
    return (tmp_path / "ufw.conf").read_text() == f"# kept\nENABLED={'yes' if enabled else 'no'}\nLOGLEVEL=low\n"


def changes(tmp_path) -> list[str]:
    ran = json.loads((tmp_path / "ufw.json").read_text())["ran"]
    return [r for r in ran if r not in ("show added", "status")]


@STATES
@pytest.mark.parametrize("answer", ["n\n", "", "\n", "Y es\n", "sudo systemctl enable --now ufw\n"])
def test_by_hand_it_asks_before_the_first_change(tmp_path, on, enabled, answer):
    """`ufw enable` was what asked, with twenty rules added by then, and they stayed."""
    rules, now, said = by_hand(tmp_path, MINE, FEW, on=on, enabled=enabled, answer=answer)
    assert rules == MINE and now is on and as_it_was(tmp_path, enabled) and changes(tmp_path) == []
    assert "Nothing was changed" in said and "Let in 8000/tcp 8001/tcp" in said and " 22/tcp" not in said.split("Let in")[1]
    assert ("and turn ufw on?" in said) is (not on)


@STATES
@pytest.mark.parametrize("half", [False, True])
@pytest.mark.parametrize("fails", ["allow 8000", "allow 8005", "allow 22", "enable", "disable"])
def test_by_hand_ufw_is_left_as_it_was_when_it_cant_be_done(tmp_path, on, enabled, fails, half):
    """Set to come on at the next start and not loaded, it was turned off first, and stayed so; and the rules added by then
    stayed. `half`: ufw did it, and says it failed (with a line in before.rules that isn't one, 0.36.2 says it is active)."""
    rules, now, said = by_hand(tmp_path, MINE, FEW, on=on, enabled=enabled, fails=fails, half=half)
    if on and fails in ("enable", "disable") or fails == "disable" and not enabled or fails == "allow 22":  # not needed, or there already
        assert now and rules == MINE + [f"ufw allow {p}" for p in FEW[1:]] and "It was not done" not in said
    else:
        assert rules == MINE and now is on and as_it_was(tmp_path, enabled)
        assert "your rules are as they were" in said and ("ufw is on." if on else "ufw is not on.") in said and "sudo ufw delete" not in said


def test_by_hand_one_that_stays_on_keeps_the_rules(tmp_path):
    """A connection could need one of them; with ufw off again, none does."""
    rules, now, said = by_hand(tmp_path, MINE, FEW, fails=["enable", "disable"], half=True, enabled=True)
    assert not now and rules == MINE
    (tmp_path / "again").mkdir()
    rules, now, said = by_hand(tmp_path / "again", MINE, FEW, fails=["enable"], half=True, stuck=True)
    assert now and rules == MINE + [f"ufw allow {p}" for p in FEW[1:]]
    assert said.count("  sudo ufw delete allow 80") == 6 and "It was not done to the end" in said and "ufw is on." in said


@STATES
def test_by_hand_what_cant_be_taken_out_is_named(tmp_path, on, enabled):
    rules, now, said = by_hand(tmp_path, MINE, FEW, on=on, enabled=enabled, fails=["allow 8005", "delete allow 800[13]"])
    assert rules == [*MINE, "ufw allow 8001/tcp", "ufw allow 8003/tcp"] and now is on and as_it_was(tmp_path, enabled)
    assert [x for x in said.splitlines() if "delete" in x] == ["  sudo ufw delete allow 8001/tcp", "  sudo ufw delete allow 8003/tcp"]


@STATES
@pytest.mark.parametrize("shows", ["", "\n", "Regeln:\n", "Added user rules (see 'ufw status' for running firewall):\n",
                                   "Added user rules (see 'ufw status' for running firewall):\nWARN: x\n", "WARN: Added user rules:\n(None)\n",
                                   "ERROR: Added user rules\nufw allow 1\n", "(None)\n", "ufw allow 9/tcp\n"])
def test_an_answer_that_isnt_its_list_isnt_taken_for_no_rules(tmp_path, ufw, monkeypatch, on, enabled, shows):  # noqa: F811
    """With an empty answer the rule that keeps SSH closed was replaced by one that lets it in."""
    before = ["ufw deny 22/tcp"]
    rules, now, said = by_hand(tmp_path, before, FEW, on=on, enabled=enabled, shows=shows)
    assert rules == before and now is on and as_it_was(tmp_path, enabled) and changes(tmp_path) == []
    assert "Nothing was changed: ufw did not list its rules" in said
    s, run = ufw(rules=["deny 22/tcp"], active=on, enabled=enabled), helper._run
    monkeypatch.setattr(helper, "_run", lambda argv, **kw: shows if argv == ["ufw", "show", "added"] else run(argv, **kw))
    reply = request("ufw_enable", allow=["22/tcp"])
    assert not reply["ok"] and "didn't list its rules" in reply["error"] and s.rules == before and s.ufw_active is on


@STATES
@pytest.mark.parametrize("fails", ["status", "show added"])
def test_by_hand_nothing_is_begun_when_ufw_cant_be_asked(tmp_path, on, enabled, fails):
    rules, now, said = by_hand(tmp_path, MINE, FEW, on=on, enabled=enabled, fails=fails)
    assert rules == MINE and now is on and as_it_was(tmp_path, enabled) and changes(tmp_path) == [] and "Nothing was changed: ufw " in said


@pytest.mark.parametrize("on", [True, False])
def test_by_hand_with_all_of_them_let_in_already(tmp_path, on):
    rules, now, said = by_hand(tmp_path, before := [f"ufw allow {p}" for p in MANY], on=on, enabled=on)
    assert now and rules == before and "Let in no other port" in said


@STATES
def test_by_hand_stopped_halfway_it_is_left_as_it_was(tmp_path, on, enabled):
    """Ctrl+C goes to what runs, and to the shell."""
    stop = tmp_path / "bin" / "stop"
    before = subprocess.run
    def run(argv, **kw):                                                     # noqa: E301 - `ufw allow 8005` stops the shell that runs it
        ufw = tmp_path / "bin" / "ufw"
        if not stop.exists():
            stop.write_text(ufw.read_text())
            ufw.write_text("#!/bin/sh\n[ \"$1 $2\" = \"allow 8005/tcp\" ] && { kill -INT $PPID; exit 130; }\n"
                           f"exec {sys.executable} -IS {stop} \"$@\"\n")
        return before(argv, **kw)
    subprocess.run = run
    try:
        rules, now, said = by_hand(tmp_path, MINE, FEW, on=on, enabled=enabled)
    finally:
        subprocess.run = before
    assert rules == MINE and now is on and as_it_was(tmp_path, enabled) and "your rules are as they were" in said


def test_the_guide_shows_them_with_what_to_look_at(cat, tmp_path, monkeypatch):
    _, _, step = turn_on(cat, tmp_path, monkeypatch, listening([22, *range(8000, 8020)]))
    assert step.commands == ufw_by_hand(MANY) and "look at the rules you have first" in step.text and "asks first" in step.text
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
        at_start = [*([command] if blocked else []), "sudo systemctl enable --now ufw.service"]
        assert step.commands == ufw_by_hand(MANY, at_start) and (command.removeprefix("sudo ") in step.commands[1]) is blocked
        assert "at every start of the computer too" in step.text


# ------------------------------------------------------------------ the second look at those commands

UNIT = ["sudo systemctl unmask ufw.service", "sudo systemctl enable --now ufw.service"]


@pytest.mark.parametrize("why, how", [("a rule keeps one closed", {"rules": ["ufw deny 8000:8003/tcp"]}), ("the answer is no", {"answer": "n\n"}),
                                      ("a rule can't be added", {"fails": "allow 8001"}), ("it doesn't come on", {"fails": "enable"})])
def test_by_hand_its_service_isnt_started_after_it_stopped(tmp_path, why, how):
    """`systemctl enable --now ufw` was a third command: with ufw set to be on, it turned the firewall on after the second had
    refused to, with SSH's port closed."""
    rules, now, said = by_hand(tmp_path, **{"rules": MINE, "ports": FEW, "enabled": True, "unit": UNIT, **how})
    assert not now and rules == how.get("rules", MINE) and as_it_was(tmp_path, True)
    assert not any(c.startswith("systemctl") for c in changes(tmp_path))
    assert ("and turn ufw on, and have it start with the computer?" in said) is (why != "a rule keeps one closed")


@STATES
def test_by_hand_its_service_starts_with_the_computer_in_the_end(tmp_path, on, enabled):
    rules, now, said = by_hand(tmp_path, MINE, FEW, on=on, enabled=enabled, unit=UNIT)
    assert now and rules == MINE + [f"ufw allow {p}" for p in FEW[1:]] and "It was not done" not in said
    assert changes(tmp_path)[-2:] == ["systemctl unmask ufw.service", "systemctl enable --now ufw.service"]
    (tmp_path / "2").mkdir()
    rules, now, said = by_hand(tmp_path / "2", MINE, FEW, on=on, enabled=enabled, unit=UNIT, fails="systemctl enable --now ufw.service")
    assert now and rules == MINE + [f"ufw allow {p}" for p in FEW[1:]]
    assert "ufw is on, but could not be set to start with the computer" in said and " && ".join(UNIT) in said


@pytest.mark.parametrize("fails", ["", "allow 8005"])
def test_by_hand_a_ufw_that_is_off_isnt_turned_off(tmp_path, fails):
    """`ufw disable` sets the kernel's policies to accept: with ufw off altogether, those of a firewall that isn't ufw's."""
    by_hand(tmp_path, MINE, FEW, fails=fails or "nothing")
    assert "--force disable" not in changes(tmp_path) and bool(fails) is ("--force enable" not in changes(tmp_path))


HALF = {"allow 22/tcp": "tcp 22", "limit 22/tcp comment 'x'": "tcp 22", "allow log 22": "any 22"}


def user6(folder, tuples):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "user6.rules").write_text("*filter\n### RULES ###\n\n" + "".join(f"### tuple ### {t}\n-A ufw6-user-input -j ACCEPT\n\n" for t in tuples)
                                        + "### END RULES ###\n")


@pytest.mark.parametrize("ipv6", ["yes", '"YES"', "no"])
@pytest.mark.parametrize("both", [True, False])
@pytest.mark.parametrize("rule", HALF)
def test_a_port_let_in_for_ipv4_alone(tmp_path, ufw, root, rule, both, ipv6):  # noqa: F811
    """A rule made while ufw had IPv6 off is listed as any other, and a connection over IPv6 was cut. Adding one beside it would make
    the user's own whole, and taking that out again would take theirs with it: it is refused, with the command that does it."""
    end = "To keep it so, let the other ports in one by one, then: sudo ufw enable. To have it for both, make it again first:"
    kept = ["allow_log udp 22 ::/0 any ::/0 in", "allow tcp 2222 ::/0 any ::/0 in", "allow tcp 22 ::/0 any ::/0 out", "deny tcp 22 ::/0 any fd00::/8 in",
            "allow tcp 22 ::/0 any ::/0 in_wlan0", *([f"{rule.split()[0]}{'_log' if ' log ' in rule else ''} {HALF[rule]} ::/0 any ::/0 in comment=78"] if both else [])]
    ok = both or ipv6 == "no"
    user6(tmp_path / "hand", kept)
    rules, on, said = by_hand(tmp_path / "hand", [f"ufw {rule}"], FEW, ipv6=ipv6)
    assert on is ok and rules == [f"ufw {rule}", *(f"ufw allow {p}" for p in FEW[1:] if ok)]
    assert (f"for IPv4 alone: nothing would get in there over IPv6. {end} sudo ufw {rule}\n" in said) is (not ok)
    user6(root / "etc/ufw", kept)
    write(root, "/etc/default/ufw", f"IPV6={ipv6}\n")
    s = ufw(rules=[rule])
    reply = request("ufw_enable", allow=["22/tcp"])
    assert reply["ok"] is s.ufw_active is ok and s.rules == [f"ufw {rule}"]
    assert ok or reply["error"].endswith("To keep it so, turn ufw on yourself (sudo ufw enable). To have it for both, make it again first: "
                                         f"sudo ufw {rule}") and states() == []
    if not ok:
        assert "To keep it so, let 80/tcp in and turn ufw on yourself" in request("ufw_enable", allow=["22/tcp", "80/tcp"])["error"]


@pytest.mark.parametrize("rule, kept", [("allow 20:30/tcp", "tcp 20:30"), ("allow to any", "any any"), ("limit OpenSSH", "tcp 22")])
def test_a_port_let_in_for_both_by_something_wider(ufw, root, rule, kept):  # noqa: F811
    write(root, "/etc/default/ufw", "IPV6=yes\n")
    keeps(root, rule)
    end = " OpenSSH - in" if "OpenSSH" in rule else " in"
    user6(root / "etc/ufw", [f"{rule.split()[0]} {kept} ::/0 any ::/0{end}"])
    s = ufw(rules=[rule])
    assert request("ufw_enable", allow=["22/tcp"])["ok"] and s.ufw_active and s.rules == [f"ufw {rule}"]


POLICIES = 'DEFAULT_INPUT_POLICY="DROP"\nDEFAULT_OUTPUT_POLICY="ACCEPT"\nDEFAULT_FORWARD_POLICY="DROP"\n'


@pytest.mark.parametrize("ipv6, client, cut", [("no", "2001:db8::2", True), ("no", "10.0.0.2", False), ("no", "::ffff:10.0.0.2", False),
                                               ("yes", "2001:db8::2", False)])
def test_a_connection_over_ipv6_that_ufw_leaves_out(cat, tmp_path, monkeypatch, ipv6, client, cut):
    """With IPV6=no nothing gets in or out over IPv6, whatever ufw's rules let in. No commands then to do it by hand either: they cut the
    connection as well, and the text said that it isn't."""
    from conftest import make_host
    from fakes import FakeSystem
    from test_guides import build, rooted
    host = rooted(make_host(tmp_path, files={"/etc/ufw/ufw.conf": "ENABLED=no\n", "/etc/default/ufw": f"IPV6={ipv6}\n{POLICIES}"},
                            env={"SSH_CONNECTION": f"{client} 5000 10.0.0.1 22"}), FakeSystem({"ufw.service": ["enabled", "active"]}), monkeypatch)
    for ports in ([22], [22, *range(8000, 8030)]):
        step = next(s for s in build(cat, host, "net.firewall_off", listeners=listening(ports)).steps)
        for o in step.options:
            said = " ".join(o.plan.side_effects)
            assert any("over IPv6" in b for b in o.plan.blockers) is cut and ("isn't cut" in said) is (not cut)
            assert ("nothing gets in or out over IPv6" in said) is ("outgoing ones over IPv4 are unaffected" in said) is (ipv6 == "no")
            assert ("the commands below" in said + "".join(o.plan.blockers)) is (len(ports) > 1 and o is step.options[-1] and not cut)
        assert bool(step.commands) is bool(step.text) is (len(ports) > 1 and not cut)


@pytest.mark.parametrize("text, off", [("", True), ("IPV6=yes\n", False), ('IPV6="YES"\n', False), ("IPV6=no\nIPV6=yes\n", False), ("#IPV6=yes\n", True), ("IPV6=off\n", True),
                                       ("IPV6=Yes\n", True), ("IPV6=yes\nIPV6=\n", True), ("DEFAULT_INPUT_POLICY=\"ACCEPT\"\nIPV6=no\n", True)])
def test_ipv6_is_left_out_unless_it_says_yes(cat, tmp_path, monkeypatch, text, off):
    """ufw-init-functions: anything but yes and YES drops all of it. Only a "no" was taken for that, and the connection would have been cut."""
    from conftest import make_host
    from fakes import FakeSystem
    from test_guides import build, rooted
    host = rooted(make_host(tmp_path, files={"/etc/ufw/ufw.conf": "ENABLED=no\n", "/etc/default/ufw": POLICIES + text}, env={"SSH_CONNECTION": "2001:db8::2 5000 2001:db8::1 22"}),
                  FakeSystem({"ufw.service": ["enabled", "active"]}), monkeypatch)
    plan = next(s for s in build(cat, host, "net.firewall_off", listeners=listening([22])).steps).options[0].plan
    said = " ".join(plan.side_effects)
    assert any("over IPv6" in b for b in plan.blockers) is off and ("nothing gets in or out over IPv6" in said) is off and ("isn't cut" in said) is (not off)
    assert "won't block anything until" not in said


def test_a_rule_for_ipv4_alone_is_no_matter_where_ufw_is_on(tmp_path, ufw, root):  # noqa: F811
    """Nothing is cut there by what is let in beside it."""
    write(root, "/etc/default/ufw", "IPV6=yes\n")
    user6(root / "etc/ufw", ["allow tcp 2222 ::/0 any ::/0 in"])
    s = ufw(rules=["allow 22/tcp"], active=True)
    assert request("ufw_enable", allow=["22/tcp", "80/tcp"])["ok"] and s.rules == ["ufw allow 22/tcp", "ufw allow 80/tcp"]
    user6(tmp_path / "hand", [])
    rules, on, said = by_hand(tmp_path / "hand", ["ufw allow 22/tcp"], ["22/tcp", "80/tcp"], ipv6="yes", on=True)
    assert on and rules == ["ufw allow 22/tcp", "ufw allow 80/tcp"], said
