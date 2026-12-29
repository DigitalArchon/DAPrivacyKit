"""What the review of 777a024 found in the root helper: a firewall rule that couldn't be removed and was called put
back, a policy file grown past what the revert reads, and an access list lost when a copy of it couldn't be made."""

from __future__ import annotations

import errno
import json
import os
import re
import struct
from pathlib import Path

import pytest

from conftest import make_host
from daprivacyscanner import fix, helper
from fakes import FakeSystem
from test_guides import apply as apply_plan
from test_guides import rooted
from test_review_b14_helper import call, request, write

ACL = "system.posix_acl_access"
UFW_ON = {"ufw.service": ["enabled", "active"]}


class Ufw(FakeSystem):
    """ufw 0.36.2's list of rules (test_review_b14_helper.Ufw), and what can go wrong with it: `stuck`, the verbs that
    fail and change nothing; `gone`, ufw removed with its package. Its rules are loaded (`ufw_active`, what `ufw status`
    says) apart from what it is set to (ENABLED in ufw.conf): stopping ufw.service unloads them, and it loads them when
    it starts where ENABLED=yes (/usr/lib/ufw/ufw-init)."""

    def __init__(self, units=UFW_ON, rules=(), active=False, enabled=None):
        super().__init__(units, ufw_active=active)
        self.rules, self.stuck, self.gone = [f"ufw {r}" for r in rules], set(), False
        self.conf = write(Path(helper.ROOT), "/etc/ufw/ufw.conf", "")
        self.set(active if enabled is None else enabled)

        self.keep()

    def keep(self):
        """The rules in ufw's own files too, as it writes them (backend_iptables.py, _write_rules), where one is for some of those who come in:
        a test with others writes the files itself."""
        if not any(re.search(r" (?:from|on|to|out) ", r) for r in self.rules):
            return
        lines: dict[int, list[str]] = {4: [], 6: []}
        for rule in self.rules:
            m = re.fullmatch(r"ufw (?P<route>route )?(?P<act>\w+)(?: in on (?P<card>\S+))?(?P<out> out(?: on (?P<to_card>\S+))?)?(?: (?P<log>log(?:-all)?))?(?: from (?P<src>\S+)(?: port (?P<sport>\S+))?)?"
                             r"(?: to (?P<dst>\S+)(?: port (?P<dport>\S+))?)?(?: proto (?P<proto>\S+))?(?: (?P<short>[0-9:,]+)(?:/(?P<of>\w+))?)?(?: (?P<app>OpenSSH))?(?: comment .*)?", rule)
            f = m.groupdict()
            for v, every in ((4, "0.0.0.0/0"), (6, "::/0")):
                ends = [every if f[k] in (None, "any") else f[k] for k in ("dst", "src")]
                if any((":" in e) != (v == 6) for e in ends):
                    continue
                way = "out" if f["out"] and not f["route"] else "in"
                card = f"in_{f['card']}!out_{f['to_card']}" if f["route"] else f"{way}_{f['card'] or f['to_card']}" if f["card"] or f["to_card"] else way
                port, proto = ("22", "tcp") if f["app"] else (f["dport"] or f["short"] or "any", f["proto"] or f["of"] or "any")
                lines[v].append(f"### tuple ### {'route:' if f['route'] else ''}{f['act']}{'_' + f['log'] if f['log'] else ''} {proto} {port} {ends[0]} {f['sport'] or 'any'} {ends[1]} "
                                f"{f['app'] + ' - ' if f['app'] else ''}{card}{' comment=78' if ' comment ' in rule else ''}\n")
        for v, name in ((4, "user.rules"), (6, "user6.rules")):
            write(Path(helper.ROOT), f"/etc/ufw/{name}", "*filter\n### RULES ###\n\n" + "\n".join(lines[v]) + "\n### END RULES ###\n")

    def set(self, on):
        self.conf.write_text(f"# set to yes to start on boot\nENABLED={'yes' if on else 'no'}\nLOGLEVEL=low\n")

    def at_boot(self):
        return "ENABLED=yes" in self.conf.read_text()

    def __call__(self, argv):
        a = list(argv)
        if a[0] != "ufw" or self.gone:
            return self.service(a, super().__call__(argv)) if a[0] != "ufw" else (127, "", "ufw: not found")
        if a[-1] in self.stuck or a[1] in self.stuck:
            self.calls.append(a)
            return 1, "", "ERROR: problem running iptables-restore"
        if a[1] in ("allow", "delete") and self.at_boot() and not self.ufw_active:
            self.calls.append(a)                        # seen with 0.36.2: it changes the loaded rules too, and there are none
            return 1, "", "ERROR: problem running"
        if a[1:] == ["show", "added"]:
            return 0, "Added user rules (see 'ufw status' for running firewall):\n" + "\n".join(self.rules or ["(None)"]) + "\n", ""
        if a[1] == "allow":
            self.calls.append(a)
            self.rules.append(f"ufw allow {a[2]}")
            return 0, "Rule added\n", ""
        if a[1] == "delete":
            self.calls.append(a)
            mine = f"ufw {' '.join(a[2:])}"
            if mine not in self.rules:
                return 0, "Could not delete non-existent rule\n", ""
            self.rules.remove(mine)
            return 0, "Rule deleted\n", ""
        if a[1] == "--force":
            self.set(a[2] == "enable")
        return super().__call__(argv)

    def service(self, argv, answer):
        if "ufw.service" in argv and answer[0] == 0:
            now = "--now" in argv
            if "stop" in argv or "disable" in argv and now:
                self.ufw_active = False
            elif "start" in argv or "enable" in argv and now:
                self.ufw_active = self.at_boot()
        return answer


@pytest.fixture
def root(tmp_path, monkeypatch):
    r = tmp_path / "root"
    r.mkdir()
    monkeypatch.setattr(helper, "ROOT", str(r))
    monkeypatch.setattr(helper, "CALLER", (os.getuid(), os.getgid(), "/home/u"))
    monkeypatch.setattr(helper, "RUN", FakeSystem())
    return r


@pytest.fixture
def ufw(root, monkeypatch):
    def there(**kw):
        s = Ufw(**kw)
        monkeypatch.setattr(helper, "RUN", s)
        return s
    return there


def states():
    return [c["state"] for c in call("list_changes")["changes"]]


# ------------------------------------------------------------------ a firewall rule that stays

@pytest.mark.parametrize("active", [True, False], ids=["ufw was on", "ufw was off"])
def test_a_rule_that_couldnt_be_removed_isnt_put_back(ufw, active):
    """The rule stayed, for now or for the next time ufw is on, and the change left History as reverted."""
    s = ufw(active=active)
    r = call("ufw_enable", allow=["22/tcp", "3389/tcp"])
    assert s.ufw_active and s.rules == ["ufw allow 22/tcp", "ufw allow 3389/tcp"]
    s.stuck = {"22/tcp"}
    back = call("revert", change_id=r["change_id"])
    assert not back["ok"] and not back["conflict"] and s.rules == ["ufw allow 22/tcp"] and s.ufw_active is active
    assert "still has the rule it added for 22/tcp" in back["message"] and "iptables-restore" in back["message"]
    assert "(3389/tcp)" in back["message"] and states() == ["applied"]
    s.stuck = set()                                                          # and again, once it can be
    back = call("revert", change_id=r["change_id"])
    assert back["ok"] and not back["warnings"] and s.rules == [] and s.ufw_active is active and states() == ["reverted"]


def test_a_firewall_that_couldnt_be_turned_off_isnt_put_back(ufw):
    s = ufw()
    r = call("ufw_enable", allow=["22/tcp"])
    s.stuck = {"disable"}
    back = call("revert", change_id=r["change_id"])
    assert not back["ok"] and "ufw is still on" in back["message"] and s.ufw_active and states() == ["applied"]
    assert s.rules == ["ufw allow 22/tcp"]                                      # which lets the SSH session in go on
    s.stuck = set()
    assert call("revert", change_id=r["change_id"])["ok"] and not s.ufw_active and s.rules == []


@pytest.mark.parametrize("now, says", [([], "removed (22/tcp)"), (["limit 22/tcp"], "changed since"),
                                       (["allow 22/tcp comment 'SSH from the laptop'"], "changed since"), (["deny 22/tcp"], "changed since")],
                         ids=["removed by hand", "limited", "commented on", "denied"])
def test_what_became_of_the_rule_since_is_told_apart(ufw, now, says):
    """ufw says yes to removing a rule that isn't there; and one changed since is the user's own."""
    s = ufw(active=True)
    r = call("ufw_enable", allow=["22/tcp"])
    s.rules = [f"ufw {x}" for x in now]
    s.calls.clear()
    back = call("revert", change_id=r["change_id"])
    assert back["ok"] and says in back["message"] and s.rules == [f"ufw {x}" for x in now]
    assert not any(c[1] == "delete" for c in s.calls if c[0] == "ufw") and states() == ["reverted"]


OFF = {"ufw.service": ["disabled", "inactive"]}


@pytest.mark.parametrize("units, active, enabled", [
    (OFF, False, False), (UFW_ON, False, False), ({"ufw.service": ["enabled", "inactive"]}, False, True),
    (OFF, False, True), (OFF, True, True)],
    ids=["as Arch's package leaves it", "as Ubuntu's does", "set to be on, its service stopped", "set to be on, its service off",
         "on, its service off"])
def test_ufw_is_as_it_was_now_and_at_the_next_start(ufw, units, active, enabled):
    """`ufw status` says inactive once its service is stopped, which is put back first: ufw was then left set to be on,
    and came on at the next start without the rule that lets SSH in. And one that was on before was left off."""
    s = ufw(units=units, active=active, enabled=enabled)
    before = s.conf.read_text()
    r = call("ufw_enable", allow=["22/tcp"])
    assert (s.ufw_active, s.at_boot(), s.units["ufw.service"]) == (True, True, ["enabled", "active"])
    back = call("revert", change_id=r["change_id"])
    assert back["ok"] and not back["warnings"], back
    assert (s.ufw_active, s.conf.read_text(), s.units) == (active, before, units) and s.rules == []


def test_the_dry_run_says_ufw_is_turned_off_before_a_rule_is_added(root):
    """Only where it is set to be on and its service, which loads its rules, isn't enabled (Arch's package)."""
    write(root, "/usr/lib/systemd/system/ufw.service", "[Unit]\n")
    write(root, "/etc/ufw/ufw.conf", "ENABLED=yes\n")
    unit, when = "systemctl enable --now ufw.service", "   # only if its rules aren't loaded now"
    assert helper.planned("ufw_enable", {"allow": ["22/tcp"]}) == [f"ufw --force disable{when}", "ufw allow 22/tcp", f"ufw --force enable{when}", unit]
    assert helper.planned("ufw_enable", {"allow": []}) == [f"ufw --force enable{when}", unit]
    write(root, "/etc/ufw/ufw.conf", "ENABLED=no\n")
    assert helper.planned("ufw_enable", {"allow": ["22/tcp"]}) == ["ufw allow 22/tcp", "ufw --force enable", unit]


@pytest.mark.parametrize("units, active, enabled", [
    (OFF, False, False), (OFF, False, True), (OFF, True, True), ({"ufw.service": ["enabled", "inactive"]}, False, True), (UFW_ON, False, False)],
    ids=["off", "set to be on, its service off", "on, its service off", "set to be on, its service stopped", "off, its service on"])
def test_the_dry_run_names_every_command_ufw_gets(ufw, root, units, active, enabled):
    """Rule 7. Whether its rules are loaded only root can ask: a command that hangs on that says so, and may be skipped."""
    s = ufw(units=units, active=active, enabled=enabled)
    write(root, "/usr/lib/systemd/system/ufw.service", "[Unit]\n")
    if units["ufw.service"][0] == "enabled":
        write(root, "/etc/systemd/system/multi-user.target.wants/ufw.service", "")
    plan = helper.planned("ufw_enable", {"allow": ["22/tcp"]})
    ran = call("ufw_enable", allow=["22/tcp"])["ran"]
    named = [p.partition("   # ")[0] for p in plan]
    assert [c for c in named if c in ran] == ran                                 # all of them, in the order they ran
    assert all("   # only if" in p for p, c in zip(plan, named) if c not in ran)
    assert s.ufw_active and s.at_boot()


@pytest.mark.parametrize("rules", [(), ("allow 22/tcp",)], ids=["a rule added", "none added"])
@pytest.mark.parametrize("how", ["turning it on fails", "the helper ends half-way"])
def test_a_revert_that_stopped_half_way_turns_ufw_on_again_the_next_time(ufw, monkeypatch, rules, how):
    """Putting its service back had unloaded its rules: the next revert found ufw off, took that for how it was, and
    closed the change, or kept it for good (ufw removes no rule then), with the firewall off either way."""
    s = ufw(units=OFF, active=True, enabled=True, rules=rules)
    r = call("ufw_enable", allow=["22/tcp"])
    if how == "turning it on fails":
        s.stuck = {"enable"}
        back = call("revert", change_id=r["change_id"])
        assert not back["ok"] and "is off now" in back["message"]
        s.stuck = set()
    else:
        with monkeypatch.context() as m:
            m.setattr(helper, "_ufw_undo", lambda *a: (_ for _ in ()).throw(helper.Refused("ended here")))
            assert "ended here" in request("revert", change_id=r["change_id"])["error"]
    assert not s.ufw_active and states() == ["applied"]
    back = call("revert", change_id=r["change_id"])
    assert back["ok"] and s.ufw_active and s.at_boot() and s.rules == [f"ufw {x}" for x in rules] and states() == ["reverted"]


class Silent(Ufw):
    """ufw that leaves one question unanswered: the `at`-th of those asked (`ufw status`, `ufw show added`)."""
    at, asked = -1, 0

    def __call__(self, argv):
        if list(argv)[:2] in (["ufw", "status"], ["ufw", "show"]):
            self.asked += 1
            if self.asked == self.at:
                return 1, "", "ERROR: you need to be root"
        return super().__call__(argv)


def started(monkeypatch, units, active, enabled, rules):
    s = Silent(units={k: list(v) for k, v in units.items()}, active=active, enabled=enabled, rules=rules)
    monkeypatch.setattr(helper, "RUN", s)
    return s, lambda: (s.ufw_active, s.conf.read_text(), s.units, s.rules)


STATES = pytest.mark.parametrize("units, active, enabled", [(OFF, True, True), (OFF, False, True), (OFF, False, False), (UFW_ON, True, True),
                                                            (UFW_ON, False, False)],
                                 ids=["on, its service off", "set to be on, its service off", "off", "on", "off, its service on"])


@pytest.mark.parametrize("rules", [("allow 22/tcp",), ()], ids=["none added", "a rule added"])
@STATES
def test_a_question_ufw_doesnt_answer_never_leaves_it_other_than_it_was(root, monkeypatch, units, active, enabled, rules):
    """One unanswered `ufw status` as a revert began was taken for "off" (the review of e5c0dfc): its service was put
    back, which unloads its rules, the firewall stayed off, and the change was closed as reverted. Here each question in
    turn goes unanswered: the change is put back whole, now or by the next revert, and only then closed."""
    for at in range(1, 20):
        s, state = started(monkeypatch, units, active, enabled, rules)
        before = json.dumps(state())
        change = call("ufw_enable", allow=["22/tcp"]).get("change_id")
        assert s.ufw_active
        if change is None:
            return                                  # it was on, with that rule: nothing to put back
        s.asked, s.at = 0, at
        first = request("revert", change_id=change)
        done = first["ok"] and first["result"]["ok"]
        if s.asked < at:
            break                                   # it asks no more than that
        assert s.ufw_active or not active, at       # a firewall that was on is on in between, too
        assert states()[-1] == ("reverted" if done else "applied") and (json.dumps(state()) == before) >= done, at
        if not done:
            assert call("revert", change_id=change)["ok"], at
        assert json.dumps(state()) == before and states()[-1] == "reverted", at
    assert at > 3


@STATES
def test_a_question_ufw_doesnt_answer_as_it_is_turned_on(root, monkeypatch, units, active, enabled):
    for at in range(1, 20):
        s, state = started(monkeypatch, units, active, enabled, ())
        before = json.dumps(state())
        s.at = at
        reply = request("ufw_enable", allow=["22/tcp"])
        if s.asked < at:
            break
        if not reply["ok"] and json.dumps(state()) != before:       # what couldn't be put back is kept, to be reverted
            assert reply["change_id"] and states()[-1] == "failed", at
            assert call("revert", change_id=reply["change_id"])["ok"], at
        assert reply["ok"] and s.ufw_active or json.dumps(state()) == before, at
    assert at > 2


def test_an_answer_that_isnt_ufws_is_no_answer(root, monkeypatch):
    s, state = started(monkeypatch, OFF, True, True, ("allow 22/tcp",))
    change = call("ufw_enable", allow=["22/tcp"])["change_id"]
    for said in ((0, "", ""), (0, "WARN: something\n", ""), (1, "Status: unknown\n", ""), (124, "", "timed out")):
        with monkeypatch.context() as m:
            m.setattr(helper, "RUN", lambda argv, said=said: said if list(argv) == ["ufw", "status"] else s(argv))
            back = call("revert", change_id=change)
        assert not back["ok"] and not back["conflict"] and back["message"].startswith("Nothing was put back: ufw ")
        assert "It stays in History" in back["message"] and s.ufw_active and states() == ["applied"]
    assert call("revert", change_id=change)["ok"] and s.ufw_active


def test_no_more_ports_than_it_keeps(root, monkeypatch):
    s, _ = started(monkeypatch, UFW_ON, False, False, ())
    many = [f"{p}/tcp" for p in range(8000, 8000 + helper.UFW_PORTS + 1)]
    assert "at most 20" in request("ufw_enable", allow=many)["error"] and s.rules == [] and not s.ufw_active
    assert call("ufw_enable", allow=many[:-1])["change_id"] and len(s.rules) == 20 and s.ufw_active


def test_ufw_left_set_to_be_on_isnt_put_back(ufw):
    s = ufw(units=OFF)
    r = call("ufw_enable", allow=["22/tcp"])
    s.stuck = {"--force"}
    back = call("revert", change_id=r["change_id"])
    assert not back["ok"] and "still set to come on when the computer starts" in back["message"] and states() == ["applied"]
    assert s.rules == ["ufw allow 22/tcp"] and "so its rules for 22/tcp were left too" in back["message"]
    s.stuck = set()
    assert call("revert", change_id=r["change_id"])["ok"] and not s.at_boot() and states() == ["reverted"]


def test_ufw_turned_off_by_the_user_since_stays_off(ufw):
    s = ufw(active=True)
    r = call("ufw_enable", allow=["22/tcp"])
    s.ufw_active = False
    s.set(False)
    assert call("revert", change_id=r["change_id"])["ok"] and not s.ufw_active and not s.at_boot()


def test_ufw_removed_since_leaves_nothing_to_put_back(ufw):
    s = ufw(active=True)
    r = call("ufw_enable", allow=["22/tcp"])
    s.gone = True
    back = call("revert", change_id=r["change_id"])
    assert back["ok"] and "ufw isn't installed any more" in back["message"]


def test_a_failure_part_way_that_couldnt_be_undone_is_recorded(root, monkeypatch):
    """ufw couldn't be turned on, and the rule let in first couldn't be taken out again: closed as if it had been."""
    class Failing(Ufw):
        def __call__(self, argv):
            if list(argv)[1:] == ["--force", "enable"]:
                self.stuck = {"22/tcp"}
                return 1, "", "problem running ufw-init"
            return super().__call__(argv)
    s = Failing()
    monkeypatch.setattr(helper, "RUN", s)
    reply = request("ufw_enable", allow=["22/tcp"])
    assert not reply["ok"] and "problem running ufw-init; and not all of it could be put back" in reply["error"]
    assert "still has the rule it added for 22/tcp" in reply["error"] and reply["change_id"] and states() == ["failed"]
    s.stuck = set()
    assert call("revert", change_id=reply["change_id"])["ok"] and s.rules == []


def test_history_keeps_a_revert_that_wasnt_finished(cat, tmp_path, ufw, monkeypatch):
    """In the app: the step isn't counted as reverted, so it can be reverted again."""
    s = ufw(units={"ssh.service": ["enabled", "active"], **UFW_ON})
    host = rooted(make_host(tmp_path, installed=["ufw"]), s, monkeypatch)
    plan = fix.FixPlan("net.firewall", "Turn the firewall on", [fix.RootChange("ufw_enable", {"allow": ["22/tcp"]}, "Turn ufw on")])
    log, res = apply_plan(host, plan)
    assert res.ok and s.rules == ["ufw allow 22/tcp"]
    s.stuck = {"22/tcp"}
    entry = log.entries()[0]
    out = fix.revert_entry(entry, host, log)
    assert [r.ok for r in out] == [False] and "stays in History" in out[0].message
    assert not log.entries()[0]["records"][0]["reverted"]
    s.stuck = set()
    assert [r.ok for r in fix.revert_entry(log.entries()[0], host, log)] == [True] and s.rules == []
    assert log.entries()[0]["records"][0]["reverted"]


# ------------------------------------------------------------------ files too large to be put back

def sites(n, **policies):
    return json.dumps({"policies": {"DisableTelemetry": False, **policies,
                                    "WebsiteFilter": {"Block": [f"https://site{i}.example/*" for i in range(n)]}}},
                      separators=(",", ":"))


@pytest.mark.parametrize("where", ["/etc/firefox/policies/policies.json", "/usr/lib/firefox/distribution/policies.json"],
                         ids=["the administrator's", "the distribution's"])
@pytest.mark.parametrize("request_", [("browser_policy", {"settings": {"DisableTelemetry": True}}),
                                      ("block_extensions", {"ids": ["x@example.org"]})], ids=["a setting", "an extension"])
def test_a_policy_file_that_grows_with_indenting_can_be_put_back(root, where, request_):
    """230,957 bytes became 302,997 with the indentation, which the revert refused to read."""
    before = sites(8000)
    write(root, where, before)
    action, args = request_
    r = call(action, browser="firefox", **args)
    path = root / "etc/firefox/policies/policies.json"
    assert path.stat().st_size <= helper.MAX_FILE and len(json.loads(path.read_text())["policies"]["WebsiteFilter"]["Block"]) == 8000
    assert states() == ["applied"] and call("revert", change_id=r["change_id"])["ok"]
    assert path.read_text() == before if where.startswith("/etc") else not path.exists()


def test_a_small_policy_file_is_still_indented(root):
    write(root, "/etc/firefox/policies/policies.json", sites(100))
    call("browser_policy", browser="firefox", settings={"DisableTelemetry": True})
    assert (root / "etc/firefox/policies/policies.json").read_text().startswith('{\n  "policies": {\n')


def test_a_policy_file_that_cant_be_put_back_isnt_changed(root):
    before = sites(9075)
    assert len(before) < helper.MAX_FILE < len(before) + 200
    path = write(root, "/etc/firefox/policies/policies.json", before)
    reply = request("block_extensions", browser="firefox", ids=[f"{'x' * 60}{i}@example.org" for i in range(20)])
    assert not reply["ok"] and "256 KB" in reply["error"] and "nothing was changed" in reply["error"]
    assert path.read_text() == before and states() == []


def test_a_large_file_an_earlier_helper_wrote_is_put_back(root, monkeypatch):
    before = sites(8000)
    path = write(root, "/etc/firefox/policies/policies.json", before)
    monkeypatch.setattr(helper, "_policy_text", lambda path, data: (json.dumps(data, indent=2) + "\n").encode())
    monkeypatch.setattr(helper, "MAX_FILE", 1 << 20)
    r = call("browser_policy", browser="firefox", settings={"DisableTelemetry": True})
    monkeypatch.undo()
    monkeypatch.setattr(helper, "ROOT", str(root))
    monkeypatch.setattr(helper, "CALLER", (os.getuid(), os.getgid(), "/home/u"))
    monkeypatch.setattr(helper, "RUN", FakeSystem())
    assert path.stat().st_size > helper.MAX_FILE
    assert call("revert", change_id=r["change_id"])["ok"] and path.read_text() == before


def test_a_file_grown_since_is_a_conflict_not_the_end(root, monkeypatch):
    r = call("browser_policy", browser="firefox", settings={"DisableTelemetry": True})
    path = root / "etc/firefox/policies/policies.json"
    monkeypatch.setattr(helper, "MAX_ENTRY", 100_000)
    path.write_bytes(b" " * 200_000)
    out = call("revert", change_id=r["change_id"])
    assert not out["ok"] and out["conflict"] and "edited since" in out["message"] and path.exists()
    assert call("revert", change_id=r["change_id"], force=True)["ok"] and not path.exists()


def test_a_change_whose_record_couldnt_be_read_back_isnt_made(root, monkeypatch):
    before = sites(100)
    path = write(root, "/etc/firefox/policies/policies.json", before)
    monkeypatch.setattr(helper, "MAX_ENTRY", 65536 + 3000)
    reply = request("browser_policy", browser="firefox", settings={"DisableTelemetry": True})
    assert not reply["ok"] and "too large to be kept" in reply["error"] and path.read_text() == before and states() == []


# ------------------------------------------------------------------ access lists

def acl(user=1234, perms=4):
    """rw- for its owner, `perms` for one more account, nothing for its group or others (linux/posix_acl_xattr.h)."""
    entries = [(1, 6, 0xFFFFFFFF), (2, perms, user), (4, 0, 0xFFFFFFFF), (0x10, perms, 0xFFFFFFFF), (0x20, 0, 0xFFFFFFFF)]
    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in entries)


def with_acl(path):
    try:
        os.setxattr(path, ACL, acl())
    except OSError as e:
        if e.errno == errno.ENOTSUP:
            pytest.skip("no ACLs on this filesystem")
        raise
    return os.getxattr(path, ACL)


def failing(monkeypatch, call_, name, code):
    real = getattr(os, call_)

    def fails(at, attr, *a, **k):
        if attr == name:
            raise OSError(code, os.strerror(code))
        return real(at, attr, *a, **k)
    monkeypatch.setattr(os, call_, fails)


def test_an_access_list_stays_through_a_change_and_back(root):
    path = write(root, "/etc/firefox/policies/policies.json", sites(3))
    kept = with_acl(path)
    r = call("browser_policy", browser="firefox", settings={"DisableTelemetry": True})
    assert os.getxattr(path, ACL) == kept and path.stat().st_mode & 0o777 == 0o640
    assert call("revert", change_id=r["change_id"])["ok"] and os.getxattr(path, ACL) == kept


@pytest.mark.parametrize("call_, code", [("setxattr", errno.ENOSPC), ("setxattr", errno.EPERM), ("getxattr", errno.EIO)])
def test_a_file_whose_access_list_cant_be_kept_isnt_replaced(root, monkeypatch, call_, code):
    """No room for the list on the new copy: the change was made without it, and Revert didn't bring it back."""
    before = sites(3)
    path = write(root, "/etc/firefox/policies/policies.json", before)
    kept = with_acl(path)
    with monkeypatch.context() as m:
        failing(m, call_, ACL, code)
        reply = request("browser_policy", browser="firefox", settings={"DisableTelemetry": True})
    assert not reply["ok"] and "access list (ACL) couldn't be kept" in reply["error"] and "change_id" not in reply
    assert path.read_text() == before and os.getxattr(path, ACL) == kept
    assert os.listdir(path.parent) == ["policies.json"] and states() == ["failed"]


def test_a_label_that_cant_be_kept_stops_it_too(root, monkeypatch):
    path = write(root, "/etc/firefox/policies/policies.json", sites(3))
    real = os.getxattr
    monkeypatch.setattr(os, "getxattr", lambda at, name, **k: (b"new" if isinstance(at, int) else b"etc_t") if "selinux" in name
                        else real(at, name, **k))
    failing(monkeypatch, "setxattr", "security.selinux", errno.EACCES)
    reply = request("browser_policy", browser="firefox", settings={"DisableTelemetry": True})
    assert not reply["ok"] and "SELinux label couldn't be kept" in reply["error"] and "true" not in path.read_text()


def test_a_filesystem_with_no_attributes_stops_nothing(root, monkeypatch):
    write(root, "/etc/firefox/policies/policies.json", sites(3))
    failing(monkeypatch, "getxattr", ACL, errno.ENOTSUP)
    assert call("browser_policy", browser="firefox", settings={"DisableTelemetry": True})["changed"]


def test_a_folders_own_list_isnt_given_to_a_file_without_one(root, tmp_path):
    """A folder's default list goes to every new file in it: the copy written in a file's place isn't one."""
    path = write(root, "/etc/firefox/policies/policies.json", sites(3))
    mine = tmp_path / "home/notes.conf"
    mine.parent.mkdir()
    mine.write_text("a=1\n")
    mine.chmod(0o600)
    with_acl(path)                                           # skipped where there are none
    os.removexattr(path, ACL)
    path.chmod(0o644)
    for folder in (path.parent, mine.parent):
        os.setxattr(folder, "system.posix_acl_default", acl(perms=6))
    call("browser_policy", browser="firefox", settings={"DisableTelemetry": True})
    fix._write_atomic(mine, b"a=2\n")
    for p, mode in ((path, 0o644), (mine, 0o600)):
        with pytest.raises(OSError):
            os.getxattr(p, ACL)
        assert p.stat().st_mode & 0o777 == mode


def test_the_apps_own_writes_keep_a_files_access_list_or_leave_it(tmp_path, monkeypatch):
    path = tmp_path / "settings.conf"
    path.write_text("a=1\n")
    kept = with_acl(path)
    fix._write_atomic(path, b"a=2\n")
    assert os.getxattr(path, ACL) == kept and path.read_text() == "a=2\n"
    failing(monkeypatch, "setxattr", ACL, errno.ENOSPC)
    with pytest.raises(OSError, match="access list"):
        fix._write_atomic(path, b"a=3\n")
    assert path.read_text() == "a=2\n" and os.listdir(tmp_path) == ["settings.conf"]


# ------------------------------------------------------------------ /tmp in memory

def test_a_mount_unit_that_couldnt_be_disabled_isnt_put_back(root, monkeypatch):
    write(root, "/usr/share/systemd/tmp.mount", "[Mount]\nWhat=tmpfs\nWhere=/tmp\nType=tmpfs\n")
    s = FakeSystem()
    stuck = [True]

    def run(argv):
        if list(argv)[:2] == ["systemctl", "disable"] and stuck[0]:
            return 1, "", "Failed to disable unit: Read-only file system"
        return s(argv)
    monkeypatch.setattr(helper, "RUN", run)
    r = call("enable_tmp_mount")
    assert r["changed"], r
    back = call("revert", change_id=r["change_id"])
    assert not back["ok"] and "tmp.mount is still enabled" in back["message"] and states() == ["applied"]
    stuck[0] = False
    assert call("revert", change_id=r["change_id"])["ok"] and states() == ["reverted"]
