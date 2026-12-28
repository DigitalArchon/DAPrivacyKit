"""What the fourth look at the firewall's revert found: ufw or systemctl not answering once, or not starting, was taken for
ufw not being installed, for a service that is off, or was kept in the journal as a state no revert could work with. Here
every question in turn goes unanswered, as the change is made and as it is put back."""

from __future__ import annotations

import json
import os

import pytest

from daprivacyscanner import helper
from test_review_b14_helper import call, request, write
from test_review_b15_helper import Ufw

OFF = {"ufw.service": ["disabled", "inactive"]}
ON = {"ufw.service": ["enabled", "active"]}
STOPPED = {"ufw.service": ["enabled", "inactive"]}
STATES = {"on, its service off": (OFF, True, True), "set to be on, its service off": (OFF, False, True), "off, its service off": (OFF, False, False),
          "on": (ON, True, True), "off, its service on": (ON, False, False), "set to be on, its service stopped": (STOPPED, False, True)}
QUESTIONS = (["ufw", "status"], ["ufw", "show"], ["systemctl", "show"], ["systemctl", "is-enabled"], ["systemctl", "is-active"])


class Silent(Ufw):
    """ufw and systemd that answer nothing, once: to question number `at`, with exit status `code`."""
    at, asked, code = -1, 0, 1

    def __call__(self, argv):
        if list(argv)[:2] in QUESTIONS:
            self.asked += 1
            if self.asked == self.at:
                return self.code, "", "" if self.code < 2 else "it didn't start, or took too long"
        return super().__call__(argv)

    def now(self):
        return json.dumps((self.ufw_active, self.conf.read_text(), self.units, sorted(self.rules)), default=list)


@pytest.fixture
def ufw(tmp_path, monkeypatch):
    monkeypatch.setattr(helper, "CALLER", (os.getuid(), os.getgid(), "/home/u"))
    made = []

    def there(state, rules=()):
        root = tmp_path / str(len(made))
        monkeypatch.setattr(helper, "ROOT", str(root))
        for program in ("usr/sbin/ufw", "usr/bin/systemctl"):
            write(root, f"/{program}", "")
        (root / "run/systemd/system").mkdir(parents=True)
        units, active, enabled = STATES[state]
        s = Silent(units={k: list(v) for k, v in units.items()}, active=active, enabled=enabled, rules=rules)
        monkeypatch.setattr(helper, "RUN", s)
        made.append(s)
        return s
    return there


def states():
    return [c["state"] for c in call("list_changes")["changes"]]


@pytest.mark.parametrize("code", [0, 1, 124, 127])
@pytest.mark.parametrize("state", list(STATES))
def test_a_question_nobody_answers_as_it_is_put_back(ufw, state, code):
    """Whatever the first revert says, the firewall is as before once one says it is done."""
    for at in range(1, 30):
        s = ufw(state)
        before = s.now()
        change = call("ufw_enable", allow=["22/tcp"])["change_id"]
        s.asked, s.at, s.code = 0, at, code
        first = request("revert", change_id=change)
        done = first["ok"] and first["result"]["ok"]
        if s.asked < at:
            assert at > 3
            return                                          # it asks no more than that
        if done:
            assert s.now() == before and states() == ["reverted"], (at, first)
        else:
            assert states() == ["applied"], (at, first)
            if "on" == state[:2] and "Nothing was put back" in json.dumps(first):
                assert s.ufw_active
            assert call("revert", change_id=change)["ok"] and s.now() == before, (at, first)
    raise AssertionError("it never stops asking")


@pytest.mark.parametrize("code", [0, 1, 124, 127])
@pytest.mark.parametrize("state", list(STATES))
def test_a_question_nobody_answers_as_it_is_turned_on(ufw, state, code):
    for at in range(1, 30):
        s = ufw(state)
        before = s.now()
        s.at, s.code = at, code
        made = request("ufw_enable", allow=["22/tcp"])
        if s.asked < at:
            assert at > 3
            return
        change = (made.get("result") or {}).get("change_id") or made.get("change_id")
        if change is None:
            assert not made["ok"] and s.now() == before, (at, made)
            continue
        back = call("revert", change_id=change)
        assert back["ok"] and s.now() == before and states() == ["reverted"], (at, made, back)
    raise AssertionError("it never stops asking")


def test_ufw_that_is_really_gone_is_said_to_be(ufw):
    s = ufw("off, its service off")
    change = call("ufw_enable", allow=["22/tcp"])["change_id"]
    os.unlink(helper.ROOT + "/usr/sbin/ufw")
    s.gone = True
    back = call("revert", change_id=change)
    assert back["ok"] and "ufw isn't installed any more" in back["message"] and states() == ["reverted"]


def test_a_service_nobody_answers_for_isnt_one_that_isnt_installed(ufw):
    """`systemctl show` that fails said "ufw.service isn't installed": the service was left as the change made it."""
    s = ufw("off, its service off")
    change = call("ufw_enable", allow=["22/tcp"])["change_id"]
    s.asked, s.at, s.code = 0, 1, 124
    back = call("revert", change_id=change, force=True)
    assert not back["ok"] and "systemctl didn't say how ufw.service is set up" in back["message"] and s.ufw_active


def test_where_there_is_no_systemd_ufw_has_no_service(ufw):
    s = ufw("off, its service off")
    os.rmdir(helper.ROOT + "/run/systemd/system")

    def without(argv):
        return (1, "", "System has not been booted with systemd as init system") if argv[0] == "systemctl" else s(argv)
    helper.RUN = without
    change = call("ufw_enable", allow=["22/tcp"])["change_id"]
    assert s.ufw_active and call("revert", change_id=change)["ok"] and not s.ufw_active and s.rules == []


def test_ufws_settings_kept_elsewhere_are_read_and_not_written(ufw):
    """/etc/ufw/ufw.conf a link: what it was set to wasn't known, so what became of it wasn't said, and the change was closed."""
    s = ufw("set to be on, its service off")
    real = s.conf.with_name("kept.conf")
    s.conf.rename(real)
    s.conf.symlink_to(real.name)
    change = call("ufw_enable", allow=["22/tcp"])["change_id"]
    back = call("revert", change_id=change)
    assert not back["ok"] and "ufw was set to come on when the computer starts, and is not now" in back["message"]
    assert "Put ENABLED=yes in it" in back["message"] and states() == ["applied"] and s.rules == [] and not s.ufw_active
    s.set(True)                                             # as it says to
    assert call("revert", change_id=change)["ok"] and s.at_boot() and states() == ["reverted"] and s.conf.is_symlink()


@pytest.mark.parametrize("unit, on", [("fstrim.timer", True), ("avahi-daemon.service", False)])
@pytest.mark.parametrize("reverting", [False, True])
def test_a_question_nobody_answers_about_a_service(ufw, unit, on, reverting):
    for at in range(1, 30):
        s = ufw("on")
        s.units[unit] = ["disabled", "inactive"] if on else ["enabled", "active"]
        before, ask = s.now(), {"unit": unit, "enable": on, "start": on}
        s.at, s.code = (-1 if reverting else at), 124
        made = request("set_service", **ask)
        change = (made.get("result") or {}).get("change_id") or made.get("change_id")
        first = None
        if reverting:
            s.asked, s.at = 0, at
            first = request("revert", change_id=change, force=True)
        if s.asked < at:
            assert at > 3
            return
        s.at = -1
        if change is None:
            assert not made["ok"] and s.now() == before, (at, made)
        elif not reverting or not (first["ok"] and first["result"]["ok"]):
            back = call("revert", change_id=change)
            assert back["ok"], (at, made, first, back)
        assert s.now() == before, (at, made, first)
    raise AssertionError("it never stops asking")


@pytest.mark.parametrize("code", [1, 124])
@pytest.mark.parametrize("reverting", [False, True])
def test_a_question_nobody_answers_about_masked_services(ufw, code, reverting):
    """Avahi turned off is masked. A revert that stopped once it was unmasked left it "disabled": the next one called that a
    change somebody had made since."""
    units = ["avahi-daemon.socket", "avahi-daemon.service"]
    for at in range(1, 40):
        s = ufw("on")
        s.units.update({u: ["enabled", "active"] for u in units})
        before = s.now()
        s.at, s.code = (-1 if reverting else at), code
        made = request("set_service", units=units, enable=False, start=False, mask=True)
        change = (made.get("result") or {}).get("change_id") or made.get("change_id")
        first = None
        if reverting:
            s.asked, s.at = 0, at
            first = request("revert", change_id=change)
        if s.asked < at:
            assert at > 5
            return
        s.at = -1
        if change is None:
            assert not made["ok"] and s.now() == before, (at, made)
        elif not reverting or not (first["ok"] and first["result"]["ok"]):
            back = call("revert", change_id=change)
            assert back["ok"], (at, made, first, back)
        assert s.now() == before, (at, made, first)
    raise AssertionError("it never stops asking")


def test_what_somebody_else_did_since_is_still_a_conflict(ufw):
    s = ufw("on")
    s.units["avahi-daemon.service"] = ["enabled", "active"]
    change = call("set_service", units=["avahi-daemon.service"], enable=False, start=False, mask=True)["change_id"]
    s.units["avahi-daemon.service"] = ["disabled", "inactive"]          # unmasked by hand, no revert was tried
    back = call("revert", change_id=change)
    assert not back["ok"] and back["conflict"] and s.units["avahi-daemon.service"] == ["disabled", "inactive"]
