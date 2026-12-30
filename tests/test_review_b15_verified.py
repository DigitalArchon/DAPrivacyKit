"""The review of 43020bf, group 3: what a command answered isn't what happened. A setting that wasn't taken isn't "applied",
one that didn't go back isn't "reverted"; a unit being enabled and running are two things, each recorded and put back; and
Presentation mode, the Outbox and the daily clean-up say what is so now."""

from __future__ import annotations

import itertools

import pytest

from conftest import make_host, make_scan
from daprivacyscanner.checks import load_all
from daprivacyscanner.checks._util import systemctl_state
from daprivacyscanner.checks.guides import TMPFILES_TIMER
from daprivacyscanner.fix import BluetoothSet, FixError, FixPlan, GSettingsSet, KConfigSet, NmSet, UserUnitSet, XfconfSet, _gvariant, apply_plan, nm_same, not_back, not_taken, revert_entry
from daprivacyscanner.host import CANT_RUN, TIMED_OUT, CommandResult, NoAnswer
from daprivacyscanner.tools import integration
from daprivacyscanner.tools import presentation as P
from daprivacyscanner.undo import UndoLog
from fakes import APPLETSRC_6, OK, FakeGSettings, FakeKwriteconfig, FakeNmcli, FakePlasmaShell, FakeUserSystemctl, fail
from test_guides import build
from test_presentation import DISABLED, ENABLED, NOTIF, FakeInhibitor, gnome_host

UNIT = "daprivacyscanner-outbox.path"


def log_for(h):
    return UndoLog(h.home / ".local/state/daprivacyscanner")


def go(h, *actions):
    log = log_for(h)
    return log, apply_plan(FixPlan("x", "t", list(actions)), h, log)


# ------------------------------------------------------------------ a setting that isn't taken, or doesn't go back

class Xfconf:
    def __init__(self, value):
        self.value = value

    def __call__(self, a):
        if "-r" in a:
            self.value = None
        elif "-s" in a:
            self.value = a[-1]
        elif self.value is None:
            return fail("Property does not exist")
        return CommandResult(a, 0, "" if "-s" in a or "-r" in a else f"{self.value}\n")


class Bluetooth:
    def __init__(self):
        self.value = {"discoverable": "yes"}

    def __call__(self, a):
        if a[1] == "show":
            return CommandResult(a, 0, "Controller 00:11:22:33:44:55 (public)\n\tName: box\n\tAlias: box\n"
                                       f"\tPowered: yes\n\tDiscoverable: {self.value['discoverable']}\n\tPairable: no\n")
        self.value["discoverable"] = {"on": "yes", "off": "no"}[a[2]]
        return OK


UUID = "11111111-2222-3333-4444-555555555555"


def settings(tmp_path):
    """Every kind of setting, on a computer of its own: (its name, the host, what its program holds, the step, whether a call writes)."""
    def one(name, program, fake, step, writes):
        h = make_host(tmp_path / name, home_files={".config/klipperrc": "[General]\nKeepClipboardContents=true\n"} if name == "kde" else {})
        if name == "kde":
            fake, step = FakeKwriteconfig(h.home / ".config"), step(h)
        h.runner.handlers[program] = fake
        return h, fake, step, writes
    return {
        "gnome": lambda: one("gnome", "gsettings", FakeGSettings({("org.gnome.desktop.privacy", "remember-recent-files"): "true"}),
                             GSettingsSet("org.gnome.desktop.privacy", "remember-recent-files", "false"), lambda a: a[1] in ("set", "reset")),
        "xfce": lambda: one("xfce", "xfconf-query", Xfconf("true"), XfconfSet("xfce4-notifyd", "/log", "bool", "false"), lambda a: "-s" in a or "-r" in a),
        "kde": lambda: one("kde", "kwriteconfig6", None, lambda h: KConfigSet("kwriteconfig6", h.home / ".config/klipperrc", "klipperrc", "General",
                                                                              "KeepClipboardContents", "false"), lambda a: True),
        "network": lambda: one("network", "nmcli", FakeNmcli({UUID: {"connection.id": "Home", "ipv6.ip6-privacy": "0"}}),
                               NmSet(UUID, "Home", "ipv6.ip6-privacy", "2"), lambda a: "modify" in a),
        "bluetooth": lambda: one("bluetooth", "bluetoothctl", Bluetooth(), BluetoothSet("discoverable", "off"), lambda a: a[1] != "show"),
    }


KINDS = ["gnome", "xfce", "kde", "network", "bluetooth"]


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s: None)


def ignoring(h, program, fake, writes, on):
    """That program, saying that all is well of a write it leaves undone, while `on`."""
    h.runner.handlers[program] = lambda a: OK if on["ignores"] and writes(a) else fake(a)


@pytest.mark.parametrize("kind", KINDS)
def test_a_setting_that_isnt_taken_isnt_applied(tmp_path, kind):
    h, fake, step, writes = settings(tmp_path)[kind]()
    program = next(iter(h.runner.handlers))
    ignoring(h, program, fake, writes, {"ignores": True})
    log, res = go(h, step)
    assert not res.ok and "didn't take" in res.error, res


@pytest.mark.parametrize("kind", KINDS)
def test_a_setting_that_doesnt_go_back_stays_to_be_reverted(tmp_path, kind):
    h, fake, step, writes = settings(tmp_path)[kind]()
    program, on = next(iter(h.runner.handlers)), {"ignores": False}
    ignoring(h, program, fake, writes, on)
    log, res = go(h, step)
    assert res.ok, res
    on["ignores"] = True
    [r] = revert_entry(log.get(res.entry_id), h, log)
    assert not r.ok and not r.conflict and "back" in r.message and "Try it again" in r.message, r
    on["ignores"] = False
    [r] = revert_entry(log.get(res.entry_id), h, log)
    assert r.ok and log.get(res.entry_id)["state"] == "reverted"


def test_a_setting_that_cant_be_read_again_is_kept_to_be_reverted(tmp_path):
    h = make_host(tmp_path)
    xf, reads = Xfconf("true"), []

    def program(a):
        if "-s" in a or "-r" in a:
            return xf(a)
        reads.append(a)
        return CommandResult(a, TIMED_OUT, "", "timed out") if len(reads) > 1 else xf(a)
    h.runner.handlers["xfconf-query"] = program
    log, res = go(h, XfconfSet("xfce4-notifyd", "/log", "bool", "false"))
    assert not res.ok and "didn't answer" in res.error and xf.value == "false"
    h.runner.handlers["xfconf-query"] = xf
    [r] = revert_entry(log.get(res.entry_id), h, log)
    assert r.ok and xf.value == "true"


def test_a_setting_that_isnt_set_goes_back_to_not_set(tmp_path):
    h = make_host(tmp_path)
    h.runner.handlers["xfconf-query"] = xf = Xfconf(None)
    log, res = go(h, XfconfSet("xfce4-notifyd", "/log", "bool", "false"))
    assert res.ok and xf.value == "false"
    [r] = revert_entry(log.get(res.entry_id), h, log)
    assert r.ok and xf.value is None


@pytest.mark.parametrize("one, other, same", [
    ("300", "uint32 300", True), ("[]", "@as []", True), ("'x'", '"x"', True), ("['a','b']", "['a', 'b']", True), ("1", "1.0", True), ("-1", "int32 -1", True), ("-1", "-1.0", True), ("-1", "1", False),
    ("true", "false", False), ("['a', 'b']", "['b', 'a']", False), ("'300'", "300", False), ("'uint32 3'", "3", False), ("[]", "['a']", False)])
def test_values_of_gsettings_compare_by_what_they_say(one, other, same):
    assert (_gvariant(one) == _gvariant(other)) is same


@pytest.mark.parametrize("was, now, said", [("true", "uint32 1", "back to true: it is uint32 1"), (None, "false", "back to its default: it is false")])
def test_what_didnt_go_back_is_said_in_words(tmp_path, was, now, said):
    """The value it was to have, or that it was to have none."""
    assert said in not_back("The setting", was, now).message
    assert "back to its default: it is not set" in not_back("The setting", was, None, True).message
    assert "didn't take 3: it is not set" in not_taken("The setting", "3", None) and "it is 5" in not_taken("The setting", "3", "5")


def test_a_default_that_an_update_changed_is_back_all_the_same(tmp_path, monkeypatch):
    h = make_host(tmp_path)
    where = ("org.gnome.desktop.privacy", "remember-recent-files")
    h.runner.handlers["gsettings"] = g = FakeGSettings({where: "'old default'"})
    record = {"kind": "gsettings", "schema": where[0], "key": where[1], "before": "true", "after": "'old default'", "was_default": True}
    for default, ok in ((True, True), (False, False)):
        monkeypatch.setattr(GSettingsSet, "was_default", staticmethod(lambda *a, d=default: d))
        h.runner.handlers["gsettings"] = lambda a: OK if a[1] == "reset" else g(a)
        assert GSettingsSet.revert(record, P._ctx(h)).ok is ok


def test_no_xfconf_is_no_setting_and_not_no_answer(tmp_path):
    assert XfconfSet._get(make_host(tmp_path), "xfce4-notifyd", "/log") is None


@pytest.mark.parametrize("found, ok", [("false", True), ("true", False), (None, False)])
def test_a_kde_setting_that_is_the_systems_isnt_written_again(tmp_path, found, ok):
    """kwriteconfig leaves out of the user's file what the system's files say already: what KDE's programs find counts."""
    h = make_host(tmp_path)
    h.runner.handlers["kwriteconfig6"] = lambda a: OK
    h.runner.handlers["kreadconfig6"] = lambda a: fail("no") if found is None else CommandResult(a, 0, found + "\n")
    log, res = go(h, KConfigSet("kwriteconfig6", h.home / ".config/klipperrc", "klipperrc", "General", "KeepClipboardContents", "false"))
    assert res.ok is ok, res


def test_networkmanager_says_a_value_with_what_it_means(tmp_path):
    h = make_host(tmp_path)
    fake = FakeNmcli({UUID: {"connection.id": "Home", "ipv6.ip6-privacy": "0 (disabled)"}})

    def nmcli(a):
        r = fake(a)
        if "modify" in a:
            fake.connections[UUID]["ipv6.ip6-privacy"] = "2 (enabled, prefer temporary IP)"
        return r
    h.runner.handlers["nmcli"] = nmcli
    log, res = go(h, NmSet(UUID, "Home", "ipv6.ip6-privacy", "2"))
    assert res.ok, res


@pytest.mark.parametrize("before, words", [("", "the default"), ("1", "1")])
def test_a_networks_setting_is_said_in_words_at_each_turn(tmp_path, before, words):
    h = make_host(tmp_path)
    h.runner.handlers["nmcli"] = fake = FakeNmcli({UUID: {"connection.id": "Home", "ipv6.ip6-privacy": before}})
    log, res = go(h, NmSet(UUID, "Home", "ipv6.ip6-privacy", "2"))
    entry = log.get(res.entry_id)
    record = entry["records"][0]
    assert NmSet.changed_back(record, h) is None and NmSet.changed_back({**record, "uuid": "gone"}, h) is None      # (one that isn't there says nothing)
    fake.connections[UUID]["ipv6.ip6-privacy"] = "0 (disabled)"
    [r] = revert_entry(entry, h, log)
    assert r.conflict and "has changed since" in r.message and f"back to {words}, over the value it has now (0 (disabled))" in r.force_does
    fake.connections[UUID]["ipv6.ip6-privacy"] = "2"
    h.runner.handlers["nmcli"] = lambda a: OK if "modify" in a else fake(a)
    [r] = revert_entry(entry, h, log)
    assert not r.ok and f"couldn't be put back to {'its default' if not before else before}: it is 2" in r.message
    h.runner.handlers["nmcli"] = lambda a: fail("no answer")
    assert "no longer exists" in revert_entry(entry, h, log)[0].message
    # put back though it can't be read first (a plan that failed, undone): the command's own answer counts then
    reads = []

    def nmcli(a):
        reads.append(a)
        return fail("busy") if len(reads) == 1 else fake(a)
    h.runner.handlers["nmcli"] = nmcli
    assert NmSet.revert(record, P._ctx(h), force=True).ok and fake.connections[UUID]["ipv6.ip6-privacy"] == before


def test_a_bluetooth_name_that_isnt_taken_isnt_told(tmp_path):
    """The name it has can be the one somebody gave the computer: it is in no message, and no other setting is called a name."""
    for what, value, said in (("alias", "computer", "Bluetooth's name didn't take computer: it is another one"), ("discoverable", "off", "Bluetooth discoverable didn't take")):
        h = make_host(tmp_path / what)
        h.runner.handlers["bluetoothctl"] = lambda a: OK if a[1] != "show" else CommandResult(a, 0, "Controller 00:11:22:33:44:55 (public)\n\tName: Jos-box\n"
                                                                                             "\tAlias: Jos-box\n\tPowered: yes\n\tDiscoverable: yes\n")
        _, res = go(h, BluetoothSet(what, value))
        assert not res.ok and said in res.error and "Jos-box" not in res.error


def test_the_adapters_own_name_can_be_another_than_recorded(tmp_path):
    h = make_host(tmp_path)
    names = {"Name": "box-renamed", "Alias": "Printer"}

    def bluetoothctl(a):
        if a[1] == "show":
            return CommandResult(a, 0, "Controller 00:11:22:33:44:55 (public)\n" + "".join(f"\t{k}: {v}\n" for k, v in names.items()) + "\tPowered: yes\n")
        if a[1] == "reset-alias":
            names["Alias"] = names["Name"]
        return OK
    h.runner.handlers["bluetoothctl"] = bluetoothctl
    record = {"kind": "bluetooth", "what": "alias", "before": "box", "after": "Printer", "default_alias": True}
    assert BluetoothSet.revert(record, P._ctx(h)).ok and names["Alias"] == "box-renamed"
    names["Alias"] = "Printer"
    assert not BluetoothSet.revert({**record, "default_alias": False}, P._ctx(h)).ok


# ------------------------------------------------------------------ enabled, and running

@pytest.mark.parametrize("now, want, commands", [
    ("enabled active", "enabled active", []), ("enabled active", "disabled inactive", ["disable --now"]), ("disabled inactive", "enabled active", ["enable --now"]),
    ("enabled active", "enabled inactive", ["stop"]), ("enabled inactive", "enabled active", ["start"]), ("enabled active", "disabled active", ["disable"]),
    ("disabled active", "enabled active", ["enable"]), ("enabled inactive", "disabled active", ["disable", "start"]), ("disabled active", "enabled inactive", ["enable", "stop"]),
    ("static active", "static inactive", ["stop"]), ("static inactive", "static active", ["start"]), ("enabled failed", "enabled inactive", [])])
def test_the_commands_are_as_few_as_it_takes(now, want, commands):
    assert UserUnitSet._to("x.timer", tuple(now.split()), tuple(want.split())) == [["systemctl", "--user", *c.split(), "x.timer"] for c in commands]


@pytest.mark.parametrize("state, words", [
    ("enabled active", "enabled"), ("disabled inactive", "disabled"), ("static inactive", "static"), ("enabled inactive", "enabled, and not running"),
    ("disabled active", "disabled, and running"), ("enabled failed", "enabled, and not running (failed)"), ("disabled failed", "disabled, and not running (failed)")])
def test_a_unit_in_words(state, words):
    assert UserUnitSet._words(tuple(state.split())) == words


@pytest.mark.parametrize("before, active, missing", [("enabled", None, ("disabled", "inactive")), ("disabled", None, ("enabled", "active")),
                                                     ("disabled", "active", ("enabled", "active"))])
def test_what_an_entry_leaves_out_follows_from_what_it_has(before, active, missing):
    record = {"unit": UNIT, "before": before, **({"before_active": active} if active else {})}
    assert UserUnitSet._was(record, "after") == missing
    assert UserUnitSet._was(record, "before") == (before, active or {"enabled": "active", "disabled": "inactive"}[before])


def test_a_unit_changed_by_hand_goes_back_when_the_user_says_so(tmp_path):
    h = make_host(tmp_path)
    h.runner.handlers["systemctl"] = sc = FakeUserSystemctl({UNIT: "disabled"})
    log, res = go(h, UserUnitSet(UNIT, True))
    sc.units[UNIT], sc.active[UNIT] = "masked", "active"
    [r] = revert_entry(log.get(res.entry_id), h, log)
    assert r.conflict and "now masked, and running" in r.message
    [r] = revert_entry(log.get(res.entry_id), h, log, force=True)
    assert r.ok and (sc.units[UNIT], sc.active[UNIT]) == ("disabled", "inactive")


def test_an_older_entry_says_nothing_of_whether_it_runs(tmp_path):
    h = make_host(tmp_path)
    h.runner.handlers["systemctl"] = FakeUserSystemctl({UNIT: "enabled"}, {UNIT: "inactive"})
    record = {"kind": "userunit", "unit": UNIT, "before": "disabled", "after": "enabled"}
    assert UserUnitSet.changed_back(record, h) is None and UserUnitSet.changed_back({**record, "after_active": "active"}, h)


STATES = list(itertools.product(("enabled", "disabled"), ("active", "inactive")))


@pytest.mark.parametrize("before", STATES)
@pytest.mark.parametrize("enable", [True, False])
def test_a_unit_goes_back_to_what_it_was_in_both(tmp_path, before, enable):
    h = make_host(tmp_path)
    h.runner.handlers["systemctl"] = sc = FakeUserSystemctl({UNIT: before[0]}, {UNIT: before[1]})
    log, res = go(h, UserUnitSet(UNIT, enable))
    assert res.ok and (sc.units[UNIT], sc.active[UNIT]) == (("enabled", "active") if enable else ("disabled", "inactive"))
    [r] = revert_entry(log.get(res.entry_id), h, log)
    assert r.ok and (sc.units[UNIT], sc.active[UNIT]) == before, r
    hint = UserUnitSet.undo_hint(log.get(res.entry_id)["records"][0])
    assert bool(hint) is (before != (("enabled", "active") if enable else ("disabled", "inactive")))


def test_one_enabled_that_doesnt_start_is_not_set_up_and_can_be_put_back(tmp_path):
    h = make_host(tmp_path)
    sc = FakeUserSystemctl({UNIT: "disabled"})

    def failing(a):
        r = sc(a)
        if "enable" in a:
            sc.active[UNIT] = "failed"
            return fail(f"Job for {UNIT} failed.")
        return r
    h.runner.handlers["systemctl"] = failing
    with pytest.raises(FixError) as e:
        UserUnitSet(UNIT, True).apply(P._ctx(h))
    assert (e.value.record["after"], e.value.record["after_active"]) == ("enabled", "failed")       # half of it is done, and known
    sc.units[UNIT], sc.active[UNIT] = "disabled", "inactive"
    log, res = go(h, UserUnitSet(UNIT, True))
    assert not res.ok and "failed" in res.error and sc.units[UNIT] == "disabled" and not any("NOT" in x for x in res.rolled_back), res


@pytest.mark.parametrize("then", ["failed", "inactive"])
def test_one_that_systemctl_said_was_started_and_wasnt(tmp_path, then):
    h = make_host(tmp_path)
    sc = FakeUserSystemctl({UNIT: "disabled"})

    def skipped(a):
        r = sc(a)
        if "--now" in a:
            sc.active[UNIT] = then
        return r
    h.runner.handlers["systemctl"] = skipped
    log, res = go(h, UserUnitSet(UNIT, True))
    assert not res.ok and f"does not run ({then})" in res.error
    assert sc.units[UNIT] == "disabled" and res.rolled_back == [f"{UNIT} back to disabled"], res


def test_one_that_systemctl_left_as_it_was_has_nothing_to_put_back(tmp_path):
    h = make_host(tmp_path)
    sc = FakeUserSystemctl({UNIT: "disabled"})
    h.runner.handlers["systemctl"] = lambda a: OK if "enable" in a else sc(a)
    log, res = go(h, UserUnitSet(UNIT, True))
    assert not res.ok and "is disabled, though systemctl said" in res.error
    assert not [e for e in log.entries() if e.get("records")]


def test_one_that_cant_be_read_afterwards_is_kept_to_be_put_back(tmp_path):
    h = make_host(tmp_path)
    sc, on = FakeUserSystemctl({UNIT: "disabled"}), {"answers": True}

    def systemctl(a):
        if a[2].startswith("is-") and not on["answers"]:
            return CommandResult(a, 1, "", "Failed to connect to bus: Connection refused")
        if "enable" in a:
            on["answers"] = False
        return sc(a)
    h.runner.handlers["systemctl"] = systemctl
    log, res = go(h, UserUnitSet(UNIT, True))
    assert not res.ok and "couldn't be read" in res.error and sc.units[UNIT] == "enabled"
    [r] = revert_entry(log.get(res.entry_id), h, log)
    assert not r.ok and not r.conflict and "Try it again" in r.message and sc.units[UNIT] == "enabled"      # nothing is done blind
    on["answers"] = True
    [r] = revert_entry(log.get(res.entry_id), h, log)
    assert r.ok and (sc.units[UNIT], sc.active[UNIT]) == ("disabled", "inactive")


def test_one_that_cant_be_read_beforehand_is_left_alone(tmp_path):
    h = make_host(tmp_path)
    calls = []

    def systemctl(a):
        calls.append(a)
        return CommandResult(a, TIMED_OUT, "", "timed out")
    h.runner.handlers["systemctl"] = systemctl
    log, res = go(h, UserUnitSet(UNIT, True))
    assert not res.ok and "couldn't be read" in res.error and not [a for a in calls if "enable" in a]


def test_one_there_isnt(tmp_path):
    h = make_host(tmp_path)
    h.runner.handlers["systemctl"] = FakeUserSystemctl({})
    log, res = go(h, UserUnitSet(UNIT, True))
    assert not res.ok and "There is no" in res.error


@pytest.mark.parametrize("since, ok, conflict", [
    (("enabled", "failed"), True, False),               # stopped by itself: the running part is as it was before already, the rest goes back
    (("disabled", "active"), True, False),              # turned off by hand, and it still runs: that part goes back
    (("disabled", "inactive"), True, False),            # already
    (("masked", "inactive"), False, True)])             # something else was made of it
def test_what_was_changed_since_is_judged_for_each(tmp_path, since, ok, conflict):
    h = make_host(tmp_path)
    h.runner.handlers["systemctl"] = sc = FakeUserSystemctl({UNIT: "disabled"})
    log, res = go(h, UserUnitSet(UNIT, True))
    sc.units[UNIT], sc.active[UNIT] = since
    [r] = revert_entry(log.get(res.entry_id), h, log)
    assert (r.ok, r.conflict) == (ok, conflict), r
    if ok:
        assert sc.units[UNIT] == "disabled" and sc.active[UNIT] != "active"


def test_a_unit_that_doesnt_go_back_stays_to_be_reverted(tmp_path):
    h = make_host(tmp_path)
    sc, on = FakeUserSystemctl({UNIT: "disabled"}), {"restarts": False}

    def systemctl(a):
        r = sc(a)
        if "disable" in a and on["restarts"]:
            sc.active[UNIT] = "active"
        return r
    h.runner.handlers["systemctl"] = systemctl
    log, res = go(h, UserUnitSet(UNIT, True))
    on["restarts"] = True
    [r] = revert_entry(log.get(res.entry_id), h, log)
    assert not r.ok and not r.conflict and "couldn't be put back as it was" in r.message
    assert log.get(res.entry_id)["state"] != "reverted"
    on["restarts"] = False
    [r] = revert_entry(log.get(res.entry_id), h, log)
    assert r.ok and (sc.units[UNIT], sc.active[UNIT]) == ("disabled", "inactive")


@pytest.mark.parametrize("before, after", [("disabled", "enabled"), ("enabled", "disabled"), ("static", "static")])
def test_an_entry_of_an_earlier_version_goes_back_as_it_did(tmp_path, before, after):
    h = make_host(tmp_path)
    h.runner.handlers["systemctl"] = sc = FakeUserSystemctl({UNIT: after})
    record = {"kind": "userunit", "unit": UNIT, "before": before, "after": after, "dirs": [], "text": "x"}
    r = UserUnitSet.revert(record, P._ctx(h))
    assert r.ok and sc.units[UNIT] == before
    assert UserUnitSet.changed_back({**record, "after": after}, h) == (None if before == after else f"{UNIT} is {before} again (the fix left it {after})")


def test_what_ended_by_itself_is_said_of_the_entry(tmp_path):
    h = make_host(tmp_path)
    h.runner.handlers["systemctl"] = sc = FakeUserSystemctl({UNIT: "disabled"})
    log, res = go(h, UserUnitSet(UNIT, True))
    record = log.get(res.entry_id)["records"][0]
    assert UserUnitSet.changed_back(record, h) is None
    sc.active[UNIT] = "failed"
    assert "does not run any more (failed)" in UserUnitSet.changed_back(record, h)


@pytest.mark.parametrize("r, state", [
    ((4, "not-found\n", ""), "not-found"), ((3, "inactive\n", ""), "inactive"), ((0, "enabled\n", ""), "enabled"), ((1, "", ""), ""),
    ((1, "", "Failed to get unit file state for x: No such file or directory"), ""), ((4, "", "Unit x could not be found."), ""),
    ((1, "", "Failed to get unit file state for x: Access denied"), None), ((1, "", "Failed to connect to bus: No medium found"), None),
    ((1, "", "Something new"), None), ((-9, "", ""), None), ((TIMED_OUT, "", ""), None), ((CANT_RUN, "", ""), None)])
def test_only_a_unit_there_isnt_has_no_state(tmp_path, r, state):
    h = make_host(tmp_path)
    h.runner.handlers["systemctl"] = lambda a: CommandResult(a, *r)
    if state is None:
        with pytest.raises(NoAnswer):
            systemctl_state(h, "is-enabled", "x")
    else:
        assert systemctl_state(h, "is-enabled", "x") == state


# ------------------------------------------------------------------ the watcher and the daily clean-up

def outbox(tmp_path, cat, monkeypatch, enabled, active):
    exe = tmp_path / "bin/daprivacyscanner"
    exe.parent.mkdir(parents=True)
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)
    monkeypatch.setattr(integration, "program", lambda environ: [str(exe)])
    monkeypatch.setattr(integration, "unsafe_place", lambda path, uid=None: "")
    h = make_host(tmp_path, installed=("mat2",))
    (h.home / "Outbox").mkdir(mode=0o700)
    for p, content in integration.outbox_units(h.home / ".config", integration.program(h.environ)).items():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    h.runner.handlers["systemctl"] = sc = FakeUserSystemctl({UNIT: enabled}, {UNIT: active})
    return h, sc


@pytest.mark.parametrize("enabled, active", STATES)
def test_the_outbox_watches_only_where_its_unit_runs(tmp_path, cat, monkeypatch, enabled, active):
    h, sc = outbox(tmp_path, cat, monkeypatch, enabled, active)
    r = load_all()["app.metadata_outbox"](cat["app.metadata_outbox"]).detect(make_scan(h))
    watched = (enabled, active) == ("enabled", "active")
    assert (r.status.value == "pass") is watched, r
    if watched:
        return
    assert ("only until you log out: what you put in it after that isn't cleaned" if active == "active" else "what you put in it isn't cleaned") in r.summary
    g = build(cat, h, "app.metadata_outbox")
    plan = next(p for p in g.plans if any(isinstance(a, UserUnitSet) for a in p.actions))
    log = log_for(h)
    res = apply_plan(plan, h, log)
    assert res.ok and (sc.units[UNIT], sc.active[UNIT]) == ("enabled", "active")
    assert load_all()["app.metadata_outbox"](cat["app.metadata_outbox"]).detect(make_scan(h)).status.value == "pass"


@pytest.mark.parametrize("key, folder", [("desk.screenshots", "Pictures/Screenshots"), ("desk.thumbnails", ".cache/thumbnails/normal")])
def test_a_rule_the_clean_up_doesnt_apply_isnt_one(tmp_path, cat, key, folder):
    name = key.split(".")[1]
    h = make_host(tmp_path, installed=("systemd-tmpfiles",), home_files={f"{folder}/a.png": "x" * 100})
    where = h.home / folder if name == "screenshots" else h.home / ".cache/thumbnails"
    rule = h.home / f".config/user-tmpfiles.d/60-daprivacyscanner-{name}.conf"
    rule.parent.mkdir(parents=True)
    rule.write_text(f"e {where} - - - cmM:30d\n")
    h.runner.handlers["systemctl"] = sc = FakeUserSystemctl({TMPFILES_TIMER: "enabled"}, {TMPFILES_TIMER: "failed"})
    r = load_all()[key](cat[key]).detect(make_scan(h))
    said = {e.label: e.value for e in r.evidence}
    assert r.status.value != "pass" and any("isn't applied" in str(v) and "doesn't run now (failed)" in str(v) for v in said.values()), r
    sc.active[TMPFILES_TIMER] = "active"
    r = load_all()[key](cat[key]).detect(make_scan(h))
    assert not any("isn't applied" in str(e.value) for e in r.evidence)


# ------------------------------------------------------------------ Presentation mode

CINNAMON = ("org.cinnamon.desktop.notifications", "display-notifications")


def test_banners_turned_on_again_are_said_and_turned_off_again(tmp_path):
    h, gs = gnome_host(tmp_path, desktop="X-Cinnamon")
    assert P.turn_on(h)["lapsed"] == []
    gs.values[CINNAMON] = "true"
    st = P.status(h)
    assert st["on"] and st["lapsed"] == ["Notifications show"] and "Turn it on again" in st["notes"][0]
    assert P.renew(h)["lapsed"] == [] and gs.values[CINNAMON] == "false" and len(P._load(h)["records"]) == 1
    assert P.turn_off(h)["kept"] == [] and gs.values[CINNAMON] == "true"
    # and turned on again by the user, for good: that is how it stays
    P.turn_on(h)
    gs.values[CINNAMON] = "true"
    assert P.turn_off(h)["on"] is False and gs.values[CINNAMON] == "true"


def test_a_clipboard_history_that_shows_again(tmp_path):
    h, gs = gnome_host(tmp_path)
    P.turn_on(h)
    gs.values[DISABLED] = "['other@x']"                     # turned on again, and another turned off
    st = P.status(h)
    assert st["lapsed"] == ["Clipboard Indicator shows what you copied, in the panel"]
    assert P.renew(h)["lapsed"] == [] and "clipboard-indicator@tudmotu.com" in gs.values[DISABLED] and "other@x" in gs.values[DISABLED]
    P.turn_off(h)
    assert gs.values[DISABLED] == "['other@x']"             # what the user made of it, not what it was at first
    # another extension turned off beside it: nothing shows, nothing to say
    P.turn_on(h)
    gs.values[DISABLED] = "['other@x', 'clipboard-indicator@tudmotu.com', 'third@x']"
    assert P.status(h)["lapsed"] == []


def test_a_clipboard_program_started_since(tmp_path):
    copyq = {"runs": False, "on": True}

    def cq(a):
        if not copyq["runs"]:
            return fail("Cannot connect to server! Start CopyQ server first.")
        if a[1] == "monitoring":
            return CommandResult(a, 0, f"{str(copyq['on']).lower()}\n")
        copyq["on"] = a[1] == "enable"
        return OK
    h, gs = gnome_host(tmp_path, values={NOTIF: "true", ENABLED: "@as []", DISABLED: "@as []"}, extra={"copyq": cq})
    st = P.turn_on(h)
    assert st["lapsed"] == [] and st["notes"] == []
    copyq["runs"] = True
    assert P.status(h)["lapsed"] == ["CopyQ records what you copy"]
    assert P.renew(h)["lapsed"] == [] and copyq["on"] is False
    P.turn_off(h)
    assert copyq["on"] is True and gs.values[NOTIF] == "true"


def test_what_cant_be_read_is_said(tmp_path):
    h, gs = gnome_host(tmp_path)
    P.turn_on(h)
    h.runner.handlers["gsettings"] = lambda a: CommandResult(a, TIMED_OUT, "", "timed out")
    st = P.status(h)
    assert st["on"] and "couldn't be read" in st["notes"][0] and "Notification banners off" in st["notes"][0]


def test_do_not_disturb_and_banners_that_wont_go_off_again(tmp_path, monkeypatch):
    fake = FakeInhibitor()
    monkeypatch.setattr(P, "INHIBITOR", fake)
    h, gs = gnome_host(tmp_path, desktop="X-Cinnamon")
    P.turn_on(h)
    gs.values[CINNAMON] = "true"
    held = h.runner.handlers["gsettings"]
    h.runner.handlers["gsettings"] = lambda a: OK if a[1] == "set" else held(a)
    with pytest.raises(P.FixError, match="didn't take"):
        P.renew(h)
    assert P.status(h)["lapsed"] == ["Notifications show"]
    h.runner.handlers["gsettings"] = held
    P.renew(h)
    P.turn_off(h)
    assert gs.values[CINNAMON] == "true"


def test_what_is_left_of_turning_it_off_hides_nothing_any_more(tmp_path):
    copyq = {"runs": True, "on": True}

    def cq(a):
        if not copyq["runs"]:
            return fail("Cannot connect to server!")
        if a[1] == "monitoring":
            return CommandResult(a, 0, f"{str(copyq['on']).lower()}\n")
        copyq["on"] = a[1] == "enable"
        return OK
    h, gs = gnome_host(tmp_path, extra={"copyq": cq})
    P.turn_on(h)
    copyq["runs"] = False
    off = P.turn_off(h)
    assert off["on"] and off["lapsed"] == [] and "couldn't be put back: CopyQ stops recording" in off["notes"][0]
    assert P.renew(h)["on"] and gs.values[NOTIF] == "true"          # it was turned off: nothing is hidden again
    copyq["runs"] = True
    assert P.turn_off(h)["on"] is False and copyq["on"]


def test_plasma_is_given_the_time_to_write_what_it_changed(tmp_path, monkeypatch):
    from fakes import APPLETSRC_6, FakePlasmaShell
    monkeypatch.setattr(P, "INHIBITOR", FakeInhibitor())
    h = make_host(tmp_path, env={"XDG_CURRENT_DESKTOP": "KDE", "KDE_SESSION_VERSION": "6"},
                  home_files={".config/plasma-org.kde.plasma.desktop-appletsrc": APPLETSRC_6}, files={"/proc/3/comm": "plasmashell\n"})
    h.runner.handlers["qdbus6"] = FakePlasmaShell(h.home / ".config", h.home / ".local/share")
    rc = h.home / ".config/plasma-org.kde.plasma.desktop-appletsrc"
    P.turn_on(h)
    rc.write_text(APPLETSRC_6)                              # as it is until plasmashell saves
    assert P.status(h)["lapsed"] == []
    data = P._load(h)
    for r in data["records"]:
        r["at"] -= P.PLASMA_SAVES + 1
    P._save(h, data)
    assert P.status(h)["lapsed"] == ["Klipper (Plasma's clipboard history) records what you copy"]
    assert P.renew(h)["lapsed"] == []


# ------------------------------------------------------------------ what the readers of these fixes found (2026-12-30)

HOSTNAME = "ipv4.dhcp-send-hostname"


class Ternary(FakeNmcli):
    """NetworkManager 1.52 and later: this setting is one of default, true and false, printed as -1, 1 and 0 whatever word set it."""
    SAID = {"no": "0", "false": "0", "yes": "1", "true": "1", "default": "-1", "": "-1"}
    stuck = ""

    def __call__(self, argv):
        r = super().__call__(argv)
        if "modify" in argv and argv[4].endswith("dhcp-send-hostname"):
            c = self.connections[argv[3]]
            c[argv[4]] = self.stuck or self.SAID.get(c[argv[4]], c[argv[4]])
        return r


def wired(tmp_path, nm):
    h = make_host(tmp_path)
    h.runner.handlers["nmcli"] = nm
    return h, UndoLog(h.home / ".local/state/daprivacyscanner")


def connection(value):
    return {"u1": {"type": "802-3-ethernet", "connection.id": "Wired", HOSTNAME: value}}


@pytest.mark.parametrize("before", ["1", "-1"])
def test_a_setting_read_back_in_other_words_is_taken(tmp_path, before):
    """"no" is read back as 0: the fix was refused, and taken back, every time."""
    nm = Ternary(connection(before))
    h, log = wired(tmp_path, nm)
    res = apply_plan(FixPlan("net.hostname_broadcast", "t", [NmSet("u1", "Wired", HOSTNAME, "no", seen={HOSTNAME: before})]), h, log)
    assert res.ok, res.error
    entry = log.get(res.entry_id)
    assert nm.connections["u1"][HOSTNAME] == "0" and NmSet.changed_back(entry["records"][0], h) is None
    [r] = revert_entry(entry, h, log)
    assert r.ok and nm.connections["u1"][HOSTNAME] == before
    nm.stuck = "1"
    res = apply_plan(FixPlan("net.hostname_broadcast", "t", [NmSet("u1", "Wired", HOSTNAME, "no")]), h, log)
    assert not res.ok and "didn't take no: it is 1" in res.error


@pytest.mark.parametrize("since, conflict", [("0", False), ("1", False), ("-1", True)])
def test_undone_after_networkmanager_was_updated(tmp_path, since, conflict):
    """Applied where it is yes or no, undone where it is 1 or 0: "has changed since", and set back it "couldn't be put back"."""
    h, log = wired(tmp_path, FakeNmcli(connection("yes")))
    res = apply_plan(FixPlan("net.hostname_broadcast", "t", [NmSet("u1", "Wired", HOSTNAME, "no")]), h, log)
    assert res.ok
    nm = h.runner.handlers["nmcli"] = Ternary(connection(since))
    [r] = revert_entry(log.get(res.entry_id), h, log)
    assert r.conflict is conflict is (not r.ok)
    if conflict:
        [r] = revert_entry(log.get(res.entry_id), h, log, True)
    assert r.ok and nm.connections["u1"][HOSTNAME] == "1" and log.get(res.entry_id)["state"] == "reverted"


@pytest.mark.parametrize("a, b, same", [
    ("no", "0", True), ("false", "no", True), ("yes", "1", True), ("true", "1", True), ("", "-1", True), ("default", "", True), ("-1 (unknown)", "", True),
    ("2 (enabled, prefer temporary IP)", "2", True), ("yes", "0", False), ("no", "", False), ("2", "1", False), ("stable", "", False), ("stable", "stable", True),
    ("02:00:00:00:00:01", "02:00:00:00:00:02", False), ("random", "permanent", False), ("(a)", "", False)])
def test_what_two_values_of_networkmanagers_say(a, b, same):
    assert nm_same(a, b) is nm_same(b, a) is same


def plasma(tmp_path, monkeypatch, late=True):
    """Plasma 6, whose plasmashell writes its applets file a while after it took a change (`late`)."""
    monkeypatch.setattr(P, "INHIBITOR", FakeInhibitor())
    h = make_host(tmp_path, env={"XDG_CURRENT_DESKTOP": "KDE", "KDE_SESSION_VERSION": "6"},
                  home_files={".config/plasma-org.kde.plasma.desktop-appletsrc": APPLETSRC_6}, files={"/proc/3/comm": "plasmashell\n"})
    file = h.home / ".config/plasma-org.kde.plasma.desktop-appletsrc"
    shell, st = FakePlasmaShell(h.home / ".config", h.home / ".local/share"), {"klipper": "on", "written": None, "ok": True}

    def asked(argv):
        if not st["ok"]:
            return CommandResult(tuple(argv), 1, "", "no such name")
        old = file.read_text()
        file.write_text(st["written"] or old)
        r = shell(argv)
        st["written"] = file.read_text()
        if late:
            file.write_text(old)
        st["klipper"] = "on" if "ON=true" in argv[-1] else "off"
        return r
    h.runner.handlers["qdbus6"] = asked
    return h, file, st


@pytest.mark.parametrize("late", [True, False])
def test_klipper_is_on_again_though_plasma_hadnt_written_that_it_was_off(tmp_path, monkeypatch, late):
    """Presentation mode on and off again within seconds: the file still said on, nothing was asked, and it stayed off for good."""
    h, file, st = plasma(tmp_path, monkeypatch, late)
    P.turn_on(h)
    assert st["klipper"] == "off"
    r = P.turn_off(h)
    assert st["klipper"] == "on" and not r["on"] and not r["failed"]


def test_where_plasma_doesnt_run_its_file_is_what_counts(tmp_path, monkeypatch):
    h, file, st = plasma(tmp_path, monkeypatch, late=False)
    P.turn_on(h)
    st["ok"] = False
    r = P.turn_off(h)
    assert r["on"] and "didn't take the change" in r["failed"][0]                  # it runs, and said no
    on = file.read_text()
    file.write_text(APPLETSRC_6)                                                   # turned on again by hand since
    assert P.turn_off(h)["on"]                                                     # (its file may be behind)
    file.write_text(on)
    h.sys_path("/proc/3/comm").unlink()
    assert P.turn_off(h)["on"]                                                     # off, by the file it starts with
    file.write_text(APPLETSRC_6)
    r = P.turn_off(h)
    assert not r["on"] and "Clipboard (Klipper) is on in the system tray again" in r["messages"]


def test_do_not_disturb_that_plasma_forgot_is_said(tmp_path, monkeypatch):
    """plasmashell started again: it knows nothing of who asked it before (seen on Plasma 6.7), and the page said that all was well."""
    h, _file, _st = plasma(tmp_path, monkeypatch, late=False)
    P.turn_on(h)
    fake = P.INHIBITOR
    monkeypatch.setattr(fake, "forgotten", lambda: True)
    st = P.status(h)
    assert st["on"] and len(st["lapsed"]) == 1 and "Plasma's panel was started again, so notifications show" in st["lapsed"][0]
    monkeypatch.setattr(fake, "inhibit", lambda reason, real=fake.inhibit: (monkeypatch.setattr(fake, "forgotten", lambda: False), real(reason))[1])
    before = set(fake.active)
    st = P.renew(h, "me")
    assert st["lapsed"] == [] and len(fake.active - before) == 1
    data = P._load(h)
    assert [r["cookie"] in fake.active - before for r in data["records"] if r["kind"] == "notify-inhibit"] == [True]


@pytest.mark.parametrize("answer, forgotten", [(False, True), (True, False), (None, False), ("no such name", False)])
def test_what_the_notification_server_says_of_itself(monkeypatch, answer, forgotten):
    gi = pytest.importorskip("gi")
    from gi.repository import GLib

    class Bus:
        def call_sync(self, name, _path, interface, method, args, *_a):
            assert (name, interface, method, args.unpack()) == ("org.freedesktop.Notifications", "org.freedesktop.DBus.Properties", "Get",
                                                                ("org.freedesktop.Notifications", "Inhibited"))
            if isinstance(answer, str):
                raise GLib.Error(answer)
            return GLib.Variant("(v)", (GLib.Variant("b", answer) if answer is not None else GLib.Variant("s", "x"),))
    real = P.GioInhibitor()
    real.bus = Bus()
    assert gi and real.forgotten() is forgotten


def xfce(tmp_path, first="false"):
    x = {"now": first, "takes": True, "after": 0, "next": None}

    def query(argv):
        if "-s" in argv or "-r" in argv:
            if x["takes"]:
                x["next"], x["wait"] = (argv[-1] if "-s" in argv else None), x["after"]
            return CommandResult(tuple(argv), 0, "")
        if x["next"] != x["now"] and "wait" in x:
            x["wait"] -= 1
            if x["wait"] < 0:
                x["now"] = x["next"]
        return CommandResult(tuple(argv), 0, x["now"] + "\n") if x["now"] is not None else CommandResult(tuple(argv), 1, "", "not set")
    h, _ = gnome_host(tmp_path, desktop="XFCE", extra={"xfconf-query": query})
    return h, x


@pytest.mark.parametrize("first", ["false", None])
@pytest.mark.parametrize("after", [0, 2])
def test_xfces_do_not_disturb_is_read_back(tmp_path, monkeypatch, first, after):
    """It answered that all is well, and Do Not Disturb stayed on: "back to false", and nothing was left to try it again with."""
    monkeypatch.setattr(P, "READ_BACK", 1.0)
    h, x = xfce(tmp_path, first)
    x["after"] = after                                      # one that takes a moment is asked again
    assert P.turn_on(h)["on"] and x["now"] == "true"
    monkeypatch.setattr(P, "READ_BACK", 0)
    x["takes"] = False
    r = P.turn_off(h)
    assert r["on"] and "couldn't be put back" in r["failed"][0] and x["now"] == "true"
    monkeypatch.setattr(P, "READ_BACK", 1.0)
    x["takes"] = True
    r = P.turn_off(h)
    assert not r["on"] and not r["failed"] and x["now"] == first


def test_xfces_do_not_disturb_that_isnt_taken_turns_nothing_on(tmp_path, monkeypatch):
    monkeypatch.setattr(P, "READ_BACK", 0)
    h, x = xfce(tmp_path)
    x["takes"] = False
    with pytest.raises(FixError, match="Xfce Do Not Disturb didn't take true: it is false"):
        P.turn_on(h)
    assert not P.status(h)["on"]


def test_one_turned_off_while_it_was_looked_at_is_off(tmp_path, monkeypatch):
    """The state was read, then the desktop: "on, although notifications show", just after Turn off."""
    h, _ = gnome_host(tmp_path, desktop="X-Cinnamon")
    P.turn_on(h)
    real, once = P.plan, []

    def plan(host):
        if not once:
            once.append(1)
            P.turn_off(h)
        return real(host)
    monkeypatch.setattr(P, "plan", plan)
    st = P.status(h)
    assert not st["on"] and st["lapsed"] == []
