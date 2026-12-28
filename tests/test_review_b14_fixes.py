"""The review of 0.1.0b14, reports and fixes: what a redacted report still named (another account, the computer's old
name, its old Bluetooth name, a network an old version saved), and fixes that acted on a link or a comment instead of
the file or the setting."""

from __future__ import annotations

import json
import re
import subprocess

import pytest

from conftest import detect, make_host, make_scan
from daprivacyscanner.checks import load_all
from daprivacyscanner.checks._util import read_jsonc, strip_jsonc
from daprivacyscanner.checks.fixes import set_jsonc_key
from daprivacyscanner.context import detect_autologin
from daprivacyscanner.history import NOT_KEPT_VALUE, LastReport
from daprivacyscanner.host import CommandResult
from daprivacyscanner.paths import PathResolver
from daprivacyscanner.report import Redactor, export, export_all
from daprivacyscanner.runner import Runner
from fakes import FakeBluetoothctl
from test_fixes import redetect, revert, run_fix
from test_guides import apply, bt_host, build, options, rooted, system  # noqa: F401 - system is a fixture
from test_guides import revert as revert_guide

PASSWD = ("root:x:0:0::/root:/bin/bash\nalice:x:1000:1000:Alice Smith,,,:/home/alice:/bin/bash\n"
          "marisol:x:1001:1001:Marisol Vega,,,:/home/marisol:/bin/bash\n"
          "jo:x:1002:1002:,,,:/home/jo:/bin/bash\n"
          "nixbld1:x:30001:30000:Nix build user 1:/var/empty:/run/current-system/sw/bin/nologin\n")


# ------------------------------------------------------------------ another account's login

def _autologin_host(tmp_path, system, monkeypatch, login):  # noqa: F811
    return rooted(make_host(tmp_path, env={"USER": "alice"}, files={
        "/etc/lightdm/lightdm.conf.d/70-linuxmint.conf": f"[Seat:*]\nautologin-user={login}\n",
        "/proc/sys/kernel/hostname": "zenith\n", "/etc/passwd": PASSWD,
        "/etc/pam.d/lightdm": "auth sufficient pam_succeed_if.so user ingroup nopasswdlogin\n",
        "/etc/group": f"sudo:x:27:alice,{login}\nnopasswdlogin:x:120:{login}\n",
        "/etc/X11/default-display-manager": "/usr/sbin/lightdm\n"},
        commands={("getent", "passwd", "alice"): PASSWD.splitlines()[1] + "\n"}), system, monkeypatch)


@pytest.mark.parametrize("login", ["marisol", "jo"])
def test_a_redacted_report_and_history_dont_name_another_account(cat, tmp_path, system, monkeypatch, login):  # noqa: F811
    host = _autologin_host(tmp_path, system, monkeypatch, login)
    rep = Runner(cat, host).scan(only=["auth.autologin"]).to_dict()
    assert login in json.dumps(rep)                                    # what the page shows its user
    check = load_all()["auth.autologin"](cat["auth.autologin"])
    scan = make_scan(host, autologin=detect_autologin(host))
    log, _res = apply(host, options(check.plan_guide(scan, check.detect(scan)))["Turn off automatic login"])
    named = re.compile(rf"\b{login}\b|Vega", re.I)
    for fmt in ("text", "json"):
        assert not named.search(export(rep, cat, fmt, host, True)), fmt
        out = export_all(rep, cat, log.entries(), {}, fmt, host, True)
        assert not named.search(out), [ln for ln in out.splitlines() if named.search(ln)]
        assert "autologin-user" in out                                 # what was changed is still said
    assert login in export_all(rep, cat, log.entries(), {}, "text", host, False)


def test_only_peoples_names_are_taken_from_the_accounts(tmp_path):
    red = Redactor(make_host(tmp_path, env={"USER": "alice"}, files={"/etc/passwd": PASSWD}))
    assert red.text("Marisol's files, and Vega") == "[redacted]'s files, and [redacted]"
    assert red.text("the build of an empty Nix store") == "the build of an empty Nix store"
    assert red.text("User=root and AutomaticLoginEnable=true") == "User=root and AutomaticLoginEnable=true"
    assert red.text("autologin-user=jo") == "autologin-user=[redacted]"


@pytest.mark.parametrize("label", ["GDM AutomaticLoginEnable (/etc/gdm3/custom.conf)", "SDDM [Autologin] User",
                                   "Plasma Login [Autologin] User", "LightDM [Seat:*] autologin-user",
                                   "greetd [initial_session] user (/etc/greetd/config.toml)", "LXDM autologin",
                                   "openSUSE DISPLAYMANAGER_AUTOLOGIN", "Session started by kiosk.service",
                                   "Logs in at the login screen with no password (group nopasswdlogin)"])
def test_every_way_of_logging_in_by_itself_is_redacted(tmp_path, label):
    red = Redactor(make_host(tmp_path, env={"USER": "alice"}))
    assert red.evidence({"kind": "value", "label": label, "value": "jo"})["value"] == "[redacted]"
    assert red.evidence({"kind": "value", "label": "Display manager", "value": "lightdm"})["value"] == "lightdm"


# ------------------------------------------------------------------ names the computer had

def test_a_redacted_report_doesnt_hold_the_name_the_computer_had_when_it_was_scanned(cat, tmp_path):
    host = make_host(tmp_path, env={"USER": "alice"}, files={
        "/proc/sys/kernel/hostname": "zenithbox\n", "/etc/hostname": "zenithbox\n", "/sys/class/bluetooth/hci0/uevent": ""},
        commands={"systemctl is-active bluetooth": "active\n"})
    host.runner.handlers["bluetoothctl"] = FakeBluetoothctl(discoverable="yes", alias="orchidpad", name="zenithbox")
    rep = Runner(cat, host).scan(only=["net.hostname_broadcast", "net.bluetooth"]).to_dict()
    rep["results"]["net.hostname_broadcast"]["summary"] += " Other devices see zenithbox and orchidpad."
    (host.root / "proc/sys/kernel/hostname").write_text("computer\n")          # the fix, applied since
    for fmt in ("text", "json"):
        out = export(rep, cat, fmt, host, True)
        assert "zenithbox" not in out and "orchidpad" not in out, fmt


@pytest.mark.parametrize("alias", ["AlicesPC", "alicepc", "Alice's pad"])
def test_a_redacted_history_doesnt_hold_the_bluetooth_name_that_was_replaced(cat, tmp_path, alias):
    host = bt_host(tmp_path, FakeBluetoothctl(discoverable="yes", alias=alias, name="mint"))
    log, res = apply(host, options(build(cat, host, "net.bluetooth"))["Turn off discoverable mode and use a generic name"])
    for stage in ("applied", "reverted"):
        for fmt in ("text", "json"):
            out = export_all(None, cat, log.entries(), {}, fmt, host, True)
            for shown in {alias, alias.replace("'", "'\"'\"'"), json.dumps(alias.replace("'", "'\"'\"'"))[1:-1]}:
                assert f"{shown}\n" not in out and f'"{shown}"' not in out and f"system-alias {shown}" not in out, (stage, fmt)
        assert alias in export_all(None, cat, log.entries(), {}, "json", host, False)
        if stage == "applied":
            revert_guide(host, log, res)


@pytest.mark.parametrize("listed", ["Orchid Partners\n", "Home\n"])
def test_a_report_the_first_versions_saved_loses_its_network_names(cat, tmp_path, listed):
    """0.1.0b1 to b5 gave a saved network's MAC address setting under the network's name."""
    host = make_host(tmp_path, env={"USER": "alice"}, commands={("nmcli", "-g", "NAME", "connection", "show"): listed})
    f = host.home / ".local/state/daprivacyscanner/last-report.json"
    f.parent.mkdir(parents=True)
    rows = [{"kind": "value", "label": "Default for Wi-Fi", "value": "stable"},
            {"kind": "value", "label": "Random address while scanning for networks", "value": "yes (default)"},
            {"kind": "value", "label": "Orchid Partners", "value": "permanent"},
            {"kind": "value", "label": "Orchid Guests", "value": "02:00:00:12:34:56"}]
    f.write_text(json.dumps({"started": 1, "context": {"values": {}, "desktop": {"label": "GNOME"}}, "modifiers": {},
                             "results": {"net.mac_permanent": {"status": "fail", "severity": 4, "effective_severity": 4,
                                                               "is_finding": True, "summary": "1 of 2.", "evidence": rows,
                                                               "notes": []}}}))
    rep = LastReport(PathResolver(host.home, host.environ)).load()
    assert "Orchid" not in f.read_text() and "Orchid" not in json.dumps(rep)
    shown = rep["results"]["net.mac_permanent"]["evidence"]
    assert [e["value"] for e in shown] == ["stable", "yes (default)", NOT_KEPT_VALUE, NOT_KEPT_VALUE]
    assert "the network names net.mac_permanent listed" in rep["not_kept"]


# ------------------------------------------------------------------ known_hosts that is a link

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"


def _keygen(argv):
    p = subprocess.run(list(argv), capture_output=True, text=True, timeout=10)
    return CommandResult(tuple(argv), p.returncode, p.stdout, p.stderr)


@pytest.mark.parametrize("relative", [False, True])
def test_known_hosts_that_is_a_link_is_hashed_where_it_is(cat, tmp_path, relative):
    text = f"secret-server.example {KEY}\n"
    host = make_host(tmp_path, home_files={"dotfiles/known_hosts": text})
    (host.home / ".ssh").mkdir(mode=0o700)
    real, link = host.home / "dotfiles/known_hosts", host.home / ".ssh/known_hosts"
    link.symlink_to("../dotfiles/known_hosts" if relative else real)
    host.runner.handlers["ssh-keygen"] = _keygen
    plan, res, log = run_fix(cat, host, "auth.ssh_known_hosts_plain")
    assert res.ok, res.error
    assert "is a link to it" in " ".join(a.describe() for a in plan.actions)
    assert link.is_symlink() and link.resolve() == real
    assert "secret-server" not in real.read_text() and real.read_text().startswith("|1|")
    assert sorted(p.name for p in real.parent.iterdir()) == ["known_hosts"]        # no plain copy beside it
    assert redetect(cat, host, "auth.ssh_known_hosts_plain").status.value == "pass"
    assert all(r.ok for r in revert(host, log, res))
    assert link.is_symlink() and real.read_text() == text


# ------------------------------------------------------------------ settings with comments

SETTINGS = ".config/Code/User/settings.json"
KEYED = '"telemetry.telemetryLevel": '
CASES = {
    "a comment before the setting": '{\n    // ' + KEYED + '"error",\n    ' + KEYED + '"all",\n    "editor.fontSize": 14\n}\n',
    "only in a comment": '{\n    "editor.fontSize": 14,\n    // ' + KEYED + '"off",\n}\n',
    "a block comment": '{\n    /* ' + KEYED + '"off",\n    { */\n    "editor.fontSize": 14\n}\n',
    "a brace in a comment": '// my {settings}\n{\n    "editor.fontSize": 14\n}\n',
    "a comment alone": "// nothing here yet\n",
    "a comment first": "{\n    // fonts\n}\n",
    "in another object": '{\n    "[python]": {' + KEYED + '"all"},\n    "editor.fontSize": 14\n}\n',
    "set twice": "{\n    " + KEYED + '"off",\n    ' + KEYED + '"all"\n}\n',
    "a comment after it": "{\n    " + KEYED + '"all" /* mine */, // and this\n    "a": [1, 2,],\n}\n',
    "in a text": '{\n    "note": "\\"telemetry.telemetryLevel\\": \\"all\\", // {",\n    "b": 1\n}\n',
    "an odd value": "{\n    " + KEYED + '{"x": [1, 2]},\n    "b": 1\n}\n',
    "empty": "",
    "an empty object": "{}",
}


@pytest.mark.parametrize("name", CASES)
def test_a_vs_code_setting_is_set_whatever_its_comments_say(cat, tmp_path, name):
    host = make_host(tmp_path, home_files={SETTINGS: CASES[name]}, env={"DO_NOT_TRACK": "1"})
    before = read_jsonc(host, host.home / SETTINGS) or {}
    _plan, res, log = run_fix(cat, host, "tel.devtools")
    assert res.ok, res.error
    f = host.home / SETTINGS
    after = read_jsonc(host, f)
    assert after == {**before, "telemetry.telemetryLevel": "off"}, f.read_text()
    for comment in ("// " + KEYED, "/* mine */", "// and this", "// my {settings}", "// nothing here yet", "// fonts"):
        assert (comment in f.read_text()) == (comment in CASES[name])               # the user's comments stay
    assert redetect(cat, host, "tel.devtools").status.value == "pass"
    assert set_jsonc_key(f.read_text(), "telemetry.telemetryLevel", '"off"') == f.read_text()
    assert all(r.ok for r in revert(host, log, res)) and f.read_text() == CASES[name]


def test_comments_are_blanked_where_they_stand():
    from daprivacyscanner.checks._util import blank_comments, jsonc_value_at
    text = '{ // a\n "u": "http://x", /* b\n c */ "v": "\\"//\\"" }'
    plain = blank_comments(text)
    assert len(plain) == len(text) and plain.count("\n") == text.count("\n")
    assert json.loads(strip_jsonc(text)) == {"u": "http://x", "v": '"//"'}
    s, e = jsonc_value_at(text, "v")
    assert text[s:e] == '"\\"//\\""' and jsonc_value_at(text, "w") is None


def _editor(tmp_path, settings):
    return make_host(tmp_path, home_files={SETTINGS: settings, ".config/Code/User/History/abc/entries.json": "{}",
                                           ".config/Code/User/History/abc/x.txt": "secret"})


def test_a_commented_out_local_history_setting_isnt_taken_for_one(cat, tmp_path):
    host = _editor(tmp_path, '{\n    // "workbench.localHistory.enabled": false\n    "editor.fontSize": 14\n}\n')
    g = build(cat, host, "app.editor_residue")
    log, res = apply(host, options(g)["Delete it and stop keeping it"])
    assert res.ok and read_jsonc(host, host.home / SETTINGS)["workbench.localHistory.enabled"] is False


def test_local_history_off_however_it_is_written_isnt_offered_again(cat, tmp_path):
    host = _editor(tmp_path, '{"workbench.localHistory.enabled":false}')
    assert "Delete it" in options(build(cat, host, "app.editor_residue"))


def test_settings_that_cant_be_read_are_left_alone_and_said(cat, tmp_path):
    host = _editor(tmp_path, '{"editor.fontSize": 14')
    g = build(cat, host, "app.editor_residue")
    assert "Delete it" in options(g)
    assert any("couldn't be read as the app knows them" in s.text for s in g.steps)
