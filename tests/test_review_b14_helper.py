"""What the general review of 2026-12-28 found in the root helper: a change that was made and recorded as failed, one that
took the user's own rule or policies with it, and an answer read from the wrong place."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess

import pytest

from conftest import detect, make_host, make_scan, sample
from daprivacyscanner import helper, network
from daprivacyscanner.context import ContextValue
from daprivacyscanner.model import Status
from fakes import FakeSystem, ufw_files
from test_guides import apply, build, options, revert, rooted


class Debian(FakeSystem):
    """ssh.service with Alias=sshd.service, as Debian and Ubuntu ship it: the second name is there while it is enabled
    (systemctl 255 on a folder of its own; Debian 13, Ubuntu 24.04)."""

    def __call__(self, argv):
        a = list(argv)
        if a[0] == "systemctl" and "--property=Id" in a:
            self.calls.append(a)
            return 0, ("ssh.service" if a[-1] == "sshd.service" and self.units["ssh.service"][0] == "enabled" else a[-1]) + "\n", ""
        if a[0] == "systemctl" and "sshd.service" in a[2:]:
            linked = self.units["ssh.service"][0] == "enabled"
            if a[1] == "is-enabled" or not linked:
                self.calls.append(a)
                return {"is-enabled": (0, "alias\n", "") if linked else (4, "not-found\n", ""), "show": (0, "not-found\n", ""),
                        "is-active": (4, "inactive\n", "")}.get(a[1], (5, "", "Unit sshd.service not loaded."))
            a = ["ssh.service" if x == "sshd.service" else x for x in a]
        return super().__call__(a)


@pytest.fixture
def system(tmp_path, monkeypatch):
    s = Debian({"ssh.service": ["enabled", "active"], "ssh.socket": ["disabled", "inactive"]})
    monkeypatch.setattr(helper, "RUN", s)
    monkeypatch.setattr(helper, "CALLER", (os.getuid(), os.getgid(), "/home/u"))
    return s


@pytest.fixture
def root(tmp_path, system, monkeypatch):
    r = tmp_path / "root"
    r.mkdir()
    monkeypatch.setattr(helper, "ROOT", str(r))
    return r


def request(action, **args):
    return helper.handle(json.dumps({"id": 1, "action": action, "args": args}))


def call(action, **args):
    reply = request(action, **args)
    assert reply["ok"], reply
    return reply["result"]


def write(root, path, text):
    p = root / path.lstrip("/")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    p.chmod(0o644)
    return p


# ------------------------------------------------------------------ services with two names

def test_ssh_turned_off_is_in_history_and_comes_back(cat, tmp_path, system, monkeypatch):
    """disable --now ssh.service takes the name sshd.service away: stopping that failed, its state couldn't be read
    again, and SSH was off with the fix recorded as failed and nothing to put back."""
    host = rooted(make_host(tmp_path, files={"/etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\n"}),
                  system, monkeypatch)
    g = build(cat, host, "net.exposed_services", listeners=network.parse_ss(sample("ss/mint-22.txt")),
              exposed_services=ContextValue("exposed_services", True, [], ""))
    off = options(g)["Turn off the SSH server"]
    assert [a.args for a in off.actions] == [{"unit": "ssh.service", "enable": False, "start": False}]
    log, res = apply(host, off)
    assert res.ok and system.units["ssh.service"] == ["disabled", "inactive"] and len(log.entries()) == 1
    revert(host, log, res)
    assert system.units["ssh.service"] == ["enabled", "active"]


def test_the_helper_leaves_out_a_units_second_name(root, system):
    r = call("set_service", units=["ssh.service", "sshd.service"], enable=False, start=False)
    assert r["changed"] and system.units["ssh.service"] == ["disabled", "inactive"]
    assert not any("sshd.service" in c for c in system.calls if c[1] in ("disable", "stop"))
    reply = request("set_service", unit="sshd.service", enable=False, start=False)
    assert not reply["ok"]                                              # it went with ssh.service: there is none now


def test_a_second_name_alone_is_refused_with_the_first(root, system):
    reply = request("set_service", unit="sshd.service", enable=False, start=False)
    assert not reply["ok"] and "ssh.service" in reply["error"]
    assert system.units["ssh.service"] == ["enabled", "active"]


def test_a_unit_that_cant_be_read_afterwards_counts_as_changed(root, monkeypatch):
    """Whatever took the unit away, what was done to the others is recorded."""
    class Vanishing(FakeSystem):
        def __call__(self, argv):
            r = super().__call__(argv)
            if argv[1] == "disable":
                self.units.pop("ssh.socket", None)
                return 1, "", "Failed to stop ssh.socket"
            return r
    s = Vanishing({"ssh.service": ["enabled", "active"], "ssh.socket": ["enabled", "active"]})
    monkeypatch.setattr(helper, "RUN", s)
    reply = request("set_service", units=["ssh.service", "ssh.socket"], enable=False, start=False)
    assert not reply["ok"] and reply["change_id"]
    assert [(c["change_id"], c["state"]) for c in call("list_changes")["changes"]] == [(reply["change_id"], "failed")]
    back = call("revert", change_id=reply["change_id"], force=True)
    assert back["ok"] and s.units["ssh.service"] == ["enabled", "active"] and "ssh.socket isn't installed" in back["message"]


# ------------------------------------------------------------------ ufw: the user's own rules

class Ufw(FakeSystem):
    """ufw 0.36.2 keeps one rule per port: allowing a port that has one replaces it, and its comment (its own rule code,
    run on a folder of its own)."""
    rule = ""

    def __call__(self, argv):
        a = list(argv)
        if a[0] == "ufw" and a[1] in ("show", "allow", "delete"):
            self.calls.append(a)
            if a[1] == "show":
                ufw_files(helper.ROOT, [self.rule] if self.rule else [])
                return 0, f"Added user rules (see 'ufw status' for running firewall):\n{self.rule or '(None)'}\n", ""
            self.rule = f"ufw allow {a[2]}" if a[1] == "allow" else ""
            return 0, "Rule updated\n", ""
        return super().__call__(argv)


@pytest.mark.parametrize("rule", ["ufw limit 22/tcp", "ufw allow 22/tcp comment 'SSH from the laptop'", "ufw allow log 22/tcp",
                                  "ufw allow log-all 22/tcp comment 'x'", "ufw allow 22/tcp"])
def test_turning_ufw_on_keeps_the_rule_a_port_has(root, monkeypatch, rule):
    s = Ufw({"ufw.service": ["enabled", "active"]})
    s.rule = rule
    monkeypatch.setattr(helper, "RUN", s)
    r = call("ufw_enable", allow=["22/tcp"])
    assert s.ufw_active and s.rule == rule
    assert call("revert", change_id=r["change_id"])["ok"] and not s.ufw_active and s.rule == rule


@pytest.mark.parametrize("does", ["deny", "reject"])
def test_a_port_the_user_keeps_closed_isnt_opened(root, monkeypatch, does):
    s = Ufw({"ufw.service": ["enabled", "active"]})
    s.rule = f"ufw {does} 22/tcp"
    monkeypatch.setattr(helper, "RUN", s)
    reply = request("ufw_enable", allow=["22/tcp"])
    assert not reply["ok"] and f"sudo ufw delete {does} 22/tcp" in reply["error"]
    assert s.rule == f"ufw {does} 22/tcp" and not s.ufw_active and call("list_changes")["changes"] == []


def test_a_rule_for_another_port_or_a_place_isnt_this_ports(root, monkeypatch):
    s = Ufw({"ufw.service": ["enabled", "active"]})
    s.rule = "ufw allow from 192.168.1.0/24 to any port 22 proto tcp\nufw allow 2222/tcp\nufw allow OpenSSH"
    monkeypatch.setattr(helper, "RUN", s)
    call("ufw_enable", allow=["22/tcp"])
    assert ["ufw", "allow", "22/tcp"] in s.calls


# ------------------------------------------------------------------ sshd without its folder

SSHD = {"PasswordAuthentication": "no", "KbdInteractiveAuthentication": "no", "PermitRootLogin": "no"}


def test_sshd_is_asked_again_where_its_folder_isnt_there(root, monkeypatch):
    """Ubuntu's ssh.socket, nobody connected since the start: sshd -t and -T say only that /run/sshd is missing, and the
    keys-only setting was refused as one sshd rejected."""
    class Socket(FakeSystem):
        def __call__(self, argv):
            if argv[0] == "sshd":
                self.calls.append(list(argv))
                return 255, "", "Missing privilege separation directory: /run/sshd\n"
            if argv[0] == "unshare":
                self.calls.append(list(argv))
                return (0, "passwordauthentication no\n", "") if self.sshd_ok else (255, "", "line 3: Bad configuration option")
            return super().__call__(argv)
    write(root, "/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\n")
    s = Socket()
    monkeypatch.setattr(helper, "RUN", s)
    assert call("sshd_settings") == {"passwordauthentication": ["no"]}
    assert s.calls[-1][-2:] == ["sshd", "-T"] and s.calls[-1][:2] == ["unshare", "--mount"]
    r = call("write_dropin", name="sshd", settings=SSHD)
    assert r["changed"] and (root / "etc/ssh/sshd_config.d/10-daprivacyscanner.conf").is_file()
    call("revert", change_id=r["change_id"])
    s.sshd_ok = False
    reply = request("write_dropin", name="sshd", settings=SSHD)
    assert not reply["ok"] and "Bad configuration option" in reply["error"]
    assert not (root / "run/sshd").exists()


def test_a_setting_sshd_refuses_is_refused_at_once(root, system):
    write(root, "/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\n")
    system.sshd_ok = False
    assert not request("write_dropin", name="sshd", settings=SSHD)["ok"]
    assert not any(c[0] == "unshare" for c in system.calls)


# ------------------------------------------------------------------ journalctl, large files, ACLs

def test_what_journalctl_freed_is_read_where_it_says_it(root):
    assert call("vacuum_journal", time="2weeks")["freed"] == "120.0M"


@pytest.mark.parametrize("lines, freed", [("freed 1.5G of a\nfreed 512.0M of b\n", "2.0G"), ("freed 0B of a\n", "0B"), ("", "0B"),
                                          ("freed 800K of a\nfreed 800K of b\n", "1.6M"), ("freed 512B of a\n", "512B")])
def test_every_folder_of_journals_counts(root, monkeypatch, lines, freed):
    monkeypatch.setattr(helper, "RUN", lambda argv: (0, "", lines.replace("freed", "Vacuuming done, freed")))
    assert call("vacuum_journal", time="2weeks")["freed"] == freed
    monkeypatch.setattr(helper, "RUN", lambda argv: (1, "", "Failed to vacuum"))
    assert not request("vacuum_journal", time="2weeks")["ok"]


def test_a_large_files_change_can_be_put_back(root):
    """The journal holds the file in base64: one of 200 KB made an entry over the limit for a file, which could then
    be neither listed nor reverted."""
    text = json.dumps({"policies": {"DisableTelemetry": False, "3rdparty": {"x": "y" * 200_000}}})
    p = write(root, "/etc/firefox/policies/policies.json", text)
    r = call("browser_policy", browser="firefox", settings={"DisableTelemetry": True})
    assert [c["change_id"] for c in call("list_changes")["changes"]] == [r["change_id"]]
    assert call("revert", change_id=r["change_id"])["ok"] and p.read_text() == text


@pytest.mark.skipif(shutil.which("setfacl") is None, reason="needs setfacl")
def test_a_file_keeps_its_acl(root):
    p = write(root, "/etc/cups/cupsd.conf", "LogLevel warn\n")
    os.chmod(p, 0o640)
    if subprocess.run(["setfacl", "-m", "u:1:r", str(p)], capture_output=True).returncode:
        pytest.skip("this filesystem keeps no ACLs")
    before = os.getxattr(p, "system.posix_acl_access")
    r = call("edit_config", target="cups", values={"PreserveJobFiles": "No"})
    assert r["changed"] and os.getxattr(p, "system.posix_acl_access") == before
    call("revert", change_id=r["change_id"])
    assert os.getxattr(p, "system.posix_acl_access") == before and p.read_text() == "LogLevel warn\n"


# ------------------------------------------------------------------ Firefox's policies

DISTRIBUTION = "/usr/lib/firefox/distribution/policies.json"
ETC = "/etc/firefox/policies/policies.json"
THEIRS = {"policies": {"DisableAppUpdate": True, "ExtensionSettings": {"x@y.z": {"installation_mode": "blocked"}}}}


def test_a_new_policy_file_begins_with_the_distributions(cat, root, tmp_path, system, monkeypatch):
    """Firefox reads /etc's file alone once it is there: with only the app's settings in it, the distribution's (no
    updates of its own, telemetry off) were off."""
    from test_checks_telemetry_browser import firefox
    host = rooted(make_host(tmp_path / "h", files={DISTRIBUTION: json.dumps(THEIRS)}), system, monkeypatch)
    (host.root / DISTRIBUTION[1:]).chmod(0o644)
    firefox(host.home)
    option = options(build(cat, host, "tel.browser_telemetry"))["Firefox, for every user (policy)"]
    assert DISTRIBUTION in option.actions[0].text
    log, res = apply(host, option)
    now = json.loads((host.root / ETC[1:]).read_text())["policies"]
    assert now == {**THEIRS["policies"], "DisableTelemetry": True, "DisableFirefoxStudies": True}
    assert detect(cat, "tel.browser_telemetry", make_scan(host)).status is Status.PASS
    revert(host, log, res)
    assert not (host.root / ETC[1:]).exists()


def test_blocking_an_extension_keeps_the_distributions_policies(root):
    write(root, "/usr/share/firefox-esr/distribution/policies.json", json.dumps(THEIRS))
    (root / "usr/lib/firefox-esr").mkdir(parents=True)
    (root / "usr/lib/firefox-esr/distribution").symlink_to("../../share/firefox-esr/distribution")      # as Debian's
    call("block_extensions", browser="firefox", ids=["a@b.c"])
    now = json.loads((root / ETC[1:]).read_text())["policies"]
    assert now["DisableAppUpdate"] is True and sorted(now["ExtensionSettings"]) == ["a@b.c", "x@y.z"]


def test_policies_another_account_can_change_arent_taken_over(root):
    p = write(root, DISTRIBUTION, json.dumps(THEIRS))
    p.chmod(0o666)
    reply = request("browser_policy", browser="firefox", settings={"DisableTelemetry": True})
    assert not reply["ok"] and DISTRIBUTION in reply["error"] and not (root / ETC[1:]).exists()


@pytest.mark.parametrize("text", ["", "not json", "[]", '{"policies": 3}'])
def test_policies_firefox_couldnt_read_arent_taken_over(root, text):
    write(root, DISTRIBUTION, text)
    call("browser_policy", browser="firefox", settings={"DisableTelemetry": True})
    assert json.loads((root / ETC[1:]).read_text()) == {"policies": {"DisableTelemetry": True}}


def test_a_policy_file_there_already_stays_the_only_one(root):
    write(root, DISTRIBUTION, json.dumps(THEIRS))
    p = write(root, ETC, '{"policies": {"HttpsOnlyMode": "enabled"}}')
    call("browser_policy", browser="firefox", settings={"DisableTelemetry": True})
    assert json.loads(p.read_text()) == {"policies": {"HttpsOnlyMode": "enabled", "DisableTelemetry": True}}
    assert stat.S_IMODE(p.stat().st_mode) == 0o644
