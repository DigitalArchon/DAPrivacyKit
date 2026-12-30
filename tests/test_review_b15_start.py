# SPDX-License-Identifier: GPL-3.0-or-later
"""A firewall is started on what is so by then, not on what was so when it was offered; and what firewalld's services are for, and where xrdp listens, are told as they are
(the review of 43020bf, 1, 3, 4 and 5)."""
from __future__ import annotations

import pytest

from conftest import make_host
from daprivacyscanner import helper
from daprivacyscanner.fix import apply_plan
from daprivacyscanner.host import CommandResult
from daprivacyscanner.network import Listener
from daprivacyscanner.undo import UndoLog
from test_guides import build, rooted
from test_guides import options as offered
from test_review_b15_beside import FWD, OFF, ON, Systemd
from test_review_b15_lockout import KNOWN, firewalld  # noqa: F401 - fixture
from test_review_b15_policies import XRDP, options, policies, started  # noqa: F401 - fixture
from test_review_b15_rules import FILES, MINE, SSH, SSHD, ZONE, tcp

SS = "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))\n"
START, UFW_ON = "Start and enable firewalld", "Turn on ufw, still allowing your remote access"


@pytest.fixture
def shown(cat, tmp_path, monkeypatch):
    """A firewall's option as it is shown to somebody who is connected over SSH: (the host, the plan, the system, apply)."""
    def make(label=START, files=None, env=SSH, ss=SS):
        s = Systemd(OFF)
        s.units["ufw.service"] = ["enabled", "active"]
        if label != START:
            del s.units[FWD]
        heard = {"ss": ss}
        host = rooted(make_host(tmp_path, files={**(FILES if label == START else {"/etc/ufw/ufw.conf": "ENABLED=no\n", "/etc/default/ufw": policies()}), **(files or {})},
                                commands=KNOWN, env=env), s, monkeypatch)
        host.runner.handlers["ss"] = lambda argv: CommandResult(argv, 0, heard["ss"])
        monkeypatch.setattr(helper, "RUN", s)
        plan = offered(build(cat, host, "net.firewall_off", listeners=[SSHD]))[label]
        assert not plan.blockers
        log = UndoLog(host.home / ".local/state/daprivacyscanner")
        return host, s, heard, lambda: apply_plan(plan, host, log)
    return make


def write(host, path, text):
    at = host.sys_path(path)
    at.parent.mkdir(parents=True, exist_ok=True)
    at.write_text(text)


# ------------------------------------------------------------------ 1. what was shown, and what is so when it is applied

def test_firewalld_is_started_as_it_was_shown(shown):
    host, s, _, go = shown()
    res = go()
    assert res.ok and s.units[FWD] == ON, res


@pytest.mark.parametrize("path, text, why", [
    (MINE + "public.xml", "<zone/>", "doesn't let 22/tcp in"),
    ("/etc/firewalld/firewalld.conf", "DefaultZone=drop\n", "firewalld's default zone, drop, doesn't let 22/tcp in"),
    (MINE + "public.xml", ZONE.format('<rule family="ipv4"><source address="10.0.0.0/8"/><reject/></rule>'), "has rules that turn some connections away"),
    ("/etc/firewalld/services/ssh.xml", '<service><port port="22" protocol="tcp"/><destination ipv4="10.0.0.99"/></service>', "doesn't let 22/tcp in"),
    (MINE + "public.xml", "<zone", "couldn't be read"),
    ("/proc/77/comm", "x11vnc\n", "VNC (x11vnc)")])
def test_nor_is_firewalld_once_its_settings_cut_the_connection(shown, path, text, why):
    """The plan is kept for a quarter of an hour, and the helper looks only at whether firewalld can load what it has."""
    host, s, heard, go = shown()
    write(host, path, text)
    if "x11vnc" in text:
        heard["ss"] += "tcp LISTEN 0 32 0.0.0.0:5900 0.0.0.0:* users:((\"x11vnc\",pid=77,fd=3))\n"
    res = go()
    assert not res.ok and s.units[FWD] == OFF and not res.entry_id
    assert res.error.startswith("Nothing was changed: What was shown isn't so any more. ") and why in res.error and res.error.endswith("Open the fix again to see what it would do now.")


def test_what_else_is_started_doesnt_matter(shown):
    """A web server, say: what nobody is connected through."""
    host, s, heard, go = shown()
    heard["ss"] += "tcp LISTEN 0 128 0.0.0.0:8080 0.0.0.0:* users:((\"web\",pid=9,fd=3))\n"
    assert go().ok and s.units[FWD] == ON


def test_what_couldnt_be_told_again_isnt_done(shown, monkeypatch):
    from daprivacyscanner.checks.guides import network
    host, s, _, go = shown()

    def no(scan):
        raise OSError("no answer")
    monkeypatch.setattr(network, "remote_access", no)
    res = go()
    assert not res.ok and s.units[FWD] == OFF and "couldn't be checked (OSError)" in res.error


def test_it_is_asked_again_right_before_the_start(shown, monkeypatch):
    """Once for the whole plan, before its first step, and by the step itself: History's entry is written in between."""
    from daprivacyscanner import undo
    host, s, _, go = shown()
    real = undo.UndoLog.begin

    def begin(self, *a, **kw):
        write(host, MINE + "public.xml", "<zone/>")
        return real(self, *a, **kw)
    monkeypatch.setattr(undo.UndoLog, "begin", begin)
    res = go()
    assert not res.ok and s.units[FWD] == OFF and "doesn't let 22/tcp in" in res.error and not res.entry_id


@pytest.mark.parametrize("path, text, why", [
    ("/etc/default/ufw", policies(outgoing='"DROP"'), "has changed since this was shown"),
    ("/etc/default/ufw", policies(ipv6="Yes"), "ufw doesn't start here"),
    ("/proc/77/comm", "wayvnc\n", "has changed since this was shown"),
    ("/proc/77/comm", "krfb\n", "has changed since this was shown")])
def test_nor_ufw(shown, path, text, why):
    host, s, heard, go = shown(UFW_ON)
    write(host, path, text)
    if "krfb" in text:
        heard["ss"] += "tcp LISTEN 0 32 0.0.0.0:5900 0.0.0.0:* users:((\"krfb\",pid=77,fd=3))\n"
    res = go()
    assert not res.ok and not s.ufw_active and why in res.error


def test_ufw_is_turned_on_as_it_was_shown(shown):
    host, s, _, go = shown(UFW_ON)
    assert go().ok and s.ufw_active and "ufw allow 22/tcp" in " ".join(f"ufw allow {x}" for x in s.ufw_rules)


def test_the_only_key_taken_out_since(cat, tmp_path, monkeypatch):
    """Keys only, offered while there was one to come back with."""
    s = Systemd(OFF)
    s.units["ssh.service"] = ["enabled", "active"]
    host = rooted(make_host(tmp_path, files={"/etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\n"}, env=SSH,
                            home_files={".ssh/authorized_keys": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ8n8mM8b4sVb1sYQ0m0n0f8f8f8f8f8f8f8f8f8f8f8 me@there\n"}), s, monkeypatch)
    monkeypatch.setattr(helper, "RUN", s)
    from daprivacyscanner.context import ContextValue
    plan = offered(build(cat, host, "net.exposed_services", listeners=[SSHD], exposed_services=ContextValue("exposed_services", True, [], "")))["Keep SSH, but only with keys"]
    assert not plan.blockers
    keys = host.home / ".ssh/authorized_keys"
    log, had = UndoLog(host.home / ".local/state/daprivacyscanner"), keys.read_text()
    keys.write_text("")
    res = apply_plan(plan, host, log)
    assert not res.ok and "has no key in ~/.ssh/authorized_keys" in res.error and not host.sys_path("/etc/ssh/sshd_config.d/10-daprivacyscanner.conf").exists()
    keys.write_text(had)
    assert apply_plan(plan, host, log).ok


# ------------------------------------------------------------------ 3 and 4. what a service of firewalld's is for

OFFICE = "/etc/firewalld/services/office.xml"
PORT = '<port port="22" protocol="tcp"/>'
V6 = {"SSH_CONNECTION": "2001:db8::2 5000 2001:db8::1 22"}


@pytest.mark.parametrize("to, env, lets", [
    ("", SSH, True), ("<destination/>", SSH, True), ('<destination ipv4="10.0.0.1"/>', SSH, True), ('<destination ipv4="10.0.0.0/24"/>', SSH, True),
    ('<destination ipv4="10.0.0.99"/>', SSH, False), ('<destination ipv6="2001:db8::1"/>', SSH, False), ('<destination ipv4="10.0.0.1" ipv6="fe80::/64"/>', SSH, True),
    ('<destination ipv4="10.0.0.1"/>', V6, False), ('<destination ipv6="2001:db8::/32"/>', V6, True), ('<destination ipv4="somewhere"/>', SSH, False),
    ('<destination ipv4="10.0.0.1"/>', {"SSH_CLIENT": "10.0.0.2 5000 22"}, False), ("", {"SSH_CLIENT": "10.0.0.2 5000 22"}, True)])
@pytest.mark.parametrize("how", ["named", "included", "by a rule", "the package's zone"])
def test_a_service_lets_in_what_comes_to_its_own_address(firewalld, to, env, lets, how):  # noqa: F811
    """office was for 10.0.0.99 alone, SSH came to 10.0.0.1, and firewalld was started: "so the connection isn't cut"."""
    office = f"<service>{PORT}{to}</service>"
    files = {"named": {MINE + "public.xml": '<zone><service name="office"/></zone>', OFFICE: office},
             "included": {MINE + "public.xml": '<zone><service name="all"/></zone>', "/etc/firewalld/services/all.xml": '<service><include service="office"/></service>', OFFICE: office},
             "by a rule": {MINE + "public.xml": '<zone><rule><service name="office"/><accept/></rule></zone>', OFFICE: office},
             "the package's zone": {"/etc/firewalld/services/ssh.xml": office}}[how]
    said, cmds = firewalld(files, KNOWN, env=env)
    assert bool(said) is not lets
    if not lets and how != "by a rule":
        assert "22/tcp is let in at some of this computer's addresses alone, by its zone public" in said
        assert "--add-port=22/tcp" not in cmds[-1] and 'rule priority="-32768"' in cmds[-1]         # (nor is it opened to everyone, at every address)


def test_a_service_an_included_one_limits_nothing_of_its_own(firewalld):  # noqa: F811
    """Each has a destination of its own (firewalld makes the rules of an included one by itself)."""
    zone = {MINE + "public.xml": '<zone><service name="all"/></zone>', OFFICE: f"<service>{PORT}</service>"}
    limited = '<service><destination ipv4="10.0.0.99"/><include service="office"/></service>'
    assert not firewalld({**zone, "/etc/firewalld/services/all.xml": limited}, KNOWN)[0]
    assert firewalld({**zone, "/etc/firewalld/services/all.xml": limited, OFFICE: f'<service>{PORT}<destination ipv4="10.0.0.98"/></service>'}, KNOWN)[0]


@pytest.mark.parametrize("body, turns", [
    (PORT, True), ('<protocol value="tcp"/>', True), ('<protocol value="6"/>', True), ('<protocol value="TCP"/>', True), ('<protocol value="udp"/>', False), ('<protocol value="esp"/>', False),
    ('<source-port port="5000" protocol="tcp"/>', True), ('<source-port port="5000" protocol="udp"/>', False), ('<protocol value="tcp"/><destination ipv4="10.0.0.99"/>', False),
    ('<protocol value="tcp"/><destination ipv4="10.0.0.1"/>', True), ('<protocol value="tcp"/><destination ipv6="2001:db8::1"/>', False), ("", False)])
@pytest.mark.parametrize("included", [False, True])
def test_a_rule_that_turns_away_a_service(firewalld, body, turns, included):  # noqa: F811
    """Every port of TCP by a service, turned away before the zone lets SSH in: nothing was said."""
    files = {MINE + "public.xml": ZONE.format('<rule priority="-20"><service name="office"/><reject/></rule>'), OFFICE: f"<service>{body}</service>"}
    if included:
        files |= {OFFICE: '<service><include service="inner"/></service>', "/etc/firewalld/services/inner.xml": f"<service>{body}</service>"}
    said, _ = firewalld(files, KNOWN)
    assert ("has rules that turn some connections away" in said) is turns is bool(said)
    if turns and not included:                          # (to an address that isn't known, it can be about that)
        limited = {**files, OFFICE: '<service><protocol value="tcp"/><destination ipv4="10.0.0.99"/></service>'}
        assert firewalld(limited, KNOWN, env={"SSH_CLIENT": "10.0.0.2 5000 22"})[0]


def test_a_service_that_is_all_of_tcp_lets_ssh_in(firewalld):  # noqa: F811
    zone = {MINE + "public.xml": '<zone><service name="office"/></zone>'}
    assert not firewalld({**zone, OFFICE: '<service><protocol value="tcp"/></service>'}, KNOWN)[0]
    assert firewalld({**zone, OFFICE: '<service><protocol value="udp"/></service>'}, KNOWN)[0]
    assert firewalld({**zone, OFFICE: '<service><source-port port="5000" protocol="tcp"/></service>'}, KNOWN)[0]


# ------------------------------------------------------------------ 5. where xrdp listens

INI = "/etc/xrdp/xrdp.ini"


@pytest.mark.parametrize("listens", [None, [3390, 3391], [3390], [3391], [(3390, "systemd"), (3391, "other")]])
@pytest.mark.parametrize("port", ["3391", "vsock://-1:3389", "3389", ""])
@pytest.mark.parametrize("changed", [started(after=False), {"/proc/stat": ""}, started(args=("/usr/sbin/xrdp", "--port", "3390")), started(args=("xrdp", "-c", "/opt/x.ini"))])
def test_an_edited_file_isnt_where_xrdp_listens(options, listens, port, changed):  # noqa: F811
    """On 3390, its file edited to say 3391, which another program had: 3391 was let in, and "the connection isn't cut"."""
    step, said, why = options(policies(), None if listens is None else tcp(*listens), XRDP, procs=["xrdp"], more={INI: f"[Globals]\nport={port}\n", **changed})
    assert "the port it takes connections on couldn't be found" in why and "isn't cut" not in said


def test_nor_is_a_file_that_isnt_there(options):  # noqa: F811
    assert "couldn't be found" in options(policies(), tcp(3389), XRDP, procs=["xrdp"], more=started())[2]


def test_one_file_older_than_the_server_is_where_it_listens(options):  # noqa: F811
    for listens in (None, [3390, 3391]):
        step, said, why = options(policies(), None if listens is None else tcp(*listens), XRDP, procs=["xrdp"], more={INI: "[Globals]\nport=3390\n", **started()})
        assert not why and step.options[0].plan.actions[0].args["allow"] == ["3390/tcp"] and "isn't cut" in said


def test_the_oldest_of_its_processes_counts(options):  # noqa: F811
    """It starts one for each connection: that one is younger than the change of its settings, and it listens where the first did."""
    later = {"/proc/91/comm": "xrdp\n", "/proc/91/cmdline": "/usr/sbin/xrdp\0", "/proc/91/stat": "91 (xrdp) S 90 90 90 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 999999999999 0 0\n"}
    why = options(policies(), tcp(3390, 3391), XRDP, procs=["xrdp"], more={INI: "[Globals]\nport=3391\n", **started(after=False), **later})[2]
    assert "couldn't be found" in why


def test_nothing_of_xrdps_from_elsewhere_needs_nothing(options):  # noqa: F811
    """With SSH's port alone taking connections, and nobody known to be connected by xrdp."""
    listens = [Listener("tcp", "127.0.0.1", 3389), *tcp(22)]
    for ssh in ({}, SSH):
        _, _, why = options(policies(), listens, ssh, procs=["xrdp", "sshd"], more={INI: "port=3391\n", **started(after=False), "/etc/ssh/sshd_config": ""})
        assert not why


@pytest.mark.parametrize("after", [True, False])
def test_nor_where_sshs_server_does(options, after):  # noqa: F811
    """The same of SSH, where a session says only that it came by it: 2222 is another program's by now."""
    more = {"/etc/ssh/sshd_config": "Port 2222\n", "/etc/ssh/sshd_config.d/50-x.conf": "", **started("sshd", after)}
    why = options(policies(), tcp(2200, 2222), {"SSH_TTY": "/dev/pts/0"}, procs=["sshd"], more=more)[2]
    assert ("couldn't be found" in why) is bool(why) is (not after)
