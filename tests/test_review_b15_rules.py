# SPDX-License-Identifier: GPL-3.0-or-later
"""What the review of 90f51be found around turning a firewall on from another machine: the port of a program that isn't the one in use
was let in, and that one's left out (6), and a rule of the user's that turns away the address they come from stayed before the new one (7)."""
from __future__ import annotations

import pytest

from conftest import make_host, make_scan
from daprivacyscanner import helper
from daprivacyscanner.checks.guides import network, remote_access
from daprivacyscanner.network import Listener
from fakes import FakeSystem
from test_guides import build, rooted
from test_guides import options as offered
from test_review_b14_helper import request, write
from test_review_b15_helper import root, ufw  # noqa: F401 - fixtures
from test_review_b15_policies import OWN, XRDP, options, policies, started  # noqa: F401 - fixture
from test_review_b15_ufw import FEW, by_hand

SSH = {"SSH_CONNECTION": "10.0.0.2 5000 10.0.0.1 22"}
SSHD = Listener("tcp", "0.0.0.0", 22, "sshd")


def tcp(*ports):
    """(port, program), a port alone for one ss gives no name of, on every address."""
    return [Listener("tcp", "0.0.0.0", *(p if isinstance(p, tuple) else (p,))) for p in ports]


# ------------------------------------------------------------------ 6. which port it is

INI = "/etc/xrdp/xrdp.ini"


@pytest.mark.parametrize("ini, listens, ports, unknown", [
    # its settings were changed, and it listens where it did until it is started again
    ("port=3390", [(3389, "xrdp"), (3390, "other")], ["3389/tcp"], False), ("port=3390", [3389, (3390, "other")], ["3389/tcp"], True),
    ("port=3390", [3389, 3390], ["3389/tcp", "3390/tcp"], True), ("port=3390", [3389], ["3389/tcp"], True), ("port=3390", [(5000, "xrdp"), 3389, 3390], ["5000/tcp"], False),
    ("port=3390", [(3389, "other"), 3390], ["3390/tcp"], False), ("port=3390", [(3389, "other"), (3390, "other")], [], True), ("port=3390", [(3390, "systemd")], ["3390/tcp"], False),
    # one that only takes connections from the machine this virtual one runs on
    ("port=vsock://-1:3389", [(3389, "other")], [], False), ("port=vsock://-1:3389", [3389], ["3389/tcp"], True), ("port=vsock://-1:3389", [(3389, "xrdp")], ["3389/tcp"], False),
    ("port=3389", [(3389, "other")], [], True), ("", [(3389, "other")], [], True), ("", [3389], ["3389/tcp"], False)])
def test_the_port_xrdp_is_on_is_the_one_it_listens_on(options, ini, listens, ports, unknown):  # noqa: F811
    """The one in its settings was let in, which another program had, and the one in use named among what stops: "so the connection isn't cut"."""
    files, whose = {INI: f"[Globals]\n{ini}\n"}, [x[1] if isinstance(x, tuple) else "" for x in listens]
    step, said, why = options(policies(), tcp(*listens), XRDP, procs=["xrdp"], more={**files, **(started(after=False) if unknown else started())})
    assert step.options[0].plan.actions[0].args["allow"] == ports and ("couldn't be found" in why) is unknown is bool(why)
    assert ("isn't cut" in said) is (bool(ports) and not unknown)
    # changed since it was started (or that can't be told), only a socket with its name, or none that can be its, says anything (the review of 43020bf, 5)
    for more in ({}, started(after=False)):
        _, said, why = options(policies(), tcp(*listens), XRDP, procs=["xrdp"], more={**files, "/proc/stat": "", **more})
        assert ("couldn't be found" in why) is ("isn't cut" not in said and why != "") is (unknown or "xrdp" not in whose and bool({"", "systemd"} & {*whose}))


def test_a_port_that_is_another_remote_desktops_leaves_no_doubt(options):  # noqa: F811
    """GNOME's own server has 3389, which is why xrdp was given another: both are let in, and neither may be the other's old one."""
    proc = {"/proc/700/comm": OWN + "\n", "/proc/700/cmdline": "/usr/libexec/gnome-remote-desktop-daemon\0--system\0", **started()}
    step, said, why = options(policies(), tcp(3389, 3390), XRDP, more={**proc, INI: "[Globals]\nport=3390\n"})
    assert not why and step.options[0].plan.actions[0].args["allow"] == ["3390/tcp", "3389/tcp"] and "isn't cut" in said


@pytest.mark.parametrize("config, listens, ports, unknown", [
    ("", [22, (2222, "sshd")], ["2222/tcp"], False), ("", [(22, "other"), (2222, "sshd-session")], ["2222/tcp"], False), ("", [(22, "other"), 2222], [], True),
    ("", [22], ["22/tcp"], False), ("Port 2222\n", [2222], ["2222/tcp"], False), ("Port 2222\n", [(2222, "systemd")], ["2222/tcp"], False),
    ("Port 2222\n", [22], ["22/tcp"], True), ("Port 2222\n", [22, 2222], ["22/tcp", "2222/tcp"], True), ("Port 22\nPort 2222\n", [22, 2222], ["22/tcp", "2222/tcp"], False),
    ("ListenAddress 10.0.0.1:2222\n", [2222], ["2222/tcp"], False), ("ListenAddress [fd00::1]:2222 rdomain x\n", [2222], ["2222/tcp"], False),
    ("ListenAddress fd00::1\n", [22], ["22/tcp"], False), ("Port 2222\n", [(2222, "other")], [], True)])
def test_a_desktop_through_ssh_needs_the_port_sshs_server_is_on(options, config, listens, ports, unknown):  # noqa: F811
    """22 was let in, whatever had it, and a server with its name on 2222 left out."""
    here = [Listener("tcp", "127.0.0.1", 3389)]
    step, said, why = options(policies(), [*here, *tcp(*listens)], XRDP, procs=["xrdp", "sshd"], more={"/etc/ssh/sshd_config": config, INI: "port=3389\n", **started()})
    assert step.options[0].plan.actions[0].args["allow"] == ports and ("couldn't be found" in why) is unknown is bool(why)
    assert ("isn't cut" in said) is (not unknown)
    step, _, why = options(policies(), tcp(*listens), {"SSH_TTY": "/dev/pts/0"}, procs=["sshd"], more={"/etc/ssh/sshd_config": config})
    assert step.options[0].plan.actions[0].args["allow"] == (ports or ["22/tcp"]) and bool(why) is unknown


@pytest.mark.parametrize("comm, listens, ports", [
    ("krdpserver", [(3389, "other")], []), ("x11vnc", [(5900, "krfb")], ["5900/tcp"]), ("x11vnc", [(5900, "qemu-system-x86")], []), ("nxserver.bin", [(4000, "nxd")], ["4000/tcp"]),
    ("anydesk", [(7070, "other")], []), ("anydesk", [7070], ["7070/tcp"])])
def test_another_programs_socket_on_a_usual_port_is_no_remote_desktops(tmp_path, comm, listens, ports):
    host = make_host(tmp_path, files={"/proc/7/comm": comm + "\n"})
    assert [r.ports for r in remote_access(make_scan(host, listeners=tcp(*listens)))] == [tuple(ports)]


# ------------------------------------------------------------------ 7. a rule that turns the connection away

def use(port="22/tcp", client="10.0.0.2", server="10.0.0.1", card="eth0"):
    return {"port": port, "from": client, "to": server, "on": card}


HERE, UNTOLD, V6, OUT = use(), use(client="", server="", card=""), use(client="2001:db8::2", server="2001:db8::1"), {"out": True}


@pytest.mark.parametrize("rule, here, untold, v6", [
    ("reject from 10.0.0.2", "blocks", "may block", ""), ("deny from 10.0.0.0/8", "blocks", "may block", ""), ("deny from 10.0.0.3", "", "may block", ""),
    ("deny from 192.168.0.0/16 comment 'to 1:2'", "", "may block", ""), ("deny in on eth0", "blocks", "may block", "blocks"), ("deny in on eth+ log", "blocks", "may block", "blocks"),
    ("deny from 10.0.0.2 to any port 22 proto tcp", "blocks", "may block", ""),           # (ufw doesn't put an allow for just that before it)
    ("deny from 2001:db8::2 to any port 22 proto tcp", "", "may block", "blocks"), ("deny from 10.0.0.2 to any port 22", "blocks", "may block", ""),
    ("deny in on wlan0", "", "may block", ""), ("deny in on eth0 to any port 22 proto tcp", "blocks", "may block", "blocks"), ("deny in on eth0 to any port 23 proto tcp", "", "", ""),
    ("deny from 10.0.0.0/8 to any port 22 proto udp", "", "", ""), ("reject log from 10.0.0.0/8 to any port 20:30 proto tcp", "blocks", "may block", ""),
    ("deny from 10.0.0.0/8 to 10.0.0.1 port 22", "blocks", "may block", ""), ("deny to 10.0.0.9", "", "may block", ""), ("deny from any port 5000", "may block", "may block", "may block"),
    ("deny from 2001:db8::/32", "", "may block", "blocks"), ("deny to 2001:db8::1 port 22 proto tcp", "", "may block", "blocks"), ("deny out to any", "", "", ""),
    ("deny out on eth0 to any port 22", "", "", ""), ("route deny in on eth0 out on eth1", "", "", ""), ("allow from 10.0.0.0/8", "", None, ""), ("limit in on eth0", "", None, "")])
def test_a_rule_for_some_that_is_asked_first(ufw, root, rule, here, untold, v6):  # noqa: F811
    """`ufw allow 22/tcp` came after it: the session went on, and nobody could connect again from there ("so the connection isn't cut")."""
    write(root, "/etc/default/ufw", "IPV6=yes\n")
    for used, says in ((HERE, here), (UNTOLD, untold), (V6, v6)):
        s = ufw(rules=[rule])
        r = request("ufw_enable", allow=["22/tcp"], used=[used])
        if says is None:                    # (whether that is let in by it isn't known, and 22/tcp would be open to everyone: the last readers)
            assert "none of ufw's rules is sure to let in what this computer is used through now (22/tcp), so nothing was changed" in r["error"] and not s.ufw_active
            continue
        if says:
            assert not r["ok"] and f"a rule of yours that {says} what this computer is used through now, so nothing was changed: {rule.split(' comment')[0]}. If you need" in r["error"]
            assert ("sudo ufw prepend allow from " + (used["from"] or "ADDRESS") + " to any port 22 proto tcp" in r["error"]) is (
                not (used["from"] and rule == f"deny from {used['from']} to any port 22 proto tcp"))
            assert f"take the rule out: sudo ufw delete {rule.split(' comment')[0]}. " in r["error"] and r["error"].endswith("turn ufw on yourself: sudo ufw allow 22/tcp && sudo ufw enable")
        # (what it is used through is let in by that rule already: 22/tcp isn't opened to everyone else)
        there = (rule, used) in ((("allow from 10.0.0.0/8"), HERE), ("limit in on eth0", HERE), ("limit in on eth0", V6))
        assert (s.ufw_active, s.rules) == ((False, [f"ufw {rule}"]) if says else (True, [f"ufw {rule}", *([] if there else ["ufw allow 22/tcp"])]))
    for quiet in ({"allow": ["22/tcp"], "used": []}, {"allow": ["22/tcp"]}):        # nobody comes in by anything: the rule is the user's to have
        s = ufw(rules=[rule])
        assert request("ufw_enable", **quiet)["ok"] and s.ufw_active


@pytest.mark.parametrize("rules, used, ok", [
    (["allow from 10.0.0.2 to any port 22 proto tcp", "deny from 10.0.0.0/8"], HERE, True), (["deny from 10.0.0.0/8", "allow from 10.0.0.2"], HERE, False),
    (["allow 22/tcp", "deny from 10.0.0.2"], HERE, True), (["limit 22", "deny in on eth0"], HERE, True), (["allow from 10.0.0.2", "deny from 10.0.0.0/8"], UNTOLD, False),
    (["allow from any port 5000", "deny from 10.0.0.0/8"], HERE, False), (["allow OpenSSH", "deny from 10.0.0.2"], HERE, True), (["allow out to any", "deny from 10.0.0.2"], HERE, False)])
def test_the_first_rule_for_the_connection_decides(ufw, rules, used, ok):  # noqa: F811
    s = ufw(rules=rules)
    assert request("ufw_enable", allow=["22/tcp"], used=[used])["ok"] is s.ufw_active is ok


def test_the_order_of_ipv6s_rules_is_the_files(ufw, root):  # noqa: F811
    """ufw lists the rules for IPv6 alone after the others: one put before `allow 22/tcp`, or after it, is listed the same."""
    write(root, "/etc/default/ufw", "IPV6=yes\n")
    before = "### tuple ### deny any any ::/0 any 2001:db8::/32 in\n"
    allow = "### tuple ### allow tcp 22 ::/0 any ::/0 in\n"
    for kept, ok in ((before + allow, False), (allow + before, True)):
        s = ufw(rules=["allow 22/tcp", "deny from 2001:db8::/32"])
        write(root, "/etc/ufw/user6.rules", kept)
        assert request("ufw_enable", allow=["22/tcp"], used=[V6])["ok"] is s.ufw_active is ok
        assert request("ufw_enable", allow=["22/tcp"], used=[HERE])["ok"]                                   # (nothing of it is IPv4's)
    # without IPv6 it blocks all of it, and none of these are asked
    write(root, "/etc/default/ufw", "IPV6=no\n")
    write(root, "/etc/ufw/user6.rules", before)
    ufw(rules=["deny from 2001:db8::/32"])
    write(root, "/etc/ufw/user.rules", "*filter\n### RULES ###\n")
    assert request("ufw_enable", allow=["22/tcp"], used=[UNTOLD])["ok"]


@pytest.mark.parametrize("how", ["gone", "a link", "a line that isn't one", "an address that isn't one"])
def test_rules_that_cant_be_read_are_no_answer(ufw, root, how):  # noqa: F811
    s = ufw(rules=["deny from 10.0.0.9"])
    path = root / "etc/ufw/user.rules"
    if how in ("gone", "a link"):
        path.unlink()
        if how == "a link":
            path.symlink_to("/dev/null")
    else:
        write(root, "/etc/ufw/user.rules", "### tuple ### deny any any\n" if "line" in how else "### tuple ### deny any any 0.0.0.0/0 any somewhere in\n")
    r = request("ufw_enable", allow=["22/tcp"], used=[HERE])
    if how == "a line that isn't one":
        assert r["ok"]                                              # (ufw leaves it out too)
    else:
        assert not r["ok"] and not s.ufw_active and ("may block" if "address" in how else "ufw's rules couldn't be read") in r["error"]
    s = ufw()                                                       # (without a rule of the user's there is nothing to read)
    assert request("ufw_enable", allow=["22/tcp"], used=[HERE])["ok"] and s.ufw_active


@pytest.mark.parametrize("rule, blocks", [("deny out to any", "blocks"), ("reject out on eth0", "may block"), ("deny out to any proto tcp", "may block"), ("reject out 443/tcp", "may block"),
                                          ("deny out from any to 10.0.0.9", "may block"), ("deny in on eth0", ""), ("deny from 10.0.0.0/8", "")])
def test_a_relay_is_stopped_by_a_rule_for_what_goes_out(ufw, rule, blocks):  # noqa: F811
    """Where its program connects to isn't known: 443, as often as not (tried on the real one: "reject out 443/tcp" and the app turned it on)."""
    s = ufw(rules=[rule])
    r = request("ufw_enable", allow=[], used=[OUT])
    assert r["ok"] is s.ufw_active is (not blocks) and (not blocks or f"that {blocks} what" in r["error"] and "prepend" not in r["error"])


def test_on_already_nothing_is_cut(ufw):  # noqa: F811
    s = ufw(rules=["deny from 10.0.0.2"], active=True)
    assert request("ufw_enable", allow=["22/tcp"], used=[HERE])["ok"] and s.rules[-1] == "ufw allow 22/tcp"


@pytest.mark.parametrize("used", ["x", [1], [{}], [{"out": 1}], [{"out": True, "port": "22/tcp"}], [use(port="22")], [use(client="host")], [use(client=5)], [use(card="a b")], [use(card="x" * 16)],
                                  [{"port": "22/tcp"}], [HERE] * 101])
def test_what_isnt_a_connection_is_refused(ufw, used):  # noqa: F811
    s = ufw()
    r = request("ufw_enable", allow=["22/tcp"], used=used)
    assert not r["ok"] and "bad list of what this computer is used through" in r["error"] and not s.ufw_active


ADDRESSES = "2: eth0    inet 10.0.0.1/24 scope global eth0\n3: wlan0    inet 10.0.0.7/24 scope global wlan0\n"


def way_back(card):
    return {("ip", "-4", "route", "get", "10.0.0.2"): f"10.0.0.2 dev {card} src 10.0.0.1\n", ("ip", "route", "get", "10.0.0.2"): f"10.0.0.2 dev {card} src 10.0.0.1\n"}


@pytest.mark.parametrize("env, listens, procs, back, used", [
    (SSH, [SSHD], [], "eth0", [HERE]), (SSH, [SSHD], [], "wlan0", [use(card="")]), ({"SSH_CONNECTION": "::ffff:10.0.0.2 5 ::ffff:10.0.0.1 22"}, [SSHD], [], "eth0", [HERE]),
    ({"SSH_CLIENT": "10.0.0.2 5 22"}, [SSHD], [], "eth0", [use(server="", card="")]), ({"SSH_CONNECTION": "127.0.0.1 5 127.0.0.1 22"}, [SSHD], [], "eth0", []),
    (XRDP, tcp((3389, "xrdp")), ["xrdp"], "eth0", [use("3389/tcp", "", "", "")]), ({}, tcp((3389, "xrdp")), ["xrdp"], "eth0", []), ({}, [], ["anydesk"], "eth0", [OUT]),
    ({}, tcp((5900, "x11vnc")), ["x11vnc"], "eth0", [use("5900/tcp", "", "", "")])])
def test_what_the_helper_is_told_of_the_connection(options, env, listens, procs, back, used):  # noqa: F811
    """The card only where the address and the way back both say so: with two on one network they needn't."""
    step, said, why = options(policies(), listens, env, procs=["bash", *procs], addresses=ADDRESSES, commands=way_back(back))
    assert not why and all(o.plan.actions[0].args["used"] == used for o in step.options)
    assert ("If a rule of yours turns away" in said) is any("port" in u for u in used)


def test_the_guides_own_plan_is_refused_by_such_a_rule(ufw, options):  # noqa: F811
    """The review's case, whole: the plan over SSH, and a rule of the user's for the address it comes from."""
    step, said, why = options(policies(), [SSHD], SSH)
    s = ufw(rules=["reject from 10.0.0.2"])
    r = request("ufw_enable", **step.options[0].plan.actions[0].args)
    assert "isn't cut" in said and not why and not r["ok"] and not s.ufw_active and s.rules == ["ufw reject from 10.0.0.2"]


@pytest.mark.parametrize("rule, stops, out", [
    ("deny from 10.0.0.2", True, False), ("reject in on eth0 log from any port 5", True, False), ("deny log from fd00::/8", True, False), ("deny to 10.0.0.1 port 22 proto tcp", True, False),
    ("deny to abcd::1", True, False), ("allow from 10.0.0.2", False, False), ("deny 23/tcp comment 'from here'", False, False), ("deny out to any", False, True), ("reject out on eth0 log", False, True),
    ("deny out 443/tcp", False, True), ("deny out to 10.0.0.9", False, True), ("deny 23/tcp comment 'out of here'", False, False)])
def test_by_hand_stops_at_such_a_rule_too(tmp_path, monkeypatch, rule, stops, out):
    from daprivacyscanner.checks.guides import network
    import test_review_b15_ufw
    for i, (used, stop) in enumerate((([HERE], stops), ([OUT], out), ([HERE, OUT], stops or out), ([], False), (None, False))):
        monkeypatch.setattr(test_review_b15_ufw, "ufw_by_hand", lambda ports, unit=None, used=used: network.ufw_by_hand(ports, unit, used))
        (tmp_path / str(i)).mkdir()
        rules, on, said = by_hand(tmp_path / str(i), [f"ufw {rule}"], FEW)
        if rule.startswith("allow") and HERE in (used or []):       # (let in by it already, perhaps: 22/tcp would be open to everyone else too)
            assert not on and "let 22/tcp in for some alone, or may" in said and rules == [f"ufw {rule}"]
            continue
        assert on is (not stop) and (rules == [f"ufw {rule}"]) is stop and ("turn some away" in said and f"ufw {rule}\n" in said) is stop
        (tmp_path / f"{i}on").mkdir()
        assert by_hand(tmp_path / f"{i}on", [f"ufw {rule}"], FEW, on=True)[0][1:] == [f"ufw allow {p}" for p in FEW]       # (on already, nothing is cut)


# ------------------------------------------------------------------ firewalld's, by zones

ZONE = '<zone><service name="ssh"/>{}</zone>'
FILES = {"/usr/lib/firewalld/services/ssh.xml": '<service><port protocol="tcp" port="22"/></service>', "/usr/lib/firewalld/services/cut.xml": "<service", "/usr/lib/firewalld/zones/public.xml": ZONE.format(""),
         "/usr/lib/firewalld/zones/drop.xml": '<zone target="DROP"/>', "/usr/lib/firewalld/zones/home.xml": ZONE.format(""), "/etc/firewalld/firewalld.conf": "DefaultZone=public\n"}
AWAY = '<rule family="ipv4"><source address="10.0.0.0/8"/><reject/></rule>'
MINE = "/etc/firewalld/zones/"
UUID = "11111111-2222-4333-8444-555555555555"


@pytest.mark.parametrize("files, zone, why", [
    ({}, "", ""), ({f"{MINE}public.xml": ZONE.format(AWAY)}, "", "the zone public has rules that turn some connections away"),
    ({f"{MINE}public.xml": ZONE.format(AWAY.replace("reject", "accept"))}, "", ""), ({f"{MINE}drop.xml": '<zone target="DROP"><source address="10.0.0.2"/></zone>'}, "", "the zone drop is for some networks"),
    ({f"{MINE}lan.xml": ZONE.format('<interface name="eth0"/>')}, "", ""), ({f"{MINE}lan.xml": ZONE.format('<interface name="eth0"/>' + AWAY)}, "", "the zone lan is for some networks"),
    ({f"{MINE}lan.xml": '<zone><interface name="eth0"/></zone>'}, "", "the zone lan is for some networks"), ({f"{MINE}lan.xml": "<zone>"}, "", "lan.xml in /etc/firewalld/zones couldn't be read"),
    ({f"{MINE}lan.xml": "<zone/>"}, "", ""), ({}, "drop", "the zone drop is for some of NetworkManager's connections"), ({}, "home", ""), ({}, "public", ""),
    ({"/etc/firewalld/policies/in.xml": f'<policy target="CONTINUE"><ingress-zone name="ANY"/><egress-zone name="HOST"/>{AWAY}</policy>'}, "", "its policy in turns some connections away"),
    ({"/etc/firewalld/policies/in.xml": f'<policy target="CONTINUE"><ingress-zone name="HOST"/><egress-zone name="public"/>{AWAY}</policy>'}, "", "")])
def test_firewalld_can_have_another_zone_or_a_rule_for_the_connection(cat, tmp_path, monkeypatch, files, zone, why):
    """What its default zone lets in was all that was looked at."""
    nm = {("nmcli", "-t", "-f", "UUID,TYPE", "connection", "show"): f"{UUID}:802-3-ethernet\n",
          ("nmcli", "-t", "-f", "connection.zone,connection.uuid,connection.id", "connection", "show", UUID): f"connection.zone:{zone}\nconnection.uuid:{UUID}\nconnection.id:Wired\n"}
    for i, env in enumerate((SSH, {})):
        host = rooted(make_host(tmp_path / str(i), files={**FILES, **files}, env=env, commands=nm), FakeSystem({"firewalld.service": ["disabled", "inactive"]}), monkeypatch)
        g = build(cat, host, "net.firewall_off", listeners=[SSHD])
        blockers = " ".join(offered(g)["Start and enable firewalld"].blockers)
        assert bool(blockers) is bool(why and env) and (why if env else "") in blockers
        assert bool(g.steps[0].commands) is bool(blockers) and (not blockers or g.steps[0].commands[-1].endswith(network.firewalld_start()))
        if env and why.startswith("the zone lan"):
            assert "sudo firewall-offline-cmd --zone=lan '--add-rich-rule=rule priority=" in g.steps[0].commands[-1] and "--add-port" not in g.steps[0].commands[-1]


def test_a_server_nobody_uses_isnt_what_this_computer_is_used_through(tmp_path):
    from daprivacyscanner.checks.guides.network import ufw_used
    host = make_host(tmp_path, files={"/proc/9/comm": "xrdp\n"})
    assert ufw_used(remote_access(make_scan(host, listeners=tcp((3389, "xrdp"))))) == []


def test_the_helpers_words_for_a_rule_are_ufws(root):  # noqa: F811
    """(3,600 mixes of its parts were compared with ufw 0.36.2's own parser: the notes)"""
    write(root, "/etc/ufw/user.rules", "".join(f"### tuple ### {t}\n" for t in (
        "deny_log-all tcp 22 0.0.0.0/0 any 10.0.0.0/8 in_eth0 comment=6869", "reject any any 0.0.0.0/0 any 0.0.0.0/0 in", "deny any 80 10.0.0.1 5 0.0.0.0/0 out_wlan0",
        "deny tcp 80,443 0.0.0.0/0 any 10.0.0.2 Nginx%20Full - in", "route:deny any any 0.0.0.0/0 any 0.0.0.0/0 in_eth0!out_eth1", "allow tcp 22 0.0.0.0/0 any 0.0.0.0/0")))
    assert [str(r) for r in helper._ufw_kept("/etc/ufw/user.rules")] == [
        "deny in on eth0 log-all from 10.0.0.0/8 to any port 22 proto tcp", "reject to any", "deny out on wlan0 from any port 5 to 10.0.0.1 port 80",
        "deny from 10.0.0.2 to any app 'Nginx Full'", "allow to any port 22 proto tcp"]
