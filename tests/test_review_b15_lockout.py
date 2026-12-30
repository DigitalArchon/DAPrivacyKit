"""What fresh readers found in the fixes for findings 6 and 7 of the review of 90f51be: rules of the user's, and commands of the app's own advice, with which a
firewall was turned on and the connection it was turned on over couldn't be made again."""

from __future__ import annotations

import os
import re
import time

import pytest

from conftest import make_host, make_scan
from daprivacyscanner.checks.guides import network, remote_access
from daprivacyscanner.network import Listener
from fakes import FakeSystem
from test_guides import build, rooted
from test_guides import options as offered
from test_review_b14_helper import request, write
from test_review_b15_helper import root, ufw  # noqa: F401 - fixtures
from test_review_b15_rules import AWAY, FILES, HERE, MINE, OUT, SSH, SSHD, UNTOLD, UUID, V6, ZONE, tcp, use
from test_review_b15_ufw import FEW, by_hand

FOUR, SIX = "allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in", "allow tcp 22 ::/0 any ::/0 in"
STOCK = "*filter\n-A ufw-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n-A ufw-before-output -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n" \
        "-A ufw-before-input -m conntrack --ctstate INVALID -j ufw-logging-deny\n-A ufw-before-input -m conntrack --ctstate INVALID -j DROP\n" \
        "-A ufw-not-local -m limit --limit 3/min --limit-burst 10 -j ufw-logging-deny\n-A ufw-not-local -j DROP\nCOMMIT\n"
STOCK6 = "*filter\n-A ufw6-before-input -m rt --rt-type 0 -j DROP\n-A ufw6-before-output -m rt --rt-type 0 -j DROP\n" \
         "-A ufw6-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n-A ufw6-before-output -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n" \
         "-A ufw6-before-input -m conntrack --ctstate INVALID -j DROP\nCOMMIT\n"


def kept(root, *tuples, name="user.rules"):  # noqa: F811
    write(root, f"/etc/ufw/{name}", "*filter\n### RULES ###\n\n" + "".join(f"### tuple ### {t}\n" for t in tuples))


# ------------------------------------------------------------------ ufw: a rule that is for one version of IP alone

@pytest.mark.parametrize("four, six, alone", [([], [SIX], "IPv6"), ([FOUR], [], "IPv4"), ([FOUR], [SIX], ""), ([FOUR.replace("in", "in_eth1")], [SIX], "IPv6"),
                                              ([FOUR.replace("0/0 in", "0/8 in")], [SIX], "IPv6"), ([FOUR.replace("allow", "limit").replace("tcp", "any")], [SIX], "")])
@pytest.mark.parametrize("used", [[HERE], [V6], []])
def test_what_is_left_of_a_rule_isnt_the_whole_of_it(ufw, root, four, six, alone, used):  # noqa: F811
    """`ufw allow 22/tcp`, then `ufw delete 1`: IPv6's stays, and is listed as "ufw allow 22/tcp"; nobody could connect again over IPv4."""
    write(root, "/etc/default/ufw", "IPV6=yes\n")
    s = ufw(rules=["allow 22/tcp"])
    kept(root, *four)
    kept(root, *six, name="user6.rules")
    r = request("ufw_enable", allow=["22/tcp"], used=used)
    assert r["ok"] is s.ufw_active is (not alone) and s.rules == ["ufw allow 22/tcp"]
    if alone:
        assert f"for 22/tcp is for {alone} alone, so a connection over {'IPv4' if alone == 'IPv6' else 'IPv6'} would be cut" in r["error"]
        assert r["error"].endswith("make it again first: sudo ufw allow 22/tcp")


@pytest.mark.parametrize("four, six, said", [([], [SIX], "IPv6 alone: nothing would get in there over IPv4"), ([FOUR], [], "IPv4 alone: nothing would get in there over IPv6"), ([FOUR], [SIX], "")])
def test_nor_by_hand(tmp_path, four, six, said):
    (tmp_path / "user.rules").write_text("".join(f"### tuple ### {t}\n" for t in four))
    (tmp_path / "user6.rules").write_text("".join(f"### tuple ### {t}\n" for t in six))
    rules, on, out = by_hand(tmp_path, ["ufw allow 22/tcp"], FEW, ipv6="yes")
    assert on is (not said) and said in out and (rules == ["ufw allow 22/tcp"]) is bool(said)


def test_a_connection_nothing_lets_in_is_cut(ufw):  # noqa: F811
    """The port the connection needs isn't among those to let in: nothing says no to it, and nothing yes."""
    for rules in ([], ["allow 80"], ["deny from 192.168.0.0/16"]):
        s = ufw(rules=rules)
        r = request("ufw_enable", allow=["22/tcp"], used=[use("51820/udp")])
        assert not r["ok"] and not s.ufw_active and "none of ufw's rules lets in what this computer is used through now (51820/udp)" in r["error"]
        assert "Let it in first: sudo ufw allow 51820/udp" in r["error"]


# ------------------------------------------------------------------ ufw: the advice

def test_a_rule_there_already_is_taken_out_before_it_is_put_first(ufw, root):  # noqa: F811
    """The network blocked, then one's own computer let in, behind it: `ufw prepend` "skips" the same rule wherever it is, and the advice went around in circles."""
    ufw(rules=["deny from 10.0.0.0/8", "allow from 10.0.0.2 to any port 22 proto tcp"])
    r = request("ufw_enable", allow=["22/tcp"], used=[HERE])
    assert "let it in before that rule: sudo ufw delete allow from 10.0.0.2 to any port 22 proto tcp && sudo ufw prepend allow from 10.0.0.2 to any port 22 proto tcp " \
           "(then choose this again); or take the rule out: sudo ufw delete deny from 10.0.0.0/8. " in r["error"]
    # the address isn't known: every other computer's was to be taken out, and the user's own may be one that is turned away by name
    write(root, "/etc/default/ufw", "IPV6=yes\n")
    ufw(rules=["deny from 10.0.0.0/8", "limit from 10.0.0.2 to any port 22 proto tcp", "allow from 10.0.0.3 to any port 23 proto tcp", "allow from fd00::2 to any port 22 proto tcp",
               "allow from 10.0.0.0/8 to any port 22 proto tcp"])
    r = request("ufw_enable", allow=["22/tcp"], used=[UNTOLD])
    assert "that rule: sudo ufw delete limit from ADDRESS to any port 22 proto tcp && sudo ufw delete allow from ADDRESS to any port 22 proto tcp && sudo ufw prepend allow from ADDRESS " \
           "to any port 22 proto tcp (with the address you connect from in place of ADDRESS); or take the rule out: sudo ufw delete deny from 10.0.0.0/8. " \
           "None of ufw's rules is sure to let in what this computer is used through now (22/tcp) either. Let it in first: sudo ufw prepend allow from ADDRESS to any port 22 proto tcp " \
           "(with the address you connect from in place of ADDRESS). If that rule isn't in its way, or isn't any more, and one lets it in, turn ufw on yourself: sudo ufw enable" in r["error"]
    ufw(rules=["deny in on eth0", "deny from 10.0.0.9 to any port 22 proto tcp"])
    assert "sudo ufw delete deny from ADDRESS to any port 22 proto tcp && sudo ufw prepend allow from ADDRESS to any" in request("ufw_enable", allow=["22/tcp"], used=[UNTOLD])["error"]


def test_every_port_the_connection_needs_is_in_the_advice(ufw):  # noqa: F811
    """xrdp through this computer's own WireGuard: 3389 let in by what was advised, 51820 forgotten, and the tunnel cut."""
    ufw(rules=["deny from 203.0.113.0/24"])
    wants = ["3389/tcp", "51820/udp"]
    r = request("ufw_enable", allow=wants, used=[use(p, "", "", "") for p in wants])
    assert "let it in before that rule: sudo ufw prepend allow from ADDRESS to any port 3389 proto tcp && sudo ufw prepend allow from ADDRESS to any port 51820 proto udp (with" in r["error"]
    assert r["error"].endswith("turn ufw on yourself: sudo ufw allow 3389/tcp && sudo ufw allow 51820/udp && sudo ufw enable")


def test_more_than_one_rule_in_the_way(ufw):  # noqa: F811
    s = ufw(rules=["deny from 10.0.0.2", "reject in on wg0", "deny out 443/tcp"])
    r = request("ufw_enable", allow=["22/tcp", "80/tcp"], used=[HERE, use("80/tcp", "10.9.0.2", "10.9.0.1", "wg0"), OUT])
    assert "ufw has rules of yours that block what this computer is used through now, so nothing was changed: deny from 10.0.0.2; reject in on wg0; deny out to any port 443 proto tcp. " in r["error"]
    assert "let it in before those rules: sudo ufw prepend allow from 10.0.0.2 to any port 22 proto tcp && sudo ufw prepend allow from 10.9.0.2 to any port 80 proto tcp (then choose this again); or" in r["error"]
    assert "take the rules out: sudo ufw delete deny from 10.0.0.2 && sudo ufw delete reject in on wg0 && sudo ufw delete deny out to any port 443 proto tcp. If you can do without it, or nothing is in its way any more, turn" in r["error"]
    assert not s.ufw_active
    s = ufw(rules=[f"deny in on eth{n}" for n in range(8)])
    r = request("ufw_enable", allow=["22/tcp"], used=[use(card=f"eth{n}") for n in range(8)])
    assert "deny in on eth5; and 2 more. " in r["error"] and "eth6" not in r["error"] and "; or take the one that is for it out (sudo ufw delete, and the rule). " in r["error"]


@pytest.mark.parametrize("rules, used", [(["deny from 10.0.0.0/8"], [HERE]), (["deny 22/tcp"], []), (["allow 22/tcp"], [])])
def test_a_ufw_set_to_be_on_is_turned_off_before_its_rules_are_changed(ufw, root, rules, used):  # noqa: F811
    """Set to be on and not loaded, `ufw allow` writes IPv4's rule, then fails before IPv6's; the `ufw enable` after it cut who was there by IPv6."""
    write(root, "/etc/default/ufw", "IPV6=yes\n")
    for enabled in (True, False):
        s = ufw(rules=rules, enabled=enabled)
        if "allow" in rules[0]:
            kept(root, name="user6.rules")
        said = request("ufw_enable", allow=["22/tcp"], used=used)["error"]
        ways = re.findall(r"(?:: |\()(sudo .*?)(?=, then|\. |; or|\)|$)", said)
        assert ways and all(w.startswith("sudo ufw disable && sudo ufw ") is enabled for w in ways) and not s.ufw_active, ways


def test_its_service_is_set_to_start_by_hand_as_well(ufw, monkeypatch):  # noqa: F811
    for units, more in (({"ufw.service": ["disabled", "inactive"]}, " && sudo systemctl enable --now ufw.service"), ({"ufw.service": ["enabled", "active"]}, ""), ({}, "")):
        s = ufw(rules=["deny from 10.0.0.0/8"])
        s.units.clear()
        s.units.update(units)
        assert request("ufw_enable", allow=["22/tcp"], used=[UNTOLD])["error"].endswith(f"turn ufw on yourself: sudo ufw allow 22/tcp && sudo ufw enable{more}")


@pytest.mark.parametrize("used, wants", [
    ([HERE], ["sudo ufw prepend allow from 10.0.0.2 to any port 22 proto tcp. ufw skips"]), ([use("3389/tcp", "", "", ""), use("51820/udp", "", "", "")], [
        "sudo ufw prepend allow from ADDRESS to any port 3389 proto tcp && sudo ufw prepend allow from ADDRESS to any port 51820 proto udp (ADDRESS: the one you connect from). ufw skips"]),
    ([use(client="$(id)")], ["prepend allow from ADDRESS"]), ([use(client="fe80::1%$(id)")], ["prepend allow from ADDRESS"]), ([OUT], [])])
@pytest.mark.parametrize("enabled", [True, False])
def test_what_is_said_by_hand(tmp_path, monkeypatch, used, wants, enabled):
    """"proto tcp", whatever it was, and no word of a ufw that is set to be on."""
    import test_review_b15_ufw
    monkeypatch.setattr(test_review_b15_ufw, "ufw_by_hand", lambda ports, unit=None: network.ufw_by_hand(ports, unit, used))
    rules, on, said = by_hand(tmp_path, ["ufw deny out 443/tcp" if used == [OUT] else "ufw deny from 10.0.0.0/8"], FEW, enabled=enabled, unit=["sudo systemctl enable --now ufw.service"])
    assert not on and len(rules) == 1 and all(w in said for w in wants) and "uid=" not in said and ("prepend" in said) is bool(wants)
    assert "then: sudo ufw enable && sudo systemctl enable --now ufw.service" in said and ("before you run sudo ufw disable" in said) is enabled


# ------------------------------------------------------------------ ufw: what the user has made

def test_a_long_list_of_blocked_addresses_is_read(ufw, root):  # noqa: F811
    """Over 256 KiB of rules was "too large", with no way on."""
    s = ufw(rules=["allow 22/tcp", "deny from 203.0.113.1"])
    many = [f"deny any any 0.0.0.0/0 any {a}.{b}.{c}.0/24 in" for a in (11, 12) for b in range(50) for c in range(100)]
    kept(root, FOUR, *many)
    kept(root, SIX, name="user6.rules")
    began = time.monotonic()
    assert request("ufw_enable", allow=["22/tcp"], used=[HERE])["ok"] and s.ufw_active and time.monotonic() - began < 5
    s = ufw(rules=["allow 22/tcp", "deny from 203.0.113.1"])
    kept(root, *many, "deny any any 0.0.0.0/0 any 10.0.0.0/8 in", FOUR)
    assert "nothing was changed: deny from 10.0.0.0/8. If" in request("ufw_enable", allow=["22/tcp"], used=[HERE])["error"] and not s.ufw_active


@pytest.mark.parametrize("rules, used, ok", [
    (["allow from 10.0.0.0/8 to any port 22 proto tcp", "deny 22/tcp"], [HERE], True), (["allow from 10.0.0.0/8 to any port 22 proto tcp", "deny 22/tcp"], [], True),
    (["allow in on eth0", "reject 22"], [HERE], True), (["allow from 10.0.0.0/8 to any port 22 proto tcp", "deny 22/tcp"], [V6], False),
    (["allow from 10.0.0.0/8 to any port 22 proto tcp", "deny 22/tcp"], [UNTOLD], False), (["deny 22/tcp", "allow from 10.0.0.0/8 to any port 22 proto tcp"], [HERE], False),
    (["allow from 10.0.0.0/8 to any port 23 proto tcp", "deny 22/tcp"], [HERE], False), (["allow out to any", "deny 22/tcp"], [HERE], False)])
def test_a_port_the_user_lets_some_in_by_stays_so(ufw, root, rules, used, ok):  # noqa: F811
    """SSH from the home network, and closed to everyone else: refused, and what was advised opened it to all."""
    write(root, "/etc/default/ufw", "IPV6=yes\n")
    s = ufw(rules=rules)
    r = request("ufw_enable", allow=["22/tcp"], used=used)
    assert r["ok"] is s.ufw_active is ok and s.rules == [f"ufw {r}" for r in rules]


@pytest.mark.parametrize("line, used, stops", [
    ("-A ufw-before-input -s 10.0.0.0/8 -j DROP", HERE, True), ("  -I ufw-before-input -p tcp --dport 22 -j REJECT --reject-with tcp-reset", HERE, True), ("-I INPUT -s 10.0.0.0/8 -j DROP", HERE, True),
    ("# -A ufw-before-input -s 10.0.0.0/8 -j DROP", HERE, False), ("-A ufw-before-forward -s 10.0.0.0/8 -j DROP", HERE, False), ("-A ufw-before-output -p tcp --dport 443 -j DROP", HERE, False),
    ("-A ufw-before-output -p tcp --dport 443 -j DROP", OUT, True), ("-A ufw-before-input -s 10.0.0.0/8 -j DROP", OUT, False), ("-A ufw-before-input -s 10.0.0.0/8 -j ACCEPT", HERE, False)])
def test_a_rule_written_into_ufws_own_files_is_asked_first(tmp_path, monkeypatch, ufw, root, line, used, stops):  # noqa: F811
    import test_review_b15_ufw
    write(root, "/etc/ufw/before.rules", STOCK + line + "\n")
    write(root, "/etc/ufw/before6.rules", STOCK6)
    s = ufw(rules=["allow 22/tcp"])
    r = request("ufw_enable", allow=["22/tcp"], used=[used])
    assert r["ok"] is s.ufw_active is (not stops) and (not stops or f"nothing was changed: {line.strip()} (in /etc/ufw/before.rules). If it doesn't, turn ufw on yourself: sudo ufw enable" in r["error"])
    assert request("ufw_enable", allow=["22/tcp"], used=[])["ok"]                           # (nobody to cut off)
    monkeypatch.setattr(test_review_b15_ufw, "ufw_by_hand", lambda ports, unit=None: network.ufw_by_hand(ports, unit, [used]))
    for name, text in (("before.rules", STOCK + line + "\n"), ("before6.rules", STOCK6)):
        (tmp_path / name).write_text(text)
    rules, on, said = by_hand(tmp_path, [], FEW)
    assert on is (not stops) and (line.strip() in said and "turn some away before any other is asked" in said) is stops


def test_a_session_that_comes_over_no_network(tmp_path):
    """sshd writes UNKNOWN for who comes in by a virtual machine's own way (vsock): "bad list of what this computer is used through"."""
    for env in ({"SSH_CONNECTION": "UNKNOWN 65535 UNKNOWN 65535"}, {"SSH_CLIENT": "UNKNOWN 65535 65535", "SSH_TTY": "/dev/pts/0"}):
        host = make_host(tmp_path / str(len(env)), env=env)
        remote = remote_access(make_scan(host, listeners=[SSHD]))
        assert [(r.name, r.ports, r.session, r.unknown) for r in remote] == [("ssh", ("22/tcp",), True, False)]
        assert network.ufw_used(remote) == [use(client="", server="", card="")]


# ------------------------------------------------------------------ firewalld

def nm(zone, kind="802-3-ethernet", active=None, answers=True):
    said = f"connection.zone:{zone}\nconnection.uuid:{UUID}\nconnection.id:Mine\n"
    return {("nmcli", "-t", "-f", "UUID,TYPE", "connection", "show"): f"{UUID}:{kind}\n",
            **({("nmcli", "-t", "-f", "connection.zone,connection.uuid,connection.id", "connection", "show", UUID): said} if answers else {}),
            **({("nmcli", "-t", "-f", "UUID,TYPE,DEVICE", "connection", "show", "--active"): active} if active is not None else {})}


CARD = {("ip", "-4", "route", "get", "10.0.0.2"): "10.0.0.2 dev eth0 src 10.0.0.1\n", ("ip", "route", "get", "10.0.0.2"): "10.0.0.2 dev eth0 src 10.0.0.1\n",
        ("ip", "-o", "addr", "show"): "2: eth0    inet 10.0.0.1/24 scope global eth0\n"}
OTHER = "22222222-2222-4333-8444-555555555555"
DIRECT = '<direct><rule priority="0" table="filter" ipv="ipv4" chain="INPUT">-s 10.0.0.0/8 -j {}</rule></direct>'
OFFLINE = "sudo firewall-offline-cmd "
START = network.firewalld_start()
RICH = "'--add-rich-rule=rule priority=\"-32768\" family=\"ipv4\" source address=\"{}\" port port=\"22\" protocol=\"tcp\" accept'"
OUTWARDS = '<policy target="{}"><ingress-zone name="HOST"/><egress-zone name="ANY"/>{}</policy>'


@pytest.fixture
def firewalld(cat, tmp_path, monkeypatch):
    """What the guide says of turning firewalld on: (why not, the commands)."""
    def ask(files=None, commands=None, env=SSH, listeners=(SSHD,), procs=(), closed=False):
        n = len(list(tmp_path.iterdir()))
        host = rooted(make_host(tmp_path / str(n), files={**FILES, **(files or {}), **{f"/proc/{50 + i}/comm": p + "\n" for i, p in enumerate(procs)}}, env=env, commands=commands or {}),
                      FakeSystem({"firewalld.service": ["disabled", "inactive"]}), monkeypatch)
        folder = host.sys_path("/etc/firewalld")
        os.chmod(folder, 0 if closed else 0o755)
        try:
            g = build(cat, host, "net.firewall_off", listeners=list(listeners))
        finally:
            os.chmod(folder, 0o755)
        return " ".join(offered(g)["Start and enable firewalld"].blockers), g.steps[0].commands
    return ask


@pytest.mark.parametrize("files, commands, why, last", [
    ({}, nm("drop", "bridge"), "the zone drop is for some of NetworkManager's connections, and doesn't let that in", OFFLINE + "--zone=drop " + RICH.format("10.0.0.2") + " && " + START),
    ({}, nm("drop", "wireguard"), "the zone drop is for", OFFLINE + "--zone=drop " + RICH.format("10.0.0.2") + " && " + START), ({}, nm("home", "bridge"), "", ""), ({}, nm("", "wireguard"), "", ""),
    ({}, nm("", answers=False), "the zone of one of NetworkManager's connections couldn't be read", START),
    ({"/etc/firewalld/direct.xml": DIRECT.format("DROP")}, {}, "its direct rules (/etc/firewalld/direct.xml) turn some connections away", START),
    ({"/etc/firewalld/direct.xml": DIRECT.format("ACCEPT") + "<!-- DROP -->"}, {}, "", ""),
    ({f"{MINE}public.xml": ZONE.format('<forward-port port="20-25" protocol="tcp" to-addr="10.0.0.9"/>')}, {}, "the zone public sends 22/tcp on to another place",
     OFFLINE + "--zone=public --remove-forward-port=port=20-25:proto=tcp:toaddr=10.0.0.9 && " + START),
    ({"/etc/firewalld/direct.xml": DIRECT.format("REDIRECT --to-ports 2222")}, {}, "turn some connections away, or send them on to another place", START),
    ({f"{MINE}public.xml": ZONE.format('<forward-port port="80" protocol="tcp" to-port="8080"/>')}, {}, "", ""),
    ({f"{MINE}public.xml": ZONE.format(AWAY)}, {}, "the zone public has rules", OFFLINE + "--zone=public " + RICH.format("10.0.0.2") + " && " + START),
    ({"/etc/firewalld/policies/in.xml": f'<policy target="CONTINUE"><ingress-zone name="ANY"/><egress-zone name="HOST"/>{AWAY}</policy>'}, {}, "its policy in turns some connections away",
     OFFLINE + "--policy=in " + RICH.format("10.0.0.2") + " && " + START), ({"/etc/firewalld/policies/out.xml": OUTWARDS.format("REJECT", "")}, {}, "", "")])
def test_firewalld_isnt_started_over_what_would_cut_the_connection(firewalld, files, commands, why, last):
    """Zones of Wi-Fi and Ethernet alone were looked at, and none that couldn't be read; the commands to "let it in first" let nothing in."""
    said, cmds = firewalld(files, commands)
    assert why in said and bool(said) is bool(why) and (cmds[-1] if cmds else "") == last


@pytest.mark.parametrize("away", ["REJECT", "DROP", "rules", ""])
def test_a_relay_is_stopped_by_a_policy_for_what_goes_out(firewalld, away):
    files = {"/etc/firewalld/policies/out.xml": OUTWARDS.format(away if away.isupper() else "CONTINUE", AWAY if away == "rules" else "")}
    said, cmds = firewalld(files, env={}, listeners=[], procs=["anydesk"])
    assert bool(said) is bool(away)
    if away:
        assert "through AnyDesk" not in said and "used remotely (AnyDesk)" in said and "its policy out turns away some of what this computer connects to" in said and "Look first" in said
        assert cmds[-1] == START and any(c.startswith(OFFLINE + "--policy=out --list-all") for c in cmds) and "rich" not in " ".join(cmds)
    assert firewalld(files, env={}, listeners=[], procs=[]) == ("", [])


def test_only_the_connection_in_use_counts_where_it_is_known(firewalld):
    """A café's Wi-Fi in the zone drop kept firewalld off, and was told to let SSH in there."""
    wifi = nm("drop", "802-11-wireless")
    assert "the zone drop is for some of" in firewalld({}, wifi)[0]
    assert "the zone drop is for some of" in firewalld({}, {**wifi, **CARD})[0]                                   # (which is in use isn't known)
    assert firewalld({}, {**nm("drop", "802-11-wireless", active=f"{UUID}:802-11-wireless:wlan0\n{OTHER}:802-3-ethernet:eth1\n"), **CARD})[0]     # (nor of the card)
    listed = nm("drop", "802-11-wireless", active=f"{OTHER}:802-3-ethernet:eth0\n")
    both = {**listed, **CARD, ("nmcli", "-t", "-f", "UUID,TYPE", "connection", "show"): f"{UUID}:802-11-wireless\n{OTHER}:802-3-ethernet\n",
            ("nmcli", "-t", "-f", "connection.zone,connection.uuid,connection.id", "connection", "show", OTHER): f"connection.zone:\nconnection.uuid:{OTHER}\nconnection.id:Cable\n"}
    assert firewalld({}, both) == ("", [])
    assert "the zone drop is for the NetworkManager connection it comes by" in firewalld({}, {**nm("drop", active=f"{UUID}:802-3-ethernet:eth0\n"), **CARD})[0]
    assert "couldn't be read" in firewalld({}, {**nm("", active=f"{UUID}:802-3-ethernet:eth0\n", answers=False), **CARD})[0]


def test_where_its_settings_are_roots_networkmanagers_are_still_read(firewalld):
    """Fedora: the wired connection in the zone drop, 22 let in by the default one, and firewalld started."""
    if os.geteuid() == 0:
        pytest.skip("root reads them all")
    said, cmds = firewalld({}, nm("drop"), closed=True)
    assert "can only be read as administrator" in said and "the zone drop is for some of NetworkManager's connections" in said
    assert cmds[-1] == OFFLINE + "--add-port=22/tcp && " + OFFLINE + "--zone=drop " + RICH.format("10.0.0.2") + " && " + START
    assert any("--list-all-zones" in c for c in cmds) and any("--list-all-policies" in c for c in cmds)
    said, cmds = firewalld({}, closed=True)
    assert cmds[-1] == OFFLINE + "--add-port=22/tcp && " + START and said.count("administrator") == 1


def test_an_address_that_isnt_known_is_left_to_the_user(firewalld):
    said, cmds = firewalld({f"{MINE}public.xml": ZONE.format(AWAY) + ""}, env={"SSH_TTY": "/dev/pts/0"})
    assert "(put it in place of ADDRESS" in said and RICH.format("ADDRESS") in cmds[-1]
    six = {"SSH_CONNECTION": "2001:db8::2 5 2001:db8::1 22"}
    assert firewalld({f"{MINE}public.xml": ZONE.format(AWAY)}, env=six) == ("", [])                                # (IPv4's)
    said, cmds = firewalld({f"{MINE}public.xml": ZONE.format("<rule><drop/></rule>")}, env=six)
    assert "ADDRESS" not in said and 'family="ipv6" source address="2001:db8::2"' in cmds[-1]


def test_a_remote_desktop_whose_port_isnt_known(firewalld):
    said, cmds = firewalld({}, env={"XRDP_SESSION": "1"}, listeners=tcp((3389, "other")), procs=["xrdp"])
    assert "couldn't be found" in said and cmds[-1] == OFFLINE + "--add-port=PORT/tcp && " + START and cmds[-2].startswith("# PORT")
    assert Listener


# ------------------------------------------------------------------ what the next readers found: advice that was true of one rule, and pasted over the others

RDP = use("3389/tcp", "", "", "")


@pytest.mark.parametrize("rules, allow, used, named, sure", [
    (["deny from 203.0.113.0/24", "deny from 10.0.0.0/8"], ["3389/tcp"], [RDP], ["deny from 203.0.113.0/24", "deny from 10.0.0.0/8"], False),
    # (what is after the one that decides too: that one taken out, as it says to, the next one cut the connection)
    (["deny in on wlan0", "deny from 10.0.0.0/8", "deny from 10.0.0.2"], ["22/tcp"], [use(card="")], ["deny in on wlan0", "deny from 10.0.0.0/8", "deny from 10.0.0.2"], True),
    (["deny out 25", "deny out 5938"], [], [OUT], ["deny out to any port 25", "deny out to any port 5938"], False),
    (["deny from 10.0.0.2 to any port 22 proto tcp", "deny from 10.0.0.0/24"], ["22/tcp", "3389/tcp"], [HERE, RDP], ["deny from 10.0.0.2 to any port 22 proto tcp", "deny from 10.0.0.0/24"], True),
    (["deny from 203.0.113.0/24", "deny out 5938"], ["5938/tcp"], [{**RDP, "port": "5938/tcp"}, OUT], ["deny from 203.0.113.0/24", "deny out to any port 5938"], False)])
def test_every_rule_in_the_way_is_named_before_it_says_to_turn_ufw_on(ufw, rules, allow, used, named, sure):  # noqa: F811
    """"If it isn't for that one, turn ufw on yourself": it wasn't, and the next one cut the connection."""
    ufw(rules=rules)
    said = request("ufw_enable", allow=allow, used=used)["error"]
    assert "nothing was changed: " + "; ".join(named) + ". If you need" in said and said.count("turn ufw on yourself") == said.count("sudo ufw enable") == 1
    assert ("If you can do without it, or nothing is in its way any more, " in said) is sure and ("If none of those is in its way, or none is any more, " in said) is (not sure)
    assert "take the rules out: " + " && ".join(f"sudo ufw delete {r}" for r in named) + ". " in said


def test_the_one_address_among_others_is_moved_and_no_other(ufw):  # noqa: F811
    """xrdp let in for two computers, closed to the rest, the user at a third: the two were locked out by what was advised."""
    ufw(rules=["allow from 10.0.0.2 to any port 3389 proto tcp", "allow from 10.0.0.3 to any port 3389 proto tcp", "deny 3389/tcp"])
    said = request("ufw_enable", allow=["3389/tcp"], used=[RDP])["error"]
    assert "10.0.0.2" not in said and "10.0.0.3" not in said and said.count("sudo ufw delete allow from ADDRESS to any port 3389 proto tcp") == 1


def test_what_is_for_one_version_of_ip_alone_waits_for_what_is_in_the_way(ufw, root):  # noqa: F811
    """`deny from 10.0.0.0/8` and `allow 22/tcp`, made while ufw had IPv6 off: "to keep it so, turn ufw on yourself", over the first of them."""
    write(root, "/etc/default/ufw", "IPV6=yes\n")
    ufw(rules=["deny from 10.0.0.0/8", "allow 22/tcp"])
    kept(root, "deny any any 0.0.0.0/0 any 10.0.0.0/8 in", FOUR)
    kept(root, name="user6.rules")
    said = request("ufw_enable", allow=["22/tcp"], used=[HERE])["error"]
    assert "nothing was changed: deny from 10.0.0.0/8. " in said and "alone" not in said
    # with nothing in the way, and one that nothing lets in
    kept(root, FOUR)
    assert "for 22/tcp is for IPv4 alone" in request("ufw_enable", allow=["22/tcp"], used=[HERE])["error"]
    said = request("ufw_enable", allow=["22/tcp"], used=[V6, use("51820/udp")])["error"]
    assert said.startswith("none of ufw's rules lets in what this computer is used through now (22/tcp, 51820/udp), so nothing was changed. Let it in first: sudo ufw allow 22/tcp && sudo ufw allow")
    # a rule in the way, and past it none that lets it in: what is said to type lets it in as well
    kept(root, "deny any any 0.0.0.0/0 any 203.0.113.0/24 in", FOUR)
    ufw(rules=["deny from 203.0.113.0/24"])
    said = request("ufw_enable", allow=["22/tcp"], used=[use("51820/udp", "", "", "")])["error"]
    assert "None of ufw's rules lets in what this computer is used through now (51820/udp) either. " in said
    assert said.endswith("turn ufw on yourself: sudo ufw allow 22/tcp && sudo ufw allow 51820/udp && sudo ufw enable")


def test_a_kernel_without_ipv6_needs_no_rule_for_it(ufw, root):  # noqa: F811
    """ipv6.disable=1: ufw makes IPv4's rule alone, whatever IPV6= says, and "make it again first" changed nothing."""
    write(root, "/etc/default/ufw", "IPV6=yes\n")
    for there in (True, False):
        s = ufw(rules=["allow 22/tcp"])
        kept(root, FOUR)
        kept(root, name="user6.rules")
        assert request("ufw_enable", allow=["22/tcp"], used=[HERE])["ok"] is s.ufw_active is (not there)
        if there:
            (root / "proc/sys/net/ipv6").rmdir()


def test_a_port_left_open_for_some_is_said(ufw, root):  # noqa: F811
    write(root, "/etc/default/ufw", "IPV6=no\n")
    ufw(rules=["allow from 10.0.0.0/8 to any port 22 proto tcp", "deny 22/tcp"])
    said = request("ufw_enable", allow=["22/tcp", "80/tcp"], used=[HERE])
    assert said["ok"] and said["result"]["warnings"] == ["22/tcp is let in only for those your own rules name: they keep it closed for everyone else, and were left as they are"]
    ufw(rules=["allow 22/tcp"])
    assert request("ufw_enable", allow=["22/tcp"], used=[HERE])["result"]["warnings"] == []


FORWARD = '<forward-port port="22" protocol="tcp" to-port="2222"/>'
TAKEN = "--remove-forward-port=port=22:proto=tcp:toport=2222"
KEEP = "What is sent on to another place can't be let in. The last command takes that out first (--remove-forward-port)"
BY_RULE = "A rule that sends it on to another place has to be taken out first (--remove-rich-rule"
FOR_ALL = RICH.format("10.0.0.2")


@pytest.mark.parametrize("files, why, steps, says", [
    ({f"{MINE}public.xml": ZONE.format(FORWARD)}, "used remotely (SSH (22/tcp)); and the zone public sends 22/tcp on to another place: starting", ["--zone=public " + TAKEN], KEEP),
    ({f"{MINE}public.xml": ZONE.format(FORWARD + AWAY)}, "the zone public has rules that turn some connections away and sends 22/tcp on to another place", ["--zone=public " + TAKEN, "--zone=public " + FOR_ALL], KEEP),
    ({f"{MINE}public.xml": f'<zone><service name="cut"/>{FORWARD}</zone>'}, "what firewalld's default zone, public, lets in couldn't be read (its file, or that of a service", ["--add-port=22/tcp", "--zone=public " + TAKEN], KEEP),
    ({f"{MINE}public.xml": ZONE.format(f'<rule family="ipv4"><source address="10.0.0.0/8"/>{FORWARD}</rule>')}, "the zone public sends 22/tcp on to another place", [], BY_RULE),
    ({f"{MINE}public.xml": ZONE.format(f'<rule family="ipv4"><source address="203.0.113.0/24"/>{FORWARD}</rule>')}, "", [], ""), ({f"{MINE}public.xml": ZONE.format(f'<rule family="ipv6">{FORWARD}</rule>')}, "", [], ""),
    ({f"{MINE}public.xml": ZONE.format('<forward-port port="22" protocol="tcp" to-addr="fd00::9"/>')}, "", [], ""), ({f"{MINE}public.xml": ZONE.format('<forward-port port="22" protocol="udp" to-port="9"/>')}, "", [], ""),
    ({f"{MINE}lan.xml": f'<zone><source address="10.0.0.0/8"/><service name="ssh"/>{FORWARD}</zone>'}, "the zone lan is for some networks, addresses or network cards, and sends 22/tcp on to another place: ",
     ["--zone=lan " + TAKEN], KEEP),
    ({f"{MINE}lan.xml": f'<zone><source address="10.0.0.0/8"/>{FORWARD}</zone>'}, "and sends 22/tcp on to another place, and doesn't let that in", ["--zone=lan " + TAKEN, "--zone=lan " + FOR_ALL], KEEP),
    ({f"{MINE}lan.xml": f'<zone><source address="203.0.113.0/24"/>{FORWARD}</zone>'}, "", [], ""),
    ({"/etc/firewalld/policies/p.xml": f'<policy target="CONTINUE"><ingress-zone name="ANY"/><egress-zone name="HOST"/>{FORWARD}</policy>'}, "its policy p sends 22/tcp on to another place", ["--policy=p " + TAKEN], KEEP),
    ({"/etc/firewalld/policies/p.xml": f'<policy target="DROP"><ingress-zone name="public"/><egress-zone name="dmz"/>{FORWARD}</policy>'}, "its policy p sends 22/tcp on to another place", ["--policy=p " + TAKEN], KEEP),
    ({"/etc/firewalld/policies/p.xml": f'<policy target="DROP"><ingress-zone name="ANY"/><egress-zone name="HOST"/>{FORWARD}</policy>'}, "its policy p turns some connections away and sends 22/tcp on to another place",
     ["--policy=p " + TAKEN, "--policy=p " + FOR_ALL], KEEP),
    ({"/etc/firewalld/policies/p.xml": f'<policy target="CONTINUE"><ingress-zone name="home"/><egress-zone name="HOST"/>{FORWARD}</policy>'}, "", [], "")])
def test_a_port_that_firewalld_sends_on(firewalld, files, why, steps, says):
    """No rule lets in what is sent on: "let it in first" was followed, and the connection cut (tried with firewalld 2.5.2)."""
    said, cmds = firewalld(files)
    assert bool(said) is bool(why) and (cmds[-1] if cmds else "") == (" && ".join([*(OFFLINE + s for s in steps), START]) if why else "")
    if why:
        assert why in said and says in said and (KEEP in said) is (says == KEEP) and (BY_RULE in said) is (says == BY_RULE)


def test_where_the_address_isnt_known_a_port_that_is_sent_on_may_be_its(firewalld):
    unknown = {"SSH_TTY": "/dev/pts/0"}
    for away in ('<rule family="ipv6"><drop/></rule>', '<rule family="ipv6"><source address="fd00::/8"/><drop/></rule>'):       # (nor over which version of IP it is)
        assert "has rules that turn some connections away" in firewalld({f"{MINE}public.xml": ZONE.format(away)}, env=unknown)[0]
        assert firewalld({f"{MINE}public.xml": ZONE.format(away)}) == ("", [])
    assert firewalld({f"{MINE}public.xml": ZONE.format('<forward-port port="22" protocol="tcp" to-addr="fd00::9"/>')}, env=unknown)[1][-1] == \
        OFFLINE + "--zone=public --remove-forward-port=port=22:proto=tcp:toaddr=fd00::9 && " + START
    six = {"SSH_CONNECTION": "2001:db8::2 5 2001:db8::1 22"}
    assert firewalld({f"{MINE}public.xml": ZONE.format(FORWARD)}, env=six) == ("", [])          # (firewalld makes it for IPv4 alone)
    assert "sends 22/tcp on" in firewalld({f"{MINE}public.xml": ZONE.format('<forward-port port="22" protocol="tcp" to-addr="fd00::9"/>')}, env=six)[0]


# ------------------------------------------------------------------ before.rules, as iptables-restore reads it

NAT = ["COMMIT", "*nat", ":PREROUTING ACCEPT [0:0]"]


@pytest.mark.parametrize("line, used, stops", [
    ("-A PREROUTING -p tcp --dport 22 -j REDIRECT --to-ports 2222", HERE, True), ("-A PREROUTING -i eth0 -p tcp --dport 22 -j DNAT --to-destination 10.0.0.9:22", HERE, True),
    ("-A PREROUTING -p tcp --dport 80 -j REDIRECT --to-port 8080", HERE, False), ("-A PREROUTING -p tcp -m multiport --dports 80,22 -j REDIRECT --to-ports 2222", HERE, True),
    ("-A PREROUTING -p tcp --dport 20:25 -j REDIRECT --to-ports 2222", HERE, True), ("-A PREROUTING -p udp --dport 22 -j REDIRECT --to-ports 2222", HERE, False),
    ("-A PREROUTING -s 10.0.0.0/8 -j DNAT --to-destination 10.0.0.9", HERE, True), ("-A POSTROUTING -s 10.0.0.0/8 -o eth0 -j MASQUERADE", HERE, False), ("-A POSTROUTING -o eth0 -j MASQUERADE", OUT, False),
    ("-A OUTPUT -p tcp --dport 443 -j REDIRECT --to-ports 9", OUT, True), ("-A OUTPUT -p tcp --dport 22 -j REDIRECT --to-ports 9", HERE, False), ("-A PREROUTING -p tcp --dport 22 -j REDIRECT --to-ports 9", OUT, False)])
def test_a_port_that_ufws_own_files_send_on(tmp_path, monkeypatch, ufw, root, line, used, stops):  # noqa: F811
    """`-j REDIRECT` or DNAT in before.rules, as its manual has it for forwarding: another place answers once ufw is on, whatever lets the port in."""
    import test_review_b15_ufw
    text = STOCK.replace("COMMIT\n", "") + "\n".join([*NAT, line]) + "\nCOMMIT\n"
    write(root, "/etc/ufw/before.rules", text)
    write(root, "/etc/ufw/before6.rules", STOCK6)
    s = ufw(rules=["allow 22/tcp"])
    r = request("ufw_enable", allow=["22/tcp"], used=[used])
    assert r["ok"] is s.ufw_active is (not stops)
    assert not stops or f"and it may send on to another place what this computer is used through now, so nothing was changed: {line} (in /etc/ufw/before.rules). If it doesn't, turn" in r["error"]
    monkeypatch.setattr(test_review_b15_ufw, "ufw_by_hand", lambda ports, unit=None: network.ufw_by_hand(ports, unit, [used]))
    (tmp_path / "before.rules").write_text(text)
    (tmp_path / "before6.rules").write_text(STOCK6)
    _, on, said = by_hand(tmp_path, [], FEW)
    assert on is (not stops) and (line in said and "send some of it on to another place" in said) is stops


def test_one_that_is_sent_on_and_one_that_is_turned_away(ufw, root):  # noqa: F811
    write(root, "/etc/ufw/before.rules", STOCK.replace("COMMIT\n", "-A ufw-before-input -p tcp -j DROP\n") + "\n".join([*NAT, "-A PREROUTING -p tcp --dport 22 -j REDIRECT --to-ports 9"]) + "\nCOMMIT\n")
    write(root, "/etc/ufw/before6.rules", STOCK6)
    ufw(rules=["allow 22/tcp"])
    assert "ufw asks rules you wrote yourself before all others, and they may turn away, or send on to another place, what this" in request("ufw_enable", allow=["22/tcp"], used=[HERE])["error"]


def test_without_ufws_rules_for_ipv6_there_are_none(ufw, root):  # noqa: F811
    write(root, "/etc/default/ufw", "IPV6=yes\n")
    s = ufw(rules=["allow 22/tcp"])
    path = root / "etc/ufw/user6.rules"
    path.unlink(missing_ok=True)
    assert request("ufw_enable", allow=["22/tcp"], used=[HERE])["ok"] and s.ufw_active


def test_ufws_files_kept_elsewhere_are_read(ufw, root, tmp_path):  # noqa: F811
    """/etc/ufw/before.rules a link into a folder of settings: "ufw's rules couldn't be read (... goes through a symlink)"."""
    for name in ("before.rules", "before6.rules"):
        (tmp_path / name).write_text(STOCK6 if "6" in name else STOCK + "-A ufw-before-input -p tcp -j DROP\n")
        path = root / f"etc/ufw/{name}"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.symlink_to(tmp_path / name)
    s = ufw(rules=["allow 22/tcp"])
    assert "-A ufw-before-input -p tcp -j DROP (in" in request("ufw_enable", allow=["22/tcp"], used=[HERE])["error"] and not s.ufw_active
    (tmp_path / "before.rules").unlink()
    os.mkfifo(tmp_path / "before.rules")
    assert "/etc/ufw/before.rules is not a regular file" in request("ufw_enable", allow=["22/tcp"], used=[HERE])["error"]
    (tmp_path / "before.rules").unlink()
    (tmp_path / "before.rules").symlink_to("before.rules")
    assert "ufw's rules couldn't be read (" in request("ufw_enable", allow=["22/tcp"], used=[HERE])["error"]


# ------------------------------------------------------------------ before.rules, as iptables-restore reads it

@pytest.mark.parametrize("lines, used, named", [
    ([":mine - [0:0]", "-A ufw-before-input -j mine", "-A mine -s 10.0.0.0/8 -j DROP"], HERE, [2]), ([":mine - [0:0]", "-A mine -s 10.0.0.0/8 -j DROP"], HERE, []),     # (nothing leads there)
    (["-A ufw-before-input -s 10.0.0.0/8 --jump DROP"], HERE, [0]), (["--append ufw-before-input --source 10.0.0.2 --goto REJECT"], HERE, [0]),
    (["-A ufw-before-input -p icmp --icmp-type echo-request -j DROP"], HERE, []), (["-A ufw-before-input ! -p icmp -j DROP"], HERE, [0]), (["-A ufw-before-input -p udp --dport 1900 -j DROP"], HERE, []),
    (["-A ufw-before-input -p udp -j DROP"], use("51820/udp"), [0]), (["-A ufw-before-input -p tcp --dport 20:25 -j DROP"], HERE, [0]), (["-A ufw-before-input -p tcp --dport 23:25 -j DROP"], HERE, []),
    (["-A ufw-before-input -p tcp -m multiport --dports 80,22 -j DROP"], HERE, [0]), (["-A ufw-before-input -p tcp -m multiport ! --dports 80,22 -j DROP"], HERE, []),
    (["-A ufw-before-input -p tcp --dport ssh -j DROP"], HERE, [0]), (["-A ufw-before-input -i wlan0 -j DROP"], HERE, []), (["-A ufw-before-input -i eth+ -j DROP"], HERE, [0]),
    (["-A ufw-before-input -i wlan0 -j DROP"], use(card=""), [0]), (["-A ufw-before-input -s 10.0.0.9 -j DROP"], HERE, []), (["-A ufw-before-input ! -s 10.0.0.9 -j DROP"], HERE, [0]),
    (["-A ufw-before-input -s ! 10.0.0.0/8 -j DROP"], HERE, []), (["-A ufw-before-input -s 10.0.0.9,10.0.0.2 -j DROP"], HERE, [0]), (["-A ufw-before-input -s 10.0.0.9 -j DROP"], UNTOLD, [0]),
    (["-A ufw-before-input -d 10.0.0.7 -j DROP"], HERE, []), (["-A ufw-before-input -s nas.lan -j DROP"], HERE, [0]), (["-A ufw-before-input -s 10.0.0.2 -j ACCEPT", "-A ufw-before-input -j DROP"], HERE, []),
    (["-A ufw-before-input -s 10.0.0.2 -m limit --limit 3/min -j ACCEPT", "-A ufw-before-input -j DROP"], HERE, [1]), (["-A ufw-before-input -j DROP", "-I ufw-before-input -s 10.0.0.2 -j ACCEPT"], HERE, []),
    (["-A ufw-before-input -s 10.0.0.2 -j DROP", "-I ufw-before-input 5 -s 10.0.0.2 -j ACCEPT"], HERE, [0]), (["-A ufw-before-input -m conntrack --ctstate NEW -j DROP"], HERE, [0]),
    (["-A ufw-before-input -j a", "-A a -s 10.0.0.2 -j RETURN", "-A a -j DROP"], HERE, []), (["-A ufw-before-input -j a", "-A a -s 10.0.0.9 -j RETURN", "-A a -j DROP"], HERE, [2]),
    (["-A ufw-before-input -j a", "-A a -j b", "-A b -j a", "-A b -j DROP"], HERE, [3]), (["-A ufw-before-input -m addrtype --dst-type LOCAL -j DROP"], HERE, [0]),
    (["-A ufw-before-input -m comment --comment \"not -p udp\" -j DROP"], HERE, [0]), (["-A ufw-before-input -m comment --comment \"it's -j DROP\" -j LOG --log-prefix \"-j DROP\""], HERE, []),
    (["-A ufw-before-input -m mac --mac-source 00:11:22:33:44:55 -j DROP"], HERE, [0]), (["[12:340] -A ufw-before-input -s 10.0.0.2 -j DROP"], HERE, [0]), (["-A ufw-before-input -i lo -j DROP"], UNTOLD, []),
    (["COMMIT", "*raw", "-A PREROUTING -s 10.0.0.2 -j DROP", "COMMIT", "*filter"], HERE, [2]), (["-A PREROUTING -s 10.0.0.2 -j DROP"], HERE, []), (["-A ufw-before-output -p icmp -j DROP"], OUT, []),
    (["-A ufw-before-output -p udp --dport 443 -j DROP"], OUT, [0]), (["-A ufw-before-output -o lo -j DROP"], OUT, []), (["-A ufw-before-output -d 0.0.0.0/0 -j DROP"], OUT, [0]),
    (["-A ufw-before-input -s 10.0.0.2 -j DROP 'one that isn't closed"], HERE, [0]), (["-A ufw-before-input -p"], HERE, [])])
def test_only_what_can_be_the_connections_is_in_its_way(ufw, root, lines, used, named):  # noqa: F811
    """A chain of the user's own wasn't followed, and a line that turns pings off kept ufw from being turned on."""
    write(root, "/etc/ufw/before.rules", STOCK.replace("COMMIT\n", "") + "\n".join(lines) + "\nCOMMIT\n")
    write(root, "/etc/ufw/before6.rules", STOCK6)
    s = ufw(rules=["allow 22/tcp", "allow 51820/udp"])
    r = request("ufw_enable", allow=["22/tcp"], used=[used])
    assert r["ok"] is s.ufw_active is (not named)
    if named:
        assert "nothing was changed: " + "; ".join(f"{lines[n]} (in /etc/ufw/before.rules)" for n in named) + ". If it doesn't, turn ufw on yourself: sudo ufw enable" in r["error"]


def test_the_files_of_the_other_version_and_ufws_own_lines(ufw, root):  # noqa: F811
    real = STOCK.replace("COMMIT", "-A ufw-before-input -j ufw-not-local\nCOMMIT").replace("-A ufw-not-local -m limit", "-A ufw-not-local -m addrtype --dst-type LOCAL -j RETURN\n-A ufw-not-local -m limit")
    for path, used, others in (("before6.rules", V6, HERE), ("before.rules", HERE, V6)):
        write(root, "/etc/ufw/before.rules", real)
        write(root, "/etc/ufw/before6.rules", STOCK6)
        its = "ufw6" if "6" in path else "ufw"
        write(root, f"/etc/ufw/{path}", (STOCK6 if "6" in path else real) + f"-A {its}-before-input -p tcp -j DROP\n-A {its}-before-input -p tcp -j REJECT\n")
        write(root, "/etc/default/ufw", "IPV6=yes\n")
        for u, stops in ((used, True), (others, False), (UNTOLD, True)):
            s = ufw(rules=["allow 22/tcp"])
            r = request("ufw_enable", allow=["22/tcp"], used=[u])
            assert r["ok"] is s.ufw_active is (not stops) and (not stops or r["error"].count("before-input") == 1)
    # with ufw's own rules in the way as well, both are said, and turning it on once
    ufw(rules=["deny from 10.0.0.0/8"])
    said = request("ufw_enable", allow=["22/tcp"], used=[HERE])["error"]
    assert "And ufw asks a rule you wrote yourself before all others, and it may turn away what this computer is used through now: -A ufw-before-input -p tcp -j DROP (in" in said
    assert said.count("turn ufw on yourself") == 1 and "If you can do without it" in said


@pytest.mark.parametrize("line, used, stops", [
    ("-A mine -s 10.0.0.0/8 --jump DROP", HERE, True), ("-A ufw-before-input -p icmp --icmp-type echo-request -j DROP", HERE, False), ("-A ufw-before-input ! -p icmp -j DROP", HERE, True),
    ("-A ufw-before-input -p udp --dport 1900 -j DROP", HERE, False), ("-A ufw-before-input -p udp --dport 1900 -j DROP", use("51820/udp"), True), ("-A ufw-before-input -p udp -j DROP", OUT, False),
    ("-A ufw-before-output -p udp -j DROP", OUT, True)])
def test_nor_is_it_by_hand(tmp_path, monkeypatch, line, used, stops):
    import test_review_b15_ufw
    monkeypatch.setattr(test_review_b15_ufw, "ufw_by_hand", lambda ports, unit=None: network.ufw_by_hand(ports, unit, [used]))
    for n, (four, six) in enumerate(((STOCK + line + "\n", STOCK6), (STOCK, STOCK6 + line + "\n"))):
        (tmp_path / str(n)).mkdir()
        (tmp_path / str(n) / "before.rules").write_text(four)
        (tmp_path / str(n) / "before6.rules").write_text(six)
        _, on, said = by_hand(tmp_path / str(n), [], FEW)
        assert on is (not (stops and (not n or used == OUT))) and (on or line in said and "If none is for that, or none is any more, let the ports in" in said)


def test_every_port_is_in_the_advice_by_hand():
    used = [use(f"{4000 + n}/udp") for n in range(7)]
    assert all(f"sudo ufw prepend allow from 10.0.0.2 to any port {4000 + n} proto udp" in network.ufw_by_hand(FEW, None, used)[1] for n in range(7))


# ------------------------------------------------------------------ firewalld: what is for others

def listed(zones, active):
    """NetworkManager's connections, {uuid: (kind, zone)}, and those in use, {uuid: card}."""
    return {("nmcli", "-t", "-f", "UUID,TYPE", "connection", "show"): "".join(f"{u}:{k}\n" for u, (k, _) in zones.items()),
            **{("nmcli", "-t", "-f", "connection.zone,connection.uuid,connection.id", "connection", "show", u): f"connection.zone:{z}\nconnection.uuid:{u}\nconnection.id:x\n" for u, (_, z) in zones.items()},
            ("nmcli", "-t", "-f", "UUID,TYPE,DEVICE", "connection", "show", "--active"): "".join(f"{u}:{zones[u][0]}:{card}\n" for u, card in active.items())}


KNOWN = {**CARD, **listed({UUID: ("802-3-ethernet", "")}, {UUID: "eth0"})}
IN = '<policy target="{}"><ingress-zone name="{}"/><egress-zone name="{}"/>{}</policy>'


@pytest.mark.parametrize("files, stops", [
    ({f"{MINE}drop.xml": '<zone target="DROP"><source address="203.0.113.0/24"/></zone>'}, False), ({f"{MINE}drop.xml": '<zone target="DROP"><source address="10.0.0.0/255.0.0.0"/></zone>'}, True),
    ({f"{MINE}drop.xml": '<zone target="DROP"><interface name="wlan0"/></zone>'}, False), ({f"{MINE}drop.xml": '<zone target="DROP"><interface name="eth+"/></zone>'}, True),
    ({f"{MINE}drop.xml": '<zone target="DROP"><source mac="00:11:22:33:44:55"/></zone>'}, True), ({f"{MINE}drop.xml": '<zone target="DROP"><source ipset="bad"/></zone>'}, True),
    ({f"{MINE}drop.xml": '<zone target="DROP"><source address="203.0.113.0/24"/><source address="10.0.0.2"/></zone>'}, True),
    ({f"{MINE}public.xml": ZONE.format(AWAY.replace("10.0.0.0/8", "203.0.113.0/24"))}, False), ({f"{MINE}public.xml": ZONE.format(AWAY.replace("10.0.0.0/8", "203.0.113.0/24").replace("address", 'invert="true" address'))}, True),
    ({f"{MINE}public.xml": ZONE.format(AWAY.replace("10.0.0.0/8", "10.0.0.0/8").replace("address", 'invert="true" address'))}, False), ({f"{MINE}public.xml": ZONE.format(AWAY.replace("ipv4", "ipv6"))}, False),
    ({f"{MINE}public.xml": ZONE.format('<rule><port port="80" protocol="tcp"/><drop/></rule>')}, False), ({f"{MINE}public.xml": ZONE.format('<rule><port port="20-25" protocol="tcp"/><drop/></rule>')}, True),
    ({f"{MINE}public.xml": ZONE.format('<rule><service name="ssh"/><drop/></rule>')}, True), ({f"{MINE}public.xml": ZONE.format('<rule><service name="cut"/><drop/></rule>')}, True), ({f"{MINE}public.xml": ZONE.format('<rule><service name="gone"/><drop/></rule>')}, True),
    ({f"{MINE}public.xml": ZONE.format('<rule><icmp-type name="echo-request"/><drop/></rule>')}, False), ({f"{MINE}public.xml": ZONE.format('<rule><source address="nonsense"/><drop/></rule>')}, True),
    ({"/etc/firewalld/policies/p.xml": IN.format("DROP", "ANY", "ANY", "")}, False), ({"/etc/firewalld/policies/p.xml": IN.format("DROP", "ANY", "HOST", "")}, True),
    ({"/etc/firewalld/policies/p.xml": IN.format("DROP", "public", "HOST", "")}, True), ({"/etc/firewalld/policies/p.xml": IN.format("DROP", "home", "HOST", "")}, False),
    ({"/etc/firewalld/policies/p.xml": IN.format("CONTINUE", "ANY", "HOST", AWAY)}, True), ({"/etc/firewalld/policies/p.xml": IN.format("CONTINUE", "ANY", "HOST", AWAY.replace("10.0", "11.0"))}, False)])
def test_firewalld_can_be_started_beside_what_is_for_others(firewalld, files, stops):
    """A list of addresses to block kept it from being started, and the command given let them in to SSH."""
    said, cmds = firewalld(files, KNOWN)
    assert bool(said) is bool(cmds) is stops
    if stops:
        assert "--add-port" not in cmds[-1] and RICH.format("10.0.0.2") in cmds[-1] and "let the address you connect from in there" in said
    # not known who it is by: each can be for them, and the command is for one address
    said, cmds = firewalld(files, env={"SSH_TTY": "/dev/pts/0"})
    if "mac=" not in str(files) and "zones/drop" in str(files):
        assert said and "--add-port" not in cmds[-1] and RICH.format("ADDRESS") in cmds[-1]


def test_a_policy_for_the_zone_the_connection_is_in(firewalld):
    files = {"/etc/firewalld/policies/p.xml": IN.format("DROP", "home", "HOST", "")}
    assert "its policy p turns" in firewalld(files, {**CARD, **listed({UUID: ("802-3-ethernet", "home")}, {UUID: "eth0"})})[0]
    assert "its policy p turns" in firewalld({**files, f"{MINE}home.xml": ZONE.format('<source address="10.0.0.0/8"/>')}, KNOWN)[0]
    assert "its policy p turns" in firewalld(files, {**CARD, **nm("", active=f"{UUID}:802-3-ethernet:eth0\n", answers=False)})[0]          # (the zone isn't known)


def test_a_vpns_zone_is_the_one_beside_its_card(firewalld):
    """nmcli lists an OpenVPN twice: the VPN with the card below it, and tun0, a connection of its own that has no zone."""
    ways = {("ip", *a, "10.8.0.2"): "10.8.0.2 dev tun0 src 10.8.0.1\n" for a in (("-4", "route", "get"), ("route", "get"))}
    ways[("ip", "-o", "addr", "show")] = "2: eth0    inet 10.0.0.1/24 scope global eth0\n9: tun0    inet 10.8.0.1/24 scope global tun0\n"
    vpn, tun = OTHER, UUID.replace("1", "3")
    zones = {UUID: ("802-3-ethernet", ""), vpn: ("vpn", "drop"), tun: ("tun", "")}
    over = {"SSH_CONNECTION": "10.8.0.2 5000 10.8.0.1 22"}
    active = {UUID: "eth0", vpn: "eth0", tun: "tun0"}
    assert "the zone drop is for the NetworkManager connection it comes by" in firewalld({}, {**ways, **listed(zones, active)}, env=over)[0]
    assert firewalld({}, {**CARD, **listed(zones, active)}) == ("", [])                    # (by the card itself)
    assert "the zone drop" not in firewalld({}, {**ways, **listed({**zones, vpn: ("vpn", "public")}, active)}, env=over)[0]


@pytest.mark.parametrize("rule, again", [("allow log 22/tcp", "sudo ufw allow log 22/tcp"), ("limit 22 comment 'mine'", "sudo ufw limit 22 comment 'mine'"),
                                         ("reject 22/tcp", "sudo ufw prepend allow from 2001:db8::2 to any port 22 proto tcp")])
def test_a_rule_for_one_version_is_made_again_as_it_is(ufw, root, rule, again):  # noqa: F811
    """`ufw allow 22/tcp` took the place of the user's own rule for the port: its logging gone, or what it kept closed open to all."""
    write(root, "/etc/default/ufw", "IPV6=yes\n")
    ufw(rules=["allow in on eth1", rule])
    its = rule.split(" 22")[0].replace(" ", "_") + (" any" if "22 " in rule else " tcp")
    kept(root, "allow any any 0.0.0.0/0 any 0.0.0.0/0 in_eth1", "deny any any 0.0.0.0/0 any 203.0.113.0/24 in", f"{its} 22 0.0.0.0/0 any 0.0.0.0/0 in")
    kept(root, "deny any any ::/0 any fd99::/64 in", name="user6.rules")
    said = request("ufw_enable", allow=["22/tcp"], used=[use(client="2001:db8::2", server="", card="")])["error"]
    assert said.endswith(f" first: {again}") and ("for IPv4 alone" in said) is ("reject" not in rule)
    said = request("ufw_enable", allow=["22/tcp"], used=[UNTOLD])["error"]
    assert "sudo ufw allow 22/tcp" not in said and said.endswith("Let it in first: sudo ufw prepend allow from ADDRESS to any port 22 proto tcp (with the address you connect from in place of ADDRESS). "
        "If none of those is in its way, or none is any more, and one lets it in, turn ufw on yourself: sudo ufw enable" if "reject" in rule else f"turn ufw on yourself: {again} && sudo ufw enable")
