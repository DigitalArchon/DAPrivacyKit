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
STOCK = "*filter\n-A ufw-before-input -m conntrack --ctstate INVALID -j ufw-logging-deny\n-A ufw-before-input -m conntrack --ctstate INVALID -j DROP\n" \
        "-A ufw-not-local -m limit --limit 3/min --limit-burst 10 -j ufw-logging-deny\n-A ufw-not-local -j DROP\nCOMMIT\n"
STOCK6 = "*filter\n-A ufw6-before-input -m rt --rt-type 0 -j DROP\n-A ufw6-before-output -m rt --rt-type 0 -j DROP\n-A ufw6-before-input -m conntrack --ctstate INVALID -j DROP\nCOMMIT\n"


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
    assert r["ok"] is s.ufw_active is not alone and s.rules == ["ufw allow 22/tcp"]
    if alone:
        assert f"for 22/tcp is for {alone} alone, so a connection over {'IPv4' if alone == 'IPv6' else 'IPv6'} would be cut" in r["error"]
        assert r["error"].endswith("make it again first: sudo ufw allow 22/tcp")


@pytest.mark.parametrize("four, six, said", [([], [SIX], "IPv6 alone: nothing would get in there over IPv4"), ([FOUR], [], "IPv4 alone: nothing would get in there over IPv6"), ([FOUR], [SIX], "")])
def test_nor_by_hand(tmp_path, four, six, said):
    (tmp_path / "user.rules").write_text("".join(f"### tuple ### {t}\n" for t in four))
    (tmp_path / "user6.rules").write_text("".join(f"### tuple ### {t}\n" for t in six))
    rules, on, out = by_hand(tmp_path, ["ufw allow 22/tcp"], FEW, ipv6="yes")
    assert on is not said and said in out and (rules == ["ufw allow 22/tcp"]) is bool(said)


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
    assert "let it in before that rule: sudo ufw delete allow from 10.0.0.2 to any port 22 proto tcp && sudo ufw prepend allow from 10.0.0.2 to any port 22 proto tcp, " \
           "then choose this again; or take the rule out: sudo ufw delete deny from 10.0.0.0/8. " in r["error"]
    # the address isn't known: each there is
    write(root, "/etc/default/ufw", "IPV6=yes\n")
    ufw(rules=["deny from 10.0.0.0/8", "limit from 10.0.0.2 to any port 22 proto tcp", "allow from 10.0.0.3 to any port 23 proto tcp", "allow from fd00::2 to any port 22 proto tcp",
               "allow from 10.0.0.0/8 to any port 22 proto tcp"])
    r = request("ufw_enable", allow=["22/tcp"], used=[UNTOLD])
    assert "that rule: sudo ufw delete limit from 10.0.0.2 to any port 22 proto tcp && sudo ufw delete allow from fd00::2 to any port 22 proto tcp && sudo ufw prepend allow from ADDRESS " \
           "to any port 22 proto tcp (with the address you connect from in place of ADDRESS), then sudo ufw allow 22/tcp && sudo ufw enable; or " in r["error"]
    # the user's own may be one that is turned away by name
    ufw(rules=["deny in on eth0", "deny from 10.0.0.9 to any port 22 proto tcp"])
    assert "in place of ADDRESS; if ufw then says it skips the rule, take yours for that address out first: sudo ufw delete deny from 10.0.0.9 to any port 22 proto tcp), then" \
           in request("ufw_enable", allow=["22/tcp"], used=[UNTOLD])["error"]


def test_every_port_the_connection_needs_is_in_the_advice(ufw):  # noqa: F811
    """xrdp through this computer's own WireGuard: 3389 let in by what was advised, 51820 forgotten, and the tunnel cut."""
    ufw(rules=["deny from 203.0.113.0/24"])
    wants = ["3389/tcp", "51820/udp"]
    r = request("ufw_enable", allow=wants, used=[use(p, "", "", "") for p in wants])
    assert "let it in before that rule: sudo ufw prepend allow from ADDRESS to any port 3389 proto tcp && sudo ufw prepend allow from ADDRESS to any port 51820 proto udp (with" in r["error"]
    assert r["error"].count("sudo ufw allow 3389/tcp && sudo ufw allow 51820/udp && sudo ufw enable") == 2


def test_more_than_one_rule_in_the_way(ufw):  # noqa: F811
    s = ufw(rules=["deny from 10.0.0.2", "reject in on wg0", "deny out 443/tcp"])
    r = request("ufw_enable", allow=["22/tcp", "80/tcp"], used=[HERE, use("80/tcp", "10.9.0.2", "10.9.0.1", "wg0"), OUT])
    assert "ufw has rules of yours that may block what this computer is used through now, so nothing was changed: deny from 10.0.0.2; reject in on wg0; deny out to any port 443 proto tcp. " in r["error"]
    assert "let it in before those rules: sudo ufw prepend allow from 10.0.0.2 to any port 22 proto tcp && sudo ufw prepend allow from 10.9.0.2 to any port 80 proto tcp, then choose" in r["error"]
    assert "take the rules out: sudo ufw delete deny from 10.0.0.2 && sudo ufw delete reject in on wg0 && sudo ufw delete deny out to any port 443 proto tcp. If they aren't" in r["error"]
    assert not s.ufw_active
    s = ufw(rules=[f"deny in on eth{n}" for n in range(5)])
    r = request("ufw_enable", allow=["22/tcp"], used=[use(card=f"eth{n}") for n in range(5)])
    assert "deny in on eth2; and 2 more" in r["error"] and "eth3" not in r["error"]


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
    ("-A ufw-before-input -s 10.0.0.0/8 -j DROP", HERE, True), ("  -I ufw-before-input -p tcp --dport 22 -j REJECT --reject-with tcp-reset", HERE, True), ("-A INPUT -s 10.0.0.0/8 -j DROP", HERE, True),
    ("# -A ufw-before-input -s 10.0.0.0/8 -j DROP", HERE, False), ("-A ufw-before-forward -s 10.0.0.0/8 -j DROP", HERE, False), ("-A ufw-before-output -p tcp --dport 443 -j DROP", HERE, False),
    ("-A ufw-before-output -p tcp --dport 443 -j DROP", OUT, True), ("-A ufw-before-input -s 10.0.0.0/8 -j DROP", OUT, False), ("-A ufw-before-input -s 10.0.0.0/8 -j ACCEPT", HERE, False)])
def test_a_rule_written_into_ufws_own_files_is_asked_first(tmp_path, monkeypatch, ufw, root, line, used, stops):  # noqa: F811
    import test_review_b15_ufw
    write(root, "/etc/ufw/before.rules", STOCK + line + "\n")
    write(root, "/etc/ufw/before6.rules", STOCK6)
    s = ufw(rules=["allow 22/tcp"])
    r = request("ufw_enable", allow=["22/tcp"], used=[used])
    assert r["ok"] is s.ufw_active is not stops and (not stops or f"nothing was changed: {line.strip()} (in /etc/ufw/before.rules). If it doesn't, turn ufw on yourself: sudo ufw enable" in r["error"])
    assert request("ufw_enable", allow=["22/tcp"], used=[])["ok"]                           # (nobody to cut off)
    monkeypatch.setattr(test_review_b15_ufw, "ufw_by_hand", lambda ports, unit=None: network.ufw_by_hand(ports, unit, [used]))
    for name, text in (("before.rules", STOCK + line + "\n"), ("before6.rules", STOCK6)):
        (tmp_path / name).write_text(text)
    rules, on, said = by_hand(tmp_path, [], FEW)
    assert on is not stops and (line.strip() in said and "turn some away before any other is asked" in said) is stops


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
            **({("nmcli", "-t", "-f", "UUID,DEVICE", "connection", "show", "--active"): active} if active is not None else {})}


CARD = {("ip", "-4", "route", "get", "10.0.0.2"): "10.0.0.2 dev eth0 src 10.0.0.1\n", ("ip", "route", "get", "10.0.0.2"): "10.0.0.2 dev eth0 src 10.0.0.1\n",
        ("ip", "-o", "addr", "show"): "2: eth0    inet 10.0.0.1/24 scope global eth0\n"}
OTHER = "22222222-2222-4333-8444-555555555555"
DIRECT = '<direct><rule priority="0" table="filter" ipv="ipv4" chain="INPUT">-s 10.0.0.0/8 -j {}</rule></direct>'
OFFLINE = "sudo firewall-offline-cmd "
START = "sudo systemctl enable --now firewalld"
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
    ({}, nm("drop", "bridge"), "the zone drop is for some of NetworkManager's connections, and doesn't let that in", OFFLINE + "--zone=drop --add-port=22/tcp && " + START),
    ({}, nm("drop", "wireguard"), "the zone drop is for", OFFLINE + "--zone=drop --add-port=22/tcp && " + START), ({}, nm("home", "bridge"), "", ""), ({}, nm("", "wireguard"), "", ""),
    ({}, nm("", answers=False), "the zone of one of NetworkManager's connections couldn't be read", START),
    ({"/etc/firewalld/direct.xml": DIRECT.format("DROP")}, {}, "its direct rules (/etc/firewalld/direct.xml) turn some connections away", START),
    ({"/etc/firewalld/direct.xml": DIRECT.format("ACCEPT") + "<!-- DROP -->"}, {}, "", ""),
    ({f"{MINE}public.xml": ZONE.format('<forward-port port="20-25" protocol="tcp" to-addr="10.0.0.9"/>')}, {}, "the zone public has rules that turn some connections away",
     OFFLINE + "--zone=public " + RICH.format("10.0.0.2") + " && " + START),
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
    assert firewalld({}, {**nm("drop", "802-11-wireless", active=f"{UUID}:wlan0\n{OTHER}:eth1\n"), **CARD})[0]     # (nor of the card)
    listed = nm("drop", "802-11-wireless", active=f"{OTHER}:eth0\n")
    both = {**listed, **CARD, ("nmcli", "-t", "-f", "UUID,TYPE", "connection", "show"): f"{UUID}:802-11-wireless\n{OTHER}:802-3-ethernet\n",
            ("nmcli", "-t", "-f", "connection.zone,connection.uuid,connection.id", "connection", "show", OTHER): f"connection.zone:\nconnection.uuid:{OTHER}\nconnection.id:Cable\n"}
    assert firewalld({}, both) == ("", [])
    assert "the zone drop is for the NetworkManager connection it comes by" in firewalld({}, {**nm("drop", active=f"{UUID}:eth0\n"), **CARD})[0]
    assert "couldn't be read" in firewalld({}, {**nm("", active=f"{UUID}:eth0\n", answers=False), **CARD})[0]


def test_where_its_settings_are_roots_networkmanagers_are_still_read(firewalld):
    """Fedora: the wired connection in the zone drop, 22 let in by the default one, and firewalld started."""
    if os.geteuid() == 0:
        pytest.skip("root reads them all")
    said, cmds = firewalld({}, nm("drop"), closed=True)
    assert "can only be read as administrator" in said and "the zone drop is for some of NetworkManager's connections" in said
    assert cmds[-1] == OFFLINE + "--add-port=22/tcp && " + OFFLINE + "--zone=drop --add-port=22/tcp && " + START
    assert any("--list-all-zones" in c for c in cmds) and any("--list-all-policies" in c for c in cmds)
    said, cmds = firewalld({}, closed=True)
    assert cmds[-1] == OFFLINE + "--add-port=22/tcp && " + START and said.count("administrator") == 1


def test_an_address_that_isnt_known_is_left_to_the_user(firewalld):
    said, cmds = firewalld({f"{MINE}public.xml": ZONE.format(AWAY) + ""}, env={"SSH_TTY": "/dev/pts/0"})
    assert "(put it in place of ADDRESS" in said and RICH.format("ADDRESS") in cmds[-1]
    said, cmds = firewalld({f"{MINE}public.xml": ZONE.format(AWAY)}, env={"SSH_CONNECTION": "2001:db8::2 5 2001:db8::1 22"})
    assert "ADDRESS" not in said and 'family="ipv6" source address="2001:db8::2"' in cmds[-1]


def test_a_remote_desktop_whose_port_isnt_known(firewalld):
    said, cmds = firewalld({}, env={"XRDP_SESSION": "1"}, listeners=tcp((3389, "other")), procs=["xrdp"])
    assert "couldn't be found" in said and cmds[-1] == OFFLINE + "--add-port=PORT/tcp && " + START and cmds[-2].startswith("# PORT")
    assert Listener
