"""What the fourth readers found in the firewalls (2026-12-29): what answers in a connection and what goes out weren't looked at to the end, rules behind the one that
decides weren't named, and what a user's own rule lets in for some was opened to all."""

from __future__ import annotations

import pytest

from conftest import make_host, make_scan
from daprivacyscanner.checks.guides import network, remote_access
from daprivacyscanner.network import Listener
from test_review_b14_helper import request, write
from test_review_b15_helper import root, ufw  # noqa: F401 - fixtures
from test_review_b15_lockout import (  # noqa: F401
    CARD,
    DIRECT,
    KNOWN,
    OFFLINE,
    OTHER,
    RICH,
    START,
    STOCK,
    STOCK6,
    firewalld,
    listed,
)
from test_review_b15_narrow import AFTER, FROM_LAN, NONE
from test_review_b15_rules import HERE, MINE, OUT, SSHD, UNTOLD, UUID, V6, ZONE, tcp, use
from test_review_b15_ufw import FEW, by_hand

GOES_OUT = "*filter\n:ufw-after-output - [0:0]\nCOMMIT\n"
FIRST = "-A ufw-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n"
RDP = use("3389/tcp")


def both(tmp_path, monkeypatch, ufw, root, used, before=STOCK, after=AFTER):  # noqa: F811
    """What the helper says, and the commands to do it by hand, of the same files: (what it said, "" where ufw is on; the same)."""
    import test_review_b15_ufw
    for folder in (root / "etc/ufw", tmp_path):
        folder.mkdir(parents=True, exist_ok=True)
        for name, text in (("before.rules", before), ("before6.rules", STOCK6), ("after.rules", after)):
            (folder / name).write_text(text)
    s = ufw(rules=["allow 22/tcp"])
    r = request("ufw_enable", allow=["22/tcp"], used=used)
    assert r["ok"] is s.ufw_active
    monkeypatch.setattr(test_review_b15_ufw, "ufw_by_hand", lambda ports, unit=None: network.ufw_by_hand(ports, unit, used))
    _, on, said = by_hand(tmp_path, [], FEW)
    return r.get("error", ""), "" if on else said


# ------------------------------------------------------------------ before.rules: what goes out, and what answers

@pytest.mark.parametrize("before, after, used, line", [
    # what this computer connects out by (a relay): ufw-after-output and the lines of OUTPUT come after ufw's own, which let nothing in there
    (STOCK, GOES_OUT.replace("COMMIT", "-A ufw-after-output -p tcp --dport 443 -j REJECT\nCOMMIT"), OUT, "-A ufw-after-output -p tcp --dport 443 -j REJECT"),
    (STOCK.replace("COMMIT", "-A OUTPUT -p tcp --dport 443 -j DROP\nCOMMIT"), AFTER, OUT, "-A OUTPUT -p tcp --dport 443 -j DROP"),
    (STOCK.replace("COMMIT", "-A OUTPUT -p tcp --dport 443 -j DROP\nCOMMIT"), AFTER, HERE, ""),
    (STOCK, GOES_OUT.replace("COMMIT", "-A ufw-after-output -j DROP\nCOMMIT"), HERE, ""), (STOCK, AFTER.replace("COMMIT", "-A ufw-after-input -j DROP\nCOMMIT"), HERE, ""),
    # what answers whoever is connected: before ufw's own line for it, and in the tables where it has none
    (STOCK.replace(FIRST, FIRST + "-A ufw-before-output -d 10.0.0.0/8 -j DROP\n"), AFTER, HERE, "-A ufw-before-output -d 10.0.0.0/8 -j DROP"),
    (STOCK.replace(FIRST, FIRST + "-A ufw-before-output -p tcp --sport 22 -j REJECT\n"), AFTER, HERE, "-A ufw-before-output -p tcp --sport 22 -j REJECT"),
    (STOCK.replace("COMMIT", "-A ufw-before-output -d 10.0.0.0/8 -j DROP\nCOMMIT"), AFTER, HERE, ""),
    (STOCK.replace("COMMIT", "-A ufw-before-logging-output -d 10.0.0.0/8 -j DROP\nCOMMIT"), AFTER, HERE, "-A ufw-before-logging-output -d 10.0.0.0/8 -j DROP"),
    (STOCK.replace("COMMIT", "-A ufw-before-input -m conntrack ! --ctstate INVALID -j DROP\nCOMMIT"), AFTER, HERE, "-A ufw-before-input -m conntrack ! --ctstate INVALID -j DROP"), (STOCK.replace("COMMIT", "-I OUTPUT -o eth0 -j DROP\nCOMMIT"), AFTER, HERE, "-I OUTPUT -o eth0 -j DROP"),
    (STOCK + "*mangle\n-A OUTPUT -d 10.0.0.2 -j DROP\nCOMMIT\n", AFTER, HERE, "-A OUTPUT -d 10.0.0.2 -j DROP"), (STOCK + "*raw\n-A OUTPUT -s 10.0.0.1 -j DROP\nCOMMIT\n", AFTER, HERE, "-A OUTPUT -s 10.0.0.1 -j DROP"),
    (STOCK + "*mangle\n-A POSTROUTING -p tcp -m tcp --tcp-flags SYN,ACK SYN,ACK -j DROP\nCOMMIT\n", AFTER, HERE, "-A POSTROUTING -p tcp -m tcp --tcp-flags SYN,ACK SYN,ACK -j DROP"),
    (STOCK + "*mangle\n-A OUTPUT -m conntrack --ctstate ESTABLISHED -j DROP\nCOMMIT\n", AFTER, HERE, "-A OUTPUT -m conntrack --ctstate ESTABLISHED -j DROP"),
    # ... which nat isn't asked about
    (STOCK + "*nat\n-A OUTPUT -d 10.0.0.2 -j DNAT --to 10.0.0.9\n-A POSTROUTING -j MASQUERADE\nCOMMIT\n", AFTER, HERE, ""),
    # the policies of the other tables (ufw sets filter's own)
    (STOCK + "*mangle\n:INPUT DROP [0:0]\nCOMMIT\n", AFTER, HERE, ":INPUT DROP [0:0]"), (STOCK + "*raw\n:PREROUTING DROP [0:0]\nCOMMIT\n", AFTER, HERE, ":PREROUTING DROP [0:0]"),
    (STOCK + "*mangle\n-P OUTPUT DROP\nCOMMIT\n", AFTER, OUT, "-P OUTPUT DROP"), (STOCK + "*mangle\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\nCOMMIT\n", AFTER, HERE, ""),
    (STOCK.replace("*filter\n", "*filter\n:INPUT DROP [0:0]\n"), AFTER, HERE, ""), (STOCK, AFTER + "*mangle\n:POSTROUTING DROP [0:0]\nCOMMIT\n", HERE, ":POSTROUTING DROP [0:0]")])
def test_what_goes_out_and_what_answers(tmp_path, monkeypatch, ufw, root, before, after, used, line):  # noqa: F811
    helper, hand = both(tmp_path, monkeypatch, ufw, root, [used], before, after)
    assert bool(helper) is bool(hand) is bool(line)
    assert not line or f"so nothing was changed: {line} (in /etc/ufw/" in helper and f"{line}\nNothing was changed" in hand


@pytest.mark.parametrize("lines, named", [
    (["-A ufw-before-output -p tcp -m conntrack --ctstate NEW -j DROP"], False), (["-A ufw-before-output -m conntrack --ctstate INVALID -j DROP"], False),
    (["-A ufw-before-output -p tcp --syn -j DROP"], False), (["-A ufw-before-output -p tcp --tcp-flags SYN,ACK,FIN,RST SYN -j DROP"], False), (["-A ufw-before-output -p tcp ! --syn -j DROP"], True),
    (["-A ufw-before-output -p tcp --dport 22 -j DROP"], False), (["-A ufw-before-output -p tcp --dport 443 -j DROP"], False), (["-A ufw-before-output -p tcp --dport 5000 -j DROP"], True),
    (["-A ufw-before-output -p tcp --dport 1000:2000 -j DROP"], True), (["-A ufw-before-output -p tcp --sport 23 -j DROP"], False), (["-A ufw-before-output -p tcp -m multiport --sports 21,22 -j DROP"], True),
    (["-A ufw-before-output -p udp --sport 22 -j DROP"], False), (["-A ufw-before-output -d 10.0.0.9 -j DROP"], False), (["-A ufw-before-output -s 10.0.0.9 -j DROP"], False),
    (["-A ufw-before-output -o wlan0 -j DROP"], False), (["-A ufw-before-output -o eth0 -j DROP"], True), (["-A ufw-before-output -m addrtype --dst-type LOCAL -j DROP"], False),
    (["-A ufw-before-output -m addrtype --dst-type UNICAST -j DROP"], True), (["-A ufw-before-output -m owner --uid-owner 0 -j DROP"], True), (["-A ufw-before-output -d 10.0.0.2 -j ACCEPT", "-A ufw-before-output -j DROP"], False),
    (["-A ufw-before-output -s 10.0.0.0/8 -j RETURN", "-A ufw-before-output -j DROP"], False),             # (it isn't sent off by a rule that lets in: there is none for it)
    ([":x - [0:0]", "-A ufw-before-output -j x", "-A x -d 10.0.0.2 -j DROP"], True)])
def test_what_answers_is_asked_as_itself(ufw, root, lines, named):  # noqa: F811
    """From the port here to whoever is connected, in a connection that is there: not as the one that made it."""
    write(root, "/etc/ufw/before.rules", STOCK.replace(FIRST, FIRST + "\n".join(lines) + "\n"))
    write(root, "/etc/ufw/before6.rules", STOCK6)
    s = ufw(rules=["allow 22/tcp"])
    r = request("ufw_enable", allow=["22/tcp"], used=[HERE])
    assert r["ok"] is s.ufw_active is (not named)
    assert not named or f"so nothing was changed: {lines[-1]} (in /etc/ufw/before.rules). If" in r["error"]


@pytest.mark.parametrize("line, stops", [("-A ufw-before-input -j DROP", True), ("-A ufw-before-input -s 203.0.113.0/24 -j DROP", False), ("-A ufw-before-input -m set --match-set bad src -j DROP", False),
                                         ("-A ufw-before-input -p tcp --sport 443 -j DROP", False), ("-A ufw-before-input -m conntrack --ctstate NEW -j DROP", False),
                                         ("-A ufw-before-input -i eth0 -p tcp ! --syn -j DROP", True), ("-A ufw-before-input -i lo -j DROP", False), ("-A ufw-before-input ! -i lo -j DROP", True), ("-A ufw-before-input -p icmp -j DROP", False),
                                         ("-A ufw-before-input -m mac --mac-source 0:0 -j RETURN", False), ("-A ufw-before-input -p tcp -j RETURN", True), ("-A ufw-before-input -d 224.0.0.0/4 -j DROP", False)])
def test_what_answers_a_relay(tmp_path, monkeypatch, ufw, root, line, stops):  # noqa: F811
    """Whoever that is isn't known: not a line that is for some of them alone. (Tried with ufw 0.36.2: the notes' lab/ufw-narrow.py)"""
    helper, hand = both(tmp_path, monkeypatch, ufw, root, [OUT], STOCK.replace(FIRST, line + "\n" + FIRST))
    assert bool(helper) is bool(hand) is stops
    if stops:
        assert f"{line} (in /etc/ufw/before.rules). If" in helper and f"{line}\nNothing was changed" in hand
    # ... and behind ufw's own line for it, any
    assert both(tmp_path / "2", monkeypatch, ufw, root, [OUT], STOCK.replace("COMMIT", line + "\nCOMMIT")) == ("", "")


@pytest.mark.parametrize("line", ["-A ufw-before-input -m conntrack --ctstate INVALID,NEW -j DROP", '-A ufw-before-input -m comment --comment "not -p udp here" -j DROP',
                                  '-A ufw-before-input -s 10.0.0.0/8 -j DROP -m comment --comment "as --ctstate INVALID "'])
def test_by_hand_a_comment_or_a_list_hides_nothing(tmp_path, monkeypatch, ufw, root, line):  # noqa: F811
    helper, hand = both(tmp_path, monkeypatch, ufw, root, [HERE], STOCK.replace("COMMIT", line + "\nCOMMIT"))
    assert f"{line} (in /etc" in helper and f"{line}\nNothing was changed" in hand
    # ... and what one says does nothing
    assert both(tmp_path / "2", monkeypatch, ufw, root, [HERE], STOCK.replace("COMMIT", '-A ufw-before-input -m comment --comment "-j DROP" -j LOG\nCOMMIT')) == ("", "")


def test_a_policy_is_for_what_is_left(ufw, root):  # noqa: F811
    write(root, "/etc/ufw/before.rules", STOCK + "*mangle\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 22 -j ACCEPT\n:OUTPUT DROP [0:0]\n-A OUTPUT -d 10.0.0.0/8 -j ACCEPT\nCOMMIT\n")
    write(root, "/etc/ufw/before6.rules", STOCK6)
    for used, ok in (HERE, True), (use("3389/tcp"), False), (use(client="192.168.1.2"), False):
        s = ufw(rules=["allow 22/tcp", "allow 3389/tcp"])
        assert request("ufw_enable", allow=["22/tcp"], used=[used])["ok"] is s.ufw_active is ok
    # (it is what `RETURN` leads to as well)
    write(root, "/etc/ufw/before.rules", STOCK + "*mangle\n:INPUT DROP [0:0]\n-A INPUT -j RETURN\n-A INPUT -j ACCEPT\nCOMMIT\n")
    ufw(rules=["allow 22/tcp"])
    assert "nothing was changed: :INPUT DROP [0:0] (in /etc/ufw/before.rules, for the table mangle). If" in request("ufw_enable", allow=["22/tcp"], used=[HERE])["error"]


@pytest.mark.parametrize("line, stops", [("-A ufw-before-output -m set --match-set x dst -j RETURN", True), ("-A ufw-before-output -d 10.0.0.2 -j RETURN", True), ("-A ufw-before-output -d 10.0.0.9 -j RETURN", False)])
def test_what_may_go_past_ufws_line_for_it(ufw, root, line, stops):  # noqa: F811
    """It meets what comes after that chain, where it was sure to be let out by it."""
    write(root, "/etc/ufw/before.rules", STOCK.replace(FIRST, FIRST + line + "\n").replace("COMMIT", "-A OUTPUT -p tcp --sport 22 -j DROP\nCOMMIT"))
    write(root, "/etc/ufw/before6.rules", STOCK6)
    s = ufw(rules=["allow 22/tcp"])
    r = request("ufw_enable", allow=["22/tcp"], used=[HERE])
    assert r["ok"] is s.ufw_active is (not stops) and (not stops or "nothing was changed: -A OUTPUT -p tcp --sport 22 -j DROP (in" in r["error"])


# ------------------------------------------------------------------ ufw's own rules: those behind the one that decides, and what is let in already

def test_what_is_left_once_the_rule_is_out(ufw, root):  # noqa: F811
    """"Or take the rule out": the next one turned it away, or none let it in."""
    ufw(rules=["deny from 10.0.0.2", "deny from 10.0.0.0/8"])
    said = request("ufw_enable", allow=["22/tcp"], used=[HERE])["error"]
    assert "nothing was changed: deny from 10.0.0.2; deny from 10.0.0.0/8. If you need" in said and "take the rules out: sudo ufw delete deny from 10.0.0.2 && sudo ufw delete deny from 10.0.0.0/8. " in said
    ufw(rules=["allow from 10.9.0.0/16 to any port 22 proto tcp", "deny from 10.0.0.2"])
    said = request("ufw_enable", allow=["22/tcp"], used=[HERE])["error"]
    assert "take the rule out: sudo ufw delete deny from 10.0.0.2. None of ufw's rules lets in what this computer is used through now (22/tcp) either. " in said
    assert said.endswith("turn ufw on yourself: sudo ufw prepend allow from 10.0.0.2 to any port 22 proto tcp && sudo ufw enable")
    # one that a rule lets in before it is none
    ufw(rules=["deny from 10.0.0.0/8", "allow from 10.0.0.2", "deny in on eth0"])
    said = request("ufw_enable", allow=["22/tcp"], used=[HERE])["error"]
    assert "nothing was changed: deny from 10.0.0.0/8. If" in said and "in on eth0" not in said and "either" not in said


@pytest.mark.parametrize("rules, used, added", [
    (["allow from 10.0.0.0/8"], [HERE], []), (["allow in on eth0"], [HERE, V6], []), (["limit from 10.0.0.2 proto tcp"], [HERE], []), (["allow from 10.0.0.0/8"], [HERE, V6], ["22/tcp"]),
    (["allow from 10.0.0.0/8"], [], ["22/tcp"]), (["allow from 10.0.0.0/8"], [HERE, RDP], []), (["allow from 10.0.0.0/8"], [RDP], ["22/tcp"]),
    (["allow from 10.0.0.0/8 to any port 3389"], [HERE, RDP], ["22/tcp"]), (["allow from 10.9.0.0/16"], [HERE], ["22/tcp"])])
def test_what_is_let_in_already_isnt_opened_to_all(ufw, root, rules, used, added):  # noqa: F811
    """`ufw allow from 192.168.1.0/24`, connected from there: SSH was let in from everywhere as well."""
    write(root, "/etc/default/ufw", "IPV6=yes\n")
    s = ufw(rules=rules)
    r = request("ufw_enable", allow=["22/tcp", *(["3389/tcp"] if RDP in used else [])], used=used)
    assert r["ok"] and s.ufw_active and s.rules[len(rules):] == [f"ufw allow {p}" for p in added]
    assert bool(r["result"]["warnings"]) is ("22/tcp" not in added or RDP in used)


@pytest.mark.parametrize("rule, stops", [
    ("allow from 10.0.0.0/8 to any port 20:25 proto tcp", True), ("allow from 10.0.0.0/8 to any port 80,22 proto tcp", True), ("allow from 10.0.0.0/8 to any port 80,443 proto tcp", False),
    ("allow from 10.0.0.0/8 to any port 1714:1764 proto tcp", False), ("limit in on eth0 log to any port 22,80 proto tcp comment 'x'", True), ("allow from 10.0.0.0/8 to any port 20:25 proto udp", False),
    ("allow from 10.0.0.0/8 to any app OpenSSH", True), ("allow from any port 5000 to any port 22", True), ("allow from 10.0.0.0/8 to 10.0.0.1 port 22", True), ("allow to 10.0.0.1 port 22 proto tcp", True),
    ("allow to any", False), ("allow to any proto tcp", False), ("allow from 10.0.0.0/8", True), ("allow in on tailscale0", True), ("allow from 10.0.0.0/8 proto udp", False), ("allow out on eth0", False),
    ("route allow in on eth0 out on eth1", False)])
def test_by_hand_neither(tmp_path, monkeypatch, rule, stops):
    import test_review_b15_ufw
    monkeypatch.setattr(test_review_b15_ufw, "ufw_by_hand", lambda ports, unit=None: network.ufw_by_hand(ports, unit, [HERE]))
    rules, on, said = by_hand(tmp_path, [f"ufw {rule}"], [*FEW, "22/tcp"])
    assert on is (not stops) and ("let 22/tcp in for some alone, or may" in said and f"ufw {rule}\nNothing was changed" in said) is stops


# ------------------------------------------------------------------ what can't be read is said in words

@pytest.mark.parametrize("line", ["-I ufw-before-input \u00b2 -j DROP", '-A ufw-before-input -p tcp --tcp-flags "SYN,ACK SYN" -j DROP', "-A ufw-before-input -p tcp --tcp-flags"])
def test_an_odd_line_is_no_error(ufw, root, line):  # noqa: F811
    write(root, "/etc/ufw/before.rules", STOCK.replace("COMMIT", line + "\nCOMMIT"))
    write(root, "/etc/ufw/before6.rules", STOCK6)
    ufw(rules=["allow 22/tcp"])
    r = request("ufw_enable", allow=["22/tcp"], used=[HERE])
    assert r["ok"] or "so nothing was changed: " in r["error"]


def test_a_source_that_is_a_name(ufw, root):  # noqa: F811
    s = ufw(rules=["deny from 10.0.0.0/8"])
    s.keep = lambda: None
    write(root, "/etc/ufw/user.rules", "*filter\n### RULES ###\n\n### tuple ### allow tcp 22 0.0.0.0/0 any nas.lan in\n### tuple ### deny any any 0.0.0.0/0 any 10.0.0.0/8 in\n")
    assert "ufw has a rule of yours" in request("ufw_enable", allow=["22/tcp"], used=[HERE])["error"]


def test_chains_in_one_another_without_end(ufw, root):  # noqa: F811
    lines = [f":c{n} - [0:0]" for n in range(1500)] + ["-A ufw-before-input -j c0"] + [f"-A c{n} -j c{n + 1}" for n in range(1499)]
    write(root, "/etc/ufw/before.rules", STOCK.replace("COMMIT", "\n".join(lines) + "\nCOMMIT"))
    write(root, "/etc/ufw/before6.rules", STOCK6)
    ufw(rules=["allow 22/tcp"])
    assert request("ufw_enable", allow=["22/tcp"], used=[HERE])["error"].startswith("ufw's rules couldn't be read (too many chains in one another, in /etc/ufw/before.rules)")


# ------------------------------------------------------------------ firewalld

ALONE = OFFLINE + "--zone=public " + RICH.format("10.0.0.2") + " && " + START
ALL = OFFLINE + "--add-port=22/tcp && " + START
SHUT = {f"{MINE}public.xml": NONE.format("")}
HELD = '<policy target="CONTINUE"><ingress-zone name="ANY"/><egress-zone name="HOST"/><rule family="ipv4"><source address="10.9.0.0/16"/><port port="{}" protocol="tcp"/><accept/></rule></policy>'


@pytest.mark.parametrize("files, commands, last", [
    ({}, KNOWN, ALL), ({f"{MINE}work.xml": '<zone><source address="10.9.0.0/16"/><service name="ssh"/></zone>'}, KNOWN, ALONE),
    ({f"{MINE}home.xml": '<zone><interface name="wlan0"/><service name="ssh"/></zone>'}, KNOWN, ALONE), ({f"{MINE}work.xml": '<zone><source address="10.9.0.0/16"/></zone>'}, KNOWN, ALL),
    ({f"{MINE}work.xml": '<zone><service name="ssh"/></zone>'}, KNOWN, ALL),                                                    # (nothing comes by that one)
    ({f"{MINE}work.xml": '<zone><source address="10.9.0.0/16"/><service name="ssh"/></zone>'}, CARD, ALONE),
    ({}, {**CARD, **listed({UUID: ("802-3-ethernet", ""), OTHER: ("802-11-wireless", "home")}, {UUID: "eth0"})}, ALONE),
    ({}, {**CARD, **listed({UUID: ("802-3-ethernet", ""), OTHER: ("802-11-wireless", "drop")}, {UUID: "eth0"})}, ALL),
    ({"/etc/firewalld/policies/p.xml": HELD.format(22)}, KNOWN, ALONE)])
def test_firewalld_keeps_to_some_what_one_of_its_zones_does(firewalld, files, commands, last):  # noqa: F811
    """SSH let in from the network at home alone, by a zone of its own, and used from another: "--add-port" let it in for everyone."""
    said, cmds = firewalld({**SHUT, **files}, commands)
    assert "doesn't let 22/tcp in" in said and cmds[-1] == last
    assert ("let the address you connect from in there" in said) is (last == ALONE) and ("Let it in first with the commands below" in said) is (last == ALL)


@pytest.mark.parametrize("does, turns", [("NFQUEUE --queue-num 0", True), ("TARPIT", True), ("NETMAP --to 10.9.9.0/24", True), ("LOG", False), ("ACCEPT", False), ("RETURN", False), ("mine", False), ("MARK --set-mark 1", False)])
def test_what_a_direct_rule_does(firewalld, does, turns):  # noqa: F811
    text = DIRECT.format(does).replace("<direct>", '<direct><chain ipv="ipv4" table="filter" chain="mine"/>')
    assert bool(firewalld({"/etc/firewalld/direct.xml": text})[0]) is turns
    assert bool(firewalld({"/etc/firewalld/direct.xml": f'<direct><passthrough ipv="ipv4">-A INPUT -s 10.0.0.0/8 -j {does}</passthrough><passthrough ipv="ipv4">-N mine</passthrough></direct>'})[0]) is turns


@pytest.mark.parametrize("priority, why", [('ingress-priority="-10"', "the zone drop is for"), ('ingress-priority="0"', ""), ("", "")])
def test_a_zone_that_is_asked_before_one_for_the_address(firewalld, priority, why):  # noqa: F811
    said, _ = firewalld({f"{MINE}lan.xml": '<zone><source address="10.0.0.0/8"/><service name="ssh"/></zone>', f"{MINE}drop.xml": f'<zone target="DROP" {priority}><interface name="eth0"/></zone>'}, CARD)
    assert why in said and bool(said) is bool(why)


def test_what_isnt_read_is_said_as_it_is(firewalld):  # noqa: F811
    for text in ("<zone><service name='ssh'>", NONE.format('<service name="cut"/>')):
        said, _ = firewalld({f"{MINE}public.xml": text})
        assert "what firewalld's default zone, public, lets in couldn't be read (its file, or that of a service it names, is broken, isn't there or is the administrator's alone to read)" in said and "can only be read as administrator" not in said
    said, cmds = firewalld({f"{MINE}public.xml": NONE.format(FROM_LAN)}, closed=True)
    assert "can only be read as administrator" in said and "--add-port=22/tcp" in cmds[-1] and "is let in for everyone: where one of your own rules or zones keeps it to some, leave that part out" in said
    assert "for everyone: where one" not in firewalld(SHUT)[0]


def test_what_nobody_uses_now_stays_as_the_user_has_it(firewalld):  # noqa: F811
    """xrdp there, and let in for some by the user's own policy or zone: "Let it in first with the commands below", which let nothing in, or everyone."""
    for held in ({"/etc/firewalld/policies/p.xml": HELD.format(3389)}, {f"{MINE}work.xml": '<zone><source address="10.9.0.0/16"/><port port="3389" protocol="tcp"/></zone>'},
                 {f"{MINE}public.xml": ZONE.format(FROM_LAN.replace('<service name="ssh"/>', '<port port="3389" protocol="tcp"/>'))}):
        assert firewalld(held, {}, env={}, listeners=tcp((3389, "xrdp")), procs=["xrdp"]) == ("", [])
        said, cmds = firewalld(held, KNOWN, env={"XRDP_SESSION": "1"}, listeners=tcp((3389, "xrdp")), procs=["xrdp"])        # (and in use, from somewhere)
        assert "(put it in place of ADDRESS" in said and cmds[-1] == OFFLINE + "--zone=public " + RICH.format("ADDRESS").replace('port="22"', 'port="3389"') + " && " + START
    assert firewalld({}, {}, env={}, listeners=tcp((3389, "xrdp")), procs=["xrdp"])[1][-1] == OFFLINE + "--add-port=3389/tcp && " + START


# ------------------------------------------------------------------ what the last readers found

SAYS = ("none of ufw's rules is sure to let in what this computer is used through now ({0}), so nothing was changed. Let it in first: sudo ufw prepend allow from ADDRESS to any port {1} proto tcp (with the address "
        "you connect from in place of ADDRESS; or, for everyone: sudo ufw allow {0}, and choose this again). Once it is, or if it was already, turn ufw on yourself: ")


@pytest.mark.parametrize("rule", ["allow from 10.0.0.0/8", "allow in on tailscale0"])
@pytest.mark.parametrize("port", ["5900/tcp", "22/tcp"])
def test_a_port_isnt_opened_to_all_where_a_rule_for_some_may_let_it_in(ufw, root, rule, port):  # noqa: F811
    """`allow from 192.168.1.0/24` alone, and VNC in use, by whom isn't known: 5900/tcp was let in for everyone, without a word."""
    s = ufw(rules=[rule])
    r = request("ufw_enable", allow=[port, "80/tcp"], used=[use(port, "", "", "")])
    assert not r["ok"] and not s.ufw_active and s.rules == [f"ufw {rule}"]
    assert r["error"] == SAYS.format(port, port.split("/")[0]) + "sudo ufw allow 80/tcp && sudo ufw enable"
    # each way out does it
    s = ufw(rules=[rule, f"allow {port}"])
    assert request("ufw_enable", allow=[port], used=[use(port, "", "", "")])["ok"] and s.ufw_active and s.rules == [f"ufw {rule}", f"ufw allow {port}"]


def test_a_vpns_own_port_is_for_anyone(ufw, root, tmp_path, monkeypatch):  # noqa: F811
    """What is let in from inside the VPN (`allow in on wg0`) isn't what brings that here."""
    used = [use("22/tcp", "10.8.0.2", "10.8.0.1", "wg0"), {**use("51820/udp", "", "", ""), "vpn": True}]
    s = ufw(rules=["allow in on wg0"])
    assert request("ufw_enable", allow=["22/tcp", "51820/udp"], used=used)["ok"] and s.ufw_active and s.rules == ["ufw allow in on wg0", "ufw allow 51820/udp"]
    for odd in (1, False, "yes"):
        assert request("ufw_enable", allow=["22/tcp"], used=[{**HERE, "vpn": odd}])["error"] == "bad list of what this computer is used through"
    import test_review_b15_ufw
    monkeypatch.setattr(test_review_b15_ufw, "ufw_by_hand", lambda ports, unit=None: network.ufw_by_hand(ports, unit, used))
    for n, (rule, stops) in enumerate((("allow in on wg0", False), ("allow from 10.8.0.0/24 to any port 51820", True))):
        (tmp_path / str(n)).mkdir()
        rules, on, said = by_hand(tmp_path / str(n), [f"ufw {rule}", "ufw allow 22/tcp"], [*FEW, "51820/udp"])
        assert on is (not stops) and ("let 51820/udp in for some alone, or may" in said) is stops


VNC = Listener("tcp", "127.0.0.1", 5900, "x11vnc")
LINK = {("ip", "-4", "route", "get", "10.0.0.2"): "10.0.0.2 dev eth0 src 10.0.0.1\n", ("ip", "route", "get", "10.0.0.2"): "10.0.0.2 dev eth0 src 10.0.0.1\n",
        ("ip", "-o", "addr", "show"): "2: eth0    inet 10.0.0.1/24 scope global eth0\n"}


@pytest.mark.parametrize("env, uses", [
    ({"SSH_CONNECTION": "10.0.0.2 5000 10.0.0.1 22"}, [HERE]), ({}, [UNTOLD]), ({"SSH_TTY": "/dev/pts/0"}, [UNTOLD, UNTOLD]),
    ({"SSH_CONNECTION": "10.0.0.2 5000 10.0.0.1 2222"}, [{**HERE, "port": "2222/tcp"}, UNTOLD]),              # (another port than the one that is taken to be so)
    ({"SSH_CONNECTION": "127.0.0.1 5000 127.0.0.1 22"}, [UNTOLD])])
def test_what_is_only_taken_to_come_by_ssh(tmp_path, env, uses):
    """VNC on this computer alone, and SSH from a known address: a second use of SSH's port, by nobody known, had that opened to all."""
    host = make_host(tmp_path, files={"/proc/50/comm": "sshd\n", "/proc/51/comm": "x11vnc\n"}, env=env, commands=LINK)
    remote = remote_access(make_scan(host, listeners=[SSHD, VNC]))
    assert any(r.taken for r in remote) and network.ufw_used(remote) == uses


@pytest.mark.parametrize("line, stops", [
    ("-A ufw-before-input -m conntrack ! --ctstate NEW -j DROP", True), ("-A ufw-before-input -m conntrack ! --ctstate NEW,RELATED -j DROP", True),
    ("-A ufw-before-input -m conntrack --ctstate ESTABLISHED -j DROP", True), ("-A ufw-before-input -p tcp ! --syn -j DROP", True), ("-A ufw-before-input -m conntrack --ctstate UNTRACKED -j DROP", True),
    ("-A ufw-before-input -m conntrack --ctstate RELATED -j DROP", False),
    ("-A ufw-before-input -m conntrack ! --ctstate NEW,ESTABLISHED,RELATED -j DROP", False), ("-A ufw-before-input -m conntrack --ctstate INVALID -j DROP", False)])
def test_what_follows_the_first_packet(tmp_path, monkeypatch, ufw, root, line, stops):  # noqa: F811
    helper, hand = both(tmp_path, monkeypatch, ufw, root, [HERE], STOCK.replace(FIRST, line + "\n" + FIRST))
    assert bool(helper) is stops and (hand or not stops)


@pytest.mark.parametrize("table, before, after, stops", [
    ("raw", "", "-A PREROUTING -s 10.0.0.2 -j DROP", True), ("mangle", "", "-A INPUT -i eth0 -j DROP", True), ("raw", ":PREROUTING DROP [0:0]", "", True), ("mangle", ":PREROUTING DROP [0:0]", "", True),
    ("raw", "", "-A PREROUTING -s 10.0.0.9 -j DROP", False), ("raw", ":PREROUTING ACCEPT [0:0]", "", False), ("mangle", ":PREROUTING DROP [0:0]", "-A PREROUTING -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT", False),
    # (in raw nothing is known of a connection yet)
    ("raw", ":PREROUTING DROP [0:0]", "-A PREROUTING -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT", True), ("raw", ":PREROUTING ACCEPT [0:0]", "-A PREROUTING -m conntrack --ctstate INVALID -j DROP", True),
    ("mangle", ":PREROUTING ACCEPT [0:0]", "-A PREROUTING -m conntrack --ctstate INVALID -j DROP", False), ("raw", ":PREROUTING ACCEPT [0:0]", "-A PREROUTING -m conntrack ! --ctstate INVALID -j DROP", False)])
def test_what_lets_the_first_packet_on_alone(tmp_path, monkeypatch, ufw, root, table, before, after, stops):  # noqa: F811
    """`--ctstate NEW -j ACCEPT` was taken to be sure to let the connection on, and the lines behind it, or the policy, dropped all but its first packet."""
    lines = "\n".join(x for x in (f"*{table}", before, f"-A {'PREROUTING' if 'PRER' in before + after else 'INPUT'} -m conntrack --ctstate NEW -j ACCEPT", after, "COMMIT") if x)
    helper, hand = both(tmp_path, monkeypatch, ufw, root, [HERE], STOCK + lines + "\n")
    assert bool(helper) is stops and (hand or not stops), (helper, hand)


@pytest.mark.parametrize("table, stops", [("raw", True), ("mangle", False)])
def test_what_answers_a_relay_is_known_to_no_line_in_raw(tmp_path, monkeypatch, ufw, root, table, stops):  # noqa: F811
    line = "-A PREROUTING -p tcp -m conntrack --ctstate INVALID -j DROP"
    helper, hand = both(tmp_path, monkeypatch, ufw, root, [OUT], STOCK + f"*{table}\n{line}\nCOMMIT\n")
    assert (line in helper) is (line in hand) is stops


def test_what_answers_a_relay_is_logged_first(tmp_path, monkeypatch, ufw, root):  # noqa: F811
    """ufw's own jump to that chain was taken for a line about some alone."""
    for used in (OUT, HERE):
        (tmp_path / used.get("port", "out")[:2]).mkdir()
        helper, _ = both(tmp_path / used.get("port", "out")[:2], monkeypatch, ufw, root, [used], STOCK.replace("COMMIT", "-A ufw-before-logging-input -j DROP\nCOMMIT"))
        assert "-A ufw-before-logging-input -j DROP (in" in helper


# firewalld: what lets some in whatever the port

DOCKER = {f"{MINE}docker.xml": '<zone version="1.0" target="ACCEPT"><short>docker</short></zone>',
          "/etc/firewalld/policies/docker-forwarding.xml": '<policy version="1.0" target="ACCEPT"><ingress-zone name="ANY"/><egress-zone name="docker"/></policy>'}


def trusted(what):
    return {f"{MINE}trusted.xml": f'<zone target="ACCEPT">{what}</zone>', "/usr/lib/firewalld/zones/trusted.xml": '<zone target="ACCEPT"/>'}


def policy(whose, into, target="ACCEPT"):
    return {"/etc/firewalld/policies/p.xml": f'<policy target="{target}">' + "".join(f'<ingress-zone name="{x}"/>' for x in whose) + f'<egress-zone name="{into}"/></policy>'}


@pytest.mark.parametrize("files, by", [
    ({}, ""), (DOCKER, ""), (trusted('<interface name="docker0"/>'), ""), (trusted('<interface name="virbr0"/><interface name="br-0123456789ab"/>'), ""),
    (policy(["internal"], "external"), ""), (policy(["ANY"], "docker"), ""), (policy(["docker"], "HOST"), ""), (policy(["libvirt"], "HOST"), ""),
    ({**trusted('<interface name="docker0"/>'), **policy(["trusted"], "HOST")}, ""),
    # those are the user's say of who is let in
    (trusted('<interface name="eth1"/>'), "its zone trusted"), (trusted('<interface name="docker0"/><interface name="eth1"/>'), "its zone trusted"), (trusted('<source address="10.9.0.0/16"/>'), "its zone trusted"),
    (trusted('<interface name="docker0"/><source address="10.9.0.0/16"/>'), "its zone trusted"), (policy(["internal"], "HOST"), "its policy p"), (policy(["docker", "internal"], "HOST"), "its policy p"),
    ({**trusted('<interface name="docker0"/><source address="10.9.0.0/16"/>'), **policy(["trusted"], "HOST")}, "its zone trusted and its policy p"),
    ({f"{MINE}box.xml": '<zone><interface name="docker0"/><service name="ssh"/></zone>'}, "its zone box"), ({f"{MINE}box.xml": '<zone><interface name="docker0"/></zone>'}, "")])
def test_what_lets_containers_in_says_nothing_of_a_port(firewalld, files, by):  # noqa: F811
    """docker0 in the zone trusted, or a policy of Docker's: SSH's port was let in for the one address connected now, which nothing said, and the next address was locked out."""
    said, cmds = firewalld({**SHUT, **files}, KNOWN)
    assert "public, doesn't let 22/tcp in" + (f"; 22/tcp is let in for some alone, by {by}: starting" if by else ": starting") in said and cmds[-1] == (ALONE if by else ALL)
    assert ("let the address you connect from in there, and no other: once yours is another one, you aren't let in" in said) is bool(by)
    for name in ("zone=trusted", "policy=p", "zone=box"):
        assert (OFFLINE + f"--{name} --list-all     # whom it lets in" in cmds) is (name.replace("=", " ") in by)


def test_nor_does_a_connection_of_networkmanagers(firewalld):  # noqa: F811
    package = {"/usr/lib/firewalld/zones/trusted.xml": '<zone target="ACCEPT"/>'}
    commands = {**CARD, **listed({UUID: ("802-3-ethernet", ""), OTHER: ("bridge", "trusted")}, {UUID: "eth0", OTHER: "docker0"})}
    said, cmds = firewalld({**SHUT, **package}, commands)
    assert "its zone trusted" in said and cmds[-1] == ALONE                     # (a bridge of the user's own, by its name)
    said, cmds = firewalld({**SHUT, **package}, {k: v.replace("connection.id:x", "connection.id:docker0") for k, v in commands.items()})
    assert "its zone trusted" not in said and cmds[-1] == ALL


WIRED = {("ip", "-4", "route", "get", "10.8.0.2"): "10.8.0.2 dev wg0 src 10.8.0.1\n", ("ip", "route", "get", "10.8.0.2"): "10.8.0.2 dev wg0 src 10.8.0.1\n",
         ("ip", "-o", "addr", "show"): "2: eth0    inet 192.168.1.10/24 scope global eth0\n3: wg0    inet 10.8.0.1/24 scope global wg0\n",
         ("ip", "-4", "route", "get", "1.1.1.1"): "1.1.1.1 via 192.168.1.1 dev eth0 src 192.168.1.10\n"}
CARDS = {"/sys/class/net/wg0/uevent": "DEVTYPE=wireguard\nINTERFACE=wg0\n", "/sys/class/net/wg0/type": "65534\n", "/sys/class/net/eth0/uevent": "INTERFACE=eth0\n", "/sys/class/net/eth0/type": "1\n"}
ONE_OF_THEM = '<rule family="ipv4"><source address="203.0.113.0/24"/><port port="51820" protocol="udp"/><accept/></rule>'


@pytest.mark.parametrize("files, steps", [
    ({}, ["--add-port=51820/udp"]), (trusted('<interface name="wg0"/>'), ["--add-port=51820/udp"]), (trusted('<source address="10.8.0.0/24"/>'), ["--add-port=51820/udp"]),
    ({**trusted('<interface name="wg0"/>'), **policy(["trusted"], "HOST")}, ["--add-port=51820/udp"]),
    # kept to some by its number: for one more alone
    ({f"{MINE}public.xml": NONE.format('<service name="ssh"/>' + ONE_OF_THEM), **trusted('<interface name="wg0"/>')}, ['--zone=public ' + RICH.format("ADDRESS").replace("22", "51820").replace("tcp", "udp")]),
    # in another zone it may come by, which doesn't let it in either
    ({f"{MINE}lan.xml": '<zone><interface name="eth0"/><service name="ssh"/></zone>', **trusted('<interface name="wg0"/>')}, ["--add-port=51820/udp", "--zone=lan --add-port=51820/udp"])])
def test_what_a_vpn_needs_is_let_in_from_anywhere(firewalld, files, steps):  # noqa: F811
    """wg0 in the zone trusted: "the address you connect from" was to be let in at WireGuard's port, which is the one inside the VPN, and the VPN was cut."""
    said, cmds = firewalld({**CARDS, **files}, WIRED, env={"SSH_CONNECTION": "10.8.0.2 5000 10.8.0.1 22"}, listeners=[SSHD, Listener("udp", "0.0.0.0", 51820)], procs=["sshd"])
    assert cmds[-1] == " && ".join([*(OFFLINE + x for x in steps), START]) and "doesn't let 51820/udp in" in said
    assert ("; for WireGuard, the one its packets come from, outside the VPN)" in said) is ("ADDRESS" in steps[0]) is ("ADDRESS" in said) is ("Let it in first with" not in said)


def test_a_port_nobody_is_known_to_use_is_left_with_a_word(monkeypatch, firewalld):  # noqa: F811
    """SSH let in, and xrdp there for others: with docker0 in the zone trusted, nothing was said of 3389, and firewalld shut it."""
    both = {"listeners": [SSHD, *tcp((3389, "xrdp"))], "procs": ["xrdp"]}
    for files in ({}, DOCKER, trusted('<interface name="docker0"/>'), policy(["internal"], "external")):
        said, cmds = firewalld(files, KNOWN, **both)
        assert "public, doesn't let 3389/tcp in: starting" in said and cmds[-1] == OFFLINE + "--add-port=3389/tcp && " + START
    real, know = network._firewalld_remote, []
    monkeypatch.setattr(network, "_firewalld_remote", lambda *a: know.append(real(*a)) or know[-1])
    assert firewalld(trusted('<source address="10.9.0.0/16"/>'), KNOWN, **both) == ("", [])
    assert know[-1][2] == ["3389/tcp (xrdp (remote desktop)) is let in for some alone, by its zone trusted, and stays so: who isn't among those can't connect there any more. "
                           "To let it in for everyone: sudo firewall-offline-cmd --add-port=3389/tcp"]
    said, cmds = firewalld({**SHUT, **trusted('<source address="10.9.0.0/16"/>')}, KNOWN, **both)
    assert "doesn't let 22/tcp in; 22/tcp is let in for some" in said and "3389" not in cmds[-1] and "3389/tcp (xrdp" in know[-1][2][0]


# ------------------------------------------------------------------ conditions no test noticed the lack of (each was taken out, one at a time)

RDP_IN = {f"{MINE}public.xml": ZONE.format('<port port="3389" protocol="tcp"/>')}
RELAY = {"env": {}, "listeners": [], "procs": ["anydesk"]}


def test_what_cant_be_read_matters_to_who_is_there(firewalld):  # noqa: F811
    broken = {"/etc/firewalld/policies/p.xml": "<policy>", f"{MINE}lan.xml": "<zone>"}
    unused = {"env": {}, "listeners": tcp((3389, "xrdp")), "procs": ["xrdp"]}
    said, _ = firewalld({**RDP_IN, **broken}, KNOWN, **unused)                      # (nobody is known to be)
    assert "couldn't be read" not in said and said.startswith("firewalld can't load its settings: p.xml in /etc/firewalld/policies is broken; lan.xml in /etc/firewalld/zones is broken. ")
    said, cmds = firewalld(broken, KNOWN, **RELAY)
    assert "p.xml in /etc/firewalld/policies couldn't be read; lan.xml in /etc/firewalld/zones couldn't be read" in said
    assert [x.split("  ")[0] for x in cmds if "p --list" in x or "lan --list" in x] == [OFFLINE + "--policy=p --list-all", OFFLINE + "--zone=lan --list-all"]
    assert "its settings in /etc/firewalld, which can have more" in firewalld({}, KNOWN, closed=True, **RELAY)[0]
    assert "which can have more" not in firewalld({}, KNOWN, closed=True, **unused)[0]


def test_which_zone_a_card_is_in_without_networkmanager(firewalld):  # noqa: F811
    files = {**SHUT, f"{MINE}home.xml": '<zone><interface name="eth0"/><service name="ssh"/></zone>'}
    assert firewalld(files, CARD) == ("", [])
    assert "public, doesn't let 22/tcp in" in firewalld(files, {}, env={"SSH_TTY": "/dev/pts/0"})[0]                  # (the card isn't known)
    assert "public, doesn't let 22/tcp in" in firewalld(files, CARD, procs=["NetworkManager"])[0]                     # (it is there, and didn't say)


def test_what_a_relay_connects_out_by(firewalld):  # noqa: F811
    def said(whose, into, target, inner=""):
        return firewalld({"/etc/firewalld/policies/p.xml": f'<policy target="{target}"><ingress-zone name="{whose}"/><egress-zone name="{into}"/>{inner}</policy>'}, KNOWN, **RELAY)
    for inner in ("<rule><drop/></rule>", "<rule><reject/></rule>"):
        assert "its policy p turns away some of what this computer connects to" in said("HOST", "ANY", "CONTINUE", inner)[0] and said("home", "ANY", "CONTINUE", inner) == ("", [])
    assert said("home", "ANY", "REJECT") == ("", []) and said("HOST", "ANY", "CONTINUE", "<rule><accept/></rule>") == ("", [])


def test_a_rule_by_a_service_that_has_no_port(firewalld):  # noqa: F811
    """IPsec's is a protocol alone: a rule against that one isn't against everything."""
    service = {"/usr/lib/firewalld/services/ipsec.xml": '<service><protocol value="esp"/></service>'}
    assert firewalld({**service, f"{MINE}public.xml": ZONE.format('<rule><service name="ipsec"/><reject/></rule>')}, KNOWN) == ("", [])
    assert "has rules that turn some" in firewalld({**service, f"{MINE}public.xml": ZONE.format("<rule><reject/></rule>")}, KNOWN)[0]


def test_what_is_said_only_where_it_is_so(firewalld):  # noqa: F811
    lan = {f"{MINE}lan.xml": '<zone><source address="10.0.0.0/8"/><rule><source address="10.0.0.2"/><reject/></rule></zone>'}
    said = firewalld(lan, KNOWN)[0]
    assert "and has rules that turn some connections away" in said and "doesn't let that in" not in said                     # (the one thing or the other)
    assert "That doesn't help against" not in firewalld(SHUT, KNOWN)[0]
    direct = {"/etc/firewalld/direct.xml": DIRECT.format("DROP")}
    said = firewalld(direct, KNOWN, env={"XRDP_SESSION": "1"}, listeners=tcp((3389, "other")), procs=["xrdp"])[0]
    assert "the port it takes connections on couldn't be found" in said and "That doesn't help against its direct rules" in said
    # the default zone can't be read, and another one lets it in for some: there is no --add-port to say that of
    said, cmds = firewalld({f"{MINE}public.xml": "<zone>", f"{MINE}work.xml": '<zone><source address="10.9.0.0/16"/><service name="ssh"/></zone>'}, KNOWN)
    assert "lets in couldn't be read" in said and "--add-port" not in said + cmds[-1] and "let the address you connect from in there" in said


@pytest.mark.parametrize("used, stops", [([HERE], False), ([V6], True), ([UNTOLD], True), ([HERE, V6], True)])
def test_by_hand_the_files_of_the_version_that_is_used(tmp_path, monkeypatch, used, stops):
    import test_review_b15_ufw
    monkeypatch.setattr(test_review_b15_ufw, "ufw_by_hand", lambda ports, unit=None: network.ufw_by_hand(ports, unit, used))
    for name, text in (("before.rules", STOCK), ("before6.rules", STOCK6.replace("COMMIT", "-A ufw6-before-input -p tcp -j DROP\nCOMMIT")), ("after.rules", AFTER), ("after6.rules", AFTER)):
        (tmp_path / name).write_text(text)
    _, on, said = by_hand(tmp_path, ["ufw allow 22/tcp"], [*FEW, "22/tcp"])
    assert on is (not stops) and ("ufw6-before-input -p tcp -j DROP" in said) is stops
