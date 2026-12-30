"""What the third readers found in how ufw's own files and firewalld's zones are read (2026-12-29): lines that turn the connection away and weren't seen, and what the
user kept to some addresses opened to all."""

from __future__ import annotations

import pytest

from daprivacyscanner.checks.guides import network
from test_review_b14_helper import request, write
from test_review_b15_helper import root, ufw  # noqa: F401 - fixtures
from test_review_b15_lockout import (  # noqa: F401
    CARD,
    DIRECT,
    KNOWN,
    NAT,
    OFFLINE,
    RICH,
    START,
    STOCK,
    STOCK6,
    firewalld,
    listed,
    nm,
)
from test_review_b15_rules import AWAY, HERE, MINE, OUT, SSH, UNTOLD, UUID, V6, ZONE, use
from test_review_b15_ufw import FEW, by_hand

AFTER = "*filter\n:ufw-after-input - [0:0]\n-A ufw-after-input -p udp --dport 137 -j ufw-skip-to-policy-input\nCOMMIT\n"        # (as it comes)
RDP = use("3389/tcp", "", "", "")


# ------------------------------------------------------------------ before.rules: what a line asks, and what it does

@pytest.mark.parametrize("line", [
    # (a ! before something the helper doesn't know was taken for the next it does: "not tcp", so for somebody else)
    "-A ufw-before-input -m set ! --match-set ssh-allowed src -p tcp --dport 22 -j DROP", "-A ufw-before-input -m iprange ! --src-range 192.168.1.10-192.168.1.20 -p tcp --dport 22 -j DROP",
    "-A ufw-before-input -m mac ! --mac-source 00:11:22:33:44:55 -p tcp --dport 22 -j DROP", "-A ufw-before-input -m mac --mac-source ! 00:11:22:33:44:55 -p tcp --dport 22 -j DROP",
    "-A ufw-before-input -m geoip ! --src-cc DE -m tcp -p tcp --dport 22 -j DROP", "-A ufw-before-input -p tcp --dport 22 -m set ! --match-set ok src -m conntrack --ctstate NEW -j DROP",
    "-A ufw-before-input -p tcp --dport 22 -m set ! --match-set ok src -m comment --comment 'only mine' -j DROP",
    # (what ends in none coming back, by another name)
    "-A ufw-before-input -s 10.0.0.0/8 -j ufw-skip-to-policy-input", "-A ufw-before-input -p tcp --dport 22 -j ufw-user-limit", "-A ufw-before-input -p tcp --dport 22 -j NFQUEUE --queue-num 0",
    "-A ufw-before-input -p tcp --dport 22 -j nobodys", "-I INPUT -p tcp -m tcp --dport 22 -j NFQUEUE",
    # (as it can be written too)
    "-A ufw-before-input -s 10.0.0.0/8 -jDROP", "-A ufw-before-input -s10.0.0.0/8 --jump=DROP", "-Aufw-before-input --source=10.0.0.2 -j DROP", "-A ufw-before-input -j DROP -s 10.0.0.0/8",
    "-s 10.0.0.0/8 -A ufw-before-input -j DROP", "-I ufw-before-input 1 -s 10.0.0.0/8 -j DROP", "-R ufw-before-input 1 -s 10.0.0.0/8 -j DROP",
    "-A ufw-before-input -m multiport --ports 22 -j DROP", "-A ufw-before-input -p tcp --tcp-flags SYN,ACK SYN -j DROP", "-A ufw-before-input -p tcp ! --tcp-flags ALL NONE -j DROP",
    "-A ufw-before-input ! -f -j DROP", "-A ufw-before-input -m pkttype --pkt-type unicast -j DROP", "-A ufw-before-input -p tcp --syn -j DROP",
    "-A ufw-before-input -p TCP --dport 22 -j DROP", "-A ufw-before-input -p 6 --dport 22 -j DROP",
    # (past the rule that lets it in, which is asked at the end of that chain: ufw's policy turns it away)
    "-A ufw-before-input -s 10.0.0.2 -j RETURN", "-A ufw-before-input -m mac --mac-source 00:11:22:33:44:55 -j RETURN", "-I INPUT -s 10.0.0.2 -j RETURN", "-A ufw-before-input -s 10.0.0.2 -g ufw-logging-allow"])
def test_a_line_that_turns_it_away_is_seen(tmp_path, monkeypatch, ufw, root, line):  # noqa: F811
    import test_review_b15_ufw
    write(root, "/etc/ufw/before.rules", STOCK.replace("COMMIT", line + "\nCOMMIT"))
    write(root, "/etc/ufw/before6.rules", STOCK6)
    s = ufw(rules=["allow 22/tcp"])
    r = request("ufw_enable", allow=["22/tcp"], used=[HERE])
    assert not r["ok"] and not s.ufw_active and f"may turn away what this computer is used through now, so nothing was changed: {line} (in /etc/ufw/before.rules). If" in r["error"]
    if line.endswith("nobodys"):                    # (a chain that is in none of its files: ufw doesn't start over it)
        return
    monkeypatch.setattr(test_review_b15_ufw, "ufw_by_hand", lambda ports, unit=None: network.ufw_by_hand(ports, unit, [HERE]))
    (tmp_path / "before.rules").write_text(STOCK.replace("COMMIT", line + "\nCOMMIT"))
    (tmp_path / "before6.rules").write_text(STOCK6)
    _, on, said = by_hand(tmp_path, [], FEW)
    assert not on and line in said


@pytest.mark.parametrize("lines", [
    ["-A ufw-before-input -p tcp --tcp-flags ALL NONE -j DROP"], ["-A ufw-before-input -p tcp --tcp-flags ALL ALL -j DROP"], ["-A ufw-before-input -p tcp --tcp-flags SYN,FIN SYN,FIN -j DROP"],
    ["-A ufw-before-input -p tcp -m tcp --tcp-flags FIN,ACK FIN -j DROP"], ["-A ufw-before-input -f -j DROP"], ["-A ufw-before-input -m pkttype --pkt-type broadcast -j DROP"],
    ["-A ufw-before-input -p tcp --dport 22 -j LOG --log-prefix \"-j DROP\""], ["-A ufw-before-input -p tcp --dport 22 -m recent --set"], ["-A ufw-before-input -p tcp --dport 22 -j ufw-logging-allow"],
    [":mine - [0:0]", "-A ufw-before-input -p tcp --dport 22 -j mine"], ["-A ufw-before-input -s 10.0.0.0/8 -j DROP", ":ufw-before-input - [0:0]"],                             # (emptied again)
    ["-A INPUT -s 10.0.0.0/8 -j DROP"], ["-A INPUT -j DROP"], ["-I INPUT 3 -j DROP"],                       # (after ufw's own chains, where the port's rule lets it in)
    ["-A ufw-before-output -j DROP"], ["-A ufw-before-input -s 10.9.0.2 -j RETURN"], ["-A ufw-before-output -j RETURN"], ["COMMIT", "*nat", "-A PREROUTING -j RETURN"],
    [":x - [0:0]", "-A ufw-before-input -j x", "-A x -j RETURN", "-A x -j DROP"], [":x - [0:0]", "-A ufw-before-input -g x", "-A ufw-before-input -j DROP", "-A x -s 10.0.0.0/8 -j ACCEPT"]])
def test_a_line_that_is_for_none_of_it_isnt(ufw, root, lines):  # noqa: F811
    write(root, "/etc/ufw/before.rules", STOCK.replace("COMMIT", "\n".join(lines) + "\nCOMMIT"))
    write(root, "/etc/ufw/before6.rules", STOCK6)
    s = ufw(rules=["allow 22/tcp"])
    r = request("ufw_enable", allow=["22/tcp"], used=[HERE])
    assert r["ok"] and s.ufw_active, r


@pytest.mark.parametrize("lines, named", [
    # `-A INPUT` comes after all of ufw's: one that lets it in there keeps nothing before it from turning it away
    (["-A INPUT -p tcp --dport 22 -j ACCEPT", "-A ufw-before-input -s 10.0.0.0/8 -j DROP"], [1]), (["-I INPUT -p tcp --dport 22 -j ACCEPT", "-A ufw-before-input -s 10.0.0.0/8 -j DROP"], []),
    (["-I INPUT 3 -p tcp --dport 22 -j ACCEPT", "-A ufw-before-input -s 10.0.0.0/8 -j DROP"], [1]), (["-I INPUT 2 -p tcp --dport 22 -j ACCEPT", "-A ufw-before-input -s 10.0.0.0/8 -j DROP"], []),
    # ufw may empty the chain for logging: what is in there is asked, or isn't
    (["-A ufw-before-logging-input -s 10.0.0.0/8 -j DROP"], [0]), (["-A ufw-before-logging-input -s 10.0.0.0/8 -j ACCEPT", "-A ufw-before-input -j DROP"], [1]),
    # --goto doesn't come back to the chain it left
    ([":x - [0:0]", "-A ufw-before-input -g x", "-A ufw-before-input -j ACCEPT", "-A x -s 10.0.0.0/8 -j DROP"], [3]),
    ([":x - [0:0]", ":y - [0:0]", "-A ufw-before-input -j y", "-A ufw-before-input -j DROP", "-A y -g x", "-A y -j ACCEPT", "-A x -s 10.9.0.0/16 -j DROP"], [3]),
    ([":x - [0:0]", "-A ufw-before-input -p tcp -m limit --limit 1/s -g x", "-A ufw-before-input -j DROP"], [1, 2]), ([":x - [0:0]", "-A ufw-before-input -g x", "-A ufw-before-input -j DROP"], [1]),
    # an option after what it does is one all the same
    (["-A ufw-before-input -p tcp -j ACCEPT --sport 1", "-A ufw-before-input -s 10.0.0.0/8 -j DROP"], [1]), (["-A ufw-before-input -p tcp -j NFQUEUE", "-A ufw-before-input -j DROP"], [0, 1]),
    # each table asks for itself
    (["COMMIT", "*mangle", "-A PREROUTING -j ACCEPT", "-A INPUT -s 10.0.0.0/8 -j DROP"], [3]), (["COMMIT", "*nat", "-A PREROUTING -p tcp -j ACCEPT", "-A PREROUTING -p tcp --dport 22 -j NETMAP --to 10.9.9.0/24"], [])])
def test_in_the_order_they_are_asked(ufw, root, lines, named):  # noqa: F811
    write(root, "/etc/ufw/before.rules", STOCK.replace("COMMIT", "\n".join(lines) + "\nCOMMIT"))
    write(root, "/etc/ufw/before6.rules", STOCK6)
    s = ufw(rules=["allow 22/tcp"])
    r = request("ufw_enable", allow=["22/tcp"], used=[HERE])
    assert r["ok"] is s.ufw_active is (not named)
    assert not named or "nothing was changed: " + "; ".join(f"{lines[n]} (in /etc/ufw/before.rules)" for n in named) + ". If" in r["error"]


@pytest.mark.parametrize("text, used, line", [
    ("\n".join([*NAT, "-A PREROUTING -p tcp --dport 22 -j DNAT --to-destination 10.0.0.9", "COMMIT"]), HERE, "-A PREROUTING -p tcp --dport 22 -j DNAT --to-destination 10.0.0.9"),
    ("*filter\n-A ufw-before-input -s 10.0.0.0/8 -j DROP\nCOMMIT\n", HERE, "-A ufw-before-input -s 10.0.0.0/8 -j DROP"), ("*filter\n-A ufw-after-input -s 10.0.0.0/8 -j DROP\nCOMMIT\n", HERE, ""),
    ("*nat\n-A PREROUTING -p tcp --dport 22 -j NETMAP --to 10.9.9.0/24\nCOMMIT\n", HERE, "-A PREROUTING -p tcp --dport 22 -j NETMAP --to 10.9.9.0/24"),
    ("*nat\n-A OUTPUT -p tcp --dport 443 -j REDIRECT --to-ports 9\nCOMMIT\n", OUT, "-A OUTPUT -p tcp --dport 443 -j REDIRECT --to-ports 9")])
def test_after_rules_is_loaded_before_ufws_own_rules_are(tmp_path, monkeypatch, ufw, root, text, used, line):  # noqa: F811
    import test_review_b15_ufw
    write(root, "/etc/ufw/before.rules", STOCK)
    write(root, "/etc/ufw/before6.rules", STOCK6)
    write(root, "/etc/ufw/after.rules", AFTER + text)
    s = ufw(rules=["allow 22/tcp"])
    r = request("ufw_enable", allow=["22/tcp"], used=[used])
    assert r["ok"] is s.ufw_active is (not line) and f"{line} (in /etc/ufw/after.rules). If" in r.get("error", " (in /etc/ufw/after.rules). If")
    monkeypatch.setattr(test_review_b15_ufw, "ufw_by_hand", lambda ports, unit=None: network.ufw_by_hand(ports, unit, [used]))
    for name, its in (("before.rules", STOCK), ("before6.rules", STOCK6), ("after.rules", AFTER + text)):
        (tmp_path / name).write_text(its)
    _, on, said = by_hand(tmp_path, [], FEW)
    assert on is (not line) and line in said


@pytest.mark.parametrize("script", ["before.init", "after.init"])
def test_a_script_ufw_runs_can_do_anything(tmp_path, monkeypatch, ufw, root, script):  # noqa: F811
    import test_review_b15_ufw
    write(root, f"/etc/ufw/{script}", "#!/bin/sh\niptables -I INPUT -j DROP\n")
    (tmp_path / script).write_text("#!/bin/sh\n")
    monkeypatch.setattr(test_review_b15_ufw, "ufw_by_hand", lambda ports, unit=None: network.ufw_by_hand(ports, unit, [HERE]))
    for mode in (0o755, 0o640):                     # (as it comes, it isn't run)
        (root / "etc/ufw" / script).chmod(mode)
        (tmp_path / script).chmod(mode)
        s = ufw(rules=["allow 22/tcp"])
        r = request("ufw_enable", allow=["22/tcp"], used=[HERE])
        assert r["ok"] is s.ufw_active is (mode == 0o640)
        assert r["ok"] or f"may turn away what this computer is used through now, so nothing was changed: /etc/ufw/{script} (a script it runs, which can add any rule). If" in r["error"]
        if mode == 0o755:
            _, on, said = by_hand(tmp_path, [], FEW)
            assert not on and f"/{script}\n" in said and "ufw runs the scripts above" in said


def test_by_hand_one_for_every_port_but_anothers_is_for_it(tmp_path, monkeypatch):
    import test_review_b15_ufw
    monkeypatch.setattr(test_review_b15_ufw, "ufw_by_hand", lambda ports, unit=None: network.ufw_by_hand(ports, unit, [HERE]))
    (tmp_path / "before.rules").write_text(STOCK + "*nat\n-A PREROUTING -p tcp ! --dport 80 -j REDIRECT --to-ports 9999\nCOMMIT\n")
    _, on, said = by_hand(tmp_path, [], FEW)
    assert not on and said.count("! --dport 80 -j REDIRECT") == 1


# ------------------------------------------------------------------ ufw: a port that is let in for some alone

LAN = "allow from 10.0.0.0/8 to any port 22 proto tcp"


@pytest.mark.parametrize("rules, used, says", [
    ([LAN], [HERE], ""), ([LAN], [], ""), (["allow in on eth0 to any port 22 proto tcp"], [HERE], ""), (["limit from 10.0.0.2 to any port 22"], [HERE], ""),
    ([LAN], [V6], "none of ufw's rules lets in what this computer is used through now (22/tcp), so nothing was changed. Let it in first: sudo ufw prepend allow from 2001:db8::2 to any port 22 proto tcp"),
    (["allow from 10.9.0.0/16 to any port 22 proto tcp"], [HERE], "none of ufw's rules lets in what this computer is used through now (22/tcp), so nothing was changed. Let it in first: "
     "sudo ufw prepend allow from 10.0.0.2 to any port 22 proto tcp"),
    ([LAN], [UNTOLD], "none of ufw's rules is sure to let in what this computer is used through now (22/tcp), so nothing was changed. Let it in first: sudo ufw prepend allow from ADDRESS to any port 22 "
     "proto tcp (with the address you connect from in place of ADDRESS; or, for everyone: sudo ufw allow 22/tcp, and choose this again). Once it is, or if it was already, turn ufw on yourself: "
     "sudo ufw allow 80/tcp && sudo ufw enable")])
def test_what_was_kept_to_some_isnt_opened_to_all(ufw, root, rules, used, says):  # noqa: F811
    """SSH let in from the home network alone, ufw off for now: turned on again by the app, it was open to everyone."""
    write(root, "/etc/default/ufw", "IPV6=yes\n")
    s = ufw(rules=rules)
    r = request("ufw_enable", allow=["22/tcp", "80/tcp"], used=used)
    assert r["ok"] is s.ufw_active is (not says)
    if says:
        assert r["error"] == says and s.rules == [f"ufw {x}" for x in rules]
    else:
        assert s.rules == [*(f"ufw {x}" for x in rules), "ufw allow 80/tcp"] and r["result"]["warnings"] == [
            "22/tcp is let in only for those your own rules name: they keep it closed for everyone else, and were left as they are"]


@pytest.mark.parametrize("rules, used, sure, take_out", [
    (["allow from 192.168.1.0/24 to any port 3389 proto tcp", "deny 3389/tcp"], RDP, False, False), (["deny 3389/tcp"], RDP, None, None), (["deny from 10.0.0.0/8", "allow 3389/tcp"], RDP, False, True),
    ([LAN, "deny 22/tcp"], V6, True, False), ([LAN, "deny from 2001:db8::/32"], V6, True, True)])
def test_the_rule_that_keeps_it_to_some_isnt_to_be_taken_out(ufw, root, rules, used, sure, take_out):  # noqa: F811
    """"or take the rule out": the port was then let in for everyone. And one the address may be let in before doesn't "block" it."""
    write(root, "/etc/default/ufw", "IPV6=yes\n")
    ufw(rules=rules)
    said = request("ufw_enable", allow=[used["port"]], used=[used])["error"]
    if sure is None:                                # (kept closed for all: nobody was let in by a rule of the user's)
        assert "remove the rule first: sudo ufw delete deny 3389/tcp" in said
        return
    assert ("ufw has a rule of yours that blocks what" in said) is sure and ("ufw has a rule of yours that may block what" in said) is (not sure)
    assert ("take the rule out: " in said) is take_out and "let it in before that rule: sudo ufw prepend allow from " in said


def test_two_at_one_port(ufw, root):  # noqa: F811
    """What let the second one in took the place of what let the first one in, and that one was cut."""
    write(root, "/etc/default/ufw", "IPV6=yes\n")
    ufw(rules=["allow from 10.9.0.0/16 to any port 22 proto tcp"])
    said = request("ufw_enable", allow=["22/tcp"], used=[HERE, V6, {**HERE, "from": "10.0.0.3"}])["error"]
    assert said == "none of ufw's rules lets in what this computer is used through now (22/tcp), so nothing was changed. Let it in first: " + " && ".join(
        f"sudo ufw prepend allow from {a} to any port 22 proto tcp" for a in ("10.0.0.2", "2001:db8::2", "10.0.0.3"))


def test_by_hand_it_isnt_either(tmp_path):
    for n, (rule, stops) in enumerate(((LAN, True), ("limit in on eth0 to any port 22", True), ("allow from 10.0.0.0/8 to any port 2222 proto tcp", False), ("allow from 10.0.0.0/8", False),
                                       ("allow out to 10.0.0.1 port 22 proto tcp", False))):
        (tmp_path / str(n)).mkdir()
        rules, on, said = by_hand(tmp_path / str(n), [f"ufw {rule}"], [*FEW, "22/tcp"])
        assert on is (not stops) and ("the rules above let 22/tcp in for some alone, or may: letting it in here would open it to all." in said) is stops
        assert not stops or rules == [f"ufw {rule}"] and f"ufw {rule}\nNothing was changed" in said


# ------------------------------------------------------------------ firewalld: the zone a connection comes by

NONE = '<zone>{}</zone>'
FROM_LAN = '<rule family="ipv4"><source address="10.0.0.0/8"/><service name="ssh"/><accept/></rule>'
SENT = '<forward-port port="22" protocol="tcp" to-addr="10.0.0.9"/>'
HOME = {**CARD, **nm("home", active=f"{UUID}:802-3-ethernet:eth0\n")}
INTERNAL = {f"{MINE}internal.xml": '<zone><source address="10.0.0.0/8"/><service name="ssh"/></zone>'}


@pytest.mark.parametrize("files, commands", [
    ({f"{MINE}public.xml": NONE.format(FROM_LAN)}, KNOWN), ({f"{MINE}public.xml": NONE.format(""), **INTERNAL}, KNOWN), ({f"{MINE}public.xml": NONE.format("")}, HOME),
    ({"/etc/firewalld/firewalld.conf": "DefaultZone=drop\n", f"{MINE}trusted.xml": '<zone target="ACCEPT"><source address="10.0.0.0/8"/></zone>'}, KNOWN),
    ({f"{MINE}public.xml": NONE.format(SENT)}, HOME), ({f"{MINE}public.xml": ZONE.format(AWAY)}, HOME), ({f"{MINE}public.xml": NONE.format(FROM_LAN.replace("<service name=\"ssh\"/>", ""))}, KNOWN),
    ({f"{MINE}public.xml": NONE.format(FROM_LAN.replace("<accept/>", "<log/><accept/>").replace("<service name=\"ssh\"/>", '<port port="20-25" protocol="tcp"/>'))}, KNOWN),
    # the network it comes from is asked before the card
    ({f"{MINE}public.xml": NONE.format(""), f"{MINE}drop.xml": '<zone target="DROP"><interface name="eth0"/></zone>', **INTERNAL}, HOME),
    # without NetworkManager, the files say which zone a card is in
    ({f"{MINE}public.xml": NONE.format(""), f"{MINE}home.xml": '<zone><interface name="eth0"/><service name="ssh"/></zone>'}, CARD),
    ({f"{MINE}public.xml": ZONE.format('<rule><protocol value="icmp"/><drop/></rule>')}, KNOWN)])
def test_a_connection_that_is_let_in_where_it_comes_by(firewalld, files, commands):  # noqa: F811
    """SSH kept to the home network, by a rule or a zone of its own: refused, and the command given let it in for everyone, or took out where another card's zone sends it on to."""
    assert firewalld(files, commands) == ("", [])


ONE = OFFLINE + "--zone=public " + RICH.format("10.0.0.2")


@pytest.mark.parametrize("files, commands, env, last", [
    # not sure to be let in, and let in for some: for that address alone, never for all
    ({f"{MINE}public.xml": NONE.format(FROM_LAN)}, {}, {"SSH_TTY": "/dev/pts/0"}, ONE.replace("10.0.0.2", "ADDRESS")), ({f"{MINE}public.xml": NONE.format(FROM_LAN.replace("10.0", "10.9").replace("/8", "/16"))}, KNOWN, SSH, ONE),
    ({f"{MINE}public.xml": NONE.format(FROM_LAN.replace("<accept/>", '<accept><limit value="10/m"/></accept>'))}, KNOWN, SSH, ONE),
    ({f"{MINE}public.xml": NONE.format(FROM_LAN.replace('<source address="10.0.0.0/8"/>', '<source ipset="mine"/>'))}, KNOWN, SSH, ONE),
    ({f"{MINE}public.xml": NONE.format(FROM_LAN.replace('<service name="ssh"/>', '<service name="ssh"/><destination address="10.0.0.7"/>') + FROM_LAN.replace("10.0", "10.9").replace("/8", "/16"))}, KNOWN, SSH, ONE),
    ({f"{MINE}public.xml": NONE.format("")}, nm("home"), SSH, ONE), ({f"{MINE}public.xml": NONE.format(""), **INTERNAL}, {}, {"SSH_TTY": "/dev/pts/0"}, ONE.replace("10.0.0.2", "ADDRESS")),
    ({f"{MINE}public.xml": NONE.format(""), "/etc/firewalld/policies/in.xml": f'<policy target="CONTINUE"><ingress-zone name="ANY"/><egress-zone name="HOST"/>{FROM_LAN}</policy>'}, KNOWN, SSH, ONE),
    ({f"{MINE}public.xml": NONE.format(""), "/etc/firewalld/policies/in.xml": '<policy target="CONTINUE"><ingress-zone name="home"/><egress-zone name="HOST"/><service name="ssh"/></policy>'}, KNOWN, SSH, ONE),
    # nobody is let in: as it was
    ({f"{MINE}public.xml": NONE.format("")}, KNOWN, SSH, OFFLINE + "--add-port=22/tcp"), ({f"{MINE}public.xml": NONE.format(FROM_LAN.replace("ssh", "http"))}, KNOWN, SSH, OFFLINE + "--add-port=22/tcp"),
    # another version of IP
    ({f"{MINE}public.xml": NONE.format(FROM_LAN)}, {}, {"SSH_CONNECTION": "2001:db8::2 5000 2001:db8::1 22"}, ONE.replace("10.0.0.2", "2001:db8::2").replace("ipv4", "ipv6"))])
def test_what_is_kept_to_some_is_let_in_for_one_more_alone(firewalld, files, commands, env, last):  # noqa: F811
    said, cmds = firewalld({"/usr/lib/firewalld/services/http.xml": '<service><port port="80" protocol="tcp"/></service>', **files}, commands, env=env)
    assert "firewalld's default zone, public, doesn't let 22/tcp in" in said and cmds[-1].split(" && ")[0] == last and "--add-port" not in cmds[-1].replace("--add-port" * ("--add-port" in last), "")
    assert ("let the address you connect from in there" in said) is ("rich" in last)


def test_no_rule_helps_against_a_direct_one(firewalld):  # noqa: F811
    """"Let it in first with the commands below, then start firewalld with them", over a direct rule that turns it away before any of them is asked."""
    direct = {"/etc/firewalld/direct.xml": DIRECT.format("DROP")}
    for files, step in ((NONE.format(""), OFFLINE + "--add-port=22/tcp"), (ZONE.format(AWAY), ONE)):
        said, cmds = firewalld({f"{MINE}public.xml": files, **direct}, KNOWN)
        assert "That doesn't help against its direct rules, which it asks first: look at those before that with the commands below, and take out what is about yours." in said
        assert cmds[-1] == f"{step} && {START}" and "sudo cat /etc/firewalld/direct.xml" in cmds[-2] + cmds[-3]
    assert "That doesn't help" not in firewalld(direct, KNOWN)[0] and "Look first with the commands below" in firewalld(direct, KNOWN)[0]


def test_a_card_in_two_minds(firewalld):  # noqa: F811
    """NetworkManager gives the card's connection no zone, and firewalld's files one: it can be either."""
    both = {f"{MINE}drop.xml": '<zone target="DROP"><interface name="eth0"/></zone>'}
    assert "the zone drop is for some networks" in firewalld(both, KNOWN)[0]
    said, cmds = firewalld({**both, f"{MINE}public.xml": NONE.format("")}, KNOWN)
    assert "public, doesn't let 22/tcp in" in said and "the zone drop is for" in said and cmds[-1].startswith(OFFLINE + "--add-port=22/tcp && " + OFFLINE + "--zone=drop ")
    # one connection by each of two cards: each is looked at by its own
    ways = {**listed({UUID: ("802-3-ethernet", "home")}, {UUID: "eth0"}), **CARD}
    assert firewalld({f"{MINE}public.xml": NONE.format("")}, ways) == ("", [])
