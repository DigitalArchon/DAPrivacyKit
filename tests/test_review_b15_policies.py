# SPDX-License-Identifier: GPL-3.0-or-later
"""The firewall's guide says what ufw's own settings will do: what they block by default, in and out, and over IPv6, for the connection
this machine is used through (the review of 2a4b87b, 6 and 9). Tried against ufw 0.36.2 (the notes)."""
from __future__ import annotations

import os
import subprocess
from functools import partial

import pytest

from daprivacyscanner.checks.guides import network
from daprivacyscanner.helper import shell_setting
from daprivacyscanner.host import CommandResult
from daprivacyscanner.network import Listener
from test_review_b14_helper import request, write
from test_review_b15_helper import root, ufw  # noqa: F401 - fixtures
from test_review_b15_ufw import POLICIES, by_hand, user6

WEB = Listener("tcp", "0.0.0.0", 8080, "web")


def policies(incoming='"DROP"', outgoing='"ACCEPT"', ipv6="yes"):
    return f"IPV6={ipv6}\nDEFAULT_INPUT_POLICY={incoming}\nDEFAULT_OUTPUT_POLICY={outgoing}\nDEFAULT_FORWARD_POLICY=\"DROP\"\n"


@pytest.fixture
def options(cat, tmp_path, monkeypatch):
    def build_it(default, listeners, env=None, conf="ENABLED=no\n", procs=(), addresses="", more=None, commands=None, tunnel=""):
        from conftest import make_host
        from daprivacyscanner.checks import guides
        from fakes import FakeSystem
        from test_guides import build, rooted
        files = {**(more or {}), **({f"/sys/class/net/{tunnel}/uevent": "DEVTYPE=wireguard\n"} if tunnel else {}), "/etc/ufw/ufw.conf": conf, **({} if default is None else {"/etc/default/ufw": default})}
        host = rooted(make_host(tmp_path, files=files, env=env or {}, commands={("ip", "-o", "addr", "show"): addresses, **(commands or {})}), FakeSystem({"ufw.service": ["enabled", "active"]}), monkeypatch)
        if SHOW in (commands or {}):                    # asked of systemd, which the fake one answers else
            real = host.runner.handlers["systemctl"]
            host.runner.handlers["systemctl"] = lambda argv, *a, **k: CommandResult(SHOW, 0, commands[SHOW]) if tuple(argv) == SHOW else real(argv, *a, **k)
        if procs:
            monkeypatch.setattr(guides, "processes", lambda host, own=False: {p: [1] for p in procs})
        step = next(s for s in build(cat, host, "net.firewall_off", listeners=listeners).steps if s.title == "Turn on ufw")
        for o in step.options:
            assert o.plan.blockers == step.options[0].plan.blockers
        return step, " ".join(step.options[0].plan.side_effects), " ".join(step.options[0].plan.blockers)
    return build_it


def started(name="xrdp", after=True, args=("/usr/sbin/xrdp", "--nodaemon")):
    """A server of this name in /proc, started after what the test writes, or before it."""
    return {"/proc/stat": f"cpu 1 2 3\nbtime {4102444800 if after else 1000000000}\n", "/proc/90/comm": f"{name}\n", "/proc/90/cmdline": "\0".join([*args, ""]),
            "/proc/90/stat": f"90 ({name}) S 1 90 90 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 5000 1000 200\n"}


# ------------------------------------------------------------------ 6. the version of IP a session came over

XRDP, V6 = {"XRDP_SESSION": "1"}, "[2001:db8::1]"


@pytest.mark.parametrize("env, address, port, name", [
    (XRDP, V6, 3389, "xrdp"), (XRDP, "[::]", 3389, "xrdp"), ({"SSH_TTY": "/dev/pts/0"}, V6, 22, "sshd"), ({"SSH_TTY": "/dev/pts/0"}, "[::]", 22, ""),
    ({"SSH_CLIENT": "2001:db8::2 5000 22"}, "0.0.0.0", 22, "sshd")])
@pytest.mark.parametrize("ipv6", ["no", "$MINE"])
def test_a_session_over_ipv6_alone_isnt_cut(options, env, address, port, name, ipv6):
    for more in ([], [Listener("tcp", "0.0.0.0", p) for p in range(8000, 8030)]):
        step, said, why = options(policies(ipv6=ipv6), [Listener("tcp", address, port, name), *more], env)
        assert "You are connected over IPv6" in why and "isn't cut" not in said and not step.commands and "the commands below" not in said + why
    step, said, why = options(policies(), [Listener("tcp", address, port, name)], env)
    assert not why and "isn't cut" in said and "IPv6" not in said


@pytest.mark.parametrize("env, listeners, sure", [
    (XRDP, [("0.0.0.0", 3389, "xrdp")], True), (XRDP, [("*", 3389, "xrdp")], False), (XRDP, [("0.0.0.0", 3389, "xrdp"), ("[::]", 3389, "xrdp")], False),
    ({"SSH_TTY": "/dev/pts/0"}, [("0.0.0.0", 22, "")], True),
    ({"SSH_CLIENT": "::1 5000 22"}, [("*", 22, "")], False), ({"SSH_CLIENT": "127.0.0.1 5000 22"}, [("*", 22, "")], False),
    ({"SSH_TTY": "/dev/pts/0"}, [("[::ffff:10.0.0.1]", 22, "")], True), ({"SSH_CLIENT": "10.0.0.2 5000 22"}, [("*", 22, "")], True),
    ({"SSH_CLIENT": "::FFFF:10.0.0.2 5000 22"}, [("[::]", 22, "")], True)])
def test_one_that_may_be_over_ipv6_is_promised_nothing(options, env, listeners, sure):
    """Told by the other end's address, else by what listens; where it could be either, that is said."""
    _, said, why = options(policies(ipv6="no"), [Listener("tcp", a, p, n) for a, p, n in listeners], env)
    assert not why and ("so the connection isn't cut" in said) is sure and ("If you are connected over IPv6" in said) is (not sure)
    _, said, why = options(policies(), [Listener("tcp", a, p, n) for a, p, n in listeners], env)
    itself = env.get("SSH_CLIENT", "").startswith(("::1 ", "127."))
    assert not why and ("so the connection isn't cut" in said) is (not itself) and ("by way of another program" in said) is itself


def test_a_remote_desktop_over_ipv6_alone(options):
    """Not this session's own, and cut all the same."""
    _, said, why = options(policies(ipv6="no"), [Listener("tcp", "[::]", 5900, "x11vnc")], procs=["x11vnc"])
    assert "takes connections over IPv6 alone for" in why and "isn't cut" not in said


@pytest.mark.parametrize("address", ["[::]", V6])
def test_what_is_reached_over_ipv6_alone_isnt_kept(options, address):
    """No rule lets it in: it was named among what is still allowed. One on this computer's own address, not on all, wasn't named at all."""
    v6 = Listener("tcp", address, 9000, "wiki")
    options = partial(options, addresses="2: eth0    inet6 2001:db8::1/64 scope global\n")
    step, _, _ = options(policies(ipv6="no"), [WEB, v6])
    assert [o.label for o in step.options] == ["Turn on ufw", f"Turn on ufw, still allowing {WEB.label()}"]
    for o in step.options:
        assert any("over IPv6 alone, and stop being reachable" in x and v6.label() in x and WEB.label() not in x for x in o.plan.side_effects)
        assert not o.recommended
    step, said, _ = options(policies(), [WEB, v6])
    assert v6.label() in step.options[1].label and "over IPv6 alone" not in said
    both = Listener("tcp", "0.0.0.0", 9000, "wiki")
    assert "9000/tcp" in options(policies(ipv6="no"), [WEB, v6, both])[0].options[1].label


# ------------------------------------------------------------------ 9. what ufw blocks by default

@pytest.mark.parametrize("value, blocks", [('"DROP"', True), ("DROP", True), ("'REJECT'", True), ("'ACCEPT'", False), ('"ACCEPT"', False), ("ACCEPT # mine", False),
                                           ("$OTHER", None), ("", None), ('"drop"', None), ("`cat x`", None), ('"ACCEPT', None)])
def test_what_comes_in(options, value, blocks):
    step, said, why = options(policies(incoming=value), [WEB])
    assert ("Incoming connections are blocked" in said) is (blocks is True) and ("set to ACCEPT" in said) is (blocks is False)
    assert ("Whether incoming connections are blocked" in said) is (blocks is None) and "utgoing" in said
    # (what it is there, ufw's own program can't read any but these, and then it doesn't start)
    assert ("ufw doesn't start here: DEFAULT_INPUT_POLICY" in why) is (value.strip('"').lower() not in ("drop", "accept")) and bool(why) is ("doesn't start" in why)
    assert (" These stop being reachable" in said) is (blocks is True) and ("Once you do, these" in said) is (blocks is False)
    assert ("If they are, these" in said) is (blocks is None)


@pytest.mark.parametrize("value, blocks", [('"DROP"', True), ("'REJECT'", True), ("DROP", True), ("'ACCEPT'", False), ("ACCEPT", False), ("$OTHER", None), ("", None)])
@pytest.mark.parametrize("ipv6", ["yes", "no"])
def test_what_goes_out(options, value, blocks, ipv6):
    ssh = {"SSH_CONNECTION": "10.0.0.2 5000 10.0.0.1 22"}
    _, said, why = options(policies(outgoing=value, ipv6=ipv6), [Listener("tcp", "0.0.0.0", 22)], ssh)
    assert ("are unaffected" in said) is (blocks is False) and ("outgoing policy blocks here" in said) is (blocks is True)
    assert ("are blocked too couldn't be told" in said) is (blocks is None) and ("sudo ufw default allow outgoing" in said) is (blocks is not False)
    starts = value.strip('"') in ("DROP", "ACCEPT")
    assert ("ufw doesn't start here: DEFAULT_OUTPUT_POLICY" in why) is (not starts) and bool(why) is (not starts) and (
        "so the connection isn't cut" in said) is (blocks is False and starts) and ("comes through a VPN" in said) is (blocks is not False and starts)


@pytest.mark.parametrize("value, cut", [('"DROP"', "blocks that"), ("$OTHER", "may block that"), ('"ACCEPT"', "")])
@pytest.mark.parametrize("many", [0, 30])
def test_a_relay_needs_what_goes_out(options, value, cut, many):
    step, said, why = options(policies(outgoing=value), [Listener("tcp", "0.0.0.0", p) for p in range(8000, 8000 + many)], procs=["anydesk"])
    assert (cut in why and "AnyDesk" in why and "sudo ufw default allow outgoing" in why) if cut else not why
    assert bool(step.commands) is (many > 20 and not cut) and (not cut or "the commands below" not in said + why)


def test_the_last_word_is_ufw_confs(options):
    """ufw's start script reads /etc/default/ufw, then ufw.conf."""
    _, said, _ = options(policies() + "DEFAULT_OUTPUT_POLICY=DROP\n", [WEB], conf="ENABLED=no\nDEFAULT_INPUT_POLICY=ACCEPT\nIPV6=no\n")
    assert "set to ACCEPT" in said and "outgoing policy blocks here" in said and "leave IPv6 out" in said and "put IPV6=yes in /etc/ufw/ufw.conf first" in said
    assert "(DEFAULT_OUTPUT_POLICY in /etc/default/ufw)" in said


def test_without_the_file_they_are_as_packaged(options, monkeypatch):
    _, said, _ = options(None, [WEB])
    assert "Incoming connections are blocked; outgoing ones are unaffected." in said and "IPv6" not in said


@pytest.mark.parametrize("which", ["/etc/default/ufw", "/etc/ufw/ufw.conf"])
def test_a_file_that_cant_be_read_says_nothing(options, monkeypatch, which):
    from daprivacyscanner.checks.guides import network as guide
    read = guide.read_text
    monkeypatch.setattr(guide, "read_text", lambda host, path, *a, **k: None if str(path).endswith(which) else read(host, path, *a, **k))
    _, said, _ = options(policies(), [WEB])
    assert "Whether incoming" in said and "Whether outgoing" in said and f"Whether ufw leaves IPv6 out couldn't be told from {which}" in said


SET = ["X=yes", 'X="yes"', "X='yes'", " X=yes", "\tX=yes  ", "export X=yes", "X=yes # no", "X=yes #X=no", "X=yes;", "X=yes; # no", "X=a#b", "X=y'e's", "X=", 'X=""', "X=no\nX=yes", "X=yes\nX=no",
       "#X=yes", " # X=yes", "XY=yes", "A_X=yes", "X=yes\nX=", 'Y="a b"', "X='a b'", 'X="a # b"', "Y=1 # X=2", "", "X=a-b.c:/d", "Y=X", 'Y="a $Z"\nX=yes', "X=yes\nY=$X", "X='$Y'"]
UNSURE = ["X=$Y", "X=`echo yes`", "X=$(echo yes)", "[ -z 1 ] || X=yes", "X=yes true", "X=yes; X=no", "X+=yes", "unset X", "X=y\\es", 'X="yes', "X=yes\r", "readonly X=yes", "if true; then X=no; fi",
          "X=~", "X=a&", 'X="a $Y"', "if false\nthen\nX=yes\nfi", "cat <<E\nX=yes\nE", "false &&\nX=yes", "return\nX=yes", "Y='a\nX=yes\n'", "Y=${X:=no}", "X=yes\nexport X=no Y=1"]


@pytest.mark.parametrize("text", SET + UNSURE)
def test_a_setting_is_what_a_shell_makes_of_it(tmp_path, text):
    (tmp_path / "f").write_text(text + "\n")
    shell = subprocess.run(["sh", "-c", f'. {tmp_path}/f 2>/dev/null; printf %s "$X"'], capture_output=True, text=True, timeout=10, env={"PATH": "/usr/bin:/bin"})
    said = shell_setting(text + "\n", "X")
    assert (said == shell.stdout) if text in SET and text != "X='$Y'" else (said is None)


@pytest.mark.parametrize("ipv6, both", [("yes", True), ('"YES"', True), ("'yes'", False), ("yes # on", False), ("yes\nIPV6='no'", False), ("Yes", False), ("no", False), ("no\nIPV6=yes", True), ("yes\nexport IPV6=no", False), ("no\n IPV6=yes", False)])
def test_by_hand_reads_it_as_ufw_does(tmp_path, ipv6, both):
    user6(tmp_path, [])
    rules, on, said = by_hand(tmp_path, ["ufw allow 22/tcp"], ["22/tcp", "80/tcp"], ipv6=ipv6)
    assert ("is for IPv4 alone" in said) is both is (not on)


def test_the_packages_own_settings_are_plain():
    assert [shell_setting(POLICIES, f"DEFAULT_{x}_POLICY") for x in ("INPUT", "OUTPUT", "FORWARD", "NONE")] == ["DROP", "ACCEPT", "DROP", ""]


# ------------------------------------------------------------------ the reviewer's of that round

def ufws_own(text):
    """backend.py's _get_defaults and use_ipv6, 0.36.2: whether it makes a rule for IPv6 too."""
    import re
    defaults, pat = {}, re.compile(r'^\w+="?[\w-]+"?')
    for line in text.splitlines(keepends=True):
        if pat.search(line):
            tmp = re.split(r"=", line.strip())
            defaults[tmp[0].lower()] = tmp[1].lower().strip("\"'")
    return "ipv6" in defaults and defaults["ipv6"] == "yes"


HALF = ["IPV6=yes # on", "IPV6='yes'", 'IPV6="yes" # x', "export IPV6=yes", " IPV6=yes", "IPV6=yes;", "IPV6=\nIPV6='yes'"]


@pytest.mark.parametrize("line, yes", [("IPV6=yes", True), ('IPV6="yes"', True), ("IPV6=YES", True), ("IPV6=yes  ", True), ("IPV6=no", False), ("IPV6=Yes", False), ("", False),
                                       ("IPV6=yes\nIPV6='no'", False), *((x, False) for x in HALF), ("IPV6=yes\nX=`y`", None), ("IPV6='yes'\nX=`y`", False)])
def test_ipv6_is_let_in_only_where_both_of_ufws_readers_say_yes(options, line, yes):
    """Its start script takes IPV6='yes' for a yes, and its own program doesn't: `ufw allow 22/tcp` made a rule for IPv4 alone, and IPv6
    was blocked, with "the connection isn't cut" to who was connected over it."""
    from daprivacyscanner.helper import ufw_ipv6
    text = POLICIES + line + "\n"
    assert ufw_ipv6(text) is yes and (yes is None or yes is (ufws_own(text) and shell_setting(text, "IPV6") in ("yes", "YES")))
    env = {"SSH_CONNECTION": "2001:db8::2 5000 2001:db8::1 22"}
    _, said, why = options(text, [Listener("tcp", "*", 22)], env)
    assert ("connected over IPv6 (SSH)" in why) is (yes is not True) and ("isn't cut" in said) is (yes is True)
    assert ("for IPv4 alone here" in said) is (line in HALF) and ("gets in or out" in said) is (yes is not True and line not in HALF)
    halfway = ufws_own(text) and shell_setting(text, "IPV6") not in ("yes", "YES", None)      # (IPV6=Yes: ERROR: Could not load logging rules)
    assert ("ufw doesn't start here: IPV6 isn't written in /etc/default/ufw" in why) is halfway is (line in ("IPV6=Yes", "IPV6=yes\nIPV6='no'"))


@pytest.mark.parametrize("line", ["IPV6=yes", *HALF])
def test_a_rule_for_ipv4_alone_is_refused_only_where_ufw_makes_others(ufw, root, line):  # noqa: F811
    """Else the advice was to make it again, which gives the same."""
    write(root, "/etc/default/ufw", POLICIES + line + "\n")
    user6(root / "etc/ufw", [])
    ufw(rules=["allow 22/tcp"])
    assert request("ufw_enable", allow=["22/tcp"])["ok"] is (line != "IPV6=yes")


WG, SSH4 = Listener("udp", "0.0.0.0", 51820), Listener("tcp", "0.0.0.0", 22)
ADDRESSES = "2: eth0    inet 10.0.0.1/24 scope global eth0\n3: wg0    inet 10.8.0.1/24 scope global wg0\n4: tailscale0    inet 100.64.0.1/32 scope global tailscale0\n"


@pytest.mark.parametrize("env, tunnel, wg, port, sure", [
    ("10.8.0.2 5000 10.8.0.1 22", "wg0", True, True, True), ("10.8.0.2 5000 10.8.0.1 22", "wg0", False, False, False),
    ("10.0.0.2 5000 10.0.0.1 22", "wg0", True, False, True), ("10.0.0.2 5000 10.0.0.1 22", "wg0", False, False, True), ("10.0.0.2 5000 10.0.0.1 22", "", True, False, True),
    ("10.8.0.2 5000 10.0.0.1 22", "wg0", True, True, True), ("10.8.0.2 5000 10.0.0.1 22", "wg0", False, False, False), ("10.9.0.2 5000 10.0.0.1 22", "wg0", False, False, False),
    ("100.64.0.2 5000 100.64.0.1 22", "tailscale0", False, False, True)])
def test_a_session_through_a_vpn_to_this_computer_needs_the_vpns_port(options, env, tunnel, wg, port, sure):
    """WireGuard's port was named nowhere, and the connection through it "isn't cut": it couldn't come back once the tunnel had gone quiet. One
    through it can be to the address on the home network, and where the way back can't be told, it may be one."""
    ways = {("ip", "route", "get", f"10.{n}.0.2"): f"10.{n}.0.2 dev {dev} src 10.0.0.1 uid 1000\n    cache\n" for n, dev in ((0, "eth0"), (8, "wg0"))}
    step, said, why = options(policies(), [SSH4, *([WG] if wg else [])], {"SSH_CONNECTION": env}, addresses=ADDRESSES, tunnel=tunnel, commands=ways)
    allow = step.options[0].plan.actions[0].args["allow"]
    assert not why and allow == ["22/tcp", *(["51820/udp"] if port else [])] and ("so the connection isn't cut" in said) is sure
    assert ("let its port in too" in said) is (not sure) and ("These stop being reachable: 51820/udp (WireGuard)." in said) is (wg and not port)


def test_the_vpn_this_computers_own_traffic_goes_out_by_can_be_a_way_in(options):
    """A network of one's own with a way out of it: others connect to this computer for it too."""
    route = {"ip -4 route get 1.1.1.1": "1.1.1.1 dev wg0 table 51820 src 10.0.0.2\n"}
    vnc = [Listener("tcp", "0.0.0.0", 5900, "x11vnc")]
    for commands in ({}, route):
        step, said, _ = options(policies(), vnc, procs=["x11vnc"], tunnel="wg0", commands=commands)
        assert "comes through a VPN (wg0)" in said and step.options[0].recommended                   # (not known to: no reason to advise against it)
    step, said, _ = options(policies(), [SSH4, WG], {"SSH_CONNECTION": "10.8.0.2 5000 10.8.0.1 22"}, addresses=ADDRESSES, tunnel="wg0", commands=route)
    assert step.options[0].plan.actions[0].args["allow"] == ["22/tcp", "51820/udp"] and "so the connection isn't cut" in said


WIRE, NET = "DEVTYPE=wireguard\n", "/sys/class/net/"
MORE = ADDRESSES + "5: tun0    inet 10.7.0.1/24 scope global tun0\n6: ppp0    inet 10.6.0.1/24 scope global ppp0\n7: tap0    inet 10.5.0.1/24 scope global tap0\n" \
    "8: wg1    inet 10.9.0.1/24 scope global wg1\n9: he0    inet6 2001:db8:9::1/64 scope global\n11: vnet0    inet6 fe80::1/64 scope link\n"


@pytest.mark.parametrize("client, files, listens, named", [
    ("10.9.0", {"wg0/uevent": WIRE, "wg1/uevent": WIRE}, [WG, Listener("udp", "0.0.0.0", 51821)], "wg1"),          # 51820 is one of the two's
    ("10.9.0", {"wg1/uevent": WIRE}, [Listener("udp", "0.0.0.0", 51821)], "wg1"), ("10.7.0", {"wg0/uevent": WIRE, "tun0/tun_flags": "0x1001\n"}, [WG, Listener("udp", "0.0.0.0", 1194)], "tun0"),
    ("10.5.0", {"tap0/tun_flags": "0x1002\n"}, [], "tap0"), ("10.6.0", {"ppp0/uevent": "DEVTYPE=ppp\n"}, [Listener("udp", "0.0.0.0", 1701)], "ppp0"),
    ("10.6.0", {"ppp0/type": "512\n"}, [], "ppp0"), ("10.0.0", {}, [Listener("udp", "0.0.0.0", 4500)], "IPsec"), ("2001:db8:9:", {"he0/type": "776\n"}, [], "he0"),
    ("10.0.0", {"wg0/uevent": WIRE, "tap0/tun_flags": "0x1002\n", "sit0/type": "776\n", "vnet0/tun_flags": "0x1002\n"}, [], "")])
def test_a_vpn_whose_port_isnt_known_is_promised_nothing(options, client, files, listens, named):
    """51820, or anything by WireGuard's name, was taken for the port of whichever VPN the session uses."""
    end, server = (f"{client}:2", f"{client}:1") if ":" in client else (f"{client}.2", f"{client}.1")
    dev = {"10.9.0": "wg1", "10.7.0": "tun0", "10.6.0": "ppp0", "10.5.0": "tap0", "10.0.0": "eth0"}.get(client, "he0")
    ways = {("ip", "route", "get", end): f"{end} dev {dev} src {server} uid 1000\n    cache\n"}
    ssh = Listener("tcp", "*", 22)
    step, said, why = options(policies(), [ssh, *listens], {"SSH_CONNECTION": f"{end} 5000 {server} 22"}, addresses=MORE, commands=ways, more={NET + k: v for k, v in files.items()})
    assert not why and ("so the connection isn't cut" in said) is (not named) and (f"through a VPN ({named}) can be cut off" in said) is bool(named)
    assert not (named and named != "IPsec") or not any(o.recommended for o in step.options)


def test_the_way_to_the_internet_by_ppp_is_no_vpn(options):
    """PPPoE: this computer dials it."""
    ways = {("ip", "route", "get", "198.51.100.2"): "198.51.100.2 dev ppp0 src 10.6.0.1\n", "ip -4 route get 1.1.1.1": "1.1.1.1 dev ppp0 src 10.6.0.1\n"}
    _, said, _ = options(policies(), [SSH4], {"SSH_CONNECTION": "198.51.100.2 5000 10.6.0.1 22"}, addresses=MORE, commands=ways, more={NET + "ppp0/type": "512\n"})
    assert "so the connection isn't cut" in said


@pytest.mark.parametrize("lets, listens, blocked", [("22", [SSH4, WG], True), ("51820", [SSH4, WG], False), ("22", [SSH4], False)])
def test_firewalld_lets_in_what_the_vpn_needs(cat, tmp_path, monkeypatch, lets, listens, blocked):
    """It was started, and advised, for who came through WireGuard, with its port closed in the default zone."""
    from conftest import make_host
    from fakes import FakeSystem
    from test_guides import build, rooted
    zone = f'<?xml version="1.0"?><zone><port protocol="tcp" port="22"/><port protocol="{"udp" if lets != "22" else "tcp"}" port="{lets}"/></zone>'
    files = {NET + "wg0/uevent": WIRE, "/usr/lib/systemd/system/firewalld.service": "", "/etc/firewalld/firewalld.conf": "DefaultZone=public\n", "/usr/lib/firewalld/zones/public.xml": zone}
    host = rooted(make_host(tmp_path, files=files, env={"SSH_CONNECTION": "10.8.0.2 5000 10.8.0.1 22"}, commands={("ip", "-o", "addr", "show"): ADDRESSES}),
                  FakeSystem({"firewalld.service": ["disabled", "inactive"]}), monkeypatch)
    step = build(cat, host, "net.firewall_off", listeners=listens).steps[0]
    plan = step.options[0].plan
    assert ("doesn't let 51820/udp in" in " ".join(plan.blockers)) is blocked is ("sudo firewall-offline-cmd --add-port=51820/udp && " + network.firewalld_start() in step.commands) is bool(plan.blockers)
    unsure = WG not in listens
    assert ("One that comes through a VPN (wg0) can be cut off" in " ".join(step.side_effects)) is unsure is (not step.options[0].recommended)


@pytest.mark.parametrize("ini, listens, procs, ports, unknown, through", [
    ("port=tcp://127.0.0.1:3389", [("127.0.0.1", 3389), ("0.0.0.0", 22)], ["xrdp", "sshd"], ["22/tcp"], False, True),
    ("port=tcp://.:3390", [("127.0.0.1", 3390), ("0.0.0.0", 22)], ["xrdp", "sshd-session"], ["22/tcp"], False, True),
    ("port=3389", [("127.0.0.1", 3389), ("0.0.0.0", 2222)], ["xrdp", "sshd"], [], True, True), ("port=3389", [("[::1]", 3389)], ["xrdp"], [], True, False),
    ("port=tcp6://:3390 tcp://.:3391", [("[::]", 3390), ("127.0.0.1", 3391)], ["xrdp", "sshd"], ["3390/tcp"], False, False),
    ("[Xvnc]\nport=-1", [("0.0.0.0", 3389)], ["xrdp"], ["3389/tcp"], False, False), ("port=3390\n[Old]\nport=5901", [("0.0.0.0", 3390), ("0.0.0.0", 5901)], ["xrdp"], ["3390/tcp"], False, False)])
def test_xrdp_on_this_computer_alone_is_reached_through_ssh(options, ini, listens, procs, ports, unknown, through):
    """Its port was let in, which nothing comes to from elsewhere, and SSH's named among what stops."""
    step, said, why = options(policies(), [Listener("tcp", a, p) for a, p in listens], XRDP, procs=["bash", *procs], more={"/etc/xrdp/xrdp.ini": f"[Globals]\n{ini}\n", **started()})
    assert step.options[0].plan.actions[0].args["allow"] == ports and ("couldn't be found" in why) is unknown is bool(why)
    assert ("so the connection isn't cut" in said) is (not unknown and not through) and ("one made that way isn't cut" in said) is (not unknown and through)


@pytest.mark.parametrize("ini, unknown", [("port=vsock://-1:3389", False), ("port=VSOCK://-1:3389 vsock://-1:3390\nuse_vsock=false", False), ("port=3389\nuse_vsock=true", False),
                                          ("port=3389\nuse_vsock=false", True), ("port=vsock://-1:3389 tcp://:3390", True), ("port=unix:///run/xrdp.socket", True), ("port=", True),
                                          ("port=tcp://:3389\nuse_vsock=true", True), ("bitmap_cache=true", True)])
def test_a_session_from_the_machine_a_virtual_one_runs_on_needs_no_port(options, ini, unknown):
    """Hyper-V's enhanced session: nothing of it is in `ss -tuln`, so "its port couldn't be found", and no firewall could be turned on."""
    step, said, why = options(policies(), [Listener("tcp", "0.0.0.0", 631)], XRDP, procs=["bash", "xrdp"], more={"/etc/xrdp/xrdp.ini": f"[Globals]\n{ini}\n", **started()})
    assert ("couldn't be found" in why) is unknown is bool(why) and step.options[0].plan.actions[0].args["allow"] == []


def test_xrdp_that_only_runs_here_stops_nothing(options):
    """Nobody comes in by it now, and on this computer alone nothing is to be let in for it."""
    step, said, why = options(policies(), [Listener("tcp", "127.0.0.1", 3389)], procs=["xrdp", "sshd"])
    assert not why and step.options[0].plan.actions[0].args["allow"] == [] and "isn't cut" not in said


OWN = "gnome-remote-de"


@pytest.mark.parametrize("running, listens, ports, unknown", [
    (["--system"], [("*", 3389, "")], ["3389/tcp"], False), (["--system", ""], [("*", 3389, ""), ("*", 3390, OWN)], ["3389/tcp", "3390/tcp"], False),
    (["--system", ""], [("*", 13389, ""), ("*", 3389, OWN)], ["3389/tcp"], True), (["--system", "--handover"], [("*", 13389, "")], [], True), (["--system"], [("*", 3399, "")], ["3399/tcp"], False),
    ([""], [("*", 3389, ""), ("*", 13389, OWN)], ["13389/tcp"], False)])
def test_gnomes_two_servers(options, monkeypatch, running, listens, ports, unknown):
    """The desktop's own and the system's Remote Login are one name in /proc, each on a port of its own: the second one's was closed."""
    proc = {f"/proc/{n}/{k}": v for n, how in enumerate(running, 700) for k, v in (("comm", OWN + "\n"), ("cmdline", f"/usr/libexec/gnome-remote-desktop-daemon\0{how}\0"))}
    step, said, why = options(policies(), [Listener("tcp", a, p, n) for a, p, n in listens], more=proc)
    assert step.options[0].plan.actions[0].args["allow"] == ports and ("couldn't be found" in why) is unknown is bool(why) and ("isn't cut" in said) is (not unknown)


def test_what_only_keeps_gnomes_settings_is_no_way_in(options, monkeypatch):
    from daprivacyscanner.checks import guides
    monkeypatch.setattr(guides, "processes", lambda host, own=False: set() if own else {OWN})
    more = {"/proc/700/comm": OWN + "\n", "/proc/700/cmdline": "/usr/libexec/gnome-remote-desktop-configuration-daemon\0"}
    step, said, why = options(policies(), [WEB], more=more)
    assert not why and "GNOME" not in said and step.options[0].plan.actions[0].args["allow"] == []


@pytest.mark.parametrize("listens", [[], [Listener("tcp", "0.0.0.0", 7070, "anydesk")], [Listener("tcp", "[::]", 7070, "anydesk")]])
def test_a_relays_own_connection_can_be_over_ipv6(options, listens):
    """It is one this computer made: what it listens on says nothing of it."""
    _, said, why = options(policies(ipv6="no"), listens, procs=["anydesk"])
    assert not why and "isn't cut" not in said and "connected over IPv6, which couldn't be told" in said
    _, said, why = options(policies(), listens, procs=["anydesk"])
    assert not why and "over IPv6" not in said


@pytest.mark.parametrize("procs, env, listens, files, ports, unknown", [
    (["krdpserver"], {}, [("0.0.0.0", 3389)], {}, ["3389/tcp"], False), (["krdpserver"], {}, [], {}, [], False), (["vino-server"], {}, [("*", 5900)], {}, ["5900/tcp"], False),
    (["x11vnc", "sshd"], {}, [("127.0.0.1", 5900), ("0.0.0.0", 22)], {}, ["22/tcp"], False), (["x11vnc", "sshd"], {}, [("127.0.0.1", 5900), ("0.0.0.0", 2222)], {}, ["22/tcp"], True),
    (["x11vnc"], {}, [("127.0.0.1", 5900)], {}, [], False), (["krfb", "sshd"], {}, [("127.0.0.1", 5900), ("0.0.0.0", 5900), ("0.0.0.0", 22)], {}, ["5900/tcp"], False),
    ([], {"XRDP_SESSION": "1"}, [("0.0.0.0", 5900), ("0.0.0.0", 3390)], {"/etc/xrdp/xrdp.ini": "[Globals]\nport=3390\n", **started()}, ["3390/tcp"], False),
    ([], {"SSH_TTY": "/dev/pts/0"}, [("0.0.0.0", 2222)], {}, ["22/tcp"], True), ([], {"SSH_TTY": "/dev/pts/0"}, [("0.0.0.0", 22)], {}, ["22/tcp"], False)])
def test_what_this_machine_is_used_through_is_known(options, procs, env, listens, files, ports, unknown):
    """KDE's own server wasn't known; one of VNC on loopback needs SSH's port; the port xrdp is set to comes before the usual one; and
    22 isn't SSH's where nothing listens on it."""
    step, said, why = options(policies(), [Listener("tcp", a, p) for a, p in listens], env, procs=["bash", *procs], more=files)
    assert step.options[0].plan.actions[0].args["allow"] == ports
    assert ("couldn't be found" in why) is unknown and bool(why) is unknown and ("isn't cut" in said) is (bool(ports) and not unknown)


def test_chromes_remote_desktop_is_a_relay(options):
    assert "Chrome Remote Desktop" in options(policies(outgoing='"DROP"'), [], procs=["remoting_me2me_"])[2]


def test_tailscales_own_ports_arent_opened_to_everyone(options):
    """It listens for its peers on its own addresses, and its own rules let in what comes over it."""
    mine = [Listener("tcp", "100.64.0.1", 41234), Listener("udp", "0.0.0.0", 41641), Listener("tcp", "0.0.0.0%tailscale0", 80)]
    step, said, _ = options(policies(), mine, addresses=ADDRESSES, tunnel="tailscale0")
    assert [(o.label, o.recommended) for o in step.options] == [("Turn on ufw", True)] and "stop being reachable" not in said
    step, _, _ = options(policies(), [*mine, Listener("tcp", "10.0.0.1", 41234)], addresses=ADDRESSES, tunnel="tailscale0")
    assert "41234/tcp on 10.0.0.1" in step.options[1].label


def test_what_containers_publish_isnt_said_to_stop(options):
    """Docker lets it in before ufw is asked (net.docker_bypass)."""
    step, said, _ = options(policies(), [WEB, Listener("tcp", "0.0.0.0", 9000, "docker-proxy")])
    assert "stop being reachable: 8080/tcp (web server, web)." in said and "stays reachable, whatever ufw blocks: 9000/tcp" in said
    assert step.options[1].plan.actions[0].args["allow"] == ["8080/tcp"]


def test_a_listed_port_of_a_container_whose_program_isnt_named(options, monkeypatch):
    from daprivacyscanner.checks.guides import network as guide
    from daprivacyscanner.checks.network import Published
    for ports, says in (({Published("tcp", 8080, "0.0.0.0")}, "stays reachable"), (None, "may stay reachable"), (set(), "")):
        monkeypatch.setattr(guide, "docker_published", lambda host, ports=ports: ports)
        _, said, _ = options(policies(), [Listener("tcp", "0.0.0.0", 8080)])
        assert (says in said) and ("These stop being reachable" in said) is (not ports) and ("reachable, whatever ufw" in said) is (ports != set())


HERE = "2: eth0    inet 10.0.0.1/24 scope global eth0\n3: eth1    inet 10.1.0.1/24 scope global eth1\n4: eth0    inet6 2001:db8::1/64 scope global\n"


@pytest.mark.parametrize("ps, listens, stays, stops", [
    ("127.0.0.1:8080->80/tcp", [("tcp", "10.0.0.1")], None, " on 10.0.0.1"), ("0.0.0.0:8080->80/udp", [("tcp", "0.0.0.0")], None, ""), ("0.0.0.0:8080->80/tcp", [("tcp", "0.0.0.0")], "", None),
    ("0.0.0.0:8080->80/tcp, [::]:8080->80/tcp", [("tcp", "0.0.0.0"), ("tcp", "[::]")], "", None), ("0.0.0.0:8080->80/tcp, :::8080->80/tcp", [("tcp", "*")], "", None),
    ("0.0.0.0:8080->80/tcp", [("tcp", "0.0.0.0"), ("tcp", "[::]")], "", ""), ("0.0.0.0:8080->80/tcp", [("tcp", "*")], "", ""),
    ("10.0.0.1:8080->80/tcp", [("tcp", "10.0.0.1")], " on 10.0.0.1", None), ("0.0.0.0:8000-8100->8000-8100/tcp", [("tcp", "10.1.0.1")], " on 10.1.0.1", None),
    ("10.0.0.1:8080->80/tcp", [("tcp", "10.0.0.1"), ("tcp", "10.1.0.1")], " on 10.0.0.1", " on 10.1.0.1"),
    ("10.0.0.1:8080->80/tcp", [("tcp", "10.1.0.1"), ("tcp", "10.0.0.1")], " on 10.0.0.1", " on 10.1.0.1"),
    ("[2001:db8::1]:8080->80/tcp", [("tcp", "[2001:db8::1]")], " on 2001:db8::1", None), ("80/tcp", [("tcp", "0.0.0.0")], None, "")])
def test_a_containers_port_is_one_on_an_address(cat, options, monkeypatch, tmp_path, ps, listens, stays, stops):
    """The user's own service on another address, or by the other protocol, was said to stay reachable: ufw closes it. And with one of each at the
    same port, the container's was said to be closed: each is said, at its own address, in both places that ask."""
    from daprivacyscanner.checks import network as checks
    monkeypatch.setattr(checks, "installed", lambda host, name: name == "docker")
    monkeypatch.setattr(checks.DockerBypass, "_podman", staticmethod(lambda host: False))
    monkeypatch.setattr(checks.DockerBypass, "_docker_running", staticmethod(lambda host: True))
    command = ("docker", "-H", "unix:///run/docker.sock", "ps", "--format", "{{.Ports}}")
    step, said, _ = options(policies(), [Listener(p, a, 8080) for p, a in listens], addresses=HERE, commands={command: ps + "\n"})
    label = "8080/tcp (web server)"
    assert ("stays reachable" in said) is (stays is not None) and (stays is None or f"stays reachable, whatever ufw blocks: {label}{stays}." in said)
    assert ("stop being reachable" in said) is (stops is not None) and (stops is None or f"stop being reachable: {label}{stops}." in said)
    assert len(step.options) == (1 if stops is None else 2)
    # and with ufw on, and nothing let in: one that is open to others at any address isn't "blocked"
    from conftest import detect, ev, make_host, make_scan
    from daprivacyscanner import network as net
    from daprivacyscanner.context import ContextValue
    rules = net.parse_ufw_status("Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n")
    monkeypatch.setattr(checks, "firewall_rules", lambda scan: ("ufw", rules, ""))
    scan = make_scan(make_host(tmp_path / "on", commands={("ip", "-o", "addr", "show"): HERE, command: ps + "\n"}))
    scan.context.listeners = [Listener(p, a, 8080) for p, a in listens]
    scan.context.values["exposed_services"] = ContextValue("exposed_services", True, [], "")
    out = detect(cat, "net.exposed_services", scan)
    assert (out.status == "fail") is (stays is not None) and ev(out)["Blocked by ufw"] == (f"{label}{stops}" if stays is None else "none")
    assert stays is None or ev(out)["Published by Docker, past the firewall"] == label + stays


def test_the_port_a_container_has_for_a_vpn_of_its_own_isnt_this_computers(options, monkeypatch):
    """wg0 is on 51821 and WireGuard in a container on 51820: that one was let in, and "the connection isn't cut". Not known where they can't be listed."""
    from daprivacyscanner.checks.guides import network as guide
    from daprivacyscanner.checks.network import Published
    ways = {("ip", "route", "get", "10.8.0.2"): "10.8.0.2 dev wg0 src 10.8.0.1 uid 1000\n"}
    for ports, allow in (({Published("udp", 51820, "0.0.0.0")}, ["22/tcp"]), (None, ["22/tcp", "51820/udp"])):
        monkeypatch.setattr(guide, "docker_published", lambda host, ports=ports: ports)
        step, said, _ = options(policies(), [SSH4, WG, Listener("udp", "0.0.0.0", 51821)], {"SSH_CONNECTION": "10.8.0.2 5000 10.8.0.1 22"}, addresses=ADDRESSES, tunnel="wg0", commands=ways)
        assert step.options[0].plan.actions[0].args["allow"] == allow and "through a VPN (wg0) can be cut off" in said and "so the connection isn't cut" not in said
        assert not any(o.recommended for o in step.options)


@pytest.mark.parametrize("client, server", [("127.0.0.1", "127.0.0.1"), ("::1", "::1"), ("::ffff:127.0.0.1", "::ffff:127.0.0.1"), ("10.0.0.1", "10.0.0.1"),
                                            ("10.8.0.1", "10.8.0.1"), ("10.0.0.1", "10.8.0.1"), ("2001:db8::1", "2001:db8::1")])
@pytest.mark.parametrize("tunnel, ipv6", [("", "yes"), ("wg0", "yes"), ("", "no")])
def test_a_session_by_way_of_a_program_here_is_promised_nothing(options, client, server, tunnel, ipv6):
    """sslh takes SSH at 443 and passes it on: 22 was let in, 443 closed, and "the connection isn't cut". Nor where SSH's server listens on
    the VPN's address alone; and how that program is reached, over IPv4 or IPv6, isn't how it passes it on."""
    ways = {("ip", "route", "get", a): f"local {a} dev lo src {a} uid 1000\n    cache <local>\n" for a in ("10.0.0.1", "10.8.0.1", "2001:db8::1")}
    step, said, why = options(policies(ipv6=ipv6), [Listener("tcp", "*", 22), Listener("tcp", "0.0.0.0", 443)], {"SSH_CONNECTION": f"{client} 5000 {server} 22"}, addresses=ADDRESSES, tunnel=tunnel, commands=ways)
    assert not why and "so the connection isn't cut" not in said and "SSH is used from this computer itself, by way of another program" in said
    assert "These stop being reachable: 443/tcp" in said and not any(o.recommended for o in step.options) and ("through a VPN (wg0)" in said) is bool(tunnel)


# ------------------------------------------------------------------ what the readers of these fixes found (2026-12-30)

@pytest.mark.parametrize("mode, listens, unknown", [(0o644, [3389, 3390], False), (0, [3389, 3390], True), (0, [3389], True), (0, [], True)])
def test_xrdps_settings_that_cant_be_read_give_no_port(options, monkeypatch, mode, listens, unknown):
    """Root's and xrdp's own to read: 3389 was taken for its port, let in, and the connection said not to be cut."""
    from daprivacyscanner.checks import guides
    if os.geteuid() == 0:
        pytest.skip("root reads it")
    real = guides._xrdp_ports
    monkeypatch.setattr(guides, "_xrdp_ports", lambda scan: scan.host.sys_path("/etc/xrdp/xrdp.ini").chmod(mode) or real(scan))
    step, said, why = options(policies(), [Listener("tcp", "0.0.0.0", p) for p in listens], XRDP, procs=["xrdp"],
                              more={"/etc/xrdp/xrdp.ini": "[Globals]\nport=3390\n", **started()})
    assert ("couldn't be found" in why) is unknown is bool(why) and ("isn't cut" in said) is (not unknown)
    if mode:
        assert step.options[0].plan.actions[0].args["allow"] == ["3390/tcp"]


SHOW = ("systemctl", "show", "--property=ActiveState,MainPID,ReloadResult,StateChangeTimestamp", "--timestamp=us+utc", "ssh.service", "sshd.service")
NONE = "ActiveState=inactive\nStateChangeTimestamp=\nMainPID=0\nReloadResult=success\n"


def unit(pid=90, state="active", when="Fri 2100-01-01 00:00:00.000001 UTC", went="success"):
    return f"ActiveState={state}\nStateChangeTimestamp={when}\nMainPID={pid}\nReloadResult={went}\n"


@pytest.mark.parametrize("others, after, says, unknown", [
    ([], True, None, False), ([], False, None, False),                              # nothing else listens that could be SSH's: it is at 22
    ([8080], True, None, False), ([8080], False, None, True),
    # reloaded since, as the app does when it turns password logins off: the same process, with the settings as they are
    ([8080], False, unit() + "\n" + NONE, False), ([8080], False, NONE + "\n" + unit(), False), ([8080], False, unit() + "\n" + unit(), False),
    ([8080], False, unit(when="Mon 2001-01-01 00:00:00.000001 UTC"), True),         # but not since these were written
    ([8080], False, unit(pid=91), True), ([8080], False, unit(state="failed"), True), ([8080], False, unit(went="exit-code"), True), ([8080], False, NONE + "\n" + NONE, True),
    ([8080], False, unit(when=""), True), ([8080], False, unit(when="nonsense"), True), ([8080], False, "nonsense\n\n=\n", True)])
@pytest.mark.parametrize("what", ["vnc", "xrdp"])
def test_ssh_that_was_told_to_read_its_settings_again_has_them(options, others, after, says, unknown, what):
    """The app's own option for keys alone has SSH's server reload: the firewall was then refused to who uses VNC through SSH."""
    more = {"/etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\n", "/etc/ssh/sshd_config.d/10-daprivacyscanner.conf": "PasswordAuthentication no\n",
            "/etc/xrdp/xrdp.ini": "[Globals]\nport=tcp://.:3389\n", **started("sshd", after)}
    own = Listener("tcp", "127.0.0.1", 5901, "Xtigervnc") if what == "vnc" else Listener("tcp", "127.0.0.1", 3389, "xrdp")
    step, said, why = options(policies(), [own, Listener("tcp", "0.0.0.0", 22, ""), *(Listener("tcp", "0.0.0.0", p, "") for p in others)],
                              {} if what == "vnc" else XRDP, procs=["Xtigervnc" if what == "vnc" else "xrdp", "sshd"], more=more,
                              commands={SHOW: says} if says else {})
    assert ("couldn't be found" in why) is unknown is bool(why), why
    assert step.options[0].plan.actions[0].args["allow"] == ["22/tcp"]


@pytest.mark.parametrize("port, listens, ports, unknown", [
    ("2222", [2222], ["2222/tcp"], False), ("22", [22, 8080], ["22/tcp"], False),
    ("2222", [22, 2222], ["22/tcp", "2222/tcp"], True), ("2222", [22], ["22/tcp"], True), ("2222", [8080], ["22/tcp"], True)])
def test_ssh_set_to_another_port_while_22_listens_too_isnt_known(options, port, listens, ports, unknown):
    """Its settings read, and older than its start: 22 can be the port it was on before they were last read, or another program's."""
    step, said, why = options(policies(), [Listener("tcp", "127.0.0.1", 5901, "Xtigervnc"), *(Listener("tcp", "0.0.0.0", p, "") for p in listens)], procs=["Xtigervnc", "sshd"],
                              more={"/etc/ssh/sshd_config": f"Port {port}\n", **started("sshd")})
    assert ("couldn't be found" in why) is unknown is bool(why) and step.options[0].plan.actions[0].args["allow"] == ports, why
