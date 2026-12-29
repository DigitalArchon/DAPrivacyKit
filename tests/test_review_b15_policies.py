# SPDX-License-Identifier: GPL-3.0-or-later
"""The firewall's guide says what ufw's own settings will do: what they block by default, in and out, and over IPv6, for the connection
this machine is used through (the review of 2a4b87b, 6 and 9). Tried against ufw 0.36.2 (the notes)."""
from __future__ import annotations

import subprocess
from functools import partial

import pytest

from daprivacyscanner.helper import shell_setting
from daprivacyscanner.network import Listener
from test_review_b15_ufw import POLICIES, by_hand, user6

WEB = Listener("tcp", "0.0.0.0", 8080, "web")


def policies(incoming='"DROP"', outgoing='"ACCEPT"', ipv6="yes"):
    return f"IPV6={ipv6}\nDEFAULT_INPUT_POLICY={incoming}\nDEFAULT_OUTPUT_POLICY={outgoing}\nDEFAULT_FORWARD_POLICY=\"DROP\"\n"


@pytest.fixture
def options(cat, tmp_path, monkeypatch):
    def build_it(default, listeners, env=None, conf="ENABLED=no\n", procs=(), addresses=""):
        from conftest import make_host
        from daprivacyscanner.checks import guides
        from fakes import FakeSystem
        from test_guides import build, rooted
        files = {"/etc/ufw/ufw.conf": conf, **({} if default is None else {"/etc/default/ufw": default})}
        host = rooted(make_host(tmp_path, files=files, env=env or {}, commands={("ip", "-o", "addr", "show"): addresses}), FakeSystem({"ufw.service": ["enabled", "active"]}), monkeypatch)
        if procs:
            monkeypatch.setattr(guides, "processes", lambda host, own=False: {p: [1] for p in procs})
        step = next(s for s in build(cat, host, "net.firewall_off", listeners=listeners).steps if s.title == "Turn on ufw")
        for o in step.options:
            assert o.plan.blockers == step.options[0].plan.blockers
        return step, " ".join(step.options[0].plan.side_effects), " ".join(step.options[0].plan.blockers)
    return build_it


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
    ({"SSH_TTY": "/dev/pts/0"}, [("0.0.0.0", 22, "")], True), ({"SSH_TTY": "/dev/pts/0"}, [], False),
    ({"SSH_TTY": "/dev/pts/0"}, [("[::ffff:10.0.0.1]", 22, "")], True), ({"SSH_CLIENT": "10.0.0.2 5000 22"}, [("*", 22, "")], True),
    ({"SSH_CLIENT": "::FFFF:10.0.0.2 5000 22"}, [("[::]", 22, "")], True)])
def test_one_that_may_be_over_ipv6_is_promised_nothing(options, env, listeners, sure):
    """Told by the other end's address, else by what listens; where it could be either, that is said."""
    _, said, why = options(policies(ipv6="no"), [Listener("tcp", a, p, n) for a, p, n in listeners], env)
    assert not why and ("so the connection isn't cut" in said) is sure and ("If you are connected over IPv6" in said) is not sure
    _, said, why = options(policies(), [Listener("tcp", a, p, n) for a, p, n in listeners], env)
    assert not why and "so the connection isn't cut" in said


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
    assert ("Whether incoming connections are blocked" in said) is (blocks is None) and "utgoing" in said and "are unaffected" in said
    assert (" These stop being reachable" in said) is (blocks is True) and ("Once you do, these" in said) is (blocks is False)
    assert ("If they are, these" in said) is (blocks is None)


@pytest.mark.parametrize("value, blocks", [('"DROP"', True), ("'REJECT'", True), ("DROP", True), ("'ACCEPT'", False), ("ACCEPT", False), ("$OTHER", None), ("", None)])
@pytest.mark.parametrize("ipv6", ["yes", "no"])
def test_what_goes_out(options, value, blocks, ipv6):
    ssh = {"SSH_CONNECTION": "10.0.0.2 5000 10.0.0.1 22"}
    _, said, why = options(policies(outgoing=value, ipv6=ipv6), [Listener("tcp", "0.0.0.0", 22)], ssh)
    assert ("are unaffected" in said) is (blocks is False) and ("outgoing policy blocks here" in said) is (blocks is True)
    assert ("are blocked too couldn't be told" in said) is (blocks is None) and ("sudo ufw default allow outgoing" in said) is (blocks is not False)
    assert not why and ("so the connection isn't cut" in said) is (blocks is False) and ("comes through a VPN" in said) is (blocks is not False)


@pytest.mark.parametrize("value, cut", [('"DROP"', "blocks that"), ("$OTHER", "may block that"), ('"ACCEPT"', "")])
@pytest.mark.parametrize("many", [0, 30])
def test_a_relay_needs_what_goes_out(options, value, cut, many):
    step, said, why = options(policies(outgoing=value), [Listener("tcp", "0.0.0.0", p) for p in range(8000, 8000 + many)], procs=["anydesk"])
    assert (cut in why and "AnyDesk" in why and "sudo ufw default allow outgoing" in why) if cut else not why
    assert bool(step.commands) is (many > 20 and not cut) and (not cut or "the commands below" not in said + why)


def test_the_last_word_is_ufw_confs(options):
    """ufw's start script reads /etc/default/ufw, then ufw.conf."""
    _, said, _ = options(policies() + "DEFAULT_OUTPUT_POLICY=DROP\n", [WEB], conf="ENABLED=no\nDEFAULT_INPUT_POLICY=ACCEPT\nIPV6=no\n")
    assert "set to ACCEPT" in said and "outgoing policy blocks here" in said and "leave IPv6 out" in said


def test_without_the_file_they_are_as_packaged(options, monkeypatch):
    _, said, _ = options(None, [WEB])
    assert "Incoming connections are blocked; outgoing ones are unaffected." in said and "IPv6" not in said


@pytest.mark.parametrize("which", ["/etc/default/ufw", "/etc/ufw/ufw.conf"])
def test_a_file_that_cant_be_read_says_nothing(options, monkeypatch, which):
    from daprivacyscanner.checks.guides import network as guide
    read = guide.read_text
    monkeypatch.setattr(guide, "read_text", lambda host, path, *a, **k: None if str(path).endswith(which) else read(host, path, *a, **k))
    _, said, _ = options(policies(), [WEB])
    assert "Whether incoming" in said and "Whether outgoing" in said and "Whether ufw leaves IPv6 out couldn't be told" in said


SET = ["X=yes", 'X="yes"', "X='yes'", " X=yes", "\tX=yes  ", "export X=yes", "X=yes # no", "X=yes #X=no", "X=yes;", "X=yes; # no", "X=a#b", "X=y'e's", "X=", 'X=""', "X=no\nX=yes", "X=yes\nX=no",
       "#X=yes", " # X=yes", "XY=yes", "A_X=yes", "X=yes\nX=", 'Y="a b"', "X='a b'", 'X="a # b"', "Y=1 # X=2", "", "X=a-b.c:/d"]
UNSURE = ["X=$Y", "X=`echo yes`", "X=$(echo yes)", "[ -z 1 ] || X=yes", "X=yes true", "X=yes; X=no", "X+=yes", "unset X", "X=y\\es", 'X="yes', "X=yes\r", "readonly X=yes", "if true; then X=no; fi",
          "X=~", "X=a&", "Y=X", "X=yes\nexport X=no Y=1"]


@pytest.mark.parametrize("text", SET + UNSURE)
def test_a_setting_is_what_a_shell_makes_of_it(tmp_path, text):
    (tmp_path / "f").write_text(text + "\n")
    shell = subprocess.run(["sh", "-c", f'. {tmp_path}/f 2>/dev/null; printf %s "$X"'], capture_output=True, text=True, timeout=10, env={"PATH": "/usr/bin:/bin"})
    said = shell_setting(text + "\n", "X")
    assert (said == shell.stdout) if text in SET else (said is None)


@pytest.mark.parametrize("ipv6, both", [("yes", True), ("'YES'", True), ("Yes", False), ("no", False), ("no\nIPV6=yes", True), ("yes\nexport IPV6=no", False), ("no\n IPV6=yes", True)])
def test_by_hand_reads_it_as_ufw_does(tmp_path, ipv6, both):
    user6(tmp_path, [])
    rules, on, said = by_hand(tmp_path, ["ufw allow 22/tcp"], ["22/tcp", "80/tcp"], ipv6=ipv6)
    assert ("is for IPv4 alone" in said) is both is not on


def test_the_packages_own_settings_are_plain():
    assert [shell_setting(POLICIES, f"DEFAULT_{x}_POLICY") for x in ("INPUT", "OUTPUT", "FORWARD", "NONE")] == ["DROP", "ACCEPT", "DROP", ""]
