"""The review of 43020bf, on lookups and the online tests: which DNS server is asked first is decided once, from the files as the C library reads them; what the
online tests contact is what the page named; and "validated" and "encrypted" are said only where the answer proves it."""

from __future__ import annotations

import json
import re
import socket
import struct
import threading

import pytest
import test_online as T
from conftest import detect, make_host, make_scan
from daprivacyscanner import online
from daprivacyscanner.checks import load_all
from daprivacyscanner.checks import network as N
from daprivacyscanner.checks import online as O
from daprivacyscanner.host import CommandResult
from daprivacyscanner.model import Status
from daprivacyscanner.network import parse_ss
from daprivacyscanner.online import DEFAULTS, DnsReply, FakeNet, RealNet, Resolved, dns_question, dns_reply
from daprivacyscanner.runner import Runner
from daprivacyscanner.server import create_app
from fastapi.testclient import TestClient
from test_checks_network import RESOLVECTL_LEAK, RESOLVECTL_ROUTED
from test_review_b15_lookups import GONE, STUB, said, steps
from test_review_b15_lookups import online as leak_test
from test_review_b15_online import resolving
from test_vpn_dns import mullvad, tunnel_host

FOREIGN = RESOLVECTL_ROUTED.replace("mode: stub", "mode: foreign")
ROUTER, TUNNEL = "192.168.1.1", "10.2.0.1"
FEDORA = "files myhostname mdns4_minimal [NOTFOUND=return] resolve [!UNAVAIL=return] dns"


def asking(tmp_path, conf, hosts="files dns", status=FOREIGN):
    """`conf`: the servers in /etc/resolv.conf, or the whole file; `status`: what resolvectl says, or how it fails."""
    host = resolving(tmp_path, STUB, status if isinstance(status, str) else FOREIGN)
    if not isinstance(status, str):
        host.runner.outputs["resolvectl", "status"] = status
    host.sys_path("/etc/resolv.conf").write_text(conf if "nameserver" in conf or not conf else "".join(f"nameserver {a}\n" for a in conf.split()))
    host.sys_path("/etc/nsswitch.conf").write_text(hosts if ":" in hosts else f"passwd: files\nhosts: {hosts}\n")
    return host


# ------------------------------------------------------------------ who is asked

# (each measured with glibc 2.39 in a network namespace of its own, but for nss-resolve's, which are systemd's documentation and nsswitch.conf(5)'s)
@pytest.mark.parametrize("conf, hosts, first, servers, after", [
    (STUB, "files dns", True, (), False),
    ("127.0.0.54", "files dns", True, (), False),
    (ROUTER, "files dns", False, (ROUTER,), False),
    # the first is asked, and the next where it doesn't answer or fails to
    (f"{STUB} {ROUTER}", "files dns", True, (ROUTER,), False),
    (f"{ROUTER} {STUB}", "files dns", False, (ROUTER,), True),
    # as the C library reads the file: an indented line and an address that isn't one don't count, a comment line neither
    (f"  nameserver {ROUTER}\nnameserver {STUB}\n", "files dns", True, (), False),
    (f"nameserver {ROUTER}#home\nnameserver {STUB}\n", "files dns", True, (), False),
    (f";nameserver {ROUTER}\n#nameserver {ROUTER}\nnameserver\t{STUB}\n", "files dns", True, (), False),
    ("nameserver 127.0.0.530\nnameserver 192.168.1.1\n", "files dns", False, (ROUTER,), False),
    ("nameserver fe80::1%eth0\n", "files dns", False, ("fe80::1%eth0",), False),
    # nsswitch.conf's order, and what makes the next one asked too
    (ROUTER, FEDORA, True, (), False),
    (ROUTER, "files dns resolve", False, (ROUTER,), True),
    (ROUTER, "files resolve dns", True, (ROUTER,), False),
    (ROUTER, "files resolve [NOTFOUND=return] dns", True, (ROUTER,), False),
    (ROUTER, "files resolve [NOTFOUND=return TRYAGAIN=return] dns", True, (), False),
    (ROUTER, "files resolve [ !unavail = return ] dns", True, (), False),
    (ROUTER, "files resolve", True, (), False),
    (ROUTER, "hosts: files dns\nhosts: files resolve [!UNAVAIL=return] dns\n", True, (), False),          # the last line counts
    (ROUTER, "hosts: files resolve [!UNAVAIL=return] dns\nhosts: files dns\n", False, (ROUTER,), False),
    (f"{STUB} {ROUTER}", FEDORA, True, (), False),
    (f"{STUB} {ROUTER}", "files resolve dns", True, (ROUTER,), False),
    (ROUTER, "passwd: files\n", False, (ROUTER,), False),
    # "#" in the middle starts no comment to the C library, and one to those who write it: not known where that decides it
    (ROUTER, "files dns # resolve", False, (ROUTER,), True),
    (ROUTER, "files # resolve [!UNAVAIL=return] dns", None, (ROUTER,), False),
    (STUB, "files # resolve [!UNAVAIL=return] dns", True, (), False),
])
def test_whom_a_lookup_asks(tmp_path, conf, hosts, first, servers, after):
    assert N.lookups(asking(tmp_path, conf, hosts)) == (first, servers, after)


def test_where_it_doesnt_run_the_servers_are_asked(tmp_path):
    host = asking(tmp_path, ROUTER, FEDORA, GONE)
    assert N.lookups(host) == (False, (ROUTER,), False)
    assert N.lookups(asking(tmp_path / "b", ROUTER, "files dns resolve", GONE)) == (False, (ROUTER,), False)
    late = CommandResult((), 124, "", "")
    assert N.lookups(asking(tmp_path / "c", ROUTER, FEDORA, late)) == (None, (ROUTER,), False)
    assert N.lookups(asking(tmp_path / "d", ROUTER, "files dns resolve", late)).after


def test_a_file_that_isnt_there_says_nothing(cat, tmp_path):
    host = asking(tmp_path, STUB, status=RESOLVECTL_ROUTED)
    host.sys_path("/etc/resolv.conf").unlink()
    assert N.lookups(host) == (None, (), False)
    assert all(o.status is Status.UNKNOWN for o in said(cat, host)), [o.summary for o in said(cat, host)]
    host.sys_path("/etc/nsswitch.conf").write_text(f"hosts: {FEDORA}\n")                # nothing asks the servers it would name
    assert N.lookups(host) == (True, (), False) and all(o.status is Status.PASS for o in said(cat, host))


@pytest.mark.parametrize("conf, hosts", [(f"{ROUTER} {STUB}", "files dns"), (ROUTER, "files dns resolve"), (ROUTER, "files dns # resolve"),
                                         (f"{STUB} {ROUTER}", "files dns"), (ROUTER, "files resolve dns"), (ROUTER, "files # resolve [!UNAVAIL=return] dns")])
def test_no_check_passes_where_the_router_is_asked(cat, tmp_path, conf, hosts):
    """Its stub, or "resolve", named anywhere was taken for the first that is asked: every lookup was said to go into the tunnel."""
    host = asking(tmp_path, conf, hosts)
    leaks, plain = said(cat, host)
    assert leaks.status is Status.FAIL and ROUTER in leaks.summary, leaks.summary
    assert plain.status in (Status.FAIL, Status.UNKNOWN) and leak_test(cat, host).status is not Status.PASS
    assert N.dns_ways(host)[0] == [] and any(ROUTER in x for x in N.dns_outside_tunnel(host))


@pytest.mark.parametrize("conf, hosts", [(STUB, "files dns"), (ROUTER, FEDORA), (f"{STUB} {ROUTER}", FEDORA), (f"{STUB} {TUNNEL}", "files dns"), (TUNNEL, "files dns")])
def test_and_where_only_the_tunnel_is_they_do(cat, tmp_path, conf, hosts):
    host = asking(tmp_path, conf, hosts)
    assert [o.status for o in [*said(cat, host), leak_test(cat, host)]] == [Status.PASS] * 3, [o.summary for o in said(cat, host)]


LEAKS = RESOLVECTL_LEAK.replace("mode: stub", "mode: foreign")         # systemd-resolved asks the Wi-Fi's router as well


@pytest.mark.parametrize("conf, hosts", [(f"{TUNNEL} {STUB}", "files dns"), (TUNNEL, "files dns resolve")])
def test_what_the_tunnels_server_doesnt_answer_goes_where_systemd_resolved_sends_it(cat, tmp_path, conf, hosts):
    """The VPN's own first, then systemd-resolved (Ubuntu's, with the resolvconf package): judged by its settings, which are read. It couldn't be told,
    and "DNS queries are sent unencrypted" was said of lookups that go into the tunnel."""
    host = asking(tmp_path, conf, hosts)
    assert N.dns_ways(host)[0] == ["wg0"] and N.dns_outside_tunnel(host) == []
    assert [o.status for o in [*said(cat, host), leak_test(cat, host)]] == [Status.PASS] * 3, [o.summary for o in said(cat, host)]
    host = asking(tmp_path / "leaks", conf, hosts, LEAKS)
    leaks, plain = said(cat, host)
    assert leaks.status is Status.FAIL and "wlp0s20f3" in leaks.summary and N.dns_ways(host)[0] == [] and N.dns_outside_tunnel(host) == ["wlp0s20f3"]
    assert plain.status is Status.WARN and "inside the VPN tunnel first (wg0)" in plain.summary and "outside the tunnel, unencrypted" in plain.summary
    assert "Have programs ask systemd-resolved alone" in [s.title for s in steps(cat, host)]
    assert said(cat, asking(tmp_path / "dot", conf, hosts, LEAKS.replace("-DNSOverTLS", "+DNSOverTLS")))[1].status is Status.PASS
    # it has no server to ask: it adds nothing
    none = re.sub(r"(Current )?DNS Servers?: .*\n", "", LEAKS)
    assert said(cat, asking(tmp_path / "none", conf, hosts, none))[0].status is Status.PASS
    # what it is set to can't be read
    host = asking(tmp_path / "late", conf, hosts, CommandResult((), 124, "", ""))
    assert [o.status for o in said(cat, host)] == [Status.UNKNOWN] * 2 and N.dns_ways(host)[0] == [] and N.dns_outside_tunnel(host) is None
    assert "Have programs ask systemd-resolved alone" not in [s.title for s in steps(cat, host)]


def test_an_app_that_rejects_other_lookups_does_so_for_the_rest_too(cat, tmp_path):
    """Mullvad VPN's own server first, then systemd-resolved, which would ask the Wi-Fi's: its app rejects that; and so it does the router's, named
    first from before the VPN ("its DNS server is on your local network ... as its settings ask" was said of that). A server of the user's own on the
    local network that the app was set to is let out to, whether it told systemd-resolved or wrote it in resolv.conf."""
    leaks = LEAKS.replace("Link 5 (wg0)", "Link 5 (wg0-mullvad)")
    ways = {"ip route get 10.64.0.1": "10.64.0.1 dev wg0-mullvad\n", "ip route get 192.168.1.1": "192.168.1.1 dev wlp0s20f3 src 192.168.1.5\n"}
    own, none = leaks.replace("10.2.0.1", ROUTER), re.sub(r"(Link 5 .*?)       DNS Servers: 10.2.0.1\n", r"\1", leaks, flags=re.S)
    assert N.resolved_links(asking(tmp_path / "none", STUB, status=none))["wg0-mullvad"]["servers"] is False
    at = f"{ROUTER} (through wlp0s20f3)"
    for i, (first, text, status, out) in enumerate([("10.64.0.1", leaks, Status.PASS, []), (ROUTER, leaks, Status.PASS, []), (ROUTER, own, Status.WARN, [at]),
                                                    (ROUTER, none, Status.WARN, [at])]):
        host = mullvad(tmp_path / str(i), text, files={"/etc/resolv.conf": f"nameserver {first}\nnameserver {STUB}\n", "/etc/nsswitch.conf": "hosts: files dns\n"}, commands=ways)
        o = said(cat, host)[0]
        assert o.status is status and [*dict.fromkeys(N.dns_outside_tunnel(host))] == out and bool(N.dns_ways(host)[0]) == (not out), o.summary
        assert ("wlp0s20f3" in o.summary) == bool(out) and f"its DNS server is on your local network ({ROUTER} (through wlp0s20f3))" in o.summary or not out
        assert any("wlp0s20f3" in n.text and "rejects lookups" in n.title for n in o.notes) or text is own
        assert said(cat, host)[1].status is (Status.PASS if not out else Status.FAIL)


def test_a_stub_that_nothing_answers_at_counts_for_nothing(cat, tmp_path):
    """Named in resolv.conf, and systemd-resolved doesn't run: the C library goes on to the next, and "ask systemd-resolved alone" would leave none."""
    for i, (conf, servers, status) in enumerate([(f"{ROUTER} {STUB}", (ROUTER,), Status.FAIL), (f"{STUB} {ROUTER}", (ROUTER,), Status.FAIL),
                                                 (f"{TUNNEL} {STUB}", (TUNNEL,), Status.PASS), (f"{STUB} {TUNNEL}", (TUNNEL,), Status.PASS)]):
        host = asking(tmp_path / str(i), conf, status=GONE)
        assert N.lookups(host) == (False, servers, False) and [o.status for o in said(cat, host)] == [status] * 2
        assert "Have programs ask systemd-resolved alone" not in [s.title for s in [*steps(cat, host), *steps(cat, host, "net.dns_unencrypted")]]
        _, net = validating(cat, tmp_path / f"v{i}", REFUSED, FOUND, conf=conf, status=GONE)
        assert {c.split(":")[1] for c in net.contacted if c.startswith("ask:")} == {servers[0]}
    assert N.lookups(asking(tmp_path / "alone", STUB, status=GONE)) == (True, (), False)


def test_no_more_than_three_servers_are_asked(cat, tmp_path):
    """The C library takes the first three (MAXNS): a fourth, on the Wi-Fi, was said to get this computer's lookups."""
    host = asking(tmp_path, f"nameserver 10.2.0.300\nnameserver {TUNNEL}\nnameserver 10.2.0.2\nnameserver 10.2.0.3\nnameserver {ROUTER}\n", status=GONE)
    for a in ("10.2.0.2", "10.2.0.3"):
        host.runner.outputs["ip", "route", "get", a] = CommandResult((), 0, f"{a} dev wg0 src 10.2.0.2\n", "")
    assert N.lookups(host).servers == (TUNNEL, "10.2.0.2", "10.2.0.3") and [o.status for o in said(cat, host)] == [Status.PASS] * 2


# ------------------------------------------------------------------ encrypted, and whatever else is asked

HOME = "Global\n         Protocols: -LLMNR -mDNS {dot} DNSSEC=no/unsupported\n  resolv.conf mode: {mode}\nCurrent DNS Server: 9.9.9.9\n       DNS Servers: 9.9.9.9\n"


def at_home(tmp_path, conf=STUB, hosts="files dns", dot="+DNSOverTLS", server="9.9.9.9", way="9.9.9.9 via 192.168.1.1 dev wlp0s20f3 src 192.168.1.5\n", said="network", more=""):
    status = (HOME.format(dot=dot, mode="stub" if conf == STUB else "foreign") + more).replace("9.9.9.9", server)
    asked = ("resolvectl", "query", "--cache=no", "example.com")
    return make_host(tmp_path, files={"/etc/resolv.conf": "".join(f"nameserver {a}\n" for a in conf.split()), "/etc/nsswitch.conf": f"hosts: {hosts}\n"}, commands={
        ("resolvectl", "status"): status, ("ip", "route", "get", server): way,
        asked: "example.com: 93.184.215.14\n\n-- Information acquired via protocol DNS in 20ms.\n-- Data is authenticated: no; Data was acquired via local "
               "or encrypted transport: yes\n" + (f"-- Data from: {said}\n" if said else "")})


def test_a_server_beside_it_is_asked_in_the_open(cat, tmp_path):
    host = at_home(tmp_path, f"{STUB} {ROUTER}")
    plain = said(cat, host, "net.dns_unencrypted")[0]
    assert plain.status is Status.WARN and ROUTER in plain.summary and "doesn't answer is asked there, unencrypted" in plain.summary
    guide = steps(cat, host, "net.dns_unencrypted")
    assert guide[0].title == "Have programs ask systemd-resolved alone" and ROUTER in guide[0].text and not any(s.options for s in guide)
    assert any("stub-resolv.conf" in c for c in guide[0].commands)
    o = T.run(cat, "net.dns_encryption_in_use", host, FakeNet())
    assert o.status is Status.WARN and "unencrypted" in o.summary
    scan = make_scan(host)
    scan.online = dict(DEFAULTS)
    online_guide = load_all()["net.dns_encryption_in_use"](cat["net.dns_encryption_in_use"]).plan_guide(scan, o)
    assert online_guide.steps[0].title == guide[0].title and "doesn't answer over TLS" not in online_guide.intro
    alone = at_home(tmp_path / "b")
    assert said(cat, alone, "net.dns_unencrypted")[0].status is Status.PASS and T.run(cat, "net.dns_encryption_in_use", alone, FakeNet()).status is Status.PASS


@pytest.mark.parametrize("conf, hosts", [(f"{ROUTER} {STUB}", "files dns"), (ROUTER, "files dns resolve")])
def test_its_encryption_is_nothing_to_lookups_that_go_elsewhere_first(cat, tmp_path, conf, hosts):
    host = at_home(tmp_path, conf, hosts)
    o = T.run(cat, "net.dns_encryption_in_use", host, FakeNet())
    assert o.status is Status.NOT_APPLICABLE and "don't go to systemd-resolved first" in o.summary
    assert said(cat, host, "net.dns_unencrypted")[0].status is Status.FAIL
    leaks = [s.title for s in steps(cat, asking(tmp_path / "vpn", conf, hosts))]
    assert "Have programs ask systemd-resolved alone" in leaks
    host = at_home(tmp_path / "b", ROUTER, "files # resolve [!UNAVAIL=return] dns")
    assert T.run(cat, "net.dns_encryption_in_use", host, FakeNet()).status is Status.UNKNOWN


@pytest.mark.parametrize("came, status", [("network", Status.PASS), ("local", Status.UNKNOWN), ("cache", Status.UNKNOWN), ("synthetic", Status.UNKNOWN),
                                          ("cache network", Status.UNKNOWN), ("zone", Status.UNKNOWN), ("trust-anchor", Status.UNKNOWN), ("", Status.UNKNOWN)])
def test_an_answer_of_this_computers_own_says_nothing_of_the_way(cat, tmp_path, came, status):
    """"Local or encrypted" is one word to systemd-resolved: a name from /etc/hosts passed as encrypted DNS."""
    o = T.run(cat, "net.dns_encryption_in_use", at_home(tmp_path, said=came), FakeNet())
    assert o.status is status, o.summary
    assert status is Status.PASS or "this computer itself" in o.summary


def test_a_program_here_that_it_asks_may_not_encrypt(cat, tmp_path):
    o = T.run(cat, "net.dns_encryption_in_use", at_home(tmp_path, server="127.0.0.1", way="local 127.0.0.1 dev lo src 127.0.0.1\n"), FakeNet())
    assert o.status is Status.UNKNOWN and "a program on this computer" in o.summary
    o = T.run(cat, "net.dns_encryption_in_use", at_home(tmp_path / "b", server="172.17.0.2", way="172.17.0.2 dev docker0 src 172.17.0.1\n"), FakeNet())
    assert o.status is Status.UNKNOWN


def test_encrypted_on_one_connection_of_two(cat, tmp_path):
    card = ("\nLink 3 (wlp0s20f3)\n    Current Scopes: DNS\n         Protocols: +DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported\n"
            "Current DNS Server: 192.168.1.1\n       DNS Servers: 192.168.1.1\n")
    o = T.run(cat, "net.dns_encryption_in_use", at_home(tmp_path, more=card), FakeNet())
    assert o.status is Status.WARN and "off on another connection" in o.summary


# ------------------------------------------------------------------ validated

BAD = DEFAULTS["dnssec_failed"]
FAILED = "[Errno -3] Temporary failure in name resolution"
REFUSED, FOUND, NOTHING = DnsReply(2), DnsReply(0, 1), DnsReply()


def validating(cat, tmp_path, checked, unchecked, error=FAILED, conf=ROUTER, **kw):
    net = FakeNet(resolver=lambda name: Resolved((), error) if name == BAD else Resolved(("93.184.215.14",)), asks={BAD: (checked, unchecked)})
    return T.run(cat, "net.dnssec_validation", asking(tmp_path, conf, **kw), net), net


@pytest.mark.parametrize("checked, unchecked, proved", [
    (DnsReply(2, 0, (6,)), NOTHING, True), (DnsReply(2, 0, (22, 9)), REFUSED, True),    # (Cloudflare's, Quad9's and Google's give 7 or 9)
    (REFUSED, FOUND, True),
    (REFUSED, REFUSED, False), (REFUSED, NOTHING, False), (REFUSED, DnsReply(0, 0), False), (REFUSED, DnsReply(3), False),
    (DnsReply(2, 0, (22,)), REFUSED, False),                                            # it couldn't reach the domain's servers
    (DnsReply(2, 0, (5,)), REFUSED, False),                                             # it couldn't tell
    (NOTHING, FOUND, False), (NOTHING, NOTHING, False), (FOUND, FOUND, False), (DnsReply(3, 0, (17,)), FOUND, False), (DnsReply(5), DnsReply(5), False),
    (DnsReply(0, 1, (9,)), FOUND, False),                                               # it says so and answers all the same
])
def test_a_lookup_that_failed_is_no_proof(cat, tmp_path, checked, unchecked, proved):
    """The C library says "temporary failure" of a signature that is refused and of a domain that can't be reached."""
    o, net = validating(cat, tmp_path, checked, unchecked)
    assert o.status is (Status.PASS if proved else Status.UNKNOWN), o.summary
    assert net.contacted[2:] == [f"ask:{ROUTER}:{BAD}:unchecked", f"ask:{ROUTER}:{BAD}"]


def test_and_a_name_that_is_said_not_to_exist_was_blocked(cat, tmp_path):
    o, _ = validating(cat, tmp_path, DnsReply(3), DnsReply(3), error="not found")
    assert o.status is Status.UNKNOWN and "as a filter answers" in o.summary


@pytest.mark.parametrize("conf, hosts, asked", [(STUB, "files dns", STUB), (ROUTER, FEDORA, STUB), ("127.0.0.54", "files dns", "127.0.0.54"),
                                                ("127.0.0.1", FEDORA, STUB), (f"{ROUTER} {STUB}", "files dns", ROUTER), (ROUTER, "files # resolve dns", None)])
def test_the_one_that_programs_ask_is_asked(cat, tmp_path, conf, hosts, asked):
    o, net = validating(cat, tmp_path, REFUSED, FOUND, conf=conf, hosts=hosts)
    assert {c.split(":")[1] for c in net.contacted if c.startswith("ask:")} == ({asked} - {None})
    assert o.status is (Status.PASS if asked else Status.UNKNOWN)


# ------------------------------------------------------------------ the question itself

def answer(question, flags=0x8180, answers=(), more=(), number=None, name=None):
    """A server's answer to it: records as (type, data), and in `more` extended errors."""
    asked = question[12:-11] if name is None else dns_question(name, True, 1)[12:-11]
    rr = b"".join(b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 60, len(data)) + data for kind, data in answers)
    options = b"".join(struct.pack("!3H", 15, 2 + len(text), code) + text for code, text in more)
    opt = b"\0" + struct.pack("!HHIH", 41, 1232, 0x8000, len(options)) + options
    return (question[:2] if number is None else struct.pack("!H", number)) + struct.pack("!5H", flags, 1, len(answers), 0, 1) + asked + rr + opt


A, SIG = (1, bytes([192, 0, 2, 1])), (46, b"x" * 90)
Q = dns_question("dnssec-failed.org", True, 0x1234)


def test_a_question_as_it_is_sent():
    assert Q == (b"\x12\x34\x01\x00\0\x01\0\0\0\0\0\x01" + b"\x0ddnssec-failed\x03org\0" + b"\0\x01\0\x01" + b"\0\0\x29\x04\xd0\0\0\x80\0\0\0")
    assert dns_question("dnssec-failed.org", False, 0x1234)[2:4] == b"\x01\x10"


@pytest.mark.parametrize("data, said", [
    (answer(Q, answers=[A, A, SIG]), DnsReply(0, 2)), (answer(Q, 0x8182), DnsReply(2)), (answer(Q, 0x8183), DnsReply(3)),
    (answer(Q, 0x8182, more=[(9, b"no DNSKEY"), (22, b"")]), DnsReply(2, 0, (9, 22))), (answer(Q, name="DNSSEC-Failed.org"), DnsReply(0)),
    (answer(Q, 0x8380, answers=[A, SIG])[:70], DnsReply(0, 1)),                 # cut short, and it says so
    (answer(Q, answers=[A, SIG])[:70], None),
    (answer(Q, number=0x1235), None), (answer(Q, 0x0180), None), (answer(Q, name="example.com"), None), (b"", None), (Q, None), (answer(Q)[:11], None),
])
def test_what_is_read_of_an_answer(data, said):
    assert dns_reply(Q, data) == said


def test_no_answer_breaks_the_reading():
    whole = answer(Q, 0x8182, answers=[A, SIG], more=[(9, b"no DNSKEY")])
    for i in range(len(whole)):
        dns_reply(Q, whole[:i])
        for byte in (0, 0x3f, 0xc0, 0xff):
            dns_reply(Q, whole[:i] + bytes([byte]) + whole[i + 1:])


def test_a_real_question_is_answered_by_the_server_alone(monkeypatch):
    """Over a socket: what isn't an answer to it is passed over, and one that never answers is waited for no longer than it is told."""
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    server.settimeout(5)
    here = [(socket.AF_INET, socket.SOCK_DGRAM, 17, "", server.getsockname())]
    monkeypatch.setattr(online.socket, "getaddrinfo", lambda *a, **kw: here)

    def serve():
        q, who = server.recvfrom(4096)
        for data in (b"junk", answer(q, number=(int.from_bytes(q[:2], "big") + 1) & 0xffff, answers=[A]), answer(q, 0x8182, more=[(6, b"")])):
            server.sendto(data, who)
    t = threading.Thread(target=serve)
    t.start()
    with server:
        assert RealNet().dns_ask("192.0.2.53", BAD) == DnsReply(2, 0, (6,))
        t.join(5)
        assert RealNet().dns_ask("192.0.2.53", BAD, timeout=0.05) == DnsReply()


# ------------------------------------------------------------------ whom they contact is what was shown

OTHERS = {"ip_echo_v4": "https://echo.example.org", "ip_echo_v6": "https://echo.example.org", "ip_echo_v4b": "https://echo.example.org",
          "ip_echo_v6b": "https://echo.example.org", "ip_owner": "https://owner.example.org", "dns_leak": "https://leak.example.org", "dnssec_failed": "bad.example.org",
          "dnssec_valid": "good.example.org", "dot_probe": "probe.example.org", "tls_sites": ["new.example.org"], "port_probe": "https://ports.example.org"}


def test_a_vpns_own_service_is_named_by_the_names_it_is_asked_at():
    """The page named am.i.mullvad.net, and ipv4.am.i.mullvad.net was contacted."""
    named = " ".join(load_all()["net.vpn_exit"](None).hosts(DEFAULTS)).replace(",", " ").split()
    assert {online.host_of(url) for urls in O.PROVIDER_CHECKS.values() for url in urls if url} <= {*named}


def test_every_setting_but_how_long_to_watch_names_somebody():
    assert set(OTHERS) == set(DEFAULTS) - {"observe_seconds"}
    assert len({online.shown(DEFAULTS), *(online.shown({**DEFAULTS, k: v}) for k, v in OTHERS.items())}) == len(OTHERS) + 1
    assert online.shown({**DEFAULTS, "observe_seconds": 5}) == online.shown(DEFAULTS)


def test_nobody_else_is_contacted_than_was_shown(cat, tmp_path):
    """online.json changed while the dialog was open: Run selected contacted hosts that it hadn't named."""
    host, fake = make_host(tmp_path), FakeNet()
    path = online.settings_path(host.home / ".config")
    path.parent.mkdir(parents=True)
    with TestClient(create_app("t", cat, make_host=lambda: host, make_net=lambda: fake)) as c:
        c.post("/api/scan", headers=T.H).raise_for_status()
        shown = c.get("/api/online", headers=T.H).json()["shown"]
        ids = [s.id for s in cat if s.scope.value == "online" and s.id != "tel.observed_traffic"]
        for key, value in OTHERS.items():
            path.write_text(json.dumps({key: value}))
            r = c.post("/api/online/run", headers=T.H, json={"ids": ids, "shown": shown})
            assert r.status_code == 409 and r.json()["changed"] and "Nobody was contacted" in r.json()["error"], key
        path.unlink()
        assert c.post("/api/online/run", headers=T.H, json={"ids": ids}).status_code == 409        # nothing was shown
        assert not fake.contacted and c.get("/api/online/status", headers=T.H).json()["job"] is None
        path.write_text(json.dumps({"observe_seconds": 5, "tls_sites": ["new.example.org"]}))
        shown = c.get("/api/online", headers=T.H).json()["shown"]                                   # shown again: those are
        assert T.run_job(c, {"ids": ["net.tls_interception"], "shown": shown})["state"] == "done" and fake.contacted == ["tls:new.example.org"]


@pytest.mark.parametrize("check_id", ["tel.observed_traffic", "net.dns_encryption_in_use", "net.dnssec_validation", "net.nxdomain_rewrite", "net.dns_leak",
                                      "net.vpn_ipv6_leak", "net.tls_interception"])
def test_every_name_that_is_looked_up_is_named_first(cat, tmp_path, check_id):
    """"Contact nobody" had the test that looks up two dozen names without administrator access, and "your DNS resolver" which ones."""
    settings = {**DEFAULTS, **OTHERS, "observe_seconds": 5}
    fake = FakeNet(resolver=lambda name: Resolved((), FAILED if "example.org" in name or name.startswith("daps-") else "not found") if name != "good.example.org"
                   else Resolved(("192.0.2.1",)), http={"https://leak.example.org/id": online.HttpResult(200, b"abc123")})
    fake.sleep = lambda seconds: None
    T.run(cat, check_id, at_home(tmp_path), fake, settings)
    shown = " ".join(load_all()[check_id](cat[check_id]).hosts(settings))
    names = [c.split("//")[-1].split("/")[0] if c.startswith("https") else c.split(":")[2 if c.startswith("ask") else 1] for c in fake.contacted]
    assert names or check_id == "net.dns_encryption_in_use"
    for name in names:
        name = ".".join(name.split(".")[-3:]) if name.endswith("leak.example.org") else ".com" if name.startswith("daps-") else name
        assert name in shown, (name, shown)
    assert online.contact_group(check_id, settings) != "nobody"


def test_the_names_that_are_watched_for_are_said(cat):
    shown = O.ObservedTraffic(cat["tel.observed_traffic"]).hosts(DEFAULTS)
    assert all(name in shown[0] for name, _, _ in O.PHONE_HOME if not name.startswith(".")) and "decline" in shown[0]


# ------------------------------------------------------------------ systemd-resolved asked second: what else of its settings counts then

ALONE = "Have programs ask systemd-resolved alone"
NONE = re.sub(r"(Current )?DNS Servers?: .*\n", "", LEAKS)             # it runs, and has no server to ask


def under(*names, status=FOREIGN, link="wlp0s20f3"):
    """`status` with names of their own on a link."""
    head, sep, rest = status.partition(f"({link})\n")
    first, nl, rest = rest.partition("\n\n")
    first = "\n".join(ln for ln in first.split("\n") if "DNS Domain" not in ln)
    return head + sep + first + f"\n        DNS Domain: {' '.join(names)}" + nl + rest


@pytest.mark.parametrize("conf, hosts", [(f"{TUNNEL} {STUB}", "files dns"), (TUNNEL, "files dns resolve"), (STUB, "files dns")])
def test_names_with_a_server_of_their_own_leave_whichever_is_asked_first(cat, tmp_path, conf, hosts):
    """The Wi-Fi has "~com": what the VPN's server doesn't answer of it goes out there, and three checks passed without a word of it."""
    host = asking(tmp_path, conf, hosts, under("~com"))
    leaks, plain = said(cat, host)
    can = "go out" if conf == STUB else "can go out"
    assert leaks.status is Status.FAIL and f"names under com {can} via wlp0s20f3" in leaks.summary, leaks.summary
    assert plain.status is Status.WARN and "names under com" in plain.summary and leak_test(cat, host).status is Status.WARN
    # a company's own
    leaks, plain = said(cat, asking(tmp_path / "own", conf, hosts, under("~corp.example")))
    assert leaks.status is Status.WARN and f"names under corp.example {can} via wlp0s20f3" in leaks.summary and plain.status is Status.WARN
    # the settings aren't asked at all
    host = asking(tmp_path / "alone", TUNNEL, "files dns", under("~com"))
    assert [o.status for o in said(cat, host)] == [Status.PASS] * 2 and N.dns_ways(host) == (["wg0"], [])


def test_encrypted_but_for_names_of_their_own(cat, tmp_path):
    """DNS over TLS where systemd-resolved sends the rest, and a phone's link with "~com" without it: "which encrypts it"."""
    phone = ("\n\nLink 9 (usb0)\n    Current Scopes: DNS\n         Protocols: -DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported\n"
             "       DNS Servers: 192.168.42.1\n        DNS Domain: ~com\n")
    dot = LEAKS.replace("-DNSOverTLS", "+DNSOverTLS").rstrip("\n")
    for i, (more, status, words) in enumerate([("", Status.PASS, "which encrypts it (DNS over TLS)."), (phone, Status.WARN, "except for names under com: those are sent unencrypted"),
                                               (phone.replace("-DNSOverTLS", "+DNSOverTLS"), Status.PASS, "which encrypts it (DNS over TLS).")]):
        o = said(cat, asking(tmp_path / str(i), f"{TUNNEL} {STUB}", status=dot + more))[1]
        assert o.status is status and words in o.summary, o.summary


@pytest.mark.parametrize("wifi, tunnel, status", [("+DNSOverTLS", "+DNSOverTLS", Status.PASS), ("", "", Status.UNKNOWN), ("+DNSOverTLS", "", Status.UNKNOWN),
                                                  ("-DNSOverTLS", "", Status.WARN), ("DNSOverTLS=opportunistic", "", Status.WARN), ("DNSOverTLS=opportunistic", "+DNSOverTLS", Status.WARN)])
def test_whether_the_rest_is_encrypted(cat, tmp_path, wifi, tunnel, status):
    head, _, rest = LEAKS.partition("Link 5 (wg0)")
    text = head.replace("-DNSOverTLS", wifi) + "Link 5 (wg0)" + rest.replace("-DNSOverTLS", tunnel)
    o = said(cat, asking(tmp_path, f"{TUNNEL} {STUB}", status=text))[1]
    assert o.status is status and "inside the VPN tunnel first (wg0)" in o.summary, o.summary


def test_a_file_that_names_no_server_has_this_computer_asked(cat, tmp_path):
    """resolv.conf(5): "If no nameserver entries are present, the default is to use the name server on the local machine." Nothing was said to be asked
    before systemd-resolved, and two checks passed."""
    for i, conf in enumerate(["# nameserver 1.1.1.1\nsearch lan\n", "nameserver nonsense\n", "", "127.0.0.1"]):
        host = asking(tmp_path / str(i), conf, "files dns resolve")
        assert N.lookups(host) == (False, ("127.0.0.1",), True)
        assert [o.status for o in [*said(cat, host), leak_test(cat, host)]] == [Status.UNKNOWN] * 3, [o.summary for o in said(cat, host)]
        assert N.lookups(asking(tmp_path / f"r{i}", conf, FEDORA)) == (True, (), False)
    plain = said(cat, asking(tmp_path / "x", "", "files dns", GONE))[1]
    assert plain.status is Status.UNKNOWN and "names no DNS server, so programs ask one on this computer (127.0.0.1)" in plain.summary


def test_a_resolvectl_that_isnt_there_says_nothing_of_systemd_resolved(cat, tmp_path):
    """A container that shares the computer's network, or a system without the tool: the stub in resolv.conf was taken for one that nothing answers at."""
    missing = CommandResult((), 127, "", "resolvectl: not found")
    assert missing.missing
    host = asking(tmp_path / "named", f"{STUB} {TUNNEL}", status=missing)
    assert N.lookups(host) == (True, (TUNNEL,), False)
    with pytest.raises(N.NoAnswer, match="resolvectl"):
        said(cat, host)
    assert Runner(cat, host).scan(only=["net.vpn_leaks"]).results["net.vpn_leaks"].status is Status.UNKNOWN
    second = asking(tmp_path / "second", f"{TUNNEL} {STUB}", status=missing)
    assert [o.status for o in said(cat, second)] == [Status.UNKNOWN] * 2
    # it isn't named, and there is nothing of it: it doesn't run
    host = asking(tmp_path / "none", TUNNEL, status=missing)
    assert N.resolved_links(host) == {} and [o.status for o in said(cat, host)] == [Status.PASS] * 2
    # it isn't named, but its files are there
    host.sys_path("/run/systemd/resolve").mkdir(parents=True)
    with pytest.raises(N.NoAnswer):
        N.resolved_links(host)


@pytest.mark.parametrize("conf, status", [(f"{ROUTER} {STUB}", Status.FAIL), (f"127.0.0.1 {STUB}", Status.UNKNOWN), (f"192.168.7.7 {STUB}", Status.UNKNOWN),
                                          (STUB, Status.UNKNOWN), (f"{TUNNEL} {STUB}", Status.PASS)])
def test_one_that_has_no_server_adds_nothing(cat, tmp_path, monkeypatch, conf, status):
    host = asking(tmp_path, conf, status=NONE)
    assert said(cat, host)[0].status is status
    if status is Status.PASS:
        assert N.dns_ways(host) == (["wg0"], [])
        text = NONE.rstrip("\n") + "\n\nLink 7 (tailscale0)\n    Current Scopes: none\n         Protocols: -DefaultRoute -LLMNR -mDNS -DNSOverTLS\n"
        assert N.dns_ways(asking(tmp_path / "two", conf, status=text)) == (["wg0"], [])       # (another tunnel, which is asked nothing)
    # to have it asked alone would leave no server at all: with NetworkManager too, which has given it none (systemd-resolved=false in its settings, or
    # the card is ifupdown's: DNS stopped working)
    for manager in (None, []):
        monkeypatch.setattr(N, "nm_connections", lambda _host, m=manager: m)
        assert ALONE not in [s.title for s in [*steps(cat, host), *steps(cat, host, "net.dns_unencrypted")]]


def test_asked_alone_where_it_has_servers_of_its_own(cat, tmp_path, monkeypatch):
    host = asking(tmp_path / "1", f"{ROUTER} {STUB}", status=LEAKS)
    step, = [s for s in steps(cat, host) if s.title == ALONE]
    assert "NetworkManager" not in step.text + " ".join(step.commands) and len(step.commands) == 2             # (there is none here to restart)
    with monkeypatch.context() as m:
        m.setattr(N, "nm_connections", lambda _host: [])
        step, = [s for s in steps(cat, host) if s.title == ALONE]
        assert "sudo systemctl restart NetworkManager" in step.commands and "NetworkManager goes on handing it" in step.text
    for i, (conf, hosts) in enumerate([(STUB, "files dns"), (ROUTER, "files dns"), (ROUTER, "files # resolve [!UNAVAIL=return] dns")]):
        assert ALONE not in [s.title for s in steps(cat, asking(tmp_path / f"n{i}", conf, hosts, LEAKS))]


def test_a_vpn_for_some_networks_that_has_the_dns_server(cat, tmp_path):
    """"DNS queries are sent unencrypted" was said of lookups that go into the tunnel, which carries nothing else of the internet."""
    split = {"/proc/net/route": "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\nwlp0s20f3\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\n"}
    for i, (conf, status, words) in enumerate([(TUNNEL, Status.PASS, f"inside the VPN tunnel (wg0), encrypted on their way, to {TUNNEL}."),
                                               (f"{TUNNEL} {STUB}", Status.WARN, "inside the VPN tunnel first (wg0)"), (f"{TUNNEL} {ROUTER}", Status.FAIL, "sent unencrypted"),
                                               (ROUTER, Status.FAIL, "sent unencrypted")]):
        files = split | {"/etc/resolv.conf": "".join(f"nameserver {a}\n" for a in conf.split()), "/etc/nsswitch.conf": "hosts: files dns\n"}
        host = tunnel_host(tmp_path / str(i), LEAKS, files=files, commands={
            "ip -4 route get 1.1.1.1": "1.1.1.1 dev wlp0s20f3 src 192.168.1.5\n", "ip -6 route get 2606:4700:4700::1111": "", "ip route get 192.168.1.1": "192.168.1.1 dev wlp0s20f3\n"})
        o = said(cat, host)[1]
        assert o.status is status and words in o.summary, o.summary


def test_what_is_asked_after_systemd_resolved_is_rejected_by_the_app_too(cat, tmp_path):
    leaks = LEAKS.replace("Link 5 (wg0)", "Link 5 (wg0-mullvad)")
    host = mullvad(tmp_path, leaks, files={"/etc/resolv.conf": f"nameserver {STUB}\nnameserver {ROUTER}\n", "/etc/nsswitch.conf": "hosts: files dns\n"},
                   commands={"ip route get 192.168.1.1": "192.168.1.1 dev wlp0s20f3 src 192.168.1.5\n"})
    assert N.lookups(host) == (True, (ROUTER,), False) and said(cat, host)[0].status is Status.PASS and N.dns_outside_tunnel(host) == []


def test_tailscales_own_answers_for_others(cat, tmp_path):
    """Without systemd-resolved, Tailscale writes its own address to resolv.conf. The route to it is its tunnel's, and what it sends on isn't in one:
    "inside the VPN tunnel (tailscale0), encrypted on their way" was a pass."""
    split = {"/proc/net/route": "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\nwlp0s20f3\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\n"}
    ways = {"ip route get 100.100.100.100": "100.100.100.100 dev tailscale0 table 52 src 100.101.102.103\n", "ip route get 192.168.1.1": "192.168.1.1 dev wlp0s20f3\n"}
    alone = {"ip -4 route get 1.1.1.1": "1.1.1.1 dev wlp0s20f3 src 192.168.1.5\n", "ip -6 route get 2606:4700:4700::1111": ""}
    for i, (conf, status, words) in enumerate([("100.100.100.100", Status.UNKNOWN, "Tailscale's program on this computer (100.100.100.100)"),
                                               (f"100.100.100.100 {STUB}", Status.UNKNOWN, "Tailscale's program"), (f"100.100.100.100 {ROUTER}", Status.FAIL, "sent unencrypted")]):
        for full in (False, True):              # (beside another VPN that carries the traffic: whether Tailscale's go into that one isn't known either)
            host = tunnel_host(tmp_path / f"{i}{full}", LEAKS, files=({} if full else split) | {"/etc/resolv.conf": "".join(f"nameserver {a}\n" for a in conf.split()),
                               "/etc/nsswitch.conf": "hosts: files dns\n", "/sys/class/net/tailscale0/tun_flags": "0x1001\n"}, commands=ways | ({} if full else alone))
            vpns = N.vpn_links(host)
            assert {*vpns} == {"wg0", "tailscale0"} and N.carrying_vpn_links(host, vpns) == (["wg0"] if full else []) and N.dns_ways(host)[0] == []
            leaks, plain = said(cat, host)
            assert plain.status is status and words in plain.summary, plain.summary
            assert leaks.status is (Status.PASS if not full else Status.FAIL if " " in conf else Status.UNKNOWN), leaks.summary
    # its tunnel carries all of it (an exit node): so are they
    host = tunnel_host(tmp_path / "exit", GONE, files={"/etc/resolv.conf": "nameserver 100.100.100.100\n", "/sys/class/net/tailscale0/tun_flags": "0x1001\n"},
                       commands=ways | {"ip -4 route get 1.1.1.1": "1.1.1.1 dev tailscale0 table 52 src 100.101.102.103\n", "ip -6 route get 2606:4700:4700::1111": "2606:4700:4700::1111 dev tailscale0\n"})
    assert "tailscale0" in N.carrying_vpn_links(host, N.vpn_links(host)) and [o.status for o in said(cat, host)] == [Status.PASS] * 2


@pytest.mark.parametrize("conf", [STUB, f"{ROUTER} {STUB}", f"{TUNNEL} {STUB}"])
@pytest.mark.parametrize("known", [True, False])
def test_the_server_an_app_set_is_the_one_that_has_to_be_known(cat, tmp_path, conf, known):
    """The app told systemd-resolved a server of the user's own whose way couldn't be read. Only resolv.conf's were looked at, and with a router in it
    from before three checks passed; where systemd-resolved couldn't be asked at all, that router was "its DNS server ... as its settings ask"."""
    own = FOREIGN.replace("Link 5 (wg0)", "Link 5 (wg0-mullvad)").replace(TUNNEL, "192.168.1.9")
    host = mullvad(tmp_path, "", files={"/etc/resolv.conf": "".join(f"nameserver {a}\n" for a in conf.split()), "/etc/nsswitch.conf": "hosts: files dns\n"},
                   commands={"ip route get 192.168.1.1": "192.168.1.1 dev wlp0s20f3 src 192.168.1.5\n", f"ip route get {TUNNEL}": f"{TUNNEL} dev wg0-mullvad\n"})
    host.runner.outputs["resolvectl", "status"] = CommandResult((), 0, own) if known else CommandResult((), 124, "", "")
    if not known and conf == STUB:
        with pytest.raises(N.NoAnswer):
            said(cat, host)
        return
    leaks, plain = said(cat, host)
    assert leaks.status is Status.UNKNOWN and ("192.168.1.9" if known else "which DNS server its app set couldn't be read") in leaks.summary, leaks.summary
    assert plain.status is (Status.WARN if known and TUNNEL in conf else Status.UNKNOWN), plain.summary
    assert N.dns_ways(host)[0] == [] and N.dns_outside_tunnel(host) is None


def test_its_global_servers_can_be_the_files_own(cat, tmp_path):
    """While resolv.conf isn't its own, systemd-resolved takes the servers in it for its global ones: with the file its own it would have none."""
    head = "Global\n         Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported\n  resolv.conf mode: foreign\n"
    link = "\nLink 2 (eth0)\n    Current Scopes: DNS\n         Protocols: +DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported\n"
    for i, (status, there) in enumerate([(f"{head}Current DNS Server: {ROUTER}\n       DNS Servers: {ROUTER}\n{link}", False), (f"{head}       DNS Servers: {ROUTER} 9.9.9.9\n{link}", True),
                                         (f"{head}       DNS Servers: {ROUTER}\n{link}       DNS Servers: {ROUTER}\n", True)]):
        host = asking(tmp_path / str(i), f"{ROUTER} {STUB}", status=status)
        assert (ALONE in [s.title for s in steps(cat, host)]) is there


def test_a_file_that_names_none_isnt_said_to_name_one(cat, tmp_path):
    host = asking(tmp_path / "1", "search lan\n", "files resolve dns")
    host.sys_path("/proc/net").mkdir(parents=True, exist_ok=True)
    for name in ("udp", "tcp"):                                                 # (nothing listens there)
        host.sys_path(f"/proc/net/{name}").write_text("  sl  local_address rem_address\n")
    assert N.lookups(host) == (True, (), False) and [o.status for o in said(cat, host)] == [Status.PASS] * 2
    host = asking(tmp_path / "2", "127.0.0.1", "files resolve dns")            # (it does name one: whom that asks isn't known, and both say so)
    assert [o.status for o in said(cat, host)] == [Status.UNKNOWN] * 2
    step, = [s for s in steps(cat, asking(tmp_path / "3", "search lan\n", "files dns resolve", LEAKS)) if s.title == ALONE]
    assert "/etc/resolv.conf names no DNS server: programs ask one on this computer (127.0.0.1) before systemd-resolved" in step.text


OWN = "-LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported"
MAGIC = "100.100.100.100"


def magic(tmp_path, everywhere: str, conf: str, hosts: str = "files dns", full: bool = True):
    """Tailscale's own DNS as systemd-resolved's server for every name: its global one, or its link's with "~."; `full`: another VPN carries the traffic."""
    link = (f"\nLink 4 (tailscale0)\n    Current Scopes: {'DNS' if everywhere == 'link' else 'none'}\n         Protocols: -DefaultRoute {OWN}\n"
            + (f"       DNS Servers: {MAGIC}\n        DNS Domain: ~.\n" if everywhere == "link" else ""))
    status = f"Global\n         Protocols: {OWN}\n  resolv.conf mode: foreign\n" + (f"       DNS Servers: {MAGIC}\n" if everywhere == "global" else "") + link
    status += f"\nLink 5 (wg0)\n    Current Scopes: none\n         Protocols: -DefaultRoute {OWN}\n" + f"\nLink 2 (wlp0s20f3)\n    Current Scopes: none\n         Protocols: -DefaultRoute {OWN}\n"
    split = {"/proc/net/route": "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\nwlp0s20f3\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\n"}
    host = tunnel_host(tmp_path, status, files=({} if full else split) | {"/etc/resolv.conf": f"nameserver {conf}\n", "/etc/nsswitch.conf": f"hosts: {hosts}\n", "/sys/class/net/tailscale0/tun_flags": "0x1001\n"},
                       commands={f"ip route get {MAGIC}": f"{MAGIC} dev tailscale0 table 52 src 100.101.102.103\n", "ip route get 192.168.1.1": "192.168.1.1 dev wlp0s20f3\n"}
                       | ({} if full else {"ip -4 route get 1.1.1.1": "1.1.1.1 dev wlp0s20f3 src 192.168.1.5\n", "ip -6 route get 2606:4700:4700::1111": ""}))
    return host


@pytest.mark.parametrize("full", [True, False])
@pytest.mark.parametrize("everywhere, conf, hosts", [("global", MAGIC, "files resolve [!UNAVAIL=return] dns"), ("global", STUB, "files dns"), ("link", STUB, "files dns")])
def test_tailscales_dns_through_systemd_resolved_is_no_tunnel_of_another_vpn(cat, tmp_path, everywhere, conf, hosts, full):
    """"DNS queries go through the VPN" and "inside the VPN tunnel (tailscale0), encrypted on their way": its program sends them on, wherever it is told to. And without
    another VPN it was "sent unencrypted", which nothing here says."""
    host = magic(tmp_path, everywhere, conf, hosts, full)
    leaks, plain = said(cat, host)
    assert plain.status is Status.UNKNOWN and f"Tailscale's program on this computer ({MAGIC})" in plain.summary, plain.summary
    assert N.dns_ways(host)[0] == [] and leaks.status is (Status.UNKNOWN if full else Status.PASS), leaks.summary


def test_tailscales_dns_beside_another_program_here(cat, tmp_path):
    host = magic(tmp_path, "", f"{MAGIC}\nnameserver 127.0.0.1", full=False)
    host.runner.outputs["resolvectl", "status"] = GONE
    plain = said(cat, host)[1]
    assert plain.status is Status.UNKNOWN and f"programs on this computer ({MAGIC}, 127.0.0.1), one of them Tailscale's" in plain.summary


SOCKETS = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"


@pytest.mark.parametrize("udp, udp6, alone", [
    ("", "", True), ("0100007F:0277", "", True), ("3500007F:0035", "", True),         # (nobody; another port; systemd-resolved's own at 127.0.0.53)
    ("0100007F:0035", "", False), ("00000000:0035", "", False), ("", "0" * 32 + ":0035", False), ("", "0000000000000000FFFF00000100007F:0035", False), (None, "", False)])
def test_a_file_that_names_none_has_the_program_here_asked(cat, tmp_path, udp, udp6, alone):
    """dnsmasq at 127.0.0.1, where the C library asks when resolv.conf names no server: "DNS queries go through the VPN", whomever that one asks."""
    host = asking(tmp_path, "search lan\n", "files resolve dns")
    (host.sys_path("/proc/net")).mkdir(parents=True, exist_ok=True)
    for name, at in (("udp", udp), ("tcp", ""), ("udp6", udp6)):
        if at is not None:
            host.sys_path(f"/proc/net/{name}").write_text(SOCKETS + (f"   0: {at} 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 1 2 0 0\n" if at else ""))
    assert N.lookups(host) == (True, () if alone else ("127.0.0.1",), False)
    leaks, plain = said(cat, host)
    assert {leaks.status, plain.status} == {Status.PASS if alone else Status.UNKNOWN}, (leaks.summary, plain.summary)
    host.runner.outputs["resolvectl", "status"] = CommandResult((), 0, RESOLVECTL_LEAK.replace("-DNSOverTLS", "+DNSOverTLS"))
    plain = said(cat, host)[1]
    assert "also names" not in plain.summary and ("names no server, at 127.0.0.1" in plain.summary) is not alone, plain.summary


@pytest.mark.parametrize("conf, servers", [("2001:4860:4860:0:0:0:0:8888", "2001:4860:4860::8888"), ("FD00::1", "fd00::1"), ("fe80::1%eth0", "fe80::1"),
                                           (f"{ROUTER} {STUB} 8.8.8.8 9.9.9.9", f"{ROUTER} 8.8.8.8 9.9.9.9")])
def test_the_files_own_servers_are_known_however_they_are_written(cat, tmp_path, conf, servers):
    """"Have programs ask systemd-resolved alone", which then has nobody to ask: it takes the servers from that very file."""
    head = f"Global\n         Protocols: {OWN}\n  resolv.conf mode: foreign\n       DNS Servers: {servers}\n"
    host = asking(tmp_path, conf if STUB in conf else f"{conf} {STUB}", status=f"{head}\nLink 2 (eth0)\n    Current Scopes: DNS\n         Protocols: +DefaultRoute {OWN}\n")
    assert ALONE not in [s.title for s in steps(cat, host)]


# ------------------------------------------------------------------ a server that is a program on this computer

HOME_LINK = f"\nLink 2 (wlp0s20f3)\n    Current Scopes: DNS\n         Protocols: +DefaultRoute {OWN}\n       DNS Servers: 192.168.1.1\n"


def running(tmp_path, status, conf=STUB, program="dnscrypt-proxy", commands=None):
    """No VPN; `program` runs."""
    return make_host(tmp_path, files={"/etc/resolv.conf": f"nameserver {conf}\n", "/etc/nsswitch.conf": "hosts: files dns\n", "/sys/class/net/wlp0s20f3/uevent": "DEVTYPE=wlan\n",
                                      "/proc/900/comm": program + "\n", "/proc/900/cmdline": program + "\0",
                                      **({} if status is GONE else {"/proc/901/comm": "systemd-resolve\n", "/proc/901/cmdline": "/usr/lib/systemd/systemd-resolved\0"})},
                     commands={"resolvectl status": status,  "ip route get 192.168.1.1": "192.168.1.1 dev wlp0s20f3 src 192.168.1.20\n",
                               "ip route get 192.168.1.20": "local 192.168.1.20 dev lo src 192.168.1.20\n", "ip route get 172.17.0.2": "172.17.0.2 dev docker0 src 172.17.0.1\n", **(commands or {})})


def globally(server: str, own: str = OWN) -> str:
    return f"Global\n         Protocols: {own}\n  resolv.conf mode: stub\nCurrent DNS Server: {server}\n       DNS Servers: {server}\n        DNS Domain: ~.\n" + HOME_LINK


@pytest.mark.parametrize("own", [OWN, OWN.replace("-DNSOverTLS", "DNSOverTLS=opportunistic"), OWN.replace("-DNSOverTLS", "+DNSOverTLS")])
@pytest.mark.parametrize("server", ["127.0.0.1", "127.0.0.1:5353", "[::1]:5353"])
def test_systemd_resolved_can_ask_a_program_on_this_computer(cat, tmp_path, server, own):
    """dnscrypt-proxy as its server: "DNS queries are sent unencrypted", though they never leave the computer so. As with resolv.conf naming it, what sends them on is what counts."""
    good = said(cat, running(tmp_path / "a", globally(server, own)))[1]
    assert good.status is Status.PASS and "a local encrypting resolver (dnscrypt-proxy" in good.summary, good.summary
    for i, other in enumerate(("unbound", "pihole-FTL", "dnsmasq")):
        o = said(cat, running(tmp_path / str(i), globally(server, own), program=other))[1]
        assert o.status is Status.UNKNOWN and f"a local resolver at {server}" in o.summary, o.summary
    link = f"Global\n         Protocols: {own}\n  resolv.conf mode: stub\n" + HOME_LINK.replace("192.168.1.1", server).replace(OWN, own)
    assert said(cat, running(tmp_path / "link", link))[1].status is Status.PASS


def test_which_program_answers_is_told_by_the_port_that_is_asked(cat, tmp_path):
    """dnsmasq at port 53, and systemd-resolved asks 5353."""
    def answers(name, server, *sockets):
        """`sockets`: "127.0.0.1:53", which unbound has, or "0.0.0.0:5353 chrome"."""
        ss = "".join(f'udp UNCONN 0 0 {at} 0.0.0.0:* users:(("{who or "unbound"}",pid=900,fd=5))\n' for at, _, who in (s.partition(" ") for s in sockets))
        o = detect(cat, "net.dns_unencrypted", make_scan(running(tmp_path / name, globally(server), program="unbound"), listeners=parse_ss(ss)))
        return {e.label: e.value for e in o.evidence}[f"Answering at {server}"]
    assert answers("a", "127.0.0.1:5353", "127.0.0.1:5353") == "unbound"
    assert answers("b", "[::1]:5353", "[::1]:5353") == "unbound"
    assert answers("c", "127.0.0.1:5335", "0.0.0.0:5335") == "unbound"
    # a browser listens at 5353 too, for the names of the local network
    assert answers("mdns", "127.0.0.1:5353", "0.0.0.0:5353 chrome") == "couldn't be told"
    assert answers("both", "127.0.0.1:5353", "0.0.0.0:5353 chrome", "127.0.0.1:5353") == "unbound"
    assert answers("d", "127.0.0.1:5353", "127.0.0.1:53") == "couldn't be told" == answers("e", "127.0.0.1", "127.0.0.1:5353")


def test_a_resolver_in_a_container_or_at_this_computers_own_address(cat, tmp_path):
    """Pi-hole in Docker, or unbound at the card's address, in /etc/resolv.conf or as systemd-resolved's server: "sent unencrypted". dnscrypt-proxy, that runs too, isn't who answers in a container."""
    for i, status in enumerate((globally("172.17.0.2"), GONE)):
        o = said(cat, running(tmp_path / f"c{i}", status, conf="172.17.0.2" if status is GONE else STUB))[1]
        assert o.status is Status.UNKNOWN and "172.17.0.2: it is in a container or a virtual machine of this computer" in o.summary, o.summary
    # at an address of the computer's own but the loopback ones, the only resolver that is known to run needn't be who answers (NetBird's does at its tunnel's)
    for i, status in enumerate((globally("192.168.1.20"), GONE)):
        host = running(tmp_path / f"own{i}", status, conf="192.168.1.20" if status is GONE else STUB)
        o = said(cat, host)[1]
        assert o.status is Status.UNKNOWN and "192.168.1.20: which program answers there couldn't be seen" in o.summary, o.summary
        listening = parse_ss('udp UNCONN 0 0 192.168.1.20:53 0.0.0.0:* users:(("dnscrypt-proxy",pid=900,fd=5))\n')
        assert detect(cat, "net.dns_unencrypted", make_scan(host, listeners=listening)).status is Status.PASS
    # a server elsewhere beside it, or alone, is as plain as before
    for i, (status, conf) in enumerate(((globally("127.0.0.1 192.168.1.1"), STUB), (GONE, "127.0.0.1\nnameserver 192.168.1.1"), (globally("192.168.1.1"), STUB), (GONE, "192.168.1.1"))):
        assert said(cat, running(tmp_path / f"r{i}", status, conf=conf))[1].status is Status.FAIL


@pytest.mark.parametrize("conf, hosts", [(STUB, "files dns"), (TUNNEL, "files dns")])
def test_a_split_tunnels_own_server_is_asked_inside_it(cat, tmp_path, conf, hosts):
    """A WireGuard connection to the network at home, whose DNS server takes every name: "sent unencrypted" through systemd-resolved, and "inside the VPN tunnel" by resolv.conf."""
    split = {"/proc/net/route": "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\nwlp0s20f3\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\n"}
    routes = {"ip -4 route get 1.1.1.1": "1.1.1.1 dev wlp0s20f3 src 192.168.1.5\n", "ip -6 route get 2606:4700:4700::1111": "", "ip route get 192.168.1.1": "192.168.1.1 dev wlp0s20f3\n",
              "systemctl --version": "systemd 255 (255.4)\n"}

    def at(name, status, server=conf):
        return said(cat, tunnel_host(tmp_path / name, status, files=split | {"/etc/resolv.conf": f"nameserver {server}\n", "/etc/nsswitch.conf": f"hosts: {hosts}\n"}, commands=routes))[1]
    wg = f"\nLink 5 (wg0)\n    Current Scopes: DNS\n         Protocols: -DefaultRoute {OWN}\n       DNS Servers: {TUNNEL}\n        DNS Domain: ~.\n"
    top = f"Global\n         Protocols: {OWN}\n  resolv.conf mode: stub\n"
    o = at("in", top + HOME_LINK + wg if conf == STUB else GONE)
    assert o.status is Status.PASS and "inside the VPN tunnel (wg0)" in o.summary and TUNNEL in o.summary, o.summary
    if conf == STUB:
        # only its own names go there: the rest are the router's; and a router's domain of its own is said beside it
        assert at("some", top + HOME_LINK + wg.replace("~.", "~home.example")).status is Status.FAIL
        o = at("lan", top + HOME_LINK + "        DNS Domain: ~corp.example\n" + wg)
        assert o.status is Status.WARN and "corp.example" in o.summary and "sent unencrypted" in o.summary, o.summary
        o = at("both", top.replace("stub\n", "stub\n       DNS Servers: 127.0.0.1\n        DNS Domain: ~.\n") + HOME_LINK + wg)
        assert o.status is Status.UNKNOWN and f"to a VPN's server ({TUNNEL})" in o.summary, o.summary


WIFI_LINK, WG_LINK = ((f"\nLink {n} ({name})\n    Current Scopes: DNS\n         Protocols: {{}}DefaultRoute {OWN}\n       DNS Servers: {{}}\n") for n, name in ((2, "wlp0s20f3"), (5, "wg0")))


def split_tunnel(tmp_path, links, routes=None, version=259, top=""):
    """A VPN that carries some networks only; each lookup goes to systemd-resolved. `routes`: what an address is reached through."""
    files = {"/proc/net/route": "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\nwlp0s20f3\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\n",
             "/etc/resolv.conf": f"nameserver {STUB}\n", "/etc/nsswitch.conf": "hosts: files dns\n"}
    commands = {"ip -4 route get 1.1.1.1": "1.1.1.1 dev wlp0s20f3 src 192.168.1.5\n", "ip -6 route get 2606:4700:4700::1111": "", "ip route get 1.1.1.1": "1.1.1.1 dev wlp0s20f3\n",
                "ip route get 192.168.1.1": "192.168.1.1 dev wlp0s20f3\n", "systemctl --version": f"systemd {version} ({version}.1)\n" if version else CommandResult((), 1, "", "")}
    commands |= {f"ip route get {a}": f"{a} dev {via}\n" if via else CommandResult((), 2, "", "RTNETLINK answers: Network is unreachable\n") for a, via in (routes or {}).items()}
    return tunnel_host(tmp_path, f"Global\n         Protocols: {OWN}\n  resolv.conf mode: stub\n{top}" + links, files=files, commands=commands)


@pytest.mark.parametrize("server", ["1.1.1.1", "192.168.1.1"])
def test_one_server_on_two_links_is_asked_through_both(cat, tmp_path, server):
    """1.1.1.1 on the Wi-Fi and in a WireGuard file: "inside the VPN tunnel (wg0)", for the last link that has it was the one that counted."""
    wifi, wg = WIFI_LINK.format("+", server), WG_LINK.format("+", server)
    for i, links in enumerate((wifi + wg, wg + wifi)):
        assert said(cat, split_tunnel(tmp_path / str(i), links))[1].status is Status.FAIL
    assert said(cat, split_tunnel(tmp_path / "global", wg, top=f"       DNS Servers: {server}\n"))[1].status is Status.FAIL
    assert said(cat, split_tunnel(tmp_path / "apart", WIFI_LINK.format("-", server) + wg))[1].status is Status.PASS          # (the Wi-Fi's is asked nothing)


@pytest.mark.parametrize("version, status", [(259, Status.FAIL), (248, Status.FAIL), (247, Status.PASS), (0, Status.FAIL)])
def test_a_wifis_own_server_is_asked_through_the_wifi(cat, tmp_path, version, status):
    """A university's server at 10.1.1.1, and a tunnel that carries 10.0.0.0/8: by the route it was "inside the VPN tunnel", and systemd-resolved asks a link's server through that link."""
    links = WIFI_LINK.format("+", "10.1.1.1") + WG_LINK.format("-", "10.2.0.1")
    o = said(cat, split_tunnel(tmp_path / "a", links, {"10.1.1.1": "wg0"}, version))[1]
    assert o.status is status, o.summary
    # and one in the range of this computer's containers isn't one of them
    if version != 247:
        assert said(cat, split_tunnel(tmp_path / "b", WIFI_LINK.format("+", "172.17.0.9"), {"172.17.0.9": "docker0"}, version))[1].status is Status.FAIL
    # what systemd-resolved asks of no link goes by the route
    assert said(cat, split_tunnel(tmp_path / "c", WG_LINK.format("-", "10.2.0.1"), {"10.1.1.1": "wg0"}, version, "       DNS Servers: 10.1.1.1\n"))[1].status is Status.PASS


def test_a_tunnels_second_server_that_cant_be_reached_is_no_plain_lookup(cat, tmp_path):
    """DNS = 10.2.0.1, fd42::1 on a computer without IPv6: "sent unencrypted"."""
    links = WIFI_LINK.format("-", "192.168.1.1") + WG_LINK.format("+", "10.2.0.1 fd42::1")
    o = said(cat, split_tunnel(tmp_path / "a", links, {"fd42::1": ""}))[1]
    assert o.status is Status.UNKNOWN and "(fd42::1)" in o.summary, o.summary
    assert said(cat, split_tunnel(tmp_path / "b", WIFI_LINK.format("+", "192.168.1.1 fd42::1") + WG_LINK.format("+", "10.2.0.1"), {"fd42::1": ""}))[1].status is Status.FAIL
    assert said(cat, split_tunnel(tmp_path / "c", WIFI_LINK.format("+", "fd42::1"), {"fd42::1": ""}))[1].status is Status.FAIL
    # (with DNS over TLS it doesn't matter which way)
    o = said(cat, split_tunnel(tmp_path / "d", links.replace("-DNSOverTLS", "+DNSOverTLS"), {"fd42::1": ""}))[1]
    assert o.status is Status.PASS and "DNS over TLS" in o.summary, o.summary


def test_the_step_counts_on_no_server_of_the_vpns(cat, tmp_path):
    """systemd-resolved had the tunnel's server alone: with the VPN off, a resolv.conf that names nobody else left no DNS."""
    for i, (wifi, offered) in enumerate(((WIFI_LINK.format("-", "x").replace("       DNS Servers: x\n", ""), False), (WIFI_LINK.format("+", ROUTER), True))):
        host = split_tunnel(tmp_path / str(i), wifi + WG_LINK.format("+", TUNNEL) + "        DNS Domain: ~.\n")
        host.sys_path("/etc/resolv.conf").write_text(f"nameserver {ROUTER}\n")
        host.sys_path("/etc/nsswitch.conf").write_text("hosts: files resolve dns\n")
        assert (ALONE in [s.title for s in steps(cat, host, "net.dns_unencrypted")]) is offered


def test_tailscales_dns_beside_a_split_tunnels_server(cat, tmp_path):
    host = magic(tmp_path, "", f"{MAGIC}\nnameserver {TUNNEL}", full=False)
    host.runner.outputs["resolvectl", "status"] = GONE
    plain = said(cat, host)[1]
    assert plain.status is Status.UNKNOWN and f"a program on this computer ({MAGIC}), Tailscale's, and to a VPN's server ({TUNNEL})" in plain.summary, plain.summary
    for i, (everywhere, conf) in enumerate((("", MAGIC), ("global", f"{MAGIC}"))):               # ("resolve", then "dns", which asks it too)
        plain = said(cat, magic(tmp_path / str(i), everywhere or "link", conf, "files resolve dns", full=False))[1]
        assert plain.status is Status.UNKNOWN and "Tailscale's program on this computer" in plain.summary, plain.summary
