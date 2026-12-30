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
from conftest import make_host, make_scan
from daprivacyscanner import online
from daprivacyscanner.checks import load_all
from daprivacyscanner.checks import network as N
from daprivacyscanner.checks import online as O
from daprivacyscanner.host import CommandResult
from daprivacyscanner.model import Status
from daprivacyscanner.online import DEFAULTS, DnsReply, FakeNet, RealNet, Resolved, dns_question, dns_reply
from daprivacyscanner.server import create_app
from fastapi.testclient import TestClient
from test_checks_network import RESOLVECTL_LEAK, RESOLVECTL_ROUTED
from test_review_b15_lookups import GONE, STUB, said, steps
from test_review_b15_lookups import online as leak_test
from test_review_b15_online import resolving
from test_vpn_dns import mullvad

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
    """Mullvad VPN's own server first, then systemd-resolved, which would ask the Wi-Fi's: its app rejects that. A server of the user's own on the
    local network, named first, is let out to."""
    leaks = LEAKS.replace("Link 5 (wg0)", "Link 5 (wg0-mullvad)")
    ways = {"ip route get 10.64.0.1": "10.64.0.1 dev wg0-mullvad\n", "ip route get 192.168.1.1": "192.168.1.1 dev wlp0s20f3 src 192.168.1.5\n"}
    for i, (first, status, out) in enumerate([("10.64.0.1", Status.PASS, []), (ROUTER, Status.WARN, [f"{ROUTER} (through wlp0s20f3)"])]):
        host = mullvad(tmp_path / str(i), leaks, files={"/etc/resolv.conf": f"nameserver {first}\nnameserver {STUB}\n", "/etc/nsswitch.conf": "hosts: files dns\n"}, commands=ways)
        o = said(cat, host)[0]
        assert o.status is status and N.dns_outside_tunnel(host) == out and bool(N.dns_ways(host)[0]) == (not out), o.summary
        assert ("wlp0s20f3" in o.summary) == bool(out) and f"its DNS server is on your local network ({ROUTER} (through wlp0s20f3))" in o.summary or not out
        assert any("wlp0s20f3" in n.text and "rejects lookups" in n.title for n in o.notes)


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

