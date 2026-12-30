"""The review of 9a60707, on DNS servers at this computer's own addresses: each has to be known, whichever comes first; and one that sends lookups on as it is set to is judged
though the others are asked with DNS over TLS."""

from __future__ import annotations

import pytest
from conftest import detect, make_scan
from daprivacyscanner.model import Status
from daprivacyscanner.network import parse_ss
from test_review_b15_asked_first import OWN, globally, running
from test_review_b15_lookups import STUB

TLS = OWN.replace("-DNSOverTLS", "+DNSOverTLS")


def ss(*sockets: str) -> list:
    """Each "address:port", or "address:port program"."""
    out = ""
    for s in sockets:
        at, _, program = s.partition(" ")
        out += "".join(f"{proto} {'UNCONN' if proto == 'udp' else 'LISTEN'} 0 0 {at} 0.0.0.0:*" + (f' users:(("{program}",pid=900,fd=5))' if program else "") + "\n"
                       for proto in ("udp", "tcp"))
    return parse_ss(out)


def judged(cat, tmp_path, servers: str, sockets=(), own=OWN, program="dnscrypt-proxy", conf=STUB, others=()):
    status = globally(servers, own).replace("Current DNS Server: " + servers, "Current DNS Server: " + servers.split()[0])
    h = running(tmp_path, status, conf=conf, program=program)
    for i, name in enumerate(others):
        d = h.sys_path(f"/proc/{910 + i}")
        d.mkdir()
        (d / "comm").write_text(name + "\n")
        (d / "cmdline").write_bytes(name.encode() + b"\0")
    return detect(cat, "net.dns_unencrypted", make_scan(h, listeners=ss(*sockets)))


KNOWN, UNNAMED = "127.0.0.1:53 dnscrypt-proxy", "127.0.0.2:53"


@pytest.mark.parametrize("servers", ["127.0.0.1 127.0.0.2", "127.0.0.2 127.0.0.1"])
def test_one_known_program_doesnt_speak_for_another(cat, tmp_path, servers):
    o = judged(cat, tmp_path, servers, (KNOWN, UNNAMED), others=("unbound",))
    assert o.status is Status.UNKNOWN and "answers at 127.0.0.2" in o.summary and "127.0.0.1" not in o.summary.split("couldn't be seen")[0].split("answers")[1], o.summary


@pytest.mark.parametrize("sockets, others, status, words", [
    ((KNOWN, "127.0.0.2:53 dnscrypt-proxy"), (), Status.PASS, "the program listening there"),
    ((KNOWN, "127.0.0.2:53 unbound"), (), Status.UNKNOWN, "several programs listen on port 53 (dnscrypt-proxy, unbound)"),
    # nothing else that answers DNS runs: the unnamed one is its too
    ((KNOWN, UNNAMED), (), Status.PASS, "the only DNS server running here"),
    # one socket at every address answers at both, but where another program has one at the address itself
    (("0.0.0.0:53 dnscrypt-proxy",), ("unbound",), Status.PASS, "the program listening there"),
    (("0.0.0.0:53 dnscrypt-proxy", UNNAMED), ("unbound",), Status.UNKNOWN, "answers at 127.0.0.2 couldn't be seen"),
    # another port, or IPv6 alone, isn't it
    (("127.0.0.1:53 dnscrypt-proxy", "127.0.0.2:5300 dnscrypt-proxy"), ("unbound",), Status.UNKNOWN, "answers at 127.0.0.2 couldn't be seen"),
    ((KNOWN, "[::]:53 dnscrypt-proxy"), ("unbound",), Status.UNKNOWN, "answers at 127.0.0.2 couldn't be seen"),
    ((), ("unbound",), Status.UNKNOWN, "which of dnscrypt-proxy, unbound answers there couldn't be seen")])
def test_each_address_is_known_by_itself(cat, tmp_path, sockets, others, status, words):
    o = judged(cat, tmp_path, "127.0.0.1 127.0.0.2", sockets, others=others)
    assert o.status is status and words in o.summary, o.summary


def test_and_each_port(cat, tmp_path):
    o = judged(cat, tmp_path, "127.0.0.1 127.0.0.1:5353", (KNOWN, "127.0.0.1:5353"), others=("unbound",))
    assert o.status is Status.UNKNOWN, o.summary


@pytest.mark.parametrize("servers", ["127.0.0.1 192.168.1.1", "192.168.1.1 127.0.0.1"])
@pytest.mark.parametrize("program, status, words", [
    ("dnscrypt-proxy", Status.PASS, "Some DNS lookups go through a local encrypting resolver (dnscrypt-proxy"),
    ("unbound", Status.UNKNOWN, "Some DNS lookups go through a local resolver at 127.0.0.1")])
def test_a_local_one_beside_one_asked_over_tls(cat, tmp_path, servers, program, status, words):
    o = judged(cat, tmp_path, servers, own=TLS, program=program)
    assert o.status is status and words in o.summary, o.summary
    assert [e.value for e in o.evidence if e.label == "Asked with DNS over TLS"] == ["192.168.1.1"]
    if status is Status.PASS:
        assert "the others to servers that are asked with DNS over TLS" in o.summary


def test_beside_one_that_isnt_nothing_changed(cat, tmp_path):
    o = judged(cat, tmp_path, "127.0.0.1 192.168.1.1", program="unbound")
    assert o.status is Status.FAIL, o.summary
    assert judged(cat, tmp_path / "2", "192.168.1.1", own=TLS).status is Status.PASS
