"""What fresh readers found in the fixes for findings 8 to 10 of the review of 90f51be, and what no test noticed in them: where lookups go, by whom that is
decided, and what is said of the names that go elsewhere."""

from __future__ import annotations

import pytest
import test_online as T
from conftest import detect, ev, make_scan
from daprivacyscanner import report
from daprivacyscanner.checks import load_all
from daprivacyscanner.checks import network as N
from daprivacyscanner.host import CANT_RUN, CommandResult
from daprivacyscanner.model import Status
from daprivacyscanner.runner import Runner
from daprivacyscanner.vpn import resolver_addresses
from test_checks_network import RESOLVECTL_LEAK, RESOLVECTL_ROUTED
from test_review_b15_online import CLOUDFLARE, M247, resolving
from test_review_b15_online import report as answers
from test_vpn_dns import mullvad

MINE = RESOLVECTL_ROUTED.replace("Link 5 (wg0)", "Link 5 (wg0-mullvad)")
WIFI = "       DNS Servers: 192.168.1.1\n"
STUB = "127.0.0.53"
CARD = "wlp0s20f3"
CHECKS = ("net.vpn_leaks", "net.dns_unencrypted")


def domains(*names, status=RESOLVECTL_ROUTED):
    """The Wi-Fi's link with these domains."""
    assert WIFI in status
    return status.replace(WIFI, WIFI + "        DNS Domain: " + "\n                    ".join(names) + "\n")


def said(cat, host, *ids):
    return [detect(cat, i, make_scan(host)) for i in ids or CHECKS]


def online(cat, host):
    return T.run(cat, "net.dns_leak", host, answers("203.0.114.7", M247, CLOUDFLARE), vpn_active=True)


def steps(cat, host, id="net.vpn_leaks"):
    scan = make_scan(host)
    return load_all()[id](cat[id]).plan_guide(scan, detect(cat, id, scan)).steps


# ------------------------------------------------------------------ an app whose own server can't be told

@pytest.mark.parametrize("text", [MINE.replace("10.2.0.1", "192.168.1.9"),                                            # the way to it
                                  MINE.replace("       DNS Servers: 10.2.0.1\n", "")], ids=["the way", "which"])         # which it is
def test_every_check_of_it_says_it_isnt_known(cat, tmp_path, text):
    """One said it wasn't, and the two beside it that every lookup went into the tunnel."""
    host = mullvad(tmp_path, text)
    leaks, plain = said(cat, host)
    assert leaks.status is Status.UNKNOWN and plain.status is Status.UNKNOWN and "Mullvad" in plain.summary and "outside the tunnel, unencrypted" in plain.summary
    assert N.app_unsure(host) == "Mullvad VPN" and N.dns_outside_tunnel(host) is None and not N.dns_ways(host)[0]
    there = online(cat, host)
    assert there.status is not Status.PASS and "couldn't be told" in str(ev(there)["Lookups that leave this computer outside the tunnel (its settings)"])


def test_and_where_it_can_be_told_nothing_is_unsure(cat, tmp_path):
    host = mullvad(tmp_path / "1", MINE)
    assert [o.status for o in said(cat, host)] == [Status.PASS, Status.PASS] and N.app_unsure(host) == ""
    # a server of the user's own on the local network, asked outside: unencrypted, and known
    host = mullvad(tmp_path / "2", MINE.replace("10.2.0.1", "192.168.1.9"), commands={"ip route get 192.168.1.9": f"192.168.1.9 dev {CARD}\n"})
    assert [o.status for o in said(cat, host)] == [Status.WARN, Status.FAIL] and N.dns_outside_tunnel(host) == [f"192.168.1.9 (through {CARD})"]
    assert N.app_unsure(resolving(tmp_path / "3", STUB, RESOLVECTL_ROUTED)) == ""


# ------------------------------------------------------------------ who answers

GONE = CommandResult((), 1, "", "Failed to get global data: Unit dbus-org.freedesktop.resolve1.service not found.\n")
ARCH = "hosts: mymachines resolve [!UNAVAIL=return] files myhostname dns\n"


@pytest.mark.parametrize("status, nsswitch, asks", [(GONE, ARCH, False), (MINE, ARCH, True), (MINE, "hosts: files dns\n", False), (GONE, "hosts: files dns\n", False),
                                                   (CommandResult((), CANT_RUN, "", "couldn't be run"), ARCH, None), (MINE, "passwd: files\n", False)])
def test_archs_nsswitch_names_a_resolver_that_isnt_running(cat, tmp_path, status, nsswitch, asks):
    host = mullvad(tmp_path, status, files={"/etc/resolv.conf": "nameserver 10.64.0.1\n", "/etc/nsswitch.conf": nsswitch},
                   commands={"ip route get 10.64.0.1": "10.64.0.1 dev wg0-mullvad\n"})
    assert N.resolved_answers(host) is asks
    if asks is False:
        assert said(cat, host)[0].status is Status.PASS


# ------------------------------------------------------------------ a DNS delegate (systemd 258), which is listed after the links

DELEGATE = "\nDelegate corp\n Current DNS Server: 192.168.1.7\n        DNS Servers: 192.168.1.7\n                     192.168.1.8\n         DNS Domain: ~corp.example\n      Default Route: no\n"


def test_a_delegates_servers_arent_the_last_links(cat, tmp_path):
    routes = {"ip route get 192.168.1.7": f"192.168.1.7 dev {CARD}\n", "ip route get 192.168.1.8": f"192.168.1.8 dev {CARD}\n"}
    last = max(RESOLVECTL_ROUTED.split("\nLink "), key=lambda x: RESOLVECTL_ROUTED.index(x)).split("(")[1].split(")")[0]
    host = resolving(tmp_path / "1", STUB, RESOLVECTL_ROUTED + DELEGATE, **routes)
    links = N.resolved_links(host)
    assert links["Delegate corp"]["domains"] == ["corp.example"] and "corp.example" not in links[last]["domains"] and not links["Delegate corp"]["default_route"]
    assert resolver_addresses(host)["Delegate corp"] == ["192.168.1.7", "192.168.1.8"] and "192.168.1.7" not in resolver_addresses(host)[last]
    apart, = N.names_apart(host, ["wg0"], ["wg0"])
    assert apart.links == ("Delegate corp",) and apart.ways == (f"192.168.1.7 (through {CARD})", f"192.168.1.8 (through {CARD})")
    assert [o.status for o in said(cat, host)] == [Status.WARN, Status.WARN]
    step, = [s for s in steps(cat, host) if "delegate" in s.title]
    assert step.title.endswith("names under corp.example") and step.commands == ["grep -rs . --include=corp.dns-delegate /etc/systemd /run/systemd /usr/lib/systemd"]
    assert not any("resolvectl domain Del" in c for s in steps(cat, host) for c in s.commands)
    # in the tunnel, it is the VPN's as well
    host = resolving(tmp_path / "2", STUB, RESOLVECTL_ROUTED + DELEGATE, **{k: v.replace(CARD, "wg0") for k, v in routes.items()})
    assert [o.status for o in said(cat, host)] == [Status.PASS, Status.PASS] and N.names_apart(host, ["wg0"], ["wg0"]) == []


@pytest.mark.parametrize("dot, way, leaks", [("+", CARD, Status.FAIL), ("-", CARD, Status.FAIL), ("-", "wg0", Status.PASS)])
def test_a_delegate_that_is_asked_every_name(cat, tmp_path, dot, way, leaks):
    text = RESOLVECTL_ROUTED.replace("-DNSOverTLS", f"{dot}DNSOverTLS", 1).replace("~.", "wg.example") + DELEGATE.replace("~corp.example", "~.")
    host = resolving(tmp_path, STUB, text, **{f"ip route get 192.168.1.{n}": f"192.168.1.{n} dev {way}\n" for n in (7, 8)})
    assert N.resolved_destinations(N.resolved_links(host)) == ["Delegate corp"]
    assert N.resolved_links(host)["Delegate corp"]["dot"] == ("yes" if dot == "+" else "no")
    vpn, plain = said(cat, host)
    assert vpn.status is leaks and (leaks is Status.PASS or f"192.168.1.7 (through {CARD})" in vpn.summary)
    assert plain.status is (Status.PASS if dot == "+" or way == "wg0" else Status.FAIL)
    assert N.dns_ways(host)[0] == (["wg0"] if way == "wg0" else [])


# ------------------------------------------------------------------ names that go elsewhere

@pytest.mark.parametrize("domain", ["domain_not_set.invalid", "router", "gateway", "vodafone.station", "wlan", "mshome.net", "intern", "modem", "homenet"])
def test_a_routers_own_ending_is_nobodys_site(cat, tmp_path, domain):
    assert [o.status for o in said(cat, resolving(tmp_path, STUB, domains(domain)))] == [Status.PASS, Status.PASS]


def test_a_companys_domain_behind_many_others_is_left_out_of_a_report(cat, tmp_path):
    """A VPN's or an office's own reverse zones are a dozen: the domain after them stood in the text, and nothing said that it was a name."""
    reverse = ["~10.in-addr.arpa", *(f"~{n}.172.in-addr.arpa" for n in range(16, 32)), "~168.192.in-addr.arpa"]
    ours = [f"~vpn{n}.acme-works.example" for n in range(12)]
    host = resolving(tmp_path, STUB, domains(*reverse, *ours))
    done = Runner(cat, host).scan(only=[*CHECKS]).to_dict()
    for kind in ("text", "json"):
        assert "acme-works" in report.export(done, cat, kind, host, redact=False) and "acme-works" not in report.export(done, cat, kind, host, redact=True)
    labels = [e.label for e in said(cat, host)[0].evidence]
    assert [x for x in labels if "acme" in x] == [f"vpn{n}.acme-works.example" for n in range(12)] and sum("Names under" in x for x in labels) == 10


@pytest.mark.parametrize("n, shown", [(1, "names under a0.example"), (2, "names under a0.example and a1.example"), (3, "names under a0.example, a1.example and a2.example"),
                                      (4, "names under a0.example, a1.example, a2.example and 1 more")])
def test_how_many_are_named(n, shown):
    assert N.names_under([N.NamesApart(f"a{k}.example", (), (), False) for k in range(n)]) == shown


@pytest.mark.parametrize("domain, sites", [("com", True), ("au", True), ("co.uk", True), ("gov.au", True), ("acme.uk", False), ("co.acme", False), ("acme.com", False), ("a.co.uk", False),
                                           ("lan", False), ("example", False), ("co.com", False)])
def test_what_every_site_can_be_under(domain, sites):
    assert N.anybodys_sites(domain) is sites


def test_the_command_leaves_the_connection_asked_no_more_than_before(cat, tmp_path):
    """A connection with a domain for routing alone isn't asked other names; with none, it is asked them all, in the clear."""
    text = domains("~corp.example", status=RESOLVECTL_LEAK).replace("+DefaultRoute", "-DefaultRoute", 1)
    commands = [c for s in steps(cat, resolving(tmp_path / "1", STUB, text)) for c in s.commands]
    assert commands[commands.index(f'sudo resolvectl domain {CARD} ""') + 1] == f"sudo resolvectl default-route {CARD} no"
    # one that is asked them now, and may be
    commands = [c for s in steps(cat, resolving(tmp_path / "2", STUB, domains("corp.example"))) for c in s.commands]
    assert f'sudo resolvectl domain {CARD} ""' in commands and ("default-route" in " ".join(commands)) is (not N.resolved_links(
        resolving(tmp_path / "3", STUB, domains("corp.example")))[CARD]["default_route"])


@pytest.mark.parametrize("vpn", [True, False])
def test_the_encrypted_dns_guide_is_about_those_names_then(cat, tmp_path, vpn):
    """It offered an encrypting provider for all of them, which the names under the domain wouldn't go to either."""
    from conftest import make_host
    if vpn:
        host = resolving(tmp_path, STUB, domains("~corp.example"))
    else:                                               # every lookup is encrypted, but for the company's
        text = "Global\n       Protocols: +DNSOverTLS\n     DNS Servers: 9.9.9.9\n      DNS Domain: ~.\n\nLink 2 (eth0)\n    Current Scopes: DNS\n" \
               "         Protocols: -DefaultRoute -DNSOverTLS\n       DNS Servers: 192.168.1.1\n        DNS Domain: ~corp.example\n"
        host = make_host(tmp_path, files={"/etc/resolv.conf": f"nameserver {STUB}\n"}, commands={"resolvectl status": text})
    plain = said(cat, host, "net.dns_unencrypted")[0]
    assert plain.status is Status.WARN and "except for names under corp.example" in plain.summary and any(e.label.startswith("Every other lookup") for e in plain.evidence)
    said_ = steps(cat, host, "net.dns_unencrypted")
    assert [s.title.split(":")[0] for s in said_] == ["If you don't know the domain", "Check again"] and not any(s.options for s in said_)
    assert ("the VPN takes" in said_[0].text) is ("NetworkManager" in said_[0].text) is vpn


def test_the_guide_offers_providers_where_the_rest_isnt_encrypted_either(cat, tmp_path):
    from conftest import make_host
    host = make_host(tmp_path, files={"/etc/resolv.conf": f"nameserver {STUB}\n"},
                     commands={"resolvectl status": "Global\n       Protocols: -DNSOverTLS\n\nLink 2 (eth0)\n         Protocols: +DefaultRoute -DNSOverTLS\n"
                                                    "       DNS Servers: 192.168.1.1\n        DNS Domain: ~corp.example\n"})
    assert said(cat, host, "net.dns_unencrypted")[0].status is Status.FAIL and any(s.options for s in steps(cat, host, "net.dns_unencrypted"))
