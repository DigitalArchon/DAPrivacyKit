"""Online tests, against canned network answers (FakeNet): the test suite never touches the
network. Also: a normal scan never uses the network at all."""

import base64
import hashlib
import json
import shutil
import socket
import ssl
import subprocess
import threading
import time

import pytest
from fastapi.testclient import TestClient

from daprivacyscanner import helper, network, online, probe
from daprivacyscanner.catalogue import CatalogueError, parse
from daprivacyscanner.checks import load_all
from daprivacyscanner.checks.online import (ADDED_ROOT, ADDED_ROOT_PRINT, INTERCEPTOR, online_checks, phone_home, ss_connections,
                                            upnp_controls)
from daprivacyscanner.context import ContextValue
from daprivacyscanner.history import ADDRESS_NOT_KEPT, LastReport
from daprivacyscanner.host import CommandResult
from daprivacyscanner.model import Status
from daprivacyscanner.online import DEFAULTS, DnsReply, FakeNet, HttpResult, Resolved, TlsPeer
from daprivacyscanner.paths import PathResolver
from daprivacyscanner.privileged import FakePrivileged
from daprivacyscanner.report import NAMED_LABELS
from daprivacyscanner.runner import Runner
from daprivacyscanner.server import create_app

from conftest import make_host, make_scan, sample

SETTINGS = json.loads(json.dumps(DEFAULTS))


def run(cat, check_id, host, fake, settings=None, **ctx):
    scan = make_scan(host, **ctx)
    scan.net, scan.online = fake, dict(settings or SETTINGS)
    return load_all()[check_id](cat[check_id]).detect(scan)


def val(o, label):
    return next(e.value for e in o.evidence if e.label == label)


# ------------------------------------------------------------------ the catalogue and the runner

def test_every_online_check_is_implemented_and_lists_its_contacts(cat):
    specs = {s.id for s in cat if s.scope.value == "online"}
    assert specs == set(online_checks()) and len(specs) == 11
    assert all(cat[i].contacts and cat[i].tier.value in ("advice", "guided") for i in specs)
    # the two guided ones borrow another check's guide, built from the kept result (never by running the test)
    assert {i for i in specs if cat[i].tier.value == "guided"} == {"net.dns_encryption_in_use", "net.ipv6_reachable"}


def test_contacts_belong_to_online_checks_only(cat):
    raw = {"schema_version": 1, "checks": [{**{k: v for k, v in cat["enc.trash"].to_dict().items()
                                               if k in ("id", "title", "category", "severity", "scope", "tier",
                                                        "detect", "fix", "remedy")}, "contacts": ["x"]}]}
    with pytest.raises(CatalogueError, match="contacts"):
        parse(raw)


def test_a_normal_scan_never_touches_the_network(cat, tmp_path, monkeypatch):
    def no_network(*a, **k):
        raise AssertionError("a normal scan used the network")
    monkeypatch.setattr(online, "RealNet", no_network)
    c = TestClient(create_app("t", cat, make_host=lambda: make_host(tmp_path), make_net=no_network))
    r = c.post("/api/scan", headers={"X-Token": "t"}).json()
    assert set(r["online_pending"]) == set(online_checks())
    assert not set(r["online_pending"]) & set(r["results"])


def test_scan_online_needs_a_network(cat, tmp_path):
    with pytest.raises(ValueError):
        Runner(cat, make_host(tmp_path)).scan_online(["net.dnssec_validation"])


# ------------------------------------------------------------------ settings

def test_settings_validation(tmp_path):
    p = online.settings_path(tmp_path)
    p.parent.mkdir(parents=True)
    p.write_text(json.dumps({"tls_sites": ["example.org"], "observe_seconds": 30}))
    s = online.load_settings(tmp_path)
    assert s["tls_sites"] == ["example.org"] and s["dns_leak"] == DEFAULTS["dns_leak"]
    for bad in ({"ip_echo_v4": "http://plain.example"}, {"tls_sites": ["a b"]}, {"surprise": 1},
                {"observe_seconds": 9999}, {"dnssec_failed": "x/../y"}):
        p.write_text(json.dumps(bad))
        with pytest.raises(online.SettingsError):
            online.load_settings(tmp_path)


# ------------------------------------------------------------------ DNS

def test_dnssec(cat, tmp_path):
    good = FakeNet(resolver=lambda name: Resolved(("93.184.215.14",)) if name == "example.com" else Resolved((), "[Errno -3] Temporary failure in name resolution"),
                   asks={"dnssec-failed.org": (DnsReply(2), DnsReply(0, 1))})
    host = make_host(tmp_path / "it", files={"/etc/resolv.conf": "nameserver 192.168.1.1\n"})
    assert run(cat, "net.dnssec_validation", host, good).status is Status.PASS
    bad = FakeNet(dns={"example.com": ["93.184.215.14"], "dnssec-failed.org": ["96.99.227.255"]})
    assert run(cat, "net.dnssec_validation", make_host(tmp_path), bad).status is Status.FAIL
    assert run(cat, "net.dnssec_validation", make_host(tmp_path), FakeNet()).status is Status.UNKNOWN    # no DNS at all


def test_nxdomain_rewrite(cat, tmp_path):
    rewriting = FakeNet(resolver=lambda name: Resolved(("198.51.100.7",)))
    assert run(cat, "net.nxdomain_rewrite", make_host(tmp_path), rewriting).status is Status.FAIL
    honest = FakeNet()
    assert run(cat, "net.nxdomain_rewrite", make_host(tmp_path), honest).status is Status.PASS
    assert honest.contacted[0].startswith("dns:daps-") and honest.contacted[0].endswith(".com")


def test_nxdomain_answered_with_server_failure(cat, tmp_path):
    """Some resolvers answer a name that doesn't exist with SERVFAIL: no address, so no rewriting."""
    servfail = FakeNet(resolver=lambda name: Resolved(("93.184.215.14",)) if name == "example.com"
                       else Resolved((), "[Errno -3] Temporary failure in name resolution"))
    o = run(cat, "net.nxdomain_rewrite", make_host(tmp_path), servfail)
    assert o.status is Status.PASS and o.notes[0].title == "Your resolver reports a failure instead"
    assert sum(c.startswith("dns:daps-") for c in servfail.contacted) == 2      # asked again once
    no_dns = FakeNet(resolver=lambda name: Resolved((), "[Errno -3] Temporary failure in name resolution"))
    o = run(cat, "net.nxdomain_rewrite", make_host(tmp_path), no_dns)
    assert o.status is Status.UNKNOWN and o.summary.startswith("DNS isn't working")


def resolved_host(tmp_path, dot="+DNSOverTLS", query_line="yes"):
    return make_host(tmp_path, files={"/etc/resolv.conf": "nameserver 127.0.0.53\n"}, commands={
        ("resolvectl", "status"): f"Global\n  Protocols: {dot} DNSSEC=no\n",
        ("resolvectl", "query", "--cache=no", "example.com"):
            f"example.com: 93.184.215.14\n\n-- Information acquired via protocol DNS in 20ms.\n"
            f"-- Data is authenticated: no; Data was acquired via local or encrypted transport: {query_line}\n-- Data from: network\n"})


def test_dns_encryption_in_use(cat, tmp_path):
    assert run(cat, "net.dns_encryption_in_use", resolved_host(tmp_path / "a"), FakeNet()).status is Status.PASS
    assert run(cat, "net.dns_encryption_in_use", resolved_host(tmp_path / "b", query_line="no"), FakeNet()).status \
        is Status.FAIL
    o = run(cat, "net.dns_encryption_in_use", resolved_host(tmp_path / "c", "DNSOverTLS=opportunistic", "no"), FakeNet())
    assert o.status is Status.WARN
    assert run(cat, "net.dns_encryption_in_use", resolved_host(tmp_path / "d", "-DNSOverTLS"), FakeNet()).status \
        is Status.NOT_APPLICABLE


def leak_net(resolver_asn, exit_asn="AS9009 M247"):
    report = [{"ip": "9.9.9.9", "country_name": "Netherlands", "asn": exit_asn, "type": "ip"},
              {"ip": "8.8.4.53", "country_name": "Australia", "asn": resolver_asn, "type": "dns"},
              {"ip": "DNS may be leaking.", "type": "conclusion"}]
    # the service's ids were digits, now letters and digits (as seen 2026-10-03)
    return FakeNet(http={"https://bash.ws/id": HttpResult(200, b"z7hij91nf410831q\n"),
                         "https://bash.ws/dnsleak/test/z7hij91nf410831q?json": HttpResult(200, json.dumps(report).encode())})


def test_dns_leak_with_a_vpn(cat, tmp_path):
    fake = leak_net("AS1221 Telstra")
    o = run(cat, "net.dns_leak", make_host(tmp_path), fake, vpn_active=True)
    assert o.status is Status.FAIL and "Telstra" in val(o, "Resolver")
    assert sum(1 for c in fake.contacted if c.startswith("dns:") and c.endswith(".z7hij91nf410831q.bash.ws")) == 10
    assert run(cat, "net.dns_leak", tunnel_host(tmp_path / "in"), leak_net("AS9009 M247"), vpn_active=True).status is Status.PASS


def tunnel_host(tmp_path, resolvectl=None):
    """A WireGuard tunnel carrying the traffic, and systemd-resolved sending every lookup into it (~.)."""
    from test_checks_network import RESOLVECTL_ROUTED, vpn_host
    return vpn_host(tmp_path, resolvectl or RESOLVECTL_ROUTED)


@pytest.mark.parametrize("resolver, note", [
    ("AS60068 Datacamp Limited", "Resolvers in another hosting network"),       # a VPN renting DNS elsewhere
    ("AS13335 CLOUDFLARENET", "A public DNS service answers inside the tunnel"),
    ("AS62371 PROTON Proton AG", None),                                        # the provider's own network
])
def test_dns_leak_doesnt_blame_a_vpns_own_choices(cat, tmp_path, resolver, note):
    o = run(cat, "net.dns_leak", tunnel_host(tmp_path), leak_net(resolver), vpn_active=True)
    assert o.status is Status.PASS and [n.title for n in o.notes] == ([note] if note else [])


@pytest.mark.parametrize("resolver", ["AS13335 CLOUDFLARENET", "AS60068 Datacamp Limited"])
def test_a_public_resolver_is_a_pass_only_where_lookups_go_into_the_tunnel(cat, tmp_path, resolver):
    """Google, Cloudflare or Quad9 answer lookups a home router passes on, outside the tunnel, as readily as ones
    that come through it: "inside the tunnel, not your own address" rested on the service's name alone."""
    from test_checks_network import RESOLVECTL_LEAK
    o = run(cat, "net.dns_leak", tunnel_host(tmp_path, RESOLVECTL_LEAK), leak_net(resolver), vpn_active=True)
    assert o.status is Status.UNKNOWN and "wlp0s20f3" in o.summary
    o = run(cat, "net.dns_leak", make_host(tmp_path / "none"), leak_net(resolver), vpn_active=True)
    assert o.status is Status.UNKNOWN and "settings don't say" in o.summary
    # the provider's own resolvers are no question, wherever the settings send the rest: which is said, and that it is
    o = run(cat, "net.dns_leak", tunnel_host(tmp_path / "own", RESOLVECTL_LEAK), leak_net("AS62371 PROTON Proton AG", "AS62371 PROTON Proton AG"), vpn_active=True)
    assert o.status is Status.PASS and any(n.title == "Some lookups leave outside the tunnel" for n in o.notes)
    assert "DNS goes through the VPN" not in o.summary and "let lookups out beside the tunnel" in o.summary


def test_dns_leak_names_the_leaking_network(cat, tmp_path):
    report = [{"ip": "9.9.9.9", "asn": "AS9009 M247", "type": "ip"},
              {"ip": "8.8.4.53", "asn": "AS9009 M247", "type": "dns"},
              {"ip": "8.8.4.54", "asn": "AS1221 Telstra", "type": "dns"}]
    fake = FakeNet(http={"https://bash.ws/id": HttpResult(200, b"z7hij91nf410831q\n"),
                         "https://bash.ws/dnsleak/test/z7hij91nf410831q?json": HttpResult(200, json.dumps(report).encode())})
    o = run(cat, "net.dns_leak", make_host(tmp_path), fake, vpn_active=True)
    assert o.status is Status.FAIL and o.summary.startswith("DNS is leaking: resolvers in AS1221 Telstra answered")


@pytest.mark.parametrize("answer, said", [(HttpResult(200, b"<html>moved</html>"), "doesn't recognise"),
                                          (HttpResult(503), "HTTP 503"), (HttpResult(None, error="timed out"), "timed out")])
def test_dns_leak_service_trouble_is_said_plainly(cat, tmp_path, answer, said):
    o = run(cat, "net.dns_leak", make_host(tmp_path), FakeNet(http={"https://bash.ws/id": answer}), vpn_active=True)
    assert o.status is Status.UNKNOWN and said in o.summary


def test_dns_leak_without_a_vpn_is_informational(cat, tmp_path):
    o = run(cat, "net.dns_leak", make_host(tmp_path), leak_net("AS1221 Telstra"), vpn_active=False)
    assert o.status is Status.PASS and o.notes[0].title == "Who sees your lookups"


# ------------------------------------------------------------------ VPN and IPv6

def vpn_host(tmp_path):
    return make_host(tmp_path, files={
        "/sys/class/net/wg0/uevent": "DEVTYPE=wireguard\n", "/sys/class/net/wlp2s0/uevent": "DEVTYPE=wlan\n",
        "/proc/net/route": "Iface\tDestination\nwg0\t00000000\t00000000\n",
        "/proc/net/ipv6_route": "00000000000000000000000000000000 00 00000000000000000000000000000000 00 "
                                "fe800000000000000000000000000001 00000400 00000001 00000000 00000003 wlp2s0\n",
        "/proc/net/if_inet6": "2a0212340000000012345678abcdef01 03 40 00 00   wlp2s0\n"})


def test_ipv6_goes_around_the_vpn(cat, tmp_path):
    fake = FakeNet(http={"https://api.ipify.org": HttpResult(200, b"9.9.9.9"),
                         "https://api6.ipify.org": HttpResult(200, b"2a02:1234::1234:5678:abcd:ef01")})
    o = run(cat, "net.vpn_ipv6_leak", vpn_host(tmp_path), fake, vpn_active=True)
    assert o.status is Status.FAIL and val(o, "Public IPv4 address websites see") == "9.9.9.9"
    no_v6 = FakeNet(http={"https://api.ipify.org": HttpResult(200, b"9.9.9.9"),
                          "https://api6.ipify.org": HttpResult(None, b"", "[Errno 101] Network is unreachable")})
    assert run(cat, "net.vpn_ipv6_leak", vpn_host(tmp_path), no_v6, vpn_active=True).status is Status.PASS


# ------------------------------------------------------------------ where traffic exits

OWNERS = {"8.8.4.7": "ASN-TELSTRA Telstra Limited", "2620:fe:1::7": "ASN-TELSTRA Telstra Limited",
          "9.9.9.9": "M247 M247 Europe SRL", "185.159.157.1": "PROTON Proton AG"}
# as RIPEstat names them: the network's handle, then the company (AS9009 seen 2026-10-04)
ASNS = {"ASN-TELSTRA Telstra Limited": 1221, "M247 M247 Europe SRL": 9009, "PROTON Proton AG": 62371}


def ripe(url, body=None):
    from urllib.parse import parse_qs, urlsplit
    holder = OWNERS.get(parse_qs(urlsplit(url).query)["resource"][0])
    asns = [{"asn": ASNS[holder], "holder": holder}] if holder else []
    return HttpResult(200, json.dumps({"status": "ok", "data": {"asns": asns}}).encode())


def exit_net(v4=None, v6=None, v4b=None, **more):
    http = {"https://stat.ripe.net/data/prefix-overview/data.json*": ripe}
    for url, a in (("https://api.ipify.org", v4), ("https://ipv4.icanhazip.com", v4b or v4),
                   ("https://api6.ipify.org", v6), ("https://ipv6.icanhazip.com", v6)):
        if a:
            http[url] = HttpResult(200, f"{a}\n".encode())
    return FakeNet(http={**http, **more})


def lan_host(tmp_path, **files):
    return make_host(tmp_path, files={"/sys/class/net/wlp2s0/uevent": "DEVTYPE=wlan\n", **files},
                     commands={"ip -4 route get 1.1.1.1": "1.1.1.1 via 192.168.1.1 dev wlp2s0 src 192.168.1.20\n"})


def test_vpn_exit_without_a_vpn(cat, tmp_path):
    o = run(cat, "net.vpn_exit", lan_host(tmp_path), exit_net("8.8.4.7"))
    assert o.status is Status.PASS and o.summary == "No VPN: websites see your internet provider, Telstra Limited (AS1221)."
    assert not o.findings and o.notes[0].title == "Asked twice"


def test_vpn_exit_refuses_disagreeing_services(cat, tmp_path):
    o = run(cat, "net.vpn_exit", lan_host(tmp_path), exit_net("8.8.4.7", v4b="9.9.9.9"))
    assert o.status is Status.UNKNOWN and "gave different answers" in o.summary


def test_router_vpn_with_ipv6_going_around_it(cat, tmp_path):
    """IPv4 in a hosting network (M247), IPv6 at the internet provider, no tunnel here: a VPN upstream is likely but
    not proven (hosting companies sell home internet and cloud desktops too), so a risk, not a problem."""
    fake = exit_net("9.9.9.9", "2620:fe:1::7")
    o = run(cat, "net.vpn_exit", lan_host(tmp_path), fake, virtualization="none")
    assert o.status is Status.WARN and not o.findings
    assert "a VPN upstream of this computer (likely the router) carries your IPv4, IPv6 goes around it" in o.summary
    assert any(n.title == "A hint, not proof" for n in o.notes)
    o = run(cat, "net.vpn_exit", lan_host(tmp_path), exit_net("9.9.9.9", "2620:fe:1::7"), virtualization="vm")
    assert "the computer this virtual machine runs on" in o.summary


def test_a_hosting_network_without_a_tunnel_here_isnt_called_a_vpn(cat, tmp_path):
    """OVH and Hetzner rent servers to VPNs, and sell home internet and cloud desktops too: "Traffic goes through a VPN
    upstream" rested on the owner's name alone."""
    o = run(cat, "net.vpn_exit", lan_host(tmp_path), exit_net("9.9.9.9"))
    assert o.status is Status.UNKNOWN and "can't tell it from a hosting company's own internet service" in o.summary


def test_router_vpn_by_a_provider_with_its_own_network(cat, tmp_path):
    o = run(cat, "net.vpn_exit", lan_host(tmp_path), exit_net("185.159.157.1"))
    assert o.status is Status.PASS and o.summary.endswith("websites see Proton VPN.")
    assert {e.label: e.value for e in o.evidence}["IPv4 exit network"] == "Proton VPN"


def test_proton_exiting_through_a_rented_network(cat, tmp_path):
    """As seen with Proton VPN on the dev VM (2026-10-04): both exits in M247's network."""
    host = make_host(tmp_path, files={"/sys/class/net/proton0/uevent": "DEVTYPE=wireguard\n"},
                     commands={"ip -4 route get 1.1.1.1": sample("ip/mint-22-proton-route-get-4.txt")})
    OWNERS["2620:fe:26::12"] = "M247 M247 Europe SRL"
    o = run(cat, "net.vpn_exit", host, exit_net("9.9.9.9", "2620:fe:26::12"))
    assert o.status is Status.PASS and o.summary == ("Traffic leaves through Proton VPN's tunnel: websites see an "
                                                     "address in M247 Europe SRL (AS9009), a hosting network VPN "
                                                     "providers often rent servers in.")
    assert {e.label: e.value for e in o.evidence}["IPv6 exit network"] == "M247 Europe SRL (AS9009)"


def mullvad_host(tmp_path, relay="se-got-wg-001"):
    return make_host(tmp_path, files={"/sys/class/net/wg0-mullvad/uevent": "DEVTYPE=wireguard\n"},
                     commands={"ip -4 route get 1.1.1.1": "1.1.1.1 dev wg0-mullvad table 1836018789 src 10.64.0.2\n",
                               "mullvad status": f"Connected\n    Relay:    {relay}\n"})


def mullvad_says(ip="9.9.9.9", own=True, hostname="se-got-wg-001"):
    return HttpResult(200, json.dumps({"ip": ip, "organization": "M247 Europe SRL", "mullvad_exit_ip": own,
                                       "mullvad_exit_ip_hostname": hostname}).encode())


def test_mullvad_is_asked_about_its_own_exit(cat, tmp_path):
    fake = exit_net("9.9.9.9", **{"https://ipv4.am.i.mullvad.net/json": mullvad_says()})
    o = run(cat, "net.vpn_exit", mullvad_host(tmp_path), fake)
    assert o.status is Status.PASS and o.summary == "Traffic leaves through Mullvad VPN, as its own check confirms."
    assert not any("icanhazip" in c or "ripe" in c for c in fake.contacted)     # Mullvad was asked instead
    moved = exit_net("9.9.9.9", **{"https://ipv4.am.i.mullvad.net/json": mullvad_says(hostname="se-sto-wg-005")})
    o = run(cat, "net.vpn_exit", mullvad_host(tmp_path), moved)
    assert o.status is Status.WARN and "reports server se-got-wg-001, but traffic leaves through se-sto-wg-005" in o.summary
    not_ours = exit_net("9.9.9.9", **{"https://ipv4.am.i.mullvad.net/json": mullvad_says(own=False)})
    assert run(cat, "net.vpn_exit", mullvad_host(tmp_path), not_ours).status is Status.FAIL


def test_a_vpn_exiting_through_an_ordinary_provider_is_suspect(cat, tmp_path):
    host = make_host(tmp_path, files={"/sys/class/net/wg0/uevent": "DEVTYPE=wireguard\n"},
                     commands={"ip -4 route get 1.1.1.1": "1.1.1.1 dev wg0 table 51820 src 10.0.0.2\n"})
    o = run(cat, "net.vpn_exit", host, exit_net("8.8.4.7"))
    assert o.status is Status.WARN and o.notes[-1].title == "Is that your internet provider?"


def test_ipv6_reachable_with_and_without_a_probe(cat, tmp_path):
    listeners = network.parse_ss(sample("ss/mint-22.txt"))
    host = make_host(tmp_path, files={"/proc/net/if_inet6": "2a0212340000000012345678abcdef01 02 40 00 00   eth0\n"})
    o = run(cat, "net.ipv6_reachable", host, FakeNet(), listeners=listeners, ipv6_global=True)
    assert o.status is Status.WARN and "22/tcp" in val(o, "Listening on IPv6 and not blocked here")
    probe_url = "https://probe.example.net/check"
    fake = FakeNet(http={probe_url + "*": lambda url, body: HttpResult(200, json.dumps(
        {"open": "port=22" in url}).encode())})
    o = run(cat, "net.ipv6_reachable", host, fake, {**SETTINGS, "port_probe": probe_url}, listeners=listeners,
            ipv6_global=True)
    assert o.status is Status.FAIL and val(o, "Reachable from outside") == "22/tcp (SSH)"


def test_ipv6_reachable_is_no_pass_on_what_the_probe_didnt_test(cat, tmp_path):
    """A port probe that doesn't answer (down, an HTTP error, an answer without "open") counted every service as not
    reachable, and passed; with only UDP services listening, which it doesn't probe, it passed having tested nothing."""
    host = make_host(tmp_path, files={"/proc/net/if_inet6": "2a0212340000000012345678abcdef01 02 40 00 00   eth0\n"})
    listeners = network.parse_ss(sample("ss/mint-22.txt"))
    probe_url = "https://probe.example.net/check"
    settings = {**SETTINGS, "port_probe": probe_url}
    for fake in (FakeNet(), FakeNet(http={probe_url + "*": HttpResult(503, b"rate limited")}),
                 FakeNet(http={probe_url + "*": HttpResult(200, b'{"queued": true}')})):
        o = run(cat, "net.ipv6_reachable", host, fake, settings, listeners=listeners, ipv6_global=True)
        assert o.status is Status.WARN and "22/tcp" in val(o, "The probe didn't answer for")
        assert val(o, "Not reachable from outside") == "none"
    udp = network.parse_ss('udp   UNCONN 0      0      [::]:1716      [::]:*    users:(("kdeconnectd",pid=1,fd=1))\n')
    fake = FakeNet(http={probe_url + "*": HttpResult(200, b'{"open": true}')})
    o = run(cat, "net.ipv6_reachable", host, fake, settings, listeners=udp, ipv6_global=True)
    assert o.status is Status.WARN and val(o, "Not probed (UDP)").startswith("1716/udp")


# ------------------------------------------------------------------ UPnP

IGD_XML = """<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device><deviceList><device>
<deviceList><device><serviceList><service>
<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
<controlURL>/ctl/IPConn</controlURL></service></serviceList></device></deviceList></device></deviceList>
</device></root>"""


def mapping(i, client, ext, port, desc):
    return (f"<s:Envelope><s:Body><u:GetGenericPortMappingEntryResponse><NewExternalPort>{ext}</NewExternalPort>"
            f"<NewProtocol>TCP</NewProtocol><NewInternalPort>{port}</NewInternalPort><NewInternalClient>{client}"
            f"</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>{desc}"
            "</NewPortMappingDescription></u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>").encode()


def test_upnp_controls():
    assert upnp_controls(IGD_XML, "http://192.168.1.1:5000/rootDesc.xml") == [
        ("urn:schemas-upnp-org:service:WANIPConnection:1", "http://192.168.1.1:5000/ctl/IPConn")]


def test_upnp_forwards_to_this_machine(cat, tmp_path):
    entries = [mapping(0, "192.168.1.20", 51413, 51413, "Transmission"), mapping(1, "192.168.1.30", 3074, 3074, "Xbox")]

    def soap(url, body):
        i = int(body.decode().split("<NewPortMappingIndex>")[1].split("<")[0])
        return HttpResult(200, entries[i]) if i < len(entries) else HttpResult(500, b"SpecifiedArrayIndexInvalid")
    fake = FakeNet(ssdp=[{"_from": "192.168.1.1", "location": "http://192.168.1.1:5000/rootDesc.xml"}],
                   http={"http://192.168.1.1:5000/rootDesc.xml": HttpResult(200, IGD_XML.encode()),
                         "http://192.168.1.1:5000/ctl/IPConn": soap})
    host = make_host(tmp_path, commands={("ip", "-4", "-o", "addr", "show"):
                                         "2: wlp2s0    inet 192.168.1.20/24 brd 192.168.1.255 scope global wlp2s0\n"})
    check = load_all()["net.upnp_forwards"](cat["net.upnp_forwards"])
    scan = make_scan(host)
    scan.net, scan.online = fake, SETTINGS
    o = check.detect(scan)
    assert o.status is Status.FAIL and val(o, "Port forwards on the router") == 2
    assert val(o, "Internet port 51413/TCP") == "→ this machine's port 51413 (Transmission)"
    assert "net.exposed_services" in check.notes_for_others


def test_upnp_ignores_devices_off_the_local_network(cat, tmp_path):
    fake = FakeNet(ssdp=[{"_from": "192.168.1.1", "location": "http://203.0.113.5/desc.xml"}])
    o = run(cat, "net.upnp_forwards", make_host(tmp_path), fake)
    assert o.status is Status.UNKNOWN and "no address of its own" in o.summary      # a router did answer
    assert "http://203.0.113.5/desc.xml" not in fake.contacted


# ------------------------------------------------------------------ TLS

def tls_net(issuer, verified=True, error=""):
    return FakeNet(tls={s: TlsPeer(s, verified, {"organizationName": issuer} if issuer else {}, error)
                        for s in DEFAULTS["tls_sites"]})


def test_tls_interception(cat, tmp_path):
    assert run(cat, "net.tls_interception", make_host(tmp_path), tls_net("Let's Encrypt")).status is Status.PASS
    o = run(cat, "net.tls_interception", make_host(tmp_path), tls_net("Kaspersky Anti-Virus Personal Root"))
    assert o.status is Status.FAIL and "Kaspersky" in o.summary
    # one site's only, and the name is all that was seen: it said that certificates are issued by it, and HTTPS decrypted
    mixed = FakeNet(tls={**tls_net("DigiCert Inc").tls, "www.mozilla.org": TlsPeer("www.mozilla.org", True, {"organizationName": "Zscaler Inc."})})
    assert run(cat, "net.tls_interception", make_host(tmp_path), mixed).summary == (
        "HTTPS may be decrypted on the way: the certificate of www.mozilla.org is issued by Zscaler Inc., a name known for "
        "products that do that.")
    assert run(cat, "net.tls_interception", make_host(tmp_path), tls_net("", False, "unable to get local issuer "
                                                                          "certificate")).status is Status.WARN
    assert run(cat, "net.tls_interception", make_host(tmp_path), tls_net("Acme Corp Proxy CA")).status is Status.WARN
    assert run(cat, "net.tls_interception", make_host(tmp_path), FakeNet()).summary.startswith("None of the test sites")


@pytest.mark.parametrize("issuer, known", [
    ("DO_NOT_TRUST_FiddlerRoot", True), ("avast! Web/Mail Shield Root", True), ("ESET, spol. s r. o. / ESET SSL Filter CA", True),
    ("Fortinet_CA_SSL", True), ("Blue Coat", True), ("BlueCoat ProxySG", True), ("mitmproxy", True), ("AVG Technologies cz, s.r.o.", True),
    # the name within another word was taken for the product's
    ("Reset IT CA", False), ("Asset Management CA", False), ("Ravgat GmbH", False), ("Burpham Council", False), ("Menlo College", False)])
def test_an_interceptors_name_is_a_word_of_its_own(issuer, known):
    assert bool(INTERCEPTOR.search(issuer)) is known


def pem(der: bytes, kind="CERTIFICATE") -> str:
    return f"-----BEGIN {kind}-----\n{base64.encodebytes(der).decode()}-----END {kind}-----\n"


def test_the_certificate_that_vouches_is_told_by_itself_never_by_its_names(cat, tmp_path):
    """The guide took every certificate added here with the issuer's names for the interceptor's. The test now says which
    one a site's own was verified by, and only where that is a sign of interception."""
    proxy, twin, d = b"0\x82\x00\x05proxy", b"0\x82\x00\x04twin", "/usr/local/share/ca-certificates"
    files = {f"{d}/proxy.crt": pem(proxy), f"{d}/twin.crt": pem(twin), f"{d}/both.crt": pem(twin) + pem(proxy),
             f"{d}/trusted.crt": pem(proxy + b"0\x0e\x0c\x0ctrusted here", "TRUSTED CERTIFICATE")}     # its name, as OpenSSL keeps one

    def seen(where, issuer, root=proxy, site="www.wikipedia.org", more=()):
        peer = TlsPeer(site, True, {"organizationName": issuer}, root=root)
        o = run(cat, "net.tls_interception", make_host(tmp_path / where, files={**files, **dict(more)}), FakeNet(tls={site: peer}),
                {**SETTINGS, "tls_sites": [site]})
        return [(e.kind, e.value) for e in o.evidence if e.label in (ADDED_ROOT, ADDED_ROOT_PRINT)]
    # the files with only that certificate, then the one that holds another too; and what it is, for the guide to find it
    # by again. Its fingerprint is a computer's own where a program made the certificate: not in a shared report
    found = seen("a", "Acme, Inc")
    assert found == [("path", f"{d}/proxy.crt"), ("path", f"{d}/trusted.crt"), ("path", f"{d}/both.crt"),
                     ("value", hashlib.sha256(proxy).hexdigest().upper())]
    assert NAMED_LABELS.match(ADDED_ROOT_PRINT)
    assert seen("c", "Kaspersky Lab") == found
    # not known (an older Python), a root that isn't one of these, a public issuer, a site of the user's own list (its
    # organisation's own certificate, whatever its issuer is called)
    assert not seen("d", "Acme, Inc", root=b"") and not seen("e", "Acme, Inc", root=b"0\x82\x00\x05other")
    assert not seen("f", "Let's Encrypt") and not seen("g", "Acme, Inc", site="intranet.example.org")
    assert not seen("b", "Kaspersky Lab", site="intranet.example.org") and not seen("i", "Reset IT CA", site="intranet.example.org")
    # the distribution ships it too: it is trusted without these files
    shipped = {"/usr/share/pki/ca-trust-source/ca-bundle.trust.p11-kit": "[p11-kit-object-v1]\n" + pem(twin) + "\n" + pem(proxy)}
    assert not seen("h", "Acme, Inc", more=shipped.items())


def test_a_long_certificate_path_is_cut_and_said_to_be(cat, tmp_path):
    """Evidence holds 300 characters: a longer path, in folders below the store's, made an error of the whole test."""
    proxy = b"0\x82\x00\x05proxy"
    path = "/usr/local/share/ca-certificates/" + "/".join(["a folder with a long name " * 4] * 3) + "/proxy.crt"
    host = make_host(tmp_path, files={path: pem(proxy), "/etc/os-release": "ID=debian\n"})
    site = "www.wikipedia.org"
    fake = FakeNet(tls={site: TlsPeer(site, True, {"organizationName": "Acme, Inc"}, root=proxy)})
    check = load_all()["net.tls_interception"](cat["net.tls_interception"])
    scan = make_scan(host)
    scan.net, scan.online = fake, {**SETTINGS, "tls_sites": [site]}
    o = check.detect(scan)
    shown = val(o, ADDED_ROOT)
    assert o.status is Status.WARN and len(shown) == 300 and shown.endswith(f"… (cut: {len(path)} characters)") and path.startswith(shown[:250])
    assert shown in o.notes[0].text
    # the command has the whole of it: it is found by the certificate, not by what is shown
    assert any(f"sudo rm '{path}'" in c for s in check.plan_guide(make_scan(host), o).steps for c in s.commands)
    roots = load_all()["net.local_root_certs"](cat["net.local_root_certs"]).detect(make_scan(host))
    assert roots.status is Status.WARN and [e.label for e in roots.evidence if e.named] == [shown]


def test_a_cut_path_with_an_address_in_it_is_still_planned_from_the_saved_report(cat, tmp_path):
    """Saved, an address in it becomes words longer than it was, past what evidence holds: the guide of the restored result
    ended in an error before anything was planned."""
    proxy, site = b"0\x82\x00\x05proxy", "www.wikipedia.org"
    path = "/usr/local/share/ca-certificates/10.0.0.1/" + "/".join(["a folder with a long name " * 4] * 3) + "/proxy.crt"
    host = make_host(tmp_path, files={path: pem(proxy), "/etc/os-release": "ID=debian\n"})
    fake = FakeNet(tls={site: TlsPeer(site, True, {"organizationName": "Acme, Inc"}, root=proxy)})
    o = run(cat, "net.tls_interception", host, fake, {**SETTINGS, "tls_sites": [site]})
    assert len(val(o, ADDED_ROOT)) == 300
    result = Runner(cat, host).run_check(load_all()["net.tls_interception"](cat["net.tls_interception"]), make_scan(host), given=o).to_dict()
    last = LastReport(PathResolver(host.home, host.environ))
    last.save({"started": 1, "context": {"values": {}}, "results": {result["id"]: result}})
    [kept] = [e["value"] for e in json.loads(last.file.read_text())["results"][result["id"]]["evidence"] if e["label"] == ADDED_ROOT]
    assert len(kept) == 300 and "10.0.0.1" not in kept and ADDRESS_NOT_KEPT in kept and kept.endswith(f"… (cut: {len(path)} characters)")
    # one an earlier version saved, as it is on the disk and as the page's report has it
    old = json.loads(last.file.read_text())
    for e in old["results"][result["id"]]["evidence"]:
        if e["label"] == ADDED_ROOT:
            e["value"] = val(o, ADDED_ROOT).replace("10.0.0.1", ADDRESS_NOT_KEPT)
            assert len(e["value"]) > 300
    for stored in (last.load()["results"][result["id"]], old["results"][result["id"]]):
        _, guide = Runner(cat, host).plan_fix(result["id"], {}, stored)
        assert [c for s in guide.steps for c in s.commands if "sudo rm" in c] == [f"sudo rm '{path}' && sudo update-ca-certificates --fresh"]
    last.file.write_text(json.dumps(old))
    assert all(len(str(e["value"])) <= 300 for e in last.load()["results"][result["id"]]["evidence"])


@pytest.mark.skipif(not shutil.which("openssl"), reason="openssl isn't installed")
def test_a_connection_says_which_root_verified_it(tmp_path, monkeypatch):
    """A real connection, on loopback: two roots with the same names are trusted, and one of them signed."""
    def openssl(*args):
        subprocess.run(["openssl", *args], check=True, capture_output=True, cwd=tmp_path, timeout=30)
    key = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes")
    for ca in ("signs", "twin"):
        openssl("req", "-x509", *key, "-days", "2", "-subj", "/O=Acme, Inc/CN=Acme Web Proxy", "-keyout", f"{ca}.key", "-out",
                f"{ca}.crt", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    openssl("req", *key, "-subj", "/CN=localhost", "-keyout", "site.key", "-out", "site.csr")
    (tmp_path / "ext").write_text("subjectAltName=DNS:localhost\nauthorityKeyIdentifier=keyid\nbasicConstraints=critical,CA:FALSE\n")
    openssl("x509", "-req", "-in", "site.csr", "-CA", "signs.crt", "-CAkey", "signs.key", "-CAcreateserial", "-days", "1",
            "-extfile", "ext", "-out", "site.crt")
    (tmp_path / "trusted.pem").write_text((tmp_path / "twin.crt").read_text() + (tmp_path / "signs.crt").read_text())
    monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "trusted.pem"))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / "site.crt", tmp_path / "site.key")

    def answer(server):
        conn, _ = server.accept()
        with ctx.wrap_socket(conn, server_side=True) as tls:
            tls.recv(1)
    with socket.create_server(("127.0.0.1", 0)) as server:
        server.settimeout(20)
        t = threading.Thread(target=answer, args=(server,), daemon=True)
        t.start()
        peer = online.RealNet().tls_peer("localhost", server.getsockname()[1])
        t.join(20)
    assert peer.verified, peer.error
    assert peer.issuer["commonName"] == "Acme Web Proxy"
    assert peer.root == ssl.PEM_cert_to_DER_cert((tmp_path / "signs.crt").read_text())


def test_locally_added_roots_are_noted(cat, tmp_path):
    host = make_host(tmp_path, files={"/usr/local/share/ca-certificates/corp/proxy-root.crt":
                                      "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"})
    o = run(cat, "net.tls_interception", host, tls_net("DigiCert Inc"))
    assert o.status is Status.PASS and "corp/proxy-root.crt" in o.notes[0].text


# ------------------------------------------------------------------ updates with fresh lists

def test_updates_refreshed_apt_uses_its_own_lists(cat, tmp_path):
    calls = []

    def apt(argv):
        calls.append(argv)
        if argv[1] == "list":
            return CommandResult(argv, 0, "Listing...\nopenssl/noble-security 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3.4]\n")
        return CommandResult(argv, 0, "")
    (tmp_path / "run").mkdir()
    host = make_host(tmp_path, env={"XDG_RUNTIME_DIR": str(tmp_path / "run")})
    host.runner.handlers["apt-get"] = apt
    host.runner.handlers["apt"] = apt
    o = run(cat, "kern.updates_refreshed", host, FakeNet())
    assert o.status is Status.FAIL and val(o, "Security updates") == 1
    lists = f"Dir::State::Lists={tmp_path}/run/daprivacyscanner-apt."
    assert all(any(x.startswith(lists) for x in a) for a in calls)     # never the system's lists, nor ~/.cache (269 MB)
    assert list((tmp_path / "run").iterdir()) == [] and not (host.home / ".cache").exists()      # removed at once


def test_updates_refreshed_pacman_needs_checkupdates(cat, tmp_path):
    host = make_host(tmp_path, installed=["pacman"])
    assert "checkupdates" in run(cat, "kern.updates_refreshed", host, FakeNet()).summary


# ------------------------------------------------------------------ observed traffic

def test_phone_home_matching():
    assert phone_home("incoming.telemetry.mozilla.org.")[1] == "tel.browser_telemetry"
    assert phone_home("collector.p3a.brave.com")[0] == "Brave P3A analytics"
    assert phone_home("www.mozilla.org") is None


def test_ss_connections_keep_public_peers_only():
    text = ('tcp ESTAB 0 0 192.168.1.20:40000 34.117.65.55:443 users:(("firefox",pid=9,fd=1))\n'
            'tcp ESTAB 0 0 127.0.0.1:40001 127.0.0.1:631 users:(("cups",pid=9,fd=1))\n'
            'tcp ESTAB 0 0 192.168.1.20:40002 192.168.1.1:80\n')
    assert ss_connections(text) == [{"process": "firefox", "peer": "34.117.65.55", "proto": "tcp"}]


def test_observed_traffic_with_root_names_programs_but_not_browsing(cat, tmp_path):
    host = make_host(tmp_path)
    host.privileged = FakePrivileged(traffic={
        "queries": [{"name": "incoming.telemetry.mozilla.org", "addresses": ["34.120.208.123"]},
                    {"name": "my-bank.example", "addresses": ["198.51.100.10"]},
                    {"name": "metrics.someapp.example", "addresses": []}],
        "connections": [{"process": "firefox", "peer": "34.120.208.123", "proto": "tcp"},
                        {"process": "firefox", "peer": "198.51.100.10", "proto": "tcp"}]})
    o = run(cat, "tel.observed_traffic", host, FakeNet())
    assert o.status is Status.FAIL and val(o, "Firefox telemetry") == "incoming.telemetry.mozilla.org (a connection to its address by firefox)"
    assert "my-bank" not in json.dumps([e.to_dict() for e in o.evidence])
    assert val(o, "Looks like telemetry") == "metrics.someapp.example"


def test_a_name_one_program_looked_up_is_matched_to_anothers_connection_and_the_note_says_so(cat, tmp_path):
    """The note said that a program with its own DNS "isn't matched to what it looks up": the addresses are one list, for
    all programs and accounts, so it is matched to what another looked up. Who asked isn't known, nor said."""
    host = make_host(tmp_path)
    host.privileged = FakePrivileged(traffic={
        "queries": [{"name": "incoming.telemetry.mozilla.org", "addresses": ["34.120.208.123"]}],          # (asked by Firefox)
        "connections": [{"process": "own-dns", "peer": "34.120.208.123", "proto": "tcp"}]})
    o = run(cat, "tel.observed_traffic", host, FakeNet())
    assert val(o, "Firefox telemetry") == "incoming.telemetry.mozilla.org (a connection to its address by own-dns)"
    [note] = [n for n in o.notes if "systemd-resolved are seen" in n.title]
    assert "not which program asked" in note.title and "isn't matched" not in note.text
    assert "by their address alone, for all programs and accounts together" in note.text and "may not have asked for the name itself" in note.text


def test_observed_traffic_without_root(cat, tmp_path):
    host = make_host(tmp_path, commands={("ss", "-tunpH"): 'tcp ESTAB 0 0 10.0.0.2:5 52.1.2.3:443 users:(("code",pid=1,fd=2))\n'})
    fake = FakeNet(dns={"dc.services.visualstudio.com": ["52.1.2.3"]})
    o = run(cat, "tel.observed_traffic", host, fake, {**SETTINGS, "observe_seconds": 5})
    assert o.status is Status.WARN and o.partial and "by code" in val(o, "Microsoft / VS Code telemetry")
    # ss lists every account's connections: "your own programs only" was said of them
    assert val(o, "Watched for") == "5 seconds, without administrator access"
    assert o.summary.startswith("Possibly")                            # an address match is only a lead
    [note] = [n for n in o.notes if "Without administrator access" in n.title]
    assert "by their address alone" in note.text and "another host at the same one (CDNs share them) is taken for it" in note.text


def test_a_shared_address_is_not_pinned_on_one_service(cat, tmp_path):
    host = make_host(tmp_path, commands={("ss", "-tunpH"): 'tcp ESTAB 0 0 10.0.0.2:5 34.1.1.1:443 users:(("mintUpdate",pid=1,fd=2))\n'})
    fake = FakeNet(dns={"nmcheck.gnome.org": ["34.1.1.1"], "location.services.mozilla.com": ["34.1.1.1"]})
    o = run(cat, "tel.observed_traffic", host, fake, {**SETTINGS, "observe_seconds": 5})
    assert o.status is Status.WARN
    assert val(o, "One of: GNOME connectivity check / Location lookup (GeoClue)").endswith("(a connection to their address by mintUpdate)")


def test_traffic_whose_names_werent_seen_isnt_clean(cat, tmp_path):
    """With administrator access but no monitor (systemd-resolved doesn't run), nothing could be matched, and it passed."""
    def look(name, **traffic):
        host = make_host(tmp_path / name)
        host.privileged = FakePrivileged(traffic={"queries": [], "connections": [{"process": "", "peer": "34.120.208.123", "proto": "tcp"}], **traffic})
        return run(cat, "tel.observed_traffic", host, FakeNet())
    blind = look("a", monitor=False)
    assert blind.status is Status.UNKNOWN and "couldn't be watched" in blind.summary
    assert val(blind, "Other connections (not listed: they'd be your browsing)") == "programs that couldn't be identified: 1"
    seen = look("b", monitor=True)
    assert seen.status is Status.PASS and any("through systemd-resolved" in n.title for n in seen.notes)
    # what was seen before it stopped counts
    assert look("c", monitor=False, queries=[{"name": "incoming.telemetry.mozilla.org", "addresses": []}]).status is Status.FAIL


def test_what_administrator_access_adds_to_the_traffic_watch_is_no_more_than_it_does():
    """It promised the program behind each connection and a certain match."""
    said = online.WITH_ADMIN["tel.observed_traffic"]
    assert "certain" not in said and "where the system says so" in said and "through systemd-resolved, where that runs" in said
    assert "still told by its address, which CDNs share" in said


def test_helper_observes_traffic(monkeypatch):
    class Mon:
        def running(self):
            return True

        def stop(self):
            line = {"question": [{"class": 1, "type": 1, "name": "nmcheck.gnome.org"}],
                    "answer": [{"rr": {"key": {"name": "nmcheck.gnome.org"}, "address": [151, 101, 1, 91]}}]}
            return json.dumps(line) + "\nnot json\n"
    monkeypatch.setattr(helper, "MONITOR", lambda: Mon())
    monkeypatch.setattr(helper, "SLEEP", lambda s: None)
    monkeypatch.setattr(helper, "RUN", lambda argv: (0, 'tcp ESTAB 0 0 10.0.0.2:5 151.101.1.91:443 users:(("NetworkManager",pid=1,fd=2))\n', ""))
    r = helper.observe_traffic({"seconds": 5})
    assert r["queries"] == [{"name": "nmcheck.gnome.org", "addresses": ["151.101.1.91"]}]
    assert r["connections"] == [{"process": "NetworkManager", "peer": "151.101.1.91", "proto": "tcp"}]
    with pytest.raises(helper.Refused):
        helper.observe_traffic({"seconds": 100000})


def test_the_dns_monitor_writes_into_a_file_of_its_own_and_is_reaped_however_it_ends(monkeypatch, tmp_path):
    """Its output went into a pipe no one read until the window ended: a burst of lookups filled it and blocked
    resolvectl; one that wouldn't end was killed and never reaped, and everything read was thrown away."""
    import subprocess
    stubborn = tmp_path / "resolvectl"
    stubborn.write_text("#!/bin/sh\ntrap '' TERM\nhead -c 200000 /dev/zero | tr '\\0' x\necho\necho last\n"
                        "while :; do sleep 0.1; done\n")
    stubborn.chmod(0o755)
    real = subprocess.Popen

    def popen(argv, **kw):
        assert argv[0] == "resolvectl" and kw["stdout"] not in (subprocess.PIPE, None)
        return real([str(stubborn), *argv[1:]], **kw)
    monkeypatch.setattr(helper.subprocess, "Popen", popen)
    monkeypatch.setattr(helper, "MONITOR_END_WAIT", 0.3)
    mon = helper._monitor()
    import time
    time.sleep(0.5)
    out = mon.stop()
    assert len(out) > 200000 and out.rstrip().endswith("last") and mon.proc.returncode is not None


# ------------------------------------------------------------------ server

H = {"X-Token": "t"}
SHOWN = online.shown(DEFAULTS)              # what the page is given with the tests, and sends back


def run_job(c, body):
    """Start online tests and follow the job, as the page does, until it ends."""
    import time
    job = c.post("/api/online/run", headers=H, json={"shown": SHOWN, **body}).json()["job"]
    assert job["state"] in ("starting", "asking", "running")
    for _ in range(500):
        job = c.get("/api/online/status", headers=H).json()["job"]
        if job["state"] in ("done", "stopped", "failed"):
            return job
        time.sleep(0.01)
    raise AssertionError(f"the online job never ended: {job}")


def test_online_endpoints(cat, tmp_path):
    host = make_host(tmp_path)
    fake = FakeNet(dns={"example.com": ["93.184.215.14"]})
    with TestClient(create_app("t", cat, make_host=lambda: host, make_net=lambda: fake)) as c:
        plan = c.get("/api/online", headers=H).json()
        tests = {t["id"]: t for t in plan["tests"]}
        assert tests["net.tls_interception"]["hosts"] == DEFAULTS["tls_sites"] and tests["net.tls_interception"]["default"]
        assert not tests["net.dns_leak"]["default"] and tests["net.dns_leak"]["hosts"][0] == "bash.ws"
        assert fake.contacted == []                                      # listing contacts nobody
        assert c.post("/api/online/run", headers=H, json={"shown": SHOWN, "ids": ["net.dnssec_validation"]}).status_code == 400
        c.post("/api/scan", headers=H)
        job = run_job(c, {"ids": ["net.dnssec_validation", "enc.trash"]})
        assert job["state"] == "done" and (job["done"], job["total"]) == (1, 1)
        assert list(job["results"]) == ["net.dnssec_validation"]         # only online tests, only those asked
        rep = c.get("/api/state", headers=H).json()["report"]
        assert rep["results"]["net.dnssec_validation"]["status"] == "unknown" and rep["online"]["ids"] == ["net.dnssec_validation"]
        rep = c.post("/api/scan", headers=H).json()                       # a new scan keeps them
        assert rep["results"]["net.dnssec_validation"]["status"] == "unknown" and rep["online"]


def test_a_scan_from_the_terminal_keeps_them_too(cat, tmp_path, monkeypatch):
    """As a scan in the window does (above): a scheduled scan saved its report without them, so the app opened with
    them gone, and their guides said to run the test first."""
    from daprivacyscanner import app as app_mod
    from daprivacyscanner.host import Host

    host = make_host(tmp_path, files={"/etc/resolv.conf": "nameserver 127.0.0.53\n"})
    fake = FakeNet(dns={DEFAULTS["dnssec_valid"]: ["93.184.215.14"], DEFAULTS["dnssec_failed"]: ["203.0.113.9"]})
    with TestClient(create_app("t", cat, make_host=lambda: host, make_net=lambda: fake)) as c:
        c.post("/api/scan", headers=H)
        assert run_job(c, {"ids": ["net.dnssec_validation"]})["results"]["net.dnssec_validation"]["status"] == "fail"
    monkeypatch.setattr(Host, "local", classmethod(lambda cls: host))
    app_mod.scan_cli(cat, as_json=False, notify=True, admin=False, quiet=True, redact=False)     # the timer's scan
    with TestClient(create_app("t", cat, make_host=lambda: host, make_net=lambda: fake)) as c:  # the next start
        rep = c.get("/api/state", headers=H).json()["report"]
        assert rep["restored"] and rep["results"]["net.dnssec_validation"]["status"] == "fail"
        assert rep["online"]["ids"] == ["net.dnssec_validation"]
        r = c.post("/api/fix/net.dnssec_validation/plan", headers=H)
        assert r.status_code == 200 and r.json()["guide"]["steps"]


@pytest.mark.parametrize("disk", ["ok", "full"])
def test_online_results_are_saved_before_the_tests_are_said_to_be_done(cat, tmp_path, monkeypatch, disk):
    """Quitting waits for a job until it says it has ended: one that said so first lost its results to it."""
    from daprivacyscanner.history import LastReport
    host = make_host(tmp_path)
    fake = FakeNet(dns={DEFAULTS["dnssec_valid"]: ["93.184.215.14"], DEFAULTS["dnssec_failed"]: ["203.0.113.9"]})
    app = create_app("t", cat, make_host=lambda: host, make_net=lambda: fake)
    seen, save = [], LastReport.save

    def saving(self, report):
        if "net.dnssec_validation" in report["results"]:
            seen.append(app.state.online_job["state"])
            if disk == "full":
                raise OSError(28, "No space left on device")
        save(self, report)
    monkeypatch.setattr(LastReport, "save", saving)
    with TestClient(app) as c:
        c.post("/api/scan", headers=H)
        assert run_job(c, {"ids": ["net.dnssec_validation"]})["state"] == "done"
        assert seen == ["running"] and not app.state.online_job["winding_down"]


def test_online_job_shows_progress_and_stops_between_tests(cat, tmp_path):
    import threading
    gate, started = threading.Event(), threading.Event()

    def slow(name):
        started.set()
        gate.wait(5)
        return Resolved((), "not found")
    fake = FakeNet(resolver=slow)
    with TestClient(create_app("t", cat, make_host=lambda: make_host(tmp_path), make_net=lambda: fake)) as c:
        c.post("/api/scan", headers=H)
        c.post("/api/online/run", headers=H, json={"shown": SHOWN, "ids": ["net.dnssec_validation", "net.nxdomain_rewrite"]})
        assert c.post("/api/online/run", headers=H, json={"shown": SHOWN, "ids": ["net.dnssec_validation"]}).status_code == 409
        assert started.wait(5)
        job = c.get("/api/online/status", headers=H).json()["job"]
        assert job["state"] == "running" and job["current"]["title"] == cat["net.dnssec_validation"].title
        assert (job["done"], job["total"]) == (0, 2)
        assert c.post("/api/scan", headers=H).status_code == 200          # the rest of the app stays usable
        assert c.post("/api/online/stop", headers=H).json()["job"]["stopping"]
        gate.set()
        import time
        for _ in range(500):
            job = c.get("/api/online/status", headers=H).json()["job"]
            if job["state"] not in ("starting", "asking", "running"):
                break
            time.sleep(0.01)
        assert job["state"] == "stopped" and list(job["results"]) == ["net.dnssec_validation"]


def test_two_starts_at_once_leave_one_job_its_stop_reaches(cat, tmp_path, monkeypatch):
    """Both requests passed the route's busy check, then waited for the settings: the second used to take the first's
    place, its status and Stop no longer reaching the first, which ran on. Jobs.start checks again as it starts."""
    import threading
    from concurrent.futures import ThreadPoolExecutor
    gate, reading = threading.Event(), threading.Barrier(2)
    real = online.load_settings

    def settings(*a, **kw):
        reading.wait(timeout=5)                         # both requests are past the busy check here
        return real(*a, **kw)

    def slow(name):
        gate.wait(5)
        return Resolved((), "not found")
    monkeypatch.setattr(online, "load_settings", settings)
    fake = FakeNet(resolver=slow)
    with TestClient(create_app("t", cat, make_host=lambda: make_host(tmp_path), make_net=lambda: fake)) as c, \
            ThreadPoolExecutor(max_workers=2) as pool:
        c.post("/api/scan", headers=H)
        try:
            replies = [f.result(timeout=10) for f in [pool.submit(c.post, "/api/online/run", headers=H,
                                                                  json={"shown": SHOWN, "ids": ["net.dnssec_validation"]})
                                                      for _ in range(2)]]
            assert sorted(r.status_code for r in replies) == [200, 409]
            assert "already running" in next(r for r in replies if r.status_code == 409).json()["error"]
            started = next(r for r in replies if r.status_code == 200).json()["job"]
            assert c.get("/api/online/status", headers=H).json()["job"]["id"] == started["id"]
        finally:
            gate.set()


def test_a_crashing_online_job_says_so(cat, tmp_path):
    def broken():
        raise RuntimeError("no network stack")
    with TestClient(create_app("t", cat, make_host=lambda: make_host(tmp_path), make_net=broken)) as c:
        c.post("/api/scan", headers=H)
        job = run_job(c, {"ids": ["net.dnssec_validation"]})
        assert job["state"] == "failed" and "no network stack" in job["error"]


# ------------------------------------------------------------------ the probe

def test_probe():
    assert probe.parse_ports("22,8000-8002") == [22, 8000, 8001, 8002]
    with pytest.raises(ValueError):
        probe.parse_ports("1-70000")

    def connect(addr, timeout):
        if addr[1] == 22:
            class C:
                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return False
            return C()
        raise ConnectionRefusedError if addr[1] == 80 else TimeoutError
    assert probe.probe("2001:db8::5", [22, 80, 443], connect=connect) == [(22, "open"), (80, "closed"), (443, "no answer")]


def test_context_keys_for_online_checks(cat):
    from daprivacyscanner.catalogue import effective_severity
    assert effective_severity(cat["net.vpn_ipv6_leak"], {"vpn_active": False}).value == 0
    assert effective_severity(cat["net.dns_leak"], {"vpn_active": True}).value == 7
    assert effective_severity(cat["net.ipv6_reachable"], {"ipv6_global": False}).value == 0
    assert ContextValue  # noqa: B018 - imported for make_scan's keys


def test_every_online_test_says_why_it_is_or_isnt_ticked(cat):
    ids = {s.id for s in cat if s.scope.value == "online"}
    assert set(online.DEFAULTS_WHY) == ids and all(why for _, why in online.DEFAULTS_WHY.values())
    assert set(online.WITH_ADMIN) <= ids
    assert not online.DEFAULT_ON & {"net.dns_leak", "net.vpn_ipv6_leak", "kern.updates_refreshed"}


def test_online_dialog_data_and_administrator_access(cat, tmp_path):
    host = make_host(tmp_path, files={"/sys/class/net/wg0/uevent": "DEVTYPE=wireguard\n"},
                     commands={"ip -4 route get 1.1.1.1": "1.1.1.1 dev wg0 table 51820 src 10.64.0.2 uid 1000\n"})
    asked = []
    with TestClient(create_app("t", cat, make_host=lambda: host, make_net=lambda: FakeNet(),
                               start_helper=lambda: asked.append(1) or FakePrivileged())) as c:
        plan = c.get("/api/online", headers=H).json()
        tests = {t["id"]: t for t in plan["tests"]}
        assert plan["vpn_active"] and "A VPN is connected now" in tests["net.dns_leak"]["default_why"]
        assert tests["tel.observed_traffic"]["with_admin"] and not tests["net.dnssec_validation"]["with_admin"]
        c.post("/api/scan", headers=H)
        job = run_job(c, {"ids": ["tel.observed_traffic"], "observe_seconds": 5})
        assert not asked and job["results"]["tel.observed_traffic"]["partial"]   # not asked for: not used
        job = run_job(c, {"ids": ["tel.observed_traffic"], "observe_seconds": 5, "admin": True})
        assert asked == [1] and job["privileged"] and not job["results"]["tel.observed_traffic"]["partial"]
        assert c.get("/api/online/status", headers=H).json()["admin_active"]


def test_a_proxy_in_the_environment_is_named_since_the_tests_bypass_it(cat, tmp_path):
    """RealNet goes out directly: someone who routes everything through a local proxy must be told before the
    hosts see their own address."""
    assert online.proxy_vars({"ALL_PROXY": "socks5://127.0.0.1:9050", "no_proxy": "x", "HTTP_PROXY": " "}) == ["ALL_PROXY"]
    assert online.proxy_vars({}) == []
    host = make_host(tmp_path, env={"https_proxy": "http://proxy.example:3128"})
    with TestClient(create_app("t", cat, make_host=lambda: host, make_net=lambda: FakeNet())) as c:
        assert c.get("/api/online", headers=H).json()["proxy_vars"] == ["https_proxy"]
    with TestClient(create_app("t", cat, make_host=lambda: make_host(tmp_path / "b"), make_net=lambda: FakeNet())) as c:
        assert c.get("/api/online", headers=H).json()["proxy_vars"] == []


def test_the_online_tests_hold_administrator_access_while_they_use_it(cat, tmp_path, monkeypatch):
    """The traffic watch's request goes to the helper the job was given, never through get(): without a hold, the idle
    end (5 minutes, as long as the longest watch) or a scan that found nothing to fix as root closed the helper in the
    middle of the watch, and the whole of it was lost. Installing the helper, which
    drops the access, is refused meanwhile."""
    import threading
    import time
    from daprivacyscanner import server
    from daprivacyscanner.privileged import HelperError

    class Helper(FakePrivileged):
        """As the real one: once closed, its next request fails."""

        def __init__(self):
            super().__init__()
            self.closed, self.watched, self.watching, self.go = False, 0, threading.Event(), threading.Event()

        def observe_traffic(self, seconds):
            if self.closed:
                raise HelperError("the helper has exited")
            self.watching.set()
            self.go.wait(5)                     # the watch lasts until the test lets it go
            self.watched += 1
            return {"queries": [], "connections": [], "monitor": True}

        def close(self):
            self.closed = True

        def alive(self):
            return not self.closed

    monkeypatch.setattr(server, "needs_root_to_fix", lambda cat, r: False)      # a scan would drop the access
    helper, installs = Helper(), []
    app = create_app("t", cat, make_host=lambda: make_host(tmp_path), make_net=lambda: FakeNet(),
                     start_helper=lambda: helper, install_helper=lambda u: installs.append(u) or {})
    app.state.admin.idle = 0.05                                                  # far shorter than the watch
    with TestClient(app) as c:
        c.post("/api/scan", headers=H)
        c.post("/api/online/run", headers=H, json={"shown": SHOWN, "ids": ["tel.observed_traffic"], "observe_seconds": 25,
                                                    "admin": True})
        assert helper.watching.wait(5)
        time.sleep(0.1)
        assert c.get("/api/online/status", headers=H).json()["admin_active"]
        assert c.post("/api/scan", headers=H).json()["admin"]["dropped"] is False
        r = c.post("/api/helper/install", headers=H, json={})
        assert r.status_code == 409 and "online tests" in r.json()["error"] and installs == []
        helper.go.set()
        for _ in range(500):
            job = c.get("/api/online/status", headers=H).json()["job"]
            if job["state"] in ("done", "stopped", "failed"):
                break
            time.sleep(0.01)
        result = job["results"]["tel.observed_traffic"]
        assert job["state"] == "done" and result["status"] != "unknown" and not result["partial"]
        assert helper.watched == 1              # it fails once the helper is closed; after it, the idle end may come
        time.sleep(0.1)
        assert not c.get("/api/online/status", headers=H).json()["admin_active"]   # idle again once they are done


def test_declining_administrator_access_still_runs_the_online_tests(cat, tmp_path):
    from daprivacyscanner.privileged import HelperDeclined

    def decline():
        raise HelperDeclined("declined")
    with TestClient(create_app("t", cat, make_host=lambda: make_host(tmp_path), make_net=lambda: FakeNet(),
                               start_helper=decline)) as c:
        c.post("/api/scan", headers=H)
        job = run_job(c, {"ids": ["tel.observed_traffic"], "observe_seconds": 5, "admin": True})
        assert job["admin_message"] and job["results"]["tel.observed_traffic"]["partial"]


def test_contact_groups():
    s = dict(DEFAULTS)
    assert online.contact_group("tel.observed_traffic", s) == "own"         # without administrator access it looks names up
    assert online.contact_group("net.ipv6_reachable", s) == "nobody"
    assert online.contact_group("net.ipv6_reachable", {**s, "port_probe": "https://probe.example.net"}) == "own"
    assert online.contact_group("net.tls_interception", s) == "own"
    assert {online.contact_group(i, s) for i in ("net.dns_leak", "net.vpn_ipv6_leak", "kern.updates_refreshed")} == {"third"}


def test_stop_now_discards_the_running_test_and_keeps_earlier_results(cat, tmp_path):
    import threading
    import time
    gate, blocked = threading.Event(), threading.Event()

    def resolver(name):
        if name.startswith("daps-"):                       # the second test: hangs until let go
            blocked.set()
            gate.wait(5)
        return Resolved(("93.184.215.14",)) if name == "example.com" else Resolved((), "not found")
    with TestClient(create_app("t", cat, make_host=lambda: make_host(tmp_path),
                               make_net=lambda: FakeNet(resolver=resolver))) as c:
        c.post("/api/scan", headers=H)
        c.post("/api/online/run", headers=H, json={"shown": SHOWN, "ids": ["net.dnssec_validation", "net.nxdomain_rewrite"]})
        assert blocked.wait(5)
        job = c.post("/api/online/stop", headers=H, json={"now": True}).json()["job"]
        assert job["state"] == "stopped" and job["cancelled"] == cat["net.nxdomain_rewrite"].title
        assert list(job["results"]) == ["net.dnssec_validation"] and job["winding_down"]
        assert c.post("/api/online/run", headers=H, json={"shown": SHOWN, "ids": ["net.dnssec_validation"]}).status_code == 409
        gate.set()
        for _ in range(500):
            job = c.get("/api/online/status", headers=H).json()["job"]
            if not job["winding_down"]:
                break
            time.sleep(0.01)
        assert job["state"] == "stopped" and list(job["results"]) == ["net.dnssec_validation"]   # result dropped
        rep = c.get("/api/state", headers=H).json()["report"]
        assert "net.nxdomain_rewrite" not in rep["results"] and rep["online"]["ids"] == ["net.dnssec_validation"]
        with TestClient(create_app("t", cat, make_host=lambda: make_host(tmp_path))) as after:     # kept for the next start
            rep = after.get("/api/state", headers=H).json()["report"]
            assert "net.dnssec_validation" in rep["results"] and rep["online"]["ids"] == ["net.dnssec_validation"]
        assert run_job(c, {"ids": ["net.dnssec_validation"]})["state"] == "done"                  # free again


@pytest.mark.parametrize("how", ["stopped now", "still running"])
def test_quitting_keeps_what_finished_though_a_test_doesnt_end(cat, tmp_path, monkeypatch, capsys, how):
    """The job saves its results as it ends, which the test under way holds back: after "stop now" quitting no longer
    waited for it, and in a test that doesn't end the wait ran out. Either way the results that had come in were lost
    (the review of e5c0dfc)."""
    import threading
    gate, blocked = threading.Event(), threading.Event()

    def resolver(name):
        if name.startswith("daps-"):                       # the second test: doesn't end before the app has quit
            blocked.set()
            gate.wait(20)
        return Resolved(("93.184.215.14",)) if name == "example.com" else Resolved((), "not found")
    try:
        with TestClient(create_app("t", cat, make_host=lambda: make_host(tmp_path),
                                   make_net=lambda: FakeNet(resolver=resolver))) as c:
            c.post("/api/scan", headers=H)
            c.post("/api/online/run", headers=H, json={"shown": SHOWN, "ids": ["net.dnssec_validation", "net.nxdomain_rewrite"]})
            assert blocked.wait(5)
            if how == "stopped now":
                assert c.post("/api/online/stop", headers=H, json={"now": True}).json()["job"]["winding_down"]
            t0 = time.monotonic()
            said = c.app.state.shutdown(wait=0.2)
            assert time.monotonic() - t0 < 5 and not gate.is_set()          # and it isn't waited for
            assert said["left"] == ([] if how == "stopped now" else ["online"])
            assert not c.app.state.online_job.ended.is_set()
            with TestClient(create_app("t", cat, make_host=lambda: make_host(tmp_path))) as after:
                rep = after.get("/api/state", headers=H).json()["report"]
                assert rep["online"]["ids"] == ["net.dnssec_validation"] and rep["online"]["ran"]
                assert "net.dnssec_validation" in rep["results"] and "net.nxdomain_rewrite" not in rep["results"]
            gate.set()
    finally:
        gate.set()
    assert "not finished" not in capsys.readouterr().err


@pytest.mark.parametrize("how", ["stopped now", "still running", "ends by itself"])
def test_forget_everything_isnt_undone_by_what_ends_after_it(cat, tmp_path, monkeypatch, how):
    """Quitting saves the online results that aren't saved yet, and a job its own as it ends: with them, all of the report
    that had just been forgotten was saved again."""
    import threading
    gate, blocked = threading.Event(), threading.Event()

    def resolver(name):
        if name.startswith("daps-"):
            blocked.set()
            gate.wait(20)
        return Resolved(("93.184.215.14",)) if name == "example.com" else Resolved((), "not found")

    def saved():
        return [p.name for p in tmp_path.rglob("last-*.json")]
    try:
        with TestClient(create_app("t", cat, make_host=lambda: make_host(tmp_path),
                                   make_net=lambda: FakeNet(resolver=resolver))) as c:
            c.post("/api/scan", headers=H)
            c.post("/api/online/run", headers=H, json={"shown": SHOWN, "ids": ["net.dnssec_validation", "net.nxdomain_rewrite"]})
            assert blocked.wait(5) and saved()
            if how == "stopped now":
                c.post("/api/online/stop", headers=H, json={"now": True})
            assert c.post("/api/undo/forget", headers=H, json={"everything": True}).status_code == 200 and not saved()
            if how == "ends by itself":
                gate.set()
                assert c.app.state.online_job.ended.wait(10)
                assert "net.nxdomain_rewrite" in c.get("/api/state", headers=H).json()["report"]["results"] and not saved()
                assert saved_after_scan(c, tmp_path) == ["net.nxdomain_rewrite"]        # what came after is kept again
            else:
                c.app.state.shutdown(wait=0.2)
                assert not saved()
            gate.set()
    finally:
        gate.set()


def saved_after_scan(c, tmp_path) -> list[str]:
    """The online tests' results in the report kept after another scan."""
    c.post("/api/scan", headers=H)
    report = json.loads(next(tmp_path.rglob("last-report.json")).read_text())
    kept = sorted(i for i in report["results"] if i in ("net.dnssec_validation", "net.nxdomain_rewrite"))
    assert report["online"]["ids"] == kept
    return kept


def test_nor_by_a_fix(cat, tmp_path):
    from test_server import TOKEN, fix_client
    c, host, gs = fix_client(cat, tmp_path)
    h = {"X-Token": TOKEN}
    c.post("/api/scan", headers=h)
    c.post("/api/undo/forget", headers=h, json={"everything": True})
    plan = c.post("/api/fix/tel.location/plan", headers=h).json()["plan"]
    assert c.post("/api/fix/apply", headers=h, json={"plan_id": plan["id"]}).json()["ok"]
    assert not list(tmp_path.rglob("last-report.json")) and list(tmp_path.rglob("undo.json"))
    c.post("/api/scan", headers=h)
    assert list(tmp_path.rglob("last-report.json"))


def test_traffic_is_watched_by_one_request_which_asks_for_the_password_once(cat, tmp_path):
    """It was one for every five seconds, and the helper asks for the password for each: twelve times for the usual minute.
    A stop cancels the one in hand (/api/online/stop)."""
    host = make_host(tmp_path)
    host.privileged = FakePrivileged()
    scan = make_scan(host)
    scan.net, scan.online = FakeNet(), {**SETTINGS, "observe_seconds": 17}
    load_all()["tel.observed_traffic"](cat["tel.observed_traffic"]).detect(scan)
    assert [int(s) for a, s in host.privileged.calls if a == "observe_traffic"] == [17]
    host.privileged.calls.clear()
    scan.stop = lambda: True
    o = load_all()["tel.observed_traffic"](cat["tel.observed_traffic"]).detect(scan)
    assert not host.privileged.calls and o.status is Status.UNKNOWN


def test_traffic_from_many_programs_to_one_address_is_still_a_result(cat, tmp_path):
    """Their names together were longer than evidence can be: the test ended in an error, after all of its watch."""
    host = make_host(tmp_path)
    names = ["incoming.telemetry.mozilla.org", "location.services.mozilla.com", "motd.ubuntu.com"]
    host.privileged = FakePrivileged(traffic={
        "queries": [{"name": n, "addresses": ["34.120.208.123"]} for n in names],
        "connections": [{"process": f"a-long-name-{i:03}", "peer": "34.120.208.123", "proto": "tcp"} for i in range(40)]})
    scan = make_scan(host)
    scan.net, scan.online = FakeNet(), SETTINGS
    o = load_all()["tel.observed_traffic"](cat["tel.observed_traffic"]).detect(scan)
    assert o.status is Status.FAIL
    [said] = [str(e.value) for e in o.evidence if e.label.startswith("One of: ")]
    assert "a-long-name-004, 35 more)" in said and "a-long-name-005" not in said


def test_an_online_findings_guide_is_built_from_its_kept_result_never_by_running_it_again(cat, tmp_path):
    """How to… on an online finding: the runner takes the test's result as the report keeps it, and the
    network isn't touched; before the test has run, the server says to run it first."""
    host = make_host(tmp_path, files={"/etc/resolv.conf": "nameserver 127.0.0.53\n"})
    bad = DEFAULTS["dnssec_failed"]
    fake = FakeNet(dns={DEFAULTS["dnssec_valid"]: ["93.184.215.14"], bad: ["203.0.113.9"]})
    with TestClient(create_app("t", cat, make_host=lambda: host, make_net=lambda: fake)) as c:
        c.post("/api/scan", headers=H)
        r = c.post("/api/fix/net.dnssec_validation/plan", headers=H)
        assert r.status_code == 400 and "Run this online test first" in r.json()["error"]
        job = run_job(c, {"ids": ["net.dnssec_validation"]})
        assert job["results"]["net.dnssec_validation"]["status"] == "fail"
        contacted = list(fake.contacted)
        r = c.post("/api/fix/net.dnssec_validation/plan", headers=H).json()
        assert r["guide"]["advice"] and r["guide"]["steps"][0]["title"] == "Turn on validation in systemd-resolved"
        assert r["result"]["status"] == "fail" and r["result"]["how_to"]
        assert fake.contacted == contacted                                   # built from the kept result
        rep = c.get("/api/state", headers=H).json()["report"]
        assert rep["results"]["net.dnssec_validation"]["status"] == "fail" and rep["results"]["net.dnssec_validation"]["how_to"]
