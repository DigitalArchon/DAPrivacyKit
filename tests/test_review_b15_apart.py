"""Findings 8 to 10 of the review of 90f51be: names under a domain of the Wi-Fi's own were looked up there while every check said "every
lookup goes into the VPN", systemd-resolved without a DNS server to ask was a pass, and so was a custom DNS server of a VPN app whose
route couldn't be read."""

from __future__ import annotations

import json

import pytest

import test_online as T
from conftest import detect, ev, make_scan
from daprivacyscanner import report as R
from daprivacyscanner.checks import load_all
from daprivacyscanner.checks import network as N
from daprivacyscanner.host import CommandResult
from daprivacyscanner.model import Status
from test_checks_network import RESOLVECTL_LEAK
from test_checks_network import RESOLVECTL_ROUTED as ROUTED
from test_review_b15_online import CLOUDFLARE, M247, PROTON, report, resolving
from test_vpn_dns import mullvad

WIFI = "       DNS Servers: 192.168.1.1\n"
MINE = ROUTED.replace("Link 5 (wg0)", "Link 5 (wg0-mullvad)")


def with_domain(*domains, on=WIFI, status=ROUTED, dot=False):
    lines = "        DNS Domain: " + "\n                    ".join(domains) + "\n"
    text = status.replace(on, on + lines)
    assert text != status
    return text.replace("+DefaultRoute -LLMNR -mDNS -DNSOverTLS", "+DefaultRoute -LLMNR -mDNS +DNSOverTLS", 1) if dot else text


def wifi_host(tmp_path, *domains, dot=False, **ways):
    return resolving(tmp_path, "127.0.0.53", with_domain(*domains, dot=dot), **ways)


def titles(out):
    return [n.title for n in out.notes]


def steps_for(cat, check_id, host, out):
    return load_all()[check_id](cat[check_id]).plan_guide(make_scan(host), out).steps


# ------------------------------------------------------------------ 8: a longer domain counts before "~."

@pytest.mark.parametrize("domain", ["~corp.example", "corp.example", "~Corp.Example."])
def test_a_companys_names_go_to_the_wifi_and_every_check_says_so(cat, tmp_path, domain):
    host = wifi_host(tmp_path, domain)
    out = detect(cat, "net.vpn_leaks", make_scan(host))
    assert out.status is Status.WARN and "names under corp.example go out via wlp0s20f3, not through the VPN" in out.summary
    assert "Every other lookup goes through the VPN." in out.summary and titles(out)[0] == "Some names are looked up outside the VPN"
    assert ev(out)["Every other lookup routed to"] == "wg0 (~.)" and "Every lookup routed to" not in ev(out)
    assert N.dns_in_tunnel(host) == [] and N.dns_ways(host)[0] == ["wg0"] and N.dns_outside_tunnel(host) == []
    plain = detect(cat, "net.dns_unencrypted", make_scan(host))
    assert plain.status is Status.WARN and "names under corp.example: those are sent unencrypted, via wlp0s20f3" in plain.summary
    assert ev(plain)["Every other lookup goes into"] == "wg0"


@pytest.mark.parametrize("exit_, resolver", [(M247, CLOUDFLARE), (PROTON, PROTON), ("AS1221 Telstra", "AS1221 Telstra")])
def test_the_online_test_says_which_names_it_doesnt_look_up(cat, tmp_path, exit_, resolver):
    net = report("203.0.114.7", exit_, resolver)
    out = T.run(cat, "net.dns_leak", wifi_host(tmp_path / "1", "~corp.example"), net, vpn_active=True)
    assert out.status is Status.WARN and "doesn't hold for names under corp.example, which this test doesn't look up" in out.summary
    assert "every lookup into" not in out.summary + " ".join(n.text for n in out.notes)
    near = T.run(cat, "net.dns_leak", wifi_host(tmp_path / "2", "lan"), net, vpn_active=True)
    assert near.status is Status.PASS and "doesn't hold for names under lan" in near.summary
    assert "every lookup into" not in near.summary + " ".join(n.text for n in near.notes)
    none = T.run(cat, "net.dns_leak", resolving(tmp_path / "3", "127.0.0.53", ROUTED), net, vpn_active=True)
    assert none.status is Status.PASS and "doesn't hold" not in none.summary


@pytest.mark.parametrize("domain", ["bash.ws", "~ws"])
def test_the_tests_own_names_can_be_the_ones_that_go_elsewhere(cat, tmp_path, domain):
    out = T.run(cat, "net.dns_leak", wifi_host(tmp_path, domain), report("203.0.114.7", M247, CLOUDFLARE), vpn_active=True)
    assert out.status is Status.UNKNOWN and f"wlp0s20f3 (names under {domain.strip('~')})" in out.summary


OUTSIDE = "Lookups that leave this computer outside the tunnel (its settings)"
ON_LXD = ROUTED + "\nLink 9 (lxdbr0)\n    Current Scopes: DNS\n         Protocols: -DefaultRoute\n       DNS Servers: 10.77.0.1\n        DNS Domain: ~{}\n"


@pytest.mark.parametrize("text, says, status", [
    (with_domain("bash.ws"), "wlp0s20f3 (names under bash.ws)", Status.UNKNOWN), (with_domain("bash.ws", "lan"), "wlp0s20f3 (names under bash.ws)", Status.UNKNOWN),
    (with_domain("lan"), "only names under lan", Status.PASS), (with_domain("corp.example"), "only names under corp.example", Status.WARN), (ROUTED, "none", Status.PASS),
    (ON_LXD.format("bash.ws"), "couldn't be told", Status.UNKNOWN), (ON_LXD.format("lxd"), "only names under lxd", Status.PASS)])      # (a server on this computer: whom that asks isn't known)
def test_what_the_online_test_says_of_this_computers_own_settings(cat, tmp_path, text, says, status):
    out = T.run(cat, "net.dns_leak", resolving(tmp_path, "127.0.0.53", text), report("203.0.114.7", M247, CLOUDFLARE), vpn_active=True)
    assert out.status is status and ev(out)[OUTSIDE] == says, out.summary


@pytest.mark.parametrize("text, outside", [(with_domain("corp.example"), True), (ON_LXD.format("corp.example"), False)])
def test_names_answered_on_this_computer_arent_said_to_leave_the_tunnel(cat, tmp_path, text, outside):
    out = T.run(cat, "net.dns_leak", resolving(tmp_path, "127.0.0.53", text), report("203.0.114.7", M247, CLOUDFLARE), vpn_active=True)
    assert out.status is Status.WARN and ("those lookups elsewhere, outside the tunnel." in out.summary) is outside


def test_only_a_domain_of_the_wifis_that_isnt_a_home_networks_makes_it_a_warning(cat, tmp_path):
    out = T.run(cat, "net.dns_leak", wifi_host(tmp_path, "lan", "corp.example"), report("203.0.114.7", M247, CLOUDFLARE), vpn_active=True)
    assert out.status is Status.WARN and "doesn't hold for names under corp.example, which" in out.summary         # ("lan" is in the notes)


@pytest.mark.parametrize("domain", ["lan", "~home.arpa", "fritz.box", "office.local", "~168.192.in-addr.arpa", "1.168.192.in-addr.arpa", "17.172.in-addr.arpa",
                                    "~d.f.ip6.arpa", "0.8.e.f.ip6.arpa"])
def test_a_home_networks_own_names_leave_the_pass_with_the_exception_in_it(cat, tmp_path, domain):
    host, name = wifi_host(tmp_path, domain), domain.strip("~")
    out = detect(cat, "net.vpn_leaks", make_scan(host))
    assert out.status is Status.PASS and f"except for names under {name}" in out.summary
    assert titles(out)[0] == "Names of your own network are looked up there" and "wlp0s20f3" in out.notes[0].text
    assert N.dns_in_tunnel(host) == ["wg0"]
    plain = detect(cat, "net.dns_unencrypted", make_scan(host))
    assert plain.status is Status.PASS and f"except for names under {name}" in plain.summary and "Every other lookup" in plain.notes[0].text


@pytest.mark.parametrize("domain", ["lan.example", "homelan", "example.arpa", "8.8.in-addr.arpa", "200.172.in-addr.arpa", "corp.example.com"])
def test_a_name_that_only_looks_like_one_is_no_home_networks(domain):
    assert not N.local_names_only(domain)


@pytest.mark.parametrize("domain", ["com", "~com", "~au", "co.uk"])
def test_a_network_that_asks_for_the_internets_names_is_a_leak(cat, tmp_path, domain):
    """Any network can give out a domain, over DHCP: "com" had most lookups go to its router, under a pass."""
    host = wifi_host(tmp_path, domain)
    out = detect(cat, "net.vpn_leaks", make_scan(host))
    assert out.status is Status.FAIL and f"names under {domain.strip('~')} go out via wlp0s20f3 instead of the VPN" in out.summary


def test_the_domains_go_on_in_the_next_line(tmp_path):
    links = N.resolved_links(wifi_host(tmp_path, "lan", "~corp.example  other.example", "~."))
    assert links["wlp0s20f3"]["domains"] == ["lan", "corp.example", "other.example", "."] and links["wlp0s20f3"]["route_all"]
    assert links["wg0"]["domains"] == ["."] and links["Global"]["domains"] == []


def test_several_domains_are_told_apart(cat, tmp_path):
    out = detect(cat, "net.vpn_leaks", make_scan(wifi_host(tmp_path / "1", "lan", "corp.example")))
    assert out.status is Status.WARN and "names under corp.example go out" in out.summary and "VPN, except for names under lan." in out.summary
    out = detect(cat, "net.vpn_leaks", make_scan(wifi_host(tmp_path / "2", *(f"x{i}.example" for i in range(6)))))
    assert "x0.example, x1.example, x2.example and 3 more" in out.summary and "x5.example" in ev(out)


def test_a_link_without_a_server_is_asked_nothing(cat, tmp_path):
    text = with_domain("corp.example").replace(WIFI, "").replace("Current DNS Server: 192.168.1.1\n", "")
    assert detect(cat, "net.vpn_leaks", make_scan(resolving(tmp_path, "127.0.0.53", text))).status is Status.PASS


def test_a_domain_of_the_vpns_own_stays_in_it(cat, tmp_path):
    """A company's VPN with its own domain beside "~.", and a second tunnel (a mesh) with one: both reached in a tunnel."""
    own = with_domain("corp.example", on="       DNS Servers: 10.2.0.1\n")
    mesh = ROUTED + "\nLink 7 (tailscale0)\n    Current Scopes: DNS\n         Protocols: -DefaultRoute -LLMNR -mDNS -DNSOverTLS\n" \
                    "       DNS Servers: 100.100.100.100\n        DNS Domain: tail1.example\n"
    for i, (text, way) in enumerate(((own, "wg0"), (mesh, "tailscale0"), (mesh, "wlp0s20f3"))):
        host = resolving(tmp_path / str(i), "127.0.0.53", text, **{"ip route get 100.100.100.100": f"100.100.100.100 dev {way}\n"})
        if i:
            host.sys_path("/sys/class/net/tailscale0").mkdir()
            host.sys_path("/sys/class/net/tailscale0/tun_flags").write_text("0x1001\n")
        out = detect(cat, "net.vpn_leaks", make_scan(host))
        assert out.status is (Status.WARN if i == 2 else Status.PASS) and ("tail1.example" in out.summary) is (i == 2), out.summary


@pytest.mark.parametrize("server, way, status", [("9.9.9.9", "wg0", Status.PASS), ("192.168.1.1", "wlp0s20f3", Status.WARN),
                                                 ("127.0.0.1", "lo", Status.UNKNOWN), ("10.9.9.9", None, Status.UNKNOWN)])
def test_a_domain_in_the_global_settings_is_followed_by_its_servers_routes(cat, tmp_path, server, way, status):
    """DNS= and Domains=corp.example in resolved.conf, beside a VPN with "~.": its servers get those names."""
    text = ROUTED.replace("  resolv.conf mode: stub\n", f"  resolv.conf mode: stub\n       DNS Servers: {server}\n        DNS Domain: corp.example\n")
    host = resolving(tmp_path, "127.0.0.53", text, **({f"ip route get {server}": f"{server} dev {way}\n"} if way else {}))
    out = detect(cat, "net.vpn_leaks", make_scan(host))
    assert out.status is status and ("corp.example" in out.summary) is (status is not Status.PASS)
    assert detect(cat, "net.dns_unencrypted", make_scan(host)).status is status
    steps = steps_for(cat, "net.vpn_leaks", host, out)
    assert any("cat-config" in c for s in steps for c in s.commands) is (status is not Status.PASS)


@pytest.mark.parametrize("domain, status", [("lxd", Status.PASS), ("corp.example", Status.UNKNOWN)])
def test_containers_names_are_answered_here(cat, tmp_path, domain, status):
    """LXD's own way with systemd-resolved: ~lxd on its bridge, whose server is on this computer."""
    text = ROUTED + f"\nLink 9 (lxdbr0)\n    Current Scopes: DNS\n         Protocols: -DefaultRoute\n       DNS Servers: 10.77.0.1\n        DNS Domain: ~{domain}\n"
    out = detect(cat, "net.vpn_leaks", make_scan(resolving(tmp_path, "127.0.0.53", text)))
    assert out.status is status and f"names under {domain}" in out.summary and "on this computer" in " ".join(n.text for n in out.notes)


def test_a_containers_server_that_is_asked_everything_is_on_this_computer(cat, tmp_path):
    text = RESOLVECTL_LEAK.replace("wlp0s20f3", "lxdbr0")
    out = detect(cat, "net.vpn_leaks", make_scan(resolving(tmp_path, "127.0.0.53", text)))
    assert out.status is Status.UNKNOWN and "a program on this computer answers them" in out.summary


def test_what_leaks_or_isnt_known_is_said_with_the_names_beside_it(cat, tmp_path):
    leak = detect(cat, "net.vpn_leaks", make_scan(resolving(tmp_path / "1", "127.0.0.53", ROUTED.replace("10.2.0.1", "192.168.1.1").replace(
        WIFI, WIFI + "        DNS Domain: corp.example\n", 1))))
    assert leak.status is Status.FAIL and "Some names are looked up outside the VPN" in titles(leak)
    lost = detect(cat, "net.vpn_leaks", make_scan(resolving(tmp_path / "2", "127.0.0.53", with_domain("corp.example").replace("10.2.0.1", "10.9.9.9"))))
    assert lost.status is Status.UNKNOWN and "the route to 10.9.9.9 couldn't be read" in lost.summary
    assert "Some names are looked up outside the VPN" in titles(lost)


def test_programs_that_ask_the_nameservers_themselves_have_no_such_names(tmp_path):
    host = resolving(tmp_path, "10.2.0.1", with_domain("corp.example"))
    host.sys_path("/etc/nsswitch.conf").write_text("hosts: files dns\n")
    assert N.names_apart(host, ["wg0"], ["wg0"]) == [] and N.dns_in_tunnel(host) == ["wg0"]


def test_mullvads_app_rejects_those_lookups_too(cat, tmp_path):
    host = mullvad(tmp_path, with_domain("corp.example", status=MINE))
    out = detect(cat, "net.vpn_leaks", make_scan(host))
    assert out.status is Status.PASS and "wlp0s20f3 (for names under corp.example)" in " ".join(n.text for n in out.notes)
    assert "Some names are looked up outside the VPN" not in titles(out)
    assert N.dns_ways(host) == (["wg0-mullvad"], []) and detect(cat, "net.dns_unencrypted", make_scan(host)).status is Status.PASS


# ---- encrypted DNS, with a VPN or without one

def test_with_dns_over_tls_on_the_wifi_those_names_are_encrypted_as_well(cat, tmp_path):
    out = detect(cat, "net.dns_unencrypted", make_scan(wifi_host(tmp_path, "corp.example", dot=True)))
    assert out.status is Status.PASS and "corp.example" not in out.summary


GLOBAL_DOT = """Global
         Protocols: -LLMNR -mDNS +DNSOverTLS DNSSEC=no/unsupported
       DNS Servers: 9.9.9.9#dns.quad9.net
        DNS Domain: ~.

Link 2 (wlp0s20f3)
    Current Scopes: DNS
         Protocols: +DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
       DNS Servers: 192.168.1.1
{}"""


@pytest.mark.parametrize("domain, status", [("", Status.PASS), ("corp.example", Status.WARN), ("lan", Status.PASS)])
def test_dns_over_tls_for_everything_doesnt_cover_a_links_own_names(cat, tmp_path, domain, status):
    """The app's own encrypted DNS, for every lookup, on a network that gives out a domain: "on every link lookups go to"."""
    from conftest import make_host
    host = make_host(tmp_path, files={"/etc/resolv.conf": "nameserver 127.0.0.53\n"},
                     commands={"resolvectl status": GLOBAL_DOT.format(f"        DNS Domain: {domain}\n" if domain else "")})
    out = detect(cat, "net.dns_unencrypted", make_scan(host))
    assert out.status is status and (f"names under {domain}" in out.summary) is bool(domain) and "VPN" not in " ".join(titles(out))


# ---- the guide, and what an export says

def test_the_guide_says_how_to_take_the_domain_off(cat, tmp_path):
    host = wifi_host(tmp_path / "1", "corp.example")
    online = T.run(cat, "net.dns_leak", host, report("203.0.114.7", M247, CLOUDFLARE), vpn_active=True)
    for check_id, out in (("net.vpn_leaks", detect(cat, "net.vpn_leaks", make_scan(host))), ("net.dns_leak", online)):
        step = next(s for s in steps_for(cat, check_id, host, out) if "corp.example" in s.title)
        assert step.commands == ["resolvectl domain", 'sudo resolvectl domain wlp0s20f3 ""']
    assert len(steps_for(cat, "net.dns_leak", host, online)) == 2            # nothing about lookups that all leak
    host = wifi_host(tmp_path / "2", "lan")
    assert not any("domain" in s.title for s in steps_for(cat, "net.vpn_leaks", host, detect(cat, "net.vpn_leaks", make_scan(host))))


def test_a_companys_domain_is_left_out_of_a_report_that_hides_names(cat, tmp_path):
    """Whose network this computer is on: an employer's name, in the summary, the evidence and the notes."""
    from daprivacyscanner.runner import Runner
    host = wifi_host(tmp_path, "~vpn.acme-works.example", "lan")
    done = Runner(cat, host).scan(only=["net.vpn_leaks", "net.dns_unencrypted"]).to_dict()
    assert "acme-works" in json.dumps(done)
    for fmt in ("json", "text"):
        hidden = R.export(done, cat, fmt, host, redact=True)
        assert "acme" not in hidden and "names under lan" in hidden


# ------------------------------------------------------------------ 9: no server to ask is no proof of a tunnel

@pytest.mark.parametrize("line, route, status", [
    ("", None, Status.UNKNOWN), ("Fallback DNS Servers: 192.168.1.1\n", None, Status.FAIL),
    ("Fallback DNS Servers: 9.9.9.9#dns.quad9.net\n                      1.1.1.1#cloudflare-dns.com\n", "wg0", Status.PASS),
    ("Fallback DNS Servers: 9.9.9.9#dns.quad9.net\n", None, Status.UNKNOWN)])
@pytest.mark.parametrize("link", ["", "\nLink 5 (wg0)\n    Current Scopes: none\n         Protocols: -DefaultRoute\n"])
def test_no_dns_server_is_no_proof_of_a_tunnel(cat, tmp_path, line, route, status, link):
    ways = {f"ip route get {a}": f"{a} dev {route}\n" for a in ("9.9.9.9", "1.1.1.1") if route}
    host = resolving(tmp_path, "127.0.0.53", "Global\n  resolv.conf mode: stub\n" + line + link, **ways)
    out = detect(cat, "net.vpn_leaks", make_scan(host))
    assert out.status is status, out.summary
    if not line:
        assert "no DNS server that lookups are sent to" in out.summary
    online = T.run(cat, "net.dns_leak", host, report("203.0.114.7", M247, CLOUDFLARE), vpn_active=True)
    assert online.status is (Status.PASS if status is Status.PASS else Status.UNKNOWN), online.summary
    assert N.dns_in_tunnel(host) == []


def test_servers_that_take_no_lookups_are_no_proof_either(cat, tmp_path):
    """Every link's server for its own domain alone, and none for the rest."""
    text = ROUTED.replace("+DefaultRoute", "-DefaultRoute").replace("~.", "~corp.example")
    out = detect(cat, "net.vpn_leaks", make_scan(resolving(tmp_path, "127.0.0.53", text)))
    assert out.status is Status.UNKNOWN and "no DNS server that lookups are sent to" in out.summary


def test_global_servers_asked_through_the_tunnel_are_in_it(cat, tmp_path):
    """A tunnel without a DNS server of its own, and one set for the whole computer: inside, yet "sent unencrypted"."""
    text = "Global\n         Protocols: -LLMNR -mDNS -DNSOverTLS\n  resolv.conf mode: stub\n       DNS Servers: 9.9.9.9\n\nLink 5 (wg0)\n    Current Scopes: none\n"
    host = resolving(tmp_path, "127.0.0.53", text, **{"ip route get 9.9.9.9": "9.9.9.9 dev wg0\n"})
    assert N.dns_in_tunnel(host) == ["wg0"] and detect(cat, "net.dns_unencrypted", make_scan(host)).status is Status.PASS


# ------------------------------------------------------------------ 10: a custom server of a VPN app, by a way that isn't known

@pytest.mark.parametrize("server, route, status", [
    ("192.168.1.9", None, Status.UNKNOWN), ("192.168.1.9", "wlp0s20f3", Status.WARN), ("192.168.1.9", "wg0-mullvad", Status.PASS),
    ("192.168.1.9", "docker0", Status.PASS), ("10.64.0.1", None, Status.PASS)])
@pytest.mark.parametrize("how", ["resolved", "resolv.conf"])
def test_a_custom_server_whose_route_isnt_known_isnt_inside_the_tunnel(cat, tmp_path, server, route, status, how):
    files = {"/etc/resolv.conf": f"nameserver {server}\n", "/etc/nsswitch.conf": "hosts: files dns\n"} if how == "resolv.conf" else {}
    link = MINE.replace("10.2.0.1", server if how == "resolved" else "10.64.0.1")
    host = mullvad(tmp_path, link, files=files, commands={f"ip route get {server}": f"{server} dev {route}\n"} if route else {})
    out = detect(cat, "net.vpn_leaks", make_scan(host))
    assert out.status is status, out.summary
    if status is Status.UNKNOWN:
        assert f"its DNS server ({server})" in out.summary and "inside the tunnel" not in out.summary


@pytest.mark.parametrize("status", ["Global\n  resolv.conf mode: stub\n", MINE.replace("       DNS Servers: 10.2.0.1\n", ""), None])
def test_which_server_the_app_set_has_to_be_seen(cat, tmp_path, status):
    said = status if status is not None else CommandResult((), 1, "", "Failed to get global data: Unit dbus-org.freedesktop.resolve1.service not found.\n")
    out = detect(cat, "net.vpn_leaks", make_scan(mullvad(tmp_path, said)))
    assert out.status is Status.UNKNOWN and "which DNS server its app set couldn't be read" in out.summary


# ------------------------------------------------------------------ a server set on the tunnel's link is asked through it, since systemd 248

def systemd(version):
    return {} if version is None else {"systemctl --version": f"systemd {version} ({version}.4-1)\n+PAM +AUDIT\n"}


@pytest.mark.parametrize("version, inside", [(247, False), (248, True), (255, True), (259, True), (None, False)])
def test_a_wireguard_files_server_on_the_lan_is_asked_in_the_tunnel_by_todays_systemd(cat, tmp_path, version, inside):
    """DNS = 192.168.1.1 in a WireGuard file, whose route goes to the Wi-Fi's router: "DNS queries can go out via 192.168.1.1", while
    systemd-resolved asked it through wg0 (measured with 259)."""
    host = resolving(tmp_path, "127.0.0.53", ROUTED.replace("10.2.0.1", "192.168.1.1"), **systemd(version))
    out = detect(cat, "net.vpn_leaks", make_scan(host))
    assert out.status is (Status.PASS if inside else Status.FAIL) and ("192.168.1.1 (through wlp0s20f3)" in out.summary) is (not inside)
    assert ("The VPN's own DNS servers, reached outside it" in ev(out)) is (not inside)
    assert N.dns_in_tunnel(host) == (["wg0"] if inside else []) and N.dns_outside_tunnel(host) == ([] if inside else ["192.168.1.1 (through wlp0s20f3)"])
    assert detect(cat, "net.dns_unencrypted", make_scan(host)).status is (Status.PASS if inside else Status.FAIL)


@pytest.mark.parametrize("route", ["local 192.168.1.20 dev lo src 192.168.1.20\n", "192.168.1.20 dev docker0 src 172.17.0.1\n", None])
def test_but_for_one_on_this_computer_or_whose_way_isnt_known(cat, tmp_path, route):
    """An address of this computer's own is asked here, whichever link has it (resolved makes the exception)."""
    host = resolving(tmp_path, "127.0.0.53", ROUTED.replace("10.2.0.1", "192.168.1.20"), **systemd(259), **({"ip route get 192.168.1.20": route} if route else {}))
    out = detect(cat, "net.vpn_leaks", make_scan(host))
    assert out.status is Status.UNKNOWN and N.dns_in_tunnel(host) == [] and N.dns_outside_tunnel(host) is None


@pytest.mark.parametrize("version, status", [(247, Status.WARN), (259, Status.PASS)])
def test_a_second_tunnels_server_is_asked_through_that_tunnel(cat, tmp_path, version, status):
    mesh = ROUTED + "\nLink 7 (tailscale0)\n    Current Scopes: DNS\n         Protocols: -DefaultRoute -LLMNR -mDNS -DNSOverTLS\n" \
                    "       DNS Servers: 100.100.100.100\n        DNS Domain: tail1.example\n"
    host = resolving(tmp_path, "127.0.0.53", mesh, **systemd(version), **{"ip route get 100.100.100.100": "100.100.100.100 dev wlp0s20f3\n"})
    host.sys_path("/sys/class/net/tailscale0").mkdir()
    host.sys_path("/sys/class/net/tailscale0/tun_flags").write_text("0x1001\n")
    assert detect(cat, "net.vpn_leaks", make_scan(host)).status is status


def test_a_wifis_and_the_global_servers_are_judged_as_before(cat, tmp_path):
    """One set on the Wi-Fi is asked by the Wi-Fi though its route goes into the tunnel; one in the global settings goes by the route."""
    both = ROUTED.replace("        DNS Domain: ~.\n", "").replace(WIFI, "       DNS Servers: 9.9.9.9\n")
    out = detect(cat, "net.vpn_leaks", make_scan(resolving(tmp_path / "1", "127.0.0.53", both, **systemd(259), **{"ip route get 9.9.9.9": "9.9.9.9 dev wg0\n"})))
    assert out.status is Status.FAIL and "wlp0s20f3" in out.summary
    text = ROUTED.replace("  resolv.conf mode: stub\n", "  resolv.conf mode: stub\n       DNS Servers: 192.168.1.1\n        DNS Domain: ~.\n")
    out = detect(cat, "net.vpn_leaks", make_scan(resolving(tmp_path / "2", "127.0.0.53", text, **systemd(259))))
    assert out.status is Status.FAIL and "192.168.1.1 (through wlp0s20f3)" in out.summary


@pytest.mark.parametrize("version", [247, 259])
def test_an_app_that_rejects_other_lookups_lets_a_server_on_the_lan_be_asked_there_alone(cat, tmp_path, version):
    host = mullvad(tmp_path, MINE.replace("10.2.0.1", "192.168.1.9"), commands={"ip route get 192.168.1.9": "192.168.1.9 dev wlp0s20f3\n", **systemd(version)})
    out = detect(cat, "net.vpn_leaks", make_scan(host))
    assert out.status is Status.WARN and "192.168.1.9 (through wlp0s20f3)" in out.summary
    assert N.dns_in_tunnel(host) == [] and N.dns_outside_tunnel(host) == ["192.168.1.9 (through wlp0s20f3)"]
