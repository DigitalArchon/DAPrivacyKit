"""Online tests (scope: online). They run only when the user starts them, after seeing every host
each one contacts (`hosts()`, from the settings in use), and reach the network only through
scan.net. Results never leave the machine."""

from __future__ import annotations

import ipaddress
import os
import re
import secrets
import urllib.parse
import xml.etree.ElementTree as ET
from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, cast

from .. import network as net
from .. import vpn
from ..model import Evidence, Note, Outcome, Status, cut_text
from ..online import DEFAULTS, host_of, is_lan
from ..host import CANT_RUN, TIMED_OUT, NoAnswer
from ..untrusted import loads
from ..privileged import HelperError
from . import Check, Scan, register
from .network import fingerprint, local_roots, roots_holding, shown_path
from .kernel import (DNF5_NO_RUNTIME, dnf5_away_from_home, dnf_security, is_dnf5, kernel_restart,
                     no_pass_when_unsupported, package_names, updates_outcome)
from ._util import absent, failed, installed, passed, unknown, warned

if TYPE_CHECKING:
    from ..online import Net

    class OnlineScan(Scan):
        """A Scan as an online test sees it: OnlineCheck.detect runs one only with the network and its settings."""
        net: Net
        online: dict
else:
    OnlineScan = Scan


class OnlineCheck(Check):
    def hosts(self, settings: dict) -> list[str]:
        """Who this test contacts with these settings, shown before it runs."""
        return []

    def detect(self, scan: Scan) -> Outcome:
        if scan.net is None or scan.online is None:
            return unknown("Online tests run only when you start them.")
        return self.detect_online(cast(OnlineScan, scan))

    def detect_online(self, scan: OnlineScan) -> Outcome:
        raise NotImplementedError


def _resolved_dot(scan: Scan) -> str | None:
    """systemd-resolved's DNSOverTLS mode where programs' lookups go to it, on the links it sends them to; None where it is on for none."""
    from .network import lookups, resolved_destinations, resolved_links
    if not lookups(scan.host).resolved:
        return None
    links = resolved_links(scan.host)
    modes = {links[n]["dot"] for n in resolved_destinations(links) or links}
    if not modes - {"no", None}:
        return None
    return "yes" if modes == {"yes"} else "for some connections only" if modes & {"no", None} else "opportunistic"


# ------------------------------------------------------------------ observed traffic

# known phone-home hosts: (name, or a suffix starting with ".", what it is, the check that turns it off)
# VERIFY: keep this list current
PHONE_HOME = (
    ("incoming.telemetry.mozilla.org", "Firefox telemetry", "tel.browser_telemetry"),
    ("normandy.cdn.mozilla.net", "Firefox studies", "tel.browser_telemetry"),
    ("detectportal.firefox.com", "Firefox captive-portal check", "net.connectivity_check"),
    ("p3a-json.brave.com", "Brave P3A analytics", "tel.browser_telemetry"),
    (".p3a.brave.com", "Brave P3A analytics", "tel.browser_telemetry"),
    ("usage-ping.brave.com", "Brave daily usage ping", "tel.browser_telemetry"),
    ("connectivity-check.ubuntu.com", "Ubuntu connectivity check", "net.connectivity_check"),
    ("nmcheck.gnome.org", "GNOME connectivity check", "net.connectivity_check"),
    ("networkcheck.kde.org", "KDE connectivity check", "net.connectivity_check"),
    ("ping.archlinux.org", "Arch Linux connectivity check", "net.connectivity_check"),
    ("conncheck.opensuse.org", "openSUSE connectivity check", "net.connectivity_check"),
    ("daisy.ubuntu.com", "Ubuntu crash report upload", "tel.crash_reporters"),
    ("metrics.ubuntu.com", "Ubuntu usage report", "tel.crash_reporters"),
    ("popcon.debian.org", "popularity-contest", "tel.crash_reporters"),
    ("popcon.ubuntu.com", "popularity-contest", "tel.crash_reporters"),
    ("dc.services.visualstudio.com", "Microsoft / VS Code telemetry", "tel.devtools"),
    ("mobile.events.data.microsoft.com", "Microsoft / VS Code telemetry", "tel.devtools"),
    ("default.exp-tas.com", "VS Code experiments", "tel.devtools"),
    ("beacondb.net", "Location lookup (GeoClue)", "tel.location"),
    ("api.beacondb.net", "Location lookup (GeoClue)", "tel.location"),
    ("location.services.mozilla.com", "Location lookup (GeoClue)", "tel.location"),
    ("motd.ubuntu.com", "Ubuntu message-of-the-day news", None),
)
PROGRAMS_NAMED = 5       # how many of those that connected to one service the evidence names
TELEMETRY_LIKE = re.compile(r"(^|\.)(telemetry|metrics|analytics|crashreports?|stats)[.-]", re.I)


def phone_home(name: str) -> tuple[str, str | None] | None:
    name = name.rstrip(".").lower()
    for pattern, label, check in PHONE_HOME:
        if name == pattern or (pattern.startswith(".") and name.endswith(pattern)):
            return label, check
    return None


def _peer(addr: str) -> str | None:
    host = addr.rpartition(":")[0].strip("[]").split("%")[0]
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_private or ip.is_unspecified:
        return None
    return str(ip)


def ss_connections(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        f = line.split()
        if len(f) < 6 or f[0] not in ("tcp", "udp"):
            continue
        peer = _peer(f[5])
        if peer is None:
            continue
        proc = re.search(r'\(\("([^"]+)"', line)
        out.append({"process": proc.group(1) if proc else "", "peer": peer, "proto": f[0]})
    return out


@register
class ObservedTraffic(OnlineCheck):
    id = "tel.observed_traffic"

    def hosts(self, settings):
        names = [name for name, _, _ in PHONE_HOME if not name.startswith(".")]
        return [f"your DNS resolver, without administrator access or where you decline it, for {', '.join(names[:-1])} and {names[-1]} (with it, nobody: it only watches)"]

    def detect_online(self, scan: OnlineScan) -> Outcome:
        seconds = int(scan.online.get("observe_seconds", 60))
        names_by_ip: dict[str, set[str]] = {}
        asked: dict[str, int] = {}
        conns: list[dict] = []
        partial, unwatched = False, False
        if scan.privileged is not None:
            # one request for all of it: the helper asks for the password for each (it was one for every 5 seconds, so twelve
            # prompts for the usual minute), and a stop cancels the one in hand (/api/online/stop)
            if scan.stopped():
                return unknown("Stopped.")
            try:
                seen = scan.privileged.observe_traffic(seconds)
            except HelperError as e:
                return unknown(f"Couldn't watch the traffic: {e}")
            unwatched = not seen.get("monitor", True)
            for q in seen.get("queries", []):
                name = str(q.get("name", "")).rstrip(".").lower()
                if name:
                    asked[name] = asked.get(name, 0) + 1
                    for a in q.get("addresses", []):
                        names_by_ip.setdefault(a, set()).add(name)
            conns = list(seen.get("connections", []))
        else:
            partial = True
            for name, _, _ in PHONE_HOME:
                if not name.startswith("."):
                    for a in scan.net.resolve(name).addresses:
                        names_by_ip.setdefault(a, set()).add(name)
            if not names_by_ip:
                return unknown("None of the known phone-home host names could be looked up (is this computer online, or "
                               "does its DNS refuse them?), so no connection could be matched to them.")
            listed = False
            for _ in range(seconds):
                if scan.stopped():
                    break
                r = scan.host.run("ss", "-tunpH")
                listed |= r.ok
                conns += ss_connections(r.stdout) if r.ok else []
                scan.net.sleep(1)
            if not listed and not scan.stopped():
                return unknown("The open connections couldn't be listed (ss failed or isn't installed).")

        hits: dict[str, dict] = {}            # label -> {"names", "processes", "asked", "related"}
        for name, n in asked.items():
            ph = phone_home(name)
            if ph:
                h = hits.setdefault(ph[0], {"names": set(), "processes": set(), "asked": 0, "related": ph[1]})
                h["names"].add(name)
                h["asked"] += n
        other: dict[str, set[str]] = {}
        for c in conns:
            names = names_by_ip.get(c["peer"], set())
            matched = {ph for ph in map(phone_home, names) if ph}
            if matched:
                # an address several services share (a CDN) can't be pinned on one of them
                labels = sorted({m[0] for m in matched})
                label = labels[0] if len(labels) == 1 else "One of: " + " / ".join(labels)
                h = hits.setdefault(label, {"names": set(), "processes": set(), "asked": 0,
                                            "related": next(iter(matched))[1] if len(labels) == 1 else None})
                h["names"] |= {n for n in names if phone_home(n)}
                if c["process"]:
                    h["processes"].add(c["process"])
            else:
                other.setdefault(c["process"] or "programs that couldn't be identified", set()).add(c["peer"])
        suspicious = sorted(n for n in asked if not phone_home(n) and TELEMETRY_LIKE.search(n))

        # (ss lists every account's connections without root too, only not whose the others are: said below)
        ev = [Evidence.val("Watched for", f"{seconds} seconds" + ("" if not partial else ", without administrator access"))]
        notes, related = [], set()
        for label, h in sorted(hits.items()):
            # (who connected is known by the address, never that it was who asked for the name)
            by = sorted(h["processes"])
            by = [*by[:PROGRAMS_NAMED], *([f"{len(by) - PROGRAMS_NAMED} more"] if len(by) > PROGRAMS_NAMED else [])]
            who = f"a connection to {'its' if len(h['names']) == 1 else 'their'} address by {', '.join(by)}" if by else "looked up"
            # (an address many services share has a label with them all, and as many programs: too long, it was an error)
            ev.append(Evidence.val(cut_text(label), cut_text(f"{', '.join(sorted(h['names']))[:150]} ({who})")))
            if h["related"]:
                related.add(h["related"])
        if suspicious:
            ev.append(Evidence.count("Other names that look like telemetry", len(suspicious)))
            ev += [Evidence.val("Looks like telemetry", n[:120]) for n in suspicious[:8]]
        if other:
            ev.append(Evidence.val("Other connections (not listed: they'd be your browsing)",
                                   ", ".join(f"{p}: {len(ips)}" for p, ips in sorted(other.items()))[:280]))
        notes.append(Note("limitation", f"Only {seconds} seconds were watched",
                          "Something that reports once a day, or only at start-up, won't show. Run it again after "
                          "starting the browser, or for longer (online.json, observe_seconds)."))
        if not partial:
            # (the monitor doesn't say who asks: names_by_ip is one list, for every program and account)
            notes.append(Note("limitation", "Only names looked up through systemd-resolved are seen, and not which program asked",
                              "What a program asks a DNS server itself (a browser with its own encrypted DNS) isn't seen. "
                              "Connections are matched to the names that were by their address alone, for all programs and "
                              "accounts together: a program named here connected to an address that one of them, whichever "
                              "it was, had looked up for that name. It may not have asked for the name itself, and may have "
                              "been after another host at the same address (CDNs share them)."))
        if partial:
            notes.append(Note("limitation", "Without administrator access, some connections are seen without the "
                                            "program or account behind them",
                              "Connections are matched to known phone-home hosts by their address alone, as this app's own "
                              "lookups gave it: a host that is at another address for the program is missed, and another "
                              "host at the same one (CDNs share them) is taken for it. Run the online tests with "
                              "administrator access to see the names looked up through systemd-resolved, whichever "
                              "account's program asks."))
        if hits:
            notes.append(Note("info", "Where to turn these off", "See the related checks.", tuple(sorted(related))))
            if not any(h["asked"] for h in hits.values()):
                # matched by address only: many hosts share CDN addresses, so this is a lead, not proof
                return warned(f"Possibly phone-home traffic (matched by address only, which CDNs share): "
                              f"{', '.join(sorted(hits))}.", *ev, notes=notes, partial=partial)
            return failed(f"Known phone-home traffic: {', '.join(sorted(hits))}.", *ev, notes=notes, partial=partial)
        if suspicious:
            return warned("No known phone-home hosts, but some names look like telemetry.", *ev, notes=notes,
                          partial=partial)
        if unwatched:
            return unknown("The names programs look up couldn't be watched all the time (systemd-resolved doesn't run here, or "
                           "its monitor stopped), so connections couldn't be matched to known phone-home hosts.", *ev, notes=notes)
        return passed(f"No known phone-home traffic in {seconds} seconds.", *ev, notes=notes, partial=partial)


# ------------------------------------------------------------------ DNS

@register
class DnsEncryptionInUse(OnlineCheck):
    id = "net.dns_encryption_in_use"

    def hosts(self, settings):
        return [f"your DNS server, for {settings['dot_probe']}"]

    def detect_online(self, scan: OnlineScan) -> Outcome:
        from .network import _resolveds_ways, lookups, resolved_destinations, resolved_links
        asks = lookups(scan.host)
        if asks.resolved is None:
            return unknown("Whether programs' lookups go to systemd-resolved, which would encrypt them, couldn't be told, so nothing was looked up.")
        mode = _resolved_dot(scan)
        if mode is None:
            return absent("DNS over TLS isn't configured (see net.dns_unencrypted)." if asks.resolved else
                          "Programs' lookups don't go to systemd-resolved first, so its DNS over TLS isn't what they would show (see net.dns_unencrypted).")
        probe = scan.online["dot_probe"]
        r = scan.host.run("resolvectl", "query", "--cache=no", probe, timeout=20)
        m = re.search(r"acquired via local or encrypted transport:\s*(yes|no)", r.stdout)
        ev = [Evidence.val("DNSOverTLS", mode)]
        if not r.ok:
            return unknown(f"The test lookup of {probe} failed: {(r.stderr or r.stdout).strip()[:150]}", *ev)
        if not m:
            return unknown("This version of resolvectl doesn't say whether an answer came over an encrypted "
                           "transport.", *ev)
        ev.append(Evidence.val(f"Lookup of {probe} came over", "an encrypted (or local) transport" if m.group(1) == "yes"
                               else "plain, unencrypted DNS"))
        if m.group(1) == "yes":
            # "encrypted" and "local" are one word to systemd-resolved: only an answer from the network, from a server that isn't a program
            # on this computer, came encrypted (one of its own, from /etc/hosts or its cache, was never sent; whom a program here asks isn't seen)
            source = re.search(r"^-- Data from:(.*)$", r.stdout, re.M)
            words = set(re.findall(r"[a-z-]+", source.group(1))) if source else set()
            ev.append(Evidence.val("Where the answer came from", ", ".join(sorted(words)) or "not said"))
            if words != {"network"}:
                return unknown(f"The answer for {probe} " + (f"came from this computer itself ({', '.join(sorted(words))})" if words - {"network"} else
                               "may have come from this computer itself (this version of resolvectl doesn't say)")
                               + ", which says nothing of how lookups are sent.", *ev)
            asked = resolved_destinations(resolved_links(scan.host))
            here = sorted({a for a, via in _resolveds_ways(scan.host, asked) if via == "lo"})
            if here:
                ev.append(Evidence.val("DNS servers that are programs on this computer", ", ".join(here[:4])))
                return unknown("systemd-resolved asks a program on this computer: whether that one encrypts what it sends on can't be seen from here.", *ev)
            if mode == "for some connections only":
                return warned("This answer came encrypted, but DNS over TLS is off on another connection that lookups go to as well.", *ev)
            if asks.servers:
                ev.append(Evidence.val("Asked when systemd-resolved doesn't answer", ", ".join(asks.servers[:3])))
                return warned("This answer came encrypted, but /etc/resolv.conf also names servers that are asked, unencrypted, whenever "
                              "systemd-resolved doesn't answer.", *ev)
            return passed("DNS answers arrive encrypted.", *ev)
        if mode == "opportunistic":
            return warned("DNS over TLS is set to opportunistic and falls back to plain DNS here: your server doesn't "
                          "support it.", *ev)
        return failed("DNS over TLS is on, but this lookup went out unencrypted.", *ev)


LEAK_TEST_ID = re.compile(r"^[a-z0-9]{1,63}$")


def _leak_entries(data) -> tuple[dict | None, list[dict], str]:
    if not isinstance(data, list):
        return None, [], ""
    you = next((e for e in data if isinstance(e, dict) and e.get("type") == "ip"), None)
    resolvers = [e for e in data if isinstance(e, dict) and e.get("type") == "dns"]
    conclusion = next((str(e.get("ip", "")) for e in data if isinstance(e, dict) and e.get("type") == "conclusion"), "")
    return you, resolvers, conclusion


def _who(e: dict) -> str:
    org = e.get("asn") or e.get("isp") or "unknown network"
    return f"{e.get('ip', '?')} ({org}, {e.get('country_name') or '?'})"[:150]


@register
class DnsLeak(OnlineCheck):
    id = "net.dns_leak"

    def hosts(self, settings):
        return [host_of(settings["dns_leak"]), f"your DNS resolvers, for ten names under {host_of(settings['dns_leak'])}"]

    def detect_online(self, scan: OnlineScan) -> Outcome:
        base = scan.online["dns_leak"].rstrip("/")
        domain = host_of(base)
        r = scan.net.http_get(f"{base}/id")
        if not r.ok:
            return unknown(f"The leak-test service ({domain}) didn't answer: {r.error or f'HTTP {r.status}'}.")
        test_id = r.text().strip().lower()
        # once digits, now letters and digits (2026): anything that makes one DNS label
        if not LEAK_TEST_ID.match(test_id):
            return unknown(f"The leak-test service ({domain}) answered with something the app doesn't recognise as a "
                           "test id; its service may have changed.")
        for i in range(1, 11):
            if scan.stopped():
                return unknown("Stopped.")
            scan.net.resolve(f"{i}.{test_id}.{domain}")              # failures are expected: only the asking counts
        r = scan.net.http_get(f"{base}/dnsleak/test/{test_id}?json")
        try:
            you, resolvers, conclusion = _leak_entries(loads(r.text()) if r.ok else None)
        except ValueError:
            you, resolvers, conclusion = None, [], ""
        if you is None or not resolvers:
            return unknown(f"The leak-test service ({domain}) gave no result.")
        ev = [Evidence.val("Websites see you as", _who(you))]
        ev += [Evidence.val("Resolver", _who(e)) for e in resolvers[:10]]
        vpn_on = scan.context["vpn_active"]
        if vpn_on is False:
            return passed(f"Your DNS is answered by {len(resolvers)} resolver{'s' if len(resolvers) > 1 else ''}; "
                          "with no VPN on, there is nothing to leak around.", *ev,
                          notes=[Note("info", "Who sees your lookups", "The networks listed under Resolver see every "
                                      "name you look up. Run this again with your VPN on to check it.")])
        if conclusion:
            ev.append(Evidence.val("The service's conclusion", conclusion[:200]))
        try:
            data = vpn.load()
        except vpn.DataError as err:
            return unknown(f"The app's list of VPN providers couldn't be read: {err}", *ev)
        # the test's own page may have been reached round the VPN (over IPv6, with a tunnel for IPv4 alone): the network it
        # saw is the internet provider's then, and a resolver in it is no VPN's
        around = _reached_around(scan.host, str(you.get("ip") or ""))
        # (whose tunnel is up here: a program of theirs that only runs says nothing)
        used = [m.provider for m in vpn.identify(scan.host, data) if any(k != "process" for k, _ in m.signs)]
        if not around and (runs := data.network_owner(_network(you))):
            used.append(runs)
        kinds: dict[str, list[dict]] = {}
        for e in resolvers:
            kinds.setdefault(_resolver_kind(e, {} if around else you, data, used), []).append(e)
        if vpn_on is None:                      # any of them can be where the lookups should go, or a leak
            nets = sorted({e.get("asn") or e.get("isp") or "an unknown network" for e in resolvers})
            return unknown(f"Resolvers in {', '.join(nets)[:150]} answered your lookups. Whether that is a leak can't be "
                           f"told: {scan.context.values['vpn_active'].note or 'whether a VPN is on is not known'}.", *ev)
        if "other" in kinds:
            nets = sorted({e.get("asn") or e.get("isp") or "an unknown network" for e in kinds["other"]})
            return failed(f"DNS is leaking: resolvers in {', '.join(nets)[:150]} answered your lookups. That isn't the "
                          "VPN's network, a hosting network or a public DNS service: most likely your internet "
                          "provider, which then sees every site you look up.", *ev,
                          notes=[*([Note("info", "The test's page was reached outside the VPN too",
                                         "The address it saw is not the VPN's: this computer's own routes send that "
                                         "traffic round the tunnel.", ("net.vpn_ipv6_leak",))] if around else []),
                                 Note("info", "How resolvers are judged",
                                      "Fine: the network your traffic exits from, the VPN provider's own, a hosting "
                                      "network (VPNs often rent their DNS servers from another hosting company than "
                                      "their exits), or a public DNS service. Anything else is an ordinary internet "
                                      "provider's network.")])
        notes = []
        # a public DNS service or a hosting network's resolver can be asked through the tunnel, or outside it by the
        # router, which passes the lookups on: only this computer's own settings tell which
        from .network import apart_evidence, apart_notes, dns_outside_tunnel, dns_ways, names_under
        try:
            outside, apart = dns_outside_tunnel(scan.host), dns_ways(scan.host)[1]
        except NoAnswer:                        # what the resolvers showed still counts
            outside, apart = None, []
        # names with a server of their own ("lan" at home, a company's domain) aren't among those the test looks up, unless
        # the test's own are
        tested = [a for a in apart if f".{domain}".endswith(f".{a.domain}")]
        if tested and outside is not None:
            outside = [*outside, *(f"{w} (names under {a.domain})" for a in tested for w in a.ways)] or (outside if all(a.ways for a in tested) else None)
        apart = [a for a in apart if a not in tested]
        every = f"every lookup except for {names_under(apart)}" if apart else "every lookup"
        ev.append(Evidence.val("Lookups that leave this computer outside the tunnel (its settings)",
                               "couldn't be told" if outside is None else ", ".join(outside) or (f"only {names_under(apart)}" if apart else "none")))
        ev += apart_evidence(apart)
        exit_name = _network(you)
        through = "DNS goes through the VPN: no resolver in an ordinary internet provider's network answered."
        if "exit" in kinds and not (data.network_owner(exit_name) or data.is_datacentre(exit_name)
                                    or data.is_public_dns(exit_name)):
            # no VPN company's network the app knows of: a VPN of one's own (at home, at work) comes out in an ordinary
            # provider's, and so does a connection with no VPN round it
            others = sorted({_network(e) or "an unknown network" for k, found in kinds.items() if k != "exit" for e in found})
            beside = f", or in {', '.join(others)[:120]}" if others else ""
            if around is None or outside != []:
                return unknown(
                    f"The resolvers that answered are in the network websites see you in ({exit_name[:80]}){beside}. Whether "
                    f"{'the first' if others else 'that'} is your VPN's or your internet provider's couldn't be told. Run this again with the VPN off: if websites "
                    "see you in the same network then, it is your provider's, and it sees every site you look up.", *ev)
            through = (f"DNS goes through the VPN: this computer sends {every} into the tunnel, and the resolvers that answered "
                       f"are in the network it comes out in ({exit_name[:80]}){beside}.")
        # (the network websites see this computer in can be one as well: that a resolver is in it says no more of the way there)
        def anybodys(k: str) -> bool:           # (a VPN company's own that answers anybody: a router can be set to it)
            return any(data.is_public_dns(_network(e)) or not data.network_owner(_network(e)) and data.is_datacentre(_network(e)) for e in kinds[k])
        unsure = [k for k in ("exit", "public", "hosting", "vpns", "vpn") if k in kinds and (k not in ("exit", "vpn") or anybodys(k))]
        if unsure and outside != []:
            nets = sorted({e.get("asn") or e.get("isp") or "?" for k in unsure for e in kinds[k]})
            where = (f"this computer sends lookups outside the tunnel ({', '.join(outside)[:120]})" if outside else
                     "this computer's settings don't say whether its lookups go into the tunnel")
            theirs = ["your VPN's own, which answers anybody's lookups" for k in ("exit", "vpn") for e in kinds.get(k, [])[:1]
                      if data.network_owner(_network(e)) and anybodys(k)]
            what = " or ".join(dict.fromkeys(theirs + [x for k, x in (("public", "a public DNS service"), ("hosting", "a hosting network"), ("vpns", "another VPN company's"))
                                                       if k in kinds or k != "vpns" and not theirs]))
            return unknown(f"Resolvers in {', '.join(nets)[:150]} answered, {what}: "
                           f"they could be asked through the VPN or by your router outside it, and {where}.", *ev,
                           notes=[Note("info", "How resolvers are judged",
                                       "A public DNS service (Google, Cloudflare, Quad9...) answers lookups that come "
                                       "through a VPN and lookups a home router passes on alike, so the service alone "
                                       "can't tell a leak; this computer's own DNS settings can, where they are read.",
                                       ("net.vpn_leaks",))])
        if "public" in kinds:
            notes.append(Note("info", "A public DNS service answers inside the tunnel",
                              "Your VPN sends lookups to a public DNS service "
                              f"({', '.join(sorted({e.get('asn') or '?' for e in kinds['public']}))[:120]}), and this "
                              f"computer sends {every} into the tunnel. It sees the names you look up, but not your "
                              "own address: the VPN's comes with them."))
        if "hosting" in kinds:
            notes.append(Note("info", "Resolvers in another hosting network",
                              "Some resolvers are in a hosting network other than the one your traffic comes out in. VPNs often rent "
                              "their DNS servers separately, so this is usual."))
        if outside != []:                       # what answered this time, and no more than that
            through = ("The resolvers that answered this time are in your VPN's own network: none is in an ordinary internet provider's. " + (
                "This computer's settings let lookups out beside the tunnel, though." if outside else
                "Whether every lookup goes into the tunnel couldn't be told from this computer's settings."))
        if outside:
            notes.append(Note("risk", "Some lookups leave outside the tunnel",
                              f"This computer's settings send lookups to {', '.join(outside)[:150]}, outside the tunnel. "
                              "None reached an internet provider's resolver in this test, but on the way they cross "
                              "your network, readable to it unless this computer encrypts them.", ("net.vpn_leaks",)))
        if apart:
            away = [a for a in apart if not a.local]
            notes += apart_notes(apart)
            through += (f" That doesn't hold for {names_under(away or apart)}, which this test doesn't look up: this computer's settings send "
                        "those lookups elsewhere" + (", outside the tunnel." if any(a.ways for a in away or apart) else "."))
            if away:
                return warned(through, *ev, notes=notes)
        return passed(through, *ev, notes=notes)


def _network(e: dict) -> str:
    """The network an entry of the test's report is in: "AS1221 Telstra", its provider's name, or nothing."""
    return str(e.get("asn") or e.get("isp") or "")


def _reached_around(host, address: str) -> bool | None:
    """Whether the leak test's page was reached outside the VPN's tunnels, by this computer's route for the IP version of
    the address it saw; None when that can't be told."""
    try:
        family = ipaddress.ip_address(address).version
    except ValueError:
        return None
    links, tunnels = net.route_links(host, family), set(net.vpn_links(host))
    if not links or not tunnels:
        return None
    return False if links <= tunnels else None if links & tunnels else True


def _resolver_kind(e: dict, you: dict, data, used=()) -> str:
    """exit (the network the test saw this computer in), vpn (a provider's in use here), vpns (another's: Mullvad answers everybody's
    lookups), hosting, public (a public DNS service) or other."""
    asn = lambda d: (re.match(r"AS\d+", str(d.get("asn") or "")) or [None])[0]  # noqa: E731
    name = _network(e)
    if asn(e) and asn(e) == asn(you):
        return "exit"
    if not name:
        return "other"
    if runs := data.network_owner(name):
        return "vpn" if runs in used else "vpns"
    if data.is_public_dns(name):
        return "public"
    return "hosting" if data.is_datacentre(name) else "other"


@register
class DnssecValidation(OnlineCheck):
    id = "net.dnssec_validation"

    def hosts(self, settings):
        return [f"your DNS resolver, for {settings['dnssec_valid']} and {settings['dnssec_failed']} (whose own servers it asks)"]

    def detect_online(self, scan: OnlineScan) -> Outcome:
        good, bad = scan.online["dnssec_valid"], scan.online["dnssec_failed"]
        if not scan.net.resolve(good).addresses:
            return unknown(f"DNS isn't working ({good} didn't resolve), so this couldn't be tested.")
        r = scan.net.resolve(bad)
        if not r.addresses and _no_answer(r.error):
            return unknown(f"Couldn't tell: the lookup of {bad}, whose signature is broken on purpose, got no answer in "
                           "time, which isn't the same as being refused.")
        ev = [Evidence.val(f"{bad} (deliberately broken signature)", "resolved" if r.addresses else
                           "reported as a name that doesn't exist" if r.error == "not found" else "the lookup failed")]
        if r.addresses:
            return failed("DNS answers aren't validated: a name with a broken DNSSEC signature resolved.", *ev)
        # a resolver that validates refuses it with "server failure", as does one that can't reach the domain's servers, and the C library
        # calls either a temporary failure. So the resolver itself is asked: for its reason, or for the name without looking at signatures
        from .network import is_stub, lookups, nameservers
        asks, named = lookups(scan.host), nameservers(scan.host) or [""]
        server = (asks.servers[0] if asks.servers else "") if asks.resolved is False else "" if asks.resolved is None else (
            named[0] if is_stub(named[0]) else "127.0.0.53")
        if server:
            whole = scan.net.dns_ask(server, bad, check=False)              # (first: one that doesn't validate has the answer then)
            checked = scan.net.dns_ask(server, bad)
            if checked.signature_refused:
                ev.append(Evidence.val("The resolver's own reason", "its signature isn't valid"))
                return passed("DNS answers are validated with DNSSEC (a broken signature was refused).", *ev)
            if checked.code == 2 and whole.code == 0 and whole.addresses:
                ev.append(Evidence.val("Asked not to check signatures", "it resolved"))
                return passed("DNS answers are validated with DNSSEC (a broken signature was refused).", *ev)
            ev.append(Evidence.val("Asked why", {None: "no answer", 0: "it resolved", 2: "a failure, with no reason given",
                                                 3: "the name doesn't exist"}.get(checked.code, "it refused to answer")))
        return unknown(f"Couldn't tell whether DNS answers are validated: the lookup of {bad}, whose signature is broken on purpose, "
                       + ("was answered with \"no such name\", as a filter answers for a name it blocks" if r.error == "not found" else
                          "failed, as it does with a resolver that validates and with one that can't reach that domain's servers")
                       + f", while {good} resolved.", *ev)


@register
class NxdomainRewrite(OnlineCheck):
    id = "net.nxdomain_rewrite"

    def hosts(self, settings):
        return [f"your DNS resolver, for a random name under .com that doesn't exist, and for {settings['dnssec_valid']} if that lookup fails"]

    def detect_online(self, scan: OnlineScan) -> Outcome:
        name = f"daps-{secrets.token_hex(10)}.com"
        r = scan.net.resolve(name)
        if r.error and r.error != "not found":
            scan.net.sleep(1)
            r = scan.net.resolve(name)
        if r.error and r.error != "not found":
            # Some resolvers (routers, VPN and filtering DNS) answer a name that doesn't exist with
            # "server failure" rather than "doesn't exist"; Python calls that a temporary failure.
            # No address came back, so nothing was rewritten, as long as DNS works at all.
            known = scan.online.get("dnssec_valid") or "example.com"
            if not scan.net.resolve(known).addresses:
                return unknown(f"DNS isn't working: neither a test name nor {known} could be looked up ({r.error[:100]}).")
            return passed("Names that don't exist aren't answered with an address.",
                          Evidence.val("A random name that doesn't exist", f"failed: {r.error[:100]}"),
                          notes=[Note("info", "Your resolver reports a failure instead",
                                      "Asked for a name that doesn't exist, your DNS resolver answers that the lookup "
                                      f"failed rather than that the name doesn't exist, while {known} resolves "
                                      "normally. That is unusual but harmless here: nothing was redirected.")])
        ev = [Evidence.val("A random name that doesn't exist", "answered with an address" if r.addresses else "not found")]
        if r.addresses:
            return failed("Lookups of names that don't exist are answered with someone's server: your DNS is being "
                          "rewritten.", *ev, Evidence.val("Answered with", ", ".join(r.addresses[:3])))
        return passed("Names that don't exist are reported as not found.", *ev)


# ------------------------------------------------------------------ VPN and addresses

@register
class VpnIpv6Leak(OnlineCheck):
    id = "net.vpn_ipv6_leak"

    def hosts(self, settings):
        return [host_of(settings["ip_echo_v4"]), host_of(settings["ip_echo_v6"])]

    def detect_online(self, scan: OnlineScan) -> Outcome:
        vpns = set(net.carrying_vpn_links(scan.host))
        v4 = scan.net.http_get(scan.online["ip_echo_v4"])
        v6 = scan.net.http_get(scan.online["ip_echo_v6"])
        seen4, seen = (_address(r.text(), family) if r.ok else None for r, family in ((v4, 4), (v6, 6)))
        links = net.route_links(scan.host, 6)
        v6_routes = links or set()
        # that IPv6 can't leave is known from the error only where it says so, or where nothing here leads out: asking can
        # fail for many other reasons (reset, the certificate, the name), and those say nothing of it
        outside = sorted(r for r in v6_routes if r not in vpns)
        no_v6 = not v6.ok and v6.status is None and (_cant_leave(v6.error, beyond=links is None or bool(outside))
                                                     or links == set() and not _no_answer(v6.error))
        ev = [Evidence.val("Public IPv4 address websites see", seen4 or (
                  "none" if not v4.ok and v4.status is None and _cant_leave(v4.error, beyond=True) else _not_seen(v4))),
              Evidence.val("Public IPv6 address websites see", seen or ("none (no IPv6)" if no_v6 else _not_seen(v6)))]
        ev.append(Evidence.val("IPv6 internet traffic goes via", "couldn't be read" if links is None else
                               ", ".join(sorted(v6_routes)) or "none"))
        kill = Note("info", "Testing the kill switch",
                    "Whether traffic stops when the tunnel drops can't be seen from settings. To test it: start a "
                    "download, then stop the tunnel from outside the VPN app (e.g. turn the network off and on) and "
                    "watch whether traffic carries on without it.")
        if not vpns:
            tunnels, unread = net.vpn_links(scan.host), net.routes_unread(scan.host)
            if tunnels and unread:
                return unknown(f"A VPN's tunnel is up ({', '.join(tunnels)}), but which way {' and '.join(unread)} internet "
                               "traffic goes couldn't be read, so whether anything leaves around it isn't known.",
                               *ev, notes=[kill])
            return passed("A VPN's tunnel is up, but internet traffic doesn't go through it." if tunnels else
                          "No VPN is connected.", *ev, notes=[kill])
        if not v6.ok and (v6.status is not None or _no_answer(v6.error)):
            # the address service answered with an error, or not in time: that says nothing of where IPv6 goes (a
            # timeout read as "IPv6 doesn't reach the internet", and the test passed)
            return unknown("Couldn't tell: the IPv6 address service "
                           + (f"answered with an error (HTTP {v6.status})" if v6.status is not None
                              else "didn't answer in time") + ", so where IPv6 traffic leaves wasn't seen.",
                           *ev, notes=[kill])
        if not v6.ok and not no_v6:
            # refused, reset, a certificate that isn't the service's, a name that didn't resolve: a filter or a firewall
            # somewhere. The route says which way it would go, into the tunnel or not, and not that it goes nowhere
            app = _blocking_app(scan.host) if any(x in v6.error.lower() for x in ("refused", *_BY_A_ROUTER)) else None
            if app is None:
                way = "which way IPv6 internet traffic goes couldn't be read" if links is None else \
                    "IPv6 internet traffic is routed outside the VPN" if outside else \
                    "IPv6 internet traffic is routed into the VPN"
                return unknown(f"Couldn't tell: {way}, and the IPv6 address service couldn't be asked "
                               f"({v6.error[:100] or 'no reason given'}), so whether it leaves, and where, wasn't seen.", *ev,
                               notes=[kill])
            return passed(f"IPv6 connections are refused, and {app} blocks traffic outside its tunnel while it is "
                          "connected.", *ev, notes=[kill])
        if not v6.ok:
            return passed("IPv6 doesn't reach the internet, so it can't bypass the VPN.", *ev, notes=[kill])
        if seen is None:
            # an empty page, an IPv4 address, one of a local network, a sign-in page: whatever answered didn't say where IPv6 leaves. The route
            # says which way it is meant to go, not what websites see (the review of e5c0dfc)
            way = "which way this computer sends IPv6 traffic couldn't be read either" if links is None else \
                "this computer sends IPv6 traffic outside the VPN, so it may well go around it" if outside else \
                "this computer sends IPv6 traffic into the VPN" if v6_routes else \
                "this computer has no way out for IPv6 traffic"
            return unknown("Couldn't tell: the IPv6 address service answered with something other than a public IPv6 address, "
                           f"so where IPv6 traffic leaves wasn't seen ({way}).", *ev, notes=[kill])
        local = {a for iface, addrs in net.global_ipv6(scan.host).items() if iface not in vpns for a in addrs}
        leaked = any(_address(a, 6) == seen for a in local)
        if leaked or (outside and not any(r in vpns for r in v6_routes)):
            return failed("IPv6 traffic goes around the VPN: websites reachable over IPv6 see your real address.",
                          *ev, notes=[kill])
        if not v6_routes:                      # couldn't be read, or none, which the answer contradicts
            return unknown("Couldn't tell: websites see an IPv6 address that isn't one of this computer's, but "
                           + ("which way its IPv6 traffic goes couldn't be read." if links is None else
                              "its settings show no way out for IPv6 traffic."), *ev, notes=[kill])
        return passed("IPv6 traffic goes through the VPN.", *ev, notes=[kill])


def _not_seen(r) -> str:
    """Why an address service didn't say what it sees."""
    return "the answer wasn't a public address" if r.ok else "not known (the address service " + (
        "answered with an error)" if r.status is not None else "didn't answer in time)" if _no_answer(r.error) else "couldn't be asked)")


def _no_answer(error: str) -> bool:
    """Whether a request's error is a timeout (no answer in time), which says nothing of the network, unlike "network
    is unreachable" or "no route to host"."""
    text = (error or "").lower()
    return "timed out" in text or "no answer within" in text or "timeout" in text


# what the kernel makes of a router's "administratively prohibited" and "address unreachable", as of its own firewall's and routes'
_BY_A_ROUTER = ("permission denied", "no route to host")


def _cant_leave(error: str, beyond: bool) -> bool:
    """Whether a request's error says that nothing goes to the internet that way: no route, or its own firewall refused it, or a
    WireGuard tunnel that takes IPv6 has nowhere to send it (ENOKEY, EDESTADDRREQ). Refused or reset by something further
    on says nothing of where other traffic goes, and nor does what a router there can have said as well (_BY_A_ROUTER) while there
    is a way out beside the tunnel, or may be (`beyond`). "Network is unreachable" can come from a router too: one without IPv6 of its own."""
    text = (error or "").lower()
    return any(x in text for x in ("network is unreachable", "cannot assign requested address", "operation not permitted",
                                   "required key not available", "destination address required",
                                   *(() if beyond else _BY_A_ROUTER)))


def _blocking_app(host) -> str | None:
    """The VPN app in use that blocks traffic outside its tunnel itself (vpn.protecting), by name."""
    from ._util import processes
    try:
        match = vpn.protecting(host, vpn.load(), processes(host))
    except vpn.DataError:
        return None
    tunnels = net.carrying_vpn_links(host)
    return match.provider.name if match and any(match.provider.matches_interface(t) for t in tunnels) else None


# the providers' own exit checks (vpn-providers.yaml `exit_check`): (IPv4 URL, IPv6 URL or None)
# VERIFY: field names (am.i.mullvad.net: ip, organization, mullvad_exit_ip, mullvad_exit_ip_hostname;
# api.ivpn.net: ip_address, isp, isIvpnServer)
PROVIDER_CHECKS = {
    "mullvad": ("https://ipv4.am.i.mullvad.net/json", "https://ipv6.am.i.mullvad.net/json"),
    "ivpn": ("https://api.ivpn.net/v4/geo-lookup", None),
}


@dataclass
class Exit:
    """Where one IP version's traffic leaves for the internet, as the outside sees it."""
    family: int
    address: str | None = None          # None: no internet over this version
    owner: str = ""                     # the network that owns the address, as the lookup names it
    provider: "vpn.Provider | None" = None   # the VPN provider whose network that is
    kind: str = "unknown"               # vpn | datacentre | other (an ordinary provider) | unknown
    provider_says: bool | None = None   # the provider's own check: is this one of its exits?
    relay: str | None = None            # the server the provider's check names
    answers: int = 0                    # address services that answered
    silent: str = ""                    # why none did, where that isn't the answer "it can't leave this computer"

    @property
    def via_vpn(self) -> bool:
        return self.kind in ("vpn", "datacentre") or bool(self.provider_says)

    @property
    def name(self) -> str:
        """The owner as people know it: RIPEstat's "AS9009 M247 M247 Europe SRL" (number, the network's
        handle, the company) becomes "M247 Europe SRL (AS9009)"; a provider's own wording is kept."""
        m = re.match(r"^AS(\d+) (\S+)(?: -)? (.+)$", self.owner)
        return f"{m.group(3)} (AS{m.group(1)})" if m else self.owner

    def network(self) -> str:
        return self.provider.name if self.kind == "vpn" and self.provider else self.name or "an unknown network"


# what no website on the internet sees anybody come from: what IANA's registries of special addresses say isn't reachable
# globally (iana-ipv4-special-registry and iana-ipv6-special-registry, read 2026-12-28), and multicast. Written out here:
# Python's is_global follows them too, but not the same edition in every version. Of IPv6, only 2000::/3 is given out for
# the internet (not ::1, fe80::, fd00::, nor ::ffff:198.51.100.7, an IPv4 address written as one), and not all of that: what IANA's list
# of it (ipv6-unicast-address-assignments, read 2026-12-29) has as reserved, all of it that begins with a 3 among it: 3ffe::/16 was the
# test network of the 1990s, and 3fff::/20 is for examples
_NOT_PUBLIC4 = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
    "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3")]
_PUBLIC6 = ipaddress.ip_network("2000::/3")
_NOT_PUBLIC6 = [ipaddress.ip_network(n) for n in ("2001::/23", "2001:db8::/32", "2d00::/8", "2e00::/7", "3000::/4")]
# inside those, and reachable: Teredo (2001::/32, a computer's way to IPv6 through IPv4), and what the registries name
_PUBLIC_ALL_THE_SAME = [ipaddress.ip_network(n) for n in (
    "192.0.0.9/32", "192.0.0.10/32", "2001::/32", "2001:1::1/128", "2001:1::2/128", "2001:1::3/128", "2001:3::/32",
    "2001:4:112::/48", "2001:20::/28", "2001:30::/28")]


def _address(text: str, family: int) -> str | None:
    """The public address of that IP version a service answered with, as the standard writes it; None for anything else,
    which something in the service's place answered."""
    try:
        a = ipaddress.ip_address(text.strip())
    except ValueError:
        return None
    if a.version != family or "%" in str(a) or family == 6 and a not in _PUBLIC6:
        return None
    reserved = any(a in n for n in (_NOT_PUBLIC6 if family == 6 else _NOT_PUBLIC4))
    return None if reserved and not any(a in n for n in _PUBLIC_ALL_THE_SAME) else str(a)


def _echo(scan: OnlineScan, url: str, family: int) -> str | None:
    r = scan.net.http_get(url)
    return _address(r.text(), family) if r.ok else None


def _json(r) -> dict:
    try:
        d = loads(r.text()) if r.ok else {}
    except ValueError:
        return {}
    return d if isinstance(d, dict) else {}


def _owner(scan: OnlineScan, address: str) -> str:
    """Who owns an address, from RIPEstat's prefix overview: "AS1221 ASN-TELSTRA Telstra Limited"."""
    r = scan.net.http_get(f"{scan.online['ip_owner']}?{urllib.parse.urlencode({'resource': address})}")
    found = _json(r).get("data")
    asns = found.get("asns") if isinstance(found, dict) else None
    first = asns[0] if isinstance(asns, list) and asns and isinstance(asns[0], dict) else {}
    return f"AS{first.get('asn')} {first.get('holder') or ''}".strip()[:120] if first.get("asn") else ""


@register
class VpnExit(OnlineCheck):
    id = "net.vpn_exit"

    def hosts(self, settings):
        return [host_of(settings[k]) for k in ("ip_echo_v4", "ip_echo_v6", "ip_echo_v4b", "ip_echo_v6b", "ip_owner")] + [
            "ipv4.am.i.mullvad.net and ipv6.am.i.mullvad.net, only if Mullvad is your VPN", "api.ivpn.net, only if IVPN is your VPN"]

    def exit(self, scan: OnlineScan, data, family: int, check: str | None) -> Exit | str:
        """One IP version's exit, or why it couldn't be told."""
        e = Exit(family)
        first = scan.net.http_get(scan.online[f"ip_echo_v{family}"])
        a = _address(first.text(), family) if first.ok else None
        if check:
            info = _json(scan.net.http_get(check))
            b = _address(str(info.get("ip") or info.get("ip_address") or ""), family)
            e.owner = str(info.get("organization") or info.get("isp") or "")[:120]
            flag = info.get("mullvad_exit_ip", info.get("isIvpnServer"))
            e.provider_says = flag if isinstance(flag, bool) else None
            e.relay = str(info.get("mullvad_exit_ip_hostname") or "")[:40] or None
        else:
            b = _echo(scan, scan.online[f"ip_echo_v{family}b"], family)
        if a and b and a != b:
            return (f"The two services asked for your public IPv{family} address gave different answers ({a} and {b}), "
                    "so neither can be trusted.")
        e.address, e.answers = a or b, (a is not None) + (b is not None)
        if e.address is None:
            if not _cant_leave(first.error, beyond=True):
                e.silent = first.error[:100] or "its answer wasn't a public address"
            return e
        if not e.owner:
            e.owner = _owner(scan, e.address)
        owner = data.network_owner(e.owner) if e.owner else None
        if e.provider_says or owner:
            e.kind, e.provider = "vpn", owner
        elif e.owner and data.is_datacentre(e.owner):
            e.kind = "datacentre"
        elif e.owner:
            e.kind = "other"
        return e

    def detect_online(self, scan: OnlineScan) -> Outcome:
        try:
            data = vpn.load()
        except vpn.DataError as err:
            return unknown(f"The app's list of VPN providers couldn't be read: {err}")
        host = scan.host
        tunnels = net.vpn_links(host)
        carrying = net.carrying_vpn_links(host, tunnels)
        matches = [m for m in vpn.identify(host, data) if m.in_use] if carrying else []
        mine = matches[0] if matches else None
        checks = PROVIDER_CHECKS.get(mine.provider.exit_check or "") if mine else None
        exits: dict[int, Exit] = {}
        for i, family in enumerate((4, 6)):
            if scan.stopped():
                return unknown("Stopped.")
            e = self.exit(scan, data, family, checks[i] if checks else None)
            if isinstance(e, str):
                return unknown(e)
            if mine and e.kind == "vpn" and e.provider is None:
                e.provider = mine.provider
            exits[family] = e
        v4, v6 = exits[4], exits[6]
        present = [e for e in (v4, v6) if e.address]
        if not present:
            return unknown("No address service answered, over IPv4 or IPv6: is this computer online?")
        ev = []
        for e in (v4, v6):
            ev.append(Evidence.val(f"Public IPv{e.family} address websites see", e.address or
                                   ("no address service answered" if e.silent else "none")))
            if e.address:
                ev.append(Evidence.val(f"IPv{e.family} exit network", e.network() if e.kind == "vpn" and e.provider
                                       else e.name or "couldn't be looked up"))
        if mine:
            ev.append(Evidence.val("VPN in use", mine.provider.name))
            if mine.relay:
                ev.append(Evidence.val(f"Server {mine.provider.name}'s app reports", mine.relay))
        relays = {e.relay for e in present if e.relay}
        if relays:
            ev.append(Evidence.val("Server the exit belongs to", ", ".join(sorted(relays))))
        notes = [Note("info", "Asked twice", "Each address came from two services that had to agree, so one "
                      "misbehaving service can't fool the result.")] if all(e.answers == 2 for e in present) else [
            Note("limitation", "Only one service answered", "One of the address services didn't answer, so the "
                 "address rests on a single service's word.")]
        if all(e.kind == "unknown" for e in present):
            return unknown("Who owns your public address couldn't be looked up, so where it exits can't be told.",
                           *ev, notes=notes)
        # what the result can't speak for: an address whose owner couldn't be looked up, or an IP version that has a way
        # out beside the tunnel (or may have) and whose address services gave no answer
        unsure = [f"who owns the IPv{e.family} address websites see couldn't be looked up" for e in present
                  if e.kind == "unknown"]
        for e in (v4, v6):
            links = net.route_links(host, e.family) if e.silent else set()
            if (links is None or links - set(tunnels)) and _blocking_app(host) is None:
                way = "which way it goes couldn't be read" if links is None else \
                    f"it is routed {'outside the VPN' if carrying else 'to the internet'}"
                unsure.append(f"no IPv{e.family} address service answered, though {way}" if links else
                              f"no IPv{e.family} address service answered, and {way}")
        lost = net.routes_unread(host) if tunnels and not carrying else []
        if lost:
            return unknown(f"A VPN's tunnel is up ({', '.join(tunnels)}), but which way {' and '.join(lost)} internet traffic "
                           f"goes couldn't be read: websites see {present[0].name or present[0].address}, and whether that is "
                           "the VPN isn't known.", *ev, notes=notes)
        known = [e for e in present if e.kind != "unknown"]
        bypass = [(a, b) for a, b in ((v4, v6), (v6, v4)) if a.address and b.address and a.via_vpn and b.kind == "other"]
        if carrying:
            name = mine.provider.name if mine else "the VPN"
            refused = [e for e in present if e.provider_says is False]
            if refused:
                return failed(f"{name}'s own check says your IPv{refused[0].family} traffic doesn't leave through "
                              f"{name}: websites see {refused[0].name or refused[0].address}.", *ev, notes=notes)
            if bypass:
                a, b = bypass[0]
                return failed(f"IPv{a.family} goes through the VPN, but IPv{b.family} leaves through {b.name}: "
                              f"websites reachable over IPv{b.family} see your real address.", *ev, notes=notes)
            if mine and mine.relay and relays and mine.relay not in relays:
                return warned(f"{name}'s app reports server {mine.relay}, but traffic leaves through "
                              f"{', '.join(sorted(relays))}: a stale connection, or traffic going another way. "
                              "Reconnect the VPN and test again.", *ev, notes=notes)
            if all(e.kind == "other" for e in known):
                return warned(f"A VPN is connected, but traffic leaves through {known[0].name}, which isn't a known "
                              "VPN or hosting network.", *ev, notes=notes + [Note(
                                  "info", "Is that your internet provider?",
                                  "If it is, the VPN isn't carrying your traffic: reconnect it and check its settings. "
                                  "A VPN you run yourself, at home or at work, leaves through that network's provider, "
                                  "which is expected.")])
            e = known[0]
            if unsure:
                return unknown(f"IPv{e.family} leaves through {e.network()}, but " + "; ".join(unsure)
                               + ": it could go around the VPN.", *ev, notes=notes)
            if e.kind == "datacentre":
                # this computer's own tunnel carries the traffic (its routes say so), and it leaves in a hosting network
                return passed(f"Traffic leaves through {name}'s tunnel: websites see an address in {e.name}, a hosting "
                              "network VPN providers often rent servers in.", *ev, notes=notes)
            if e.kind == "vpn" and e.provider:
                return passed(f"Traffic leaves through {e.provider.name}" + (", as its own check confirms."
                              if e.provider_says else "'s own network."), *ev, notes=notes)
            return passed(f"Traffic leaves through {name}: websites see {e.network()}.", *ev, notes=notes)
        where = ("the router, or the computer this virtual machine runs on"
                 if scan.context["virtualization"] == "vm" else "likely the router")
        upstream = [e for e in present if e.kind == "vpn" or e.provider_says]
        hosted = [e for e in present if e.kind == "datacentre"]
        if upstream or hosted:
            notes.append(Note("info", "This describes only this computer",
                              "A router can send some devices through its VPN and not others, or switch it off when "
                              "the VPN drops: check from each device that matters."))
        if upstream:
            # a VPN provider's own network: a VPN upstream, as no tunnel of this computer's carries the traffic
            if bypass:
                a, b = bypass[0]
                return failed(f"IPv{a.family} goes through a VPN upstream of this computer ({where}), but "
                              f"IPv{b.family} leaves through {b.name}: websites reachable over IPv{b.family} see your "
                              "real address.", *ev, notes=notes)
            if unsure:
                return unknown(f"IPv{upstream[0].family} goes through a VPN upstream of this computer ({where}), but "
                               + "; ".join(unsure) + ": it could go around the VPN.", *ev, notes=notes)
            return passed(f"Traffic goes through a VPN upstream of this computer ({where}): websites see "
                          f"{upstream[0].network()}.", *ev, notes=notes)
        if hosted:
            # a hosting company's network, with no tunnel here: a VPN or proxy upstream, or a hosting company's own
            # internet service (OVH, Hetzner and others sell home internet and cloud desktops too)
            notes.append(Note("limitation", "A hint, not proof",
                              f"{hosted[0].name} rents servers to VPN providers, but also to proxies and companies, and "
                              "some hosting companies sell home internet and cloud desktops: an address there is typical "
                              "of a VPN, not proof of one."))
            if bypass:
                a, b = bypass[0]
                return warned(f"IPv{a.family} leaves through {a.name}, a hosting network, and IPv{b.family} through "
                              f"{b.name}: if a VPN upstream of this computer ({where}) carries your IPv{a.family}, "
                              f"IPv{b.family} goes around it and websites reachable over it see your real address.",
                              *ev, notes=notes)
            return unknown(f"Websites see an address in {hosted[0].name}, a hosting network, and no tunnel of this "
                           f"computer's carries the traffic: a VPN upstream ({where}) is likely, but the app can't tell "
                           "it from a hosting company's own internet service.", *ev, notes=notes)
        return passed(f"No VPN: websites see your internet provider, {known[0].name or known[0].address}.", *ev,
                      notes=notes)


def local_ipv4(scan: Scan) -> set[str]:
    r = scan.host.run("ip", "-4", "-o", "addr", "show")
    return set(re.findall(r"\binet (\d+\.\d+\.\d+\.\d+)/", r.stdout)) if r.ok else set()


# ------------------------------------------------------------------ UPnP

IGD = "urn:schemas-upnp-org:device:InternetGatewayDevice:1"
WAN_SERVICES = ("WANIPConnection", "WANPPPConnection")
SOAP = ('<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
        's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:GetGenericPortMappingEntry '
        'xmlns:u="{svc}"><NewPortMappingIndex>{i}</NewPortMappingIndex></u:GetGenericPortMappingEntry></s:Body>'
        '</s:Envelope>')
MAX_MAPPINGS = 128


def _same_lan_host(url: str, host: str) -> bool:
    try:
        u = urllib.parse.urlsplit(url)
    except ValueError:                          # "http://[": a device can write anything there
        return False
    return u.scheme == "http" and u.hostname == host and is_lan(host)


def upnp_controls(description: str, location: str) -> list[tuple[str, str]] | None:
    """(service type, control URL) of the WAN connection services in an IGD description, "" where it gives none, or doesn't say what
    the service is; None for one that can't be read (cut short, not XML)."""
    try:
        root = ET.fromstring(description)
    except ET.ParseError:
        return None
    base = next((e.text for e in root.iter() if e.tag.endswith("URLBase") and e.text), location)
    out = []
    for svc in (e for e in root.iter() if e.tag.endswith("}service") or e.tag == "service"):
        kind = next((c.text or "" for c in svc if c.tag.endswith("serviceType")), "")
        ctrl = next((c.text or "" for c in svc if c.tag.endswith("controlURL")), "")
        if not kind.strip() or any(w in kind for w in WAN_SERVICES):
            try:
                ctrl = urllib.parse.urljoin(base, ctrl.strip()) if kind.strip() and ctrl.strip() else ""
            except ValueError:                  # "http://[": it stays what it is, which is no address of the router's
                pass
            out.append((kind.strip(), ctrl))
    return out


def _soap_field(body: str, name: str) -> str:
    m = re.search(rf"<(?:\w+:)?{name}>([^<]*)</", body)
    return m.group(1).strip() if m else ""


# the router's own word that an index is past the end of its list: 713 (SpecifiedArrayIndexInvalid) in the standard, 714
# (NoSuchEntryInArray) in some. Any other fault (501, action failed; 402, 606), or none, isn't the end of anything
_LIST_END = re.compile(r"SpecifiedArrayIndexInvalid|NoSuchEntryInArray", re.I)
# what an entry holds at least: one without them was cut short, or is no entry
ENTRY_FIELDS = ("NewExternalPort", "NewProtocol", "NewInternalPort", "NewInternalClient")
UNREAD_ENTRIES = 3                              # entries that can't be read before a router is asked for no more


def _is_ipv4(text: str) -> bool:
    try:
        return ipaddress.ip_address(text).version == 4
    except ValueError:
        return False


@register
class UpnpForwards(OnlineCheck):
    id = "net.upnp_forwards"

    def hosts(self, settings):
        return ["your router (local network only)"]

    def detect_online(self, scan: OnlineScan) -> Outcome:
        replies = scan.net.ssdp_search(IGD)
        locations: list[str] = []
        answered: dict[str, bool] = {}          # each router that did, and whether one of its answers can be used
        for rep in replies:
            loc, sender = rep.get("location", ""), rep.get("_from", "")
            good = _same_lan_host(loc, sender)
            if good and loc not in locations:
                locations.append(loc)
            if good or "InternetGatewayDevice" in rep.get("st", "InternetGatewayDevice"):
                answered[sender] = answered.get(sender, False) or good
        # a router that says its description is somewhere else (at another address, over https) is not asked for it there,
        # and what it forwards stays unknown
        unread = ["it gave no address of its own for its description"] if not all(answered.values()) else []
        if not answered:
            return passed("No router answers UPnP requests on this network.",
                          Evidence.val("UPnP Internet Gateway Device", "none found"))
        mine = local_ipv4(scan)
        forwards, all_count = [], 0             # and in `unread`: why the router's list, or a part of it, wasn't read
        for loc in locations:
            host = urllib.parse.urlsplit(loc).hostname or ""       # there is one: its LOCATION was matched to it
            d = scan.net.http_get(loc, timeout=5)
            controls = upnp_controls(d.text(), loc) if d.ok else None
            if controls is None:
                unread.append("its description " + (f"wasn't given (HTTP {d.status})" if d.status not in (None, 200) else
                                                    "couldn't be read"))
            elif not controls or not all(_same_lan_host(ctrl, host) for _, ctrl in controls):   # (it can have two)
                unread.append("it names no list of them, or one without an address or at one that isn't its own")
            for kind, ctrl in controls or []:
                if not _same_lan_host(ctrl, host):
                    continue
                strange = 0
                for i in range(MAX_MAPPINGS + 1):
                    if scan.stopped():
                        return unknown("Stopped.")
                    r = scan.net.http_post(ctrl, SOAP.format(svc=kind, i=i).encode(), {
                        "Content-Type": 'text/xml; charset="utf-8"',
                        "SOAPAction": f'"{kind}#GetGenericPortMappingEntry"'}, timeout=5)
                    body = r.text()
                    fault = _soap_field(body, "errorCode")
                    if fault in ("713", "714") or not fault and not r.ok and _LIST_END.search(body):
                        break
                    if not r.ok or fault:
                        unread.append(f"entry {i + 1} of its list " + (
                            "got no answer" if r.status is None else
                            f"was refused ({'fault ' + fault if fault else f'HTTP {r.status}'})"))
                        break
                    if i == MAX_MAPPINGS:
                        unread.append(f"its list has more than the {MAX_MAPPINGS} entries the app reads")
                        break
                    if not all(re.search(rf"<(?:\w+:)?{n}>[^<]*</", body) for n in ENTRY_FIELDS):
                        unread.append("some entries of its list couldn't be read")
                        strange += 1
                        if strange == UNREAD_ENTRIES:
                            break
                        continue
                    all_count += 1
                    if not _is_ipv4(_soap_field(body, "NewInternalClient")):
                        unread.append("an entry of its list doesn't give the address it forwards to")
                    if _soap_field(body, "NewInternalClient") in mine and _soap_field(body, "NewEnabled") != "0":
                        forwards.append((_soap_field(body, "NewExternalPort"), _soap_field(body, "NewInternalPort"),
                                         _soap_field(body, "NewProtocol"), _soap_field(body, "NewPortMappingDescription")))
        ev = [Evidence.val("UPnP router", ", ".join(dict.fromkeys(answered))),
              Evidence.count("Port forwards on the router", all_count)]
        ev += [Evidence.val(f"Internet port {ext}/{proto}", f"→ this machine's port {port}" + (f" ({desc[:60]})" if desc else ""))
               for ext, port, proto, desc in forwards[:15]]
        risk = Note("risk", "The router lets any program open ports",
                    "With UPnP on, any program on any device in your network can open a port to itself from the "
                    "internet without asking. Turn UPnP off in the router if nothing needs it.")
        self.notes_for_others = {}
        if forwards:
            listed = ", ".join(f"{p}/{proto.lower()}" for _, p, proto, _ in forwards[:8])
            self.notes_for_others["net.exposed_services"] = [Note(
                "risk", "The router forwards ports to this machine (UPnP)",
                f"Ports {listed} on this machine are reachable from the internet through the router, not just from "
                "the local network.", ("net.upnp_forwards",))]
            return failed(f"The router forwards {len(forwards)} internet port{'s' if len(forwards) > 1 else ''} to this "
                          "machine.", *ev, notes=[risk])
        if all_count and not mine:
            unread.append("this computer's own addresses couldn't be listed to compare with")
        if unread:
            return unknown("The router answers UPnP, but whether it forwards ports to this machine couldn't be told: "
                           + "; ".join(dict.fromkeys(unread)) + ".", *ev, notes=[risk])
        return passed("The router answers UPnP, but forwards nothing to this machine.", *ev, notes=[risk])


# ------------------------------------------------------------------ TLS interception

# VERIFY: keep both lists current
PUBLIC_CA = re.compile(r"Let's Encrypt|Internet Security Research Group|DigiCert|Google Trust Services|Sectigo|COMODO|"
                       r"GlobalSign|Amazon|Microsoft|Entrust|GoDaddy|Starfield|Buypass|ZeroSSL|HARICA|Certainly|"
                       r"SSL Corporation|SSL\.com|Actalis|IdenTrust|QuoVadis|Certum|Asseco|Telia|SwissSign|T-Systems|"
                       r"Deutsche Telekom|Thawte|GeoTrust|RapidSSL|Cloudflare|Apple|TrustAsia|Fastly|Baltimore",
                       re.I)
# as words of their own (an underscore ends one too: "DO_NOT_TRUST_FiddlerRoot"): "Reset IT CA" isn't ESET's
INTERCEPTOR = re.compile(r"(?<![^\W_])(?:"
                         r"Kaspersky|Avast|AVG|ESET|Bitdefender|Norton|Symantec Web|Zscaler|Fortinet|FortiGate|"
                         r"Palo Alto|Netskope|Sophos|Cisco Umbrella|OpenDNS|Blue ?Coat|mitmproxy|Charles Proxy|"
                         r"Fiddler|Do_Not_Trust|PortSwigger|Burp|Untangle|SonicWall|WatchGuard|Barracuda|Forcepoint|"
                         r"Websense|Check ?Point|McAfee Web|Smoothwall|Lightspeed|Securly|GoGuardian|iboss|"
                         r"Menlo Security|Cato Networks|Proxyman|Surfshark|NordVPN Threat)(?![^\W_])", re.I)
# the evidence that names a certificate added to this computer that a site's own was verified by: its files, and its
# fingerprint, which is what the guide looks for again (a file can hold another by then)
ADDED_ROOT = "Verified by a certificate added here"
ADDED_ROOT_PRINT = "That certificate's fingerprint (SHA-256)"


@register
class TlsInterception(OnlineCheck):
    id = "net.tls_interception"

    def hosts(self, settings):
        return list(settings["tls_sites"])

    def detect_online(self, scan: OnlineScan) -> Outcome:
        ev, untrusted, unknown_issuer, reached = [], [], [], 0
        intercepted: dict[str, list[str]] = {}              # the issuers with an interceptor's name, and their sites
        vouched = []                                        # fingerprints of what the certificates were verified by
        for site in scan.online["tls_sites"]:
            if scan.stopped():
                return unknown("Stopped.")
            peer = scan.net.tls_peer(site)
            issuer = " / ".join(v for v in (peer.issuer.get("organizationName"), peer.issuer.get("commonName")) if v)
            if peer.verified:
                reached += 1
                ev.append(Evidence.val(site, f"issued by {issuer or 'unknown'}"[:150]))
                known = bool(INTERCEPTOR.search(issuer))
                if known:
                    intercepted.setdefault(issuer, []).append(site)
                elif not PUBLIC_CA.search(issuer):
                    unknown_issuer.append(f"{site}: {issuer or 'no issuer name'}")
                # what makes it trusted here, by the certificate itself. A site the user added to the list may be their
                # organisation's own, and so may the certificate, whatever its name: only for the public ones
                if peer.root and site in DEFAULTS["tls_sites"] and (known or not PUBLIC_CA.search(issuer)):
                    vouched.append(fingerprint(peer.root))
            elif peer.error.startswith("no connection"):
                ev.append(Evidence.val(site, "couldn't connect"))
            else:
                reached += 1
                untrusted.append(site)
                ev.append(Evidence.val(site, f"certificate not trusted: {peer.error[:100]}"))
        for root in dict.fromkeys(vouched):
            if files := [f for some in roots_holding(scan, [root]) for f in some]:
                ev += [*(Evidence.path(ADDED_ROOT, shown_path(f)) for f in files), Evidence.val(ADDED_ROOT_PRINT, root)]
        notes = []
        roots = local_roots(scan)
        if roots:
            notes.append(Note("risk", f"{len(roots)} root certificate{'s were' if len(roots) > 1 else ' was'} added locally",
                              "Whoever holds the key of an added root certificate can impersonate any website to "
                              "this machine: " + ", ".join(map(shown_path, roots[:6])) + ". Remove those you don't recognise."))
        if not reached:
            return unknown("None of the test sites could be reached.", *ev, notes=notes)
        if intercepted:
            issuer, sites = next(iter(intercepted.items()))
            return failed(f"HTTPS may be decrypted on the way: the certificate{'s' if len(sites) > 1 else ''} of "
                          f"{', '.join(sites)} {'are' if len(sites) > 1 else 'is'} issued by {issuer}, a name known for "
                          "products that do that.", *ev, notes=notes)
        if untrusted:
            return warned(f"Certificates of {', '.join(untrusted)} aren't trusted: something in between may be "
                          "intercepting (or a Wi-Fi sign-in page is in the way).", *ev, notes=notes)
        if unknown_issuer:
            return warned("Some certificates come from issuers the app doesn't recognise as public; check they aren't "
                          "an interception product.", *ev, Evidence.val("Unrecognised", "; ".join(unknown_issuer)[:250]),
                          notes=notes)
        return passed("HTTPS connections reach the real sites.", *ev, notes=notes)


# ------------------------------------------------------------------ updates with fresh lists

@register
class UpdatesRefreshed(OnlineCheck):
    id = "kern.updates_refreshed"

    def hosts(self, settings):
        return ["your distribution's package mirrors", "Flathub / the Snap Store, if used"]

    def _apt(self, scan: Scan) -> tuple[list[str] | None, int, str]:
        """apt's lists downloaded afresh into a folder of the test's own, never the system's (no root), and not kept:
        in the runtime folder, in memory, removed at once (they took 269 MB in ~/.cache on Ubuntu 26.04, for good)."""
        import shutil
        import tempfile
        own = scan.paths.cache_home / "daprivacyscanner"
        shutil.rmtree(own / "apt", ignore_errors=True)    # where 0.1.0b2 and earlier kept them, for good (269 MB)
        runtime = scan.host.environ.get("XDG_RUNTIME_DIR") or ""
        # the lists take about 170 MB while they download (Ubuntu 26.04), and the runtime folder is a tenth of memory:
        # with too little room there they go in the app's cache folder, on the disk, and are removed all the same
        try:
            room = os.statvfs(runtime).f_bavail * os.statvfs(runtime).f_frsize if runtime else 0
        except OSError:
            room = 0
        if room >= 400 * 2**20:
            base = runtime
        else:
            from ..paths import make_own_folder
            base = str(make_own_folder(own))                 # 0700, as the app's own folders are
        d = Path(tempfile.mkdtemp(prefix="daprivacyscanner-apt.", dir=base))
        try:
            for sub in ("lists/partial", "cache/archives/partial"):
                (d / sub).mkdir(parents=True, exist_ok=True)
            opts = ["-o", f"Dir::State::Lists={d / 'lists'}", "-o", f"Dir::Cache={d / 'cache'}", "-o", "Debug::NoLocking=1"]
            # a mirror that can't be reached is only a warning to apt, which exits 0 (measured: apt 2.8.4), and with no
            # list downloaded there is nothing to upgrade: asked to call any failure one (older versions ignore that,
            # and say so in words)
            r = scan.host.run("apt-get", "update", "-q", *opts, "-o", "APT::Update::Error-Mode=any", timeout=600)
            said = (r.stderr or r.stdout).strip()
            why = f"apt-get update failed: {said[-150:]}" if not r.ok else \
                "some lists couldn't be downloaded" if re.search(r"Failed to fetch|index files failed to download", said) \
                else ""
            if r.returncode in (TIMED_OUT, CANT_RUN):
                return None, 0, why
            r = scan.host.run("apt", "list", "--upgradable", *opts, timeout=120)
        finally:
            shutil.rmtree(d, ignore_errors=True)
        if not r.ok:
            return None, 0, why or f"apt list failed: {(r.stderr or r.stdout).strip()[-150:]}"
        lines = [ln for ln in r.stdout.splitlines() if "/" in ln and "[upgradable" in ln]
        names = package_names("apt", r.stdout)
        # what the lists that did come show is worth saying; nothing in them isn't "up to date"
        return (names or None) if why else names, sum(1 for ln in lines if "-security" in ln), why

    def detect_online(self, scan: OnlineScan) -> Outcome:
        host = scan.host
        ev, names, security, why = [], None, None, ""
        if installed(host, "apt-get"):
            names, security, why = self._apt(scan)
            pm = "apt"
        elif installed(host, "dnf"):
            pm = "dnf"
            # dnf5 downloads the lists into a folder of its own in memory, never ~/.cache/libdnf5 (100 MB and more)
            with dnf5_away_from_home(host, cache_only=False) if is_dnf5(host) else nullcontext(()) as opts:
                program = "dnf5" if opts else "dnf"
                if opts is None:
                    why = DNF5_NO_RUNTIME
                else:
                    r = host.run(program, *opts, "-q", "check-update", "--refresh", timeout=600)
                    if r.returncode in (0, 100):
                        names, security = package_names("dnf", r.stdout), dnf_security(scan, *opts, program=program)
                    else:
                        why = f"dnf check-update failed: {(r.stderr or r.stdout).strip()[-150:]}"
        elif installed(host, "pacman"):
            pm = "pacman"
            if installed(host, "checkupdates"):
                r = host.run("checkupdates", timeout=600)
                if r.returncode in (0, 2):
                    names = package_names("pacman", r.stdout)
                    if installed(host, "arch-audit"):
                        a = host.run("arch-audit", "-u", timeout=300)
                        security = len(a.stdout.splitlines()) if a.ok else None
                else:
                    why = f"checkupdates failed: {(r.stderr or r.stdout).strip()[-150:]}"
            else:
                why = "checkupdates (pacman-contrib) isn't installed; it refreshes lists without root"
        elif installed(host, "zypper"):
            pm, why = "zypper", "zypper can only refresh its lists as root"
        else:
            return unknown("No supported package manager (apt, dnf, pacman, zypper) was found.")
        extra, not_asked = 0, []
        if names is not None and why:
            ev.append(Evidence.val("Not every package list was refreshed", why))
        if installed(host, "flatpak"):
            r = host.run_flatpak("remote-ls", "--updates", "--columns=application", timeout=300)
            if r.ok:
                n = len([ln for ln in r.stdout.splitlines() if ln.strip()])
                extra += n
                ev.append(Evidence.count("Pending Flatpak updates", n))
            else:
                not_asked.append("Flatpak")
        if installed(host, "snap"):
            r = host.run("snap", "refresh", "--list", timeout=300)
            if r.ok:
                n = max(0, len(r.stdout.splitlines()) - 1)
                extra += n
                ev.append(Evidence.count("Pending snap updates", n))
            else:
                not_asked.append("snap")
        if not_asked:
            ev.append(Evidence.val("Couldn't be asked for updates", ", ".join(not_asked)))
        if names is None:
            return unknown(f"Couldn't refresh the {pm} package lists: {why}.", *ev)
        restart, kev = kernel_restart(scan)
        o = updates_outcome(pm, names, security, ev + kev, restart, fresh=True, extra=extra)
        if o.status is Status.PASS and not_asked:
            return unknown(f"No {pm} package has an update, but {' and '.join(not_asked)} couldn't be asked for "
                           f"{'theirs' if len(not_asked) > 1 else 'its'}.", *o.evidence)
        if o.status is not Status.PASS:
            o.notes.append(Note("info", "Install them", "See kern.updates for how.", ("kern.updates",)))
        return no_pass_when_unsupported(scan, o)


# ------------------------------------------------------------------ reachable over IPv6

def _v6_listeners(scan: Scan, v6: dict[str, list[str]]) -> dict:
    """The services that listen on IPv6 for other machines, and at which of this computer's public addresses (`v6`, by network interface)
    each is reached: one of them, where it listens on every address."""
    first = [a for found in v6.values() for a in found][:1]
    at: dict[tuple[str, int], list[str]] = {}
    found = []
    for s in scan.context.listeners or []:
        if 6 not in s.families or s.loopback:
            continue
        try:
            mine = [str(ipaddress.ip_address(s.ip))]
        except ValueError:                      # "*"
            mine = ["::"]
        if mine == ["::"]:
            mine = v6.get(s.interface, []) if s.interface else first
        elif not any(mine[0] in x for x in v6.values()):
            continue
        if mine or s.wildcard:
            found.append(s)
            at.setdefault((s.proto, s.port), []).extend(mine)
    addresses = {**(net.address_interfaces(scan.host) or {}), **{a: iface for iface, x in v6.items() for a in x}}
    # (an address as ss writes it, or in full)
    addresses |= {s.ip.lower(): iface for s in found for iface, x in v6.items() if s.ip not in ("*", "::") and str(ipaddress.ip_address(s.ip)) in x}
    return {s: list(dict.fromkeys(at[s.proto, s.port])) for s in net.exposed(found, net.ephemeral_range(scan.host), addresses)}


@register
class Ipv6Reachable(OnlineCheck):
    id = "net.ipv6_reachable"

    def hosts(self, settings):
        return [host_of(settings["port_probe"])] if settings.get("port_probe") else []

    def detect_online(self, scan: OnlineScan) -> Outcome:
        from .network import firewall_rules
        if not scan.context["ipv6_global"]:
            return absent("This machine has no public IPv6 address.")
        if scan.context.listeners is None:
            return unknown("Couldn't list which services listen on the network, so which of them IPv6 reaches isn't known.")
        # this computer's own addresses, as the ipv6_global context counts them: not a VPN tunnel's (the provider's,
        # shared, reached only through it), the interface IPv6 traffic leaves by first
        tunnels, routed = set(net.vpn_links(scan.host)), net.internet_route(scan.host, 6)
        v6 = {iface: [str(ipaddress.ip_address(a)) for a in found] for iface, found in sorted(
            net.global_ipv6(scan.host).items(), key=lambda x: (x[0] not in routed, x[0])) if iface not in tunnels}
        candidates = _v6_listeners(scan, v6)
        if not candidates:
            return passed("No service listens on a public IPv6 address of this computer's.")
        tool, rules, why = firewall_rules(scan)
        ev = [Evidence.val("Host firewall", tool or "none")]
        if rules is not None:
            candidates = {s: at for s, at in candidates.items() if rules.allows(s.port, s.proto) is not False}
            if not candidates:
                return passed(f"{tool} blocks every service listening on IPv6.", *ev)
        probe = scan.online.get("port_probe")
        if probe and all(candidates.values()):
            # a service the probe gave no answer for (down, an HTTP error, an answer without "open": true or false)
            # wasn't tested, nor was one on UDP, which it doesn't probe: neither is "not reachable"
            open_: list[str] = []
            closed: list[str] = []
            unanswered: list[str] = []
            untested = [s.label() for s in candidates if s.proto != "tcp"]
            for s in candidates:
                if s.proto != "tcp":
                    continue
                said = []
                for address in candidates[s]:   # each it is reached at: it can be open at one alone
                    r = scan.net.http_get(f"{probe}?{urllib.parse.urlencode({'host': address, 'port': s.port})}")
                    try:
                        said.append(loads(r.text()).get("open") if r.ok else None)
                    except (ValueError, AttributeError):
                        said.append(None)
                    if said[-1] is True:
                        break
                (open_ if True in said else closed if all(x is False for x in said) else unanswered).append(s.label())
            ev += [Evidence.val("Reachable from outside", ", ".join(open_) or "none"),
                   Evidence.val("Not reachable from outside", ", ".join(closed) or "none")]
            if unanswered:
                ev.append(Evidence.val("The probe didn't answer for", ", ".join(unanswered)))
            if untested:
                ev.append(Evidence.val("Not probed (UDP)", ", ".join(untested)))
            if open_:
                return failed(f"Reachable from the internet over IPv6: {', '.join(open_)}.", *ev)
            if unanswered or untested:
                return warned("These services are likely reachable from the internet over IPv6, unless your router "
                              "blocks incoming IPv6, and your port probe didn't test them: "
                              f"{', '.join(unanswered + untested)}.", *ev)
            return passed("Your port probe couldn't reach any service over IPv6.", *ev)
        ev.append(Evidence.val("Listening on IPv6 and not blocked here", ", ".join(s.label() for s in candidates)))
        return warned("These services are likely reachable from the internet over IPv6, unless your router blocks "
                      "incoming IPv6.", *ev,
                      notes=[Note("info", "Confirm it from outside",
                                  "From a device on another network (a phone hotspot, a server), run "
                                  f"`daprivacyscanner --probe {next((a for at in candidates.values() for a in at), 'ADDRESS')}`, or set a port probe "
                                  "server of your own in online.json." + (f" ({why})" if why else ""))])


def online_checks() -> dict[str, type[OnlineCheck]]:
    from . import REGISTRY
    return {k: v for k, v in REGISTRY.items() if isinstance(v, type) and issubclass(v, OnlineCheck)}

