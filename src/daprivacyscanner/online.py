"""Online tests' access to the network (docs/TECHNICAL.md, design rule 10: a normal scan never uses it).

Online checks reach other machines only through a Net, as other checks reach the system only
through Host: tests replace it with FakeNet, so the test suite never touches the network.
Endpoints are the defaults below unless the user sets others in
$XDG_CONFIG_HOME/daprivacyscanner/online.json; every host contacted is listed to the user before
anything runs. Requests carry no identifier of this machine or of the app."""

from __future__ import annotations

import contextlib
import hashlib
import http.client
import ipaddress
import json
import re
import secrets
import socket
import ssl
import struct
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .host import Stopped
from .remote import NoAnswer, in_time
from .untrusted import loads

DEFAULT_TIMEOUT = 10.0
USER_AGENT = "Mozilla/5.0"        # generic: nothing that singles out this app or machine
MAX_BODY = 2 * 1024 * 1024
MAX_ERROR_BODY = 64 * 1024        # of an error's answer, read only that far: only its first words are ever read
# a download that names no limit of its own: every caller names one (the update 256 MB, the browser 600 MB), and
# none is ever unbounded
MAX_DOWNLOAD = 1024 * 1024 * 1024

DEFAULTS: dict = {
    "ip_echo_v4": "https://api.ipify.org",
    "ip_echo_v6": "https://api6.ipify.org",
    # a second opinion, so one misbehaving echo service can't fool the exit test
    "ip_echo_v4b": "https://ipv4.icanhazip.com",
    "ip_echo_v6b": "https://ipv6.icanhazip.com",
    # who owns an address: RIPEstat's prefix-overview (?resource=<address>), run by the RIPE NCC registry
    "ip_owner": "https://stat.ripe.net/data/prefix-overview/data.json",
    # the bash.ws DNS leak API: /id (letters and digits), then <n>.<id>.bash.ws lookups, then
    # /dnsleak/test/<id>?json (checked by hand 2026-10-03)
    "dns_leak": "https://bash.ws",
    "dnssec_failed": "dnssec-failed.org",
    "dnssec_valid": "example.com",
    "dot_probe": "example.com",
    "tls_sites": ["www.wikipedia.org", "www.mozilla.org", "letsencrypt.org", "www.debian.org"],
    # a server of your own: GET <url>?host=<address>&port=<n> answers {"open": true|false}
    "port_probe": "",
    "observe_seconds": 60,
}
# Whether each test is ticked by default, and why, as shown to the user. The rule: ticked when it
# only talks to your own DNS resolver or router, to well-known sites, or to nobody; not ticked when
# it uses a third-party test service, or downloads a lot.
DEFAULTS_WHY: dict[str, tuple[bool, str]] = {
    "tel.observed_traffic": (True, "It only watches. Without administrator access, or where you decline it, it also looks "
                                   "up the names it knows through your own DNS resolver, to tell their addresses."),
    "net.dns_encryption_in_use": (True, "One ordinary lookup through your own DNS server."),
    "net.dnssec_validation": (True, "Two ordinary lookups through your own DNS resolver, and two more that ask it why "
                                    "where one of them is refused."),
    "net.nxdomain_rewrite": (True, "One ordinary lookup through your own DNS resolver (and up to two more if it fails)."),
    "net.upnp_forwards": (True, "Talks only to your router, on the local network."),
    "net.tls_interception": (True, "Connects to four well-known sites, as opening them in a browser would."),
    "net.ipv6_reachable": (True, "Contacts nobody, unless you've set up a port probe server of your own."),
    "net.dns_leak": (False, "Uses a third-party test service (bash.ws), which sees your IP address and your DNS "
                            "resolvers. Only meaningful with a VPN connected."),
    "net.vpn_ipv6_leak": (False, "Asks third-party services (ipify) for your public addresses. Only meaningful with "
                                 "a VPN connected."),
    "net.vpn_exit": (False, "Asks third-party services (ipify, icanhazip, RIPEstat) for your public addresses and "
                            "who owns them. Worth running with a VPN on this computer or on your router."),
    "kern.updates_refreshed": (False, "Downloads your distribution's package lists (tens of MB for apt), which takes "
                                      "a while."),
}
DEFAULT_ON = frozenset(k for k, (on, _) in DEFAULTS_WHY.items() if on)


def contact_group(test_id: str, settings: dict) -> str:
    """How far a test reaches, for grouping in the dialog: "nobody", "own" (your DNS resolver,
    router or server, or well-known sites), or "third" (a third-party service, or big downloads)."""
    if test_id == "net.ipv6_reachable":
        return "own" if settings.get("port_probe") else "nobody"
    return "own" if DEFAULTS_WHY.get(test_id, (False, ""))[0] else "third"
VPN_TESTS = frozenset({"net.dns_leak", "net.vpn_ipv6_leak", "net.vpn_exit"})

# What administrator access adds. Tests not listed run the same either way.
WITH_ADMIN: dict[str, str] = {
    "tel.observed_traffic": "Sees the names every account's programs look up through systemd-resolved, where that runs: a "
                            "known one seen was asked for. It also sees which program a connection is from, whichever "
                            "account runs it, where the system says so, looking once a second. Which service a connection "
                            "goes to is still told by its address, which CDNs share. Without it, the address is all there "
                            "is: a lead, not proof.",
    "net.ipv6_reachable": "Reads ufw's rules (root-only) to leave out services the firewall blocks. Not needed with "
                          "firewalld.",
}
# \Z, not $: $ also matches before a newline at the end ("example.com\n")
_HOST = re.compile(r"^(?=.{1,253}\Z)([A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}\Z")
PROXY_VARS = ("ALL_PROXY", "all_proxy", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy")


def proxy_vars(environ) -> list[str]:
    """The proxy variables set in `environ`, which the online tests don't use (RealNet goes out directly: a test
    of what this network does must see it, not the proxy's). The page says so before they run, since someone
    who routes everything through a local Tor or SOCKS proxy would otherwise expect it to cover these too."""
    return [v for v in PROXY_VARS if (environ.get(v) or "").strip()]


class SettingsError(ValueError):
    pass


def settings_path(config_home: Path) -> Path:
    return config_home / "daprivacyscanner" / "online.json"


def load_settings(config_home: Path) -> dict:
    """The defaults, with the user's online.json on top (validated: https URLs, plain host names)."""
    out = json.loads(json.dumps(DEFAULTS))
    p = settings_path(config_home)
    try:
        user = loads(p.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return out
    except (OSError, ValueError) as e:
        raise SettingsError(f"{p} couldn't be read: {e}") from None
    if not isinstance(user, dict):
        raise SettingsError(f"{p} must be a JSON object")
    for k, v in user.items():
        if k not in DEFAULTS:
            raise SettingsError(f"{p}: unknown setting {k!r}")
        if k in ("ip_echo_v4", "ip_echo_v6", "ip_echo_v4b", "ip_echo_v6b", "ip_owner", "dns_leak", "port_probe"):
            if not isinstance(v, str) or (v and not v.startswith("https://")):
                raise SettingsError(f"{p}: {k} must be an https:// URL (or empty)")
            problem = address_problem(v) if v else ""
            if problem:
                raise SettingsError(f"{p}: {k} isn't used: {problem}")
        elif k in ("dnssec_failed", "dnssec_valid", "dot_probe"):
            if not isinstance(v, str) or not _HOST.match(v):
                raise SettingsError(f"{p}: {k} must be a host name")
        elif k == "tls_sites":
            if not isinstance(v, list) or not v or not all(isinstance(x, str) and _HOST.match(x) for x in v):
                raise SettingsError(f"{p}: tls_sites must be a list of host names")
        elif k == "observe_seconds":
            if not isinstance(v, int) or not 5 <= v <= 300:
                raise SettingsError(f"{p}: observe_seconds must be 5-300")
        out[k] = v
    return out


def shown(settings: dict) -> str:
    """What says whom the tests contact with these settings, in short: the page is given it with the tests and sends it
    back to run them, so that nothing is contacted that it didn't name (online.json changed while the dialog was open)."""
    whom = {k: v for k, v in settings.items() if k != "observe_seconds"}
    return hashlib.sha256(json.dumps(whom, sort_keys=True).encode()).hexdigest()


def host_of(url: str) -> str:
    return urllib.parse.urlsplit(url).hostname or url


# ------------------------------------------------------------------ results

@dataclass(frozen=True)
class HttpResult:
    status: int | None                  # None: no answer (network error, timeout)
    body: bytes = b""
    error: str = ""

    @property
    def ok(self) -> bool:
        return self.status is not None and 200 <= self.status < 300

    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


@dataclass(frozen=True)
class Resolved:
    addresses: tuple[str, ...] = ()
    error: str = ""                     # "not found", or another failure


@dataclass(frozen=True)
class DnsReply:
    """What a DNS server itself answered (Net.dns_ask): the resolver in the C library says only that a lookup failed."""
    code: int | None = None                     # 0 answered, 2 "server failure", 3 no such name (RFC 1035); None: no answer
    addresses: int = 0                          # how many it gave
    reasons: tuple[int, ...] = ()               # what it says went wrong (RFC 8914's extended DNS errors)

    # DNSSEC: bogus, signature expired, not yet valid, no DNSKEY, no RRSIG, no zone key bit, no NSEC
    NOT_VALID = frozenset(range(6, 13))

    @property
    def signature_refused(self) -> bool:
        return self.code == 2 and not self.NOT_VALID.isdisjoint(self.reasons)


@dataclass(frozen=True)
class TlsPeer:
    host: str
    verified: bool
    issuer: dict = field(default_factory=dict)      # organizationName, commonName of the leaf's issuer
    error: str = ""
    root: bytes = b""               # the certificate of this computer's store it was verified by (DER), when known


def _verified_by(tls: ssl.SSLSocket) -> bytes:
    """The certificate of this computer's store that a verified connection's chain ends at, as DER; b"" when Python
    doesn't say. The socket gives the chain from Python 3.13, the object under it from 3.10 (3.12.3 tried, with two roots
    of the same names: only the one that had signed was given)."""
    try:
        chain = (getattr(tls, "get_verified_chain", None) or tls._sslobj.get_verified_chain)()      # type: ignore[attr-defined]
        last = chain[-1]
        return last if isinstance(last, bytes) else ssl.PEM_cert_to_DER_cert(last.public_bytes())
    except (AttributeError, IndexError, TypeError, ValueError, ssl.SSLError):
        return b""


# ------------------------------------------------------------------ the network

class Net:
    """Redirects are followed only to the host asked (http to https there, never back), or to one of
    `hosts` where a call names them: every host contacted is one the page named first (rule 10).

    `stop`: the work's Stop (the online tests' Stop now, a tool's Stop), looked at while a request waits, from the name
    lookup on: a request then ends at once with host.Stopped (a download with its "stopped" result)."""

    stop: Callable[[], bool] | None = None

    def http_get(self, url: str, timeout: float = DEFAULT_TIMEOUT, hosts: tuple[str, ...] = ()) -> HttpResult:
        raise NotImplementedError

    def http_post(self, url: str, body: bytes, headers: dict[str, str], timeout: float = DEFAULT_TIMEOUT) -> HttpResult:
        raise NotImplementedError

    def resolve(self, name: str) -> Resolved:
        raise NotImplementedError

    def dns_ask(self, server: str, name: str, check: bool = True, timeout: float = 5.0) -> DnsReply:
        """One DNS question to `server`, which is this computer's own resolver: `name`'s IPv4 addresses, with `check`
        off without its looking at DNSSEC signatures (the "checking disabled" bit, RFC 4035)."""
        raise NotImplementedError

    def tls_peer(self, host: str, port: int = 443, timeout: float = DEFAULT_TIMEOUT) -> TlsPeer:
        raise NotImplementedError

    def ssdp_search(self, target: str, timeout: float = 3.0) -> list[dict[str, str]]:
        raise NotImplementedError

    def download(self, url: str, dest: Path, progress: Callable[[int, int | None], None] | None = None,
                 stop: Callable[[], bool] | None = None, limit: int = 0, timeout: float = 60.0,
                 hosts: tuple[str, ...] = ()) -> HttpResult:
        """A file, written to `dest` as it arrives (never held in memory whole): for a tool the user
        starts (the browser in the RAM disk), not for online tests. `progress(done, total or None)`;
        `stop()` ends it early (the result then has status None); `limit` caps the size (MAX_DOWNLOAD when 0)."""
        raise NotImplementedError

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)


def _name(parts) -> dict:
    out = {}
    for rdn in parts or ():
        for k, v in rdn:
            out[k] = v
    return out


class Redirected(urllib.error.URLError):
    pass


class NotHttps(urllib.error.URLError):
    """An address the app won't reach: anything but https, but plain http to this computer or the local network."""


DEFAULT_PORTS = {"http": 80, "https": 443}
STOP_EVERY = 2.0                # a download that stalls looks at Stop this often (seconds), within its own timeout


# Where plain http may go (the HTTPS rule's own list): loopback, the private ranges, link-local, unique-local IPv6.
# Not Python's is_private, which also takes the documentation, benchmarking and reserved ranges and 0.0.0.0/8:
# 198.18.0.0/15 is where some proxies' fake-IP DNS answers point, so plain http "there" goes out through the proxy.
LOCAL_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "::1/128", "fc00::/7",
    "fe80::/10"))
# a host name as DNS writes it: letters, digits, hyphens (and underscores), dot-separated
_DNS_NAME = re.compile(r"[a-z0-9_-]+(\.[a-z0-9_-]+)*")
# what no address has in it, and which parsers may read apart (urllib's, the resolver's): whitespace, control
# characters, a backslash
_NOT_IN_AN_ADDRESS = re.compile(r"[\\\s\x00-\x1f\x7f]")


def _address_as_a_name(host: str) -> bool:
    """An address with a dot after it ("192.168.1.50."): the resolver doesn't read that as the address (glibc's
    AI_NUMERICHOST refuses it), so it is a name, which whoever answers DNS resolves wherever they like."""
    if not host.endswith("."):
        return False
    try:
        ipaddress.ip_address(host.rstrip("."))
    except ValueError:
        return False
    return True


def is_local_host(host: str | None) -> bool:
    """An address on this computer or the local network, where plain http is allowed (the router's UPnP description):
    loopback, the private ranges, link-local, unique-local IPv6, "localhost" and .local names. Tor's onion services too
    (Tor encrypts them end to end). Never a name that merely resolves to one: that is decided by whoever answers DNS.
    A .local, .localhost or .onion name only as DNS writes one; an address read whole, so anything after a "%" but an
    IPv6 zone ("192.168.1.1%.example.com") makes it a name."""
    if not host:
        return False
    h = host.lower()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if _address_as_a_name(h):
        return False
    h = h.rstrip(".")
    if h == "localhost" or h.endswith((".localhost", ".local", ".onion")):
        return bool(_DNS_NAME.fullmatch(h))
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return any(ip in n for n in LOCAL_NETWORKS)


def _on_this_network(host: str | None) -> bool:
    """This computer or the local network (is_local_host, without Tor's onion services)."""
    return is_local_host(host) and not (host or "").lower().rstrip(".").endswith(".onion")


def _unspecified(host: str) -> bool:
    """0.0.0.0 (or ::) however it is written ("0", "0.0"): the address a server listens on, which reaches this
    computer itself, not an address to send anything to."""
    h = host.strip("[]").rstrip(".")
    try:
        return ipaddress.ip_address(h).is_unspecified
    except ValueError:
        pass
    try:
        return re.fullmatch(r"[0-9a-fx.]+", h) is not None and socket.inet_aton(h) == b"\0\0\0\0"
    except OSError:
        return False


def address_problem(url: str) -> str:
    """Why `url` can't be read as one address ("" when it can), whatever its scheme: a character no address has, a
    user name or password in it (the online tests send nothing of the user's, and urllib would have sent it to DNS or
    shown it in an error), a port no address can have, a "%" escape in its host (a parser may decode it into another
    name) but an IPv6 zone's, or 0.0.0.0. Never the address itself in the words: it may hold a password."""
    if _NOT_IN_AN_ADDRESS.search(url):
        return "an address has no spaces, backslashes or control characters in it"
    try:
        parts = urllib.parse.urlsplit(url)
        host, port = parts.hostname or "", parts.port
    except ValueError:                              # "https://[fd00::5", half typed; a port past 65535
        return "it isn't an address (check its host and port)"
    if "@" in parts.netloc:
        return "an address with a user name or password in it isn't used"
    if port == 0:
        return "it names port 0, which no server answers on"
    if parts.netloc and not host:
        return "it names no host"
    if "%" in host and ":" not in host.split("%", 1)[0]:
        return "a host has no % escapes in it"
    if host and _unspecified(host):
        return ("0.0.0.0 is the address a server listens on, not one to reach it at: use 127.0.0.1 for this computer, "
                "or the server's own address on your network")
    return ""


def check_url(url: str) -> None:
    """Raises NotHttps unless the app may reach `url`: https anywhere, http only to a local address (rule: HTTPS only,
    local addresses excepted), and only an address that reads one way (address_problem). file:, ftp:, data: and the
    rest are never opened."""
    problem = address_problem(url)
    if problem:
        raise NotHttps(f"that address isn't used: {problem}")
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "https" and parts.hostname:
        return
    if parts.scheme == "http" and is_local_host(parts.hostname):
        return
    raise NotHttps(f"only https:// addresses are used (plain http only on this computer's own network), not "
                   f"{parts.scheme or 'this'}://{parts.hostname or ''}")


def _port(parts) -> int | None:
    try:
        return parts.port or DEFAULT_PORTS.get(parts.scheme)
    except ValueError:                              # a port that isn't a number
        return None


class ConfinedRedirects(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only to the request's own host and port (http to https there: from port 80 to 443), or to one
    of its `allowed_hosts` on the https port; never from https to http, never to anything but http or https, and plain
    http only to a local address (check_url). Anything else stops the request (Redirected) instead of reaching a host,
    or a port on it, the user wasn't told about. Never for a request that sends something (urllib turned a redirected
    POST into a GET of the new address), and never from the internet into this computer or the local network.
    `newurl` is already resolved against the request's own address (urllib's http_error_302)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old, new = urllib.parse.urlsplit(req.full_url), urllib.parse.urlsplit(newurl)
        if req.data is not None:
            raise Redirected("it answered a request that sends something with a redirect, which isn't followed")
        if _on_this_network(new.hostname) and not _on_this_network(old.hostname):
            raise Redirected("it redirected from the internet to this computer or the local network, so it was "
                             "stopped there")
        named = set(getattr(req, "allowed_hosts", ()))
        same = new.hostname == old.hostname and (
            _port(new) == _port(old)
            or old.scheme == "http" and new.scheme == "https" and _port(old) == 80 and _port(new) == 443)
        to_named = new.hostname in named and new.scheme == "https" and _port(new) == 443
        if not (same or to_named) or (old.scheme == "https" and new.scheme != "https") \
                or new.scheme not in ("http", "https"):
            where = f"{new.scheme}://{new.hostname}" + (f":{new.port}" if _port(new) not in (None, 80, 443) else "")
            raise Redirected(f"it redirected to {where}, which isn't one of the hosts named, so it was stopped there")
        problem = address_problem(newurl)
        if problem:
            raise Redirected(f"it redirected to an address the app doesn't use ({problem}), so it was stopped there")
        try:
            check_url(newurl)
        except NotHttps as e:
            raise Redirected(f"it redirected to an address that isn't https ({e.reason}), so it was stopped there") \
                from None
        out = super().redirect_request(req, fp, code, msg, headers, newurl)
        if out is not None:
            out.allowed_hosts = getattr(req, "allowed_hosts", ())
        return out


class RefuseOthers(urllib.request.BaseHandler):
    """Anything that isn't http or https (file:, ftp:, data:): never opened. build_opener added a handler for each,
    so a setting or an index naming file:///home/... would have been read from the disk."""
    handler_order = 1000

    def unknown_open(self, req):
        raise NotHttps(f"only https:// addresses are used, not {req.type}:")


def _opener() -> urllib.request.OpenerDirector:
    """http and https alone, no proxies from the environment (a test of what the network does should see it directly:
    the page and --online say so when one is set, proxy_vars), redirects confined."""
    o = urllib.request.OpenerDirector()
    for h in (urllib.request.ProxyHandler({}), urllib.request.HTTPHandler(), urllib.request.HTTPSHandler(),
              urllib.request.HTTPDefaultErrorHandler(), ConfinedRedirects(), urllib.request.HTTPErrorProcessor(),
              RefuseOthers()):
        o.add_handler(h)
    return o


def _read_body(r, limit: int, timeout: float) -> bytes:
    """At most `limit` bytes of an answer, as they come, for no longer than `timeout` seconds after the headers (each
    read waits that long at most anyway): a server trickling its answer held a 2 MiB read, and with it the online
    tests' Stop, for as long as it liked."""
    deadline, parts, size = time.monotonic() + timeout, [], 0
    read = getattr(r, "read1", None) or r.read
    while size < limit:
        chunk = read(min(256 * 1024, limit - size))
        if not chunk:
            break
        parts.append(chunk)
        size += len(chunk)
        if time.monotonic() > deadline:
            raise TimeoutError(f"the answer took longer than {timeout:g} s to arrive")
    return b"".join(parts)


@contextlib.contextmanager
def _cut_when(r, stopped: Callable[[], bool], every: float | None = None):
    """While the body is read: every `every` seconds a look at `stopped`, and once it says so the connection is shut
    down, so a read waiting on a stalled server returns at once (a socket whose read timed out can't be read again, so
    short timeouts were no way to look at Stop)."""
    done, every = threading.Event(), STOP_EVERY if every is None else every

    def watch():
        while not done.wait(every):
            if stopped():
                try:
                    sock = r.fp.raw._sock
                    socket.socket.shutdown(sock, socket.SHUT_RDWR)   # the plain socket's: an SSL one's own drops its state
                except (AttributeError, OSError):
                    pass
                return
    t = threading.Thread(target=watch, name="download-stop", daemon=True)
    t.start()
    try:
        yield
    finally:
        done.set()


def dns_question(name: str, check: bool, number: int) -> bytes:
    """A DNS question for a name's IPv4 addresses, that asks for DNSSEC's records too (RFC 1035, 3225, 6891)."""
    labels = b"".join(bytes([len(x)]) + x for x in name.rstrip(".").encode("ascii").split(b"."))
    return (struct.pack("!6H", number, 0x0100 | (0 if check else 0x0010), 1, 0, 0, 1) + labels + b"\0" + struct.pack("!2H", 1, 1)
            + b"\0" + struct.pack("!HHIH", 41, 1232, 0x8000, 0))


def dns_reply(question: bytes, data: bytes) -> DnsReply | None:
    """What a server's answer to that question says; None for one that isn't an answer to it, or can't be read."""
    asked = question[12:-11]                                # (the question section: the name, the type and the class)
    if len(data) < 12 or data[:2] != question[:2] or not data[2] & 0x80 or data[12:12 + len(asked)].lower() != asked.lower():
        return None
    _, flags, questions, *counts = struct.unpack("!6H", data[:12])
    at, addresses, code, reasons = 12 + len(asked), 0, flags & 15, []
    if questions != 1:
        return None
    try:
        for number in range(sum(counts)):
            while data[at] and data[at] < 0xc0:             # the record's name: labels, to its end or to a pointer
                at += data[at] + 1
            at += 2 if data[at] else 1
            kind, _, ttl, size = struct.unpack("!HHIH", data[at:at + 10])
            body, at = data[at + 10:at + 10 + size], at + 10 + size
            if len(body) != size:
                raise IndexError(at)
            if kind == 1 and size == 4 and number < counts[0]:
                addresses += 1
            elif kind == 41:                                # what isn't about the name: more of the code, and the reasons
                code |= (ttl >> 24) << 4
                while len(body) >= 4:
                    option, length = struct.unpack("!2H", body[:4])
                    if option == 15 and length >= 2:
                        reasons.append(int.from_bytes(body[4:6], "big"))
                    body = body[4 + length:]
    except (IndexError, struct.error):
        if not flags & 0x0200:                              # (cut short by its sender, and it says so: what was read counts)
            return None
    return DnsReply(code, addresses, tuple(reasons))


OPEN_SLACK = 2.0                # seconds beyond a request's timeout its connection may take in all (RealNet._open)


def _close(r) -> None:
    """An answer that came after it was given up on."""
    try:
        r.close()
    except Exception:  # noqa: BLE001
        pass


class RealNet(Net):
    def __init__(self):
        self._opener = _opener()

    def _open(self, req: urllib.request.Request, timeout: float, stop: Callable[[], bool] | None = None):
        """The answer's headers, within `timeout` seconds in all, and as soon as `stop()` says so, host.Stopped.
        Within it: the name looked up (getaddrinfo has no limit of its own), each of its addresses tried (each given
        the whole timeout), the TLS handshake and every redirect (each starting again): the socket's timeout bounds
        one wait, never all of them, and Stop was looked at only once the headers had come. Run on a thread of its own
        (remote.in_time): an answer that comes after is closed."""
        check_url(req.full_url)
        try:
            return in_time(lambda: self._opener.open(req, timeout=timeout), timeout=OPEN_SLACK + timeout,
                           stop=stop or self.stop, name="connect", late=_close)
        except NoAnswer:
            raise TimeoutError(f"no answer within {timeout:g} s") from None

    def _request(self, req: urllib.request.Request, timeout: float) -> HttpResult:
        req.add_header("User-Agent", USER_AGENT)
        stop = self.stop
        try:
            with self._open(req, timeout) as r, (_cut_when(r, stop) if stop is not None else contextlib.nullcontext()):
                body = _read_body(r, MAX_BODY, timeout)
                if stop is not None and stop():
                    raise Stopped()
                return HttpResult(r.status, body)
        except urllib.error.HTTPError as e:
            try:          # its first words, within an answer's timeout: a server trickling one held Stop
                body = _read_body(e, MAX_ERROR_BODY, timeout) if e.fp else b""
            except (OSError, ValueError, TimeoutError, http.client.HTTPException):
                body = b""
            return HttpResult(e.code, body, str(e))
        except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as e:
            if stop is not None and stop():
                raise Stopped() from None
            return HttpResult(None, b"", str(getattr(e, "reason", e)))

    def http_get(self, url, timeout=DEFAULT_TIMEOUT, hosts=()):
        req = urllib.request.Request(url)
        req.allowed_hosts = tuple(hosts)
        return self._request(req, timeout)

    def http_post(self, url, body, headers, timeout=DEFAULT_TIMEOUT):
        return self._request(urllib.request.Request(url, data=body, headers=headers, method="POST"), timeout)

    def resolve(self, name):
        try:            # getaddrinfo has no limit of its own
            infos = in_time(socket.getaddrinfo, name, None, timeout=DEFAULT_TIMEOUT, stop=self.stop, name="resolve",
                            proto=socket.IPPROTO_TCP)
        except NoAnswer:
            return Resolved((), f"no answer within {DEFAULT_TIMEOUT:g} s")
        except socket.gaierror as e:
            return Resolved((), "not found" if e.errno in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", -5))
                            else str(e))
        return Resolved(tuple(dict.fromkeys(i[4][0] for i in infos)))

    def dns_ask(self, server, name, check=True, timeout=5.0):
        question = dns_question(name, check, secrets.randbits(16))

        def ask() -> DnsReply:
            family, _, _, _, to = socket.getaddrinfo(server, 53, type=socket.SOCK_DGRAM, flags=socket.AI_NUMERICHOST)[0]
            deadline = time.monotonic() + timeout
            with socket.socket(family, socket.SOCK_DGRAM) as s:
                s.connect(to)                               # (answers from anywhere else aren't taken)
                s.send(question)
                while (left := deadline - time.monotonic()) > 0:
                    s.settimeout(left)
                    if (reply := dns_reply(question, s.recv(65535))) is not None:
                        return reply
            return DnsReply()
        try:
            return in_time(ask, timeout=OPEN_SLACK + timeout, stop=self.stop, name="dns")
        except (NoAnswer, OSError):
            return DnsReply()

    def tls_peer(self, host, port=443, timeout=DEFAULT_TIMEOUT):
        ctx = ssl.create_default_context()

        def peer() -> TlsPeer:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as tls:
                    return TlsPeer(host, True, _name(tls.getpeercert().get("issuer")), root=_verified_by(tls))
        try:            # the name's lookup and each of its addresses, in `timeout` in all (as _open)
            return in_time(peer, timeout=OPEN_SLACK + timeout, stop=self.stop, name="tls")
        except NoAnswer:
            return TlsPeer(host, False, {}, f"no connection: no answer within {timeout:g} s")
        except ssl.SSLCertVerificationError as e:
            return TlsPeer(host, False, {}, e.verify_message or str(e))
        except (OSError, ssl.SSLError) as e:
            return TlsPeer(host, False, {}, f"no connection: {e}")

    def download(self, url, dest, progress=None, stop=None, limit=0, timeout=60.0, hosts=()):
        req = urllib.request.Request(url)
        req.allowed_hosts = tuple(hosts)
        req.add_header("User-Agent", USER_AGENT)
        stopped = lambda: (stop is not None and stop()) or (self.stop is not None and self.stop())  # noqa: E731
        limit = limit or MAX_DOWNLOAD
        try:
            with self._open(req, timeout, stopped) as r, open(dest, "wb") as out, _cut_when(r, stopped):
                total = int(r.headers.get("Content-Length") or 0) or None
                if limit and total and total > limit:
                    return HttpResult(None, b"", f"the file is larger than expected ({total} bytes)")
                done = 0
                # in pieces as they come (read1: one read of the socket): a 1 MiB read waited for the whole MiB, however
                # slowly it came, and Stop wasn't looked at meanwhile. A read that waits is cut short by Stop
                # (_cut_when); one that gets nothing for `timeout` seconds fails
                while True:
                    if stopped():
                        return HttpResult(None, b"", "stopped")
                    try:
                        chunk = r.read1(256 * 1024)
                    except OSError:
                        if stopped():
                            return HttpResult(None, b"", "stopped")
                        raise
                    if not chunk:
                        break
                    out.write(chunk)
                    done += len(chunk)
                    if limit and done > limit:
                        return HttpResult(None, b"", "the file is larger than expected")
                    if progress is not None:
                        progress(done, total)
                if stopped():                        # cut by Stop: an end, not the whole file
                    return HttpResult(None, b"", "stopped")
                if total is not None and done != total:
                    return HttpResult(None, b"", f"the download stopped early ({done} of {total} bytes)")
                return HttpResult(r.status)
        except urllib.error.HTTPError as e:
            return HttpResult(e.code, b"", str(e))
        except Stopped:                         # before the headers came
            return HttpResult(None, b"", "stopped")
        # HTTPException: an answer cut short in its chunks, or one that isn't HTTP at all
        except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as e:
            if stopped():
                return HttpResult(None, b"", "stopped")
            return HttpResult(None, b"", str(getattr(e, "reason", e)))

    def ssdp_search(self, target, timeout=3.0):
        msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n"
               f"MX: 2\r\nST: {target}\r\n\r\n").encode()
        out = []
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as s:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
            s.settimeout(0.5)
            s.sendto(msg, ("239.255.255.250", 1900))
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                try:
                    data, addr = s.recvfrom(8192)
                except socket.timeout:
                    continue
                except OSError:
                    break
                headers = {"_from": addr[0]}
                for line in data.decode("latin-1").split("\r\n")[1:]:
                    k, sep, v = line.partition(":")
                    if sep:
                        headers[k.strip().lower()] = v.strip()
                out.append(headers)
        return out


def is_lan(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return ip.is_private and not ip.is_loopback


# ------------------------------------------------------------------ for tests

class FakeNet(Net):
    """Canned answers: `http` maps a URL (or a URL prefix ending in *) to an HttpResult or a
    callable(url, body) -> HttpResult; `dns` a name to addresses (a missing name is "not found",
    or `resolver(name)` decides); `asks` a name to what the DNS server itself says of it, (with signatures checked,
    without) (one that isn't there gets no answer); `tls` a host to a TlsPeer; `ssdp` the replies to a search;
    `files` a URL to the bytes a download gets."""

    def __init__(self, http=None, dns=None, tls=None, ssdp=None, resolver: Callable[[str], Resolved] | None = None,
                 files=None, asks: dict[str, tuple[DnsReply, DnsReply]] | None = None):
        self.asks = dict(asks or {})
        self.http, self.dns, self.tls, self.ssdp = dict(http or {}), dict(dns or {}), dict(tls or {}), list(ssdp or [])
        self.files = dict(files or {})
        self.resolver = resolver
        self.contacted: list[str] = []

    def _http(self, url, body=None):
        self.contacted.append(url)
        handler = self.http.get(url) or next((v for k, v in self.http.items()
                                              if k.endswith("*") and url.startswith(k[:-1])), None)
        if handler is None:
            return HttpResult(None, b"", "no route to host")
        return handler(url, body) if callable(handler) else handler

    def http_get(self, url, timeout=DEFAULT_TIMEOUT, hosts=()):
        return self._http(url)

    def http_post(self, url, body, headers, timeout=DEFAULT_TIMEOUT):
        return self._http(url, body)

    def resolve(self, name):
        self.contacted.append(f"dns:{name}")
        if self.resolver is not None:
            return self.resolver(name)
        if name in self.dns:
            return Resolved(tuple(self.dns[name]))
        return Resolved((), "not found")

    def dns_ask(self, server, name, check=True, timeout=5.0):
        self.contacted.append(f"ask:{server}:{name}" + ("" if check else ":unchecked"))
        return self.asks[name][not check] if name in self.asks else DnsReply()

    def tls_peer(self, host, port=443, timeout=DEFAULT_TIMEOUT):
        self.contacted.append(f"tls:{host}")
        return self.tls.get(host) or TlsPeer(host, False, {}, "no connection: unreachable")

    def ssdp_search(self, target, timeout=3.0):
        self.contacted.append("ssdp")
        return list(self.ssdp)

    def download(self, url, dest, progress=None, stop=None, limit=0, timeout=60.0, hosts=()):
        """`files` maps a URL to the bytes it serves (or an HttpResult for a failure)."""
        self.contacted.append(url)
        data = self.files.get(url)
        if data is None:
            return HttpResult(None, b"", "no route to host")
        if isinstance(data, HttpResult):
            return data
        if stop is not None and stop():
            return HttpResult(None, b"", "stopped")
        Path(dest).write_bytes(data)
        if progress is not None:
            progress(len(data), len(data))
        return HttpResult(200)

    def sleep(self, seconds):
        pass
