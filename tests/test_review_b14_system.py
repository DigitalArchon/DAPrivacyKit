"""What the general review of 2026-12-28 found in the system checks and the online tests: an answer that never came, a
file that couldn't be read, or a part left out, read as nothing found."""

from __future__ import annotations

import json
import os

import pytest

import test_online as T
from conftest import detect, ev, make_host, make_scan, sample, skip_if_root
from daprivacyscanner import blockdev, context
from daprivacyscanner.checks import load_all
from daprivacyscanner.checks import network as N
from daprivacyscanner.checks import sandbox as S
from daprivacyscanner.host import TIMED_OUT, CommandResult, NoAnswer
from daprivacyscanner.model import Status
from daprivacyscanner.network import Listener
from daprivacyscanner.online import DnsReply, FakeNet, HttpResult, RealNet, Resolved
from daprivacyscanner.runner import Runner
from test_vpn_dns import tunnel_host

GIB = 1024 ** 3
FAILED = CommandResult((), 1, "", "it failed")
SILENT = CommandResult((), TIMED_OUT, "", "timed out")


def run_check(cat, cid, host, **ctx):
    """As a scan runs it: a file that couldn't be read keeps "nothing found" from being a pass."""
    return Runner(cat, host).run_check(load_all()[cid](cat[cid]), make_scan(host, **ctx))


# ------------------------------------------------------------------ disk encryption

def part(name, fs, mps=(None,), type="part", children=(), **kw):
    return {"name": name, "type": type, "fstype": fs, "mountpoints": list(mps), "rm": False, "hotplug": False,
            "tran": "nvme", "label": None, "children": list(children), **kw}


def two_drives(tmp_path, second="sda1", mounted_on="cr"):
    """A btrfs / on an encrypted partition and `second`, as lsblk shows it: mounted on one of its devices only."""
    root = part("cr", "btrfs", ["/home", "/"] if mounted_on == "cr" else [None], type="crypt")
    other = part("sda1", "btrfs", ["/"] if mounted_on == "sda1" else [None]) if second == "sda1" else \
        part("sda1", "crypto_LUKS", children=[part("cr2", "btrfs", type="crypt")])
    host = make_host(tmp_path, commands={("lsblk", "-J", "-o", blockdev.COLUMNS): json.dumps({"blockdevices": [
        part("nvme0n1", None, type="disk", children=[part("nvme0n1p2", "crypto_LUKS", children=[root])]),
        part("sda", None, type="disk", children=[other])]})},
        files={"/sys/block/dm-0/dm/name": "cr\n", "/sys/block/dm-0/dm/uuid": "CRYPT-LUKS2-1\n",
               "/sys/block/dm-1/dm/name": "cr2\n", "/sys/block/dm-1/dm/uuid": "CRYPT-LUKS2-2\n"})
    members = host.sys_path("/sys/fs/btrfs/aaaa-bbbb/devices")
    for d in ("dm-0", "sda1" if second == "sda1" else "dm-1"):
        (members / d).mkdir(parents=True)
    (host.sys_path("/sys/fs/btrfs/features")).mkdir()
    return host


@pytest.mark.parametrize("mounted_on", ["cr", "sda1"])
def test_a_btrfs_over_an_encrypted_and_a_plain_drive_isnt_full_encryption(tmp_path, mounted_on):
    """lsblk shows the mount on one device alone: with the plain one beside it, / read as fully encrypted."""
    fde = blockdev.assess_fde(blockdev.read_devices(two_drives(tmp_path, mounted_on=mounted_on)))
    assert fde.value == "partial" and "/" in fde.unencrypted
    assert "not all of them are encrypted" in fde.reason


def test_a_btrfs_over_two_encrypted_drives_is_full(tmp_path):
    fde = blockdev.assess_fde(blockdev.read_devices(two_drives(tmp_path, second="luks")))
    assert (fde.value, fde.unencrypted) == ("full", [])


@pytest.mark.parametrize("there, plain, expected", [(True, True, "found"), (True, False, "nothing"), (False, True, "nothing")])
def test_a_key_systemd_finds_by_itself_is_a_key_file(tmp_path, there, plain, expected):
    """crypttab(5): a volume with no key named takes /etc/cryptsetup-keys.d/NAME.key where there is one."""
    host = make_host(tmp_path, files={"/etc/cryptsetup-keys.d/home.key": "k"} if there else {})
    root = blockdev.Device("cr", "crypt" if not plain else "part", "ext4", ["/"], False)
    found, unsure = context.unattended_key_files(host, [root], "home UUID=x none luks\n", "quiet")
    assert [bool(found), bool(unsure)] == [expected == "found", False]


@skip_if_root
def test_a_key_folder_that_cant_be_read_isnt_no_key(tmp_path):
    host = make_host(tmp_path, files={"/etc/cryptsetup-keys.d/home.key": "k"})
    folder = host.sys_path("/etc/cryptsetup-keys.d")
    folder.chmod(0)
    try:
        found, unsure = context.unattended_key_files(host, [blockdev.Device("sda1", "part", "ext4", ["/"], False)],
                                                     "home UUID=x\n", "quiet")
    finally:
        folder.chmod(0o755)
    assert not found and len(unsure) == 1


# ------------------------------------------------------------------ SSH, sudo, keys, Flatpak

ED = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBxM4e0v5pZ0x0Qk0i8b8m2m0wq2vYx3o9r7pYb1aZcD alice@laptop\n"
LISTEN = "Listen=0.0.0.0:2222 (Stream)\nListen=[::]:2222 (Stream)\nActiveState={}\n\nActiveState=inactive\n"
SOCKET = "systemctl show -p ActiveState,Listen ssh.socket sshd.socket"


@pytest.mark.parametrize("files, commands", [
    ({"/etc/ssh/sshd_config": "Port 2222 # not the usual one\n"}, {}),
    ({"/etc/ssh/sshd_config": 'Port "2222"\n'}, {}),
    ({"/etc/ssh/sshd_config": "Include /etc/ssh/local/*.conf\n", "/etc/ssh/local/port.conf": "Port 2222\n"}, {}),
    ({"/usr/etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\n",
      "/etc/ssh/sshd_config.d/port.conf": "ListenAddress 0.0.0.0:2222\n"}, {}),
    ({"/etc/ssh/sshd_config": ""}, {SOCKET: LISTEN.format("active")}),
], ids=["a comment", "quotes", "another folder", "openSUSE", "the socket"])
def test_sshs_port_is_found_wherever_it_is_set(cat, tmp_path, files, commands):
    host = make_host(tmp_path, files=files, commands=commands, home_files={".ssh/authorized_keys": ED})
    out = detect(cat, "auth.ssh_authorized_keys",
                 make_scan(host, listeners=[Listener("tcp", "0.0.0.0", 2222, None)]))
    assert out.findings["sshd_reachable"] is True


def test_a_socket_that_is_off_listens_on_nothing(cat, tmp_path):
    host = make_host(tmp_path, files={"/etc/ssh/sshd_config": ""}, commands={SOCKET: LISTEN.format("inactive")},
                     home_files={".ssh/authorized_keys": ED})
    out = detect(cat, "auth.ssh_authorized_keys", make_scan(host, listeners=[Listener("tcp", "0.0.0.0", 2222, None)]))
    assert out.findings["sshd_reachable"] is False


def test_a_match_block_ends_with_the_file_it_is_in(tmp_path):
    """sshd goes on with the main file after an included one's Match block; reading stopped there, and what the main
    file sets after its Include line (the first line, on Debian) was lost."""
    host = make_host(tmp_path, files={
        "/etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no # keys only\nMatch all\n"
                                "PermitRootLogin yes\n",
        "/etc/ssh/sshd_config.d/10-git.conf": "Match User git\n  PasswordAuthentication yes\n"})
    assert N.sshd_config(host) == {"passwordauthentication": "no"}


@skip_if_root
def test_an_ssh_folder_that_cant_be_listed_isnt_an_empty_one(tmp_path):
    host = make_host(tmp_path, files={"/etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\n",
                                      "/etc/ssh/sshd_config.d/x.conf": "PasswordAuthentication yes\n"})
    folder = host.sys_path("/etc/ssh/sshd_config.d")
    folder.chmod(0)
    try:
        assert N.sshd_config(host) is None
    finally:
        folder.chmod(0o755)


@pytest.mark.parametrize("said, status", [
    ("sudo: a password is required", Status.PASS), ("sudo: interactive authentication is required", Status.PASS),
    ("Sorry, user alice may not run sudo on box.", Status.PASS), ("timed out after 10 s", Status.UNKNOWN),
    ("sudo: no valid sudoers sources found, quitting", Status.UNKNOWN)])
def test_only_sudos_own_refusal_says_it_asks_for_a_password(cat, tmp_path, said, status):
    host = make_host(tmp_path, commands={("sudo", "-n", "-l"): CommandResult((), 1, "", said)})
    assert detect(cat, "auth.sudo_nopasswd", make_scan(host)).status is status


@skip_if_root
def test_a_private_key_that_cant_be_read_isnt_one_with_a_passphrase(cat, tmp_path):
    host = make_host(tmp_path, installed=("ssh-keygen",), home_files={
        ".ssh/id_ed25519": "-----BEGIN OPENSSH PRIVATE KEY-----\nxx\n",
        ".gnupg/private-keys-v1.d/AA.key": "(11:private-key(3:rsa(1:n",
        ".gnupg/private-keys-v1.d/BB.key": "(21:protected-private-key(3:rsa(1:n"})
    for f in (".ssh/id_ed25519", ".gnupg/private-keys-v1.d/AA.key"):
        os.chmod(host.home / f, 0)
    for cid in ("auth.ssh_key_no_passphrase", "auth.gpg_no_passphrase"):
        assert run_check(cat, cid, host).status is Status.UNKNOWN, cid


FLATPAKS = ("flatpak", "list", "--app", "--columns=application")
HOME_ACCESS = "[Context]\nfilesystems=home;\n"


def flatpaks(tmp_path, listed, **infos):
    return make_host(tmp_path, commands={FLATPAKS: listed, **{("flatpak", "info", "--show-permissions", f"org.example.{a}"): r
                                                              for a, r in infos.items()}})


def test_a_flatpak_that_doesnt_answer_isnt_one_with_no_permissions(cat, tmp_path):
    both = "org.example.A\norg.example.B\n"
    look = lambda host: detect(cat, "sbx.flatpak_broad_perms", make_scan(host))  # noqa: E731
    out = look(flatpaks(tmp_path / "a", both, A="[Context]\n", B=FAILED))
    assert out.status is Status.UNKNOWN and "1 of 2" in out.summary
    out = look(flatpaks(tmp_path / "b", both, A=HOME_ACCESS, B=FAILED))
    assert out.status is Status.FAIL and out.partial
    assert look(flatpaks(tmp_path / "c", both, A="[Context]\n", B="[Context]\n")).status is Status.PASS
    with pytest.raises(NoAnswer):                       # the runner makes it couldn't check, not "isn't installed"
        look(flatpaks(tmp_path / "d", SILENT))
    assert S.flatpak_apps(make_host(tmp_path / "e")) is None


def test_leftovers_of_snaps_still_count_when_flatpak_doesnt_answer(cat, tmp_path):
    host = make_host(tmp_path, commands={FLATPAKS: SILENT, ("snap", "list"): "Name Version\ncore 1\n"},
                     home_files={"snap/gone/common/x": "x"})
    out = detect(cat, "sbx.leftover_data", make_scan(host))
    assert out.status is Status.FAIL and out.partial
    (host.home / "snap/gone/common/x").unlink()
    (host.home / "snap/gone/common").rmdir()
    (host.home / "snap/gone").rmdir()
    assert detect(cat, "sbx.leftover_data", make_scan(host)).status is Status.UNKNOWN


# ------------------------------------------------------------------ DNS and VPNs

GLOBAL_LAN = """Global
         Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
  resolv.conf mode: stub
Current DNS Server: 192.168.1.1
       DNS Servers: 9.9.9.9#dns.quad9.net
                    192.168.1.1
{domain}
Link 5 (wg0)
    Current Scopes: DNS
         Protocols: +DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
       DNS Servers: 10.2.0.1
{tunnel}"""
ALL = "        DNS Domain: ~.\n"


def resolved(tmp_path, text, lan="192.168.1.1 dev wlp0s20f3 src 192.168.1.20\n"):
    return tunnel_host(tmp_path, text, files={"/etc/resolv.conf": "nameserver 127.0.0.53\n"}, commands={
        ("ip", "route", "get", "192.168.1.1"): lan, ("ip", "route", "get", "9.9.9.9"): "9.9.9.9 dev wg0 src 10.2.0.2\n",
        ("ip", "route", "get", "10.2.0.1"): "10.2.0.1 dev wg0 src 10.2.0.2\n"})


@pytest.mark.parametrize("domain, tunnel", [(ALL, ALL), ("", "")], ids=["both take every lookup", "neither does"])
def test_a_global_dns_server_on_the_local_network_is_outside_the_vpn(cat, tmp_path, domain, tunnel):
    """DNS=192.168.1.1 in resolved.conf: asked beside the VPN's own server, on the local network, and passed over."""
    host = resolved(tmp_path, GLOBAL_LAN.format(domain=domain, tunnel=tunnel))
    leaks = detect(cat, "net.vpn_leaks", make_scan(host))
    assert leaks.status is Status.FAIL and "192.168.1.1 (through wlp0s20f3)" in leaks.summary
    assert "9.9.9.9" not in leaks.summary                       # reached through the tunnel
    assert detect(cat, "net.dns_unencrypted", make_scan(host)).status is Status.FAIL
    assert N.dns_in_tunnel(host) == [] and N.dns_outside_tunnel(host) == ["192.168.1.1 (through wlp0s20f3)"]


def test_a_vpn_that_takes_every_lookup_keeps_the_global_servers_out(cat, tmp_path):
    host = resolved(tmp_path, GLOBAL_LAN.format(domain="", tunnel=ALL))
    assert detect(cat, "net.vpn_leaks", make_scan(host)).status is Status.PASS
    assert N.dns_in_tunnel(host) == ["wg0"]


def test_a_global_server_whose_route_isnt_known_isnt_inside(cat, tmp_path):
    host = resolved(tmp_path, GLOBAL_LAN.format(domain=ALL, tunnel=ALL), lan=FAILED)
    assert detect(cat, "net.vpn_leaks", make_scan(host)).status is Status.UNKNOWN


@pytest.mark.parametrize("d", ["cachyos-rolling", "omarchy-4.0.6"])
def test_fallback_servers_arent_the_ones_asked(cat, tmp_path, d):
    """Arch builds systemd-resolved with fallback servers, listed under Global: read as servers in use, they made DNS
    over TLS on the only link a finding."""
    text = sample(f"{d}/misc/resolvectl-status.txt")
    assert "Fallback DNS Servers" in text
    head, link = text.split("Link 2", 1)
    host = make_host(tmp_path, files={"/etc/resolv.conf": "nameserver 127.0.0.53\n"},
                     commands={"resolvectl status": f"{head}Link 2{link.replace('-DNSOverTLS', '+DNSOverTLS')}"})
    assert N.resolved_links(host)["Global"]["servers"] is False
    assert detect(cat, "net.dns_unencrypted", make_scan(host)).status is Status.PASS


# ------------------------------------------------------------------ online tests

LATE = HttpResult(None, b"", "timed out")
MINE = {("ip", "-4", "-o", "addr", "show"): "2: wlp2s0    inet 192.168.1.20/24 brd 192.168.1.255 scope global wlp2s0\n"}
SSDP = [{"_from": "192.168.1.1", "location": "http://192.168.1.1:5000/rootDesc.xml"}]
DESC, CTL = "http://192.168.1.1:5000/rootDesc.xml", "http://192.168.1.1:5000/ctl/IPConn"
FAULT = b"<s:Fault><detail><UPnPError><errorCode>%s</errorCode></UPnPError></detail></s:Fault>"


END, DESCRIBED = HttpResult(500, FAULT % b"713"), HttpResult(200, T.IGD_XML.encode())


def router(*entries, end=END, desc=DESCRIBED):
    """A router whose list has a forward to each address, then `end`."""
    def soap(url, body):
        i = int(body.decode().split("<NewPortMappingIndex>")[1].split("<")[0])
        return HttpResult(200, T.mapping(i, entries[i], 51413 + i, 51413, "x")) if i < len(entries) else end
    return FakeNet(ssdp=SSDP, http={DESC: desc, CTL: soap})


@pytest.mark.parametrize("net, status", [
    (router("192.168.1.30"), Status.PASS), (router(), Status.PASS), (router(end=HttpResult(500, b"")), Status.UNKNOWN),
    (router(end=LATE), Status.UNKNOWN), (router("192.168.1.30", end=LATE), Status.UNKNOWN),
    (router(end=HttpResult(401)), Status.UNKNOWN), (router(end=HttpResult(500, FAULT % b"606")), Status.UNKNOWN),
    (router(desc=LATE), Status.UNKNOWN), (router(desc=HttpResult(503)), Status.UNKNOWN),
    (router(desc=HttpResult(200, T.IGD_XML.encode()[:150])), Status.UNKNOWN),
    (router("192.168.1.20", end=LATE), Status.FAIL)],
    ids=["others' forwards", "none", "none, no fault given", "no answer", "no second answer", "401", "606",
         "no description", "description refused", "description cut short", "this machine's, then no answer"])
def test_a_router_that_doesnt_say_isnt_one_that_forwards_nothing(cat, tmp_path, net, status):
    assert T.run(cat, "net.upnp_forwards", make_host(tmp_path, commands=MINE), net).status is status


def test_forwards_with_no_address_to_compare_arent_someone_elses(cat, tmp_path):
    out = T.run(cat, "net.upnp_forwards", make_host(tmp_path), router("192.168.1.20"))
    assert out.status is Status.UNKNOWN and "own addresses" in out.summary


@pytest.mark.parametrize("error, status", [
    ("[Errno 111] Connection refused", Status.UNKNOWN), ("[Errno 104] Connection reset by peer", Status.UNKNOWN),
    ("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed", Status.UNKNOWN),
    ("[Errno -3] Temporary failure in name resolution", Status.UNKNOWN),
    ("[Errno 101] Network is unreachable", Status.PASS), ("[Errno 1] Operation not permitted", Status.PASS)])
def test_ipv6_refused_somewhere_isnt_ipv6_that_cant_leave(cat, tmp_path, error, status):
    """With an IPv6 route outside the VPN: only this computer having no way out keeps it from going around."""
    net = FakeNet(http={"https://api.ipify.org": HttpResult(200, b"9.9.9.9"),
                        "https://api6.ipify.org": HttpResult(None, b"", error)})
    assert T.run(cat, "net.vpn_ipv6_leak", T.vpn_host(tmp_path), net, vpn_active=True).status is status


def test_an_exit_whose_owner_isnt_known_isnt_the_vpns(cat, tmp_path):
    host = make_host(tmp_path, files={"/sys/class/net/proton0/uevent": "DEVTYPE=wireguard\n"},
                     commands={"ip -4 route get 1.1.1.1": T.sample("ip/mint-22-proton-route-get-4.txt")})

    def ripe(url, body=None):
        return LATE if "2620" in url else T.ripe(url, body)
    out = T.run(cat, "net.vpn_exit", host, T.exit_net("9.9.9.9", "2620:fe:1::7", **{
        "https://stat.ripe.net/data/prefix-overview/data.json*": ripe}))
    assert out.status is Status.UNKNOWN and "IPv6" in out.summary
    assert T.run(cat, "net.vpn_exit", host, T.exit_net("9.9.9.9", "2620:fe:1::7")).status is Status.FAIL


APT_OFFLINE = ("W: Failed to fetch http://archive.ubuntu.com/ubuntu/dists/noble/InRelease  Temporary failure resolving\n"
               "W: Some index files failed to download. They have been ignored, or old ones used instead.\n")
UPGRADE = "Listing...\nlibc6/noble-security 2.39-2 amd64 [upgradable from: 2.39-1]\n"


@pytest.mark.parametrize("update, listed, status", [
    ((0, "", ""), (0, "Listing...\n", ""), Status.PASS),
    ((0, "", APT_OFFLINE), (0, "Listing...\n", ""), Status.UNKNOWN),        # apt exits 0 with no mirror reached
    ((100, "", APT_OFFLINE), (0, "Listing...\n", ""), Status.UNKNOWN),
    ((100, "", APT_OFFLINE), (0, UPGRADE, ""), Status.FAIL),                # one list of several: what it shows counts
    ((0, "", ""), (100, "", "E: broken"), Status.UNKNOWN), ((0, "", ""), (TIMED_OUT, "", "timed out"), Status.UNKNOWN)],
    ids=["all of it", "no mirror, exit 0", "no mirror, exit 100", "some lists", "apt list failed", "apt list timed out"])
def test_lists_that_didnt_come_arent_up_to_date(cat, tmp_path, update, listed, status):
    (tmp_path / "run").mkdir()
    host = make_host(tmp_path, env={"XDG_RUNTIME_DIR": str(tmp_path / "run")})
    asked = []
    host.runner.handlers["apt-get"] = lambda a: asked.append(a) or CommandResult(a, *update)
    host.runner.handlers["apt"] = lambda a: CommandResult(a, *listed)
    out = T.run(cat, "kern.updates_refreshed", host, FakeNet())
    assert out.status is status
    assert "APT::Update::Error-Mode=any" in asked[0]


def test_flatpaks_updates_that_couldnt_be_asked_for_are_said(cat, tmp_path):
    (tmp_path / "run").mkdir()
    host = make_host(tmp_path, env={"XDG_RUNTIME_DIR": str(tmp_path / "run")}, installed=("flatpak",))
    host.runner.handlers["apt-get"] = lambda a: CommandResult(a, 0, "", "")
    host.runner.handlers["apt"] = lambda a: CommandResult(a, 0, "Listing...\n", "")
    host.runner.handlers["flatpak"] = lambda a: CommandResult(a, 1, "", "error: Unable to load summary from remote flathub")
    out = T.run(cat, "kern.updates_refreshed", host, FakeNet())
    assert out.status is Status.UNKNOWN and "Flatpak" in out.summary


def test_a_lookup_with_no_answer_isnt_one_dnssec_refused(cat, tmp_path):
    host = make_host(tmp_path, files={"/etc/resolv.conf": "nameserver 192.0.2.1\n", "/etc/nsswitch.conf": "hosts: files dns\n"})

    def look(answer, *reasons):
        net = FakeNet(resolver=lambda x: Resolved(("1.2.3.4",)) if x == "example.com" else answer,
                      asks={T.SETTINGS["dnssec_failed"]: (DnsReply(2, reasons=reasons), DnsReply(2))})
        return T.run(cat, "net.dnssec_validation", host, net).status
    assert look(Resolved((), "no answer within 10 s"), 6) is Status.UNKNOWN
    failed = Resolved((), "Temporary failure in name resolution")       # refused, or the domain's servers can't be reached
    assert look(failed) is Status.UNKNOWN and look(failed, 22) is Status.UNKNOWN
    assert look(failed, 6) is Status.PASS                               # the resolver's own reason: bogus


def test_traffic_nothing_could_match_isnt_clean(cat, tmp_path):
    fast = {**T.SETTINGS, "observe_seconds": 5}
    assert T.run(cat, "tel.observed_traffic", make_host(tmp_path), FakeNet(), fast).status is Status.UNKNOWN
    named = FakeNet(resolver=lambda x: Resolved(("203.0.113.5",)))
    assert T.run(cat, "tel.observed_traffic", make_host(tmp_path / "b"), named, fast).status is Status.UNKNOWN
    host = make_host(tmp_path / "c", commands={"ss -tunpH": ""})
    assert T.run(cat, "tel.observed_traffic", host, named, fast).status is Status.PASS


def test_services_that_couldnt_be_listed_arent_none(cat, tmp_path):
    host = make_host(tmp_path)
    look = lambda listeners: T.online_checks()["net.ipv6_reachable"](cat["net.ipv6_reachable"])  # noqa: E731
    scan = make_scan(host, listeners=None, ipv6_global=True)
    scan.net, scan.online = FakeNet(), dict(T.SETTINGS)
    assert look(None).detect(scan).status is Status.UNKNOWN


@pytest.mark.parametrize("answer", [b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n40\r\nshort",
                                    b"220 smtp ready\r\n"], ids=["cut short in a chunk", "not HTTP"])
def test_a_garbled_answer_is_a_failed_request_not_an_app_error(tmp_path, answer):
    import socket
    import threading
    server = socket.create_server(("127.0.0.1", 0))

    def serve():
        for _ in range(2):
            c, _ = server.accept()
            c.recv(4096)
            c.sendall(answer)
            c.close()
    threading.Thread(target=serve, daemon=True).start()
    url = f"http://127.0.0.1:{server.getsockname()[1]}/x"
    try:
        assert RealNet().http_get(url, timeout=5).status is None
        assert RealNet().download(url, tmp_path / "d", timeout=5).status is None
    finally:
        server.close()


def test_the_evidence_names_the_global_servers(cat, tmp_path):
    out = detect(cat, "net.vpn_leaks", make_scan(resolved(tmp_path, GLOBAL_LAN.format(domain=ALL, tunnel=ALL))))
    assert ev(out)["Global DNS servers reached outside the VPN"] == "192.168.1.1 (through wlp0s20f3)"
