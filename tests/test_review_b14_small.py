"""The review of 2026-12-28, the smaller findings: a firewall's rules for a VPN's or a virtual machine's interface read as
open to everyone, deleted files said to be protected by an encryption nothing had seen, and Flatseal's access to every
app's permissions."""

from __future__ import annotations

import json

import pytest

from conftest import detect, ev, make_host, make_scan
from daprivacyscanner import blockdev, network
from daprivacyscanner.checks.network import _firewalld_rules
from daprivacyscanner.context import ContextValue
from daprivacyscanner.host import CommandResult
from daprivacyscanner.model import Status
from daprivacyscanner.network import Listener
from test_review_net import exposed

GIB = 1024 ** 3


# ------------------------------------------------------------------ the firewall

def ufw(*rules: str) -> str:
    return ("Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n"
            "New profiles: skip\n\nTo                         Action      From\n--                         ------      ----\n"
            + "".join(f"{to:<26} ALLOW IN    Anywhere\n" for to in rules))


@pytest.mark.parametrize("rule, port, allowed, vpn", [
    ("Anywhere on tailscale0", 8080, False, ["tailscale0"]), ("Anywhere (v6) on tailscale0", 8080, False, ["tailscale0"]),
    ("22/tcp on wg0", 22, False, ["wg0"]), ("Anywhere on virbr0", 8080, False, []), ("53 on docker0", 53, False, []),
    ("Anywhere on lo", 631, False, []),
    ("22/tcp on enp3s0", 22, True, []), ("Anywhere on wlp2s0", 8080, True, []), ("22/tcp (v6) on enp3s0", 22, True, []),
    ("22/tcp", 22, True, []), ("Anywhere", 8080, True, [])])
def test_a_ufw_rule_for_one_interface_opens_that_one(rule, port, allowed, vpn):
    r = network.parse_ufw_status(ufw(rule))
    assert r.allows(port, "tcp") is allowed and getattr(r, "vpn", []) == vpn and not r.unparsed


def zone(name: str, target: str, ifaces: str, ports: str = "") -> str:
    return (f"{name} (active)\n  target: {target}\n  interfaces: {ifaces}\n  sources: \n  services: \n  ports: {ports}\n"
            "  protocols: \n  forward: yes\n  rich rules: \n")


def firewalld(tmp_path, active: str, default="public", **zones):
    return make_host(tmp_path, commands={
        ("firewall-cmd", "--get-active-zones"): active, ("firewall-cmd", "--get-default-zone"): default + "\n",
        **{("firewall-cmd", f"--zone={n}", "--list-all"): t for n, t in zones.items()}})


LAN = zone("public", "default", "wlp2s0", "8000/tcp")
VIRT = zone("libvirt", "ACCEPT", "virbr0")


def test_the_zones_of_virtual_machines_and_containers_open_nothing_to_the_network(tmp_path):
    rules, why = _firewalld_rules(firewalld(
        tmp_path, "docker\n  interfaces: docker0 br-0123456789ab\nlibvirt\n  interfaces: virbr0\npublic (default)\n"
                  "  interfaces: wlp2s0\n", public=LAN, libvirt=VIRT, docker=zone("docker", "ACCEPT", "docker0 br-0123456789ab")))
    assert not why and rules.allows(8080, "tcp") is False and rules.allows(8000, "tcp") is True


def test_with_only_a_virtual_machines_zone_active_the_default_zone_decides(tmp_path):
    rules, why = _firewalld_rules(firewalld(tmp_path, "libvirt\n  interfaces: virbr0\n", public=LAN, libvirt=VIRT))
    assert not why and rules.allows(8080, "tcp") is False and rules.allows(8000, "tcp") is True
    # and where that can't be told, nothing is claimed
    host = firewalld(tmp_path / "b", "libvirt\n  interfaces: virbr0\n", default="", libvirt=VIRT)
    assert _firewalld_rules(host)[0] is None


@pytest.mark.parametrize("active, default, trusted, allowed", [
    ("public\n  interfaces: wlp2s0\ntrusted\n  interfaces: tailscale0\n", "public", "tailscale0", False),
    ("public\n  interfaces: wlp2s0\ntrusted\n  interfaces: tailscale0 enp3s0\n", "public", "tailscale0 enp3s0", True),
    ("trusted (default)\n  interfaces: tailscale0\n", "trusted", "tailscale0", True)])
def test_a_zone_for_a_vpn_alone_opens_nothing_to_the_network(tmp_path, active, default, trusted, allowed):
    rules, _ = _firewalld_rules(firewalld(tmp_path, active, default, public=LAN, trusted=zone("trusted", "ACCEPT", trusted)))
    assert rules.allows(8080, "tcp") is allowed
    assert getattr(rules, "vpn", []) == ([] if allowed else ["tailscale0"])


def test_what_a_vpns_machines_reach_is_said(cat, tmp_path):
    host = firewalld(tmp_path, "public (default)\n  interfaces: wlp2s0\ntrusted\n  interfaces: wg0\n", public=LAN,
                     trusted=zone("trusted", "ACCEPT", "wg0"))
    host.runner.handlers["systemctl"] = lambda argv: CommandResult(tuple(argv), 0, "active\n") if "firewalld" in argv \
        else CommandResult(tuple(argv), 3, "inactive\n")
    o = detect(cat, "net.exposed_services", make_scan(host, listeners=[Listener("tcp", "0.0.0.0", 8080, None)],
                                                      exposed_services=exposed()))
    assert "8080" in ev(o)["Blocked by firewalld"]
    assert any("reach what those rules let in" in n.text and "wg0" in n.text for n in o.notes)


# ------------------------------------------------------------------ deleted files

def _disk(tmp_path, mounts: str, fstype: str):
    part = {"name": "sda2", "path": "/dev/sda2", "fstype": fstype, "size": 100 * GIB, "type": "part", "mountpoints": [None]}
    lsblk = json.dumps({"blockdevices": [{"name": "sda", "path": "/dev/sda", "fstype": None, "size": 900 * GIB, "type": "disk",
                                          "mountpoints": [None], "children": [part]}]})
    host = make_host(tmp_path, files={"/proc/mounts": mounts, "/proc/self/mounts": mounts},
                     commands={("lsblk", "-J", "-o", blockdev.COLUMNS): lsblk})
    return make_scan(host, devices=blockdev.read_devices(host), virtualization=ContextValue("virtualization", "none"))


@pytest.mark.parametrize("mounts, fstype", [("airootfs / overlay rw 0 0\n", "squashfs"),
                                            ("tank/root / zfs rw 0 0\n", "zfs_member")])
def test_deleted_files_arent_protected_by_an_encryption_that_wasnt_seen(cat, tmp_path, mounts, fstype):
    o = detect(cat, "enc.deleted_data_recoverable", _disk(tmp_path, mounts, fstype))
    assert o.status is Status.UNKNOWN, (o.status, o.summary, ev(o))
    assert "the disk encryption is what protects them" not in o.summary


# ------------------------------------------------------------------ Flatseal

LIST = ("flatpak", "list", "--app", "--columns=application")
OVERRIDES = "[Context]\nfilesystems=/var/lib/flatpak/app:ro;xdg-data/flatpak/app:ro;xdg-data/flatpak/overrides:create;\n"


def _flatpak(cat, tmp_path, app, perms):
    host = make_host(tmp_path, commands={LIST: app + "\n", ("flatpak", "info", "--show-permissions", app): perms})
    return detect(cat, "sbx.flatpak_broad_perms", make_scan(host))


def test_an_app_that_can_write_the_overrides_can_get_out(cat, tmp_path):
    o = _flatpak(cat, tmp_path, "org.example.Tweaks", OVERRIDES)
    assert o.status is Status.FAIL and "can get out of its sandbox" in o.summary
    ro = _flatpak(cat, tmp_path / "ro", "org.example.Tweaks", OVERRIDES.replace(":create", ":ro"))
    assert ro.status is Status.PASS


def test_flatseals_own_access_is_said_and_not_counted(cat, tmp_path):
    seal = "com.github.tchx84.Flatseal"
    o = _flatpak(cat, tmp_path, seal, OVERRIDES)
    assert o.status is Status.PASS and any("that is what it is for" in n.text for n in o.notes)
    more = _flatpak(cat, tmp_path / "home", seal, OVERRIDES.replace("/var/lib", "home;/var/lib"))
    assert more.status is Status.FAIL and "overrides" not in str(ev(more)[seal])
    assert _flatpak(cat, tmp_path / "x", "org.example.B", "[Context]\nshared=network;\n").notes == []
