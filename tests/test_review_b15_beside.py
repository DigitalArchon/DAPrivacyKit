"""What the twelfth reader found (2026-12-30): what firewalld stops as it starts and is put back after it, a zone that is a folder of files, and files whose names it doesn't take."""

from __future__ import annotations

import os

import pytest

from daprivacyscanner import helper
from daprivacyscanner.network import Listener
from fakes import FakeSystem
from test_review_b14_helper import request
from test_review_b15_elsewhere import SSH, SSHD, SHUT
from test_review_b15_helper import root  # noqa: F401 - a fixture
from test_review_b15_lockout import KNOWN, START, firewalld  # noqa: F401
from test_review_b15_rules import MINE, ZONE

FWD, NFT = "firewalld.service", "nftables.service"
OFF, ON = ["disabled", "inactive"], ["enabled", "active"]
NONE = "this computer may have no firewall now"
FAILED = (251, "", "failed\n")


class Systemd(FakeSystem):
    """One that knows firewalld's Conflicts= both ways, a masked unit, and one that doesn't start."""

    def __init__(self, nft, fwd=OFF, state=(0, "running\n", ""), bad=(), mute=()):
        super().__init__({FWD: list(fwd), NFT: list(nft)})
        self.state, self.bad, self.mute = state, set(bad), set(mute)

    def __call__(self, argv):
        if argv[0] in ("firewall-offline-cmd", "firewall-cmd"):
            return (0, "", "") if argv[0] == "firewall-offline-cmd" else self.state
        if tuple(argv[1:]) in self.mute:
            return 124, "", "systemctl timed out"
        was = {u: list(x) for u, x in self.units.items()}
        starts = [u for u in argv[2:] if u in self.units and self.units[u][1] != "active"] if argv[1] == "start" or argv[1] == "enable" and "--now" in argv else []
        if masked := [u for u in starts if was[u][0] == "masked"]:
            return 1, "", f"Failed to start {masked[0]}: Unit {masked[0]} is masked."
        real = super().__call__(argv)
        for u in starts:
            if u in self.bad:
                self.units[u][1] = "failed"
                real = 1, "", f"Job for {u} failed"
            for other in {FWD, NFT} - {u}:
                self.units[other][1] = "inactive" if self.units[other][1] == "active" else self.units[other][1]
        return real


@pytest.fixture
def on(root, monkeypatch):  # noqa: F811
    """firewalld turned on beside nftables.service as it is given: (the system, the answer)."""
    def turn(nft, **kw):
        s = Systemd(nft, **kw)
        monkeypatch.setattr(helper, "RUN", s)
        return s, request("set_service", unit=FWD, enable=True, start=True)
    return turn


def journal():
    return [c["change_id"] for c in request("list_changes")["result"]["changes"] if c["left"]]


def test_a_unit_masked_since_is_said_to_stay_off(on):
    """firewalld was off, nftables.service couldn't be started, and "refused" was all there was to read, each time again."""
    s, r = on(ON)
    s.units[NFT][0] = "masked"
    cid = r["result"]["change_id"]
    assert request("revert", change_id=cid)["result"]["conflict"] and s.units[FWD] == ON
    back = request("revert", change_id=cid, force=True)["result"]
    assert back["ok"] and s.units == {FWD: OFF, NFT: ["masked", "inactive"]} and not journal()
    assert back["message"].startswith("firewalld.service disabled and stopped again. nftables.service is masked, so it stays off") and NONE in back["message"]


def test_a_unit_that_doesnt_start_again_is_said_and_can_be_tried_again(on):
    s, r = on(ON)
    s.bad = {NFT}
    for _ in range(2):                                      # (the second time it was "changed since": it had failed)
        back = request("revert", change_id=r["result"]["change_id"])["result"]
        assert not back["ok"] and not back["conflict"] and s.units == {FWD: OFF, NFT: ["enabled", "failed"]} and journal()
        assert "nftables.service couldn't be started again (systemctl failed: Job for nftables.service failed)" in back["message"] and NONE in back["message"]
        assert "Put back: firewalld.service disabled and stopped again. It stays in History" in back["message"]
    s.bad, s.units[NFT][0] = set(), "masked"                # (that is somebody's doing)
    assert request("revert", change_id=r["result"]["change_id"])["result"]["conflict"]
    s.units[NFT][0] = "enabled"
    back = request("revert", change_id=r["result"]["change_id"])["result"]
    assert back["ok"] and s.units == {FWD: OFF, NFT: ON} and NONE not in back["message"] and not journal()


def test_one_that_was_masked_and_ran(on):
    """`systemctl mask nftables` without --now, and then firewalld, as many a guide says."""
    s, r = on(["masked", "active"])
    back = request("revert", change_id=r["result"]["change_id"])["result"]
    assert back["ok"] and NONE in back["message"] and s.units[FWD] == OFF and not journal()
    s, r = on(["masked", "active"], state=FAILED)
    assert "turned off again: it couldn't load" in r["error"] and "nftables.service is masked, so it stays off" in r["error"] and s.units[FWD] == OFF
    assert "recorded" not in r["error"] and "change_id" not in r and not journal()      # (there is nothing to put back)


def test_what_nftables_cleared_is_said_with_a_start_that_failed(on):
    for nft, said in ((ON, True), (OFF, False)):
        s, r = on(nft, state=FAILED)
        assert ("nftables.service, which it stops, cleared every rule there was, other programs' too (a VPN's, Docker's)" in r["error"]) is said
        assert s.units == {FWD: OFF, NFT: nft} and not journal()


def test_without_an_answer_nothing_is_changed(on):
    """It counted as one that doesn't run: it was stopped, and left off by Revert without a word."""
    s, r = on(ON, mute=[("is-active", NFT)])
    assert "systemctl didn't say how nftables.service is set up" in r["error"] and s.units == {FWD: OFF, NFT: ON} and not journal()


def test_one_whose_package_is_gone_doesnt_stop_it(on, monkeypatch):
    real = Systemd.__call__
    monkeypatch.setattr(Systemd, "__call__", lambda self, argv: (0, "not-found\n", "") if argv[1] == "show" and argv[-1] == NFT else real(self, argv))
    s, r = on(ON)
    assert r["ok"] and s.units[FWD] == ON


def test_a_start_that_came_after_all_isnt_a_change_of_somebodys(on, monkeypatch):
    real = Systemd.__call__

    def slow(self, argv):
        code = real(self, argv)
        if argv[1] == "enable" and "--now" in argv:
            self.units[FWD][1] = "activating"
            return 124, "", "systemctl timed out"
        return code
    monkeypatch.setattr(Systemd, "__call__", slow)
    s, r = on(OFF)
    s.units[FWD][1] = "active"
    back = request("revert", change_id=r["change_id"])["result"]
    assert back["ok"] and s.units[FWD] == OFF
    s, r = on(OFF)                                          # (switched off by somebody, that is one)
    s.units[FWD] = ["masked", "inactive"]
    assert request("revert", change_id=r["change_id"])["result"]["conflict"]


# ------------------------------------------------------------------ firewalld's files

IN_FOLDER = {f"{MINE}public/web.xml": '<zone><port port="80" protocol="tcp"/></zone>'}


def test_nothing_is_let_in_beside_a_zone_that_is_a_folder(firewalld):  # noqa: F811
    """--add-port wrote to public.xml, which firewalld doesn't use then: it was turned on by the same command, and SSH was cut."""
    for more in (SHUT, {}):
        said, cmds = firewalld({**IN_FOLDER, **more}, KNOWN)
        assert "is put together from the files" in said and "Look first" in said and "Let it in first" not in said and "couldn't be read" not in said
        assert cmds[-1] == START and not any("--add-" in x for x in cmds)
    said, cmds = firewalld(IN_FOLDER, KNOWN, env={"XRDP_SESSION": "1"}, listeners=[], procs=["xrdp"])
    assert "couldn't be found" in said and "Look first" in said and cmds[-1] == START and "PORT" not in " ".join(cmds)
    # what public.xml beside it says is nobody's, and another zone's folder says nothing of the default one's ports
    said, cmds = firewalld({**IN_FOLDER, f"{MINE}public.xml": ZONE.format('<service name="ssh"/>')}, KNOWN)
    assert "Look first" in said
    said, cmds = firewalld({f"{MINE}home/web.xml": "<zone/>", **SHUT}, KNOWN)
    assert "Let it in first" in said and "sudo firewall-offline-cmd --add-port=22/tcp" in cmds[-1] and "PORT" not in " ".join(cmds)


def test_a_folder_that_is_the_default_zone_counts_with_nobody_there(firewalld):  # noqa: F811
    """xrdp's port, with nobody connected now: whether that zone lets it in isn't known all the same."""
    idle = {"env": {}, "listeners": [Listener("tcp", "0.0.0.0", 3389, "xrdp")], "procs": ["xrdp"]}
    said, cmds = firewalld(IN_FOLDER, KNOWN, **idle)
    assert "its zone public is put together from the files" in said and "Look first" in said and cmds[-1] == START
    said, cmds = firewalld({f"{MINE}home/web.xml": "<zone/>", **SHUT}, KNOWN, **idle)          # (another zone's folder is nothing to nobody)
    assert "zone home" not in said and "--add-port=3389/tcp" in cmds[-1]


@pytest.mark.parametrize("name, right", [("public copy", False), ("public.web", False), ("a+b", False), ("a,b", False), ("été", True), ("a_b-c", True)])
@pytest.mark.parametrize("kind", ["zones", "services", "policies"])
def test_a_file_of_a_name_firewalld_doesnt_take(firewalld, name, right, kind):  # noqa: F811
    """A copy left beside: firewalld loads none of its settings then (its own readers say so: 2.1.1)."""
    body = {"zones": "<zone/>", "services": "<service/>", "policies": "<policy/>"}[kind]
    said, cmds = firewalld({f"/etc/firewalld/{kind}/{name}.xml": body}, KNOWN)
    if right:
        assert (said, cmds) == ("", [])
    else:
        assert f"firewalld can't load its settings: {name}.xml in /etc/firewalld/{kind} (its name: firewalld takes letters, digits, - and _ alone) is broken" in said
        assert not any(f"={name}" in x or f"'--zone={name}'" in x for x in cmds) and cmds[-1] == START and "couldn't be read" not in said


@pytest.mark.parametrize("link, said", [("zones/loop", ""), ("direct.xml", "its settings in /etc/firewalld, which can have more zones and rules, couldn't be read"),
                                        ("firewalld.conf", "firewalld's settings, which say what its default zone lets in")])
def test_a_link_to_itself_doesnt_stop_the_guide(cat, tmp_path, monkeypatch, link, said):
    from conftest import make_host
    from test_guides import build, options, rooted
    from test_review_b15_lockout import FILES
    files = {k: v for k, v in {**FILES, f"{MINE}public.xml": ZONE.format('<service name="ssh"/>')}.items() if k != f"/etc/firewalld/{link}"}
    host = rooted(make_host(tmp_path / "h", files=files, env=SSH, commands=KNOWN), FakeSystem({FWD: list(OFF)}), monkeypatch)
    at = host.sys_path(f"/etc/firewalld/{link}")
    os.symlink(at.name, at)
    blockers = " ".join(options(build(cat, host, "net.firewall_off", listeners=[SSHD]))["Start and enable firewalld"].blockers)
    assert said in blockers and bool(blockers) is bool(said)
