"""What the review of 777a024 found in the redacted exports: a computer's name of two letters, left in the sentence that
quotes it."""

from __future__ import annotations

import pytest

from conftest import make_host
from daprivacyscanner.history import LastReport
from daprivacyscanner.model import Status
from daprivacyscanner.paths import PathResolver
from daprivacyscanner.report import Redactor, export, export_all
from daprivacyscanner.runner import Runner


@pytest.mark.parametrize("name", ["qz", "q", "is", "qz-hub", "Zenith-Orchid"])
def test_a_computers_name_goes_however_short(cat, tmp_path, name):
    """The mDNS summary quotes the name: too short to be looked for everywhere, it stayed there, in the text, the JSON
    and Export everything, after a restart of the app and a change of the name too."""
    host = make_host(tmp_path, env={"USER": "alice"}, files={"/proc/sys/kernel/hostname": name + "\n"},
                     commands={"systemctl is-active avahi-daemon": "active\n"})
    report = Runner(cat, host).scan(only=["net.hostname_broadcast"])
    summary = report.results["net.hostname_broadcast"].summary
    assert f"The hostname '{name}' is announced via mDNS (Avahi)" in summary
    last = LastReport(PathResolver(host.home, host.environ))
    last.save(report.to_dict())
    (host.root / "proc/sys/kernel/hostname").write_text("computer\n")
    for rep in (report.to_dict(), LastReport(PathResolver(host.home, host.environ)).load()):
        for fmt in ("text", "json"):
            for out in (export(rep, cat, fmt, host, True), export_all(rep, cat, [], {}, fmt, host, True)):
                assert f"'{name}'" not in out and f'"{name}"' not in out and f": {name}\n" not in out, fmt
                # the sentence itself stays whole
                assert "The hostname '[redacted]' is announced via mDNS (Avahi): a name few computers share" in out


def test_a_short_name_takes_no_words_with_it(tmp_path):
    red = Redactor(make_host(tmp_path, env={"USER": "al"}, files={"/proc/sys/kernel/hostname": "is\n"}), chosen=["x"])
    assert red.text("What is it? 'is', “al” and \"x\"; al.") == "What is it? '[redacted]', “[redacted]” and \"[redacted]\"; al."
    # a key file or a wallet by such a name, where the evidence says it is one
    assert red.evidence({"label": "x", "value": "no passphrase", "named": True})["label"] == "[redacted]"
    assert red.evidence({"label": "x", "value": "yes"})["label"] == "x"


@pytest.mark.parametrize("said, shared", [
    ("sdb1 (exfat, at /run/media/jo/Taxes 2024)", "sdb1 (exfat, at /run/media/[redacted]/[drive])"),
    ("/media/jo/Taxes/.config/2024", "/media/[redacted]/[drive]/.config/2024"), ("/run/media/jo", "/run/media/[redacted]"), ("/media/jo", "/media/[redacted]"),
    ("/home/qz/.ssh can be read, and /var/spool/cron/crontabs/qz.", "/home/[redacted]/.ssh can be read, and /var/spool/cron/crontabs/[redacted]."),
    ("/media/someone/Work", "/media/[redacted]/[drive]"), ("/media/cdrom", "/media/cdrom"), ("/home/qzz/x", "/home/qzz/x"),
    ("/home/qz.old and /usr/share/qz", "/home/qz.old and /usr/share/qz"), ("~/Media/jo is", "~/[redacted] is")])
def test_a_login_of_two_letters_goes_from_the_folders_named_for_it(tmp_path, said, shared):
    """Where drives are mounted, and the other places with a folder or a file for each account."""
    host = make_host(tmp_path, env={"USER": "jo"}, files={"/etc/passwd": "jo:x:1000:1000::/home/jo:/bin/bash\nqz:x:1001:1001::/home/qz:/bin/bash\n"})
    assert Redactor(host).text(said) == shared


def test_a_common_computer_name_is_quoted_and_goes(cat, tmp_path):
    host = make_host(tmp_path, env={"USER": "alice"}, files={"/proc/sys/kernel/hostname": "pc\n"},
                     commands={"systemctl is-active avahi-daemon": "active\n"})
    report = Runner(cat, host).scan(only=["net.hostname_broadcast"])
    assert "a common one ('pc')" in report.results["net.hostname_broadcast"].summary
    assert "a common one ('[redacted]')" in export(report.to_dict(), cat, "text", host, True)


@pytest.mark.parametrize("name", ["laptop", "desktop", "linux", "Mint", "unknown", "UNKNOWN"])
def test_a_former_name_goes_from_the_sentence_that_quotes_it_however_common(cat, tmp_path, name):
    """A word many computers are called by isn't looked for everywhere, and so it stayed in this sentence once the
    computer had another name (the review of e5c0dfc). The word stays where it is one."""
    host = make_host(tmp_path, env={"USER": "alice"}, files={"/proc/sys/kernel/hostname": name + "\n"},
                     commands={"systemctl is-active avahi-daemon": "active\n"})
    report = Runner(cat, host).scan(only=["net.hostname_broadcast"])
    was = report.results["net.hostname_broadcast"].summary
    assert repr(name) in was
    last = LastReport(PathResolver(host.home, host.environ))
    last.save(report.to_dict())
    (host.root / "proc/sys/kernel/hostname").write_text("computer\n")
    for rep in (report.to_dict(), last.load()):
        rep["results"]["net.hidden_ssid"] = {"status": "pass", "effective_severity": 0, "kind": "finding", "evidence": [],
                                             "notes": [], "summary": f"Any {name} does, as '{name}' or not."}
        for fmt in ("text", "json"):
            for out in (export(rep, cat, fmt, host, True), export_all(rep, cat, [], {}, fmt, host, True)):
                assert was.replace(repr(name), "'[redacted]'")[:60] in out          # the text report wraps long lines
                assert f"Hostname: {name}" not in out and f'"value": "{name}"' not in out
                assert f"Any {name} does, as '{name}' or not." in out


def test_a_computer_without_a_name_is_couldnt_check(cat, tmp_path):
    """A placeholder in the name's place was taken for a name."""
    host = make_host(tmp_path, commands={"systemctl is-active avahi-daemon": "active\n"})
    r = Runner(cat, host).scan(only=["net.hostname_broadcast"]).results["net.hostname_broadcast"]
    assert r.status is Status.UNKNOWN and "couldn't be read" in r.summary and not r.evidence
