"""DNF's settings as DNF itself puts them together: [main], the repositories, and DNF5's overrides. One reading for the
three checks that need it (tel.countme, tel.http_repos, kern.package_signatures), since each half of it read apart went
wrong: Fedora 45 moved its repository files out of /etc into /usr/share/dnf5/repos.d.

DNF5 (dnf5.conf(5), dnf5-config-manager(8); asked of 5.4.10 on Fedora 45, 2026-12-31, tests/test_dnf_settings.py):

- [main]: the drop-ins of both folders in name order (one in /etc hides the same name in /usr/share), then
  /etc/dnf/dnf.conf. A repository that doesn't set an option gets [main]'s.
- Repositories: the .repo files of three folders, in this order. An id defined more than once is the first one's alone,
  nothing of the others' added; a file doesn't hide another folder's of the same name. A section twice in one file is
  one, the later value of an option winning.
- Then the overrides of both folders in name order (one in /etc hides the same name), each section a glob of
  repository ids, applied in order. `dnf config-manager setopt ID.OPTION=VALUE` writes 99-config_manager.repo there.

DNF4: /etc/dnf/dnf.conf, then /etc/yum.repos.d the same way (asked of 4.14 on AlmaLinux 9); it has no overrides."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, NamedTuple

from .. import ini
from ..host import Unreadable
from ._util import sys_children

if TYPE_CHECKING:
    from . import Scan

DNF_CONF = "/etc/dnf/dnf.conf"
DNF4_REPOS_DIRS = ("/etc/yum.repos.d",)
DNF5_MAIN_DROPINS = ("/usr/share/dnf5/libdnf.conf.d", "/etc/dnf/libdnf5.conf.d")
DNF5_REPOS_DIRS = ("/etc/yum.repos.d", "/etc/distro.repos.d", "/usr/share/dnf5/repos.d")
DNF5_OVERRIDES = ("/usr/share/dnf5/repos.override.d", "/etc/dnf/repos.override.d")
ALIASES = {"gpgcheck": "pkg_gpgcheck"}                  # two names of one option: in one file the one that first
#                                                         appears later counts (as DNF5 keeps them)
ADDRESSES = ("baseurl", "mirrorlist", "metalink")


class Setting(NamedTuple):
    name: str                   # as written in the file (gpgcheck, for pkg_gpgcheck)
    value: str
    path: str                   # the file that sets it, as on the system


@dataclass
class Repository:
    id: str
    settings: dict[str, Setting]

    @property
    def enabled(self) -> bool:
        s = self.settings.get("enabled")
        return s is None or ini.truthy(s.value) is not False


@dataclass
class DnfSettings:
    main: dict[str, Setting] = field(default_factory=dict)
    repositories: dict[str, Repository] = field(default_factory=dict)
    files: list[str] = field(default_factory=list)              # the repository files there are
    unread: list[str] = field(default_factory=list)             # settings files that couldn't be read

    def effective(self, repo: Repository, option: str) -> Setting | None:
        return repo.settings.get(option) or self.main.get(option)


def sections(text: str) -> list[tuple[str, dict[str, str]]]:
    """(name, {option: value}) of a DNF settings file, in order; a line that starts with a blank goes on with the value
    before it (a baseurl's second address)."""
    out: dict[str, dict[str, str]] = {}
    keys: dict[str, str] | None = None
    last = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        if raw[0] in " \t" and keys is not None and last:
            keys[last] = f"{keys[last]} {line}".strip()
        elif line.startswith("[") and "]" in line:
            keys, last = out.setdefault(line[1:line.rindex("]")], {}), ""       # the last one: [[fv]*] is a glob
        elif "=" in line and keys is not None:
            name, value = line.split("=", 1)
            last = name.strip()
            keys[last] = value.strip()
    return list(out.items())


def dnf_settings(scan: Scan) -> DnfSettings:
    from .kernel import is_dnf5
    dnf5 = is_dnf5(scan.host)
    conf = DnfSettings()

    def names(folder: str, suffix: str) -> list[str]:
        try:
            return sorted(f.name for f in sys_children(scan.host, folder) if f.name.endswith(suffix))
        except Unreadable:
            conf.unread.append(folder)
            return []

    def masked(folders: tuple[str, ...], suffix: str) -> list[str]:
        by_name = {name: f"{folder}/{name}" for folder in folders for name in names(folder, suffix)}
        return [by_name[n] for n in sorted(by_name)]

    def read(path: str) -> list[tuple[str, dict[str, str]]]:
        try:
            return sections(scan.host.read_sys(path) or "")
        except Unreadable:
            conf.unread.append(path)
            return []

    def put(into: dict[str, Setting], keys: dict[str, str], path: str) -> None:
        into.update({ALIASES.get(k, k): Setting(k, v, path) for k, v in keys.items()})

    for path in (masked(DNF5_MAIN_DROPINS, ".conf") if dnf5 else []) + [DNF_CONF]:
        for name, keys in read(path):
            if name == "main":
                put(conf.main, keys, path)
    for folder in DNF5_REPOS_DIRS if dnf5 else DNF4_REPOS_DIRS:
        for file in names(folder, ".repo"):
            path = f"{folder}/{file}"
            conf.files.append(path)
            for name, keys in read(path):
                if name != "main" and name not in conf.repositories:
                    repo = conf.repositories[name] = Repository(name, {})
                    put(repo.settings, keys, path)
    for path in masked(DNF5_OVERRIDES, ".repo") if dnf5 else []:
        for pattern, keys in read(path):
            for repo in conf.repositories.values():
                if fnmatch.fnmatchcase(repo.id, pattern):
                    put(repo.settings, keys, path)
    return conf
