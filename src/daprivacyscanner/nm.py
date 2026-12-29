"""NetworkManager's saved connections, as nmcli prints them.

A connection is read by labelled lines (`nmcli -t -f FIELDS connection show UUID`), never by position: a setting the
profile doesn't have has no line at all, so `nmcli -g A,B` on an open network printed only B, and B's value was read as
A's (NetworkManager 1.46, 1.54 and 1.58, tested). The connection's UUID and name are asked for last. Without both the
answer isn't whole, and nothing of it is used; and the name, which anyone's hotspot can choose, may hold lines of its
own (1.58 prints them as they are), which come after every setting's and are never taken for one."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .host import Host

ID, UUID = "connection.id", "connection.uuid"
NO_SUCH_CONNECTION = 10                 # nmcli(1), Exit status: "Connection, device, or access point does not exist"


class NmUnread(Exception):
    """A saved connection couldn't be read whole: nothing is known of its settings. `gone`: it no longer exists."""

    def __init__(self, why: str, gone: bool = False):
        super().__init__(why)
        self.gone = gone


def nm_show(host: Host, uuid: str, *fields: str) -> dict[str, str]:
    """A saved connection's settings by name, "" for one it doesn't have or that is empty, and its name
    (connection.id, in one line). Raises NmUnread."""
    wanted = [f for f in dict.fromkeys(fields) if f not in (ID, UUID)]
    r = host.run("nmcli", "-t", "-f", ",".join([*wanted, UUID, ID]), "connection", "show", uuid)
    if not r.ok:
        raise NmUnread(f"nmcli connection show {uuid} failed: {r.stderr.strip()[:300]}", r.returncode == NO_SUCH_CONNECTION)
    settings, whole, name = r.stdout.partition(f"{UUID}:{uuid}\n{ID}:")
    if not whole or not name.endswith("\n"):
        raise NmUnread(f"nmcli connection show {uuid} didn't answer in full")
    out = dict.fromkeys(wanted, "")
    for line in settings.splitlines():
        key, _, value = line.partition(":")
        if key in out:
            out[key] = value.strip()
    return {**out, ID: re.sub(r"[\x00-\x1f\x7f]+", " ", name).strip()}


def nm_get(host: Host, uuid: str, *fields: str) -> dict[str, str] | None:
    """nm_show, None when the connection couldn't be read."""
    try:
        return nm_show(host, uuid, *fields)
    except NmUnread:
        return None


def nm_connections(host: Host, kind: str | None = None) -> list[str] | None:
    """UUIDs of saved NetworkManager connections (of one type, e.g. "802-11-wireless"), or None
    without nmcli."""
    r = host.run("nmcli", "-t", "-f", "UUID,TYPE", "connection", "show")
    if r.missing or not r.ok:
        return None
    out = []
    for line in r.stdout.splitlines():
        uuid, _, typ = line.partition(":")
        if uuid and (kind is None or typ == kind):
            out.append(uuid)
    return out


@dataclass(frozen=True)
class NmSaved:
    """The saved connections of a kind: those read (uuid, nm_show's settings), and how many couldn't be. What a check
    says of all of them holds only when `unread` is 0."""
    read: list[tuple[str, dict[str, str]]] = field(default_factory=list)
    unread: int = 0

    @property
    def total(self) -> int:
        return len(self.read) + self.unread


def nm_saved(host: Host, kind: str | None, *fields: str) -> NmSaved | None:
    """Every saved connection of a type ("802-11-wireless"; None: of any) with `fields`, or None without nmcli. One deleted between
    the list and its reading isn't there any more: not counted."""
    uuids = nm_connections(host, kind)
    if uuids is None:
        return None
    read, unread = [], 0
    for uuid in uuids:
        try:
            read.append((uuid, nm_show(host, uuid, *fields)))
        except NmUnread as e:
            unread += not e.gone
    return NmSaved(read, unread)
