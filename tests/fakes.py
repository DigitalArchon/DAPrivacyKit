"""Stateful stand-ins for the tools fixes use, so a test can apply a fix, see the setting
change, revert it and see the old value back."""

from __future__ import annotations

import re
from pathlib import Path

from daprivacyscanner import ini
from daprivacyscanner.host import CommandResult

OK = CommandResult((), 0, "")


def ufw_files(root, rules) -> None:
    """ufw's own files with these rules ("ufw allow 22/tcp", as `ufw show added` lists them), as it writes them (backend_iptables.py, _write_rules): each for
    IPv4 and for IPv6, but for one with an address of either. Files a test wrote itself are left."""
    lines: dict[int, list[str]] = {4: [], 6: []}
    for rule in rules:
        m = re.fullmatch(r"ufw (?P<route>route )?(?P<act>\w+)(?: in on (?P<card>\S+))?(?P<out> out(?: on (?P<to_card>\S+))?)?(?: (?P<log>log(?:-all)?))?(?: from (?P<src>\S+)(?: port (?P<sport>\S+))?)?"
                         r"(?: to (?P<dst>\S+)(?: port (?P<dport>\S+))?)?(?: proto (?P<proto>\S+))?(?: (?P<short>[0-9:,]+)(?:/(?P<of>\w+))?)?(?: (?P<app>'[^']+'|[A-Z]\w+))?(?: comment .*)?", rule)
        if m is None:
            continue                            # (one ufw doesn't have: a test's own wrong answer)
        f = m.groupdict()
        for v, every in ((4, "0.0.0.0/0"), (6, "::/0")):
            ends = [every if f[k] in (None, "any") else f[k] for k in ("dst", "src")]
            if any((":" in e) != (v == 6) for e in ends):
                continue
            way = "out" if f["out"] and not f["route"] else "in"
            card = f"in_{f['card']}!out_{f['to_card']}" if f["route"] else f"{way}_{f['card'] or f['to_card']}" if f["card"] or f["to_card"] else way
            app = (f["app"] or "").strip("'").replace(" ", "%20")
            port, proto = ("22", "tcp") if app else (f["dport"] or f["short"] or "any", f["proto"] or f["of"] or "any")
            lines[v].append(f"### tuple ### {'route:' if f['route'] else ''}{f['act']}{'_' + f['log'] if f['log'] else ''} {proto} {port} {ends[0]} {f['sport'] or 'any'} {ends[1]} "
                            f"{app + ' - ' if app else ''}{card}{' comment=78' if ' comment ' in rule else ''}\n")
    for v, name in ((4, "user.rules"), (6, "user6.rules")):
        p = Path(root) / "etc/ufw" / name
        if p.is_dir() or p.exists() and not p.read_text().startswith(_AS_UFW):
            continue
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(_AS_UFW + "\n".join(lines[v]) + "\n### END RULES ###\n")
        p.chmod(0o644)


_AS_UFW = "*filter\n:ufw-user-input - [0:0]\n### RULES ###\n\n"


def fail(msg: str) -> CommandResult:
    return CommandResult((), 1, "", msg)


class FakeGSettings:
    def __init__(self, values: dict[tuple[str, str], str]):
        self.values = dict(values)              # (schema, key) -> GVariant text

    def __call__(self, argv):
        if argv[1] == "get" and len(argv) == 4:
            v = self.values.get((argv[2], argv[3]))
            return CommandResult(argv, 0, v + "\n") if v is not None else fail("No such key")
        if argv[1] == "set" and len(argv) == 5:
            if (argv[2], argv[3]) not in self.values:
                return fail("No such key")
            old = self.values[(argv[2], argv[3])]
            prefix = re.match(r"^(uint32|int32|int64) ", old)
            self.values[(argv[2], argv[3])] = argv[4] if not prefix or argv[4].startswith(prefix.group(0)) else \
                f"{prefix.group(1)} {argv[4]}"
            return OK
        return fail("bad gsettings call")


class FakeKwriteconfig:
    """kwriteconfig6 writing into the fixture's ~/.config, as the real one does."""

    def __init__(self, config_home: Path):
        self.config_home = config_home

    def __call__(self, argv):
        args = list(argv[1:])
        opts, value, delete = {}, None, False
        while args:
            a = args.pop(0)
            if a in ("--file", "--group", "--key", "--type"):
                opts[a] = args.pop(0)
            elif a == "--notify":
                continue
            elif a == "--delete":
                delete = True
            else:
                value = a
        path = self.config_home / opts["--file"]
        groups = ini.parse(path.read_text() if path.exists() else "", kde=True)
        groups.pop((), None)
        g = groups.setdefault((opts["--group"],), {})
        key = opts["--key"]
        g.pop(key, None)                    # KConfig reads and writes the key with its [$e] mark as the same key
        g.pop(key + "[$e]", None)
        if not delete and opts.get("--type") == "path":
            home = str(self.config_home.parent)     # as kwriteconfig6 does (tested): $HOME for the home folder at the start
            g[key + "[$e]"] = "$HOME" + value[len(home):] if value.startswith(home + "/") else value
        elif not delete:
            g[key] = value
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(f"[{']['.join(k)}]\n" + "".join(f"{a}={b}\n" for a, b in v.items()) + "\n"
                                for k, v in groups.items()))
        return OK


class FakeNmcli:
    """nmcli's saved connections, printed as the real one does (NetworkManager 1.46 to 1.58): one line per setting asked
    for, in the order asked, and none at all for a setting the profile doesn't have (an open network has no
    802-11-wireless-security); `-t -f` labels each, `-g` doesn't. A name's own newlines come out as they are (1.58)."""
    # what the real one prints for a setting every profile of the kind has, when nothing set it
    DEFAULTS = {"connection.autoconnect": "yes", "802-11-wireless.hidden": "no", "connection.timestamp": "0"}

    def __init__(self, connections: dict[str, dict[str, str]]):
        self.connections = connections          # uuid -> {"type": ..., "connection.id": ..., prop: value}

    def value(self, uuid: str, field: str) -> str | None:
        c = self.connections[uuid]
        if field == "connection.uuid":
            return uuid
        if field.startswith("802-11-wireless-security.") and not any(k.startswith("802-11-wireless-security.") for k in c):
            return None
        return c.get(field, self.DEFAULTS.get(field, ""))

    def __call__(self, argv):
        a = list(argv[1:])
        if a[:4] == ["-t", "-f", "UUID,TYPE", "connection"]:
            return CommandResult(argv, 0, "".join(f"{u}:{c['type']}\n" for u, c in self.connections.items()))
        labelled = a[:2] == ["-t", "-f"]
        if labelled or a[0] == "-g":
            fields, rest = (a[2], a[3:]) if labelled else (a[1], a[2:])
            if rest[:2] != ["connection", "show"] or len(rest) != 3:
                return fail("bad nmcli call")
            if rest[2] not in self.connections:
                return CommandResult(argv, 10, "", f"Error: {rest[2]} - no such connection profile.\n")
            shown = [(f, self.value(rest[2], f)) for f in fields.split(",")]
            return CommandResult(argv, 0, "".join((f"{f}:" if labelled else "") + v + "\n" for f, v in shown if v is not None))
        if a[:2] == ["connection", "modify"]:
            self.connections[a[2]][a[3]] = a[4]
            return OK
        return fail("bad nmcli call")


class FakeBluetoothctl:
    def __init__(self, powered="yes", discoverable="no", alias="laptop", name="laptop"):
        self.state = {"Powered": powered, "Discoverable": discoverable, "Alias": alias, "Name": name}

    def __call__(self, argv):
        cmd = argv[1]
        if cmd == "show":
            return CommandResult(argv, 0, "Controller 00:11:22:33:44:55 (public)\n" +
                                 "".join(f"\t{k}: {v}\n" for k, v in self.state.items()))
        if cmd in ("discoverable", "power"):
            self.state["Discoverable" if cmd == "discoverable" else "Powered"] = "yes" if argv[2] == "on" else "no"
            return OK
        if cmd == "system-alias":
            self.state["Alias"] = argv[2]
            return OK
        if cmd == "reset-alias":
            self.state["Alias"] = self.state["Name"]
            return OK
        return fail("bad bluetoothctl call")


def recorder(calls: list):
    """For commands with no state worth faking (pkill, systemctl, zeitgeist-daemon)."""
    def run(argv):
        calls.append(argv)
        return OK
    return run


class FakeSystem:
    """systemctl, ufw, journalctl and sshd, as the helper (helper.RUN) and the app (host.run, via
    `handler`) both call them, sharing one state."""

    def __init__(self, units=None, ufw_active=False, sshd_ok=True):
        self.units = {u: list(v) for u, v in (units or {}).items()}       # unit -> [enabled, active]
        self.ufw_active, self.ufw_rules, self.sshd_ok = ufw_active, [], sshd_ok
        self.calls = []
        self.mounted, self.busy = set(), set()        # mount units mounted; those that can't unmount (busy)
        self.linked = set()                           # unit files linked in with `systemctl enable /path`
        self.loads = True                             # whether firewalld, started, can use its settings
        # what every computer with systemd runs, and nothing here turns on or off: there without being listed in `units`
        self.always = {"systemd-journald.service", "systemd-logind.service"}

    def __call__(self, argv):
        self.calls.append(list(argv))
        a = list(argv)
        if a[0] == "snapper":                          # its clean-up: nothing to delete in a fixture
            return 0, "", ""
        if a == ["firewall-cmd", "--state"]:
            on = self.units.get("firewalld.service", ["", ""])[1] == "active"
            return (0, "running\n", "") if on and self.loads else (251, "", "failed\n") if on else (252, "", "not running\n")
        if a[0] == "systemctl":
            verb, unit = a[1], a[-1]
            if verb == "daemon-reload":
                return 0, "", ""
            if verb == "enable" and unit.startswith("/"):
                # `systemctl enable /path/x.mount`: links the file in, then enables it
                name = unit.rsplit("/", 1)[1]
                self.units[name] = ["enabled", "inactive"]
                self.linked.add(name)
                return 0, "", ""
            if verb == "disable" and unit in self.linked:
                del self.units[unit]                    # disable undoes the link too
                self.linked.discard(unit)
                return 0, "", ""
            if unit.endswith(".mount") and verb in ("enable", "disable"):
                # a mount unit the helper wrote: --now mounts (enable) or unmounts (disable) it
                u = self.units.setdefault(unit, ["disabled", "inactive"])
                u[0] = verb + "d"
                if "--now" in a and verb == "enable":
                    u[1] = "active"
                    self.mounted.add(unit)
                elif "--now" in a:
                    if unit in self.busy:
                        return 1, "", f"Job for {unit} failed: umount: target is busy."
                    u[1] = "inactive"
                    self.mounted.discard(unit)
                return 0, "", ""
            if verb == "show":
                return 0, "loaded\n" if unit in self.units else "not-found\n", ""
            names = [x for x in a[2:] if not x.startswith("--")]      # systemctl takes several units in one call
            if verb in ("mask", "unmask"):
                # masked: a link to /dev/null that nothing can start; unmasked, what its install links say (disabled,
                # as the helper disables before it masks)
                for n in names:
                    if n in self.units:
                        self.units[n][0] = "masked" if verb == "mask" else "disabled"
                return 0, "", ""
            if verb in ("enable", "disable", "start", "stop") and len(names) > 1 or "--now" in a:
                missing = [n for n in names if n not in self.units]
                if missing:
                    return 5, "", f"Unit {missing[0]} not loaded."
                for n in names:
                    u = self.units[n]
                    if verb in ("enable", "disable"):
                        u[0] = verb + "d"
                        if "--now" in a:
                            u[1] = "active" if verb == "enable" else "inactive"
                    else:
                        u[1] = "active" if verb == "start" else "inactive"
                return 0, "", ""
            if unit in self.always - set(self.units) and verb in ("restart", "kill"):
                return 0, "", ""
            if unit not in self.units:
                return 5, "", f"Unit {unit} not loaded."
            u = self.units[unit]
            if verb == "is-enabled":
                return (0 if u[0] == "enabled" else 1), u[0] + "\n", ""
            if verb == "is-active":
                return (0 if u[1] == "active" else 3), u[1] + "\n", ""
            if verb in ("enable", "disable"):
                u[0] = verb + "d"
            elif verb in ("start", "stop"):
                u[1] = "active" if verb == "start" else "inactive"
            return 0, "", ""
        if a[0] == "ufw":
            if a[1] == "status":
                return 0, f"Status: {'active' if self.ufw_active else 'inactive'}\n", ""
            if a[1:] == ["show", "added"]:
                from daprivacyscanner import helper
                if self.ufw_rules:
                    ufw_files(helper.ROOT, [f"ufw allow {r}" for r in self.ufw_rules])
                return 0, "Added user rules (see 'ufw status' for running firewall):\n" + ("".join(
                    f"ufw allow {r}\n" for r in self.ufw_rules) or "(None)\n"), ""
            if a[1] == "allow":
                self.ufw_rules.append(a[2])
                return 0, "Rules updated\n", ""
            if a[1:3] == ["delete", "allow"]:
                self.ufw_rules.remove(a[3])
                return 0, "Rule deleted\n", ""
            if a[1:] == ["--force", "enable"]:
                self.ufw_active = True
                return 0, "", ""
            if a[1:] == ["--force", "disable"]:
                self.ufw_active = False
                return 0, "", ""
        if a[0] == "journalctl":
            # on stderr, a line for each folder, as journalctl writes them
            return 0, "", ("Vacuuming done, freed 0B of archived journals from /var/log/journal.\n"
                           "Vacuuming done, freed 120.0M of archived journals from /var/log/journal/0123456789abcdef.\n"
                           "Vacuuming done, freed 0B of archived journals from /run/log/journal.\n")
        if a[0] == "sshd":
            return (0, "", "") if self.sshd_ok else (255, "", "line 3: Bad configuration option")
        return 127, "", f"{a[0]}: not found"

    def handler(self, argv):
        code, out, err = self(argv)
        return CommandResult(tuple(argv), code, out, err)

    def mounts(self, monkeypatch, root):
        """The helper's own mount(2) and umount2(2) for its folders in memory (it mounts through the folder it opened,
        /proc/self/fd/N, and unmounts through the one above it): the mount table under `root` changes as the kernel's
        would, and the unit of that path is mounted (systemd takes the mount up as it)."""
        import errno
        import os

        from daprivacyscanner import helper
        base = os.path.realpath(root)

        def logical(target):
            return os.path.realpath(target)[len(base):]

        def mount(target, flags, options):
            path = logical(target)
            os.makedirs(os.path.join(base, "proc"), exist_ok=True)
            with open(os.path.join(base, "proc/mounts"), "a") as f:
                f.write(f"tmpfs {path} tmpfs rw,{options} 0 0\n")
            name = helper.unit_name(path)
            self.mounted.add(name)
            self.units.setdefault(name, ["disabled", "inactive"])[1] = "active"
            self.mount_calls.append((path, flags, options))
            return 0

        def umount(target, flags=8):
            path = logical(target)
            name = helper.unit_name(path)
            self.umount_calls.append((path, flags))
            if name in self.busy and not flags & 2:
                return errno.EBUSY
            p = os.path.join(base, "proc/mounts")
            lines = open(p).read().splitlines() if os.path.exists(p) else []
            with open(p, "w") as f:
                f.writelines(ln + "\n" for ln in lines if ln.split()[1:2] != [path])
            self.mounted.discard(name)
            if name in self.units:
                self.units[name][1] = "inactive"
            return 0
        self.mount_calls, self.umount_calls = [], []
        monkeypatch.setattr(helper, "MOUNT", mount)
        monkeypatch.setattr(helper, "UMOUNT", umount)
        return self


def mountinfo(root, uid=None):
    """/proc/self/mountinfo beside the fixture's /proc/mounts, as the kernel has both: each mount with its number, the one it
    is on (the last at its folder or above it) and a device of its own. The app's RAM disks (~/RAMDisk, ~/TempBrowser)
    with what the helper mounts them with. Again after each change to /proc/mounts."""
    import os
    from pathlib import Path
    root, uid = Path(root), os.getuid() if uid is None else uid
    lines, table = [ln.split() for ln in (root / "proc/mounts").read_text().splitlines()], []
    if not any(f[1] == "/" for f in lines):
        lines.insert(0, "/dev/sda2 / ext4 rw 0 0".split())
    out = []
    for n, (source, point, fstype, options, *_) in enumerate(lines, 30):
        above = [i for i, p in table if p == point or p == "/" or point.startswith(p + "/")]
        own = [o for o in options.split(",") if o in ("rw", "ro", "nosuid", "nodev", "noexec")]
        rest = [o for o in options.split(",") if o not in own or o == "rw"]
        if fstype == "tmpfs" and point.rsplit("/", 1)[-1] in ("RAMDisk", "TempBrowser"):
            rest = [o for o in rest if not o.startswith(("mode=", "uid="))] + ["mode=700", f"uid={uid}"]
        out.append(f"{n} {above[-1] if above else 1} 0:{n} / {point} {','.join(own) or 'rw'} shared:{n} - {fstype} {source} "
                   f"{','.join(rest)}\n")
        table.append((n, point))
    (root / "proc/self").mkdir(exist_ok=True)
    (root / "proc/self/mountinfo").write_text("".join(out))


class FakeUserSystemctl:
    """`systemctl --user` for the units of the user's own session: show, is-enabled, is-active, enable and disable with or without --now, start, stop.
    `active`: how one runs, where that isn't what it being enabled says."""

    def __init__(self, units: dict[str, str] | None = None, active: dict[str, str] | None = None):
        self.units = dict(units or {})              # unit -> "enabled" | "disabled" | ...
        self.active = {u: "active" if s == "enabled" else "inactive" for u, s in self.units.items()} | dict(active or {})
        self.until_logout = {u for u, s in self.units.items() if s == "enabled-runtime"}     # (a link of its own, which `disable` leaves)
        self.calls = []

    def __call__(self, argv):
        a = list(argv)
        self.calls.append(a)
        if a[1] != "--user":
            return fail("not a user call")
        verb, unit = a[2], a[-1]
        if verb == "show":
            return CommandResult(argv, 0, "loaded\n" if unit in self.units else "not-found\n")
        if unit not in self.units:
            return CommandResult(argv, 1, "", f"Unit {unit} not found.")
        if verb == "is-enabled":
            return CommandResult(argv, 0 if self.units[unit] == "enabled" else 1, self.units[unit] + "\n")
        if verb == "is-active":
            return CommandResult(argv, 0 if self.active[unit] == "active" else 3, self.active[unit] + "\n")
        if "--runtime" in a:                        # (`disable --runtime`: that link goes, and the lasting one stays)
            self.until_logout.discard(unit)
            self.units[unit] = "disabled" if self.units[unit] == "enabled-runtime" else self.units[unit]
        elif verb == "disable" and unit in self.until_logout:
            self.units[unit] = "enabled-runtime"
        elif verb in ("enable", "disable"):
            self.units[unit] = verb + "d"
        if verb in ("start", "stop") or "--now" in a:
            self.active[unit] = "active" if verb in ("start", "enable") else "inactive"
        if verb in ("enable", "disable", "start", "stop"):
            return OK
        return fail("bad systemctl --user call")


# Plasma 6's applets file as plasmashell writes it (modelled on Plasma 6.7.5's): a panel with a system tray,
# whose Clipboard entry (Klipper) is on
APPLETSRC_6 = """[Containments][23]
formfactor=2
location=4
plugin=org.kde.panel

[Containments][23][Applets][24]
plugin=org.kde.plasma.kickoff

[Containments][23][Applets][28]
immutability=1
plugin=org.kde.plasma.systemtray

[Containments][23][Applets][28][Applets][29]
immutability=1
plugin=org.kde.kdeconnect

[Containments][23][Applets][28][Applets][31]
immutability=1
plugin=org.kde.plasma.clipboard

[Containments][23][Applets][28][General]
extraItems=org.kde.kscreen,org.kde.plasma.battery,org.kde.plasma.clipboard,org.kde.plasma.volume
knownItems=org.kde.kscreen,org.kde.plasma.battery,org.kde.plasma.clipboard,org.kde.plasma.volume
"""


class FakePlasmaShell:
    """qdbus6 against Plasma 6, as it behaved on Plasma 6.7.5: evaluateScript runs desktop.tray_script(), which
    takes the entry out of the tray's extraItems and removes its applet under the tray (or puts both back) and
    prints ok:ID; Klipper's clearClipboardHistory empties its history and deletes its data/ files (its database
    stays). Nothing answers when Plasma isn't running."""

    def __init__(self, config_home: Path, data_home: Path, running: bool = True):
        self.appletsrc = config_home / "plasma-org.kde.plasma.desktop-appletsrc"
        self.klipper = data_home / "klipper"
        self.running = running
        self.cleared = 0

    def __call__(self, argv):
        if not self.running:
            return fail("Service 'org.kde.plasmashell' does not exist.")
        method, args = argv[3], argv[4:]
        if method == "org.kde.klipper.klipper.clearClipboardHistory":
            self.cleared += 1
            for f in (self.klipper / "data").rglob("*"):
                if f.is_file():
                    f.unlink()
            return OK
        if method != "org.kde.PlasmaShell.evaluateScript":
            return fail("No such method")
        script = args[0]
        plugin = re.search(r'var P="([^"]+)"', script).group(1)
        on = "ON=true" in script
        ids = re.findall(r'"(\d+)"', re.search(r"IDS=\[([^\]]*)\]", script).group(1))
        text = self.appletsrc.read_text()
        for tray in ids:
            def items(m):
                listed = [x for x in m.group(2).split(",") if x and x != plugin] + ([plugin] if on else [])
                return m.group(1) + ",".join(listed)
            text = re.sub(rf"(\[Containments\]\[\d+\]\[Applets\]\[{tray}\]\[General\]\n(?:.*\n)*?extraItems=)(.*)",
                          items, text)
            text = re.sub(rf"\[Containments\]\[\d+\]\[Applets\]\[{tray}\]\[Applets\]\[\d+\]\n(?:[^\[\n].*\n)*?"
                          rf"plugin={re.escape(plugin)}\n\n?", "", text)
            if on:
                panel = re.search(rf"\[Containments\]\[(\d+)\]\[Applets\]\[{tray}\]\n", text).group(1)
                text += f"\n[Containments][{panel}][Applets][{tray}][Applets][90]\nplugin={plugin}\n"
        self.appletsrc.write_text(text)
        return CommandResult(argv, 0, " ".join(f"ok:{t}" for t in ids) + "\n")
