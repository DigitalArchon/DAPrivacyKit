"""Entry point: start the local server and open the desktop window, or run a scan from the
terminal (--scan). The app always runs as the user; root work goes through a small polkit
helper (docs/TECHNICAL.md, design rule 3)."""

from __future__ import annotations

import argparse
import contextlib
import os
import secrets
import shlex
import signal
import socket
import subprocess
import sys
import threading
import time

from pathlib import Path
from typing import Callable

import uvicorn

from . import about, catalogue, recentguard
from .hostenv import host_env, set_for_self
from .model import STATUS_WORD
from .launch import scan_command, systemd_exec  # noqa: F401 - the timer, units and right-click entries use them
from .server import create_app

WEBKIT_INSTALL = ("Ubuntu, Mint, Debian: sudo apt install gir1.2-webkit2-4.1 · Fedora: sudo dnf install webkit2gtk4.1 · "
                  "Arch: sudo pacman -Syu webkit2gtk-4.1 · openSUSE: sudo zypper install typelib-1_0-WebKit2-4_1")
HELPER_NOTE = ("The administrator helper isn't installed, so nothing runs as administrator: scans leave out what "
               "needs it, and fixes that need it can't be applied. Install it once, from the app, or with: "
               "daprivacyscanner --install-helper (that password prompt names /usr/bin/python3, which runs this "
               "version's helper to install it)")
TIMER_UNIT = "daprivacyscanner-scan"
SERVER_START_WAIT = 30.0        # seconds the app waits for its own server to start
SERVER_STOP_WAIT = 3.0          # and, once Quit in the page has run (--browser), for it to stop


def _listen(port: int = 0) -> socket.socket:
    """The server's socket on 127.0.0.1, bound and listening, handed to uvicorn as it is: a port picked, closed and
    bound again by uvicorn could be taken by another program in between, which would then get the page's requests
    (the launch token among them)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)    # a fixed --port again soon after a quit
        s.bind(("127.0.0.1", port))
        s.listen(128)
    except OSError:
        s.close()
        raise
    return s


def launcher_file(url: str) -> Path:
    """A page that opens `url` (with the launch token), in a folder of this account's alone, readable by it alone:
    what --browser hands the browser in place of the link, so the token is never on a command line (xdg-open's, the
    browser's), where every account can read it (/proc/*/cmdline), as Jupyter does. In $XDG_RUNTIME_DIR, else a
    private folder in /tmp. Removed once the link has been used, and at quit."""
    import html
    import tempfile
    runtime = os.environ.get("XDG_RUNTIME_DIR") or ""
    folder = None
    if runtime and os.path.isdir(runtime):
        folder = os.path.join(runtime, "daprivacyscanner")
        try:
            os.mkdir(folder, 0o700)
        except FileExistsError:
            pass
        st = os.lstat(folder)
        if not os.path.isdir(folder) or os.path.islink(folder) or st.st_uid != os.getuid():
            folder = None
        elif st.st_mode & 0o077:
            os.chmod(folder, 0o700)
    if folder is None:
        folder = tempfile.mkdtemp(prefix="daprivacyscanner-")         # 0700, a name nobody could take first
    name = os.path.join(folder, f"open-{os.getpid()}-{secrets.token_hex(4)}.html")
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    link = html.escape(url, quote=True)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write('<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><meta name="referrer" content="no-referrer">'
                f'<meta http-equiv="refresh" content="0;url={link}"><title>DA Privacy Kit</title></head>\n'
                f'<body><p>Opening DA Privacy Kit… If it doesn\'t open, <a href="{link}">open it here</a> (it works '
                'once).</p></body></html>\n')
    return Path(name)


HOST_TYPELIB_DIRS = ("/usr/lib64/girepository-1.0", "/usr/lib/x86_64-linux-gnu/girepository-1.0",
                     "/usr/lib/girepository-1.0")


def _bundled_girepository() -> None:
    """Fill gaps in the host's GObject introspection, from copies bundled in the AppImage (outside
    it there are none, and this does nothing). The host's own always win:
    - PyGObject is built against girepository-2.0, which Fedora and Arch ship inside GLib but
      Debian and Ubuntu package separately (libgirepository-2.0-0) and don't always install. If
      the host has none, the bundled copy is loaded under the same soname, so PyGObject's import
      finds it already loaded.
    - GTK's typelibs refer to base ones (xlib, cairo, freetype, ...) that Arch ships separately
      (gobject-introspection-runtime). Only those the host lacks are added to the search path,
      for this process only (programs it runs get the original, see hostenv)."""
    import ctypes

    fallback = Path(sys.executable).resolve().parents[2] / "lib/girepository-fallback"
    if not fallback.is_dir():
        return
    try:
        ctypes.CDLL("libgirepository-2.0.so.0")
    except OSError:
        ctypes.CDLL(str(fallback / "libgirepository-2.0.so.0"), mode=ctypes.RTLD_GLOBAL)
    missing = [str(d) for d in sorted((fallback / "typelibs").glob("*"))
               if not any(os.path.exists(f"{h}/{d.name}.typelib") for h in HOST_TYPELIB_DIRS)]
    if missing:
        current = os.environ.get("GI_TYPELIB_PATH")
        set_for_self("GI_TYPELIB_PATH", ":".join(missing + ([current] if current else [])))


def window_problem() -> str | None:
    """Why the app window can't open here (no WebKitGTK, no display), or None if it can."""
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return "There is no graphical display."
    try:
        _bundled_girepository()
        import importlib

        import gi

        gi.require_version("Gtk", "3.0")
        gi.require_version("WebKit2", "4.1")
        for lib in ("Gtk", "WebKit2"):                 # loading them is the test
            importlib.import_module(f"gi.repository.{lib}")
    except Exception as e:  # noqa: BLE001 - a missing typelib, an old GLib, a broken install: all mean "no window"
        return f"The app window needs WebKitGTK 4.1, which isn't installed ({e}). Install it ({WEBKIT_INSTALL})"
    return None


# What running in the user's own browser gives away, said wherever the app does it or offers to
BROWSER_EXPOSES = ("In your web browser the page, with your findings, file names and whatever the tools show, can be read "
                   "by any browser extension allowed on all sites, and the browser may spell-check what you type with "
                   "an online service, sync its history, or keep what is typed in its session files. It keeps the "
                   "page's access key in those files too while the app runs: only programs of your own account can use "
                   "it (the app answers no other account), and it is worthless once the app has quit.")


def refuse_without_window(problem: str) -> int:
    """The app window can't open: say why and how to fix it, in a desktop dialog when started from the menu
    (nobody sees stderr then), and stop. It never opens in the browser unasked (BROWSER_EXPOSES)."""
    return show_error(f"{problem.rstrip('.')}.\n\nDA Privacy Kit doesn't open in your web browser by itself. "
                      f"{BROWSER_EXPOSES} If you accept that, start it with: daprivacyscanner --browser")


def show_error(text: str, detail: str = "") -> int:
    """Says `text` on stderr in a terminal and, when started from the menu, in a desktop dialog only: stderr is then
    the journal or ~/.xsession-errors, kept on the disk, and the text can name a Box (a downloaded file's name).
    Only when no dialog could show it does it go to stderr there. `detail` (what a program printed, which can name
    anything) goes to a terminal or a dialog, never to stderr from the menu. Returns the exit status for it (2)."""
    import shutil
    import subprocess

    from .hostenv import as_host

    def to_stderr(said: str) -> int:
        try:
            print(said, file=sys.stderr)
        except OSError:                             # closed (a pipe whose reader has gone): nothing more to do
            pass
        return 2
    whole = f"{text}\n\n{detail}" if detail else text
    if sys.stderr.isatty():
        return to_stderr(whole)
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return to_stderr(text)
    dialogs = [["zenity", "--error", "--title=DA Privacy Kit", "--no-markup", "--width=520", f"--text={whole}"],
               ["kdialog", "--title", "DA Privacy Kit", "--error", whole]]
    if "kde" in os.environ.get("XDG_CURRENT_DESKTOP", "").lower():
        dialogs.reverse()                          # the desktop's own first
    for argv in dialogs:
        if shutil.which(argv[0]):
            with as_host():
                shown = subprocess.run(argv, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode
            # closed by its button (0) or its window (1): it was read. Anything else and the program didn't work
            # (seen on CachyOS: a zenity that couldn't load its libraries, exit status 127): try the other one
            if shown in (0, 1):
                return 2
    return to_stderr(text)                          # no dialog could show it: stderr is all there is


def dry_run(cat, check_id: str, host=None) -> int:
    """Print the plans fixes would follow on this machine, and the steps of guided fixes
    (docs/TECHNICAL.md, design rule 7). Changes nothing; runs without root, so system checks may be partial. An online
    test's guide is built from its result in the saved last report (the test isn't run), when it ran."""
    from .catalogue import Scope
    from .guide import Guide
    from .history import LastReport
    from .host import Host
    from .paths import PathResolver
    from .runner import Runner

    host = host or Host.local()
    runner = Runner(cat, host)
    saved = None

    def stored(cid: str) -> dict | None:
        nonlocal saved
        if cat[cid].scope is not Scope.ONLINE:
            return None
        if saved is None:
            saved = LastReport(PathResolver(host.home, host.environ)).load(set(cat.checks)) or {}
        return (saved.get("results") or {}).get(cid)
    if check_id == "easy":
        items = runner.plan_easy()
        if not items:
            print("No Easy fixes apply here now.")
        covered = Runner.merge_shared_easy(items, lambda cid: cat[cid].title)
        for result, plans in items:
            spec = cat[result.id]
            print(f"Easy fix for {result.id}: {spec.title}" + (f"\n  What it costs: {spec.easy.cost}" if spec.easy.cost else ""))
            if result.id in covered:
                print(f"    The same change as “{covered[result.id]}”: applying that one deals with this too.")
            for plan in plans:
                print(plan.dry_run("    "))
            print()
        return 0
    if check_id == "all":
        ids = [k for k, r in runner.scan().results.items() if r.fixable]
    elif check_id in cat.checks:
        ids = [check_id]
    else:
        print(f"No check {check_id}", file=sys.stderr)
        return 2
    for cid in ids:
        kept = stored(cid)
        result, plan = runner.plan_fix(cid, stored=kept)
        if plan is None and kept is None and cat[cid].scope is Scope.ONLINE:
            print(f"{cid}: an online test; its guide is built from its last result, and it hasn't run yet "
                  "(the app's Online tests, or daprivacyscanner --online)\n")
        elif plan is None:
            print(f"{cid}: can't be fixed automatically here ({STATUS_WORD[result.status.value].lower()}: {result.summary})"
                  + (f"\n  {result.no_fix}" if result.no_fix else "") + "\n")
        elif isinstance(plan, Guide):
            print(plan.dry_run(), end="\n\n")
        else:
            print(plan.dry_run() if not plan.empty or plan.blockers else f"{cid}: nothing to change", end="\n\n")
    return 0


def scan_cli(cat, as_json: bool, notify: bool, admin: bool, quiet: bool, redact: bool, scheduled: bool = False) -> int:
    """A read-only scan from the terminal. Exit status: 0 nothing found, 1 findings, 2 couldn't
    scan. With --notify, a desktop notification when there are findings new since the last scan, or
    worse (a warning then, failing now)."""
    from . import report as report_mod
    from .history import Accepted, Baseline, LastReport, hidden
    from .host import Host, Unreadable
    from .paths import PathResolver
    from .privileged import HelperUnavailable, PkexecHelper
    from .runner import Runner
    from .undo import UndoLog

    host = Host.local()
    helper = None
    if admin:
        try:
            helper = host.privileged = PkexecHelper.start()
        except HelperUnavailable as e:             # declined, or the helper not installed (it says how)
            print(f"Scanning without administrator access: {e}", file=sys.stderr)
    try:
        report = Runner(cat, host).scan().to_dict()
    finally:
        if helper is not None:
            helper.close()
    paths = PathResolver(host.home, host.environ)
    changes = Baseline(paths).record(report)
    report["changes"] = changes
    # the online tests' results are kept from the last report, as a scan in the window keeps them: they run only when
    # the user starts them, and a scheduled scan dropped them (the app then opened without them, their guides saying
    # to run the test first)
    old = LastReport(paths).load(set(cat.checks))
    if old is not None:
        for cid, r in old["results"].items():
            if cat[cid].scope.value == "online":
                report["results"][cid] = r
                report["modifiers"][cid] = old["modifiers"].get(cid, [])
        if old.get("online"):
            report["online"] = old["online"]
    accepted = Accepted(paths).all()
    results = report["results"]
    started = time.time()
    log = UndoLog.for_user(paths)
    log.expire_backups()                            # backups kept only for a while (known_hosts'): scheduled scans too
    log.bring_up_to_date()                          # what an older version left in it: names, commands that delete more
    report["undone"] = log.undone(results, accepted, host)
    LastReport(paths).save(report)                   # the app opens on this scan next time
    findings = [cid for cid, r in results.items() if r["is_finding"] and not hidden(accepted, cid, r)]
    if not quiet:
        try:
            print(report_mod.export(report, cat, "json" if as_json else "text", host, redact, accepted))
            if changes and not as_json:
                fresh_items = sum(len(v) for v in (changes.get("new_items") or {}).values())
                # nothing the user accepted (and that is still hidden), as on the page
                shown = lambda ids: [c for c in ids if not hidden(accepted, c, results.get(c) or {})]  # noqa: E731
                print(f"Since the last scan: {len(shown(changes['new']))} new, {len(shown(changes['resolved']))} resolved, "
                      f"{len(shown(c['id'] for c in changes['changed']))} changed in severity"
                      + (f", {fresh_items} new in what starts by itself." if fresh_items else "."))
                unchecked = shown(u["id"] for u in changes["unchecked"])
                if unchecked:                         # a problem before, not checked now: never "resolved"
                    n = len(unchecked)
                    print(f"{n} problem{'s' if n > 1 else ''} from an earlier scan couldn't be checked this time "
                          "(not resolved): see \"Couldn't be checked\".")
            sys.stdout.flush()                        # so a closed pipe shows up here, not at exit
        except BrokenPipeError:                       # piped into head or less and closed early
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    # Notifications count and never name, not even a finding's title ("Passwordless sudo"): the lock screen can
    # show them to whoever holds the computer, and a notification daemon's history can keep them on the disk
    fresh = [u for u in report["undone"] if u["undone_since"] >= started]
    if notify and fresh:                              # louder than anything else: a fix the user made was undone
        host.run("notify-send", "--app-name=DA Privacy Kit", "--icon=dialog-warning", "--urgency=critical",
                 f"DA Privacy Kit: {len(fresh)} fix{'es' if len(fresh) > 1 else ''} undone",
                 "Something changed back what you fixed. Open the app to see which, and to fix it again.")
    if notify and changes:
        new = [c for c in changes["new"] if results[c]["is_finding"] and not hidden(accepted, c, results[c])]
        # accepted findings whose severity has just risen above the one they were accepted at
        again = [c["id"] for c in changes["changed"] if c["id"] in accepted
                 and isinstance(accepted[c["id"]].get("severity"), int) and c["from"] <= accepted[c["id"]]["severity"] < c["to"]]
        # findings that got worse: a warning before (thumbnails on disk), failing now and more severe
        # (thumbnails of deleted pictures). Not every rise: a context such as the VPN being off moves
        # severities up and down without the problem changing
        worse = [c["id"] for c in changes["changed"] if c["id"] not in accepted and c.get("was") == "warn"
                 and c.get("now") == "fail" and c["to"] > c["from"] and results[c["id"]]["is_finding"]]
        if new or again or worse:
            parts = [f"{len(new)} new finding{'s' if len(new) > 1 else ''}"] if new else []
            if worse:
                parts.append(f"{len(worse)} finding{'s' if len(worse) > 1 else ''} got worse")
            if again:
                parts.append(f"{len(again)} accepted finding{'s' if len(again) > 1 else ''} rose in severity")
            host.run("notify-send", "--app-name=DA Privacy Kit", "--icon=security-medium",
                     f"DA Privacy Kit: {', '.join(parts)}", "Open the app to see which.")
    new_items = (changes or {}).get("new_items") or {}
    if notify and new_items:                          # an inventory (what starts at login) has new entries
        # counts only, never the names: a notification daemon's history can keep them on the disk (Xfce's
        # notifyd logs to ~/.cache), and the lock screen can show them
        names = [i for items in new_items.values() for i in items]
        titles = ", ".join(cat[c].title.lower() for c in new_items if c in cat.checks)   # the inventory's own title
        unread = ", or not readable until now" if (changes or {}).get("read_first") else ""
        host.run("notify-send", "--app-name=DA Privacy Kit", "--icon=security-medium",
                 f"DA Privacy Kit: {len(names)} new in {titles}",
                 f"{len(names)} new {'entry' if len(names) == 1 else 'entries'} since the last scan{unread}. Open the app to "
                 "see which: if you didn't add it, find out what it is.")
    if findings and notify and quiet and not scheduled:
        # Units generated by earlier versions already invoke --scan --notify --quiet.
        # Recognize their service cgroup without changing the exit status for a terminal scan.
        try:
            groups = (host.read_sys("/proc/self/cgroup") or "").splitlines()
        except (OSError, Unreadable):
            groups = []
        scheduled = any(f"{TIMER_UNIT}.service" in line.split("/") for line in groups)
    return 1 if findings and not scheduled else 0


def schedule(mode: str) -> int:
    """A systemd user timer that runs `daprivacyscanner --scan --notify --quiet` daily or weekly,
    or removes it (off). Written under ~/.config/systemd/user; nothing needs root."""
    import shutil
    import subprocess
    from pathlib import Path

    unit_dir = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "systemd" / "user"
    service, timer = unit_dir / f"{TIMER_UNIT}.service", unit_dir / f"{TIMER_UNIT}.timer"
    if not shutil.which("systemctl"):
        print("systemd's user manager isn't available here.", file=sys.stderr)
        return 2

    def ctl(*args: str) -> subprocess.CompletedProcess:
        """systemctl --user, given a minute: a user manager that doesn't answer is a failure (exit status 124, as
        timeout(1) says it), never a command that waits for ever."""
        from .host import run_process
        try:            # killed at its timeout, then waited for 2 s at most (subprocess.run waited with no limit)
            return run_process(["systemctl", "--user", *args], timeout=60, env=host_env())
        except subprocess.TimeoutExpired:
            return subprocess.CompletedProcess(["systemctl", "--user", *args], 124)
    made_mark = "# Folders made for this timer, removed with it while empty: "
    try:                                           # the folders an earlier --schedule made, kept across a new one
        earlier = [ln[len(made_mark):].strip() for ln in timer.read_text().splitlines() if ln.startswith(made_mark)]
    except OSError:
        earlier = []
    if mode == "off":
        made = earlier
        if timer.exists():                         # else systemctl's "Unit file ... does not exist" came first
            ctl("disable", "--now", f"{TIMER_UNIT}.timer")
        for p in (service, timer):
            p.unlink(missing_ok=True)
        ctl("daemon-reload")
        from .fix import remove_made_dirs
        notes = remove_made_dirs([d for d in made if d.startswith(str(unit_dir.parent))])
        print("Scheduled scans are off." + "".join(f"\n{n}." for n in notes))
        return 0
    from .tools.integration import command_problem
    program = scan_command()
    why = command_problem(program, "the timer")      # not there, or where another account could put its own program
    if why:
        print(f"Scans are not scheduled. {why}", file=sys.stderr)
        return 2
    command = systemd_exec(program + ["--scan", "--notify", "--quiet", "--scheduled"])
    wants = unit_dir / "timers.target.wants"
    had = {d for d in (unit_dir.parent, unit_dir, wants) if d.is_dir()}
    unit_dir.mkdir(parents=True, exist_ok=True)
    service.write_text("[Unit]\nDescription=DA Privacy Kit scan (read-only; notifies on new findings)\n\n"
                       f"[Service]\nType=oneshot\nExecStart={command}\nNice=10\n")
    timer.write_text(f"[Unit]\nDescription=Run a DA Privacy Kit scan {mode}\n\n[Timer]\nOnCalendar={mode}\n"
                     "Persistent=true\nRandomizedDelaySec=1h\n\n[Install]\nWantedBy=timers.target\n")
    ctl("daemon-reload")
    r = ctl("enable", "--now", f"{TIMER_UNIT}.timer")
    made = list(dict.fromkeys(earlier + [str(d) for d in (unit_dir.parent, unit_dir, wants) if d.is_dir() and d not in had]))
    if made:                                       # so that --schedule off removes them again
        with timer.open("a") as f:
            f.write("".join(f"{made_mark}{d}\n" for d in made))
    if r.returncode != 0:
        print(f"The timer was written ({timer}) but couldn't be turned on: systemctl --user enable --now "
              f"{TIMER_UNIT}.timer failed (exit status {r.returncode}). Scans are not scheduled.", file=sys.stderr)
        return r.returncode
    print(f"Scans run {mode} ({timer}, turned on with systemctl --user enable --now {TIMER_UNIT}.timer). They change "
          "nothing, and a desktop notification appears only when something needs you: a new finding, one that got "
          "worse, a fix that was undone, or something new that starts at login. "
          "`daprivacyscanner --schedule off` removes the timer.")
    return 0


def online_cli(cat, ids: str, yes: bool) -> int:
    """Run online tests from the terminal, after listing who each contacts and asking."""
    from . import online
    from .checks.online import online_checks
    from .host import Host
    from .paths import PathResolver
    from .runner import Runner

    host = Host.local()
    try:
        settings = online.load_settings(PathResolver(host.home, host.environ).config_home)
    except online.SettingsError as e:
        print(e, file=sys.stderr)
        return 2
    impl = online_checks()
    wanted = [s for s in cat if s.scope.value == "online" and (ids == "default" and s.id in online.DEFAULT_ON
                                                                or ids == "all" or s.id in ids.split(","))]
    if not wanted:
        print(f"No online tests match {ids!r}. They are: {', '.join(impl)}", file=sys.stderr)
        return 2
    print("These online tests contact other machines. Each one sees your IP address.\n")
    proxies = online.proxy_vars(host.environ)
    if proxies:
        print(f"Your proxy settings ({', '.join(proxies)}) are not used: the tests connect directly, so the hosts "
              "listed see this computer's own address, not the proxy's.\n")
    for s in wanted:
        on, why = online.DEFAULTS_WHY.get(s.id, (False, ""))
        print(f"  {s.id}: {s.title}\n    contacts: {'; '.join(impl[s.id](s).hosts(settings)) or 'nobody'}"
              f"\n    {'in' if on else 'not in'} the default set: {why}")
        if s.id in online.WITH_ADMIN:
            print(f"    with administrator access (the app's Online tests, not this command): {online.WITH_ADMIN[s.id]}")
    if not yes:
        if input("\nRun them? [y/N] ").strip().lower() not in ("y", "yes"):
            return 1
    print("\nRunning (without administrator access; the app can use it for the traffic test)...\n")
    report = Runner(cat, host, net=online.RealNet(), online=settings).scan_online([s.id for s in wanted])
    for cid, r in report.results.items():
        print(f"{cat[cid].title} ({cid}): {STATUS_WORD[r.status.value]} (severity {r.severity_text()}). {r.summary}")
        for e in r.evidence:
            print(f"    {e.label}: {e.value}" if e.value not in (None, "") else f"    {e.label}")
        for n in r.notes:
            print(f"    [{n.kind}] {n.title}: {n.text}")
        if r.is_finding:                            # what to do, as the report says it; the app's buttons are named
            print(f"    What to do: {' '.join(cat[cid].remedy.split())}")
        print()
    return 0


def install_helper_cli(uninstall: bool) -> int:
    from .privileged import HelperError, HelperUnavailable, install_helper

    print("Asking for administrator access…", flush=True)
    try:
        r = install_helper(uninstall)
    except (HelperUnavailable, HelperError) as e:
        print(f"Not {'removed' if uninstall else 'installed'}: {e}", file=sys.stderr)
        return 1
    if uninstall:
        print("Removed the helper and its polkit action. Changes it made are still recorded in "
              "/var/lib/daprivacyscanner/changes and can be reverted from the app.")
    else:
        print(f"Installed {r['installed']} and {r['policy']}: the password prompt now names DA Privacy Kit.")
    return 0


def export_cli(cat, path: str, redact: bool) -> int:
    """Everything the app keeps, to a new file readable by the user alone, as Save… writes it from the window
    (report.save): never over a file that is there (the next free name, "FILE (2)", instead), nor through a link, 0600
    whatever the umask. Before, it truncated whatever FILE was, followed a link there and kept an existing file's
    wider mode."""
    from . import report
    from .history import Accepted, LastReport
    from .host import Host
    from .paths import PathResolver
    from .undo import UndoLog

    full = os.path.abspath(os.path.expanduser(path))
    folder, name = os.path.realpath(os.path.dirname(full)), os.path.basename(full)
    if not name or path.endswith("/"):
        print(f"{path} is a folder: give the name of the file to write, in it.", file=sys.stderr)
        return 2
    if not os.path.isdir(folder):
        print(f"{os.path.dirname(full)} isn't a folder.", file=sys.stderr)
        return 2
    host = Host.local()
    paths = PathResolver(host.home, host.environ)
    last = LastReport(paths).load(set(cat.checks))
    text = report.export_all(last, cat, UndoLog.for_user(paths).entries(), Accepted(paths).all(),
                             "json" if name.endswith(".json") else "text", host, redact)
    try:
        written, mode = report.save(Path(folder), name, text + "\n")
    except OSError as e:
        print(f"It couldn't be written in {os.path.dirname(full)}: {e.strerror or e}.", file=sys.stderr)
        return 2
    shown = os.path.join(os.path.dirname(full), written)
    note = "" if written == name else f" ({name} is there already, so it went into a new file)"
    private = "" if not mode & 0o077 else (" That disk doesn't keep permissions, so other accounts on this computer "
                                           "can read the file.")
    print(f"Written to {shown}{note}" + (" (redacted)" if redact else "") + "." + private)
    return 0


def verify_cli(path: str, keys: list[str], checksum: str) -> int:
    """Verify a download from the terminal. Exit status: 0 verified, 1 anything less, 2 couldn't."""
    from .host import Host
    from .tools import verify as V
    from .tools.keys import DataError
    from .tools.pick import PathRefused, checked

    host = Host.local()
    try:
        target = checked(os.path.abspath(path) if not path.startswith("~") else path, host.home)
        key_files = [checked(os.path.abspath(k), host.home) for k in keys]
        unread = V.KeySet(host, (), key_files, use_keyring=False).problems      # a --key there that isn't a key
        if unread:
            print("\n".join(unread), file=sys.stderr)
            return 2
        v = V.verify(host, target, key_files, checksum, given=True)
    except (PathRefused, DataError, OSError) as e:
        print(e, file=sys.stderr)
        return 2
    print(v.text_report())
    return 0 if v.level == "verified" else 1


def box_cli(slug: str) -> int:
    """`--box NAME`: what a Box's menu entry runs. Starts the Box's app in its sandbox, stays until it has ended
    and records the run in numbers. No window of the app's own; a problem is said in a dialog."""
    from .host import Host
    from .tools import box, sandbox, trial

    box.end_when_told()                              # logout or shutdown: the run stopped and recorded, once
    host = Host.local()
    try:
        b = box.read(host, slug)
        if b is None:
            return show_error(f"There is no Box named {slug} here (or its settings can't be read). Set it up in DA "
                              "Privacy Kit: Tools → A Box for an app.")
        t = box.run_to_end(host, b)
    except (trial.TrialError, sandbox.SandboxError) as e:
        return show_error(str(e))
    except OSError as e:
        return show_error(f"The Box couldn't be started: {e.strerror or type(e).__name__}.")
    # a program that fails as it starts would otherwise just not appear, the launcher ending quietly (found in the
    # 2026-10-17 review: a Box whose program failed, exit status 0, nothing said)
    r = t.result or {}
    if r.get("failed") and r.get("seconds", 0) < box.FAILED_AT_ONCE:
        out = "\n".join(r.get("output") or [])
        return show_error(f"{b.name} couldn't start in its Box: it {r.get('ended') or 'ended with an error'}.",
                          f"What it printed last:\n{out}" if out else "")
    return 0


def outbox_cli() -> int:
    """What the Outbox's user unit runs: clean what is waiting in ~/Outbox, then say so. Its output goes to the
    journal, which most distributions keep on the disk: counts only there, as in its notification, never the names
    of the files the user is about to share. A terminal gets the names (someone ran it by hand)."""
    from .host import Host
    from .tools import metadata

    host = Host.local()
    tty = sys.stdout.isatty()

    def say(run) -> None:
        metadata.notify_outbox(host, run)
        if tty:
            for name in run.cleaned:
                print(f"cleaned: {name}")
            for name, why in run.not_cleaned:
                print(f"not cleaned: {name} ({why})")
            for name in run.both:
                print(f"still in ~/Outbox too, it couldn't be taken out: {name}")
        elif run.cleaned or run.not_cleaned:
            print(f"Outbox: {len(run.cleaned)} cleaned, {len(run.not_cleaned)} not cleaned." + (f" Still in ~/Outbox too: {len(run.both)}." if run.both else ""))
    try:
        run = metadata.run_outbox_settled(host)    # stays until what just landed has settled and is cleaned
    except Exception as e:  # noqa: BLE001 - its kind only: an error about a file names it (a path)
        why: BaseException = e
        if isinstance(e, metadata.OutboxFailed):    # what it did before is said too: those files are cleaned
            why = e.__cause__ or e
            say(e.run)
        if sys.stderr.isatty():
            raise
        print(f"The Outbox couldn't be emptied: {type(why).__name__}", file=sys.stderr)
        try:                                        # said, not left silent (a file's own trouble is caught per file)
            metadata.notify_outbox_failed(host)
        except Exception:  # noqa: BLE001
            pass
        return 1
    say(run)
    return 0


def apart(work: Callable[[], int]) -> int:
    """`work()` in a process of its own, and what it returns (or 1). Nothing ends a thread that waits in the kernel for a share that has gone, SIGKILL included, nor the process
    it is in, however little that has left to do: it is left behind, and this one ends. systemd starts a unit (the Outbox's, the scheduled scan's) again only once the one before is through, and waits for what is left in it no
    longer than its TimeoutStopSec, a few times over (integration.STOPS_SOON)."""
    sys.stdout.flush()
    sys.stderr.flush()
    hears, says = os.pipe()
    pid = os.fork()                                     # (no thread has been started yet)
    if not pid:
        code = 1
        try:
            os.close(hears)
            code = work()
        except BaseException:  # noqa: BLE001 - a process of this one's own: it ends here, whatever happens
            import traceback
            traceback.print_exc()
        finally:
            with contextlib.suppress(Exception):
                sys.stdout.flush()
                sys.stderr.flush()
            with contextlib.suppress(OSError):
                os.write(says, bytes([code & 0xff]))
            os._exit(code & 0xff)
    os.close(says)
    with os.fdopen(hears, "rb") as f:
        said = f.read(1)
    return said[0] if said else 1                     # (killed, without a word)


class CloseGuard:
    """Closing the window when that would leave ~/TempBrowser open, its files in it (a viewer View offline… opened, or
    another program, is using a file in it: browser.left_open_by), puts the close off, and the page asks (quit() in
    app.js, in a dialog of its own): Quit anyway closes the window through POST /api/quit (`go`). A browser still
    running isn't asked about: the panel says that it keeps ~/TempBrowser open. Put off only while the disk is open and
    this copy's (`closes_disk`: the mount table, cheap enough for GTK's thread); what keeps it open is looked for in a
    thread (`left_open`: /proc). The window closes all the same when it is closed again within AGAIN seconds, when the
    page can't ask, and when the session ends (SIGTERM, SIGHUP, Ctrl+C: `ending`, as it was)."""
    AGAIN = 20.0
    # the page's own function, run as it is (pywebview's evaluate_js would wrap it in an eval(), which the page's
    # Content-Security-Policy refuses): true once it is asking
    ASK = 'typeof quit === "function" && !!S.state ? (quit(), true) : false'

    def __init__(self, window, closes_disk: Callable[[], bool], left_open: Callable[[], list[str]]):
        self.window, self.closes_disk, self.left_open = window, closes_disk, left_open
        self.ending = False             # told to end by a signal
        self.going = False              # quitting: the page said so, or nothing keeps ~/TempBrowser open
        self.asked: float | None = None

    def closing(self) -> bool:
        """pywebview's closing event, in GTK's thread: False puts the close off."""
        now = time.monotonic()
        if self.ending or self.going or (self.asked is not None and now - self.asked < self.AGAIN):
            return True
        try:
            if not self.closes_disk():
                return True
        except Exception:  # noqa: BLE001 - never a reason the window can't close
            return True
        self.asked = now
        threading.Thread(target=self._ask, name="quit-question", daemon=True).start()
        return False

    ASK_WAIT = 5.0          # seconds the page has to say it is asking: one that hangs doesn't keep the window open

    def _ask(self) -> None:
        from .remote import in_time
        try:
            left = self.left_open()
        except Exception:  # noqa: BLE001
            left = []
        try:
            # pywebview's run_js waits for the page's answer with no limit: a page that hung put the close off for good
            asking = bool(left) and in_time(self.window.run_js, self.ASK, timeout=self.ASK_WAIT, name="quit-ask")
        except Exception:  # noqa: BLE001 - the page can't ask (or didn't answer in time): quit, as before
            asking = False
        if asking is not True:
            self.go()

    def go(self) -> None:
        """Quit: the window closes (the page's Quit anyway, or nothing keeps ~/TempBrowser open)."""
        self.going = True
        self.window.destroy()


def desktop_id() -> str:
    """The name the window identifies itself by (X11 WM_CLASS, Wayland app_id). Desktops find the
    window's icon by matching it to an installed .desktop file: KWin on Wayland only by exact file
    name, and a window that matches none gets the generic Wayland icon. AppImage integrators
    (AppImageLauncher, Gear Lever, ...) install our daprivacyscanner.desktop under a name of their
    own, so when running from an AppImage, use the name of the installed entry that launches this
    AppImage; otherwise "daprivacyscanner". As DAToolkit does."""
    appimage = os.environ.get("APPIMAGE")
    if not appimage:
        return "daprivacyscanner"
    target = os.path.realpath(appimage)
    data_home = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    dirs = [data_home] + (os.environ.get("XDG_DATA_DIRS") or "/usr/local/share:/usr/share").split(":")
    for base in dict.fromkeys(d for d in dirs if d):
        apps = Path(base) / "applications"
        try:
            entries = sorted(apps.rglob("*.desktop"))
        except OSError:
            continue
        for f in entries:
            try:
                lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            for line in lines:
                key, _, value = line.partition("=")
                key, value = key.strip(), value.strip()
                if key == "TryExec" and value:
                    program = value                       # a plain path
                elif key == "Exec" and value:
                    try:
                        program = shlex.split(value)[0]   # a command line, the path maybe quoted
                    except (ValueError, IndexError):
                        continue
                else:
                    continue
                if os.path.realpath(os.path.expanduser(program)) == target:
                    # a desktop-file id: the path under applications/, with "/" as "-"
                    return str(f.relative_to(apps))[:-len(".desktop")].replace("/", "-")
    return "daprivacyscanner"


def window_icon() -> str | None:
    """The icon file for the window itself (X11 shows it; Wayland takes the desktop entry's)."""
    appdir = os.environ.get("APPDIR")
    for path in ([Path(appdir) / "daprivacyscanner.png"] if appdir else []) + [Path(__file__).parent / "web" / "icon.svg"]:
        if not path.is_file():
            continue
        try:
            import gi
            gi.require_version("GdkPixbuf", "2.0")
            from gi.repository import GdkPixbuf
            GdkPixbuf.Pixbuf.new_from_file(str(path))    # GTK would refuse a file it can't load
            return str(path)
        except Exception:  # noqa: BLE001 - no loader for it: try the next, or go without
            continue
    return None


WINDOW_SIZE = (1480, 940)
WINDOW_MIN = (900, 600)
# What the window's frame (a title bar and borders the desktop draws) and a panel take beyond the size asked for: a
# Wayland desktop gives GTK the whole monitor as its work area, panels included
WINDOW_ROOM = (40, 80)


def window_geometry(area: tuple[int, int] | None) -> dict:
    """create_window's size for a monitor whose work area is `area` (width, height; None when it can't be read): the
    usual size where that fits with room for the frame and a panel, else maximized, so the desktop fits it to the work
    area (panels left out), with a size and a minimum that fit too. On KDE a 1480x940 window on a 1280x800 screen stayed
    larger than the screen, and the welcome warning's button was below its edge (tested); GNOME shrinks such a window
    by itself."""
    width, height = WINDOW_SIZE
    if area is None:
        return {"width": width, "height": height, "min_size": WINDOW_MIN, "maximized": False}
    room_w, room_h = max(1, area[0] - WINDOW_ROOM[0]), max(1, area[1] - WINDOW_ROOM[1])
    if width <= room_w and height <= room_h:
        return {"width": width, "height": height, "min_size": WINDOW_MIN, "maximized": False}
    return {"width": min(width, room_w), "height": min(height, room_h),
            "min_size": (min(WINDOW_MIN[0], room_w), min(WINDOW_MIN[1], room_h)), "maximized": True}


def work_area() -> tuple[int, int] | None:
    """The work area of the monitor the window opens on, as GDK reads it: the primary monitor where the desktop names
    one, else the first, which pywebview centres the window on. None where there is no display or GTK can't say."""
    try:
        import gi
        gi.require_version("Gtk", "3.0")
        gi.require_version("Gdk", "3.0")
        from gi.repository import Gdk, Gtk  # noqa: F401 - importing Gtk initialises GDK, as pywebview's start will
        display = Gdk.Display.get_default()
        if display is None:
            return None
        monitor = display.get_primary_monitor() or display.get_monitor(0)
        if monitor is None:
            return None
        rect = monitor.get_workarea()
        return (rect.width, rect.height) if rect.width > 0 and rect.height > 0 else None
    except (ImportError, ValueError, AttributeError, TypeError):
        return None


def no_core_dumps() -> None:
    """Nothing the app holds reaches a crash dump, nor the journal's record of one: it and WebKit's processes hold what
    the page shows (downloads' names, where a photo was taken, deleted files' names), and the programs it starts (mat2,
    a viewer, the file chooser) the user's files. A core size limit of 1 makes the kernel skip the dump altogether
    (sandbox.NO_CORE: at 0, systemd-coredump still wrote the command line, the environment and the open files' paths
    into the journal, tested); memory is left out too, where the limit can't be raised (coredump_filter 0). Both are
    inherited by every program the app starts.

    And the app itself is undumpable (PR_SET_DUMPABLE 0, the DA apps' one security standard, 2026-11-14): no other
    program of the account can read its memory, environment or open files through /proc/<pid> (mem, environ, fd,
    maps) or attach to it, and it holds the session token and what the page shows. That isn't inherited: a program it
    starts is dumpable again from its exec. Measured on Mint 22.3 (polkit 124, xdg-desktop-portal 1.20): polkit sees
    an undumpable process as it sees any (pkcheck the same with its uid given or looked up: /proc/<pid>/stat, status
    and cgroup stay readable), so pkexec and the helper's pkcheck work as before; xdg-desktop-portal refuses it
    ("Unable to open /proc/<pid>/root"), so GTK and GLib in this process are told not to use portals
    (GTK_USE_PORTAL=0, for this process only: hostenv gives every program it starts the environment as it was).
    pywebview's file dialog is GTK's own, never the portal's."""
    import resource
    try:
        with open("/proc/self/coredump_filter", "w", encoding="ascii") as f:
            f.write("0")
    except OSError:
        pass
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (1, 1))
    except (ValueError, OSError):
        pass
    try:
        import ctypes
        undumpable = ctypes.CDLL(None, use_errno=True).prctl(4, 0, 0, 0, 0) == 0     # PR_SET_DUMPABLE, 0
    except (OSError, AttributeError):
        undumpable = False
    if undumpable:
        set_for_self("GTK_USE_PORTAL", "0")


def quiet_tracebacks() -> None:
    """When stderr isn't a terminal (a unit, a timer, a menu entry, a file manager's right-click entry), an error
    nothing caught is said by its kind only: stderr is then the journal or ~/.xsession-errors, kept on the disk, and
    a traceback's values and messages can name a file, a finding or a host (as the server does for its routes)."""
    import threading as _threading

    def hook(kind, value, tb):
        if issubclass(kind, KeyboardInterrupt):
            return
        print(f"DA Privacy Kit stopped on an error it didn't expect ({kind.__name__}).", file=sys.stderr)

    sys.excepthook = hook
    _threading.excepthook = lambda a: hook(a.exc_type, a.exc_value, a.exc_traceback) \
        if a.exc_type is not SystemExit else None


def escaped_output() -> None:
    """A file name that isn't UTF-8 (an old archive's, a Windows drive's) is a lone surrogate in Python, which print()
    can't encode for a UTF-8 terminal: --scan stopped on it with exit status 1, as for findings, and --verify,
    --dry-run and --online the same way. It is printed as an escape (\\udcfc) instead."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):        # not a text stream of the usual kind, or closed
            pass


def main(argv: list[str] | None = None) -> None:
    no_core_dumps()
    from .paths import keep_own_folders_private
    keep_own_folders_private(Path.home(), os.environ)
    escaped_output()
    if not sys.stderr.isatty():
        quiet_tracebacks()
    ap = argparse.ArgumentParser(
        prog="daprivacyscanner", description="Linux privacy auditor",
        epilog="Without options, the app's window opens: that is how it is meant to be used. The options here are for "
               "testing, and for what the app itself sets up (scheduled scans, the file manager's right-click "
               "entries, the Outbox). Fixes are applied and reverted only in the window.")
    # "DA Privacy Kit <version>" (a dev build's with +dev.<commit>), printed before anything else runs: Check for
    # updates… reads a verified new copy's version this way (update.read_version), so keep the line as it is
    ap.add_argument("--version", action="version", version=f"DA Privacy Kit {about.version()}",
                    help="print the version and exit")
    ap.add_argument("--browser", action="store_true", help="open in the default web browser instead of the app window")
    ap.add_argument("--no-open", action="store_true", help="with the browser: only print the URL")
    ap.add_argument("--port", type=int, default=0, help="port to listen on (default: random)")
    ap.add_argument("--dev", action="store_true", help="show detection hints, unverified notes and timings in the app")
    ap.add_argument("--scan", action="store_true", help="scan from the terminal (no window) and print the report; "
                    "exit status 1 when there are findings")
    ap.add_argument("--json", action="store_true", help="with --scan: print the report as JSON")
    ap.add_argument("--redact", action="store_true", help="with --scan: redact names, hosts and addresses in the report")
    ap.add_argument("--admin", action="store_true", help="with --scan: ask for administrator access (polkit) first; "
                    "the administrator helper must be installed (--install-helper)")
    ap.add_argument("--notify", action="store_true", help="with --scan: a desktop notification when findings are new or worse")
    ap.add_argument("--scheduled", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--quiet", action="store_true", help="with --scan: print nothing (for timers)")
    ap.add_argument("--schedule", choices=["daily", "weekly", "off"],
                    help="run a scan daily or weekly with a systemd user timer, notifying on new or worse findings")
    ap.add_argument("--capture", metavar="DIR", help="write sanitised samples of the commands the parsers read into DIR, "
                    "to contribute as test fixtures")
    ap.add_argument("--export", metavar="FILE", help="write everything the app keeps (the last report, accepted findings "
                    "and every change made, with how to undo it) to FILE, as JSON if it ends in .json; --redact applies. "
                    "FILE is made new, readable by you alone: never written over a file that is there (it goes into "
                    "\"NAME (2).txt\" and so on instead) nor through a link")
    ap.add_argument("--install-helper", action="store_true", help="install this version's administrator helper "
                    "root-owned, with its polkit actions (asks for your password; the prompt names /usr/bin/python3, "
                    "which runs the copy checked by its hash); administrator access needs it")
    ap.add_argument("--uninstall-helper", action="store_true", help="remove the installed administrator helper")
    ap.add_argument("--dry-run", metavar="CHECK", nargs="?", const="all",
                    help="print what the fix for CHECK (or every fixable check; 'easy': the Easy fixes) would do, "
                         "change nothing, and exit")
    ap.add_argument("--online", metavar="TESTS", nargs="?", const="default",
                    help="run online tests from the terminal: 'default', 'all' or comma-separated ids "
                         "(lists who each contacts and asks first)")
    ap.add_argument("--yes", action="store_true", help="with --online: don't ask before running")
    ap.add_argument("--verify", metavar="FILE", help="Verify a download: is FILE the one its makers published? Uses the "
                    "signature or checksum list next to it; exit status 0 when verified")
    ap.add_argument("--key", metavar="KEYFILE", action="append", default=[],
                    help="with --verify: a public key file to check the signature with (repeatable)")
    ap.add_argument("--checksum", metavar="HEX", default="", help="with --verify: a checksum from the download page")
    ap.add_argument("--tool", nargs="+", metavar=("TOOL", "FILE"),
                    help="open the app on a tool (verify or metadata) with these files, as the file managers' "
                         "right-click entries do")
    ap.add_argument("--outbox", action="store_true", help="clean the files waiting in ~/Outbox (its user unit runs this)")
    ap.add_argument("--box", metavar="NAME", help="start the app kept in the Box NAME (its menu entry runs this)")
    ap.add_argument("--probe", metavar="ADDRESS", help="from another machine: which TCP ports of ADDRESS answer")
    ap.add_argument("--ports", help="with --probe: comma-separated ports or ranges")
    args = ap.parse_args(argv)

    if args.probe:
        from . import probe
        raise SystemExit(probe.main([args.probe] + (["--ports", args.ports] if args.ports else [])))

    if os.geteuid() == 0:
        raise SystemExit("Run DA Privacy Kit as your normal user, not as root. "
                         "It asks for administrator access only for the specific checks that need it.")

    if args.schedule:
        raise SystemExit(schedule(args.schedule))
    if args.install_helper or args.uninstall_helper:
        raise SystemExit(install_helper_cli(args.uninstall_helper))

    try:
        cat = catalogue.load()
    except catalogue.CatalogueError as e:
        raise SystemExit(str(e)) from None

    if args.capture:
        from . import capture
        from .host import Host

        print(f"Capturing sanitised samples into {args.capture}:")
        capture.capture(Host.local(), Path(args.capture))
        raise SystemExit(0)
    if args.dry_run:
        raise SystemExit(dry_run(cat, args.dry_run))
    if args.export:
        raise SystemExit(export_cli(cat, args.export, args.redact))
    if args.scan:
        def scan() -> int:
            return scan_cli(cat, args.json, args.notify, args.admin, args.quiet, args.redact, args.scheduled)
        raise SystemExit(apart(scan) if args.notify and args.quiet else scan())     # (the timer's, by the units of earlier versions too)
    if args.online:
        raise SystemExit(online_cli(cat, args.online, args.yes))
    if args.verify:
        raise SystemExit(verify_cli(args.verify, args.key, args.checksum))
    if args.outbox:
        raise SystemExit(apart(outbox_cli))
    if args.box:
        raise SystemExit(box_cli(args.box))
    open_tool = None
    if args.tool:
        if args.tool[0] not in ("verify", "metadata"):
            raise SystemExit(f"No tool {args.tool[0]!r}: verify or metadata.")
        open_tool = {"tool": args.tool[0], "paths": [os.path.abspath(p) for p in args.tool[1:] if p]}

    use_browser = args.browser or args.no_open
    if not use_browser:
        problem = window_problem()
        if problem:
            raise SystemExit(refuse_without_window(problem))

    from .privileged import STALE_HELPER, installed_helper, installed_helper_stale

    if installed_helper() is None:
        print(HELPER_NOTE, file=sys.stderr)
    elif installed_helper_stale():
        print(STALE_HELPER, file=sys.stderr)

    token = secrets.token_urlsafe(32)              # the session token: never leaves the process but to the page
    launch = secrets.token_urlsafe(32)             # in the URL once; exchanged for the session token, then forgotten
    try:
        sock = _listen(args.port)                  # bound here and handed over: never closed and bound again
    except OSError as e:
        raise SystemExit(f"The app's server couldn't listen on 127.0.0.1:{args.port or 'a free port'}: "
                         f"{e.strerror or e}.") from None
    port = sock.getsockname()[1]
    windows: list = []                         # the app window, once made: its file dialog serves the tools
    guards: list[CloseGuard] = []              # and what its close asks first
    launchers: list[Path] = []                 # --browser: the page that carries the link (launcher_file)

    def window_pick(kind: str, multiple: bool, start: str):
        if not windows:
            return None
        import webview
        kind_ = webview.FileDialog.FOLDER if kind == "folder" else webview.FileDialog.OPEN
        return list(windows[0].create_file_dialog(kind_, directory=start, allow_multiple=multiple) or [])

    def launched() -> None:
        for f in launchers:
            remove_launcher(f)
        launchers.clear()

    from . import peer
    app = create_app(token, cat, on_quit=(lambda: setattr(server, "should_exit", True)) if use_browser else None,
                     launch_token=launch, allowed_hosts={f"127.0.0.1:{port}", f"localhost:{port}"},
                     dev=args.dev or os.environ.get("DAPRIVACYSCANNER_DEV") == "1",
                     pick=None if use_browser else window_pick, open_tool=open_tool, watch_outbox=True,
                     close_window=None if use_browser else (lambda: guards and guards[0].go()),
                     same_user=peer.same_user, on_launched=launched)
    # no WebSockets: the page only makes plain requests, and uvicorn's auto-detection can pick
    # up an incompatible system copy of the websockets package
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", ws="none"))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    wait_for_server(server, thread)

    url = f"http://127.0.0.1:{port}/?t={launch}"
    # SIGTERM or SIGHUP: the session is ending (logging out, shutting down): the app closes what it must as on Quit
    # (close_browser_disk asks for the password then too, its files overwritten while it asks)
    ended = {"by_signal": False}

    def told_to_end(*_):
        signalled(app, ended)
    try:
        if use_browser:
            signal.signal(signal.SIGTERM, told_to_end)  # else Python ends at once, ~/TempBrowser's files left in it
            signal.signal(signal.SIGHUP, told_to_end)
            signal.signal(signal.SIGINT, told_to_end)   # Ctrl+C twice cut the close short
            print(f"DA Privacy Kit running in your web browser. {BROWSER_EXPOSES}", flush=True)
            opened = False
            if not args.no_open:
                # the link goes to the browser in a file only this account can read, never on a command line
                # (xdg-open's and the browser's), which every account can read while it runs
                try:
                    launchers.append(launcher_file(url))
                    opened = open_in_browser(launchers[-1].as_uri())
                except OSError as e:
                    print(f"The page couldn't be handed to the browser ({e.strerror or e}).", file=sys.stderr)
            print((f"It is opening in your browser. If it doesn't (a browser from a Snap can't read the file the app "
                   f"hands it), open this link instead, once (it works a single time):\n{url}") if opened else
                  f"Open this link once (it works a single time):\n{url}", flush=True)
            serve_until_quit(server, thread)            # until Quit in the page, or Ctrl+C
        else:
            import webview
            from gi.repository import GLib

            # the window's class, which desktops match to the .desktop file (and its icon)
            GLib.set_prgname(desktop_id())
            GLib.set_application_name("DA Privacy Kit")
            webview.settings["ALLOW_DOWNLOADS"] = True       # the report export
            # sized to the screen it opens on: never larger than its work area (window_geometry)
            window = webview.create_window("DA Privacy Kit", url, **window_geometry(work_area()))
            windows.append(window)
            from .host import Host
            from .tools import browser as _browser
            guard = CloseGuard(window, lambda: _browser.closes_at_quit(Host.local()), app.state.left_open_at_quit)
            guards.append(guard)
            # closing it, when that would leave ~/TempBrowser open, asks first (in the page)
            window.events.closing += guard.closing

            def on_started():
                def close(sig=None):
                    guard.ending = True                 # told to end (a logout, Ctrl+C): closed at once, as before
                    window.destroy()
                    return False

                for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
                    GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, sig, close, sig)

            # GTK's file chooser adds every file chosen to the desktop's recent files list on the disk (tested):
            # the tools' files and the report's are put back out of it (recentguard), pywebview's dialogs and a
            # page's alike. Never by switching recent files off for the app: GTK then writes an empty list over
            # the user's whole one at the first file chosen (measured).
            recentguard.guard_pywebview(window)
            webview.start(on_started, gui="gtk", private_mode=True, icon=window_icon())
    except KeyboardInterrupt:
        pass
    finally:
        recentguard.put_back()                  # GTK writes the list from its model as the loop ends
        finish(app, server, thread, launched)


OPEN_PAGE = "import sys, webbrowser; sys.exit(0 if webbrowser.open(sys.argv[1]) else 1)"
BROWSER_WAIT = 10.0             # seconds the browser's start is waited for (webbrowser returns once it is started)


def open_in_browser(uri: str) -> bool:
    """The user's web browser on `uri`, found as webbrowser.open finds it (BROWSER, then xdg-open and the rest), from a
    process of its own given the user's own environment (hostenv.user_env: as it was before the telemetry seal, without
    the AppImage's variables): their browser is theirs. Setting this process's environment back for the call instead
    would have handed it, for that moment, to whatever else the app started meanwhile. Whether it was opened; not, when
    that takes more than BROWSER_WAIT seconds."""
    from .host import run_process
    from .hostenv import user_env
    try:
        r = run_process([sys.executable, "-I", "-c", OPEN_PAGE, uri], timeout=BROWSER_WAIT, env=user_env(),
                        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0


def signalled(app, ended: dict) -> None:
    """--browser: SIGTERM, SIGHUP or SIGINT (a logout, Ctrl+C) begins quitting as Quit does (KeyboardInterrupt, once:
    finish() then hears the next ones, quit_signals). Quitting already begun in the page (it may stand at the RAM disk's
    password prompt) is told to hurry by this one: it waited for the prompt's answer, and only a second signal
    hurried it (seen on the lab's CachyOS VM)."""
    if ended["by_signal"]:                          # once: a second signal mustn't cut the close short
        return
    ended["by_signal"] = True
    begun, hurry = getattr(app.state, "quit_begun", None), getattr(app.state, "hurry_quit", None)
    if begun is not None and begun.is_set() and hurry is not None:
        threading.Thread(target=hurry, name="quit-hurry", daemon=True).start()
    raise KeyboardInterrupt


def serve_until_quit(server, thread: threading.Thread) -> None:
    """--browser: until the server's thread ends (Ctrl+C raises here) or Quit in the page has run (it quits, then sets
    server.should_exit), then SERVER_STOP_WAIT seconds at most for the server to stop. uvicorn's graceful stop waits for
    every request still in hand: a fix held by a share that had gone kept its request, and with it the app, running for
    good after Quit had answered (seen on the lab's CachyOS VM: 4 minutes, until the share came back). finish() ends
    the process all the same."""
    while thread.is_alive():
        thread.join(0.5)
        if server.should_exit:
            thread.join(SERVER_STOP_WAIT)
            return


def wait_for_server(server, thread: threading.Thread) -> None:
    """Until the app's own server has started: SERVER_START_WAIT seconds at most (it waited for good before)."""
    started = time.monotonic()
    while not server.started:
        if not thread.is_alive():
            raise SystemExit("Server failed to start.")
        if time.monotonic() - started > SERVER_START_WAIT:
            raise SystemExit(f"The app's server didn't start within {SERVER_START_WAIT:g} seconds.")
        time.sleep(0.05)


def finish(app, server, thread: threading.Thread, launched: Callable[[], None] = lambda: None) -> None:
    """The end of a run with the window or in the browser, however it came (Quit, the window closed, a logout's
    signal, Ctrl+C): what quitting closes (app.state.shutdown: jobs told to stop and waited for a while, ~/TempBrowser
    closed, this copy's trial discarded, administrator access dropped, Presentation mode off), then the server
    stopped, then the process ends at once (os._exit), not waiting for threads still busy: Python waited for the
    default executor's at exit, and the window gone, an invisible process went on (a dialog for up to an hour), with
    GLib's signal handlers still installed and its loop gone, so a logout's SIGTERM did nothing."""
    quit_signals(app)
    try:
        app.state.shutdown()
        launched()                                      # the launcher file, if the link was never used
    finally:
        server.should_exit = True
        thread.join(timeout=5)
        exit_now(0)


def quit_signals(app) -> None:
    """While quitting runs, SIGTERM, SIGINT and SIGHUP are heard again: in the window, GLib's handlers were left
    installed with its loop gone, so they did nothing, and quitting could take minutes with a logout's or the user's
    signal ignored. The first tells quitting to hurry (app.state.hurry_quit: its waits end, a password prompt still up
    is withdrawn; the RAM disk's files, being overwritten, still are), the next ends the app at once."""
    told = {"n": 0}

    def heard(*_) -> None:
        told["n"] += 1
        if told["n"] > 1:
            exit_now(1)
        hurry = getattr(app.state, "hurry_quit", None)
        if hurry is not None:
            threading.Thread(target=hurry, name="quit-hurry", daemon=True).start()
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        try:
            signal.signal(sig, heard)
        except (ValueError, OSError):           # not the main thread (tests)
            pass


def exit_now(code: int) -> None:
    """Ends the process now, after flushing what it printed (tests replace it)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except (OSError, ValueError):
            pass
    os._exit(code)


def remove_launcher(f: Path) -> None:
    """The launcher file, and the private folder in /tmp it was in when there was no runtime folder."""
    try:
        f.unlink()
    except FileNotFoundError:
        pass
    except OSError:
        return
    if f.parent.name.startswith("daprivacyscanner-"):
        try:
            f.parent.rmdir()
        except OSError:
            pass

