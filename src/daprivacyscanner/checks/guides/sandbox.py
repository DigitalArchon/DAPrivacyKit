"""Guided fixes: sandbox (see the package docstring)."""

from __future__ import annotations

from ...fix import Command, DeleteFiles, FileCommand
from ...guide import Guide, Step
from .._util import files_under
from . import FLATHUB_ADD, guide, option, evidence


# the session bus names the check flags, which reach outside the sandbox: what talking to one lets the app do, and what
# stops working once it is taken away (the option's side effects say both, not only what taking files away does)
BUS_NAMES = {
    "org.freedesktop.Flatpak": (
        "run any program outside its sandbox, as you (flatpak-spawn --host): whatever you can read, change or run, it "
        "can too",
        "Without it, what the app does with the computer's own programs stops working: opening a terminal on the "
        "computer, running tools such as git, ssh or a compiler there, an IDE's builds and debugging."),
}


@guide("sbx.flatpak_broad_perms")
def flatpak_broad(check, scan, outcome):
    from ... import ini
    from .. import sandbox as sb
    from .._util import read_text
    steps = []
    labels = evidence(outcome, value="")
    for n, (shown, path) in enumerate(sb.override_files(scan, "global")[::2]):
        if f"Every app ({shown})" not in labels:
            continue
        # a global override gives it to every app; the system's (the first) takes administrator access
        ctx = ini.parse(read_text(scan.host, path) or "").get(("Context",), {})
        fs = sorted({name for name, _ in (sb._fs_name(x) for x in ctx.get("filesystems", "").split(";")
                                          if x and not x.startswith("!"))})
        what = sb.broad_permissions(ini.parse(read_text(scan.host, path) or ""))[0]
        steps.append(Step("Every app", f"{shown} gives every Flatpak app {', '.join(what)}. Take it away for all of them "
                          "(an app that needs it can be given it back alone: flatpak override --user "
                          "--filesystem=FOLDER APP):",
                          commands=[("sudo flatpak override " if n == 0 else "flatpak override --user ")
                                    + " ".join(f"--nofilesystem={x}" for x in fs)] if fs else []))
    for app in labels:
        if app.startswith("Every app ("):
            continue
        perms = sb.flatpak_permissions(scan, app)
        ctx = perms.get(("Context",), {})
        fs = sorted({name for name, ro in (sb._fs_name(x) for x in ctx.get("filesystems", "").split(";") if x)
                     if name in sb.BROAD_FS or name in sb.SECRET_FS or (name in sb.ESCAPE_FS and not ro)
                     and not (app == sb.FLATSEAL and name.endswith("/flatpak/overrides"))})
        bus = perms.get(("Session Bus Policy",), {})
        names = [n for n in sb.BUS_NAMES if bus.get(n) in ("talk", "own")]
        if not fs and not names:
            continue
        flags = [f"--nofilesystem={x}" for x in fs] + [f"--no-talk-name={n}" for n in names]
        effects = ["The app can still open files you pick in its file dialog, but can't browse your folders itself. "
                   "Some apps (IDEs, games launchers) stop working properly: revert it from History if so."] if fs else []
        effects += [f"Talking to {n} lets it {BUS_NAMES[n][0]}. {BUS_NAMES[n][1]} Revert it from History if the app "
                    "needs that." if n in BUS_NAMES else f"Talking to {n}, it {sb.BUS_NAMES[n]}. Revert it from History "
                    "if the app needs that." for n in names]
        overrides = scan.paths.data_home / "flatpak" / "overrides" / app
        steps.append(Step(app, options=[option(check, f"Take away {', '.join(fs + names)}", [FileCommand(
            ["flatpak", "override", "--user", *flags, app], overrides, "narrow its permissions",
            scan.host.display(overrides))], side_effects=[*effects, "Takes effect the next time the app starts."])]))
    steps.append(Step("Other broad permissions",
                      "Access to all devices or the whole session bus can be narrowed too, but often breaks apps; "
                      "Flatseal shows every permission with a switch.",
                      commands=[FLATHUB_ADD, "flatpak install flathub com.github.tchx84.Flatseal"]))
    return Guide(check.id, "Narrow Flatpak apps' permissions", "", steps)


@guide("sbx.leftover_data")
def leftover_data(check, scan, outcome):
    opts = []
    for label in evidence(outcome, value=""):
        if label.startswith("~/.var/app/"):
            root = scan.paths.flatpak_root / label.removeprefix("~/.var/app/")
        elif label.startswith("~/snap/"):
            root = scan.paths.snap_root / label.removeprefix("~/snap/")
        else:
            continue
        files = files_under(root)[0]
        opts.append(option(check, f"Delete {label}", [DeleteFiles(root, files, "data of an uninstalled app", label,
                                                                  remove_root=True)]))
    return Guide(check.id, "Remove data left by uninstalled apps", "Apps leave their settings and data behind "
                 "when uninstalled. Only Flatpak and Snap folders are listed: they belong to one app for sure.", [
                     Step("Choose what to delete", "Each is that app's own folder; reinstalling the app starts afresh.",
                          options=opts),
                     Step("Native apps", "Folders in ~/.config and ~/.local/share of apps you've removed aren't listed; "
                          "check them yourself."),
                 ])


@guide("sbx.portal_permissions")
def portal_permissions(check, scan, outcome):
    from ..sandbox import PORTAL_TABLES, portal_grants
    r = scan.host.run_flatpak("permissions")
    grants = portal_grants(r.stdout) if r.ok else []
    opts = [option(check, f"{app}: forget {PORTAL_TABLES[t] if t != 'devices' else i}", [Command(
        ["flatpak", "permission-remove", t, i, app], "the app asks again the next time it needs it")])
        for t, i, app in grants]
    if len(grants) > 1:
        opts.insert(0, option(check, f"Forget all {len(grants)} grants", [Command(
            ["flatpak", "permission-remove", t, i, app], "the app asks again") for t, i, app in grants]))
    return Guide(check.id, "Review remembered portal grants", "Once you allow an app the camera, microphone or "
                 "location, it keeps that permission without asking again.", [
                     Step("Choose which to forget", options=opts,
                          side_effects=["Forgetting isn't recorded for undo: the app simply asks again."])])


@guide("sbx.snap")
def snap(check, scan, outcome):
    r = scan.host.run("snap", "list", "--all")
    disabled = []
    for line in r.stdout.splitlines()[1:] if r.ok else []:
        f = line.split()
        if len(f) >= 6 and "disabled" in f[-1]:
            disabled.append((f[0], f[2]))
    old = []
    for name in scan.paths.snaps():
        for root in scan.paths.snap_roots(name):
            if root.revision != "common" and not root.current:
                files = files_under(root.path)[0]
                if files:
                    old.append(DeleteFiles(root.path, files, f"{name} data of revision {root.revision}",
                                           scan.host.display(root.path), remove_root=True))
    steps = [Step("Remove disabled revisions", "snapd keeps the previous versions of each snap, to roll back to.",
                  commands=[f"sudo snap remove {n} --revision={rev}" for n, rev in disabled]
                  + ["sudo snap set system refresh.retain=2     # keep fewer in future"])]
    if old:
        steps.append(Step("Delete your data in old revisions", "snapd copies your data for each revision.",
                          options=[option(check, "Delete it", old, side_effects=[
                              "Rolling a snap back to one of these revisions then starts without your data."])]))
    classic = evidence(outcome, "Classic (unconfined) snap")
    if classic:
        steps.append(Step("Classic snaps", f"{', '.join(classic)} run without a sandbox, like any other program. "
                          "That's a property of the snap, not something to switch off."))
    return Guide(check.id, "Remove old snap revisions", "", steps)
