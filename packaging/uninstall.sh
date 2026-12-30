#!/bin/bash
# Remove DA Privacy Kit from this account: what is the app's own, and what would be left calling an app that
# is gone. It needs nothing from the app, so it works after the AppImage has been deleted.
#   packaging/uninstall.sh              show each part, and ask before removing it
#   packaging/uninstall.sh --dry-run    only show what it would remove
#   packaging/uninstall.sh --yes        don't ask
#   packaging/uninstall.sh --keep-data  keep History, the accepted findings and the settings (for a later reinstall)
#   packaging/uninstall.sh --no-root    leave the administrator helper (no password asked)
#
# Removed: scheduled scans, the Outbox's watcher, the file manager's right-click entries and the menu entries of
# Boxes (they run the app), downloads of Tor Browser or Mullvad Browser kept for next time (also with --keep-data),
# the app's data and settings, and, as administrator, the helper and its record of the root changes made from this
# account (what other accounts changed with the app stays on record, so they can still undo it).
# Never removed: the fixes you applied. Settings the app changed, and files it wrote for them in /etc, protect
# this computer without the app, and stay. To undo one, revert it in the app's History BEFORE running this:
# afterwards it can only be undone by hand. Your own files (~/Outbox and what is in it, ~/Ephemeral, ~/Boxes with
# the data of the apps kept in them) stay too.
set -u

ask=1; dry=0; keep=0; noroot=0
for a in "$@"; do
    case "$a" in
        --dry-run) dry=1 ;;
        --yes) ask=0 ;;
        --keep-data) keep=1 ;;
        --no-root) noroot=1 ;;
        *) sed -n '2,/^set -u/{s/^# \{0,1\}//p}' "$0"; exit 2 ;;
    esac
done
[ "$(id -u)" -ne 0 ] || { echo "Run this as yourself, not as root: it asks for administrator access where it needs it." >&2; exit 2; }

CONFIG="${XDG_CONFIG_HOME:-$HOME/.config}"
DATA="${XDG_DATA_HOME:-$HOME/.local/share}"
STATE="${XDG_STATE_HOME:-$HOME/.local/state}"
CACHE="${XDG_CACHE_HOME:-$HOME/.cache}"
UNITS="$CONFIG/systemd/user"
MARK="Written by DA Privacy Kit."
HELPER_DIR=/usr/libexec/daprivacyscanner
POLICY=/usr/share/polkit-1/actions/au.com.digitalarchon.daprivacyscanner.policy
JOURNAL=/var/lib/daprivacyscanner
DONE=/run/daprivacyscanner/done   # the helper's record of changes put back since boot (list_changes); gone at reboot anyway

say() { printf '%s\n' "$*"; }
confirm() {  # question: yes when --yes, never when --dry-run
    [ "$dry" -eq 0 ] || return 1
    [ "$ask" -eq 1 ] || return 0
    printf '%s [y/N] ' "$1"
    read -r answer || return 1
    [ "$answer" = y ] || [ "$answer" = Y ]
}
remove() { for f in "$@"; do [ -e "$f" ] || [ -L "$f" ] || continue; rm -rf -- "$f" && say "  removed $f"; done; }
user_unit_off() { systemctl --user disable --now "$1" >/dev/null 2>&1 || true; }

# ------------------------------------------------------------------ things to deal with in the app first
stop=0
if [ -e "$STATE/daprivacyscanner/presentation.json" ]; then
    say "Presentation mode is on: notification banners and clipboard history are off, and only the app knows what to"
    say "put back. Start the app and turn it off first."
    stop=1
fi
for d in "$HOME/RAMDisk" "$HOME/TempBrowser"; do
    if mountpoint -q "$d" 2>/dev/null; then
        say "$d is open: close it in the app first (Tools), or restart the computer, which ends it."
        stop=1
    fi
done
[ "$stop" -eq 0 ] || exit 1

# What History says can still be undone, as the app says it (UndoLog.can_undo): "<applied> <left over>", the changes
# in place, and the fixes that failed or stopped part way with something they changed still to be put back. Nothing at
# all when it can't be read, or an entry isn't what the app writes: never "none".
history_left() {
    python3 -I -c '
import json, sys
GONE = ("clear", "clear-command", "clear-rows", "command", "delete", "pending", "root-clear")   # nothing to put back

def left(r):
    return not (r.get("reverted") or r.get("backup_dropped") or r["kind"] in GONE
                or r["kind"] == "root" and not r.get("change_id"))

with open(sys.argv[1], encoding="utf-8") as f:
    entries = json.load(f)["entries"]
applied = part = 0
for e in entries:
    state, records = e.get("state", "applied"), e.get("records")
    if state == "applying":                 # stopped part way: what its last step did is not known
        part += 1
    elif not records:
        applied, part = applied + (state == "applied"), part + (state not in ("applied", "reverted", "failed"))
    elif any([left(r) for r in records]):
        part, applied = part + (state != "applied"), applied + (state == "applied")
print(applied, part)
' "$1" 2>/dev/null
}
applied=0; part=0; unread=""
if [ -e "$STATE/daprivacyscanner/undo.json" ]; then
    read -r applied part <<< "$(history_left "$STATE/daprivacyscanner/undo.json")"
    [ -n "$part" ] || { applied=0; part=0; unread="$STATE/daprivacyscanner/undo.json"; }
fi
for f in "$STATE/daprivacyscanner"/undo.json.unreadable-*; do   # one the app couldn't read, and kept aside
    [ -e "$f" ] && unread="$f"
done
if [ "$keep" -eq 0 ] && { [ "$((applied + part))" -gt 0 ] || [ -n "$unread" ]; }; then
    [ "$applied" -eq 0 ] ||
        say "$applied change(s) you applied with the app are still in place. They keep working without it, and stay."
    [ "$part" -eq 0 ] ||
        say "$part change(s) failed, stopped or were put back only in part: something of theirs is still in place, and stays."
    [ -z "$unread" ] || {
        say "History, or an older one kept aside, couldn't be read: this can't say which changes are still in place."
        say "  $unread"
    }
    say "This removes History, though: afterwards they can only be undone by hand. To undo any of them, cancel now"
    say "and revert them in the app's History; \"Export everything\" there writes down how to undo each by hand."
    if [ "$dry" -eq 0 ] && ! confirm "Go on, and keep those changes as they are?"; then
        say "Nothing was removed."; exit 1
    fi
    say
fi

# ------------------------------------------------------------------ what runs the app by itself
say "Scheduled scans (a timer of your account):"
timer=("$UNITS/daprivacyscanner-scan.timer" "$UNITS/daprivacyscanner-scan.service")
if [ -e "${timer[0]}" ] || [ -e "${timer[1]}" ]; then
    say "  ${timer[0]}"
    if confirm "  Turn them off and remove the timer?"; then
        user_unit_off daprivacyscanner-scan.timer
        remove "${timer[@]}" "$UNITS/timers.target.wants/daprivacyscanner-scan.timer"
    fi
else
    say "  none"
fi

say "The Outbox's watcher (it runs the app when a file lands in ~/Outbox; the folder and its files stay):"
outbox=("$UNITS/daprivacyscanner-outbox.path" "$UNITS/daprivacyscanner-outbox.service")
if [ -e "${outbox[0]}" ] || [ -e "${outbox[1]}" ]; then
    say "  ${outbox[0]}"
    if confirm "  Stop watching ~/Outbox and remove it?"; then
        user_unit_off daprivacyscanner-outbox.path
        remove "${outbox[@]}" "$UNITS/default.target.wants/daprivacyscanner-outbox.path"
    fi
else
    say "  none"
fi
[ "$dry" -eq 1 ] || systemctl --user daemon-reload >/dev/null 2>&1 || true

say "Right-click entries in the file manager (Verify download…, Remove metadata…):"
entries=()
for f in "$DATA"/nemo/actions/daprivacyscanner-*.nemo_action "$DATA"/kio/servicemenus/daprivacyscanner*.desktop \
         "$DATA"/nautilus/scripts/*"(DA Privacy Kit)"; do
    # only the ones the app wrote: each carries its mark
    [ -f "$f" ] && grep -qF "$MARK" "$f" 2>/dev/null && entries+=("$f")
done
if [ "${#entries[@]}" -gt 0 ]; then
    printf '  %s\n' "${entries[@]}"
    confirm "  Remove them?" && remove "${entries[@]}"
else
    say "  none"
fi

say "Menu entries of Boxes (apps kept in a sandbox: each entry starts the app with --box):"
boxes=()
for f in "$DATA"/applications/daprivacyscanner-box-*.desktop; do
    [ -f "$f" ] && grep -qF "$MARK" "$f" 2>/dev/null && boxes+=("$f")
done
if [ "${#boxes[@]}" -gt 0 ]; then
    printf '  %s\n' "${boxes[@]}"
    say "  The Boxes themselves (~/Boxes, with their apps' data) stay: delete them yourself if you don't want them."
    confirm "  Remove the menu entries?" && remove "${boxes[@]}"
else
    say "  none"
fi

# folders left empty by the above go too, as a revert in the app removes the ones it made (rmdir takes only empty ones)
if [ "$dry" -eq 0 ]; then
    rmdir "$UNITS/timers.target.wants" "$UNITS/default.target.wants" "$UNITS" "$CONFIG/systemd" \
          "$DATA/nemo/actions" "$DATA/nemo" "$DATA/kio/servicemenus" "$DATA/kio" "$DATA/nautilus/scripts" 2>/dev/null || true
fi

# ------------------------------------------------------------------ downloads kept for next time
# Tor Browser's or Mullvad Browser's archive, kept when the download dialog's tick asked for it (tools/kept.py): they
# say the browser was set up here, so they go even with --keep-data, which keeps History and settings only
say "Downloads of Tor Browser or Mullvad Browser kept for next time (they say the browser was set up here):"
kept="$CACHE/daprivacyscanner/browsers"
if [ -e "$kept" ] || [ -L "$kept" ]; then
    say "  $kept"
    say "  Deleting them doesn't erase them from the disk: only disk encryption protects what was deleted."
    confirm "  Remove them?" && remove "$kept"
else
    say "  none"
fi

# ------------------------------------------------------------------ the RAM disks' folders
# A restart or a logout ends ~/RAMDisk or ~/TempBrowser and leaves its folder empty and read-only (0500), for the app
# to put back as it starts (ramdisk.put_back): without the app it would stay so. What the folder was before comes
# from the record the open put on it (helper.RAMDISK_XATTR), checked as the app and its helper check it: the folder is
# removed when the app made it, and gets its permissions back otherwise. "show" says which, "do" does it.
ramdisk_left() {
    python3 -I -c '
import json, os, stat, sys
path, act, name = sys.argv[1], sys.argv[2] == "do", "user.daprivacyscanner.ramdisk"
try:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
except OSError:
    sys.exit()                              # not there, or a link: not what an open left
st = os.fstat(fd)
if st.st_uid != os.getuid() or os.listdir(fd) or os.path.ismount(path):
    sys.exit()
try:
    rec = json.loads(os.getxattr(fd, name))
except (OSError, ValueError):
    rec = None
mode = rec.get("folder_mode") if isinstance(rec, dict) else None
if not isinstance(rec, dict) or rec.get("created") not in (True, False) or not (
        mode is None or isinstance(mode, int) and not isinstance(mode, bool) and 0 <= mode <= 0o7777):
    if stat.S_IMODE(st.st_mode) != 0o500:   # no record of an open, nor the mode it gives: a folder of theirs
        sys.exit()
    rec, mode = {"created": False}, None
if rec["created"]:
    if act:
        os.rmdir(path)
    print(f"removed {path}" if act else f"{path} (the app made it: it is removed)")
else:
    mode = mode or 0o700
    if act:
        os.fchmod(fd, mode)
        try:
            os.removexattr(fd, name)
        except OSError:
            pass
    print(f"put back the permissions of {path} ({mode:o})" if act else f"{path} (its permissions go back to {mode:o})")
' "$@" 2>/dev/null
}
say "Folders a RAM disk left read-only, as a restart or a logout ended it (the app puts them back as it starts):"
ramdisks=()
if command -v python3 >/dev/null; then
    for d in "$HOME/RAMDisk" "$HOME/TempBrowser"; do
        how="$(ramdisk_left "$d" show)"
        [ -z "$how" ] || { say "  $how"; ramdisks+=("$d"); }
    done
fi
if [ "${#ramdisks[@]}" -gt 0 ]; then
    if confirm "  Put them back as they were?"; then
        for d in "${ramdisks[@]}"; do
            if how="$(ramdisk_left "$d" "do")" && [ -n "$how" ]; then say "  $how"; else say "  $d couldn't be put back."; fi
        done
    fi
else
    say "  none"
fi

# ------------------------------------------------------------------ the app's own data
say "The app's data (History and its backups, the last report, accepted findings) and settings:"
data=()
# the cache: package lists an older version's online update test kept there, and trials kept on the disk
for d in "$STATE/daprivacyscanner" "$CONFIG/daprivacyscanner" "$CACHE/daprivacyscanner" "$CACHE/daprivacyscanner-trial" \
         "${XDG_RUNTIME_DIR:-/nonexistent}/daprivacyscanner"; do
    [ -e "$d" ] && data+=("$d")
done
if [ "$keep" -eq 1 ]; then
    say "  kept (--keep-data)"
elif [ "${#data[@]}" -gt 0 ]; then
    printf '  %s\n' "${data[@]}"
    confirm "  Remove them?" && remove "${data[@]}"
else
    say "  none"
fi

# ------------------------------------------------------------------ the helper, as administrator
# The helper is one for the whole computer, and so is its record: what each root change found there before it, by the
# account that made it. Only this account's goes: another's is all that can undo what it changed.
as_root() { if command -v sudo >/dev/null; then sudo "$@"; else pkexec "$@"; fi; }
own_records='
import json, os, re, sys
uid, own, others, unread = int(sys.argv[1]), 0, 0, 0
for folder in sys.argv[2:]:                 # the record of changes, then the one of those put back since boot
    try:
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        continue
    for name in sorted(os.listdir(fd)):
        whose = None
        if re.fullmatch(r"[0-9a-f]{32}\.json", name):
            try:
                with open(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd), encoding="utf-8") as f:
                    whose = json.load(f).get("uid")
            except (OSError, ValueError, AttributeError):
                pass
        known = type(whose) is int
        if known and whose == uid:
            os.unlink(name, dir_fd=fd)
            own += 1
        elif folder == sys.argv[2]:
            others, unread = others + known, unread + (not known)
    os.close(fd)
    for d in (folder, os.path.dirname(folder)):
        try:
            os.rmdir(d)                     # only once nothing is left in it
        except OSError:
            break
print(f"  removed {own} of this account")
if others:
    print(f"  {others} change(s) made from other accounts stay on record in {sys.argv[2]}, so they can still be undone there")
if unread:
    print(f"  {unread} file(s) in {sys.argv[2]} do not say which account they are of: they stay")
'
say "The administrator helper (needs your password; one for every account on this computer: where another one uses the"
say "app, it offers to install it again):"
root=()
for f in "$HELPER_DIR" "$POLICY"; do [ -e "$f" ] && root+=("$f"); done
records=()
[ "$keep" -eq 1 ] || for f in "$JOURNAL" "$DONE"; do [ -e "$f" ] && records+=("$f"); done
if [ "$noroot" -eq 1 ]; then
    say "  left (--no-root)"
elif [ "${#root[@]}" -gt 0 ] && ! command -v sudo >/dev/null && ! command -v pkexec >/dev/null; then
    say "  Neither sudo nor pkexec is here. As root: rm -rf ${root[*]}"
else
    if [ "${#root[@]}" -gt 0 ]; then
        printf '  %s\n' "${root[@]}"
        confirm "  Remove it?" && as_root rm -rf -- "${root[@]}" && printf '  removed %s\n' "${root[@]}"
    else
        say "  none"
    fi
    if [ "${#records[@]}" -gt 0 ]; then
        say "Its record of the root changes made from this account (those of other accounts stay, for them to undo):"
        printf '  %s\n' "${records[@]}"
        if ! command -v python3 >/dev/null; then
            say "  left: python3 isn't here to tell this account's from the others'."
        elif confirm "  Remove this account's?"; then
            as_root python3 -I -c "$own_records" "$(id -u)" "$JOURNAL/changes" "$DONE" || say "  They couldn't be removed."
        fi
    fi
fi

# ------------------------------------------------------------------ what stays
left="$(find /etc "$CONFIG/user-tmpfiles.d" -maxdepth 4 -name '*daprivacyscanner*' 2>/dev/null | sort)"
say
if [ -n "$left" ]; then
    say "Among what stays, these files were written for fixes you applied (they don't need the app):"
    printf '%s\n' "$left" | sed 's/^/  /'
fi
say "Settings the app changed for you (the desktop's, a browser's, NetworkManager's) stay as they are."
[ "$dry" -eq 0 ] || { say; say "Nothing was removed: this was a dry run."; exit 0; }
say
say "What is left to do by hand: delete the AppImage itself (DAPrivacyKit-*.AppImage), and its menu entry if"
say "an AppImage manager (Gear Lever, AppImageLauncher) made one."
