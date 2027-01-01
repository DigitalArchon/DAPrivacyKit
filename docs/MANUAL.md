# DA Privacy Kit: user manual

DA Privacy Kit looks over your Linux computer for common privacy problems, explains what each one
means for you, and fixes the ones it can fix safely. A scan only reads: it never changes anything and
never uses the network.

It is not antivirus, and it doesn't replace a system built for anonymity such as Tails or Qubes OS. It
makes an ordinary Linux desktop leak less.

For how the advanced tools work inside, see [TECHNICAL.md](TECHNICAL.md).

---

## Contents

1. [Install and start](#1-install-and-start)
2. [The window](#2-the-window)
3. [Run a scan](#3-run-a-scan)
4. [Read the results](#4-read-the-results)
5. [Fix what it finds](#5-fix-what-it-finds)
6. [History: undo a fix](#6-history-undo-a-fix)
7. [Save or share the report](#7-save-or-share-the-report)
8. [Online tests](#8-online-tests)
9. [Tools](#9-tools)
10. [Set-ups that last](#10-set-ups-that-last)
11. [From a terminal](#11-from-a-terminal)
12. [What the app keeps, and removing it](#12-what-the-app-keeps-and-removing-it)
13. [Troubleshooting](#13-troubleshooting)
14. [Report a problem](#14-report-a-problem)

---

## 1. Install and start

The app is one file, an AppImage. Nothing needs installing.

```sh
chmod +x DAPrivacyKit-*.AppImage
./DAPrivacyKit-*.AppImage
```

It runs on Ubuntu 24.04 and Linux Mint 22, Debian 13, and current Fedora, Arch and CachyOS, on 64-bit
Intel or AMD processors.

**Desktops.** The app is made for and tested on two: Cinnamon (Linux Mint) and KDE Plasma 6. GNOME, Xfce
and KDE Plasma 5 are not tested and not supported. The app has checks and fixes for their settings, but
none of that has been tried on a real machine: a result may be wrong, and a fix may not do what it says.
If you use it there anyway, look at each fix's dry run before applying it, and at History after.

**Check the download.** Each release is signed with the Digital Archon release key, fingerprint
`3AA5 C061 33BB C05A 4151  EA41 5B59 48EB 785E D3AF` (the key is `docs/release-key.asc` in the project's repository). With the `.asc`
from the release page next to the AppImage, `gpg --import release-key.asc` once, then `gpg --verify
DAPrivacyKit-*.AppImage.asc` says whether it is the file that was published; check that the fingerprint it shows
is this one. A copy of the app you already have does the same for the next one with **Verify a download**.
Each release also has a `.sha256` file beside the AppImage. With both in one folder,
`sha256sum -c DAPrivacyKit-*.AppImage.sha256` says whether the download arrived whole. Every release can
also be rebuilt from its source to the very same file, which shows it is what the source says it is:
[packaging/README.md](../packaging/README.md) has the one command for that.

**Updates.** The app never goes online by itself to look for a newer version of itself. Once your copy is more
than three months old, it says so at the top of the window, with the address of the releases page. What the app
keeps (History, accepted findings, your settings) carries on from one version to the next.

**Check for updates…** (in the welcome warning, beside the version, and on that note) asks only when you click it,
and says first who it contacts:

1. **Check now** asks GitHub (`api.github.com`) which release is the latest. GitHub sees your address and that you
   asked, as when you open the releases page in a browser; nothing else is sent.
2. If a newer one is out, **Download and verify** gets its AppImage and signature from `github.com`, which hands
   them over from its file servers (`release-assets.githubusercontent.com`), into a hidden folder beside your copy.
   The signature is checked against Digital Archon's release key, which your copy carries (never your own GnuPG
   keyring), and the new copy is asked its version (it is run once with `--version`). Anything that isn't verified,
   isn't the release's version or isn't newer than yours is deleted at once. Stop ends it.
3. **Replace this copy** (shown with the exact paths, and the commands that would do the same by hand) puts the new
   one in place of yours: the same file, the same name and permissions, because scheduled scans, the Outbox, the
   right-click entries and Boxes start the app by that path. The name keeps the old version number. Your old copy is
   kept beside it, hidden (`.DAPrivacyKit-<old version>-x86_64.AppImage.<old version>.old`), until the new one has
   started; the new one then removes it. Until then, the dialog's `mv -f …` command puts it back.
4. **Restart now** starts the new copy and quits this one; **Later** leaves this one running, and the next start
   is the new version.

It refuses to replace a copy in a folder other accounts can write to or that belongs to another account (see
below), and one you can't change (an administrator put it in `/opt`): download the new one from the releases page
then. Run from the source, or from a package someone made, the dialog says how to update instead (`git pull`, or that
package manager) and contacts nothing; a development build can't be updated this way. An AppImage updater
(AppImageUpdate, Gear Lever, AppImageLauncher) can also update it when you ask it to.

**No telemetry.** The app contains no telemetry, analytics or crash reporting of its own: no usage counts, crash
reports, traces or version pings. It goes online only when you start something that says so first (the online
tests, a browser download and its version check, Check for updates…), and those requests carry a generic browser
name (`Mozilla/5.0`), nothing of the app or your system. Before anything else, it takes the settings known to switch
telemetry on out of its own environment (and so out of what it runs for its work) and turns off the libraries' own;
its web framework's telemetry is off whatever your environment says; and its build checks that no known reporting
package ships in the AppImage. If something on your computer loads known telemetry code into every Python program,
the app refuses to start and says so. What it opens for you, your browser on a link or your file manager on a folder,
keeps your own settings. These guard against what is known: they can't prove that nothing else on your computer
reports. [TECHNICAL.md](TECHNICAL.md) (section 6, "No telemetry") says how, and how to check it yourself, for
example with a firewall that asks per connection, such as OpenSnitch.

**Keep it in a folder of your own** (such as `~/Applications`). Scheduled scans, the Outbox, the right-click
entries and Boxes start the AppImage from where it was when you set them up. The app refuses to set them up while
it runs from a folder other accounts can write to (`/tmp`, a shared folder) or that belongs to another account:
once the file was gone, someone else could put a program of their own there, and it would run as you. It says
so; move the AppImage, start it from there and set them up again.

**The window needs WebKitGTK 4.1.** Most desktops have it. If yours doesn't, the app doesn't start: it says
what to install (in a message box when started from the menu). It never opens in your web browser by itself:
there, any browser extension allowed on all sites could read the page, with your findings and file names, and
the browser may send what you type to an online spell checker or keep it. `daprivacyscanner --browser` runs it
in the browser anyway, if you accept that; the page then says so at the top. The app answers only programs of your
own account, and the link it opens works once (a browser from a Snap can't open the file the app hands it: open
the link the terminal shows instead).

| Distribution | Package |
|---|---|
| Debian, Ubuntu, Mint | `gir1.2-webkit2-4.1` |
| Fedora | `webkit2gtk4.1` |
| Arch, CachyOS | `webkit2gtk-4.1` |

**Install the administrator helper, once.** Some checks and fixes need root (for example, reading disk
encryption settings or turning on the firewall). The app never runs as root; it asks a small helper to do
those few things, and you approve each session with your password. Until the helper is installed, nothing
runs as administrator: scans leave out what needs it, and fixes that need it can't be applied.

```sh
./DAPrivacyKit-*.AppImage --install-helper
```

You can also do this from the app when it offers. That one password prompt names "/usr/bin/python3": it runs
this version's helper, checked by its fingerprint first, to install itself. After that the prompt names DA
Privacy Kit. Quitting with `~/TempBrowser` open asks for the password once more, unless administrator access is
open then: its prompt says DA Privacy Kit is closing and needs it to unmount `~/TempBrowser` (the files in it are
overwritten and deleted whether you give it or not). `--uninstall-helper` removes it.

A few things ask for your password again, every time, because of what they delete, show or let in: deleting system
logs, crash dumps or snapshots, a shorter time limit for the system log (set, or put back from History: the older
entries are deleted at once), watching every account's network traffic in the online tests, showing names of deleted
files that may be other accounts', installing or removing the helper, and putting back a remote access service (such
as SSH) when you revert the fix that turned it off. The prompt says which. If you don't give it, that isn't done.

**The first time it starts,** a short notice explains what the app is and isn't. Tick *Don't show this
again* to hide it. Click the app's name at the top left to read it again.

---

## 2. The window

Across the top:

| Item | What it does |
|---|---|
| **Scan** | Runs a scan. Read-only. |
| **with administrator access** | Tick it before scanning to let checks that need root read what they need. You are asked for your password. |
| **No admin access / Administrator** badge | Whether administrator access is active now. **Drop** ends it at once. |
| **What a scan reads…** | Exactly what a scan looks at, and what it never does. |
| **Tools…** | The tools (section 9) and set-ups that last (section 10). A tool opened from it takes its place; **‹ Tools** goes back. |
| **Online tests…** | Tests that need the network (section 8). |
| **History** | Fixes you have applied, with Revert (section 6). |
| **Light / Dark** | Switches the theme. |
| **Export…** | Saves or copies the report (section 7). |
| **Quit** | Closes the app (and anything it must close, such as the browser's RAM disk). What is still running (online tests, a download, cleaning files, the TRIM test) is stopped first; a fix being applied is finished (two minutes at most). Each step has a limit, so quitting always ends the app; a signal while it quits (Ctrl+C, a logout's) makes it hurry, and a second ends it at once. |

Below that are two panes:

- **Context** (left): facts about this computer that decide how serious each problem is, such as
  whether the disk is encrypted, whether it is a laptop, or whether a VPN is on.
- **Checks** (right): every check and its result. Above the list, **Filter checks…** narrows it as you type, and
  **show not applicable** also lists checks that don't apply to this computer.

At the bottom, the status line says what the app is doing, and **Messages** lists everything the app said in this
window, the short messages that go by themselves in the corner included (they can be dismissed with ×, and wait
while the pointer is on them). Nothing of it is saved. If the app stops answering, a notice at the top says so until
it answers again.

**Text size:** Ctrl+plus and Ctrl+minus make the text bigger or smaller in the app's window, Ctrl+0 puts it back
(remembered). The window also follows your desktop's text scaling. With the keyboard, Tab goes from control to
control (the first stop, *Skip to the checks*, jumps past the top bar); in a dialog, Tab stays inside it and Escape
closes it.

---

## 3. Run a scan

1. Decide whether to tick **with administrator access**. Without it, checks that need root can only
   partly look, and say so. With it, you type your password once; the access lasts for the
   scan and the fixes that follow, and ends after 5 idle minutes, when you click **Drop**, or right after
   a scan that found nothing a root fix could act on.
2. Click **Scan**. It takes a few seconds to a minute. While it runs the button reads **Stop scan**: the scan ends
   within seconds, nothing it found is used, and the report shown stays as it was.

A check that reads a network share (a drive's trash on a NAS, a share mounted under `/mnt`) asks it first: one
that hasn't answered in 10 seconds is taken as gone, left out, and the check says it couldn't check, never that all
is well. So does a check whose system service didn't answer.

The app opens on your last report next time, marked as saved until you scan again. The saved report
leaves out names and addresses that are only worth showing while the app runs (what starts at login, saved Wi-Fi
networks, the addresses the online tests saw): scan again to see them. Each new scan says
what is **new**, **resolved** or **changed** since the last one. What starts at login is compared with the last scan that
could read all of it, so an entry added while one couldn't is still marked new.

---

## 4. Read the results

### Kinds of result

Use the buttons above the list to switch between them.

| View | What it shows |
|---|---|
| **Findings** | Real problems to act on. Only these are counted. |
| **Hygiene** | Leftovers of normal use: caches, histories, the trash. Worth cleaning, not counted as problems. |
| **Info** | Things worth knowing, neither pass nor fail: which VPN you use, what starts when you log in, which apps sync your data. |
| **Accepted** | Findings you have accepted as known risks (see below). |
| **All** | Everything. |

The second set of buttons chooses the source: **Scan**, **Online** (the online tests) or **All**.

### Each row

- **Status**: passed, failed, a warning, couldn't be checked, or not applicable. Coloured only when
  there is a problem.
- **Severity**, from 1 to 10: **9–10** critical, **6–8** high, **3–5** medium, **1–2** low. The same problem can
  be more serious on one computer than another; a missing screen lock matters more on a laptop than on a
  desktop at home. The context decides, and the details say why. Data left on the disk (saved secrets,
  histories, caches) is one lower when the disk is encrypted: safe while the computer is off, though not from
  malware or someone using it while it is on.
- A severity shown as a **range** ("6–10") depends on something this scan couldn't tell, such as whether the disk
  unlocks with nothing typed (from the TPM without a PIN), which only a scan with administrator access can read.
  It is ranked, counted and notified about at the highest it could be, and the row says what would settle it.
- On the right, its button (**Fix…**, **Guide…**, **How to…**) and what can be done: **one-step fix** (applied after
  one look at what it changes), **step by step** (a guide, each step confirmed), **instructions** (the app explains,
  you make the change), **no fix here** (and why, in its details); **needs admin** when the check, or its fix, needs
  administrator access. The row's details say what can be undone, and what a fix deletes for good. The summary above
  the list counts findings by how serious they are (a coloured square and a number: a count, not a severity).

Click a row for its details:

- **Why it matters**: what leaks, and to whom.
- **What was found**: the evidence (settings, counts, paths). It never shows passwords, file contents
  or account names.
- **What to do**: plain instructions, naming the button that does it.

### "Couldn't be checked"

These are listed first, never hidden. Most need administrator access: use **Scan with administrator
access** at the top of the list. A check that couldn't look is never counted as a pass.

Others can't be told from this computer: a browser the app doesn't know (it reads Firefox, LibreWolf, Waterfox,
Zen and Floorp, and Chrome, Chromium, Brave, Edge, Vivaldi, Opera, Yandex, Helium, ungoogled-chromium and Cromite), a
setting left at a default the app doesn't know for that browser, a clipboard manager on a desktop without one of its
own (Hyprland, Sway, COSMIC), or a public DNS service answering while your lookups may leave outside the VPN. The
result says what wasn't read, and a pass only ever says what was: "none of the clipboard managers the app knows",
"the media players the app reads".

A file, a folder or a browser profile in your home that your account isn't allowed to read (a command run with `sudo`, or a
backup restored as another account, can leave one) makes the checks that look in it say so too, with its name and
how to make it yours again.

### Accepting a risk

If a finding is a risk you have decided to live with, open it and click **Accept the risk…**. You can add
a reason (kept with the report; in a redacted export it is redacted like the rest). It is then hidden, not
counted and not notified about, left out of what changed since the last scan, and no longer "to do" in
Before you travel, unless its severity rises; then it comes
back with a note saying why. **Un-accept** brings it back at any time (in the row, its details, or the
*Accepted* view).

---

## 5. Fix what it finds

Each problem's details offer one of these buttons:

| Button | What happens |
|---|---|
| **Fix…** | An automatic fix. You see exactly what it will change (the dry run), then confirm once. The settings it changes can be reverted from History; anything it deletes can't, so the dry run marks that, and you tick that you understand it. |
| **Guide…** | A step-by-step guide. Each step explains itself and its side effects. Steps the app can do have their own options, each shown and confirmed on its own. Steps that need you (a passphrase, a disk setting) give you the exact commands to run. |
| **How to…** | Instructions for this computer that you carry out yourself. The app doesn't make these changes (for example, encrypting a disk). |
| **Clean…** | Deletes caches or history, or turns off what keeps them. You see each place and each setting first. Where anything is deleted, one tick confirms the whole list, because deleting can't be undone; where only a setting changes, there is no tick, and History reverts it. |
| **Set up…** | Sets up an optional feature (section 10). |

Some rows say **no fix here** and explain why, and what you can do instead. Every problem the scan or
the online tests can find has one of these buttons, except two whose advice is the whole answer (a VPN
provider that is hard to trust; phone-home traffic, whose list names the check that stops each
connection).

**If a program has to be closed first,** the fix says so ("Close Firefox first"). The app never closes
your programs for you. It asks again when you click Apply: a program you started after opening the fix
stops it, with nothing changed, and Apply works once you have closed it.

**If something changed since you opened the fix** (a saved network given a password, a history that grew), Apply says
so and changes nothing: open the fix again to see what it would do now.

**After a fix is applied**, a dialog shows exactly what it did: each step, the commands it ran, the lines
it wrote, and the command that undoes it by hand. The same is kept in History (section 6). When a fix
fails part-way, the app tries to put back what it had already changed. The dialog then shows what was put
back and what couldn't be, and the attempt stays in History, marked failed, where you can try again to
revert the rest. Anything it had already deleted stays deleted.

### Easy fixes…

After a scan, **Easy fixes…** in the summary gathers the fixes that cost you nothing or next to nothing:
no questions, and nothing you would notice day to day. Each one says what it does and what it costs. The
settings they change can be reverted from History; what some of them delete can't be brought back. Those
delete only caches, which programs make again, or an old log or history that the fix names. Untick
any you don't want, look over the dry run, and apply. If any of those you keep deletes files, the dialog
lists everything that will be deleted, and one tick confirms it all. Each fix is applied separately and
appears separately in History, and when they are done, a dialog lists every one with what it did.

If your disk isn't encrypted, the Easy fixes dialog starts with what to do meanwhile: ways to keep the
most sensitive things off the unencrypted disk until you can encrypt it.

### Fixes being undone

If something (an update, another program, you) later changes a fixed setting back, the next scan shows a
red banner at the top saying which fix was undone. **Fix again…** reapplies it.

---

## 6. History: undo a fix

**History** lists every fix you have applied, newest first, with what each step changed and where the
change came from: the Fix… button, an Easy fix, or a guide's step and option. Under each step,
**Exactly what it did** shows the commands it ran (as root, for a system change), the lines it wrote into a
file, the files and folders it made, the command that undoes it by hand, and, once reverted, what putting
it back ran. You can copy any of them.

An attempt that failed after changing something is listed too, marked **failed**, with what went wrong and
what was put back. If a step couldn't be put back, its Revert button is there.

A fix is written into History before it changes anything, and each step as it is done. If the app stops
while a fix is being applied (it was killed, the computer lost power), History lists it as
**interrupted**: the steps it lists were made, and a step marked **not known** may or may not have been.
Settings and files it changed can be reverted; what a listed step deleted can't be brought back, and where that
is all it did, there is no Revert button. A system change whose answer never came back is settled the next time you give
administrator access with History open, from the administrator helper's own record; a system change it
made that History had no entry for appears as **Recovered**, and can be reverted too.

- **Revert** puts back what was there before, and removes any file or folder the fix created. If the
  setting has been changed again since, the app won't overwrite that without asking: **Revert anyway…**
  first says what it will do (for a file, put back the whole file as it was, losing what was changed in it
  since) and asks again. A file you or a program edited since gets only the fix's own lines put back, and
  keeps the rest. A folder the fix created that now holds something else (yours, or another program's) is
  kept, and the message says what is in it. Root changes are reverted as administrator.
- **Newest first.** When a later fix changed the same setting or file, the earlier one can't be reverted
  until the later one is: reverting out of order would put an old value back over the later change. The
  message names the later fix, and **Revert that one first, then this** does both, in order.
- Deletions (caches, history) can't be reverted. They are listed as such.
- **Forget reverted and old entries** or **Forget everything** clears History and its backups. The second deletes the
  saved report too: the page shows it until the next scan, and nothing of it is saved again. The results of an online test
  you run before that scan aren't saved either.
- History also offers to remove the administrator helper.

---

## 7. Save or share the report

**Export…** saves the report as text or JSON, or copies it. **Save…** asks for a folder and saves it there as
DAPrivacyKit-report-*date* (or DAPrivacyKit-everything-*date*), never over a file there, readable by you only
where the disk keeps permissions (the app says when it doesn't).

- **Redact** removes your name, the computer's name, account and network names, addresses, browser profile names,
  and paths in your home folder, so you can share the report for help. A path in a folder of your own goes whole,
  whatever its names (`~/[redacted]`); in a program's hidden folder the program's folders stay, for what they say,
  and the rest goes from the first name a person chose (`~/.var/app/org.example.Notes/data/[redacted]`). Read it
  before you post it all the same: a name that runs on like a sentence may be cut where the sentence seems to go
  on. The names of drives and shares go too, wherever they are mounted, and what is below them as under your home.
  What is in the system's own folders stays, also where one of those is a disk of yours (`/srv`, `/opt`), and so does
  a folder outside your home that nothing says is a drive (`/srv/data`).
- **Export everything…** also includes accepted findings and every change in History, with everything
  History shows: what each step ran and wrote, how to undo it by hand, what reverting ran, where the change
  came from, and failed attempts. Keep it with your backups. It never includes the backed-up files themselves.

---

## 8. Online tests

Some problems only show from the network: DNS leaking around your VPN, your router forwarding ports to
this computer, encrypted connections being intercepted, and similar. **Online tests…** lists each test and
every server it contacts, before anything runs. Only those are contacted: if you change the servers in `online.json`
while the dialog is open, it shows them to you first. Nothing about your computer is sent beyond what each test
needs, and the results never leave your computer. The tests connect directly, never through a proxy set in
your environment (`ALL_PROXY`, `https_proxy`): if one is set, the dialog says so, since the servers then see
this computer's own address rather than the proxy's.

What a test finds has a **Guide…** or **How to…** like any other problem, written for this computer from
the test's own result: the VPN connection to change, by name; the connection IPv6 leaks through; the
issuer of a certificate that isn't a site's usual one, and the command that removes a certificate added to this
computer where the test saw that one used (otherwise how to find which it is); the program behind each port
the router forwards; your router's page. Opening a guide never runs the test again. After applying a
Guide… step (switching to a DNS provider that supports DNS over TLS, closing a service the internet
reaches over IPv6), the row shows **couldn't be checked** until you run the test again, which the guide's
last step says to do.

To see your computer from outside, run this on another computer:

```sh
./DAPrivacyKit-*.AppImage --probe ADDRESS
```

---

## 9. Tools

Open them with **Tools…**. Tools work only on what you choose, only when you start them. They send nothing
anywhere (apart from the browser download, which names its servers first) and keep no record afterwards.

### Verify a download

Checks that a file you downloaded (an ISO, a package, an app) is exactly what its makers published.

1. Put the file's signature (`.asc`, `.sig`, `.minisig`) or checksum list (`SHA256SUMS`…) in the same
   folder. If they are missing, the tool says what to download.
2. Click **Verify a file…** and choose the file. Or paste a checksum from the download page.

The answer is one of:

- **Verified**: signed by the project's own key. The app carries the keys of Linux Mint, Ubuntu, Debian,
  Fedora, Arch Linux, CachyOS, Kali, Tails, Qubes OS, Whonix, openSUSE, Manjaro, EndeavourOS, Tor Browser
  and Mullvad Browser, Mullvad VPN, Proton VPN, IVPN, VeraCrypt, KeePassXC, Cryptomator and Mozilla, and the
  one this app's own releases are signed with (Digital Archon's).
  A file named as one project's (a Tails image, say) is verified only by that project's key.
- **Not verified: signed by X, but named as Y's file**: a project's key signed it, but its name is another
  project's. Either it was renamed by mistake, or someone who got hold of the first project's key is passing it
  off as the second's.
- **Not verified: signed with a key that has expired** (or **its signature has expired**): the date in a
  signature is the signer's own claim, so someone with an old key could sign a file today and date it back.
  For an old release, compare its checksum with the project's site; for anything new, get the current one.
- **Not verified: signed by an unknown key**: the signature matches, but the app can't tell whose key it
  is. Compare the fingerprint shown with the one on the project's website. Keys from your own GnuPG
  keyring or a key file you choose, SSH signatures and minisign signatures end up here. An SSH signature
  carries its own key, so anyone can make one.
- **Not damaged, but not verified**: a checksum matches. That proves the download isn't damaged, but not
  that nobody swapped both the file and its checksum.
- **Not verified: nothing to check it against**: no signature or checksum was found. The tool says what to download.
- **Don't use this file**: a signature or checksum doesn't match, or the key was revoked (by any copy of
  it the app sees: its own, a key file you chose, your keyring).

From a terminal: `daprivacyscanner --verify FILE` (exit status 0 when verified, 1 otherwise).

### Remove metadata

Photos and documents carry hidden details: where a photo was taken, who wrote a document, with which
device and software. Click **Choose files…**, then add what to look at: **Add files…** (one or several),
**Add a folder…** (with everything in its subfolders), or type a path and press Enter (exactly as the file is
named: a space at the start or end of a name counts). **Show what they
carry** lists every file with what it gives away. With many files, the buttons above the list narrow it
(**Where it was made**, **Who made it**, **The device**, **Nothing found**, **Can't be cleaned**), the box
finds a file by name, and clicking a file opens what it carries (**Show everything** for the rest).

Tick the files to clean (all of them are ticked at first, except those mat2 can't clean), then click
**Make clean copies**. The originals are never changed:

- a file you chose on its own gets its clean copy beside it (`photo.cleaned.jpg`);
- the files of a folder go into a new folder beside it, `Holiday (cleaned)`, with the same subfolders. A
  file that can't be cleaned gets no copy there and is listed, so nothing in that folder passes for clean.

The result says what is still in the copies, those that still say where, who, which device or a title or
comment, or still hold what a camera recorded along with a video (often its position), first, and **Open the folder** shows them.
The names of whoever commented on a document, or changed it with changes tracked, often stay in its copy, for the program that
cleans it leaves them, and so may the name of a folder of yours (`C:\Users\Jane`) that a link, a formula, a picture's description or Excel
itself wrote down, and the author in the head of a book's pages (EPUB), or in the data they carry for search engines: the app says so, with what to do about it. Accept the changes
and delete the comments in the document, say, then clean it again. It doesn't look at what the document itself says, nor in its macros
and variables, nor at the scripts in a book's pages, the comments in their code or a link in them like
`/home/jane/x.png`, which can be a part of a web site, nor, in a web page saved on its own, for a link to the author
(`<link rel="author">`) or data for search engines, which often names who wrote it.
A copy that couldn't be checked afterwards (the program that reads it failed or isn't installed, or it is a video
inside an archive) is listed with the reason and not counted as clean: look at it before you share it. Hidden files and folders
(names starting with a dot) are left out unless you tick **Include hidden files**; links aren't followed,
and folders on another disk aren't entered. A folder of up to 5,000 files is read in one go; **Stop** ends
reading or cleaning at once (what was cleaned before stays; nothing of the files it was on is kept). The copies it
cleans from are in hidden folders named `.daprivacyscanner-cleaning-…` while it works: quitting removes them, and
so does the next start if the app was ended part-way (unless the computer was restarted in between: then delete
any you find yourself). For a PDF, cleaning turns every page into a picture
(you can't select the text any more); tick **Lightweight (keep PDF text)** to keep the text, which removes
a little less. Needs `mat2` (the tool gives the install command). Right-click entries (below) open it on
the files or folders you right-clicked.

The two programs that read and clean your files (`exiftool` and `mat2`) open whatever is inside a file, so
they run in a sandbox of their own: no network, no home folder, the files read-only, and only the app's own
working folder to write in. A file made to break one of them gets no further than that. Where bubblewrap
isn't installed there is no sandbox for them, and the window says so.

### RAM disk

A folder in memory, `~/RAMDisk`, for work that shouldn't touch the disk.

1. Click **Open…**, choose a size (up to half your memory) and whether programs may run from it, then
   **Open**. Needs your password.
2. Use `~/RAMDisk` like any folder.
3. When you are done, click **Close and overwrite…**. The app overwrites every file in it, then removes it.
   Restarting the computer also ends it. A file saved in it while you type the password isn't lost: the RAM disk then stays open
   and the app says so. If you closed it and opened a new one in another window while the question was on the screen, your answer
   doesn't count for the new one: the app says so and asks again.

If a program still has a file open there, closing is refused and names the program ("Close X first"). If
something is mounted inside it (a vault, a network share, a drive), closing waits until you unmount it: its files
are never overwritten or deleted. The same if something is mounted over it, or over your home folder: the RAM disk is
then hidden, and what you see at `~/RAMDisk` isn't what is in it. If a second memory disk is mounted at `~/RAMDisk` too, the
app can't tell which is which and closes neither: take out what you need, unmount the upper one with the command it shows, and
try again. Copies that other programs made (thumbnails, recent-file lists) are outside it;
the tool says so.

The system's log doesn't note the RAM disk being opened or closed (the app keeps systemd from logging it), but it
does keep a line each time you give the app administrator access. After a restart that ended an open RAM disk, its
empty, read-only folder is left: opening uses it again, or **Put the folder back** returns it to how it was.

### Tor or Mullvad Browser in memory

Runs **Tor Browser** (hides your address through the Tor network) or **Mullvad Browser** (Tor Browser's
anti-tracking, without Tor; use it with a VPN) entirely from memory, in a sandbox. Nothing of the browser
is left on your disk afterwards.

1. Click **Set up…**.
2. **Open the RAM disk** (`~/TempBrowser`, 1536 MB by default, at least 1024 MB). Needs your password.
3. Click **Download…** on the browser you want. The app names the servers it will contact
   (torproject.org or mullvad.net), downloads the browser into memory, and checks its signature. Nothing
   is unpacked unless the signature is right. You can instead pick an archive you downloaded yourself
   (with its `.asc` file beside it) and click **Check and unpack**.
   - **This goes directly, not through Tor**, and so does the check for the latest version (in **Check and
     unpack** too, and before a later start, below). Your local network and your internet provider can see this
     computer contacting the Tor Project or Mullvad: the name it looks up, and the server's name in the connection,
     though not what it fetches. If you use bridges to hide that you use Tor, this gives it away. Each dialog says so
     before it goes on.
   - **Keep the download for next time** (off unless you tick it): once its signature is verified, the
     archive and its signature stay in `~/.cache/daprivacyscanner/browsers`, on the disk. Next time,
     **Set up from the kept copy…** uses it without downloading: it still asks the project's server whether
     it is the latest version (and isn't used if a newer one is out: download that instead, with **Keep the
     download** ticked so that it replaces the old copy, or delete the old one with **Delete the old copy…**) and
     checks the signature again. Kept on the disk, they tell anyone who looks at this computer that the browser was set
     up here (nothing of your browsing is in them), and deleting them (**Delete…** in the panel's list of
     kept downloads) doesn't erase them from the disk. One copy is kept per browser: a newer one replaces it.
   - **Set it up for Mullvad VPN** (Mullvad Browser only, ticked at first): its extension then sends every website
     through Mullvad's proxy in Zurich, which only Mullvad VPN's tunnel reaches, so with the VPN not connected no
     page loads until you turn the proxy off in the extension. Its permissions are granted, so it doesn't ask when
     first opened, and secure DNS is off, as the extension advises with the VPN. Untick it if you don't use Mullvad
     VPN. The browser's card then says it is set up, and how to undo each part in the browser. It is made for the
     Mullvad Browser versions it was tried with (15 and 16): for another, the card says it wasn't set up, and why.
4. Choose the options:
   - **Run it in a sandbox** (keep it ticked): the browser can't see your files, keys or other
     programs. Untick only if you need a screen reader or an input method for Chinese, Japanese or Korean.
   - **Allow sound**: leave it off unless you need it. The sound server is outside the sandbox and gives
     away more than sound; the panel lists what.
   - **Give it a display of its own (Xephyr)**, on X11 only, ticked wherever Xephyr is installed: the browser
     then can't see or type into your other windows (on X11 any program on your display can read what other windows
     show and every key you type, and type into them, even into a terminal). It costs copy and paste between them.
     Untick it only knowing that. Without Xephyr the panel gives the command that installs it, and the browser starts
     on your display only once you tick **Let the browser use this display anyway**.
   - For Tor Browser, **how it connects**: directly, or through a built-in bridge (obfs4, Snowflake, meek)
     or **Bridges I have…**. Use bridges where Tor is blocked. (Tor Browser's own Connect page is
     switched off in the sandbox; choose here instead.)
5. Click **Start Tor Browser** or **Start Mullvad Browser**.

Tor Browser starts at the **Safest** security level (JavaScript off on most sites). If a site needs more,
lower it with the shield button in the browser's toolbar. Mullvad Browser starts at **Standard**.

Either way the graphics drivers keep no cache of what pages draw with WebGL: a website could time such a cache
to tell it had been on this computer before, under another site or after New Identity. For Tor Browser or
Mullvad Browser you installed yourself, the scan checks the same thing, and its **Easy fix** keeps the graphics
driver from caching that browser's shaders, for it alone: games and other programs keep their caches. A browser whose
package starts it without its own start script (the AUR's `mullvad-browser-bin`) is found too. Started that way it shares
the graphics cache with your other browsers, so a website could link your private visits in it to your everyday ones
in, say, Firefox: the scan names those browsers. **Fix…** gives it a menu entry of your own that starts it through that
script, with the profile it uses now. (`mullvad-browser-latest-bin` puts the browser where its script can't use it as it
is: the scan says so, and what to ask its maintainer.) Tor Browser from the AUR (`tor-browser-bin`) starts through its
script, but its package unpacks it again at every update, which removes the block: the Easy fix also gives it a menu
entry of your own that starts it with the cache off, so updates don't undo it. Typed in a terminal, `tor-browser`
starts it without that entry.

**Files in and out.** The browser sees only its own folders:

- **The Outbox** (`~/TempBrowser/Outbox for Tor Browser`, or for Mullvad Browser): copy files into it with
  your file manager, and the app removes their metadata and puts the clean copies in *To upload*. The
  originals go to *Originals* inside it, and a file that can't be cleaned to *Not cleaned* (it isn't passed
  on). A file is passed on once it has finished arriving; one named as a copy still under way (`.part`,
  `.crdownload`) is left alone until it has its real name. It is made with the browser, and the panel lists what
  it did; **Turn it off** removes it once it is empty. Closing `~/TempBrowser`, or quitting the app, deletes all of it,
  *Originals* and *Not cleaned* included (the close dialog lists what they hold): copy out what you need first, and copy
  files in rather than move them. The app empties it
  while it is open. If you have the permanent Outbox (`~/Outbox`) set up, the panel says to use that one
  instead, and to copy the clean files from `~/Outbox/Cleaned` into *To upload*.
- **Add a file to upload…** copies one of your files into the browser's *To upload* folder, cleaned of
  metadata first by default. The file's name goes with it. A file you drag into *To upload* yourself goes
  as it is. A link inside `~/TempBrowser` is never followed (the browser could have made one that points at a
  file of yours): choose the file itself. While something else (a drive, a vault, another folder) is mounted inside
  `~/TempBrowser`, nothing is copied in and no browser starts, as the files could end up there: the panel says what to unmount.
- Finished downloads are listed in the panel. The app says what each really is, whatever its name (a
  program disguised as a PDF is named as a program). **Save…** copies one out to a folder you choose.
  **View offline…** opens a document or picture in your usual viewer with no network, so the document
  can't contact anyone. On X11 it opens in a display of its own (one window, Xephyr) wherever Xephyr is installed,
  so a file that took the viewer over couldn't read or type into your other windows; without Xephyr, or for a viewer
  from Flatpak, it opens on your display only once you tick that it may. A viewer from Flatpak must be closed first
  (if it is open, it would be given the file with its network), and a web browser from Flatpak isn't used: choose a
  document viewer as the default for that kind of file instead.

**Before you start, the panel may warn about:**

- **Swap on disk**: memory can be written to disk. **Turn swap off for this session** stops that until
  you turn it back on or restart. It says first if you don't have enough memory.
- **Thumbnails, crash dumps or file search** that would keep copies on the disk, each with a button to
  fix it.
- **No passt installed** (Mullvad Browser): without it, the browser can see your local network. Install
  `passt` with the command shown. With it, the local network is fenced off, all but your router's public
  address, which your computer doesn't know: many routers show their settings page there too, so give that
  page a password of its own.
- **X11 desktop**: on your display the browser could read and type into your other windows; a display of its
  own (Xephyr) keeps it from them, and is the default where Xephyr is installed. Wayland is safer still.

**What the sandbox can't hide** from a website that got past the browser's own protections is listed in the
panel: among it, when the computer was started, which stays the same until you restart (restart between
sessions you want kept apart), and the id of the disk the system's programs come from, which stays the same even
after a restart.

**What else the sandbox does**: it filters what the browser may ask the kernel (not its keyring, mounting, tracing
other programs, or its less used parts, where flaws are found), and Mullvad Browser's lookups, which go through a
filter that won't answer your local network's names and addresses (your router's, this computer's, other
devices'). Messages from inside the sandbox, such as Tor's, are shown as quotes, never as the app's own words.

**It is for one session, or a few over a day.** It doesn't update itself. If you start it more than 24
hours after setting it up, it first checks for a newer version and won't start if one is out: save what
you need, close `~/TempBrowser`, and set it up again. That check asks the project's server directly, not through
Tor, as the download did: your local network and your internet provider see this computer contacting it (with
bridges, that reveals Tor use). The dialog before **Check and start** says so.

**Finishing:** quit the browser, then **Close and overwrite…** (or just quit the app, which closes
`~/TempBrowser` too). Closing is refused while the browser runs. Quitting while another program still has a file in it
open (a viewer **View offline…** opened, say) asks first: **Quit anyway** leaves `~/TempBrowser` open, with its files,
and the panel says so, and why, the next time you open it. Only the window that opened `~/TempBrowser`
closes it when you quit: a window the right-click entries opened (Verify download…, Remove metadata…) leaves it
as it is. On KDE Plasma, logging out with the app open closes it too, with no password: Plasma closes the app's
window, the app overwrites and deletes what is in it, and the computer unmounts it once you are logged out (the empty
folder it leaves goes the next time you start the app). On Cinnamon, quit the app before you log out: logging out ends
the app with the display before it can overwrite anything, and `~/TempBrowser` can stay mounted until you restart.

### Try an app

Run a program you don't know yet where it can do no harm: in a sandbox, with a made-up home folder in place
of yours.

**What this is: a way to watch a program, not a guarantee.** A trial keeps a program from your files, and
without a network from sending anything, while you see what it does. It is not proof that a program is safe:
one built to break out of a sandbox can try the kernel, the screen, and the graphics card's drivers if you
give it those. Don't run what you know to be hostile, and don't take a quiet trial as a clean bill of health.

**Try something…**, then choose:

- **A file you downloaded**: an AppImage, a program, a script, an archive (tar, zip) or a `.deb` package. A
  copy is tried; the file itself isn't changed or run. A `.deb` is unpacked, never installed.
- **An app that is installed**: started with a throwaway home, as on a first run. Your real profile isn't
  touched.

Copying a large file in, or unpacking an archive, can take a while: **Stop** beside **Prepare it** ends it, and
nothing of it is kept.

Before it starts you choose its **network** (none, or its own with your local network fenced off, its lookups
filtered and the hosts it contacts listed; the second needs the `passt` package) and what it gets (the graphics card,
sound, and on X11 a display of its own, ticked wherever Xephyr is installed: without it the program could read and
type into your other windows, so it starts on your display only once you tick that it may). The graphics card is off
to begin with: with it the program draws as it would outside, smoothly and with 3D, at the cost of the card's drivers
handling what the program sends them, which is where a program trying to break out would look first. Without it the
processor does the drawing. **Let it start sandboxes of its own** is ticked for a program that looks like it needs
them (Electron and Chromium apps, apps built on WebKitGTK): it lets the program reach more of the kernel, and the
window says so. Whatever you choose, what the program may ask the kernel is filtered, and 32-bit programs can't make
connections in the sandbox. Sound gives it this computer's sound server, which runs outside the sandbox:
with it the program could also record from the microphone, read your user and computer names, and have the
sound server connect anywhere, even with no network of its own. The window lists this when you tick it. Then
**Start the trial**, use the program, and close it or **End the trial**.

A trial also runs in a group of its own with a limit on the memory and the number of processes it may take
(about two thirds of this computer's memory, and 1024 processes), so a program that asks for memory or starts
processes without end is killed instead of taking the computer with it. The window says what the limit is, or
says plainly when there is none here. A Flatpak app puts itself in a group of Flatpak's own, which the app
doesn't limit.

You see:

- **Decoy files**: the trial puts made-up SSH keys, browser profiles, wallets and documents in its home. A
  program that opens them has gone looking for things it has no business with.
- **What it asked the desktop for** (a Flatpak app): every Flatpak app can ask the desktop to open a web
  address in your usual browser or to start itself at every login, and the desktop asks you first. If an
  autostart entry or a new permission appeared while it ran, the result names it, so you can undo it.
- **Network**: the hosts it contacted, with how much it sent to each. What it sent is encrypted and can't be
  read.
- **What it wrote in its home**: on your computer these files would be in your home folder.

**Discard the trial** removes everything of it. If a file in it has another name outside the trial (a hard link), only
the name in the trial goes, and the app says so. A trial shows what a program does while you watch, not what
it would do next week. The program can still read what the system tells any program about the computer: the
kernel's command line (which often names your disks' ids), an id that stays the same until a restart, the
processor, and the names of the servers whose shares are mounted. Hiding them would stop programs that start
a sandbox of their own, as GNOME's thumbnails and the web pages in GNOME apps do. The list of what is mounted where also gives the real path of its home folder,
which is in your cache folder for a trial on the disk, or in your home folder for a Box, and names your
account. Of your settings it sees only what programs read — fonts, certificates, the desktop's defaults and
your time zone — and nothing of your accounts, network or VPN settings, package mirrors, or anything put in
`/etc/environment` for every program to read.

### What does this app keep?

The scan knows where many apps keep their data, but not every app. This tool shows what any one app does on
your computer. Close the app, choose it under **Choose an app…**, and **Start the app and watch it**. Use
it as you normally do, then **End the watch and show what it did**.

It needs administrator access from the start until you end it, because only root can watch which files a
program opens. The window says so first. End the watch as soon as is practical; the access is given up the
moment it ends.

You get:

- **Who recorded what you opened**: files written during the watch that hold the names of the files you
  opened (an attachment or download opened from a temporary folder counts too), such as a thumbnail, a
  recent-files list, the desktop's notes on files or the app's own history, and which program wrote each.
- **Files it writes to all the time**, by name, with what kind of file each is. Your own documents saved
  again and again are counted here, not named.
- **Sensitive places it opened**, such as your SSH keys or a browser's profile. An app opening its own
  profile is normal; anything else deserves a second look.
- **Where it read and wrote**: its folders with counts of files read, changed, made and deleted.
- **What your other programs wrote meanwhile**, counted per program and folder: an app that hands its work to
  a background program of its own shows here. If the app was already open somewhere, the window says so
  before you start; if it hands over to a copy it couldn't see, the result says it opened nothing.

Your own files are counted, never listed, and nothing is saved: the result is gone when you dismiss it or
quit. The tool can't see what other accounts or system services record, nor inside compressed or encrypted
files.

### TRIM test

Checks that your SSD really drops data once it is deleted. The app writes about 250 MB of test files,
deletes them, trims the disk and reads the whole disk back to see whether any test data survives. It
takes a while (the screen says how long) and needs your password. Click **Test…**, choose the disk, and
click **Start the test**.

- **Pass**: once trimmed, deleted data can't be read back by plugging the drive in somewhere else.
- **Fail** or **inconclusive**: the result explains, and offers **Turn on TRIM…** where TRIM isn't
  reaching the drive.

Only encryption protects deleted data against every method. The test also says whether the drive claims
to encrypt by itself (treat that as a bonus, never a replacement).

### Deleted file names

Even after a file is deleted, its name can stay readable on the disk. Click **Look…**, choose the
filesystem, and see which names remain. The list is shown once and never saved.

- **ext4**: current kernels (Linux 5.13 and later) overwrite a name in its folder as the file is deleted,
  but the filesystem's journal keeps copies of the folder's records as they were before, names and all,
  until it has wrapped round: minutes to hours on a busy computer, days on an idle one. The list reads the
  journal and the folders. A folder you deleted is listed where it was, marked *deleted folder*.
  - **Clear the journal…** removes the names in the journal at once. The kernel writes everything the
    journal holds to its place and overwrites the journal with zeros; nothing is lost, and it takes about
    a second on an SSD. It clears the journal of the whole filesystem, so every folder's names and every
    account's. Needs Linux 5.14 or later; on an older kernel the names go by themselves as the journal
    wraps. Files you delete afterwards leave their names in the journal again.
  - The journal also holds records of folders the app can't tie to one of yours: other accounts', the
    system's, folders whose traces are too faint. It counts them and doesn't show their names.
    **Show those names…** does, after telling you whose they can be; many are of files that still exist.
    Clearing the journal removes them with the rest.
  - Names an older kernel left in a folder's own records: tick the folders and click **Clean the chosen
    folders…**. The app overwrites the old names in place (or rebuilds a large folder, **Rebuild
    instead…**: every file stays in the folder while it runs). It won't touch folders a sync service uses,
    or ones a program is using; it can't see other accounts' programs, the system's, or a folder shared over
    the network or with a virtual machine, so stop those yourself. If the app is ended part-way (a crash, a
    power cut), the panel offers **Finish it** next time. On current kernels (Linux 5.13 and later) names of
    recently deleted files are in the journal, so clear the journal first.
- **btrfs**: **Trim now and check again**.

Clearing takes the names off the filesystem. A drive's flash chips can keep an old copy until the drive
reuses the space: only disk encryption protects against someone who reads the chips.

### Before you hand over a drive

Before you give someone a USB stick, SD card or external disk: **Choose a drive…** lists what it carries
besides your files (trash, thumbnails, files other systems leave, lock files with your name). You see
every file before anything is deleted, and only those are: one that changed since stays. (On a stick or a card with FAT or
exFAT, a file replaced by another of the same name, size and time can't be told from it.) Folders and files the app
couldn't look into are listed, so you know what it can't say anything about. On a drive with a great many files, the app stops after a
while and says so: **Look at the rest of the drive** goes on from there, on that same drive. Deleting doesn't erase; to erase, see *Retire a drive*.

### Retire a drive

Selling or throwing out a drive: what really erases it depends on the kind of drive. **Choose a drive…**,
type its name to confirm, and the tool gives the right commands for that exact drive, which you run
yourself. It is honest about what works:

- **Encrypted SSD**: destroying the encryption key (crypto-erase) is the strong option.
- **Hard disk**: one pass of zeros, checked, or the drive's own Secure Erase.
- **USB stick or SD card**: there is no reliable erase. Destroy it if it held secrets unencrypted.

The drive the system runs from is refused, and so is any drive while the app can't tell whether the system runs from
it (it says what to do then: a `/boot` that is only mounted when it is opened may have to be opened first). If something on the drive is in use, the first steps close it. If the drive is one of several that hold the same
things (a mirror, a volume group), the guide says which others, leaves their data and encryption keys alone, and takes
this drive out. A drive that holds the encryption keys of another one (a separate LUKS header) is refused, for without them
the other could never be opened again. If a key file of another encrypted volume is on it, or the app can't tell because only the
administrator may read `/etc/crypttab`, a step says what to look for and copy first. If that file names a key or a header in a
folder only the administrator may look into (`/root`), the app can't tell which drive it is on: **Look where they are** asks for your password,
reads that and changes nothing. Until then a drive that could have the header gets no commands. Each command that erases also asks first whether the
drive is in use: if it answers "Device or resource busy", nothing is erased. Close what uses the drive, then choose it
here again. The commands name the drive by its lasting name
(`/dev/disk/by-id/…`, with its model and serial), which stays with it when another drive is plugged in or the
computer is suspended or restarted; the first command shows the drive, so you can check it is the one you mean.

### Before you travel

A checklist of the scan's checks that matter on a trip (at a border, in a hotel, on airport Wi-Fi), each
with its last result and its fix, guide or instructions.

### Presentation mode

Before you share your screen, **Turn on…** hides notification banners and pauses clipboard history
(on KDE Plasma 6, Klipper is turned off in the system tray and back on afterwards; where the app can't
reach it, it says so). **Presentation mode · Turn off** in the top bar puts everything back as it was: use it in
the window that turned it on. Closing that window puts everything back too; closing another window of the app (one
the right-click entries opened, say) leaves it on. While it is on, **What it changed…** lists each setting it
changed, the commands that did it, and how each goes back by hand. It isn't a fix: nothing of it is in History.
The app looks again every 20 seconds: if banners show again (somebody turned them back on in the desktop's menu, or the desktop's panel was restarted) or a
clipboard program was started since, the bar at the top says so and offers **Turn it on again**. Look at the bar before you share
your screen.

### Camera and microphone

**Show…** lists, live, which programs are using the camera, a microphone, or recording the screen. It only
looks; nothing is stopped.

---

## 10. Set-ups that last

These are in the Tools panel too. Each is set up through a short guide, and removed from History like a
fix.

- **~/Ephemeral**: a folder kept in memory permanently. Whatever you put there is gone at every restart,
  or at every logout if you choose that. For files that should last but stay private, the guide suggests
  an encrypted Cryptomator vault.
- **~/Outbox**: drop a file in, and a cleaned copy (metadata removed) appears in `~/Outbox/Cleaned`; the
  original moves to `~/Outbox/Originals`. A file that can't be cleaned goes to `~/Outbox/Not cleaned`, and
  so does one whose cleaned copy still says where it was made, who made it, the device or a title or
  comment, or holds what a camera recorded along with a video, one whose cleaned copy couldn't be checked, or one that
  couldn't be cleaned at all (it can't be read, or there isn't room); the others are
  still cleaned, and the notification counts both. A file is taken once it has finished arriving. Nothing is
  deleted. It has to be a folder: with a link to another place there, nothing is cleaned, and the guide says how to
  put that right.
- **Right-click entries**: adds *Verify download…* and *Remove metadata…* to the file manager (Nemo,
  Dolphin, Nautilus).
- **A Box for an app**: keeps an app you need but don't fully trust in a sandbox for good, with a home
  folder of its own in `~/Boxes`. It starts from the menu as *NAME (in its Box)* and can't read your files.
  To give it a file, put the file in the Box's `Exchange` folder; the app finds it in `~/Exchange` (a Flatpak
  app at the folder's own path, `~/Boxes/NAME/Exchange`). You can
  make a Box from an installed app, a Flatpak app, or a program you have just tried (**Keep it in a Box…** in
  *Try an app*). **Open…** in the Tools panel lists your Boxes with each one's last runs in numbers: how
  long, how many files written, how many hosts contacted and how many of those were new. No names of files
  are kept. Sites aren't kept by name either, but each as a code, so the next run can count the new ones:
  anyone who can read the Box's folder could check whether it contacted a site they have in mind (the app's
  own files in its home, a browser's history, can say more anyway). Reverting a Box in History removes its
  menu entry and settings; its data in `~/Boxes` stays until you delete it. As in a trial, a Box on X11 gets a
  display of its own wherever Xephyr is installed (its guide's **Let it use this display (X11)** opts out, the risk
  said), and **Let it start sandboxes of its own** is for an app that needs them.

---

## 11. From a terminal

The window is how the app is meant to be used. These options are there for testing, and for what the
app itself sets up: scheduled scans, the file manager's right-click entries and the Outbox call
them. A terminal scan shows the same results as the window, but fixes are applied and reverted only
in the window, where each one is shown before it is made.

| Command | What it does |
|---|---|
| `daprivacyscanner` | Opens the window. `--browser` opens it in your web browser instead. |
| `daprivacyscanner --scan` | Scans and prints the report. Add `--json`, `--redact`, `--admin`. Exit status 1 when there are findings. |
| `daprivacyscanner --schedule daily` | Scans every day (or `weekly`; `off` stops it) and notifies you only of new or worse findings, fixes that were undone, and new programs that start at login. It says how many, never which: a notification can show on the lock screen and stay in its history, so open the app to see which. A scheduled scan that finds something has still done its job: systemd shows it as failed only when the scan couldn't run. |
| `daprivacyscanner --dry-run [CHECK]` | Prints what a fix or guide would do, without doing it. `--dry-run easy` shows the Easy fixes. For an online test, the guide is built from its result in the saved last report, once it has run. |
| `daprivacyscanner --online` | Runs the online tests (after listing who they contact). |
| `daprivacyscanner --verify FILE` | Verify a download. `--key KEYFILE`, `--checksum HEX` add a key or a checksum. Exit status 0 when verified. |
| `daprivacyscanner --tool verify\|metadata FILE…` | Opens the window on that tool. |
| `daprivacyscanner --export FILE` | Writes everything the app keeps, for your backups, into a new file only you can read (never over a file that is there: "FILE (2)" instead). |
| `daprivacyscanner --probe ADDRESS` | From another computer: which ports of ADDRESS answer. |
| `daprivacyscanner --install-helper` / `--uninstall-helper` | Installs or removes the administrator helper. |
| `daprivacyscanner --version` | Prints the version (`DA Privacy Kit <version>`) and exits. |

With the AppImage, use `./DAPrivacyKit-*.AppImage` in place of `daprivacyscanner`.

---

## 12. What the app keeps, and removing it

Inside, the app goes by `daprivacyscanner`: its command, the folders below, its helper, and the units, menu
entries and settings files it writes for you carry that name.

| Where | What |
|---|---|
| `~/.local/state/daprivacyscanner/` | The last report, the summary of the last scan (statuses only), accepted findings, and History with its backups; after an update, until the new copy has started, which old copy it is to remove (`update.json`). |
| Beside the AppImage | Only while an update is under way: the download, in a hidden `.DAPrivacyKit-update-…` folder (deleted if it isn't put in place, and when the app quits), and the old copy, hidden, until the new one has started. |
| `~/.config/daprivacyscanner/` | Window preferences (`ui.json`) and online test settings (`online.json`). |
| `/var/lib/daprivacyscanner/changes` | The helper's record of root changes, so they can be reverted. |

History can forget its entries and the last report.

**To remove the app completely**, first revert in History any fix you want undone: the fixes you applied
don't need the app and stay in place, but once History is gone they can only be undone by hand (**Export
everything** in History writes down how, for each). The script below says how many there are, those of a fix that failed part
way too. Then run the uninstall script from the project's
repository, [packaging/uninstall.sh](../packaging/uninstall.sh):

```sh
bash uninstall.sh --dry-run     # shows what it would remove
bash uninstall.sh               # asks before each part
```

It turns off scheduled scans, removes the Outbox's watcher and the file manager's right-click entries (they
run the app, and would be left pointing at nothing), the two folders above, and, with your password, the
helper and its record of the root changes made from your account (what other accounts of this computer changed stays on
record, so they can still undo it). It leaves your own files (~/Outbox and what is in it, ~/Ephemeral)
and every setting a fix changed, and lists the files in `/etc` that fixes wrote. `--keep-data` keeps History
and your settings for a later reinstall. It works without the app, so also after the AppImage is deleted.
Last, delete the AppImage itself.

By hand, the same is: remove the helper (History, or `--uninstall-helper`), turn off scheduled scans
(`--schedule off`), revert the Outbox and the right-click entries in History, delete the two folders above
and, unless another account of this computer uses the app, `/var/lib/daprivacyscanner` (it holds what is needed to undo
their root changes too), and delete the AppImage.

---

## 13. Troubleshooting

**The password prompt says "python3".** That is the prompt for installing the helper (it runs this version's
copy, checked first, to install itself). Once it is installed, the prompt names DA Privacy Kit.

**"The administrator helper isn't installed" (or "is from another version").** Install this version's: from the
note at the top of the window, or `--install-helper`.

**The app says it needs WebKitGTK 4.1 and doesn't start.** Install it; see section 1.

**Many checks say "couldn't be checked".** Scan with administrator access.

**A fix says "Close X first".** Close that program and try again. The app never closes programs for
you.

**The browser tool says the sandbox can't be used (Ubuntu 24.04 and later).** Ubuntu's AppArmor stops
bubblewrap. The panel gives two ways round it, with what each costs.

**The browser won't start: "a newer version is out".** Save what you need from its Downloads, click
**Close and overwrite…**, and set it up again.

**Check for updates… says the download isn't verified.** It was deleted and nothing changed. If the release is
signed with a key your copy doesn't know yet (the release notes say so), download the new AppImage from the releases
page and check it by hand as in section 1. "GitHub didn't answer the question now": it answers 60 questions an hour
from one address; try again later.

**Something is wrong on GNOME, Xfce or KDE Plasma 5.** Those desktops aren't supported; see section 1.

**Closing a RAM disk is refused.** A program still uses a file in it: the message names the program;
close it first. Or something is mounted inside it or over it: the message names that too; unmount it first. Or something was
saved in it while you typed the password: take it out if you need it, then close again.

---

## 14. Report a problem

The app is a public beta, and it never reports anything by itself: a problem reaches the project only
if you send it.

- **A check that is wrong about your computer, a fix that doesn't do what it says, or anything else
  that isn't a security hole:** open an issue at
  <https://github.com/DigitalArchon/DAPrivacyKit/issues>. Say which distribution and desktop, and
  the app's version (at the top of a report). A report helps: **Export…** with **Redact** ticked leaves
  out names, the host name, addresses and paths under your home folder. Read it before you attach it,
  since an issue is public, and never attach an unredacted one.
- **A security hole** (the helper doing more than it should, a way out of the browser's sandbox, a
  secret in a report): email it privately, as [SECURITY.md](../SECURITY.md) describes, and don't open
  an issue for it.

