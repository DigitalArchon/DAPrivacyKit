# DA Privacy Kit bug review

Reviewed revision `014859b` (0.1.0b12) on 2026-12-19. This review found **15 reproducible issues**. Three have high priority because an ordinary action can disclose private information or leave a desktop setting changed without an undo record. The findings below give the triggering conditions, observed result and a suggested correction.

## High priority

### 1. Redacted reports disclose part of a Firefox profile name

A scan of a Firefox profile named `abcdefgh.Work ProjectOrchid` produced `Firefox profile [profile] ProjectOrchid` in both the redacted text export and the redacted JSON export. The profile matcher stops at the first space. Someone sharing the report can therefore disclose a client, project or personal name even after choosing redaction. Redact the complete known profile name wherever it appears in evidence and paths, and cover multiword names in both export formats. [Profile matchers](../src/daprivacyscanner/report.py#L38) · [Redactor](../src/daprivacyscanner/report.py#L253)

### 2. Closing a second app instance turns off Presentation mode during a presentation

With two app instances using the same Cinnamon fixture home, the first enabled Presentation mode and disabled notification banners. Shutting down the second restored banners and removed the saved state while the first instance remained open. File-manager tools can open their own app instance, so closing a tool window can expose the next notification during screen sharing. Record which instance enabled the mode and restrict automatic restoration on exit to that instance. Keep the explicit off and crash-recovery paths available. [Instance shutdown](../src/daprivacyscanner/server.py#L3592) · [Shared presentation state](../src/daprivacyscanner/tools/presentation.py#L272) · [File-manager entry point](../src/daprivacyscanner/tools/owner.py#L1)

### 3. A successful settings change can disappear from History when verification fails

In a single-action screen-lock plan, the first GSettings read returned `false`, the write successfully set `true`, and the verification read failed. The plan returned `ok=False` and `entry_id=None`. The setting remained `true` and History was empty. The action captures the previous value but returns its undo record only after verification, so the error handler has nothing to roll back. Preserve the previous value and the successful write in the failure record so the app can restore the setting or offer a retry in History. [GSettings action](../src/daprivacyscanner/fix.py#L468) · [Rollback and History handling](../src/daprivacyscanner/fix.py#L2289)

## Medium priority

### 4. One legal Linux filename can prevent the entire scan from completing

An autostart entry named with the bytes `archived-`, `0xff`, `.desktop` made the scan API return HTTP 500. Renaming that same entry to valid UTF-8 restored HTTP 200. Python preserves arbitrary filename bytes when listing the directory, but baseline generation then encodes the inventory string with strict UTF-8 and raises `UnicodeEncodeError`. Both interactive and scheduled scans use this baseline. Encode inventory names with a filesystem-compatible error handler while preserving existing hashes for valid UTF-8 names. [Inventory hashing](../src/daprivacyscanner/history.py#L159) · [Scan API](../src/daprivacyscanner/server.py#L807) · [CLI scan](../src/daprivacyscanner/app.py#L271)

### 5. Clearing only Chrome's cache earns a pass for clearing browsing history

With Chrome sync disabled and `ClearBrowsingDataOnExitList` set to `["cached_images_and_files"]`, the history check reported “Browsers clear history when they close.” The guide also treated that browser as already covered. A second fixture listed `browsing_history` but explicitly prohibited history deletion via `AllowDeletingBrowserHistory=false`. It also passed. Check for the history category, apply the overriding deletion policy, and use the same result in the guide. [Detector](../src/daprivacyscanner/checks/browser.py#L591) · [Guide](../src/daprivacyscanner/checks/guides/browser.py#L72) · [Chromium policy definition](https://chromium.googlesource.com/chromium/src/%2B/refs/heads/main/components/policy/resources/templates/policy_definitions/Miscellaneous/ClearBrowsingDataOnExitList.yaml)

### 6. The history-clearing guide disables all Chrome sync unnecessarily

The proposed policy sets `SyncDisabled=true` across profiles to clear browsing history, download history and cache. The guide says this is required. Chrome required sync to be disabled through version 114. From version 115 it disables sync for the applicable data types automatically, so applying the guide can also interrupt unrelated bookmark and password sync. Generate the narrower policy on supported Chrome versions and make the guidance conditional for older versions and other browsers. [Guide and generated policy](../src/daprivacyscanner/checks/guides/browser.py#L84) · [Chromium version-specific behavior](https://chromium.googlesource.com/chromium/src/%2B/refs/heads/main/components/policy/resources/templates/policy_definitions/Miscellaneous/ClearBrowsingDataOnExitList.yaml)

### 7. Opt-outs from different Chrome accounts combine into a false privacy pass

In a signed-in profile with sync off, one account disabled password storage and a second disabled address and payment storage. The check passed and said nothing was kept in the account. Neither account had disabled all three types. The detector unions every account's disabled types, whereas Chromium looks up the settings for an individual account. Evaluate the active account's entry and return an uncertain result when the active entry cannot be identified. [Account preference collection](../src/daprivacyscanner/checks/browser.py#L1066) · [Account-storage verdict](../src/daprivacyscanner/checks/browser.py#L1100) · [Chromium account preference implementation](https://chromium.googlesource.com/chromium/src/%2B/main/components/sync/service/sync_prefs.cc)

### 8. A Firefox policy for cookies hides the available history fix

In a Firefox 162.0.1 fixture with history clearing off and only `ClearOnShutdown.CookiesAndStorage=true` enforced, the detector correctly flagged retained history. The Firefox guide offered zero changes and directed the user to an administrator. The policy leaves the omitted history category configurable, a distinction the detector already makes. Have the guide check which category is locked and offer a history change that preserves the enforced cookie setting. [Guide decision](../src/daprivacyscanner/checks/guides/browser.py#L51) · [Detector's category handling](../src/daprivacyscanner/checks/browser.py#L542) · [Mozilla policy reference](https://firefox-admin-docs.mozilla.org/reference/policies/clearonshutdown/)

### 9. An unreadable Firefox permissions database produces a pass

With an existing malformed `permissions.sqlite`, the site-permissions check displayed `?` for every permission count and still concluded that no site could use the camera, microphone or location without asking. The code records a limitation but returns a pass whenever the *known* grant count is zero. Return an unknown result if any required count is unreadable and no grant is already known. Keep confirmed grants visible when another profile is unreadable. [Verdict and limitation handling](../src/daprivacyscanner/checks/browser.py#L1015)

### 10. The SQLite fallback can silently miss a committed camera permission

A Firefox database contained no grants at its last checkpoint and one committed camera grant in its write-ahead log (WAL). With the profile directory read-only, no shared-memory sidecar and no RAM scratch directory available, the check passed with zero camera grants. Making the directory writable let the same check see the grant and fail. After a read and a snapshot attempt fail or are unavailable, the fallback opens only the main database as immutable. Return an unreadable result whenever a nonempty WAL cannot be included in a consistent read. [SQLite read and fallback](../src/daprivacyscanner/checks/_util.py#L400) · [SQLite WAL documentation](https://www.sqlite.org/wal.html#the_wal_file)

### 11. A read-only scan creates a file inside a Firefox profile

Before the site-permissions check, a writable fixture profile held `permissions.sqlite` and `permissions.sqlite-wal`. After the check it also held `permissions.sqlite-shm`. Opening a WAL database with SQLite's `mode=ro` can create the shared-memory sidecar when the directory permits it. This violates the scan's read-only promise even though the SQL is a query. Use a consistent snapshot outside the profile for this case, or report that the database could not be read without writing there. [SQLite open on the original profile](../src/daprivacyscanner/checks/_util.py#L400) · [SQLite read-only WAL behavior](https://www.sqlite.org/wal.html#read_only_databases)

### 12. Selecting a file with a trailing space can open a different file

With two sibling files named `notes.txt ` and `notes.txt` containing different text, the path validator returned the second file when given the absolute path to the first. Without the second file it reported that the selected file was missing. The native chooser supplies a pathname, and the shared validator strips it before opening it. Preserve all characters in a supplied pathname and validate an empty selection separately. [Path validation](../src/daprivacyscanner/tools/pick.py#L142) · [Metadata tool path handling](../src/daprivacyscanner/server.py#L1569)

### 13. Concurrent metadata requests can leave a running job without a working Stop button

Two overlapping metadata-read requests for different files both returned HTTP 200 with distinct running job IDs. With both readers still active, the status endpoint exposed only one job and Stop applied only to that job. Both requests can pass the busy check before asynchronous path validation finishes, then each registers itself in the same slot. Reserve the slot atomically or repeat the busy check immediately before registration, and return the existing HTTP 409 response to the second caller. [Start endpoint](../src/daprivacyscanner/server.py#L1617) · [Job registration](../src/daprivacyscanner/jobs.py#L79) · [Stop endpoint](../src/daprivacyscanner/server.py#L1661)

### 14. A non-executable file triggers a warning that a password-handling program was replaced

With `~/.local/bin` before `/usr/bin` on PATH, an ordinary mode-`0644` file named `~/.local/bin/sudo` triggered the warning that it runs in place of the system program. The warning advises deleting the file and changing the password if the user did not put it there. The check compares directory-entry names without checking whether the shell could execute either entry. Require an executable file in the earlier directory and a runnable system command that it would actually shadow. [PATH comparison](../src/daprivacyscanner/checks/apps.py#L1073) · [User-facing warning](../src/daprivacyscanner/checks/apps.py#L1106)

## Low priority

### 15. systemd marks a completed scheduled scan as failed when it finds anything

A fixture scan that completed with findings returned exit status 1. The generated systemd oneshot service runs the same CLI and uses systemd's default success status of 0. An operator checking the unit therefore sees a failed service for a completed scan. Give scheduled runs a distinct way to report operational failure, and have the unit treat a completed scan with findings as successful. Preserve the interactive CLI's findings status for callers that depend on it. [CLI exit status](../src/daprivacyscanner/app.py#L345) · [Generated service](../src/daprivacyscanner/app.py#L395) · [systemd exit-status rules](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html#SuccessExitStatus=)

## Verification scope

The review used temporary profiles and homes, real SQLite databases, the scan and export paths, and in-process requests to the app's HTTP API. Desktop and system commands used fixture runners. The concurrency check synchronized two requests during path validation and kept their readers active. The scheduled-scan check inspected the generated unit. Live desktop sessions and installation packages were outside this review.

`make quick` passed. The Python 3.12 development suite reported 3,831 passed, one skipped and one dependency deprecation warning from the Starlette test client. The opt-in WebKit smoke test passed in its separate Xvfb run. Lint, type, shell and web checks also passed.
