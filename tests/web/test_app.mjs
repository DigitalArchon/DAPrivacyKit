// The page's script against a canned API (the state the server gives after a scan of a fixture machine:
// tests/test_web.py makes it afresh and passes its path as DAPRIVACYSCANNER_FIXTURE): init, the report's summary,
// the kinds, accepted findings, details, and the export dialogs. pytest runs it (tests/test_web.py); by hand,
// `python tests/test_web.py` writes tests/web/fixture-state.json, then `node tests/web/test_app.mjs` (jsdom from
// `npm ci --prefix tests/web`).
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
// jsdom from tests/web/node_modules (npm install jsdom there), or DAPRIVACYSCANNER_NODE_PATH
const { JSDOM } = createRequire(import.meta.url)(join(process.env.DAPRIVACYSCANNER_NODE_PATH || join(here, "node_modules"), "jsdom"));
const web = join(here, "..", "..", "src", "daprivacyscanner", "web");
const fixture = JSON.parse(readFileSync(process.env.DAPRIVACYSCANNER_FIXTURE || join(here, "fixture-state.json"), "utf8"));
const checkTitleOf = (id) => fixture.state.catalogue.find(sp => sp.id === id)?.title || id;
const html = readFileSync(join(web, "index.html"), "utf8").replace(/<script[^>]*><\/script>/, "");
const js = readFileSync(join(web, "app.js"), "utf8");

// a set-up that lasts (tier feature): listed in the Tools panel, never among the checks
fixture.state.catalogue.push({ id: "desk.file_manager_actions", title: "Verify and Remove metadata in the file manager's right-click menu",
  category: "desktop", severity: 1, scope: "user", tier: "feature", detect: [], fix: "", remedy: "Set up… adds them.",
  modifiers: [], applies_to: [], why: "", related: [], verify: "", contacts: [], kind: "info" });
fixture.state.report.results["desk.file_manager_actions"] = { id: "desk.file_manager_actions", status: "warn",
  effective_severity: 1, base_severity: 1, evidence: [], fixable: true, summary: "Not set up in Nemo.", partial: false,
  uncertain_on: [], findings: {}, error: "", duration_ms: 1, kind: "info", severity_reason: "", needs_admin: false,
  how_to: false, is_finding: false, is_hygiene: false,
  notes: [{ kind: "risk", title: "Allow mode", text: "What you don't answer for is let through.", related: [] },
          { kind: "info", title: "Nobody is asked", text: "Its window isn't running.", related: [] }] };

const calls = [];
let acceptAt = null;
const routes = {
  "GET /api/state": () => fixture.state,
  "GET /api/online/status": () => ({ job: null, admin_active: false }),
  "POST /api/scan": () => ({ ...fixture.state.report, admin_active: false }),
  // the server records the severity the finding has now; acceptAt pretends it was lower then
  "POST /api/accept": (body) => ({ accepted: body.accept ? { ...fixture.state.accepted, [body.check_id]: {
    note: body.note, when: 1790000000, severity: acceptAt ?? results[body.check_id].effective_severity,
    severity_reason: "" } } : {} }),
  "GET /api/report": () => "DA Privacy Kit report, now (redacted)\nline",
  "GET /api/undo": () => ({ entries: [] }),
  "GET /api/export": () => "DA Privacy Kit: everything it keeps, exported now\n== Changes made by DA Privacy Kit (0)",
  // a guide with an input: the plan follows the size it was built with
  "POST /api/fix/desk.ephemeral_folder/plan": (body) => {
    planBodies.push(body);
    const size = body?.params?.size_mb ?? 500;
    const plan = { id: "p1", check_id: "desk.ephemeral_folder", title: "Set it up", blockers: [], side_effects: [],
      needs_root: true, irreversible_files: 0,
      steps: [{ kind: "root", text: `mount ${size} MB`, reversible: true, irreversible: false, needs_root: true }] };
    return { guide: { check_id: "desk.ephemeral_folder", title: "A folder in memory", intro: "", steps: [
      { title: "Set up ~/Ephemeral", text: "", commands: [], side_effects: [], done: false,
        parts: [["What it is", "A folder in memory."], ["What it isn't", "A backup."]],
        inputs: [{ name: "size_mb", label: "Size", kind: "number", value: size, default: 500, help: "", min: 50, max: 4000,
                   unit: "MB", choices: [] },
                 { name: "noexec", label: "Don't let programs run from it (noexec)", kind: "bool", value: true,
                   default: true, help: "Safer.", min: null, max: null, unit: "", choices: [] }],
        options: [{ label: "Set it up", detail: "", recommended: true, plan, dry_run: "" }] }] }, dry_run: "" };
  },
};
const planBodies = [];
const toolBodies = {};
let metaJob = null, metaPolls = 0, outboxOn = true, outboxPermanent = "";
const metaSummary = (path, rel, groups, cleanable = true) => ({ path, name: rel.split("/").pop(), rel, root: null, tool: "exiftool",
  error: "", supported: true, cleanable, count: groups.reduce((n, g) => n + g[1], 0),
  groups: groups.map(([id, count, value]) => ({ id, title: id === "location" ? "Where it was made" : id, count,
    sample: value ? [{ key: id === "location" ? "GPS:GPSLatitude" : "IFD0:Model", value, member: "" }] : [] })) });
const metaFiles = () => [metaSummary("/home/a/photo.jpg", "photo.jpg", [["location", 2, "47 N"], ["software", 1, "GIMP"]]),
  ...(toolBodies.read?.paths?.includes("/home/a/Documents") ? [
    metaSummary("/home/a/Documents/a.jpg", "a.jpg", [["device", 1, "Pixel 8"]]),
    metaSummary("/home/a/Documents/Trip/b.jpg", "Trip/b.jpg", []),
    metaSummary("/home/a/Documents/notes.xyz", "notes.xyz", [], false)] : [])];
let ramOpen = false;
let ramWhich = "0:71/4f3a", ramRefused = "";
const ramdisk = () => ({ path: "~/RAMDisk", name: "RAMDisk", which: ramOpen ? ramWhich : "", full_path: "/home/a/RAMDisk", open: ramOpen, size: ramOpen ? "1024M" : "",
  noexec: true, noswap: true, used: ramOpen ? 2048 : 0, total: ramOpen ? 1073741824 : 0, files: ramOpen ? 2 : 0, other: "",
  leftover: false, notes: [], max_mb: 4000, default_mb: 1024, commands: {
    open: ["chmod 500 /home/a/RAMDisk", "mount -t tmpfs -o nosuid,nodev,noexec,size=1024M,mode=0700,uid=1000,gid=1000,noswap tmpfs /home/a/RAMDisk"],
    open_exec: ["chmod 500 /home/a/RAMDisk", "mount -t tmpfs -o nosuid,nodev,size=1024M,mode=0700,uid=1000,gid=1000,noswap tmpfs /home/a/RAMDisk"],
    close: ["umount /home/a/RAMDisk"] } });
let browserJob = null, browserStarted = null, browserStartError = null, browserDue = false, torProgress = 45, browserProxy = [], browserKept = [],
    browserUnchecked = false, sandboxDown = false, kdeWayland = false, waylandUnasked = false, pastaFenced = false, browserLeftOpen = null;
const browserState = () => ({ platform: "linux-x86_64", min_mb: 1024, can_pick: true, picker: "zenity", admin_active: true, job: browserJob,
  left_open: browserLeftOpen,
  proxy_vars: browserProxy, kept: { folder: "~/.cache/daprivacyscanner/browsers", copies: browserKept },
  ramdisk: { ...ramdisk(), noexec: !ramOpen ? true : toolBodies.open?.noexec !== false,
             outbox_files: ramOpen ? [{ folder: "Outbox for Tor Browser/Originals", files: 3 },
                                      { folder: "Outbox for Tor Browser/Not cleaned", files: 1 },
                                      { folder: "Outbox for Tor Browser", files: 1, waiting: true }] : [] }, mat2: true,
  sandbox: { available: !sandboxDown, why: sandboxDown ? "bubblewrap can't set up a sandbox here (setting up uid map: Permission denied)." : "",
             apparmor: sandboxDown, landlock: false, display: kdeWayland ? "wayland" : "x11",
             wayland_context: kdeWayland, wayland_risky: waylandUnasked ? null : kdeWayland ? [{ global: "ext_data_control_manager_v1",
               what: "read and change the clipboard in the background" }] : [], sound: true, gpu: true, python: true, wlroots: false, desktop: [],
             xephyr: { available: true, install: "sudo apt install xserver-xephyr" },
             pasta: pastaFenced ? { available: true, why: "", install: "sudo apt install passt", lan_blocked: true, lan_why: "" }
                                : { available: false, why: "pasta isn't installed (the passt package).", install: "sudo apt install passt" } },
  risks: { swap: toolBodies.swap?.off ? { on_disk: [], used_mb: 0, paused: ["/dev/sda3"], off_commands: [], on_commands: ["sudo swapon /dev/sda3"] }
                                       : { on_disk: ["/dev/sda3"], used_mb: 102, paused: [], off_commands: ["sudo swapoff /dev/sda3"],
                                           on_commands: ["sudo swapon /dev/sda3"] },
           thumbnails: { in_memory: !!toolBodies.thumbnails, folder: "~/.cache/thumbnails" },
           crash_dumps: { kept: true, start: ["echo 0 > /proc/self/coredump_filter", "prlimit --pid $$ --core=1:1"] },
           indexing: { baloo: toolBodies.baloo_off ? null : { on: true, contents: true, covers: true, index: true }, localsearch: null },
           hibernation: true, opensnitch: { log_level: 2, log: "/var/log/opensnitchd.log", database: "/home/a/opensnitch.sqlite" },
           memory: { total_mb: 8000, available_mb: 2500, browser_mb: 2048 } },
  browsers: [{ id: "tor", name: "Tor Browser", about: "Tor.", hosts: ["aus1.torproject.org", "dist.torproject.org"], tor: true, security: "safest",
               network: "tor", bridges: { mode: "none", count: 0, builtin: ["obfs4", "snowflake", "meek"] },
               connection: browserStarted ? (torProgress < 100 ? { state: "connecting", progress: torProgress, summary: "Asking for relay descriptors", problem: "" }
                                                         : { state: "connected", progress: 100, summary: "Done", problem: "" }) : null,
               start_error: browserStartError,
               release: { version: "15.0.24", signed: 1790687273, source: "download", unpacked: 1790800000,
                          check_from: 1790886400, check_due: browserDue, host: "aus1.torproject.org",
                          unchecked: browserUnchecked, signed_days: 2, unchecked_days: browserUnchecked ? 26 : null, stale: false },
               available: true, folder: "~/RAMDisk/tor-browser", installed: browserJob?.state === "done", running: !!browserStarted,
               uploads_folder: "~/RAMDisk/tor-browser/Browser/To upload", downloads_folder: "~/RAMDisk/tor-browser/Browser/Downloads",
               uploads: [], downloads: [{ name: "report.pdf", size: 2048, mtime: 1, warnings: ["can fetch things from the internet"],
                                          kind: "document", what: "a PDF", viewable: true },
                                        { name: "photo.jpg", size: 4096, mtime: 1, kind: "program", what: "a Linux program",
                                          viewable: false, warnings: ["it is a Linux program, though its name says jpg file"] }],
               downloads_other: 1,
               outbox: { folder: "~/TempBrowser/Outbox for Tor Browser", on: outboxOn, waiting: 1, originals: 1,
                         not_cleaned: ["notes.xyz"], permanent: outboxPermanent, watched: true, mat2: true,
                         recent: [{ what: "cleaned", name: "IMG_1.jpg", detail: "IMG_1.jpg", when: 1 },
                                  { what: "not_cleaned", name: "notes.xyz", detail: "its format isn't supported", when: 1 }] } },
             { id: "mullvad", name: "Mullvad Browser", about: "Mullvad.", hosts: ["cdn.mullvad.net"], available: true, security: "standard",
               folder: "~/RAMDisk/mullvad-browser", installed: false, running: false }] });
Object.assign(routes, {
  "GET /api/tools/browser": () => browserState(),
  "POST /api/tools/browser/get": (body) => { toolBodies.browser = body;
    browserJob = { state: "running", name: "Tor Browser", phase: "Downloading the archive from dist.torproject.org",
                   done: 50e6, total: 100e6, stopping: false }; return { job: browserJob }; },
  "POST /api/tools/browser/start": (body) => { browserStarted = body.browser; toolBodies.start = body;
    return { ...browserState(), started: { sandboxed: body.sandbox, display: "x11", landlock: true } }; },
  "POST /api/tools/browser/view": (body) => { (toolBodies.view = toolBodies.view || []).push(body);
    return { viewer: { app: "Document Viewer", command: "/usr/bin/xreader /home/user/report.pdf", flatpak: null, notes: [] },
             display: "x11" }; },
  "POST /api/tools/browser/swap": (body) => { toolBodies.swap = body;
    return { ...browserState(), swap: { off: ["/dev/sda3"], failed: [] }, admin_active: true }; },
  "POST /api/tools/browser/bridges": (body) => { toolBodies.bridges = body; return browserState(); },
  "POST /api/tools/browser/upload": (body) => { toolBodies.upload = body; return { ...browserState(), added: [{ name: "photo.jpg", cleaned: true }], errors: [] }; },
  "POST /api/tools/browser/save": (body) => { toolBodies.save = body; return { ...browserState(), saved: "/home/a/Documents/report.pdf" }; },
  "POST /api/tools/browser/outbox": (body) => { toolBodies.outbox = body; outboxOn = body.on; return browserState(); },
  "POST /api/tools/browser/kept/delete": (body) => { toolBodies.keptDelete = body; browserKept = []; return { ...browserState(), deleted: true }; },
  "POST /api/tools/browser/dismiss": (body) => { if (body?.browser) { toolBodies.dismissed = body; browserStartError = null; return { ok: true }; }
                                                 if (body?.left_open) { toolBodies.dismissed = body; browserLeftOpen = null; return { ok: true }; }
                                                 browserJob = null; return { job: null }; },
  "GET /api/tools": () => ({ tools: [
      { id: "verify", group: "files", short: "s", title: "Verify a download", text: "t", button: "Verify a file…" },
      { id: "metadata", group: "files", short: "s", title: "Remove metadata", text: "t", button: "Choose files…" },
      { id: "ramdisk", group: "memory", short: "s", title: "RAM disk", text: "t", button: "Open…" },
      { id: "browser", group: "memory", short: "s", title: "Tor or Mullvad Browser in memory", text: "t", button: "Set up…" },
      { id: "trial", group: "apps", short: "s", title: "Try an app", text: "y", button: "Try something…" },
      { id: "keeps", group: "apps", short: "s", title: "What does this app keep?", text: "k", button: "Choose an app…" },
      { id: "trim", group: "drives", short: "s", title: "TRIM test", text: "t", button: "Test…" },
      { id: "names", group: "drives", short: "s", title: "Deleted file names", text: "n", button: "Look…" },
      { id: "handover", group: "drives", short: "s", title: "Before you hand over a drive", text: "h", button: "Choose a drive…" },
      { id: "retire", group: "drives", short: "s", title: "Retire a drive", text: "r", button: "Choose a drive…" },
      { id: "travel", group: "everyday", short: "s", title: "Before you travel", text: "t", button: "Open the checklist…" },
      { id: "presentation", group: "everyday", short: "s", title: "Presentation mode", text: "p", button: "Turn on…" },
      { id: "inuse", group: "everyday", short: "s", title: "Camera and microphone", text: "c", button: "Show…" }],
    groups: [{ id: "files", title: "Your files" }, { id: "memory", title: "Private browsing and memory" },
             { id: "apps", title: "Apps" }, { id: "drives", title: "Disks and drives" }, { id: "everyday", title: "Everyday" }],
    browser_disk: false,
    features: ["desk.file_manager_actions"], can_pick: true, downloads_dir: "~/Downloads",
    downloads: [{ path: "/home/a/Downloads/linuxmint-22.3-cinnamon-64bit.iso", name: "linuxmint-22.3-cinnamon-64bit.iso", size: 3e9, mtime: 1 }],
    verify: { gpgv: true, sqv: false, install: null },
    metadata: { mat2: { installed: true, install: "sudo apt install mat2" }, exiftool: { installed: false, install: "x" },
                sandbox: { available: true, why: "" } },
    ramdisk: ramdisk(), admin_active: false }),
  "POST /api/tools/pick": (body) => ({ paths: [body?.folder ? "/home/a/Documents" : "/home/a/Downloads/photo.jpg"] }),
  "POST /api/tools/verify": (body) => { toolBodies.verify = body; return { verdict: { path: body.path, name: "linuxmint-22.3-cinnamon-64bit.iso",
    size: 3e9, level: "verified", title: "Verified: made by Linux Mint", text: "It is signed through the checksum list sha256sum.txt.",
    signed_at: 1793793600, hashes: { sha256: "ab".repeat(32) }, signatures: [], lists: [{ path: "~/Downloads/sha256sum.txt", name: "sha256sum.txt", clearsigned: false,
      signature: { path: "/home/a/Downloads/sha256sum.txt.gpg", over: "x", kind: "openpgp", status: "good",
        fingerprint: "27DEB15644C6B3CF3BD7D291300F846BA25BAE09", fingerprint_grouped: "27DE B156 44C6 B3CF 3BD7  D291 300F 846B A25B AE09",
        issuer: "", project: "Linux Mint", project_signs: "ISOs", key_name: "Linux Mint ISO Signing Key", source: "list",
        expired: false, signed_at: 1, detail: "" },
      entries: [{ algo: "sha256", algo_title: "SHA-256", digest: "ab".repeat(32), name: "linuxmint-22.3-cinnamon-64bit.iso", matches: true }] }],
    pasted: null, steps: [], notes: [], project_hint: null } }; },
  "POST /api/tools/metadata/show": (body) => { toolBodies.show = body; return { files: [{ path: body.paths[0], name: "photo.jpg",
    tool: "mat2", error: "", supported: true, count: 2, groups: [
      { id: "location", title: "Where it was made", items: [{ key: "GPSLatitude", value: "47 N", member: "" }] },
      { id: "software", title: "Software that made or edited it", items: [{ key: "Software", value: "GIMP", member: "" }] }] }] }; },
  // the job runs for one poll, then is done
  "POST /api/tools/metadata/read": (body) => { toolBodies.read = body; metaJob = { kind: "read", state: "running", phase: "Reading",
    done: 0, total: 0, current: "", paths: body.paths, hidden: body.hidden, selection: null, result: null, error: "" };
    metaPolls = 0; return { job: metaJob }; },
  "POST /api/tools/metadata/clean": (body) => { toolBodies.clean = body; metaJob = { kind: "clean", state: "running", phase: "Making clean copies",
    done: 1, total: 3, current: "a.jpg", paths: body.paths, hidden: body.hidden, selection: null, result: null, error: "" };
    metaPolls = 0; return { job: metaJob }; },
  "GET /api/tools/metadata/job": () => {
    if (metaJob?.state === "running" && ++metaPolls > 1) metaJob = metaJob.kind === "read" ? { ...metaJob, state: "done",
      selection: { files: metaFiles().length, folders: toolBodies.read.paths.includes("/home/a/Documents") ? ["~/Documents"] : [],
                   skipped: { hidden: 2 }, truncated: false, limit: 5000 }, result: { files: metaFiles() } }
      : { ...metaJob, state: "done", result: { cleaned: 0, failed: 1, folders: metaFiles().length > 1
          ? [{ folder: "~/Documents", output: "~/Documents (cleaned)", output_path: "/home/a/Documents (cleaned)" }] : [],
        results: [{ path: "/home/a/photo.jpg", name: "photo.jpg", rel: "photo.jpg", root: null, ok: true,
          output: "~/photo.cleaned.jpg", output_name: "photo.cleaned.jpg", message: "",
          not_clean: "Its cleaned copy still says things someone wrote in it: mat2 couldn't remove all of it",
          remaining: { path: "/home/a/photo.cleaned.jpg", name: "photo.cleaned.jpg", rel: "photo.jpg", tool: "mat2", error: "",
                       supported: true, cleanable: true, count: 1, groups: [{ id: "text", title: "Titles, comments and descriptions",
                         count: 1, warn: true, sample: [{ key: "comment", value: "call Jane", member: "" }] }] } },
          { path: "/home/a/clip.mp4", name: "clip.mp4", rel: "clip.mp4", root: null, ok: true, output: "~/clip.cleaned.mp4",
            output_name: "clip.cleaned.mp4", message: "", remaining: null,
            not_clean: "What its cleaned copy still carries couldn't be checked (exiftool couldn't read it)" },
          { path: "/home/a/Documents/notes.xyz", name: "notes.xyz", rel: "notes.xyz", root: "/home/a/Documents", ok: false,
            output: null, output_name: null, message: "notes.xyz's format (x) is not supported", remaining: null, not_clean: "" }] } };
    return { job: metaJob };
  },
  "POST /api/tools/metadata/stop": () => ({ job: metaJob }),
  "POST /api/tools/metadata/open": (body) => { toolBodies.metaOpen = body; return { ok: true }; },
  "POST /api/tools/ramdisk/open": (body) => { toolBodies.open = body; ramOpen = true; return { ramdisk: ramdisk(), admin_active: true }; },
  "POST /api/tools/ramdisk/close": (body) => { toolBodies.close = body;
    if (ramRefused) return { __status: 409, data: { error: ramRefused } };
    ramOpen = false; return { ramdisk: ramdisk(), wiped: { files: 2, bytes: 2048, failed: [] }, admin_active: true }; },
  "GET /api/tools/trim": () => ({ targets: [
      { mount: "/", fstype: "ext4", size: 1e12, free: 5e11, folder: "~/.local/share/daprivacyscanner/trim-test", blocked: "",
        known: "", notes: [], trim: "weekly", encrypted: true, vm: false, minutes: [10, 35], environment: [] },
      { mount: "/home", fstype: "xfs", size: 1e12, free: 0, folder: null, blocked: "Only ext4 and btrfs can be tested; /home is xfs.",
        known: "", notes: [], trim: null, encrypted: false, vm: false, minutes: [10, 35], environment: [] }],
    leftovers: [], test_bytes: 268439040, job: trimJob, admin_active: !!trimJob }),
  "POST /api/tools/trim/start": (body) => { toolBodies.trim = body; trimJob = { state: "running", mount: body.mount,
    phase: "Reading the whole disk to find the test files", scan: "baseline", done: 25e10, total: 1e12, phase_started: 100,
    now: 160, started: 90, stopping: false, result: null, error: "",
    steps: [{ id: "begin", label: "Asking the drive about itself", optional: false, state: "done", started: 90, finished: 95, done: 0, total: 0, estimate: null },
      { id: "write", label: "Writing the test files", optional: false, state: "done", started: 95, finished: 100, done: 0, total: 0, estimate: null },
      { id: "baseline", label: "Reading the whole disk to find the test files", optional: false, state: "running", started: 100, finished: null, done: 25e10, total: 1e12, estimate: 1200 },
      { id: "trim", label: "Deleting the test files and trimming", optional: false, state: "pending", started: null, finished: null, done: 0, total: 0, estimate: null },
      { id: "after", label: "Reading the whole disk again after the trim", optional: false, state: "pending", started: null, finished: null, done: 0, total: 0, estimate: 1200 },
      { id: "wait", label: "Waiting a few minutes: drives can finish trimming in the background", optional: true, state: "pending", started: null, finished: null, done: 0, total: 0, estimate: 180 },
      { id: "later", label: "Reading the whole disk a last time", optional: true, state: "pending", started: null, finished: null, done: 0, total: 0, estimate: 1200 },
      { id: "remove", label: "Removing the test folder", optional: false, state: "pending", started: null, finished: null, done: 0, total: 0, estimate: null }] };
    return { job: trimJob }; },
  "POST /api/tools/trim/stop": () => { trimJob.stopping = true; return { job: trimJob }; },
  "POST /api/tools/trim/dismiss": () => { trimJob = null; return { job: null }; },
  "GET /api/tools/names": () => ({ targets: [
      { mount: "/", fstype: "ext4", size: 1e12, scope: "home", blocked: "", encrypted: true, trim: "weekly", no_trim: "",
        guide: "", minutes: [10, 35], source: "/dev/nvme0n1p2", trim_passed: true },
      { mount: "/mnt/old", fstype: "xfs", size: 1e12, scope: "mount", blocked: "Only ext4 and btrfs can be tested; /mnt/old is xfs.",
        encrypted: false, trim: null, no_trim: "", guide: "", minutes: [10, 35], source: "/dev/sdb1", trim_passed: null }],
    admin_active: false, busy: false }),
  "POST /api/tools/names/start": (body) => { namesCalls.push("start:" + body.mount); return { job: { state: "running" } }; },
  "GET /api/tools/names/job": () => ({ job: { state: "done", trimmed: null, result: { count: 9, truncated: false, fstype: "ext4",
    mount: "/", scope: "home", root: "~", unreadable: 0, trim: "weekly", no_trim: "", guide: "", encrypted: true, trim_passed: true,
    facts: ["ext4 keeps a deleted file's name in its folder's own records until a new entry reuses the space."],
    commands: ["sudo e2fsck -fD /dev/nvme0n1p2"],
    journal: { state: "read", bytes: 1073741824, names: 3, orphans: 139, clearable: true, fast_commit: false, checksums: true,
      command: "sudo python3 -c 'import fcntl, os, struct; fcntl.ioctl(os.open(\"/\", os.O_RDONLY), 0x4004662B, struct.pack(\"I\", 2))'" },
    folders: [
    { path: "~/Documents", rel: "Documents", names: ["secret-plan.odt", "<b>tax</b>.pdf"], hashes: [], browser_cache: false, notes: [],
      hidden: false, gone: false, journal_only: 1, remedy: { method: "rebuild", why: "Rebuilt: every entry is moved into a new folder." } },
    { path: "~/Notes", rel: "Notes", names: ["diary.txt"], hashes: [], browser_cache: false, notes: [], hidden: false, gone: false,
      journal_only: 1, remedy: { method: "none", journal: true, why: "These names are in the journal only: clearing the journal removes them." } },
    { path: "~/Notes/Project X", rel: "Notes/Project X", names: ["offer.pdf"], hashes: [], browser_cache: false, notes: [], hidden: false,
      gone: true, journal_only: 1, remedy: { method: "none", journal: true, why: "This folder is gone." } },
    { path: "~/Dropbox", rel: "Dropbox", names: ["contract.pdf"], hashes: [], browser_cache: false, notes: [], hidden: false,
      remedy: { method: "none", synced: "Dropbox", why: "Dropbox keeps this folder: delete them permanently there." } },
    { path: "~/.cache/mozilla/x/cache2/entries", rel: ".cache/mozilla/x/cache2/entries", names: [],
      hashes: ["0000000000000000000000000000000000000001", "0000000000000000000000000000000000000002",
               "0000000000000000000000000000000000000003", "0000000000000000000000000000000000000004", "0000000000000000000000000000000000000005"],
      browser_cache: true, notes: [], hidden: true, remedy: { method: "rebuild", why: "Rebuilt." } },
    { path: "~/.cache/app", rel: ".cache/app", names: ["tmp-1234"], hashes: [], browser_cache: false, notes: [], hidden: true,
      remedy: { method: "rebuild", why: "Rebuilt." } }] } } }),
  "POST /api/tools/names/forget": () => { namesCalls.push("forget"); return { job: null }; },
  "POST /api/tools/names/journal/clear": () => { namesCalls.push("journal-clear"); return { cleared: true, seconds: 0.6 }; },
  "POST /api/tools/names/journal/others": () => { namesCalls.push("journal-others");
    return { names: ["someone-elses.txt", "<i>x</i>.conf"], hashes: [], truncated: false, records: 139 }; },
  "POST /api/tools/names/plan": (body) => { namesCalls.push("plan:" + body.folders.join(",") + (body.rebuild?.length ? ":rebuild=" + body.rebuild.join(",") : ""));
    return { admin_active: false, plan: {
    mount: "/", folders: body.folders.map(rel => ({ rel, path: "~/" + rel, method: "rebuild", why: "Rebuilt.", blockers: [], entries: 3,
      indexed: false, synced: "" })), steps: ["Rebuild ~/Documents: make a new folder beside it.", "Trim the free space of /."],
    side_effects: ["A rebuilt folder is a new folder at the same place."], needs_root: true, trims: true, ask_synced: true } }; },
  "POST /api/tools/names/clean": (body) => { namesCalls.push("clean:" + body.folders.join(",") + ":" + body.not_synced);
    return { job: { state: "running", steps: [] } }; },
  "GET /api/tools/names/clean": () => ({ job: { state: "done", steps: [], result: { mount: "/", trimmed: 4096, journal: "read",
    folders: [{ path: "~/Documents", rel: "Documents", method: "rebuild", state: "partly", left: ["secret-plan.odt"],
      text: "Rebuilt (3 entries moved). 1 of its 2 deleted names can still be read: in the journal." }],
    explanation: ["The journal keeps copies of folders' records until it wraps."] } } }),
  "POST /api/tools/names/check": (body) => { namesCalls.push("check:" + body.folders.join(",")); return { result: { mount: "/",
    trimmed: null, journal: "read", folders: [{ path: "~/Documents", rel: "Documents", method: "check", state: "done",
      text: "None of its deleted names can be read any more." }], explanation: [] } }; },
});
const namesCalls = [];
let trimJob = null;
const TOOL_COUNT = routes["GET /api/tools"]().tools.length;
let inuseCalls = 0;
const travelIds = Object.keys(fixture.state.report.results).filter(id => !id.startsWith("desk.file_manager")).slice(0, 3);
// as travel.status gives them: each RAM disk with what closing it from here says and runs
const travelDisks = [{ name: "RAMDisk", path: "~/RAMDisk", open: true, files: 2, noswap: true,
                       commands: { open: [], open_exec: [], close: ["umount /home/a/RAMDisk"] } },
                     { name: "TempBrowser", path: "~/TempBrowser", open: false, files: 0, noswap: false,
                       commands: { open: [], open_exec: [], close: ["umount /home/a/TempBrowser"] } }];
routes["GET /api/tools/travel"] = () => ({ intro: "A laptop that travels.", advice: ["Power it off."],
  items: [...travelIds.map(id => ({ id, why: `Why ${id} matters.` })), { id: "no.such_check", why: "x" }],
  ramdisk: travelDisks[0], ramdisks: travelDisks });
const handoverCalls = [];
routes["GET /api/tools/handover"] = () => ({ drives: [
  { mount: "/media/a/STICK", device: "/dev/sdb1", fstype: "vfat", label: "STICK", transport: "usb", readonly: false, blocked: "" },
  { mount: "/media/a/OLD", device: "/dev/sdc1", fstype: "exfat", label: "OLD", transport: "usb", readonly: true,
    blocked: "It is mounted read-only, so nothing on it can be deleted." }] });
routes["POST /api/tools/handover/plan"] = (body) => { handoverCalls.push("plan:" + body.mount); return { plan_id: "p1",
  drive: { mount: "/media/a/STICK", label: "STICK" }, files: 3, bytes: 3000, truncated: false, in_use: [],
  media: ["/media/a/STICK/img.jpg"], media_count: 1, steps: [],
  groups: [{ id: "own_trash", title: "Your trash on this drive", text: "Files you deleted.", count: 2, bytes: 2000,
             folders: [".Trash-1000"], files: [".Trash-1000/files/<b>x</b>.jpg", ".Trash-1000/info/x.trashinfo"], more: 0 },
           { id: "views", title: "Folder view settings", text: "Dolphin.", count: 1, bytes: 1000, folders: [],
             files: ["Photos/.directory"], more: 0 }] }; };
routes["POST /api/tools/handover/clean"] = (body) => { handoverCalls.push(`clean:${body.plan_id}:${body.confirm}`);
  return { deleted: 3, skipped: 0, lines: [] }; };
const retireCalls = [];
const retireFacts = {};
routes["GET /api/tools/retire"] = () => ({ admin_active: false, facts: retireFacts, drives: [
  { name: "nvme0n1", path: "/dev/nvme0n1", model: "Samsung 990", serial: "S1", size: 1e12, kind: "nvme", kind_title: "NVMe SSD",
    system: ["/"], mounted: [], open_crypt: [], luks: [], plain: [], smr: false, blocked: "This drive holds the running system (/)." },
  { name: "sdb", path: "/dev/sdb", model: "WDC WD40EFAX", serial: "WD-1", size: 4e12, kind: "hdd", kind_title: "Hard disk",
    system: [], mounted: [], open_crypt: [], luks: ["/dev/sdb1"], plain: [], smr: true, blocked: "" }] });
routes["POST /api/tools/retire/facts"] = (body) => { retireCalls.push("facts:" + body.disk);
  retireFacts[body.disk] = { source: "smartctl --identify", notes: [], nvme: null,
    ata: { supported: true, frozen: true, enhanced: true, erase_minutes: 470, enhanced_minutes: 480, sanitize: { supported: false } } };
  return { facts: retireFacts[body.disk], admin_active: true }; };
routes["POST /api/tools/retire/guide"] = (body) => { retireCalls.push(`guide:${body.disk}:${body.typed}:${body.from_start}`);
  return { guide: { check_id: "tool.retire", title: "Erase /dev/sdb", intro: "Every command below erases /dev/sdb.", advice: true,
    steps: [{ title: "Overwrite it once with zeros", text: "One full pass.", options: [], inputs: [], done: false, side_effects: [],
              commands: ["sudo dd if=/dev/zero of=/dev/sdb bs=16M oflag=direct status=progress"] }] } }; };
let presOn = false;
const presCalls = [];
// as presentation.status gives it: while on, what it changed, the commands it ran and how each goes back by hand
routes["GET /api/tools/presentation"] = () => ({ on: presOn, since: presOn ? 1790000000 : null, desktop: "GNOME",
  changed: presOn ? ["Notification banners off (Do Not Disturb)"] : [],
  ran: presOn ? ["gsettings set org.gnome.desktop.notifications show-banners false"] : [],
  undo: presOn ? ["gsettings set org.gnome.desktop.notifications show-banners true"] : [],
  plan: presOn ? [] : [{ what: "Notification banners off (Do Not Disturb)", text: "gsettings set org.gnome.desktop.notifications show-banners false" }],
  notes: presOn ? [] : ["Programs that show messages inside their own window aren't covered."], lapsed: [] });
routes["POST /api/tools/presentation/on"] = () => { presCalls.push("on"); presOn = true; return { on: true, since: 1790000000 }; };
routes["POST /api/tools/presentation/renew"] = () => { presCalls.push("renew"); return { on: true, since: 1790000000, lapsed: [] }; };
routes["POST /api/tools/presentation/off"] = () => { presCalls.push("off"); presOn = false;
  return { on: false, since: null, messages: ["back"], kept: ["Notification banners were changed meanwhile, so they are left as they are now."], failed: [] }; };
// Try an app: a trial prepared, started, ended and discarded
let trialNow = null;
const trialCalls = [];
const trialStatus = { capped: { memory: 8e9, tasks: 1024 }, capped_why: "",
  available: true, why: "", apparmor: false, python: true, display: "x11", wayland_context: null, wayland_risky: null,
  pasta: { available: false, why: "pasta isn't installed", install: "sudo apt install passt", lan_blocked: false },
  xephyr: { available: true, install: "" }, sound: true, gpu: true, flatpak: true,
  places: [{ id: "memory", words: "In memory", folder: "/run/user/1000/daprivacyscanner-trial", free: 3e9, noexec: false,
             swap: ["/swapfile"], hibernation: false },
           { id: "disk", words: "On the disk", folder: "/home/a/.cache/daprivacyscanner-trial", free: 4e11, noexec: false }],
  room_kept: 128 * 1048576 };
const trialResultData = { seconds: 95, failed: false, output: [], missed: 0, network: "observed", decoys_planted: 34,
  portal: { autostart: ["org.x.App.desktop"], permissions: ["background"] },
  decoys: [{ path: "~/.ssh/id_ed25519", what: "an SSH private key", listed: 0, opened: 2, changed: 0, first: 1 },
           { path: "~/.gnupg", what: "the folder ~/.gnupg", listed: 1, opened: 0, changed: 0, first: 2 }],
  left: { files: 3, bytes: 5000, folders: 2 },
  hosts: { hosts: [{ host: "telemetry.example.net", named_by: "dns", addresses: ["203.0.113.80"], more_addresses: false, ports: ["443"],
                     connections: 2, sent: 4000, received: 900 },
                   { host: "github.com", named_by: "program", addresses: ["203.0.113.7"], more_addresses: false, ports: ["443"],
                     connections: 1, sent: 200, received: 90 }],
           looked_up: ["unused.example.org"], packets: 60, left_out: 0, broken: 0 },
  summary: { seconds: 95, files: 3, totals: { opened: 0, written: 0, created: 3, deleted: 0, ran: 0 },
    kinds: { app: "Programs' own data", yours: "Your files", temp: "Temporary files", media: "Other disks", system: "The system" },
    places: [{ kind: "app", folder: "~/.config/Tool", opened: 0, written: 0, created: 3, deleted: 0, left: 3, bytes: 5000,
               files: [{ name: "~/.config/Tool/id.json", did: "created, written" }] }],
    places_left_out: 0, regular: [], sensitive: [], yours: { opened: 0, changed: 0 } } };
const trialBase = () => ({ id: "0a1b", kind: "archive", name: "tool.tar.gz", what: "an archive", where: "memory", command: "",
  candidates: [{ rel: "tool/bin/run.sh", what: "a script", label: "" }, { rel: "tool/main.py", what: "a script", label: "" }],
  options: {}, how: {}, started: null, ended: null, exit: null, stopped: false, live: null, result: null, now: 1790000100,
  notes: ["It is unpacked inside a sandbox."] });
routes["GET /api/tools/trial"] = () => ({ status: trialStatus, can_pick: true, trial: trialNow,
  apps: [{ id: "foo.desktop", name: "Foo", kind: "native", comment: "", command: "foo", terminal: false }] });
routes["POST /api/tools/trial/prepare"] = (body) => { trialCalls.push(`prepare:${body.path || body.app}:${body.where}`);
  trialNow = { ...trialBase(), state: "ready" }; return { trial: trialNow }; };
routes["POST /api/tools/trial/start"] = (body) => { trialCalls.push("start:" + JSON.stringify(body));
  trialNow = { ...trialBase(), state: "running", started: 1790000000, command: "/app/tool/main.py",
    how: { engine: "bubblewrap", engine_name: "bubblewrap", network: body.network, display: "x11", nested: body.nested, gpu: body.gpu,
           sound: body.sound, decoys: 34, capped: { memory: 8e9, tasks: 1024 }, capped_why: "",
           whole: "bwrap --die-with-parent … /app/tool/main.py" },
    live: { files: 3, written: 3, decoys: 1, overflow: 0, hosts: null,
            decoys_seen: [{ path: "~/.ssh/id_ed25519", what: "an SSH private key", listed: 0, opened: 1, changed: 0, first: 1 }] } };
  return { trial: trialNow }; };
routes["GET /api/tools/trial/status"] = () => ({ trial: trialNow });
routes["POST /api/tools/trial/stop"] = () => { trialCalls.push("stop");
  trialNow = { ...trialNow, state: "ended", stopped: true, exit: -15, live: null, result: trialResultData,
               how: { ...trialNow.how, network: "observed" } };
  return { trial: trialNow }; };
routes["POST /api/tools/trial/discard"] = () => { trialCalls.push("discard"); trialNow = null; return { trial: null }; };

// What does this app keep?: the watch, then its result (counts; the user's own files never named)
let keepsJob = null;
const keepsCalls = [];
const keepsResult = { app: "Foo", seconds: 1260, files: 9, totals: { opened: 4, written: 2, created: 3, deleted: 1, ran: 0 },
  kinds: { app: "Programs' own data", yours: "Your files", temp: "Temporary files", media: "Other disks", system: "The system" },
  places: [{ kind: "app", folder: "~/.config/Foo", opened: 1, written: 2, created: 0, deleted: 0, left: 2, bytes: 4096 },
           { kind: "app", folder: "~/.cache/Foo", opened: 0, written: 0, created: 3, deleted: 1, left: 2, bytes: 90000 },
           { kind: "yours", folder: "~/Documents", opened: 3, written: 0, created: 0, deleted: 0, left: 0, bytes: 0 }],
  places_left_out: 0, regular: [{ path: "~/.config/Foo/history.db", writes: 40, minutes: 12, type: "an SQLite database", size: 8192 }],
  sensitive: [{ what: "SSH keys and settings", opened: 1, written: 0 }], yours: { opened: 3, changed: 0 },
  records: { found: [{ path: "~/.cache/thumbnails/large/0a.png", who: "tumblerd", names: 2, type: "a PNG picture" },
                     { path: "~/.config/Foo/recent.conf", who: "", names: 3, type: "a text file" }], searched: 12, skipped: 0, names: 3 },
  others: 4, system: [{ folder: "/usr/lib", files: 200 }], gone: [{ folder: "~/.cache", events: 2 }], folded: 0, events: 5000,
  foreign: 40, overflow: 0, unresolved: 0, others_left: 0, watched: ["/"], not_watched: [["/mnt/x", "this kind of filesystem can't be watched"]],
  limits: ["It sees this app's own processes."] };
routes["GET /api/tools/keeps"] = () => ({ unavailable: null, warning: "This needs administrator access from the moment you start until you end it.",
  limits: ["It sees this app's own processes."], ends_after: 180, admin_active: !!keepsJob && keepsJob.state === "running",
  apps: [{ id: "foo.desktop", name: "Foo", kind: "native", comment: "Edits things", command: "foo", terminal: false },
         { id: "org.x.Bar.desktop", name: "Bar", kind: "flatpak", comment: "", command: "flatpak run org.x.Bar", terminal: false }],
  job: keepsJob && { ...keepsJob, now: 1790000600 } });
routes["POST /api/tools/keeps/start"] = (body) => { keepsCalls.push("start:" + body.app);
  keepsJob = { state: "running", app: "Foo", started: 1790000000, counts: { files: 7, others: 2, events: 900, overflow: 0 }, alive: 3,
               closed: false, absent: false, not_watched: [], stopping: false, error: "" };
  return { job: keepsJob }; };
routes["POST /api/tools/keeps/stop"] = () => { keepsCalls.push("stop"); keepsJob = { state: "done", app: "Foo", result: keepsResult, stopping: false };
  return { job: keepsJob }; };
routes["POST /api/tools/keeps/dismiss"] = () => { keepsCalls.push("dismiss"); keepsJob = null; return { job: null }; };
routes["GET /api/tools/inuse"] = () => { inuseCalls++; return { server: "pipewire", session: "wayland", using: ["Firefox"],
  devices: [{ kind: "camera", name: "Integrated Camera", nodes: ["/dev/video0"], holders: [], via_server: [] },
            { kind: "microphone", name: "PCH", nodes: ["/dev/snd/pcmC0D0c"], holders: [], via_server: ["pipewire"] }],
  streams: [{ app: "Firefox", binary: "firefox", pid: 1, what: "microphone", what_title: "a microphone",
              source: "Built-in Audio", state: "running", active: true, via: "pipewire" }],
  notes: ["Only your own programs are listed."] }; };
const helperBodies = [];
routes["POST /api/helper/install"] = (body) => { helperBodies.push(body);
  return { ok: true, removed: [], helper_installed: false, helper_stale: false }; };
const dom = new JSDOM(html, { url: "http://127.0.0.1:1/", runScripts: "dangerously", pretendToBeVisual: true });
const { window } = dom;
window.fetch = async (path, opts = {}) => {
  const key = `${opts.method || "GET"} ${path.split("?")[0]}`;
  calls.push(key);
  if (opts.headers?.["X-Token"] !== "t0ken") throw new Error("missing X-Token on " + key);
  if (opts.credentials !== "omit") throw new Error("cookies would be sent on " + key);
  const handler = routes[key];
  if (!handler) return { ok: false, status: 404, statusText: "no route " + key, json: async () => ({}) };
  // a route may answer later (a promise): the request waits for it, as one the server takes its time over
  let data = await handler(opts.body ? JSON.parse(opts.body) : undefined), status = 200;
  if (data?.__status) ({ __status: status, data } = data);          // a refusal: { __status: 403, data: { error, ... } }
  return { ok: status < 400, status, statusText: status < 400 ? "OK" : "Refused", json: async () => data,
           text: async () => (typeof data === "string" ? data : JSON.stringify(data)) };
};
window.scrollTo = () => {};
window.HTMLElement.prototype.scrollIntoView = function () {};
window.URL.createObjectURL = () => "blob:x";
window.document.body.dataset.token = "t0ken";            // as the server hands the session token over, once
// as a classic script, so the page's functions are globals the test can call (the file is strict)
const script = window.document.createElement("script");
script.textContent = js;
window.document.body.append(script);
const tick = () => new Promise(r => setTimeout(r, 20));
await tick(); await tick();

let failures = 0;
const check = (cond, what) => { if (!cond) { failures++; console.error("FAIL:", what); } else console.log("ok:", what); };
const $ = (s) => window.document.querySelector(s);
const $$ = (s) => [...window.document.querySelectorAll(s)];
const text = (s) => $(s)?.textContent || "";

check(calls.includes("GET /api/state"), "init asked for the state");
check(window.document.body.dataset.token === undefined && window.sessionStorage.getItem("daps-token") === "t0ken",
      "the session token is taken off the page and kept in this tab's session storage");
const results = fixture.state.report.results;
const nFindings = Object.keys(results).filter(id => results[id].is_finding && !fixture.state.accepted[id]).length;
const unchecked = Object.keys(results).filter(id => ["unknown", "error"].includes(results[id].status) && results[id].effective_severity > 0);
const findingRows = () => $$("#checks-list .citem").filter(e => !unchecked.includes(e.id.slice(2)));
check(findingRows().length === nFindings, `the findings are listed after init with a report (${nFindings})`);
{ // what couldn't be checked comes first, by severity, in the Findings view too
  const rows = $$("#checks-list .citem");
  const first = rows.slice(0, unchecked.length).map(e => e.id.slice(2));
  check(unchecked.length > 0 && $("#checks-list .cat-head")?.id === "unchecked", "the first section is Couldn't check");
  check(first.length === unchecked.length && first.every(id => unchecked.includes(id)), "it lists everything that couldn't be checked");
  const sevs = first.map(id => results[id].effective_severity);
  check(sevs.every((x, i) => !i || sevs[i - 1] >= x), "sorted by the severity a problem would have");
  check($(".report .unchecked-count")?.textContent.startsWith(`${unchecked.length} couldn't be checked · highest severity ${Math.max(...sevs)}`),
        "the summary counts them, with the highest severity at stake: " + text(".report .unchecked-count"));
  check(!$$(".unchecked-why button").length, "no administrator button when none needs it");
  const S = window.eval("S");
  S.report.results[first[0]].needs_admin = true;
  window.renderChecks(); await tick();
  check($$(".unchecked-why button").some(b => b.textContent === "Scan with administrator access")
        && text(".unchecked-why").includes("1 of them needs administrator access"),
        "checks that only need administrator access get a button: " + text(".unchecked-why"));
  delete S.report.results[first[0]].needs_admin;
  window.renderChecks(); await tick();
  check($(`#c-${first[0].replace(".", "\\.")} .sev-stake`) !== null, "their number is outlined: what is at stake");
}
check(text("#scan-info").startsWith("Scanned at"), "the top bar shows when the scan ran");
check(text(".report .headline").match(/^\d+ findings$/), "the headline counts findings: " + text(".report .headline"));
check($$(".report .band").some(b => b.textContent.includes("hygiene")), "hygiene items are counted apart");
check(!$$("#checks-list .citem.band-na").length, "not-applicable rows hidden by default");
check(window.document.documentElement.dataset.theme === "dark", "dark theme by default");
$("#theme-btn").click();
check(window.document.documentElement.dataset.theme === "light" && text("#theme-btn") === "Dark", "the header button switches to light");
check(window.localStorage.getItem("daps-theme") === "light", "the theme choice is remembered");
$("#theme-btn").click();
check(window.document.documentElement.dataset.theme === "dark", "and back to dark");

// a scan, then the findings view is what is shown
await window.scan(); await tick();
{ // what changed since the last scan: chips, never "[object HTMLSpanElement]"
  const S = window.eval("S");
  const id = Object.keys(results).find(k => results[k].is_finding && !fixture.state.accepted[k]);
  // resolved: a check that passes now (one found again since, a fix reverted, isn't listed as resolved)
  const gone = Object.keys(results).find(k => results[k].status === "pass");
  S.report.changes = { previous: 1790000000, new: [id], resolved: [gone, "tel.location"], changed: [{ id, from: 2, to: 5 }] };
  window.renderChecks(); await tick();
  check(!text(".report .changes").includes("[object") && $$(".report .changes .chip").length === 3,
        "what changed shows its findings as chips: " + text(".report .changes"));
  const titled = (cid) => fixture.state.catalogue.find(sp => sp.id === cid).title;
  check(text(".report .changes").includes(titled(gone)) && !text(".report .changes").includes(titled("tel.location")) && text(".report .changes").includes(`${titled(id)}: severity 2 → 5`)
        && !$$(".report .changes .chip").some(c => c.textContent === id), "the chips name each check by its title, not its id");
  check($$(".report .changes .chip").every(c => c.title === "Show it in the list"),
        "nor their tooltips, outside developer mode: " + $$(".report .changes .chip").map(c => c.title).join(" | "));
  // fixed since the scan: the new finding's chip goes; one whose severity changed is resolved now
  const id2 = Object.keys(results).find(k => k !== id && results[k].is_finding && !fixture.state.accepted[k]);
  S.report.changes = { previous: 1790000000, new: [id], resolved: [], changed: [{ id: id2, from: 2, to: 5 }] };
  const [r1, r2] = [S.report.results[id], S.report.results[id2]];
  window.takeRecheck({ result: { ...r1, status: "pass" }, rechecked: { [id2]: { ...r2, status: "pass" } } }); await tick();
  check(!$$(".report .changes .chip.new").length && !text(".report .changes").includes("severity 2 → 5")
        && $$(".report .changes .chip.resolved").map(c => c.textContent).join() === titled(id2),
        "a finding fixed since the scan is no longer listed as new: " + text(".report .changes"));
  S.report.results[id] = r1; S.report.results[id2] = r2;
  { // "new findings" are findings: hygiene and information are new under their own names, set-ups not at all
    const kindOf = (k) => fixture.state.catalogue.find(sp => sp.id === k);
    const active = (k) => ["fail", "warn"].includes(S.report.results[k].status) && S.report.results[k].effective_severity > 0;
    const hyg = Object.keys(results).find(k => kindOf(k)?.kind === "hygiene" && kindOf(k).tier !== "feature");
    const feat = fixture.state.catalogue.find(sp => sp.tier === "feature").id;
    const [h0, f0] = [S.report.results[hyg], S.report.results[feat]];
    S.report.results[hyg] = { ...h0, status: "fail", effective_severity: 2, is_hygiene: true };
    S.report.results[feat] = { ...(f0 || h0), id: feat, kind: "info", status: "fail", effective_severity: 2 };
    S.report.changes = { previous: 1790000000, new: [id, hyg, feat], resolved: [], changed: [] };
    window.renderChecks(); await tick();
    const line = text(".report .changes");
    check(active(id) && line.includes("1 new finding") && !line.includes("new findings") && line.includes("1 new hygiene")
          && $$(".report .changes .chip.new").map(c => c.textContent).join() === [titled(id), titled(hyg)].join(),
          "only findings are counted as new findings: " + line);
    S.report.results[hyg] = h0;
    if (f0) S.report.results[feat] = f0; else delete S.report.results[feat];
  }
  { // nothing the user accepted is in what changed since the last scan: new, resolved, changed or not checked again
    const acc0 = S.state.accepted;
    S.report.changes = { previous: 1790000000, new: [id], resolved: [gone], changed: [{ id: id2, from: 2, to: 5 }] };
    window.renderChecks(); await tick();
    check($$(".report .changes .chip").length === 3, "(three changes while nothing is accepted): " + text(".report .changes"));
    const sev = (k) => S.report.results[k].effective_severity;
    S.state.accepted = { ...acc0, [id]: { severity: sev(id), when: 1, note: "" }, [gone]: { severity: sev(gone), when: 1, note: "" },
                         [id2]: { severity: sev(id2), when: 1, note: "" } };
    window.renderChecks(); await tick();
    check(!$$(".report .changes .chip").length && text(".report .changes").includes("nothing changed"),
          "accepted findings are left out of what changed: " + text(".report .changes"));
    S.state.accepted = { ...acc0, [id2]: { severity: sev(id2) - 1, when: 1, note: "" } };
    window.renderChecks(); await tick();
    check($$(".report .changes .chip").some(c => c.textContent.includes(titled(id2))),
          "one whose severity rose above the one it was accepted at is shown again there too");
    S.state.accepted = acc0;
  }
  { // a severity that depends on what couldn't be told is a range, ranked and counted by its highest, with what
    // would settle it (the owner's decision of 2026-11-12; catalogue.effective_severity)
    const r0 = S.report.results[id], ctx0 = S.report.context.values.tpm_unlock_no_pin;
    S.report.results[id] = { ...r0, status: "fail", effective_severity: 10, severity_low: 6, is_finding: true,
                             uncertain_on: ["tpm_unlock_no_pin"] };
    S.report.context.values.tpm_unlock_no_pin = { ...(ctx0 || {}), value: null, needs_admin: true };
    S.report.changes = null;
    window.renderChecks(); await tick();
    const row = `#c-${id.replace(".", "\\.")}`;
    check(text(`${row} .sevcol .sev`) === "6–10" && $(`${row} .sevcol .sev`).className.includes("sev-critical"),
          "the row shows the range, coloured by its highest: " + text(`${row} .sevcol .sev`));
    check(text(`${row} .uncertain`).includes("needs administrator access") && text(`${row} .uncertain`).includes("Ranked at 10"),
          "and says what would settle it: " + text(`${row} .uncertain`));
    check(text(".report").includes("counted at the highest they could be"), "the summary says some are counted at their highest");
    S.report.results[id] = r0;
    if (ctx0) S.report.context.values.tpm_unlock_no_pin = ctx0; else delete S.report.context.values.tpm_unlock_no_pin;
    window.renderChecks(); await tick();
  }
  { // the footer counts the whole report, as the headline does, whichever source is listed; a chip shows its row
    const footer = () => text("#checks-count");
    window.setSource("all"); await tick();
    const all = footer();
    window.setSource("online"); await tick();
    check(footer() === all && all.includes(text(".report .headline").replace(/s$/, "")),
          "the footer's count doesn't change with the source listed: " + footer() + " / " + all);
    S.report.changes = { previous: 1790000000, new: [id], resolved: [], changed: [] };
    window.renderChecks(); await tick();
    check(!$(`#c-${id.replace(".", "\\.")}`), "(a scan's row isn't listed among the online results)");
    $(".report .changes .chip.new").click(); await tick();
    check($(`#c-${id.replace(".", "\\.")}`) && S.source === "all", "a chip shows its row whatever source was listed");
    S.open.delete(id);
    // the online tests' count leaves out a finding the user accepted, as the headline does
    const job = { results: { a: { status: "fail", effective_severity: 5, kind: "finding" },
                             b: { status: "warn", effective_severity: 3, kind: "finding" },
                             c: { status: "pass", effective_severity: 3, kind: "finding" } } };
    const acc0 = S.state.accepted;
    S.state.accepted = { ...acc0, b: { severity: 3, when: 1, note: "" } };
    check(window.eval("jobFindings")(job) === 1, "an accepted finding isn't counted among the online tests' findings");
    job.results.b.effective_severity = 4;
    check(window.eval("jobFindings")(job) === 2, "unless its severity rose since");
    S.state.accepted = acc0;
    window.setShow("findings"); await tick();
  }
  // a problem at the last scan that this one couldn't check (no administrator access): never resolved
  S.report.changes = { previous: 1790000000, new: [], resolved: [id], changed: [{ id: id2, from: 2, to: 5 }],
                       unchecked: [{ id, status: "fail", severity: 7, checked: 1790000000 }] };
  S.report.results[id] = { ...r1, status: "unknown", is_finding: false, needs_admin: true };
  S.report.results[id2] = { ...r2, status: "unknown", is_finding: false, needs_admin: true };
  window.renderChecks(); await tick();
  check(!$$(".report .changes .chip.resolved").length
        && $$(".report .changes .chip.unchecked").map(c => c.textContent).join() === titled(id)
        && text(".report .changes").includes("1 not checked again"),
        "a problem that couldn't be checked this time isn't resolved: " + text(".report .changes"));
  check($(`#c-${id.replace(".", "\\.")} .was-problem`)?.textContent.includes("Problem, severity 7, when it was last checked"),
        "and its row says what it was when last checked");
  S.report.results[id] = r1; S.report.results[id2] = r2;
  // an inventory's new entries (what starts at login): a chip, a note in the details, a tag on the evidence line
  S.report.changes = { previous: 1790000000, new: [], resolved: [], changed: [],
                       new_items: { "tel.location": ["~/.config/autostart/x.desktop"] } };
  const ev0 = S.report.results["tel.location"].evidence;
  S.report.results["tel.location"].evidence = [...ev0, { kind: "value", label: "~/.config/autostart/x.desktop", value: "starts x" }];
  window.renderChecks(); await tick();
  check($$(".report .changes .chip.new").some(c => c.textContent.startsWith("1 new in ")),
        "new entries since the last scan are a chip: " + text(".report .changes"));
  const shown = S.show;
  window.setShow("all"); window.toggle("tel.location"); await tick();
  check(text("#c-tel\\.location .details").includes("New since the last scan (1)"), "the details name the new entries");
  S.report.changes.read_first = ["tel.location"]; window.renderChecks(); await tick();
  check(text("#c-tel\\.location .details").includes("New since the last scan, or not readable until now (1)"),
        "one that no scan before could have read may have been there: " + text("#c-tel\\.location .details").slice(0, 200));
  check($$("#c-tel\\.location .evidence .newtag").length === 1, "and tag the evidence line");
  check($("#c-tel\\.location .evidence .newtag").title === "Not there at the last scan, or not readable until now", "which says no more than that");
  window.toggle("tel.location"); window.setShow(shown); await tick();
  S.report.results["tel.location"].evidence = ev0;
  delete S.report.changes;
  window.renderChecks(); await tick();
}
{ // a fix the user made, undone since: a banner above everything, and the row says so
  const S = window.eval("S");
  const id = Object.keys(results).find(k => results[k].is_finding && !fixture.state.accepted[k]);
  S.report.undone = [{ entry_id: "e1", check_id: id, title: "A fix", applied: 1790000000, undone_since: 1790500000,
                       severity: results[id].effective_severity, changed_back: ["some.schema key is true again (the fix set false)"] }];
  window.renderChecks(); await tick();
  const banner = $("#checks-list > section.undone");
  check(banner && $("#checks-list").firstElementChild === banner, "an undone fix is the first thing on the page");
  check(text("section.undone h2") === "⚠ A fix you made has been undone", "its heading says so: " + text("section.undone h2"));
  check(text("section.undone").includes("Changed back: some.schema key is true again"), "it says what was changed back");
  check($(`#c-${id.replace(".", "\\.")} .badge.undone`) !== null, "the finding's row is marked");
  delete S.report.undone;
  window.renderChecks(); await tick();
  check(!$("section.undone"), "and the banner goes once nothing is undone");
}
check(calls.includes("POST /api/scan"), "scan called the API");
check($("#show button.on").dataset.show === "findings", "after a scan, only findings are shown");
{ // a scan can be stopped: while it runs its button is Stop, and a stopped scan leaves the report shown as it was
  const S = window.eval("S"), before = S.report;
  let answer;
  routes["POST /api/scan"] = () => new Promise(r => { answer = r; });
  routes["POST /api/scan/stop"] = () => { answer({ stopped: true, admin_active: false }); return { stopping: true }; };
  const running = window.scan(); await tick();
  check(text("#scan-btn") === "Stop scan" && !$("#scan-btn").disabled, "while a scan runs, its button is Stop: "
        + text("#scan-btn"));
  $("#scan-btn").click(); await running; await tick();
  check(calls.includes("POST /api/scan/stop"), "Stop asks the server to stop the scan");
  check(S.report === before && text("#scan-btn") === "Scan again", "a stopped scan leaves the report as it was");
  check(text("#status-text").startsWith("Scan stopped. Nothing was changed") && $("#status").className === "warned",
        "and the status bar says so: " + text("#status-text"));
  routes["POST /api/scan"] = () => ({ ...fixture.state.report, admin_active: false });
}
const shownIds = findingRows().map(e => e.id.slice(2));
check(shownIds.every(id => results[id]?.is_finding && !fixture.state.accepted[id]), "every row shown is an unaccepted finding");
check(!shownIds.includes("enc.partial_fde"), "the accepted finding is not among the findings");

// accepted view
window.setShow("accepted"); await tick();
check($$("#checks-list .citem").map(e => e.id.slice(2)).includes("enc.partial_fde"), "the accepted finding is under Accepted");
check(text("#c-enc\\.partial_fde .badge.accepted") === "accepted", "it carries the accepted badge");

// hygiene and info views
window.setShow("hygiene"); await tick();
check($$("#checks-list .citem").every(e => results[e.id.slice(2)]?.is_hygiene), "the Hygiene view lists hygiene items only");
check($$("#checks-list .badge.kind-hygiene").length > 0, "hygiene rows carry their kind badge");

// details: evidence, accept control, no dev-only sections
window.setShow("all"); window.toggle("tel.location"); await tick();
check(text("#c-tel\\.location .details").includes("Evidence"), "details show the evidence");
check(text("#c-tel\\.location .accept-row button") === "Accept the risk…", "a finding's details end with Accept the risk…");
check(!text("#c-tel\\.location .details").includes("Detection hints"), "detection hints are hidden outside developer mode");
check(text("#c-tel\\.location .sevcol .status") === "Problem", "the status is above the severity, on the left");
check($("#c-tel\\.location .badge.st-fail") === null, "and no longer on the right");
{ // a pass: grey number, however high, and it leads with what was found
  const passId = Object.keys(results).find(id => results[id].status === "pass" && results[id].effective_severity >= 6 && results[id].summary);
  window.reveal(passId); await tick();
  const row = `#c-${passId.replace(".", "\\.")}`;
  check($(`${row} .sev-off`) !== null && !$(row).className.match(/band-(critical|high|medium)/), "a passed check's number is grey, with no coloured edge");
  check(text(`${row} .t`) === results[passId].summary && text(`${row} .sevcol .status`) === "Pass" && text(`${row} .sub`).startsWith(window.eval("S").state.catalogue.find(c => c.id === passId).title), "a pass leads with its result, then the check's name");
}
check($("#c-tel\\.location .accept-row input") === null, "the reason field is hidden until asked for");
$("#c-tel\\.location .accept-row button").click(); await tick();
check(text("#c-tel\\.location .accept-row p").includes("no longer counted"), "opening it explains what accepting does");
$("#c-tel\\.location .accept-row input").value = "test machine";
$("#c-tel\\.location .accept-row button.primary").click(); await tick();
check(calls.includes("POST /api/accept"), "accepting calls the API");
check($("#c-tel\\.location") === null, "an accepted finding is hidden from All");
window.setShow("accepted"); await tick();
check($("#c-tel\\.location .badge.accepted") !== null, "it is listed under Accepted, marked accepted");
check(text("#c-tel\\.location .accept-row").includes("stays hidden unless its severity rises"), "the details say when it comes back");
check(text("#c-tel\\.location .accept-row").includes("test machine") && text("#c-tel\\.location .accept-row button") === "Un-accept", "the details show the reason and offer Un-accept");
check(text("#c-tel\\.location .badges .unaccept") === "Un-accept", "the row itself offers Un-accept");
check($$("#toasts .toast button").some(b => b.textContent === "Undo"), "a toast offers Undo");
$("#c-tel\\.location .badges .unaccept").click(); await tick();
check($("#c-tel\\.location") === null, "un-accepting takes it out of Accepted");
window.setShow("all"); await tick();
check($("#c-tel\\.location") !== null && $("#c-tel\\.location .badge.accepted") === null, "and shows it again, unmarked");

// accepted at a lower severity than it has now: shown again, saying why
const loc = results["tel.location"];
acceptAt = loc.effective_severity - 1;
await window.setAccepted(window.eval("S").state.catalogue.find(s => s.id === "tel.location"), true, "fine then"); await tick();
acceptAt = null;
window.setShow("findings"); await tick();
check($("#c-tel\\.location .badge.resurfaced") !== null, "a finding whose severity rose since it was accepted is shown again");
check(text("#c-tel\\.location .accept-row .warnbox").includes(`rose from ${loc.effective_severity - 1} to ${loc.effective_severity}`), "with the reason");
check(text("#c-tel\\.location .accept-row").includes(`Accept it at severity ${loc.effective_severity}`), "and an offer to accept it at the new severity");

// unknown status wording
const unknownRow = Object.keys(results).find(id => results[id].status === "unknown");
if (unknownRow) { window.reveal(unknownRow); await tick(); check($(`#c-${unknownRow.replace(".", "\\.")} .sevcol .status`)?.title === "Couldn't check", "unknown results say Couldn't check"); }

// export dialog
await window.openExport(); await tick();
check(text(".modal .export pre").startsWith("DA Privacy Kit report"), "the export dialog shows the report text");
check(calls.includes("GET /api/report"), "export fetched the report");
{ // Save… has the app save it into the folder chosen, readable by the user alone: never a download, which the window's
  // WebKitGTK writes with the umask's mode (0664: readable by every account)
  const saves = [], click0 = window.HTMLAnchorElement.prototype.click;
  let downloads = 0, chooser = true, disk = true;
  window.HTMLAnchorElement.prototype.click = function () { downloads++; };
  routes["POST /api/export/save"] = (body) => { saves.push(body);
    if (!chooser && !body.folder) return { unavailable: true };
    return { saved: `${body.folder || "~/Downloads"}/DAPrivacyKit-${body.what}-2026-11-05.${body.format === "json" ? "json" : "txt"}`,
             private: disk }; };
  const said = (t) => $$("#toasts .toast").some(x => x.textContent === t);
  const save = async () => { $$(".modal .buttons button").find(b => b.textContent === "Save…").click(); await tick(); await tick(); };
  await save();
  check(JSON.stringify(saves.at(-1)) === JSON.stringify({ what: "report", format: "text", redact: true }),
        "Save… asks the app to save the report as the dialog shows it: " + JSON.stringify(saves.at(-1)));
  check(said("Saved to ~/Downloads/DAPrivacyKit-report-2026-11-05.txt, readable by you only."), "and says where, readable by you only");
  const [kind, fmt] = $$(".modal .export select");
  kind.value = "everything"; kind.dispatchEvent(new window.Event("change")); await tick();
  fmt.value = "json"; fmt.dispatchEvent(new window.Event("change")); await tick();
  chooser = false;                             // no file chooser here: the page asks which folder, and sends it
  await save();
  const ask = $$(".modal").at(-1);
  check(ask.querySelector("h2").textContent === "Save it in which folder?", "without a file chooser it asks which folder");
  ask.querySelector("input").value = "~/Documents";
  [...ask.querySelectorAll(".buttons button")].at(-1).click(); await tick(); await tick();
  check(JSON.stringify(saves.at(-1)) === JSON.stringify({ what: "everything", format: "json", redact: false, folder: "~/Documents" })
        && said("Saved to ~/Documents/DAPrivacyKit-everything-2026-11-05.json, readable by you only."),
        "then saves there what was chosen, unredacted for everything: " + JSON.stringify(saves.at(-1)));
  chooser = true; disk = false;                // a disk that gives every file the same permissions (FAT)
  await save();
  check($$("#toasts .toast").some(x => x.textContent.startsWith("Saved to ~/Downloads/DAPrivacyKit-everything-2026-11-05.json. "
        + "The disk it is on doesn't keep who may read a file")), "where the file isn't the user's alone, it doesn't say it is");
  window.HTMLAnchorElement.prototype.click = click0;
  check(!downloads, "nothing is downloaded by the page itself");
  delete routes["POST /api/export/save"];
  kind.value = "report"; kind.dispatchEvent(new window.Event("change"));
  fmt.value = "text"; fmt.dispatchEvent(new window.Event("change")); await tick(); }
{ // only the answer to the last request is shown, and Copy waits for it: an unredacted report answered late, after the
  // redacted one asked for since, was shown under a ticked Redact, and Copy took it
  const report0 = routes["GET /api/report"];
  const later = [];
  routes["GET /api/report"] = () => new Promise(r => later.push(r));
  const redact = $(".modal .export label.check input"), copy = $$(".modal .buttons button").find(b => b.textContent === "Copy");
  redact.checked = false; redact.dispatchEvent(new window.Event("change")); await tick();
  check(copy.disabled && text(".modal .export pre") === "Loading…", "while the report is fetched, Copy waits and the box says so");
  redact.checked = true; redact.dispatchEvent(new window.Event("change")); await tick();
  later[1]("the report, redacted"); await tick();
  later[0]("the report, NOT redacted"); await tick();
  check(text(".modal .export pre") === "the report, redacted" && !copy.disabled,
        "an older answer that comes last is dropped: the box shows what the ticks say, and Copy is back");
  routes["GET /api/report"] = report0; }
$$(".modal .buttons button").at(-1).click();

// export everything (from History, or picked in the dialog)
await window.openExport("everything"); await tick();
check(calls.includes("GET /api/export") && text(".modal .export pre").includes("Changes made"), "Export everything fetches /api/export");
check(text(".modal .export").includes("how to undo it by hand"), "and says what it is for");
{ // switched to the report, for sharing, it is redacted again: each kind has its own default
  const fetch0 = window.fetch, asked = [];
  window.fetch = (path, opts) => { asked.push(path); return fetch0(path, opts); };
  const redact = $(".modal .export label.check input"), sel = $(".modal .export select");
  check(!redact.checked, "(everything is exported whole by default)");
  sel.value = "report"; sel.dispatchEvent(new window.Event("change")); await tick();
  check(redact.checked && asked.at(-1)?.startsWith("/api/report?") && asked.at(-1).includes("redact=1"),
        "switching to the report redacts it again: " + asked.at(-1));
  sel.value = "everything"; sel.dispatchEvent(new window.Event("change")); await tick();
  check(!redact.checked && asked.at(-1)?.includes("redact=0"), "and back to everything, whole: " + asked.at(-1));
  window.fetch = fetch0;
  // an export that fails says why, from the server's answer
  const export0 = routes["GET /api/export"];
  routes["GET /api/export"] = () => ({ __status: 500, data: { error: "UnicodeEncodeError: a file name isn't valid text" } });
  $(".modal .export select:last-of-type").dispatchEvent(new window.Event("change")); await tick();
  check(text(".modal .export pre") === "UnicodeEncodeError: a file name isn't valid text",
        "a failed export says why, not only its status: " + text(".modal .export pre"));
  routes["GET /api/export"] = export0; }
$$(".modal .buttons button").at(-1).click();

// a guide with inputs: changing one builds the guide again with it
await window.openGuide({ id: "desk.ephemeral_folder", tier: "feature" }); await tick();
check($$(".modal .ginput input").length === 2, "the guide shows its inputs");
check(text(".modal .steps code") === "mount 500 MB", "the dry run is built with the default");
check($$(".modal .gparts dt").map(e => e.textContent).join("|") === "What it is|What it isn't"
      && text(".modal .gparts dd") === "A folder in memory.", "a step's explanation is shown in its sections");
const sizeInput = $(".modal .ginput input[type=number]");
sizeInput.value = "750";
sizeInput.dispatchEvent(new window.Event("change")); await tick(); await tick();
check(planBodies.at(-1)?.params?.size_mb === 750, "a changed input is sent with the next plan request");
check(text(".modal .steps code") === "mount 750 MB", "and the dry run shown follows it");
$$(".modal .buttons button").at(-1).click();

// applying a step shows what it did at once; the guide is built again behind it, and a slow answer says why
// (OpenSnitch, restarted by its own steps, holds the window's next connection to the app with a question)
{ const plain = routes["POST /api/fix/desk.ephemeral_folder/plan"];
  await window.openGuide({ id: "desk.ephemeral_folder", tier: "feature" }); await tick();
  let release;
  routes["POST /api/fix/desk.ephemeral_folder/plan"] = (body) => new Promise(r => { release = () => r(plain(body)); });
  routes["POST /api/fix/apply"] = () => ({ ok: true, entry_id: "u1", entry: { id: "u1", check_id: "desk.ephemeral_folder", title: "Set it up",
    applied: 1790000000, state: "applied", can_revert: true, needs_root: true, via_text: "", steps: [] } });
  $(".modal .gactions button").click(); await tick(); await tick();
  check($$(".modal").at(-1).querySelector("h2")?.textContent === "Done: Set it up", "what the step did is shown before the guide is built again");
  check(text(".modal .gactions button") === "Applied" && text(".modal .gactions div").includes("Updating the guide"),
        "the step says it was applied and that the guide is being updated");
  await new Promise(r => setTimeout(r, 4100));
  check(text(".modal .gactions div").includes("127.0.0.1"), "a slow update says a firewall may be asking about the app's own connection");
  release(); await tick(); await tick();
  check(!text(".modal .gactions div").includes("Updating"), "and the guide is shown again once it answers");
  routes["POST /api/fix/desk.ephemeral_folder/plan"] = plain;
  delete routes["POST /api/fix/apply"];
  while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); } }

// a step refused before it started (a scan or fix already running) says that nothing was changed, not that it was
// rolled back, and can be applied again
{ routes["POST /api/fix/apply"] = () => ({ __status: 409, data: { error: "A scan or fix is already running." } });
  await window.openGuide({ id: "desk.ephemeral_folder", tier: "feature" }); await tick();
  $(".modal .gactions button").click(); await tick(); await tick();
  check(text(".modal .gactions div") === "Nothing was changed: A scan or fix is already running."
        && text(".modal .gactions button") === "Apply this step" && !$(".modal .gactions button").disabled,
        "a guide's step refused before it started says nothing was changed: " + text(".modal .gactions div"));
  delete routes["POST /api/fix/apply"];
  while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); } }

// History offers to remove an installed helper, after confirming
window.eval("S").state.helper_installed = true;
await window.openHistory(); await tick();
check(text(".modal .helperrow").includes("installed root-owned"), "History says the helper is installed");
$(".modal .helperrow button").click(); await tick();
check(text(".modal:last-of-type").includes("can still be reverted from History") || $$(".modal").some(m => m.textContent.includes("can still be reverted from History")),
      "removing it asks first, saying the changes stay revertible");
$$(".modal button").find(b => b.textContent === "Remove it").click(); await tick(); await tick();
check(helperBodies.at(-1)?.uninstall === true, "and then asks the server to remove it");
check(!$(".modal .helperrow") && !window.eval("S").state.helper_installed, "the row goes once it is removed");
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
window.eval("S").state.helper_installed = false;
await window.openHistory(); await tick();
check(!$(".modal .helperrow"), "no row when the helper isn't installed");
$$(".modal .buttons button").at(-1).click(); await tick();

// History shows exactly what each step did: the commands it ran, the files and lines it wrote, how to undo it
routes["GET /api/undo"] = () => ({ entries: [{ id: "e1", check_id: "net.dns_unencrypted", title: "DNS over TLS",
  applied: 1790000000, state: "applied", undone_since: null, can_revert: true, needs_root: true, steps: [
    { text: "Write /etc/systemd/resolved.conf.d/60-daprivacyscanner-dot.conf with DNSOverTLS=yes", reversible: true,
      reverted: false, as_root: true, commands: ["systemctl try-restart systemd-resolved.service"],
      files: ["/etc/systemd/resolved.conf.d/60-daprivacyscanner-dot.conf"], lines: [], undo: "Revert it in the app", revert_ran: [] },
    { text: "~/.config/environment.d/telemetry.conf (Add DOTNET_CLI_TELEMETRY_OPTOUT=1)", reversible: true, reverted: false,
      as_root: false, commands: [], files: [], lines: ["+ DOTNET_CLI_TELEMETRY_OPTOUT=1"], undo: "rm /home/a/x.conf", revert_ran: [] },
    { text: "Deleted 3 files of thumbnails in ~/.cache/thumbnails", reversible: false, reverted: false, as_root: false,
      commands: [], files: [], lines: [], undo: "", revert_ran: [] }],
  via_text: "From the guide “Encrypted DNS”, step 2 (Turn it on), the option “DNS over TLS”" },
  { id: "e0", check_id: "tel.location", title: "Turn off location services", applied: 1789000000, state: "failed",
    undone_since: null, can_revert: false, needs_root: false, via_text: "Applied as an Easy fix",
    error: "gsettings get org.gnome.system.location enabled failed: no dconf",
    failed_step: "gsettings set org.gnome.system.location enabled false", steps: [
      { text: "Add B (~/env.conf)", reversible: true, reverted: true, as_root: false, commands: [], files: [], lines: ["+ B=2"],
        undo: "", revert_ran: ["cp /home/a/.local/state/daprivacyscanner/backups/e0/x-env.conf /home/a/env.conf"] }] }] });
await window.openHistory(); await tick();
const details = $$(".modal .history details.stepdetail");
check(details.length === 3, "each step that did something exact has its details, a deletion none: " + details.length);
{ const entries = $$(".modal .history .entry");
  check(entries[0].textContent.includes("From the guide “Encrypted DNS”, step 2 (Turn it on), the option “DNS over TLS”"),
        "an entry says where the change came from");
  check(entries[1].textContent.includes("Failed: gsettings get org.gnome.system.location enabled failed: no dconf (at: gsettings set")
        && entries[1].textContent.includes("What could be put back was, as listed; anything already deleted stays deleted.")
        && entries[1].querySelector(".badge.state-failed") && entries[1].querySelector(".step.reverted")
        && details[2].textContent.includes("Putting it back did:") && details[2].textContent.includes("cp /home/a/"),
        "a failed attempt says what failed, and shows what was put back: " + entries[1].textContent.slice(0, 200)); }
check(details[0].textContent.includes("Ran, as root:") && details[0].textContent.includes("systemctl try-restart systemd-resolved.service")
      && details[0].textContent.includes("Files written, as root:") && details[0].textContent.includes("60-daprivacyscanner-dot.conf"),
      "a root step names the commands the helper ran and the files it wrote");
check(details[1].querySelector("pre.changed .add")?.textContent.includes("DOTNET_CLI_TELEMETRY_OPTOUT=1")
      && details[1].textContent.includes("To undo it by hand:") && details[1].textContent.includes("rm /home/a/x.conf"),
      "a file step shows the lines it wrote and how to undo it by hand");
check(details[0].querySelectorAll(".cmd button").length >= 1, "the commands can be copied");
$$(".modal .buttons button").at(-1).click(); await tick();
routes["GET /api/undo"] = () => ({ entries: [] });

// History: a fix the app stopped part way through, a step of it not known; a revert refused for a later change of the
// same thing, which can be reverted first; and a conflict says what Revert anyway does before it is done
{ const posted = [];
  routes["GET /api/undo"] = () => ({ entries: [{ id: "e2", check_id: "tel.location", title: "Turn off location services",
    applied: 1790000000, state: "interrupted", undone_since: null, can_revert: true, needs_root: false, via_text: "",
    steps: [{ text: "gsettings set a b c", reversible: true, reverted: false, as_root: false, commands: [], files: [],
              lines: [], undo: "", revert_ran: [] },
            { text: "Under way when the app stopped, so it may or may not have been made: x", reversible: false,
              reverted: false, unknown: true, as_root: false, commands: [], files: [], lines: [], undo: "", revert_ran: [] }] }] });
  routes["POST /api/undo/e2/revert"] = (body) => {
    posted.push(body);
    if (body.later_first || body.force) return { ok: true, conflict: false, messages: ["Put back."], force_does: [], blocked_by: [] };
    return posted.length === 1
      ? { ok: false, conflict: false, messages: ["Not reverted: “B”, applied after this, changed the same thing again."],
          force_does: [], blocked_by: [{ id: "e3", title: "B", applied: 1, what: ["x"] }] }
      : { ok: false, conflict: true, messages: ["~/x has been edited since"], blocked_by: [],
          force_does: ["Puts back the whole of ~/x as it was before this fix: what was changed in it since is lost."] };
  };
  await window.openHistory(); await tick();
  const entry = () => $(".modal .history .entry");
  check(entry().querySelector(".badge.state-interrupted") && entry().textContent.includes("The app stopped while this was being applied"),
        "an interrupted fix is said to be one");
  check([...entry().querySelectorAll(".step .tag")].map(t => t.textContent).includes("not known"), "a step under way is marked not known");
  const button = (label) => $$(".modal button").find(b => b.textContent === label);
  button("Revert").click(); await tick(); await tick();
  check(button("Revert “B” first, then this"), "a revert refused for a later change offers to revert that one, named, first");
  button("Revert “B” first, then this").click(); await tick(); await tick();
  check(posted[1]?.later_first === true, "which reverts it first: " + JSON.stringify(posted[1]));
  button("Revert").click(); await tick(); await tick();
  button("Revert anyway…").click(); await tick();
  check($$(".modal").at(-1).textContent.includes("Puts back the whole of ~/x as it was before this fix"),
        "Revert anyway says what it does before doing it");
  check(posted.length === 3, "nothing is forced before that is confirmed");
  $$(".modal").at(-1).querySelectorAll(".buttons button")[1].click(); await tick(); await tick();
  check(posted[3]?.force === true, "and confirmed, it is forced: " + JSON.stringify(posted[3]));
  while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
  routes["GET /api/undo"] = () => ({ entries: [] }); }

// History's file couldn't be read: History says so, rather than looking empty, until Forget everything deletes it
routes["GET /api/undo"] = () => ({ entries: [], damaged: "History's file couldn't be read, so it was kept aside (x)." });
routes["POST /api/undo/forget"] = () => ({ forgotten: 0, entries: [], undone: [], damaged: "" });
await window.openHistory(); await tick();
check(text(".modal .damaged").includes("couldn't be read, so it was kept aside"), "History says its file couldn't be read");
$$(".modal .buttons button").find(b => b.textContent === "Forget everything").click(); await tick();
$$(".modal").at(-1).querySelectorAll(".buttons button")[1].click(); await tick(); await tick();
check(!$(".modal .damaged"), "and stops saying so once Forget everything has deleted it");
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
routes["GET /api/undo"] = () => ({ entries: [] });
delete routes["POST /api/undo/forget"];

// reverting from History: a declined password prompt leaves no "Waiting for administrator authorization…" behind, and a
// revert that met a change made since doesn't say "Reverted."
{ const entry = { id: "e5", check_id: "kern.sysrq", title: "Restrict SysRq", applied: 1790000000, state: "applied", undone_since: null,
    can_revert: true, needs_root: true, via_text: "", error: "", failed_step: "",
    steps: [{ text: "kernel.sysrq 1 → 176", reversible: true, reverted: false, as_root: true, commands: [], files: [], lines: [],
              undo: "", revert_ran: [] }] };
  const answers = [{ __status: 403, data: { error: "Administrator access was declined, so nothing was reverted.", declined: true } },
                   { ok: false, conflict: true, messages: ["kernel.sysrq has changed since"], entry, undone: [] }];
  routes["GET /api/undo"] = () => ({ entries: [entry] });
  routes["POST /api/undo/e5/revert"] = () => answers.shift();
  const S = window.eval("S"), admin0 = S.adminActive;
  S.adminActive = false;
  await window.openHistory(); await tick();
  const revertBtn = () => $$(".modal .history .entry button").find(b => b.textContent.startsWith("Revert"));
  revertBtn().click(); await tick(); await tick();
  check(text("#status-text") === "Administrator access was declined, so nothing was reverted." && $("#status").className === "failed",
        "a declined prompt while reverting says so in the status bar: " + text("#status-text"));
  revertBtn().click(); await tick(); await tick();
  check(text("#status-text") === "Not reverted: Restrict SysRq. The reason is beside it." && $("#status").className === "warned"
        && text(".modal .history .entry").includes("has changed since"),
        "a revert that met a change made since doesn't say Reverted: " + text("#status-text"));
  $$(".modal .buttons button").at(-1).click(); await tick();
  S.adminActive = admin0;
  delete routes["POST /api/undo/e5/revert"];
  routes["GET /api/undo"] = () => ({ entries: [] }); }

// a plan's step names what a root change runs after it, and the lines it writes
{ const li = window.stepLine({ text: "Write /etc/x.conf", reversible: true, irreversible: false, needs_root: true,
    commands: ["systemctl try-reload-or-restart NetworkManager.service"], lines: ["+ [connectivity]", "+ enabled=false"] });
  check(li.textContent.includes("Also runs, as root:") && li.textContent.includes("NetworkManager.service")
        && li.querySelectorAll("pre.changed .add").length === 2, "a plan step shows the commands and lines: " + li.textContent); }

// a fix that deletes files and can't be applied now ("Close Firefox first"): confirming the deletion doesn't enable Apply
{ routes["POST /api/fix/br.disk_cache/plan"] = () => ({ plan: { id: "pb", check_id: "br.disk_cache", title: "Empty Firefox's cache",
    blockers: ["Close Firefox first."], side_effects: [], needs_root: false,
    steps: [{ kind: "delete", text: "Delete ~/.cache/mozilla/firefox/x/cache2", reversible: false, irreversible: true, needs_root: false }] },
    dry_run: "", result: null });
  await window.openFix({ id: "br.disk_cache" }); await tick();
  const m = $$(".modal").at(-1), apply = [...m.querySelectorAll(".buttons button")].at(-1);
  m.querySelector("label.confirm input").click(); await tick();
  check(text(".modal .warnbox.bad").includes("Close Firefox first") && m.querySelector("label.confirm input").checked && apply.disabled,
        "a fix with a blocker can't be applied, its deletions confirmed or not");
  m.querySelector(".buttons button").click(); await tick();
  delete routes["POST /api/fix/br.disk_cache/plan"]; }

// a refused apply changed nothing, and the server kept the plan: Apply is offered again (the password prompt cancelled, a
// scan or fix already running). A failure that changed nothing says so; only one that did says what was rolled back.
{ const plan = { id: "pr", check_id: "kern.sysrq", title: "Restrict SysRq", blockers: [], side_effects: [], needs_root: true,
    steps: [{ kind: "root", text: "kernel.sysrq 1 → 176", reversible: true, irreversible: false, needs_root: true }] };
  const entry = { id: "u9", check_id: "kern.sysrq", title: "Restrict SysRq", applied: 1790000000, state: "failed", can_revert: false,
    needs_root: true, via_text: "", error: "sysctl failed", failed_step: "kernel.sysrq → 176",
    steps: [{ text: "kernel.sysrq 1 → 176", reversible: true, reverted: true, as_root: true, commands: [], files: [], lines: [],
              undo: "", revert_ran: ["sysctl kernel.sysrq=1"] }] };
  const answers = [{ __status: 403, data: { error: "Administrator access was declined, so nothing was changed.", declined: true } },
                   { __status: 409, data: { error: "A scan or fix is already running." } },
                   { __status: 400, data: { error: "That plan has expired; open the fix again." } },
                   { __status: 400, data: { error: "sysctl failed", rolled_back: ["kernel.sysrq back to 1"], entry } }];
  routes["POST /api/fix/kern.sysrq/plan"] = () => ({ plan, dry_run: "", result: null });
  routes["POST /api/fix/apply"] = () => answers.shift();
  const said = () => $$("#toasts .toast").at(-1)?.textContent || "";
  const tryIt = async () => { await window.openFix({ id: "kern.sysrq" }); await tick();
    const apply = [...$$(".modal").at(-1).querySelectorAll(".buttons button")].at(-1);
    apply.click(); await tick(); await tick(); return apply; };
  let apply = await tryIt();
  check(apply.textContent === "Apply" && !apply.disabled && said() === "Administrator access was declined, so nothing was changed.",
        "a declined password prompt leaves Apply to try again: " + apply.textContent + " / " + said());
  apply.click(); await tick(); await tick();
  check(apply.textContent === "Apply" && !apply.disabled && said() === "Nothing was changed: A scan or fix is already running.",
        "so does a scan or fix already running, which changed nothing: " + said());
  apply.click(); await tick(); await tick();
  check(apply.textContent === "Failed" && apply.disabled && said() === "Nothing was changed: That plan has expired; open the fix again.",
        "a plan the server let go can't be applied again, and nothing was changed: " + said());
  $$(".modal").at(-1).querySelector(".buttons button").click(); await tick();          // Cancel
  apply = await tryIt();
  check(said() === "The fix failed (History shows what was put back, and what couldn't be): sysctl failed"
        && $$(".modal").at(-1).querySelector("h2").textContent === "Failed: Restrict SysRq"
        && $$(".modal").at(-1).textContent.includes("anything already deleted stays deleted"),
        "one that had changed something says where to see what was put back, and that deletions stay: " + said());
  [...$$(".modal").at(-1).querySelectorAll(".buttons button")].at(-1).click(); await tick();    // the failure's Close
  $$(".modal").at(-1).querySelector(".buttons button").click(); await tick();                  // the fix's Cancel
  check(!$$(".modal").length, "(closed)");
  // every step already so: the server makes no History entry, so the page doesn't send the user there to revert it
  routes["POST /api/fix/apply"] = () => ({ ok: true, entry_id: null, applied: ["kernel.sysrq 176 → 176"], entry: null, undone: [] });
  await tryIt();
  check(!$$(".modal").length && said() === "Restrict SysRq: nothing needed changing, it was already so. Nothing was added to History.",
        "a fix that found nothing to change says so, and that nothing went into History: " + said());
  // some of what it was to remove is still there: never said to be done
  const partly = { id: "u8", check_id: "kern.sysrq", title: "Restrict SysRq", applied: 1, state: "applied", steps: [
    { text: "Deleted 1 item of trashed files in ~/x. 1 item couldn't be deleted completely: what is left is still there",
      reversible: false, left: 1 }, { text: "Deleted 1 file of trash records in ~/y", reversible: false, left: 0 }] };
  routes["POST /api/fix/apply"] = () => ({ ok: true, entry_id: "u8", applied: partly.steps.map(s => s.text),
    left: [partly.steps[0].text], entry: partly, undone: [] });
  await tryIt();
  { const m = $$(".modal").at(-1);
    check(said() === "Restrict SysRq: not everything could be deleted. What is left is said in what it did."
          && $$("#toasts .toast").at(-1).classList.contains("error")
          && m.querySelector("h2").textContent === "Not all done: Restrict SysRq" && !!m.querySelector(".warnbox")
          && [...m.querySelectorAll(".step .tag")].map(t => t.textContent).join() === "not all deleted,permanent",
          "a deletion that left something says so, and which step did: " + said() + " / " + m.textContent.slice(0, 200));
    [...m.querySelectorAll(".buttons button")].at(-1).click(); await tick(); }
  delete routes["POST /api/fix/kern.sysrq/plan"]; delete routes["POST /api/fix/apply"]; }

// reads dialog
window.openReads(); await tick();
check($$(".modal .reads .read").length === fixture.state.reads.length, "the reads panel lists every item");
$$(".modal .buttons button").at(-1).click();

// context pane and helper note
check($$("#context-list .ctx").length === fixture.state.context_keys.length, "the context pane shows every key");
check(!$("#helper-note").classList.contains("hidden") === !fixture.state.helper_installed, "the helper note matches the state");

// ------------------------------------------------------------------ the Tools panel
window.setShow("all"); await tick();
check($("#c-desk\\.file_manager_actions") === null, "set-ups (features) aren't listed among the checks");
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
$("#tools-btn").click(); await tick(); await tick();
check($$(".modal .toolcard").length === TOOL_COUNT, "the Tools panel shows every tool");
check($$(".modal .toolgroup h3.group-head").map(e => e.textContent).join("|") === "Your files|Private browsing and memory|Apps|Disks and drives|Everyday"
      && $$(".modal .toolgroup").every(g => g.getAttribute("aria-labelledby") === g.querySelector("h3")?.id),
      "in four groups, each with its heading, which names the group for a screen reader");
check($$(".modal .toolgroup .toolcard").every(c => c.querySelector(".toolicon svg path, .toolicon svg circle, .toolicon svg rect"))
      && new Set($$(".modal .toolgroup .toolicon svg").map(s => s.innerHTML)).size === TOOL_COUNT,
      "every tile has an icon of its own");
check($$(".modal .toolgroup .toolcard").every(c => c.querySelector("details.toolmore summary")?.textContent === "More about it"),
      "each tile gives a one-line summary, the full text behind More about it");
check($(".modal .group-drives .toolgrid").classList.contains("cols-2") && $(".modal .group-everyday .toolgrid").classList.contains("cols-3"),
      "four tiles go in rows of two, three in one row");
check(!$$(".modal .toolstate").length, "nothing open or missing: no tile shows a state");
{ const r = routes["GET /api/tools"];
  routes["GET /api/tools"] = () => ({ ...r(), browser_disk: true, verify: { gpgv: false, sqv: false, install: "sudo apt install gpgv" },
    metadata: { mat2: { installed: false, install: "sudo apt install mat2" }, exiftool: { installed: true, install: "x" } },
    ramdisk: { ...ramdisk(), open: true, size: "512m" } });
  while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
  await window.openTools(); await tick(); await tick();
  const state = (id) => $(`.modal #tool-${id} .toolstate`);
  check(state("verify")?.textContent === "Needs gpgv" && text(".modal #tool-verify .toolneeds") === "To install it: sudo apt install gpgv",
        "a tool missing its program says so on its tile, with the command that installs it in view (not in a tooltip)");
  check(state("metadata")?.textContent === "Needs mat2 to clean", "Remove metadata says it can show but not clean without mat2");
  check(state("ramdisk")?.textContent === "Open · 512m" && state("browser")?.textContent === "~/TempBrowser open",
        "the RAM disks say when they are open");
  // open, and hidden by something mounted over it: said, and neither closed nor used there
  const hidden = "Something else (ext4) is mounted over /home/a, which hides ~/RAMDisk. Unmount it first.";
  routes["GET /api/tools"] = () => ({ ...r(), ramdisk: { ...ramdisk(), name: "RAMDisk", open: true, blocked: hidden } });
  while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
  await window.openTools(); await tick(); await tick();
  check(state("ramdisk")?.textContent === "Open, but hidden", "a RAM disk something hides says so on its tile");
  check($(".modal .ramdisk .warnbox")?.textContent === `~/RAMDisk is open, but it can't be used or closed as it is. ${hidden}`
        && !$$(".modal .ramdisk button").length, "and what hides it, with nothing to close or show");
  routes["GET /api/tools"] = r;
  while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
  $("#tools-btn").click(); await tick(); await tick(); }
check(text(".modal .feature").includes("Not set up in Nemo.") && $(".modal .feature button")?.textContent === "Set up…",
      "and each set-up with its state from the scan and a Set up… button");
check(text(".modal .feature .notebox.risk").includes("Allow mode") && !text(".modal .feature").includes("Nobody is asked"),
      "a set-up's risks stay in view with it; its other notes don't");

// Verify a download: a recent download runs it, and the verdict says who made it
$$(".modal .toolcard button").find(b => b.textContent === "Verify a file…").click(); await tick(); await tick();
$$(".modal .recent button").at(0).click(); await tick(); await tick();
check(toolBodies.verify?.path === "/home/a/Downloads/linuxmint-22.3-cinnamon-64bit.iso" && toolBodies.verify.use_keyring === true,
      "choosing a recent download verifies it");
check(text(".modal .verdict.ok .vtitle") === "Verified: made by Linux Mint", "the verdict is shown, marked verified");
check(text(".modal .verdict .fpr").includes("27DE B156"), "with the signer's fingerprint grouped for comparing");
// an older release renamed as a newer one matches its own signature: only the date gives it away
check(text(".modal .verdict p").startsWith("It is signed through the checksum list sha256sum.txt. Signed on "
        + new Date(1793793600e3).toLocaleDateString([], { day: "numeric", month: "short", year: "numeric" })
        + ": releases are signed as they come out"),
      "a good signature says when it was made, as a date in local time, after the verdict's text");
{ const r = routes["POST /api/tools/verify"];
  routes["POST /api/tools/verify"] = (body) => { const a = r(body); a.verdict = { ...a.verdict, signed_at: null }; return a; };
  $$(".modal .recent button").at(0).click(); await tick(); await tick();
  check(text(".modal .verdict p") === "It is signed through the checksum list sha256sum.txt.",
        "a verdict that rests on no signature's date (a published checksum, an SSH signature) gives none");
  routes["POST /api/tools/verify"] = r; }
{ const pick = routes["POST /api/tools/pick"];
  const path = "/home/a/Downloads/notes.txt \n";
  routes["POST /api/tools/pick"] = () => ({ paths: [path] });
  $(".modal .pathpick button").click(); await tick(); await tick();
  check(toolBodies.verify.path === path, "the native chooser's exact filename reaches verification");
  routes["POST /api/tools/pick"] = pick; }
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }

// Remove metadata: what a file carries, then a clean copy beside it
const waitMeta = async () => { for (let i = 0; i < 40 && metaJob?.state === "running"; i++) await new Promise(r => setTimeout(r, 100));
  await tick(); await tick(); };
await window.openMetadata(null, ["/home/a/photo.jpg"]); await tick(); await waitMeta();
check(toolBodies.read?.paths?.[0] === "/home/a/photo.jpg" && toolBodies.read.hidden === false, "files given (--tool metadata) are read at once");
check(toolBodies.show?.paths?.[0] === "/home/a/photo.jpg" && $(".modal .metagroup.warn h4")?.textContent === "Where it was made",
      "one file is shown whole, location highlighted");
check($$(".modal .meta-filters").length === 0, "a single file needs no filters");
check(text(".modal .metadata").includes("run in a sandbox of their own")
      && text(".modal .metadata").includes("only the app's own working folder to write in"),
      "it says the programs that read and clean the files are sandboxed (the review of 2026-11-12)");
$$(".modal button").find(b => b.textContent === "Make clean copies of 1 ticked file").click(); await tick(); await waitMeta();
check(toolBodies.clean.files?.[0] === "/home/a/photo.jpg" && toolBodies.clean.lightweight === false, "the ticked file is cleaned");
check(text(".modal .meta-slot").includes("photo.cleaned.jpg") && text(".modal .meta-slot").includes("couldn't be cleaned"),
      "the result names the copy, and what couldn't be cleaned");
check(text(".modal .meta-slot .warnbox").includes("1 cleaned copy still says") && !text(".modal .meta-slot").includes("What is still in"),
      "a comment left in a cleaned copy is warned of, not folded away with what any file has");
check($$(".modal .meta-slot .warnbox").some(b => b.textContent.includes("1 cleaned copy couldn't be checked")
      && b.textContent.includes("exiftool couldn't read it")), "a copy whose check failed is named, with why (the review of 777a024)");
check(text(".modal .meta-slot .notebox").startsWith("0 clean copies made; 2 other copies made that may not be clean"),
      "and neither counts as a clean copy");
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }

// a folder too: several files, filtered, ticked, in a list
await window.openMetadata(null, []); await tick(); await tick();
check($$(".modal .meta-item code").map(c => c.textContent).join() === "/home/a/photo.jpg", "opened again, it shows the last run's files");
$$(".modal button").find(b => b.textContent === "Add a folder…").click(); await tick(); await tick();
check($$(".modal .meta-item code").length === 2, "a folder is added beside the file, not run into its name");
$$(".modal button").find(b => b.textContent === "Show what they carry").click(); await tick(); await waitMeta();
check(JSON.stringify(toolBodies.read.paths) === JSON.stringify(["/home/a/photo.jpg", "/home/a/Documents"]), "both are read, as a list");
check($$(".modal .meta-list .meta-row").length === 4 && text(".modal .meta-slot").includes("in ~/Documents, subfolders included")
      && text(".modal .meta-slot").includes("Left out: 2 hidden"), "every file is listed, with what was left out");
check($$(".modal .meta-row input[type=checkbox]").at(-1).disabled, "a file mat2 can't clean can't be ticked");
$$(".modal .meta-filters .chip").find(b => b.textContent.startsWith("Where it was made")).click(); await tick();
check($$(".modal .meta-list .meta-row").length === 1, "filters narrow the list");
$$(".modal button").find(b => b.textContent === "Untick these").click(); await tick();
check($$(".modal button").some(b => b.textContent === "Make clean copies of 2 ticked files"), "ticks follow");
$$(".modal .meta-filters .chip")[0].click(); await tick();
$(".modal .meta-list details").open = true; await tick(); await tick();
check(text(".modal .meta-detail").includes("47 N") || text(".modal .meta-detail").includes("Pixel 8"), "a row opens on what it carries");
$$(".modal button").find(b => b.textContent === "Make clean copies of 2 ticked files").click(); await tick(); await waitMeta();
check(JSON.stringify(toolBodies.clean.files.sort()) === JSON.stringify(["/home/a/Documents/Trip/b.jpg", "/home/a/Documents/a.jpg"]),
      "only the ticked files are cleaned");
check(text(".modal .meta-slot").includes("~/Documents (cleaned)"), "the cleaned folder is named");
$$(".modal .meta-slot button").find(b => b.textContent === "Open the folder").click(); await tick();
check(toolBodies.metaOpen?.folder === "/home/a/Documents (cleaned)", "and can be opened");
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }

// the RAM disk: opened with the chosen size, closed after a confirmation
await window.openTools(); await tick(); await tick();
const sizeBox = $(".modal .ramdisk input[type=number]");
check(text(".modal .ramdisk").includes("Opening runs, as root:") && text(".modal .ramdisk").includes("size=1024M"),
      "before opening it, the panel shows the commands opening runs");
sizeBox.value = "512";
sizeBox.dispatchEvent(new window.Event("input"));
check(text(".modal .ramdisk").includes("nosuid,nodev,noexec,size=512M"), "they follow the size chosen");
$(".modal .ramdisk input[type=checkbox]").click();
check(text(".modal .ramdisk").includes("nosuid,nodev,size=512M"), "and the programs box");
$(".modal .ramdisk input[type=checkbox]").click();
$$(".modal .ramdisk button").find(b => b.textContent === "Open").click(); await tick(); await tick(); await tick();
check(toolBodies.open?.size_mb === 512 && toolBodies.open.noexec === true, "opening sends the size and noexec");
check($$(".modal .ramdisk button").some(b => b.textContent === "Close and overwrite…"), "once open, it offers to close and overwrite");
$$(".modal .ramdisk button").find(b => b.textContent === "Close and overwrite…").click(); await tick();
check($$(".modal").some(m => m.textContent.includes("What this doesn't reach")), "closing first says what it doesn't reach");
check($$(".modal").some(m => m.textContent.includes("closing runs, as root:") && m.textContent.includes("umount /home/a/RAMDisk")),
      "and the command closing runs");
ramWhich = "0:71/9b21"; ramRefused = "~/RAMDisk was closed, and another one opened there, since you were asked.";      // in another window
$$(".modal button").find(b => b.textContent === "Close and overwrite").click(); await tick(); await tick(); await tick();
check(toolBodies.close?.which === "0:71/4f3a" && toolBodies.close.disk === "tool", "closing says which disk the question was about");
check($$("#toasts .toast").some(t => t.textContent.includes("another one opened there")), "another one there by now is left alone, and that is said");
ramRefused = "";
$$(".modal .ramdisk button").find(b => b.textContent === "Close and overwrite…").click(); await tick();
$$(".modal button").find(b => b.textContent === "Close and overwrite").click(); await tick(); await tick(); await tick();
check(toolBodies.close?.which === "0:71/9b21", "and the next question is about that one");
check($$("#toasts .toast").some(t => t.textContent.includes("2 files (2 kB) overwritten and deleted")), "and then says what was overwritten");
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }

// Tor or Mullvad Browser in the RAM disk: an executable RAM disk first, the hosts named before downloading
const clipSaved = window.eval("S").report.results["desk.clipboard_history"];
window.eval("S").report.results["desk.clipboard_history"] = { ...(clipSaved || {}), id: "desk.clipboard_history",
  status: "fail", summary: "Clipboard history is saved to disk by Klipper.", fixable: true, effective_severity: 3 };
browserProxy = ["HTTPS_PROXY"];
await window.openBrowserTool(); await tick(); await tick();
check(text(".modal .browser-tool").includes("open the browser's RAM disk, ~/TempBrowser"), "it asks for its own RAM disk first");
check(text(".modal .browser-tool").includes("separate from the RAM disk tool's ~/RAMDisk")
      && text(".modal .browser-tool").includes("Quitting the browser doesn't close ~/TempBrowser"),
      "it says the browser's RAM disk is its own, and when it closes");
check(text(".modal .browser-tool").includes("or another program is using a file in it, such as a viewer View offline… opened")
      && text(".modal .browser-tool").includes("the app asks before it quits"),
      "and that a viewer View offline… opened keeps it open at Quit too, which the app asks about first");
check($$(".modal .browser-tool .toolcard button").every(b => b.disabled), "nothing can be downloaded before that");
$$(".modal .browser-tool button").find(b => b.textContent === "Open the RAM disk").click(); await tick(); await tick(); await tick();
check(toolBodies.open?.noexec === false && toolBodies.open.size_mb === 1536 && toolBodies.open.disk === "browser",
      "it opens its own RAM disk, executable: " + JSON.stringify(toolBodies.open));
$$(".modal .browser-tool .toolcard button").find(b => b.textContent === "Download…").click(); await tick();
check($$(".modal").at(-1).textContent.includes("aus1.torproject.org and dist.torproject.org"), "the hosts are named before downloading");
check($$(".modal").at(-1).textContent.includes("Your proxy settings (HTTPS_PROXY) are not used")
      && $$(".modal").at(-1).textContent.includes("dist.torproject.org see this computer's own address"),
      "a proxy set in the environment, which the download doesn't use, is named before it");
browserProxy = [];
{ const box = $$(".modal").at(-1).querySelector(".keep-download input");
  const said = $$(".modal").at(-1).textContent;
  check(box && !box.checked && said.includes("~/.cache/daprivacyscanner/browsers") && said.includes("on the disk")
        && said.includes("tell anyone who looks at this computer that Tor Browser was set up here")
        && said.includes("deleting them later doesn't erase them from the disk") && said.includes("only once its signature is verified"),
        "keeping the download is offered unticked, saying where, what it tells, and that deleting doesn't erase it");
  box.checked = true; }
$$(".modal").at(-1).querySelectorAll(".buttons button")[1].click(); await tick(); await tick(); await tick();
check(toolBodies.browser?.browser === "tor" && text(".modal .browser-tool").includes("50.0 MB of 100.0 MB"), "the download shows its progress");
check(toolBodies.browser.keep === true, "the tick goes with the download");
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
// a kept copy: set up from it beside Download, the index host named first; listed on its own, with Delete…
browserJob = null; browserKept = [{ browser: "tor", name: "Tor Browser", version: "15.0.24", kept: 1790800000, size: 140e6,
                                    file: "tor-browser-linux-x86_64-15.0.24.tar.xz" }];
await window.openBrowserTool(); await tick(); await tick();
{ const btn = $$(".modal .browser-tool .toolcard button").find(b => b.textContent.startsWith("Set up from the kept copy (version 15.0.24, kept "));
  check(!!btn && text(".modal .browser-kept").includes("Tor Browser 15.0.24, kept"), "a kept copy is offered on its card and listed");
  btn.click(); await tick();
  const said = $$(".modal").at(-1).textContent;
  check(said.includes("first asks aus1.torproject.org which version is the latest") && said.includes("the kept copy isn't used")
        && said.includes("signature was made in the last 30 days"), "its dialog names the host it asks, and what it refuses");
  check(said.includes("This goes directly, not through Tor.") && said.includes("this gives it away"),
        "and that the check goes directly, seen by the local network and the provider");
  $$(".modal").at(-1).querySelectorAll(".buttons button")[1].click(); await tick(); await tick();
  check(toolBodies.browser?.kept === "tor", "and sets up from the kept copy: " + JSON.stringify(toolBodies.browser)); }
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
const refusedKept = { state: "failed", browser: "tor", name: "Tor Browser", newer: "15.0.25", stopping: false, source: "kept",
  error: "The kept copy is Tor Browser 15.0.24, and 15.0.25 is out: an old version has security holes the new one fixes, so the kept copy isn't used." };
browserJob = refusedKept;
await window.openBrowserTool(); await tick(); await tick();
{ const btn = $$(".modal .browser-tool button").find(b => b.textContent === "Download Tor Browser 15.0.25…");
  check(!!btn && $$(".modal .browser-tool button").some(b => b.textContent === "Delete the old copy…"),
        "a kept copy older than the latest offers the download of the new one, and to delete the old one beside it");
  btn.click(); await tick();
  const dl = $$(".modal").at(-1);
  check(dl.querySelector(".direct-contact")?.textContent.includes("This goes directly, not through Tor.")
        && dl.textContent.includes("If you use bridges to hide that you use Tor, this gives it away."),
        "the download says it goes directly, and what the local network and the provider see");
  check(dl.querySelector(".keep-download input").checked && dl.textContent.includes("in place of the kept 15.0.24")
        && dl.querySelector(".kept-old")?.textContent.includes("Ticked, since the kept 15.0.24 is out of date: the new download takes its place"),
        "the download that follows has Keep ticked, and says the new one takes the old one's place (else it is offered, and refused, again)");
  [...dl.querySelectorAll(".buttons button")].find(b => b.textContent === "Download").click(); await tick(); await tick();
  check(toolBodies.browser?.browser === "tor" && toolBodies.browser.keep === true, "the tick goes with the download: "
        + JSON.stringify(toolBodies.browser)); }
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
browserJob = refusedKept;
await window.openBrowserTool(); await tick(); await tick();
{ $$(".modal .browser-tool button").find(b => b.textContent === "Download Tor Browser 15.0.25…").click(); await tick();
  const dl = $$(".modal").at(-1), box = dl.querySelector(".keep-download input");
  box.checked = false; box.dispatchEvent(new window.Event("change")); await tick();
  const del = [...dl.querySelectorAll(".kept-old button")].find(b => b.textContent === "Delete the old copy…");
  check(!!del && dl.querySelector(".kept-old").textContent.includes("Unticked, the kept 15.0.24 stays, and every set-up from it is refused"),
        "unticked, it says the old one stays and is refused at every set-up, and offers to delete it right there");
  del.click(); await tick();
  check($$(".modal").at(-1).textContent.includes("Deleting doesn't erase it from the disk"), "which says first that deleting doesn't erase it");
  [...$$(".modal").at(-1).querySelectorAll(".buttons button")].find(b => b.textContent === "Delete").click(); await tick(); await tick(); await tick();
  check(toolBodies.keptDelete?.browser === "tor" && $$(".modal").at(-1) === dl
        && dl.querySelector(".kept-old").textContent.includes("The kept 15.0.24 has been deleted") && !dl.textContent.includes("in place of the kept"),
        "the old copy is deleted, and the download dialog stays, saying so"); }
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
delete toolBodies.keptDelete;
browserKept = [{ browser: "tor", name: "Tor Browser", version: "15.0.24", kept: 1790800000, size: 140e6, file: "tor-browser-linux-x86_64-15.0.24.tar.xz" }];
browserJob = null;
await window.openBrowserTool(); await tick(); await tick();
$$(".modal .browser-kept button").find(b => b.textContent === "Delete…").click(); await tick();
check($$(".modal").at(-1).textContent.includes("Deleting doesn't erase it from the disk"), "deleting a kept copy says it doesn't erase it");
$$(".modal").at(-1).querySelectorAll(".buttons button")[1].click(); await tick(); await tick(); await tick(); await tick();
check(toolBodies.keptDelete?.browser === "tor", "Delete asks the server to delete it: " + JSON.stringify(toolBodies.keptDelete));
check(!$(".modal .browser-kept"), "deleted, it is gone from the list");
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
// the last quit left ~/TempBrowser open (a viewer still had a file in it): the next start's panel says so, and why
browserLeftOpen = { when: 1790800000, why: "Document Viewer (opened by View offline…) was still using it, so its files are still in it" };
await window.openBrowserTool(); await tick(); await tick();
check(text(".modal .browser-tool .left-open").includes("~/TempBrowser was left open when the app last quit")
      && text(".modal .browser-tool .left-open").includes("Document Viewer (opened by View offline…) was still using it, so its files are still in it.")
      && text(".modal .browser-tool .left-open").includes("Close it here when you no longer need what is in it"),
      "a quit that left ~/TempBrowser open says so on the panel at the next start, and why: " + text(".modal .browser-tool .left-open"));
$$(".modal .browser-tool .left-open button").find(b => b.textContent === "OK").click(); await tick(); await tick();
check(toolBodies.dismissed?.left_open === true && !$(".modal .browser-tool .left-open"), "OK puts it away: "
      + JSON.stringify(toolBodies.dismissed));
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
// Mullvad Browser's card offers to set it up for Mullvad VPN, on by default; the choice goes with the download
browserJob = null;
await window.openBrowserTool(); await tick(); await tick();
{ const card = $$(".modal .browser-tool .toolcard").find(c => c.textContent.includes("Mullvad Browser"));
  const box = card.querySelector(".vpnsetup input");
  check(box?.checked && card.textContent.includes("no page loads until you turn the proxy off in the extension"),
        "Mullvad Browser's card offers the Mullvad VPN set-up, ticked, saying what it costs without the VPN");
  check(!$$(".modal .browser-tool .toolcard").find(c => c.textContent.includes("Tor Browser")).querySelector(".vpnsetup"),
        "Tor Browser's card doesn't");
  box.checked = false; box.dispatchEvent(new window.Event("change"));
  [...card.querySelectorAll("button")].find(b => b.textContent === "Download…").click(); await tick();
  check($$(".modal").at(-1).textContent.includes("It isn't set up for Mullvad VPN"), "the download dialog says what was chosen");
  $$(".modal").at(-1).querySelectorAll(".buttons button")[1].click(); await tick(); await tick();
  check(toolBodies.browser?.browser === "mullvad" && toolBodies.browser.vpn === false, "and the choice is sent with it: "
        + JSON.stringify(toolBodies.browser));
  window.eval("browserSetup").vpn = true;
  const note = window.mullvadVpnNote({ set: true, city: "Zurich", server: "ch-zrh-wg-001" }).textContent;
  check(note.includes("needs it connected") && note.includes("Zurich (ch-zrh-wg-001)") && note.includes("turn its proxy off")
        && note.includes("DNS over HTTPS"), "a copy set up for it says so, and how to undo each part");
  check(window.mullvadVpnNote({ set: false, why: "Made for 15." }).textContent.includes("Not set up for Mullvad VPN: Made for 15."),
        "one that couldn't be says why"); }
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
browserJob = { state: "done", name: "Tor Browser", version: "15.0.24", stopping: false,
               verdict: { title: "Verified: made by Tor Browser Developers", signer: "Tor Browser Developers",
                          fingerprint: "EF6E286DDA85EA2A4BA7DE684E2C6E8793298290" } };
await window.openBrowserTool(); await tick(); await tick();
check(text(".modal .browser-tool").includes("EF6E 286D DA85"), "a finished job names the key that signed it");
check(text(".modal .browser-tool").includes("It is for one session, or a few over a day")
      && text(".modal .browser-tool").includes("more than 24 hours after setting it up")
      && text(".modal .browser-tool").includes("It never updates itself"),
      "how it is meant to be used is said up front, the update check after a day included");
check(text(".modal .browser-tool").includes("Version 15.0.24, set up") && text(".modal .browser-tool").includes("starting it first checks for a newer version"),
      "the card says when it was set up, and from when a start checks for a newer version");
check(text(".modal .browser-tool .browser-files").includes("open them in your file manager like any other"),
      "it says the two folders can be used like any other, from the file manager");
check(text(".modal .browser-tool").includes("It runs in a sandbox") && text(".modal .browser-tool").includes("This is an X11 session")
      && $$(".modal .browser-tool button").some(b => b.textContent === "How to use Wayland…"),
      "it says the browser runs in a sandbox, and that X11 doesn't keep programs apart");
check(text(".modal .browser-tool").includes("It starts at the Safest security level, set by the app")
      && text(".modal .browser-tool").includes("It starts at the Standard security level"),
      "each card says the security level it starts at, and that the app set Tor Browser's");
check($$(".modal .browser-tool label").some(l => l.textContent.includes("Give it a display of its own (Xephyr)"))
      && text(".modal .browser-tool").includes("copy and paste between it and your other windows doesn't work")
      && text(".modal .browser-tool").includes("Not the other way round: that window is still a window of this X11 session"),
      "on X11 it offers a display of its own, with what that costs, and what it doesn't protect: the browser from other programs");
check(text(".modal .browser-tool").includes("Tor Browser has no network of its own")
      && text(".modal .browser-tool .notebox.danger").includes("Install passt before you use Mullvad Browser here")
      && text(".modal .browser-tool .notebox.danger").includes("hardware (MAC) addresses")
      && text(".modal .browser-tool .notebox.danger").includes("sudo apt install passt"),
      "it says what each browser's network is, and, prominently, why and how to give Mullvad Browser its own");
check(text(".modal .browser-tool").includes("This kernel doesn't have Landlock's scopes")
      && $$(".modal .browser-tool button").some(b => b.textContent === "How to get a kernel with it…"),
      "without Landlock it says so, with the way to a kernel that has it");
check(text(".modal .browser-tool").includes("a flaw in tor, or in a bridge's program, could still reach the display's hidden socket"),
      "and that tor's sandbox, on the computer's network, keeps the display's cookie from tor but not its hidden socket");
check(text(".modal .browser-tool").includes("Mullvad VPN") && text(".modal .browser-tool").includes("A trustworthy VPN underneath"),
      "it says what a VPN adds to each browser");
const bridgeSelect = $(".modal .browser-tool .toolcard select");
check(bridgeSelect && [...bridgeSelect.options].map(o => o.value).join() === "none,obfs4,snowflake,meek,custom",
      "Tor Browser's bridges are chosen in the panel");
bridgeSelect.value = "custom"; bridgeSelect.dispatchEvent(new window.Event("change"));
{ const area = $(".modal .browser-tool .toolcard textarea");            // typed: its input events keep it in the panel's state
  area.value = "obfs4 192.0.2.1:443 AB cert=x iat-mode=0"; area.dispatchEvent(new window.Event("input")); }
$$(".modal .browser-tool .toolcard button").find(b => b.textContent === "Save").click(); await tick(); await tick();
check(toolBodies.bridges?.mode === "custom" && toolBodies.bridges.lines.startsWith("obfs4 192.0.2.1"),
      "bridges pasted are sent: " + JSON.stringify(toolBodies.bridges));
check(text(".modal .browser-tool .browser-files").includes("Its name goes with it"), "it says a file's name is uploaded too");
check(text(".modal .browser-tool .browser-files").includes("Choosing a file with zenity")
      && text(".modal .browser-tool .browser-files").includes("adds it to your desktop's recent files list")
      && $$(".modal .browser-tool button").some(b => b.textContent === "Stop keeping recent files…"),
      "the file chooser outside the window says it records the file in the recent files list (tested)");
check(text(".modal .browser-tool").includes("Before you start: swap reaches the disk here")
      && text(".modal .browser-tool").includes("sudo swapoff /dev/sda3") && text(".modal .browser-tool").includes("sudo swapon /dev/sda3")
      && $$(".modal .browser-tool button").some(b => b.textContent === "Make swap safe for good…"),
      "swap on the disk is named first, with the commands its buttons run and the lasting fix");
check(text(".modal .browser-tool").includes("Without swap, when memory runs out the system ends a program")
      && $$(".modal .browser-tool .warnbox").some(w => w.textContent.includes("That is more than is free now")),
      "turning swap off says what it costs, and warns when the browser and its RAM disk won't fit in what is free");
{ const mem = { total_mb: 8000, available_mb: 2500, browser_mb: 2048 };
  const rd = { open: true, total: 1024 * 1048576, used: 1000 * 1048576 };     // nearly full: what is in it is out of "free"
  check(window.memoryNote(mem, rd, false).className === "muted" && window.memoryNote(mem, { ...rd, used: 0 }, false).className.includes("warnbox")
        && window.memoryNote(mem, { ...rd, used: 0 }, true).className === "muted",
        "the warning counts what may still be taken (the RAM disk's room left, a browser not running yet), not what is already out of free memory"); }
check(text(".modal .browser-tool").includes("Unless you allow it below, it has no graphics card: pages draw with the processor"),
      "the sandbox says what it doesn't hide, and that pages draw without the graphics card");
check(text(".modal .browser-tool").includes("when the computer was started")
      && text(".modal .browser-tool").includes("Restart between sessions you want kept apart")
      && text(".modal .browser-tool").includes("the names this computer gives the disks its programs come from"),
      "it says the boot time, the login session's number and the disks' names stay readable (no time namespace in bubblewrap)");
check(text(".modal .browser-tool").includes("this computer can hibernate")
      && text(".modal .browser-tool").includes("though it is kept out of swap")
      && $$(".modal .browser-tool button").some(b => b.textContent === "Hibernation…"),
      "the panel says hibernation writes the browser's memory and ~/TempBrowser to the disk, with its guide");
check(text(".modal .browser-tool").includes("OpenSnitch keeps a record on the disk")
      && text(".modal .browser-tool").includes("at log level 2") && text(".modal .browser-tool").includes("/home/a/opensnitch.sqlite"),
      "and that OpenSnitch's log and connection list record the browser's sites");
check(text(".modal .browser-tool .browser-files").includes("use View offline… for that"),
      "and that opening a download from the file manager keeps it in recent files: View offline… instead");
check(text(".modal .browser-tool").includes("this computer keeps crash dumps on the disk")
      && text(".modal .browser-tool").includes("echo 0 > /proc/self/coredump_filter")
      && $$(".modal .browser-tool button").some(b => b.textContent === "Stop keeping crash dumps…"),
      "crash dumps kept on the disk are named, with what the start does and the way to stop them");
check(text(".modal .browser-tool").includes("clipboard history is saved to the disk")
      && text(".modal .browser-tool").includes("saved to disk by Klipper"),
      "a clipboard history kept on the disk (as of the last scan) is named, with its fix");
window.eval("S").report.results["desk.clipboard_history"] = clipSaved;
check(text(".modal .browser-tool").includes("Before you start: file search is on here (KDE's file search (Baloo))")
      && text(".modal .browser-tool").includes("Baloo indexes ~/TempBrowser too")
      && text(".modal .browser-tool").includes("Baloo can't be trusted to forget")
      && $$(".modal .browser-tool button").some(b => b.textContent === "File search…"),
      "file search is named, with what it would keep of the browser's files, and that Baloo isn't trusted to forget");
// the index there (as whenever Baloo has run): its deletion is in the plan, and the server refuses one not confirmed. The
// dialog had no tick and always sent "not confirmed", so neither of the panel's buttons could delete an index
const balooPlan = (index) => () => ({ guide: { check_id: "desk.indexers", title: "File search", intro: "", steps: [
  { title: "Baloo", text: "", commands: [], side_effects: [], done: false, inputs: [], options: [
    { label: "Turn indexing off and delete the index", detail: "", recommended: true, key: "baloo_off", dry_run: "",
      plan: { id: "off", check_id: "desk.indexers", title: "off", blockers: [], side_effects: [], needs_root: false, irreversible_files: index ? 1 : 0,
              steps: [{ kind: "kconfig", text: "kwriteconfig6 --file baloofilerc --group Basic Settings --key Indexing-Enabled --notify false",
                        reversible: true, irreversible: false, needs_root: false },
                      ...(index ? [{ kind: "delete", text: "Delete Baloo's index in ~/.local/share/baloo (1 file)", reversible: false,
                                     irreversible: true, needs_root: false }] : [])] } }] }] }, dry_run: "" });
routes["POST /api/fix/desk.indexers/plan"] = balooPlan(true);
routes["POST /api/fix/apply"] = (body) => { toolBodies.applied = body;
  if (!body.confirm_irreversible) return { __status: 400, data: { error: "This fix deletes files permanently; confirm that first." } };
  toolBodies.baloo_off = true; return { ok: true, entry_id: "u9",
  entry: { id: "u9", check_id: "desk.indexers", title: "Turn indexing off and delete the index", applied: 1790000000, state: "applied",
    can_revert: true, needs_root: false, via_text: "From the guide “File search”, step 1 (Baloo)", steps: [
      { text: "baloofilerc [Basic Settings] Indexing-Enabled: (default) → false", reversible: true, reverted: false, as_root: false,
        commands: ["kwriteconfig6 --file baloofilerc --group 'Basic Settings' --key Indexing-Enabled --notify false"],
        files: [], lines: [], undo: "kwriteconfig6 --file baloofilerc --group 'Basic Settings' --key Indexing-Enabled --notify --delete",
        revert_ran: [] }] } }; };
$$(".modal .browser-tool button").find(b => b.textContent === "Turn Baloo off and delete its index…").click(); await tick(); await tick();
check($$(".modal").at(-1).textContent.includes("Indexing-Enabled --notify false"), "turning Baloo off shows its dry run first");
{ const real = routes["POST /api/fix/apply"], btn = $$(".modal").at(-1).querySelectorAll(".buttons button")[1];
  const tickBox = $$(".modal").at(-1).querySelector("label.confirm input");
  check(tickBox && !tickBox.checked && btn.textContent === "Apply and delete" && btn.disabled,
        "deleting the index is confirmed with a tick first: " + btn.textContent);
  tickBox?.click(); await tick();
  check(!btn.disabled, "ticked, it can be applied");
  tickBox?.click(); await tick();
  check(btn.disabled, "and not once the tick is taken away");
  tickBox?.click(); await tick();
  routes["POST /api/fix/apply"] = () => ({ __status: 409, data: { error: "A scan or fix is already running." } });
  btn.click(); await tick(); await tick();
  check(btn.isConnected && btn.textContent === "Apply and delete" && !btn.disabled
        && $$("#toasts .toast").at(-1)?.textContent === "Nothing was changed: A scan or fix is already running.",
        "refused while a scan or fix runs, the option can be applied again: " + btn.textContent);
  routes["POST /api/fix/apply"] = real; }
$$(".modal").at(-1).querySelectorAll(".buttons button")[1].click(); await tick(); await tick(); await tick();
check(toolBodies.applied?.plan_id === "off" && toolBodies.applied.confirm_irreversible === true
      && !text(".modal .browser-tool").includes("file search is on here"),
      "then applies just that option, its deletion confirmed, and the panel's box goes: " + JSON.stringify(toolBodies.applied));
{ const done = $$(".modal").at(-1);
  check(done.querySelector("h2")?.textContent === "Done: Turn indexing off and delete the index"
        && done.textContent.includes("From the guide “File search”, step 1 (Baloo)")
        && done.querySelector("details.stepdetail")?.open
        && done.textContent.includes("kwriteconfig6 --file baloofilerc --group 'Basic Settings' --key Indexing-Enabled --notify false")
        && done.textContent.includes("To undo it by hand:")
        && [...done.querySelectorAll(".buttons button")].some(b => b.textContent === "Open History"),
        "then says exactly what it did, the commands open, with the way to History: " + done.textContent.slice(0, 120));
  [...done.querySelectorAll(".buttons button")].at(-1).click(); await tick(); }
{ const real = routes["POST /api/fix/apply"];             // already so: nothing in History to revert
  let sent;
  routes["POST /api/fix/apply"] = (body) => { sent = body; return { ok: true, entry_id: null, applied: [], entry: null, undone: [] }; };
  routes["POST /api/fix/desk.indexers/plan"] = balooPlan(false);
  await window.openGuideOption("desk.indexers", "baloo_off", null); await tick();
  const btn = $$(".modal").at(-1).querySelectorAll(".buttons button")[1];
  check(!$$(".modal").at(-1).querySelector("label.confirm") && btn.textContent === "Apply" && !btn.disabled,
        "with no index there is nothing to confirm: " + btn.textContent);
  btn.click(); await tick(); await tick();
  check(sent?.confirm_irreversible === false, "and nothing is said to be confirmed: " + JSON.stringify(sent));
  routes["POST /api/fix/desk.indexers/plan"] = balooPlan(true);
  check($$("#toasts .toast").at(-1)?.textContent
        === "Turn indexing off and delete the index: nothing needed changing, it was already so. Nothing was added to History.",
        "the option, already so, says nothing needed changing: " + $$("#toasts .toast").at(-1)?.textContent);
  // some of the index is still there: it said "Done" all the same
  const step = { text: "Deleted 0 files of Baloo's index. 1 file couldn't be deleted", reversible: false, left: 1 };
  routes["POST /api/fix/apply"] = () => ({ ok: true, entry_id: "u10", applied: [step.text], left: [step.text], undone: [],
    entry: { id: "u10", check_id: "desk.indexers", title: "Delete the index", applied: 1, state: "applied", steps: [step] } });
  await window.openGuideOption("desk.indexers", "baloo_off", null); await tick();
  $$(".modal").at(-1).querySelector("label.confirm input").click(); await tick();
  $$(".modal").at(-1).querySelectorAll(".buttons button")[1].click(); await tick(); await tick();
  check($$("#toasts .toast").at(-1)?.textContent
        === "Turn indexing off and delete the index: not everything could be deleted. What is left is said in what it did."
        && $$("#toasts .toast").at(-1).classList.contains("error"),
        "an option that left some of what it was to delete isn't said to be done: " + $$("#toasts .toast").at(-1)?.textContent);
  [...$$(".modal").at(-1).querySelectorAll(".buttons button")].at(-1).click(); await tick();
  routes["POST /api/fix/apply"] = real; }
{
  const soundBox = $$(".modal .browser-tool label").find(l => l.textContent.includes("Allow sound"))?.querySelector("input");
  const note = () => $(".modal .browser-tool .sound-risks");
  check(soundBox && note()?.hidden, "the sound risks are shown once sound is ticked");
  soundBox.checked = true; soundBox.dispatchEvent(new window.Event("change"));
  check(!note().hidden && note().textContent.includes("reveals your real address")
        && note().textContent.includes("your user name and this computer's name"), "ticking sound shows what it gives away");
  soundBox.checked = false; soundBox.dispatchEvent(new window.Event("change"));
  const gpuBox = $$(".modal .browser-tool label").find(l => l.textContent.includes("Allow the graphics card"))?.querySelector("input");
  const gpuNote = () => $(".modal .browser-tool .gpu-risks");
  check(gpuBox && !gpuBox.checked && !gpuBox.disabled && gpuNote()?.hidden, "the graphics card is off until ticked");
  gpuBox.checked = true; gpuBox.dispatchEvent(new window.Event("change"));
  check(!gpuNote().hidden && gpuNote().textContent.includes("get out of the sandbox"), "ticking it says what it costs");
  check(!/[a-z]\.[A-Z]/.test(gpuNote().textContent), "its sentences don't run together (\"computer.It\", seen in the window): "
        + gpuNote().textContent.match(/.{0,20}[a-z]\.[A-Z].{0,20}/)?.[0]);
  gpuBox.checked = false; gpuBox.dispatchEvent(new window.Event("change"));
  // and hidden is hidden in the window too: the user agent's [hidden] rule loses to any display of the page's own
  // (.notebox's flex), so the stylesheet says it again. jsdom lets its own [hidden] beat a stylesheet's rule, which a
  // browser doesn't: an inline display stands for one here.
  const css = window.document.createElement("style");
  css.textContent = readFileSync(join(web, "style.css"), "utf8");
  window.document.head.append(css);
  const shown = (el) => { el.style.display = "flex"; const d = window.getComputedStyle(el).display; el.style.display = ""; return d; };
  check(shown(note()) === "none" && shown(gpuNote()) === "none", "the boxes the page hides stay hidden, whatever display their class gives");
  css.remove();
}
check(text(".modal .browser-tool").includes("thumbnails are kept on the disk (~/.cache/thumbnails)")
      && $$(".modal .browser-tool button").some(b => b.textContent === "Keep thumbnails in memory…"),
      "thumbnails on the disk are named, with the way to keep them in memory");
$$(".modal .browser-tool button").find(b => b.textContent === "Turn swap off for this session").click(); await tick(); await tick(); await tick();
check(toolBodies.swap?.off === true && text(".modal .browser-tool").includes("Swap is off for this session")
      && $$(".modal .browser-tool button").some(b => b.textContent === "Turn swap back on"),
      "Turn swap off… turns it off, then offers to turn it back on: " + JSON.stringify(toolBodies.swap));
delete toolBodies.swap;
check(text(".modal .browser-tool").includes("Outbox: ~/TempBrowser/Outbox for Tor Browser")
      && text(".modal .browser-tool").includes("IMG_1.jpg → To upload") && text(".modal .browser-tool").includes("In Not cleaned: notes.xyz")
      && text(".modal .browser-tool").includes("1 file waiting"), "the TempOutbox shows what it did and what waits");
check(text(".modal .browser-tool").includes("Closing ~/TempBrowser, or quitting the app, deletes all of it, Originals and Not "
        + "cleaned included: copy out what you need first")
      && text(".modal .browser-tool").includes("1 file in Originals and 1 file in Not cleaned: closing ~/TempBrowser, or quitting "
        + "the app, deletes them."), "the Outbox says plainly that closing or quitting deletes Originals and Not cleaned");
$$(".modal .browser-tool button").find(b => b.textContent === "Close and overwrite…").click(); await tick();
{ const m = $$(".modal").at(-1);
  const listed = [...m.querySelectorAll(".outbox-files li")].map(li => li.textContent);
  check(m.textContent.includes("The Outbox may hold your only copy of a file") && JSON.stringify(listed) === JSON.stringify([
          "Outbox for Tor Browser/Originals: 3 files", "Outbox for Tor Browser/Not cleaned: 1 file",
          "Outbox for Tor Browser: 1 file waiting to be cleaned"]),
        "closing ~/TempBrowser lists, as a warning, the Outbox's files that may be the only copy: " + JSON.stringify(listed));
  [...m.querySelectorAll(".buttons button")].find(b => b.textContent === "Keep it open").click(); await tick(); }
$$(".modal .browser-tool button").find(b => b.textContent === "Turn it off").click(); await tick(); await tick();
check(toolBodies.outbox?.on === false && $$(".modal .browser-tool button").some(b => b.textContent === "Turn on the Outbox for Tor Browser"),
      "it can be turned off, and on again");
$$(".modal .browser-tool button").find(b => b.textContent === "Turn on the Outbox for Tor Browser").click(); await tick(); await tick();
check(toolBodies.outbox?.on === true, "turned on again");
outboxOn = false; outboxPermanent = "on";
$$(".modal .browser-tool button").find(b => b.textContent === "Refresh").click(); await tick(); await tick();
check(text(".modal .browser-tool").includes("You have the Outbox set up (~/Outbox)")
      && $$(".modal .browser-tool button").some(b => b.textContent === "Open ~/Outbox/Cleaned"),
      "with the permanent Outbox set up, the panel says to use that one");
outboxPermanent = "stopped";                                // set up, and its unit failed: nothing is cleaned there
$$(".modal .browser-tool button").find(b => b.textContent === "Refresh").click(); await tick(); await tick();
check(text(".modal .browser-tool").includes("is set up, but it doesn't clean what you put in it now") && !text(".modal .browser-tool").includes("You have the Outbox set up")
      && $$(".modal .browser-tool button").some(b => b.textContent === "Turn on the Outbox for Tor Browser"),
      "one that is set up and doesn't watch isn't offered as the one to use");
outboxOn = true; outboxPermanent = "";
$$(".modal .browser-tool button").find(b => b.textContent === "Add a file to upload…").click(); await tick(); await tick(); await tick();
check(toolBodies.upload?.browser === "tor" && toolBodies.upload.clean === true && toolBodies.upload.paths[0] === "/home/a/Downloads/photo.jpg",
      "a file to upload is copied in, its metadata removed: " + JSON.stringify(toolBodies.upload));
check(text(".modal .browser-tool .browser-files").includes("a Linux program")
      && $$(".modal .browser-tool .browser-files button").filter(b => b.textContent === "View offline…").length === 1,
      "a program named like a picture is named for what it is, and only the document can be viewed offline");
$$(".modal .browser-tool .browser-files button").find(b => b.textContent === "View offline…").click(); await tick(); await tick(); await tick();
check($$(".modal").at(-1).textContent.includes("Document Viewer") && $$(".modal").at(-1).textContent.includes("/usr/bin/xreader /home/user/report.pdf")
      && $$(".modal").at(-1).textContent.includes("with no network"),
      "View offline… names the viewer and the command before opening");
$$(".modal").at(-1).querySelectorAll(".buttons button")[1].click(); await tick(); await tick(); await tick();
check(toolBodies.view?.length === 2 && toolBodies.view[1].open === true && toolBodies.view[1].name === "report.pdf",
      "then it opens it: " + JSON.stringify(toolBodies.view));
$$(".modal .browser-tool .browser-files button").find(b => b.textContent === "Save…").click(); await tick();
check($$(".modal").at(-1).textContent.includes("can fetch things from the internet"), "a risky download is named before it is saved");
$$(".modal").at(-1).querySelectorAll(".buttons button")[1].click(); await tick(); await tick(); await tick();
check(toolBodies.save?.name === "report.pdf" && toolBodies.save.folder === "/home/a/Documents", "then it is saved where the user chose: " + JSON.stringify(toolBodies.save));
$$(".modal .browser-tool button").find(b => b.textContent === "Start Tor Browser").click(); await tick(); await tick(); await tick();
check(browserStarted === "tor" && $$(".modal .browser-tool .badge").some(b => b.textContent === "running"), "Start runs it, then it shows as running");
// on X11, a display of its own wherever Xephyr is installed (the owner's decision of 2026-11-12), this display never
// unless the user unticks it
check(toolBodies.start?.sandbox === true && toolBodies.start.sound === false && toolBodies.start.nested === true
      && toolBodies.start.real_display === false && toolBodies.start.gpu === false,
      "in the sandbox and in a display of its own, without sound or the graphics card unless asked: " + JSON.stringify(toolBodies.start));
check(text(".modal .browser-tool").includes("Tor connecting 45%"), "while it runs, the panel shows how far Tor has got");
torProgress = 100; await new Promise(r => setTimeout(r, 2300));
check(text(".modal .browser-tool").includes("Tor connected"), "and follows it: Tor connected, without reopening the panel");
browserStarted = null; await new Promise(r => setTimeout(r, 2300));
check($$(".modal .browser-tool button").some(b => b.textContent === "Start Tor Browser") && !text(".modal .browser-tool").includes("Tor connected"),
      "once the browser has ended, it can be started again");
torProgress = 45; browserStarted = "tor";
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
browserDue = true; browserStarted = null; delete toolBodies.start;
await window.openBrowserTool(); await tick(); await tick();
check(text(".modal .browser-tool").includes("Set up more than a day ago: starting it first asks aus1.torproject.org"),
      "a copy set up more than a day ago says its next start checks for a newer version");
check(!text(".modal .browser-tool").includes("couldn't be checked"), "a copy checked against the index says nothing of it");
{ $$(".modal .browser-tool button").find(b => b.textContent === "Start Tor Browser").click(); await tick();
  const ask = $$(".modal").at(-1), said = ask.textContent;
  check(said.includes("Check for a newer Tor Browser first?") && said.includes("directly (not through Tor)")
        && ask.querySelector(".direct-contact")?.textContent.includes("This goes directly, not through Tor. Your local network "
          + "and your internet provider can see this computer contacting the Tor Project (the name it looks up, and the "
          + "server's name in the connection)")
        && said.includes("If you use bridges to hide that you use Tor, this gives it away."),
        "the start's version check says it goes directly, that the local network and the provider see the Tor Project "
        + "contacted, and that with bridges this reveals Tor use");
  [...ask.querySelectorAll(".buttons button")].find(b => b.textContent === "Cancel").click(); await tick();
  check(!toolBodies.start, "Cancel starts nothing"); }
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
browserUnchecked = true;
await window.openBrowserTool(); await tick(); await tick();
check(text(".modal .browser-tool").includes("Whether this is the latest version couldn't be checked: aus1.torproject.org couldn't be reached")
      && text(".modal .browser-tool").includes("its signature was 26 days old then (it accepts one made in the last 30 days)"),
      "one accepted where the index was blocked says so, and how old its signature was when that decided (not at the set-up)");
browserUnchecked = false;
check(window.browserRemove({ id: "mullvad", name: "Mullvad Browser", folder: "~/TempBrowser/mullvad-browser" }, () => {})
        .textContent.includes("isn't recorded (its set-up was probably interrupted), so it doesn't start. Remove it"),
      "a copy whose set-up was interrupted can be removed on its own, without closing ~/TempBrowser");
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
sandboxDown = true;
await window.openBrowserTool(); await tick(); await tick();
check(text(".modal .browser-tool").includes("Keeping it sandboxed on Ubuntu")
      && text(".modal .browser-tool").includes("profile bwrap /usr/bin/bwrap flags=(unconfined)")
      && text(".modal .browser-tool").includes("sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0")
      && !text(".modal .browser-tool").includes("Installing bubblewrap"),
      "where AppArmor stops the sandbox, the ways round it are given, each with its cost, before unticking it");
sandboxDown = false;
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
kdeWayland = true;
await window.openBrowserTool(); await tick(); await tick();
check(text(".modal .browser-tool").includes("This desktop still offers the sandboxed browser more than its own windows")
      && text(".modal .browser-tool").includes("read and change the clipboard in the background")
      && text(".modal .browser-tool").includes("Don't copy passwords"),
      "where the desktop still offers a marked connection the clipboard (KDE), the panel says so, from the desktop's answer");
kdeWayland = false;
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
kdeWayland = true; waylandUnasked = true;
await window.openBrowserTool(); await tick(); await tick();
check(text(".modal .browser-tool").includes("couldn't be asked") && text(".modal .browser-tool").includes("isn't known")
      && !text(".modal .browser-tool").includes("marks the browser's connection as a sandbox's: it gets only its own windows"),
      "a compositor that couldn't be asked is said to be unknown, never taken for one that keeps the browser to its windows");
kdeWayland = false; waylandUnasked = false;
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
pastaFenced = true;
await window.openBrowserTool(); await tick(); await tick();
check(text(".modal .browser-tool").includes("this computer's or the router's hardware address")
      && text(".modal .browser-tool").includes("Your router's public address can't be refused")
      && !text(".modal .browser-tool").includes("Install passt before you use Mullvad Browser here"),
      "with pasta's fence, the page says what it keeps away, and its one gap: the router's public address");
pastaFenced = false;
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
await window.openBrowserTool(); await tick(); await tick();
$$(".modal .browser-tool button").find(b => b.textContent === "Start Tor Browser").click(); await tick();
check($$(".modal").at(-1).textContent.includes("asks aus1.torproject.org which version is the latest") && !toolBodies.start,
      "starting it names the host before anything is asked");
$$(".modal").at(-1).querySelectorAll(".buttons button")[1].click(); await tick(); await tick(); await tick();
check(toolBodies.start?.browser === "tor", "then it starts (the check is the server's)");
check(toolBodies.start?.expect?.network === "tor" && toolBodies.start.expect.lan_blocked === true
      && toolBodies.start.expect.wayland_context === false,
      "the start carries what the panel showed of the sandbox, for the server to hold it to");
browserDue = false;
browserStartError = "Tor Browser stopped with an error: tor didn't start: [err] no route";
browserStarted = null;
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
await window.openBrowserTool(); await tick(); await tick();
check(text(".modal").includes("tor didn't start: [err] no route"), "a start that failed later says why");
$$(".modal .warnbox button").find(b => b.textContent === "OK").click(); await tick(); await tick();
check(toolBodies.dismissed?.browser === "tor" && !text(".modal").includes("no route"),
      "it stays until it is dismissed (OK), which tells the server to forget it");
browserStartError = null;
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
ramOpen = false; browserJob = null; browserStarted = null; delete toolBodies.open;

// the TRIM test: what it does and costs before it starts, then its progress, then the result to copy
await window.openTrim(); await tick(); await tick();
check(text(".modal .trim").includes("What a pass means") && text(".modal .trim").includes("roughly 10–35 minutes per pass"),
      "before starting, it says what a pass means and how long it takes");
check($$(".modal .trim-target input")[1].disabled && text(".modal .trim").includes("/home is xfs"),
      "a filesystem it can't test is shown, and why");
$$(".modal .trim button").find(b => b.textContent === "Start the test").click(); await tick(); await tick(); await tick();
check(toolBodies.trim?.mount === "/" && text(".modal .trim-step.running").includes("25% of 1.0 TB"), "starting shows its progress");
check(text(".modal .trim-step.running").includes("about 3 min left"), "with the time left in the pass, from its own pace");
check($$(".modal .trim-step").length === 8 && $$(".modal .trim-step.done").length === 2 && text(".modal .trim-step.done").includes("took 5 s"),
      "every step is listed: the ones done with how long they took");
const pending = $$(".modal .trim-step.pending").map(e => e.textContent).join(" | ");
check(pending.includes("about 20 min") && pending.includes("about 3 min, if needed"),
      "the ones to come with estimates, the optional ones marked");
check(text(".modal .trim-progress").includes("about 23 min left") && text(".modal .trim-progress").includes("plus about 23 min if the last pass is needed"),
      "and the time left in all");
$$(".modal .trim-progress button").find(b => b.textContent === "Stop").click(); await tick();
check(trimJob.stopping, "Stop asks the server to stop it");
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
trimJob = { state: "done", mount: "/", stopping: false, now: 1, result: { verdict: "pass",
  headline: "TRIM works on this drive: none of the deleted test data could be read back.",
  lines: [{ label: "Test data read back after deleting", value: "0 of 524288 blocks" }],
  explanation: ["Once deleted data has been trimmed, nobody can read it back by plugging this drive in, even with your encryption key."],
  environment: [{ label: "Filesystem", value: "/ (ext4)" }], offsets: [], text: "TRIM test: TRIM works",
  commands: ["sudo fstrim -av"], names_mount: "/" } };
await window.openTrim(); await tick(); await tick();
check(text(".modal .verdict.ok .vtitle").startsWith("TRIM works on this drive"), "the result is shown, marked as a pass");
check($$(".modal .verdict button").some(b => b.textContent === "Copy as text"), "and can be copied");
check(text(".modal .verdict .cmds").includes("sudo fstrim -av"), "it gives the command to trim by hand");
$$(".modal .verdict button").find(b => b.textContent === "Look at your deleted file names…").click(); await tick(); await tick();
const namesModal = () => $$(".modal").at(-1);
check(namesModal().textContent.includes("it isn't saved") && namesModal().textContent.includes("Who could read them"),
  "the names tool says first that nothing is kept, and who could read the names");
check(namesModal().querySelectorAll(".trim-target input")[1].disabled && namesModal().textContent.includes("/mnt/old is xfs"),
  "a filesystem it can't read is shown, and can't be chosen");
check(namesModal().textContent.includes("The TRIM test passed on this drive"), "it knows the TRIM test's result from this session");
[...namesModal().querySelectorAll("button")].find(b => b.textContent === "Find them").click(); await tick(); await tick(); await tick();
check(namesCalls[0] === "start:/" && text(".names-list").includes("secret-plan.odt"), "then lists the names, by folder");
check(!text(".names-list").includes("tmp-1234") && !text(".names-list").includes("cache2"), "hidden folders are left out at first");
check($(".names-list").innerHTML.includes("&lt;b&gt;tax"), "names are shown as text, never as markup");
check(text(".names-list").includes("delete them permanently there") && !$$(".names-folder").find(f => f.textContent.includes("Dropbox"))
  .querySelector("input"), "a synced folder says where to delete them, and can't be ticked");
namesModal().querySelector(".names > .trim > label.check input").click(); await tick();
check(text(".names-list").includes("tmp-1234"), "and shown when asked");
const cacheFolder = $$(".names-folder").find(f => f.textContent.includes("cache2"));
check(cacheFolder.querySelector("details.hashes summary").textContent === "5 names made from a hash"
  && cacheFolder.textContent.includes("hash it the same way") && cacheFolder.textContent.includes("Keep the cache in memory"),
  "hash names are grouped, with what a browser cache's names give away and the remedy");
check(text(".names").includes("sudo e2fsck -fD /dev/nvme0n1p2"), "every folder at once: the live-USB command");
// ext4's journal: where the names are on a current kernel
const inList = (label) => [...namesModal().querySelectorAll("button")].find(b => b.textContent === label);
check(text(".names .notebox").includes("3 names of these are in the journal only")
  && text(".names .notebox").includes("139 records of folders that are gone or aren't yours"),
  "the list says how many names only the journal holds, and counts what isn't the user's without naming it");
const notes = $$(".names-folder").find(f => f.textContent.includes("~/Notes") && !f.textContent.includes("Project X"));
check(!notes.querySelector("input") && notes.textContent.includes("in the journal"),
  "a folder whose names are in the journal only can't be ticked: there is nothing in it to clean");
check($$(".names-folder").find(f => f.textContent.includes("Project X")).textContent.includes("deleted folder"),
  "a folder that is gone is listed where it was, marked as deleted");
check($$(".names-folder").find(f => f.textContent.includes("~/Documents")).textContent.includes("2 names, 1 in the journal only"),
  "a folder with both says how many are in the journal only");
inList("Show those names…").click(); await tick();
check($$(".modal").at(-1).textContent.includes("other people's file names") && !namesCalls.includes("journal-others"),
  "the names that aren't tied to the user's folders are asked for after saying whose they can be");
[...$$(".modal").at(-1).querySelectorAll(".buttons button")].find(b => b.textContent === "Show them").click(); await tick(); await tick();
check(namesCalls.at(-1) === "journal-others" && $$(".modal").at(-1).textContent.includes("someone-elses.txt")
  && $$(".modal").at(-1).innerHTML.includes("&lt;i&gt;x"), "then they are shown, as text");
$$(".modal").at(-1).querySelector(".buttons button").click(); await tick();
inList("Clear the journal…").click(); await tick();
const clearModal = $$(".modal").at(-1);
check(clearModal.textContent.includes("every folder's names in it and every account's") && clearModal.textContent.includes("Nothing is lost")
  && clearModal.textContent.includes("0x4004662B") && clearModal.textContent.includes("this disk is encrypted")
  && !namesCalls.includes("journal-clear"),
  "clearing the journal says first what it does, whose names it covers, what it doesn't reach, and the same from a terminal");
{ const starts = namesCalls.filter(c => c === "start:/").length;
  [...clearModal.querySelectorAll(".buttons button")].find(b => b.textContent === "Clear the journal").click();
  await tick(); await tick(); await tick(); await tick();
  check(namesCalls.includes("journal-clear") && namesCalls.filter(c => c === "start:/").length === starts + 1,
    "then the kernel clears it, and the names are listed again"); }
{ const res = window.cleanResult({ mount: "/", folders: [{ path: "~/Music", rel: "Music", method: "fillers", state: "partly", journal: 2,
    left: ["a.mp3"], text: "2 of its 2 deleted names can still be read: in the journal." }], explanation: [] },
    ["Music"], "/", () => {}, () => {}, (after) => { namesCalls.push("clear-offered"); after(); });
  window.document.body.append(res);
  [...res.querySelectorAll("button")].find(b => b.textContent === "Clear the journal…").click(); await tick(); await tick();
  check(namesCalls.at(-1) === "check:Music" && namesCalls.at(-2) === "clear-offered",
    "after a clean-up, names left in the journal offer the clear, and the check runs again after it");
  res.remove(); }
const cleanBtn = () => [...namesModal().querySelectorAll("button")].find(b => b.textContent.startsWith("Clean"));
check(cleanBtn().disabled, "nothing to clean until a folder is ticked");
$$(".names-folder").find(f => f.textContent.includes("~/Documents")).querySelector("input").click(); await tick();
check(cleanBtn().textContent === "Clean 1 folder…", "ticking a folder offers to clean it");
cleanBtn().click(); await tick(); await tick();
const planModal = $$(".modal").at(-1);
check(namesCalls.at(-1) === "plan:Documents" && planModal.textContent.includes("Rebuild ~/Documents")
  && planModal.textContent.includes("A rebuilt folder is a new folder"), "the plan says what it does and what is worth knowing");
const goBtn = [...planModal.querySelectorAll(".buttons button")].at(-1);
check(goBtn.disabled, "it can't start until the user says none of the folders is synced");
planModal.querySelector("label.confirm input").click(); await tick();
goBtn.click(); await tick(); await tick(); await tick();
check(namesCalls.includes("clean:Documents:true") && text(".modal .clean-result").includes("1 of its 2 deleted names"),
  "cleaning reports what is left, and where");
[...$$(".modal").at(-1).querySelectorAll("button")].find(b => b.textContent === "Check again").click(); await tick(); await tick();
check(namesCalls.at(-1) === "check:Documents" && text(".modal .clean-result").includes("None of its deleted names"),
  "and can check again later");
{ const res = window.cleanResult({ mount: "/", folders: [{ path: "~/Music", rel: "Music", method: "fillers", state: "partly",
    rebuild_offer: true, left: ["a.mp3"], text: "Fillers couldn't reach every place in this folder." }], explanation: [] },
    ["Music"], "/", () => {}, () => {});
  window.document.body.append(res);
  const offer = [...res.querySelectorAll("button")].find(b => b.textContent === "Rebuild instead…");
  check(!!offer, "fillers that left names offer a rebuild");
  offer.click(); await tick(); await tick();
  check(namesCalls.at(-1) === "plan:Music:rebuild=Music", "which plans that folder as a rebuild: " + namesCalls.at(-1));
  $$(".modal").at(-1).querySelector(".buttons button").click(); await tick();
  res.remove(); }
$$(".modal").at(-1).querySelector(".buttons button").click(); await tick();
// a click beside it that began inside it (a text selection dragged out) doesn't close it; a press and release beside it
// asks first, as Close and Escape do: the list is shown once and kept nowhere
{ const overlay = namesModal().parentElement, open = $$(".modal").length;
  namesModal().querySelector(".names-list").dispatchEvent(new window.MouseEvent("mousedown", { bubbles: true }));
  overlay.dispatchEvent(new window.MouseEvent("click", { bubbles: true })); await tick();
  check($$(".modal").length === open && overlay.isConnected, "a drag from inside the list that ends beside it doesn't close it");
  overlay.dispatchEvent(new window.MouseEvent("mousedown", { bubbles: true }));
  overlay.dispatchEvent(new window.MouseEvent("click", { bubbles: true })); await tick();
  const q = $$(".modal").at(-1);
  check($$(".modal").length === open + 1 && q.textContent.includes("Close and forget the list?") && namesCalls.at(-1) !== "forget",
        "a click beside it asks before the list is forgotten");
  [...q.querySelectorAll(".buttons button")].find(b => b.textContent === "Keep it open").click(); await tick();
  check($$(".modal").length === open && overlay.isConnected && !!$(".names-list"), "Keep it open keeps the list"); }
namesModal().querySelector(".buttons button").click(); await tick();
[...$$(".modal").at(-1).querySelectorAll(".buttons button")].find(b => b.textContent === "Close and forget it").click(); await tick();
check(namesCalls.at(-1) === "forget" && !$(".names-list"), "closing it, once confirmed, forgets them");
$$(".modal .verdict button").find(b => b.textContent === "Test again…").click(); await tick(); await tick();
check(trimJob === null && $$(".modal .trim button").some(b => b.textContent === "Start the test"), "Test again forgets it and starts over");
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }

// Before you hand over a drive: removable drives only, every file listed, deleting confirmed, never called erasing
await window.openHandover(); await tick(); await tick();
check(text(".modal .handover").includes("Deleting doesn't erase") && $$(".modal .handover .trim-target input")[1].disabled,
      "it says first that deleting doesn't erase, and a read-only drive can't be chosen");
$$(".modal .handover button").find(b => b.textContent === "Look at the drive").click(); await tick(); await tick();
check(handoverCalls[0] === "plan:/media/a/STICK" && text(".modal .handover .vtitle").startsWith("STICK carries 3 files"),
      "it lists what the drive carries besides the user's files");
check($(".modal .handover").innerHTML.includes("&lt;b&gt;x&lt;/b&gt;.jpg") && text(".modal .handover").includes("(the folder, with everything in it)"),
      "every file is listed, as text");
const delBtn = $$(".modal .handover button").find(b => b.textContent === "Delete 3 files");
check(delBtn.disabled, "deleting waits for the confirmation");
$(".modal .handover label.confirm input").click(); await tick();
delBtn.click(); await tick(); await tick();
check(handoverCalls.at(-1) === "clean:p1:true" && text(".modal .handover").includes("Deleted 3 files")
      && text(".modal .handover").includes("Eject the drive"), "then deletes and says to eject it");
check($$(".modal .handover button").some(b => b.textContent === "Show what they carry…"), "files on it can be shown in Remove metadata");
check(!/couldn't be|only part/.test(text(".modal .handover")), "nothing is said to be left unseen when all of it was seen");
const seenOf = async (more) => {       // what the page says of a drive with nothing found on it, and `more` in the answer
  while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
  const was = routes["POST /api/tools/handover/plan"];
  routes["POST /api/tools/handover/plan"] = () => ({ plan_id: "p2", drive: { mount: "/media/a/STICK", label: "STICK" }, files: 0,
    bytes: 0, truncated: false, in_use: [], media: [], media_count: 0, steps: [], groups: [], unreadable: [], unreadable_count: 0, ...more });
  await window.openHandover(); await tick(); await tick();
  $$(".modal .handover button").find(b => b.textContent === "Look at the drive").click(); await tick(); await tick();
  routes["POST /api/tools/handover/plan"] = was;
  return text(".modal .handover");
};
check((await seenOf({})).includes("Nothing to clean"), "a drive with none of the leftovers is said to be so");
const partSeen = await seenOf({ unreadable: [".Trash-1001", "<i>x</i>"], unreadable_count: 60 });
check(!partSeen.includes("Nothing to clean") && partSeen.includes("60 folders or files couldn't be looked into")
      && partSeen.includes("<i>x</i>") && partSeen.includes("and 58 more"),
      "what couldn't be looked into is counted and named, and the drive isn't called clean");
{ // a folder deleted whole that more than one look took: what of it is in this list
  const g = (more) => [{ id: "own_trash", title: "Your trash", text: "x", count: 1, bytes: 10, folders: [".Trash-1000"], files: [".Trash-1000/files/b"], more: 0, ...more }];
  const says = async (more) => seenOf({ files: 1, bytes: 10, begun: "x", groups: g(more) });
  check((await says({ part: ".Trash-1000", since: "" })).includes("(the folder: what was seen of it so far)"), "seen in part: said so");
  const rest = await says({ part: "", since: ".Trash-1000" });
  check(rest.includes("(the folder: the rest of it, without what was listed before)") && !rest.includes("with everything in it"),
    "gone on with: what was listed before isn't in this list");
  check((await says({ part: ".Trash-1000", since: ".Trash-1000" })).includes("(the folder: more of it, without what was listed before)"), "and not all of it yet");
  $(".modal .handover label.confirm input").click(); await tick();
  $$(".modal .handover button").find(b => b.textContent === "Delete 1 file").click(); await tick(); await tick();
  check(text(".modal .handover").includes("What was listed before and not deleted then is still on the drive."), "nor deleted with it");
  const none = await seenOf({ groups: g({ count: 0, bytes: 0, files: [], part: "", since: "" }) });
  check(none.includes("STICK carries folders besides yours that hold no files any more") && none.includes("Remove the empty folders")
    && !none.includes("Delete 0"), "a trash folder with nothing in it: " + none.slice(0, 200));
  // no file listed isn't none there: some were listed before and not deleted, or a folder in it couldn't be looked into
  const after = await seenOf({ begun: "x", groups: g({ count: 0, bytes: 0, files: [], part: "", since: ".Trash-1000" }) });
  check(!after.includes("hold no files") && after.includes("No more files found in the folders below"), "one gone on with: " + after.slice(0, 200));
  const shut = await seenOf({ unreadable: ["a"], unreadable_count: 1, groups: g({ count: 0, bytes: 0, files: [], part: "", since: "", shut: [".Trash-1000"] }) });
  check(!shut.includes("hold no files") && !shut.includes("with everything in it") && shut.includes("(the folder, but for what couldn't be looked into)"), "one with a folder nobody may read");
  // files it couldn't delete are still on the drive: that isn't a drive that is clean
  for (const [skipped, tone] of [[0, "ok"], [1, "warn"]]) {
    await seenOf({ files: 3, bytes: 10, groups: g({ count: 3 }) });
    const whole = routes["POST /api/tools/handover/clean"];
    routes["POST /api/tools/handover/clean"] = () => ({ deleted: 3 - skipped, skipped, left: [], lines: [] });
    $(".modal .handover label.confirm input").click(); await tick();
    $$(".modal .handover button").find(b => b.textContent === "Delete 3 files").click(); await tick(); await tick();
    routes["POST /api/tools/handover/clean"] = whole;
    const box = $$(".modal .handover .verdict").find(v => v.textContent.includes(`Deleted ${3 - skipped} file`));
    check(box?.classList.contains(tone) && box.textContent.includes("1 couldn't be") === !!skipped, `${skipped} not deleted: ${box?.className}`);
  }
  // what became of empty folders is said for what it is
  const cleaned = routes["POST /api/tools/handover/clean"];
  for (const [left, says] of [[[], "Removed the empty folders"], [["/media/a/STICK/<b>x</b>"], "Not removed: 1 folder still there"]]) {
    await seenOf({ groups: g({ count: 0, bytes: 0, files: [], part: "", since: "" }) });
    routes["POST /api/tools/handover/clean"] = () => ({ deleted: 0, skipped: 0, lines: [], left });
    $(".modal .handover label.confirm input").click(); await tick();
    $$(".modal .handover button").find(b => b.textContent === "Remove the empty folders").click(); await tick(); await tick();
    const t = text(".modal .handover");
    check(t.includes(says) && !t.includes("Deleted 0") && (!left.length || t.includes(left[0])), `${says}: ` + t.slice(0, 200));
  }
  // files that couldn't be deleted (another account's trash, which can be read and not written to) aren't said in green
  for (const [answer, kind] of [[{ deleted: 0, skipped: 3, left: ["/media/a/STICK/.Trash-1001"] }, "warn"], [{ deleted: 0, skipped: 3, left: [] }, "warn"], [{ deleted: 2, skipped: 1, left: ["/media/a/STICK/.Trash-1001"] }, "warn"],
    [{ deleted: 3, skipped: 0, left: [] }, "ok"]]) {
    await seenOf({ files: 3, groups: g({ count: 3, bytes: 3, files: ["a", "b", "c"], part: "", since: "" }) });
    routes["POST /api/tools/handover/clean"] = () => ({ lines: [], ...answer });
    $(".modal .handover label.confirm input").click(); await tick();
    $$(".modal .handover button.danger").at(-1).click(); await tick(); await tick();
    const v = $$(".modal .handover .verdict").find(x => x.textContent.includes(`Deleted ${answer.deleted}`));
    check(v?.classList.contains(kind) && v.textContent.includes("Still on the drive") === answer.left.length > 0, `what came of ${JSON.stringify(answer)}: ${v?.className}`);
  }
  routes["POST /api/tools/handover/clean"] = cleaned;
}
const cutShort = await seenOf({ truncated: true });
check(!cutShort.includes("Nothing to clean") && cutShort.includes("only part of it was looked at"), "nor one that was looked at in part");
{ // a drive with more on it than one look takes is gone on with, from the list that is shown
  const was = routes["POST /api/tools/handover/plan"], asked = [];
  const base = { drive: { mount: "/media/a/STICK", label: "STICK" }, files: 0, bytes: 0, in_use: [], media: [], media_count: 0, steps: [],
    groups: [], unreadable: [], unreadable_count: 0 };
  const answers = [{ plan_id: "r1", truncated: true, files: 2, bytes: 2, groups: [{ id: "own_trash", title: "Your trash", text: "t", count: 2, bytes: 2,
      folders: [".Trash-1000"], part: ".Trash-1000", files: [".Trash-1000/files/a"], more: 1 }] },
    { plan_id: "r2", truncated: true, begun: ".Trash-1000" }, { plan_id: "r3", truncated: false, begun: "Photos/<b>2024</b>", lost_found: true }];
  routes["POST /api/tools/handover/plan"] = (body) => { asked.push(body); return { ...base, ...answers[asked.length - 1] }; };
  const press = async (label) => { $$(".modal .handover button").find(b => b.textContent === label).click(); await tick(); await tick(); };
  while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
  await window.openHandover(); await tick(); await tick();
  await press("Look at the drive");
  check(text(".modal .handover").includes("what was seen of it so far") && text(".modal .handover").includes("Delete what is listed here first"),
    "a folder seen in part is said to be, and what to do first");
  $(".modal .handover label.confirm input").click(); await tick();
  await press("Delete 2 files");
  check(text(".modal .handover").includes("Only part of the drive was looked at so far"), "after deleting, that there is more to look at");
  await press("Look at the rest of the drive");
  check(asked[1].after === "r1" && asked[1].mount === "/media/a/STICK" && asked[0].after === undefined
    && text(".modal .handover").includes("This look went on from .Trash-1000") && text(".modal .handover").includes("Nothing found in what could be looked at"),
    "the next look goes on from that list, and says from where");
  await press("Look at the rest of the drive");
  check(asked[2].after === "r2" && text(".modal .handover").includes("Nothing more to clean") && text(".modal .handover").includes("Photos/<b>2024</b>")
    && !$$(".modal .handover button").some(b => b.textContent === "Look at the rest of the drive"), "until the drive ends");
  check(text(".modal .handover").includes("lost+found") && !text(".modal .handover").includes("couldn't be looked into"),
    "an ext4 drive's own folder is said for what it is");
  routes["POST /api/tools/handover/plan"] = was;
}
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }

// Retire a drive: the system drive can't be chosen; what the drive says; commands only once its name is typed
await window.openRetire(); await tick(); await tick();
check($$(".modal .retire .trim-target input")[0].disabled && text(".modal .retire").includes("holds the running system"),
      "the drive the system runs from can't be chosen");
$$(".modal .retire .trim-target input")[1].click(); await tick();
check(text(".modal .retire").includes("listed as drive-managed SMR") && text(".modal .retire").includes("one full overwrite"),
      "a hard disk's choice says what works, and warns about SMR");
$$(".modal .retire button").find(b => b.textContent.startsWith("Read what the drive says")).click(); await tick(); await tick(); await tick();
check(retireCalls[0] === "facts:sdb" && text(".modal .retire").includes("Frozen: suspend and wake"), "what the drive says is shown, frozen included");
$(".modal .retire label.check input[type=checkbox]").click();
$(".modal .retire input.path").value = "sdb";
$$(".modal .retire button").find(b => b.textContent === "Show the commands").click(); await tick(); await tick();
check(retireCalls.at(-1) === "guide:sdb:sdb:true" && text(".modal .retire .cmds").includes("of=/dev/sdb"),
      "typing the name shows the commands for that drive, with what the user said");
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }

// Before you travel: each item's result from the scan, why it matters on a trip, and the RAM disk
await window.openTravel(); await tick(); await tick();
{ const rows = $$(".modal .travel .trow");
  check(rows.length === travelIds.length + 1, "one row per known check, plus the RAM disk (an unknown id is skipped)");
  const r0 = fixture.state.report.results[travelIds[0]];
  check(rows[0].textContent.includes(`Why ${travelIds[0]} matters.`) && rows[0].textContent.includes(r0.summary),
        "each row says why it matters and what the scan found");
  const todo = travelIds.filter(id => ["fail", "warn"].includes(fixture.state.report.results[id].status)
    && fixture.state.report.results[id].effective_severity > 0).length + 1;
  check(text(".modal .travel .vtitle").startsWith(`${todo} thing`), "the headline counts what is left to do: " + text(".modal .travel .vtitle"));
  check(rows.at(-1).textContent.includes("Close and overwrite…"), "an open RAM disk is on the list, with a button to close it");
  [...rows.at(-1).querySelectorAll("button")].find(b => b.textContent === "Close and overwrite…").click(); await tick();
  { const m = $$(".modal").at(-1);
    check(m.querySelector("h2").textContent === "Close ~/RAMDisk?" && m.textContent.includes("closing runs, as root:")
          && m.querySelector(".cmds code")?.textContent === "umount /home/a/RAMDisk" && !m.textContent.includes("swapped to disk"),
          "closing it from here shows what closing runs, and doesn't speak of swap for one kept out of it: " + m.textContent.slice(0, 400));
    m.querySelector(".buttons button").click(); await tick(); }
  { // a finding the user accepted isn't "to do", nor counted: the row says accepted
    const S = window.eval("S");
    const acc0 = S.state.accepted, r1 = S.report.results[travelIds[0]];
    S.report.results[travelIds[0]] = { ...r1, status: "fail", effective_severity: 5 };
    S.state.accepted = {};
    while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
    await window.openTravel(); await tick(); await tick();
    const before = parseInt(text(".modal .travel .vtitle"), 10);
    check($$(".modal .travel .trow")[0].classList.contains("todo"), "(a problem on the list is to do)");
    S.state.accepted = { [travelIds[0]]: { severity: 5, when: 1, note: "" } };
    while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
    await window.openTravel(); await tick(); await tick();
    const row = $$(".modal .travel .trow")[0];
    const left = text(".modal .travel .vtitle");
    check(row.classList.contains("accepted") && row.querySelector(".badge").textContent === "accepted"
          && row.textContent.includes("You accepted this risk") && !row.querySelector("button.primary")
          && (parseInt(left, 10) || 0) === before - 1,
          "an accepted finding isn't to do in Before you travel, nor counted: " + left);
    S.state.accepted = { [travelIds[0]]: { severity: 4, when: 1, note: "" } };
    while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
    await window.openTravel(); await tick(); await tick();
    check($$(".modal .travel .trow")[0].classList.contains("todo"), "until its severity rises above the one it was accepted at");
    S.state.accepted = acc0; S.report.results[travelIds[0]] = r1;
    // what the scan couldn't check, or didn't look at, isn't "nothing to do": the headline was green all the same
    const was = Object.fromEntries(travelIds.map(id => [id, S.report.results[id]])), open0 = travelDisks.map(d => d.open);
    travelDisks.forEach(d => { d.open = false; });
    const say = async (results) => {
      for (const id of travelIds) { if (results[id]) S.report.results[id] = { ...was[id], ...results[id] }; else delete S.report.results[id]; }
      while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
      await window.openTravel(); await tick(); await tick();
      return [text(".modal .travel .vtitle"), $$(".modal .travel .verdict")[0].classList.contains("ok")];
    };
    const good = { status: "pass", effective_severity: 0 }, [a, b, c] = travelIds;
    const [t1, ok1] = await say({ [a]: good, [b]: good, [c]: good });
    check(t1 === "Nothing on the list needs doing" && ok1, "all checked and well: " + t1);
    const [t2, ok2] = await say({ [a]: { status: "unknown", effective_severity: 5 }, [b]: good, [c]: good });
    check(t2.includes("1 thing on the list wasn't checked") && !ok2, "one that couldn't be checked is said: " + t2);
    const [t3, ok3] = await say({ [a]: { status: "fail", effective_severity: 5 }, [b]: good });
    check(t3.startsWith("1 thing to deal with") && t3.includes("1 not checked") && !ok3, "and one not scanned, beside what is to do: " + t3);
    Object.assign(S.report.results, was); travelDisks.forEach((d, i) => { d.open = open0[i]; });
    while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
    await window.openTravel(); await tick(); await tick();
  }
  $$(".modal .travel .trow")[0].querySelector("button.ghost").click(); await tick();
  check(!$$(".modal").length && window.eval("S").open.has(travelIds[0]), "In the list closes it and opens that check"); }

// Presentation mode: what it changes before it is turned on, then the top bar shows it until it is turned off
check($("#presentation-chip").classList.contains("hidden"), "the top bar shows no Presentation mode while it is off");
await window.openTools(); await tick(); await tick();
$$(".modal #tool-presentation button").find(b => b.textContent === "Turn on…").click(); await tick(); await tick();
check($$(".modal").at(-1).textContent.includes("Notification banners off (Do Not Disturb)")
      && $$(".modal").at(-1).textContent.includes("isn't in History"), "turning it on first says what changes, and that it isn't a fix");
check($$(".modal").at(-1).textContent.includes("aren't covered") && !$$(".modal").at(-1).textContent.includes("[object"),
      "with the desktop's notes, as text: " + $$(".modal").at(-1).querySelector(".content").textContent.slice(-120));
[...$$(".modal").at(-1).querySelectorAll(".buttons button")].at(-1).click(); await tick(); await tick();
check(presCalls.at(-1) === "on" && !$("#presentation-chip").classList.contains("hidden"), "once on, the top bar says so");
check($$(".modal #tool-presentation button").some(b => b.textContent === "Turn off"), "and its card offers to turn it off");
$$(".modal #tool-presentation button").find(b => b.textContent === "What it changed…").click(); await tick(); await tick();
{ const m = $$(".modal").at(-1);
  check(m.querySelector("h2").textContent === "What Presentation mode changed" && !m.textContent.includes("[object")
        && [...m.querySelectorAll(".cmds code")].map(c => c.textContent).join(" | ")
          === "gsettings set org.gnome.desktop.notifications show-banners false | gsettings set org.gnome.desktop.notifications show-banners true",
        "What it changed… shows the commands it ran and those that put each back by hand: " + m.querySelector(".content").textContent);
  [...m.querySelectorAll(".buttons button")].at(-1).click(); await tick(); }
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
$("#presentation-chip").click(); await tick(); await tick();
check(presCalls.at(-1) === "off" && $("#presentation-chip").classList.contains("hidden"), "the top bar's button turns it off");
check($$("#toasts .toast").some(t => t.textContent.includes("Notification banners were changed meanwhile")),
      "and says, in plain words, when a setting the user changed was kept");
window.presentationIs({ on: true, since: 1790000000, lapsed: ["Notifications show"],
                        notes: ["Notifications show, although Presentation mode is on. Turn it on again before you share your screen."] });
check($("#presentation-chip").textContent.includes("not fully on") && $("#presentation-chip").title.startsWith("Notifications show, although"),
      "banners turned back on in the desktop's own menu: the top bar says that Presentation mode isn't fully on, and why");
check($$(".toast").some(t => t.textContent.includes("Notifications show, although")), "and a message says so as it happens");
$("#presentation-chip").click(); await tick(); await tick();
check(presCalls.at(-1) === "renew" && $("#presentation-chip").textContent.includes("Turn off"), "and its button takes it up again");
{ // turned off in another window since that button was shown: it isn't said to be on again
  const was = routes["POST /api/tools/presentation/renew"], look = routes["GET /api/tools/presentation"];
  routes["POST /api/tools/presentation/renew"] = () => ({ on: false, since: null, lapsed: [], notes: [], plan: [], desktop: "KDE", changed: [], undo: [] });
  presOn = false;
  $$("#toasts .toast").forEach(x => x.remove());
  const says = () => $$("#toasts .toast").map(x => x.textContent).join(" ");
  await window.presentationRenew(); await tick(); await tick();
  check(!says().includes("Presentation mode is on again") && says().includes("turned off meanwhile") && $("#presentation-chip").classList.contains("hidden"),
    "Turn it on again, once it was turned off, says that it is off");
  check(text(".modal").includes("Before you share your screen"), "and shows what turning it on does");
  while ($$(".modal").length) { $$(".modal .buttons button").at(0).click(); await tick(); }
  routes["POST /api/tools/presentation/renew"] = was;
  // a look asked for before it was turned off, and answered after
  let answer;
  routes["GET /api/tools/presentation"] = () => new Promise(r => { answer = r; });
  window.presentationIs({ on: true, since: 1790000000, lapsed: [], notes: [] });
  const looking = window.presentationLook(); await tick();
  await window.presentationOff(); await tick();
  answer({ on: true, since: 1790000000, lapsed: ["Notifications show"], notes: ["Notifications show, although Presentation mode is on."] });
  await looking; await tick();
  check($("#presentation-chip").classList.contains("hidden") && !says().includes("although Presentation mode is on."),
    "an answer from before it was turned off isn't what is so now");
  { // a look that starts while it is being turned off, when CopyQ is on again and the rest isn't yet: no lapse
    const off = routes["POST /api/tools/presentation/off"];
    for (const late of [false, true]) {
      let done;
      routes["POST /api/tools/presentation/off"] = () => new Promise(r => { done = r; });
      $$("#toasts .toast").forEach(x => x.remove());
      window.presentationIs({ on: true, since: 1790000000, lapsed: [], notes: [] });
      const turning = window.presentationOff(); await tick();
      const between = window.presentationLook(); await tick();
      const say = async () => { answer({ on: true, since: 1790000000, lapsed: ["CopyQ"], notes: ["CopyQ records what you copy, although Presentation mode is on."] }); await between; await tick(); };
      if (!late) await say();
      done({ on: false, since: null, lapsed: [], notes: [], plan: [], desktop: "GNOME", changed: [], undo: [], messages: [], kept: [], failed: [] });
      await turning; await tick();
      if (late) await say();
      check(!says().includes("although") && $("#presentation-chip").classList.contains("hidden"), `turning it off isn't a lapse (${late}): ` + says());
    }
    // the same for "What it changed…", pressed meanwhile: neither a lapse nor on again
    let done;
    routes["POST /api/tools/presentation/off"] = () => new Promise(r => { done = r; });
    $$("#toasts .toast").forEach(x => x.remove());
    window.presentationIs({ on: true, since: 1790000000, lapsed: [], notes: [] });
    const turning = window.presentationOff(); await tick();
    const asked = window.presentationChanged(); await tick();
    done({ on: false, since: null, lapsed: [], notes: [], plan: [], desktop: "GNOME", changed: [], undo: [], messages: [], kept: [], failed: [] });
    await turning; await tick();
    answer({ on: true, since: 1790000000, lapsed: ["CopyQ"], notes: ["CopyQ records what you copy, although Presentation mode is on."], changed: [], undo: [], ran: [] });
    await asked; await tick();
    check(!says().includes("although") && says().includes("look again in a moment") && $("#presentation-chip").classList.contains("hidden") && !text(".modal").includes("What Presentation mode changed"),
      "what it changed, asked as it was turned off: " + says());
    routes["POST /api/tools/presentation/off"] = off;
  }
  // the same, where turning it off or on again failed: its answer isn't used, and it is asked again all the same (nothing else asks)
  const later = window.setTimeout, waits = [];
  window.setTimeout = (f, ms) => { if (ms === 20000) { waits.push(f); return 0; } return later(f, ms); };
  for (const what of ["off", "renew"]) {
    const works = routes[`POST /api/tools/presentation/${what}`];
    routes[`POST /api/tools/presentation/${what}`] = () => { throw new Error("it didn't take"); };
    window.presentationIs({ on: true, since: 1790000000, lapsed: [], notes: [] });
    const under = window.presentationLook(); await tick();
    const clicked = what === "off" ? window.presentationOff() : window.presentationRenew();
    waits.length = 0;
    answer({ on: true, since: 1790000000, lapsed: [], notes: [] });
    await under; await clicked; await tick();
    check(waits.length === 1, `a look under way as "${what}" fails is followed by the next: ${waits.length}`);
    routes[`POST /api/tools/presentation/${what}`] = works;
  }
  window.setTimeout = later;
  // turned off in another window, but for a part that couldn't be put back: nothing is off again
  routes["POST /api/tools/presentation/renew"] = () => ({ on: true, ending: true, since: 1790000000, lapsed: [], notes: ["It was turned off, but this couldn't be put back: x."] });
  $$("#toasts .toast").forEach(x => x.remove());
  await window.presentationRenew(); await tick(); await tick();
  check(!says().includes("is on again") && says().includes("this couldn't be put back: x"), "one that is ending isn't said to be on again: " + says());
  routes["POST /api/tools/presentation/renew"] = was;
  routes["GET /api/tools/presentation"] = look;
}
window.presentationIs({ on: false, since: null, lapsed: [], notes: [] });

// camera and microphone: a live view, asked again while it is open, and no longer once closed
await window.openInuse(); await tick();
check(text(".modal .inuse .vtitle") === "In use now: Firefox" && text(".modal .inuse-list").includes("Firefox is using a microphone"),
      "it says who is using what: " + text(".modal .inuse-list"));
check(text(".modal .inuse").includes("Integrated Camera") && text(".modal .inuse").includes("not in use"), "cameras are listed with their state");
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
{ const before = inuseCalls; await new Promise(r => setTimeout(r, 3300));
  check(inuseCalls === before, "closed, it stops asking"); }

// Try an app: a file chosen and prepared, the program in it picked, options, the run, the result, discarded
await window.openTrial(); await tick();
check(text(".modal .trial .notebox.risk").includes("a way to watch a program, not a guarantee")
      && text(".modal .trial").includes("don't take a quiet trial as a clean bill of health")
      && $$(".modal .trial input[name=trial-where]").length === 2 && text(".modal .trial").includes("which doesn't erase it"),
      "it starts by saying plainly what a trial contains and doesn't, and where the trial can live (the review of 2026-11-12)");
check(text(".modal .trial").includes("Of your settings it sees only what programs read")
      && text(".modal .trial").includes("/etc/environment"),
      "it says the sandbox's /etc holds only what programs read, not the computer's settings");
check(text(".modal .trial").includes("The list of what is mounted where gives its folders' real paths too")
      && text(".modal .trial").includes("it names your account"),
      "it says the mount list gives a trial on the disk, and a Box, the account's name (the reviews of 2026-11-04 and 11-12)");
check(text(".modal .trial").includes("swap on a disk (/swapfile)") && !text(".modal .trial").includes("nothing of the trial touches the disk"),
      "in memory isn't said to keep it off the disk when swap reaches one (the 2026-10-17 review)");
{ const prep = $$(".modal .trial button").find(b => b.textContent === "Prepare it");
  prep.click(); await tick();
  check(!trialCalls.length && $$("#toasts .toast").some(t => t.textContent.includes("Choose a file first")), "nothing is prepared without a file");
  $(".modal .trial input.path").value = "/home/a/Downloads/tool.tar.gz";
  prep.click(); await tick(); await tick(); }
check(trialCalls.join() === "prepare:/home/a/Downloads/tool.tar.gz:memory" && text(".modal .trial").includes("Nothing has run yet")
      && $$(".modal .trial input[name=trial-prog]").length === 2, "prepared, it lists the programs in the archive: " + trialCalls.join());
check(text(".modal .trial").includes("In memory, it has the room your session's runtime folder has left, 3.0 GB now.")
      && text(".modal .trial").includes("If it fills that to within 128 MB, the trial is ended"),
      "before the start, a trial in memory says it is ended before it fills the session's runtime folder");
check(text(".modal .trial .notebox.risk").includes("This is an X11 session") && text(".modal .trial .notebox.risk").includes("a display of its own"),
      "on X11 it says other windows can be read, and offers a display of its own");
{ const net = $$(".modal .trial input[name=trial-net]");
  check(net.length === 2 && net[0].checked && net[1].disabled && text(".modal .trial").includes("sudo apt install passt"),
        "no network by default; the observed one says what it needs when pasta is missing");
  const ticks = $$(".modal .trial input[type=checkbox]");
  check(ticks.length === 5 && ticks[0].checked && !ticks[1].checked && !ticks[2].checked && !ticks[3].checked && ticks[4].checked,
        "decoys are on; the graphics card (the owner's decision of 2026-11-12), sound and sandboxes of its own off; a display of its own on (X11, Xephyr there)");
  check(text(".modal .trial").includes("where a program trying to break out would look first"),
        "the graphics card's tick says what it gives and what it costs");
  check(text(".modal .trial").includes("8.0 GB of memory and 1024 processes"),
        "it says what the trial may take of the computer (the review of 2026-11-12)");
  check(text(".modal .trial").includes("Let it start sandboxes of its own") && text(".modal .trial").includes("The cost"),
        "the tick for a program that starts sandboxes of its own says what it costs");
  const soundNote = () => $$(".modal .trial .warnbox").find(n => n.textContent.includes("With sound"));
  check(soundNote()?.hidden === true, "what sound gives isn't listed while it is off");
  ticks[2].click();
  check(!soundNote().hidden && soundNote().textContent.includes("record from the microphone")
        && soundNote().textContent.includes("even with no network of its own"),
        "ticked, sound lists what the sound server gives, as the browser panel does (the 2026-10-17 review)");
  ticks[2].click();
  $$(".modal .trial input[name=trial-prog]")[1].click();
  $(".modal .trial input.path").value = "--demo";
  $$(".modal .trial button").find(b => b.textContent === "Start the trial").click(); await tick(); await tick(); }
{ const sent = JSON.parse(trialCalls.at(-1).slice(6));
  check(sent.program === "tool/main.py" && sent.args === "--demo" && sent.network === "off" && sent.decoys === true && sent.gpu === false
        && sent.nested === true && sent.real_display === false && sent.nesting === false,
        "the start sends what was chosen: " + trialCalls.at(-1));
  check(text(".modal .trial").includes("tool.tar.gz is running in its sandbox") && text(".modal .trial .warnbox").includes("looking at decoy files")
        && text(".modal .trial").includes("an SSH private key"), "while it runs, a decoy it looks at is shown at once"); }
$$(".modal .trial button").find(b => b.textContent === "End the trial").click(); await tick(); await tick();
{ const out = text(".modal .trial");
  check(trialCalls.at(-1) === "stop" && out.includes("was ended here"), "ending it shows the result");
  check(text(".modal .trial .warnbox.bad").includes("It opened 1 decoy file of 34") && out.includes("opened 2 times")
        && out.includes("Folders it looked into (1)"), "decoys opened are a warning; a folder only listed is apart");
  check(out.includes("telemetry.example.net") && out.includes("Looked up and not connected to: unused.example.org"),
        "the hosts it contacted are listed, and names it only looked up");
  check(out.includes("203.0.113.80") && out.includes("github.com (named by the program)") && out.includes("203.0.113.7"),
        "the servers' addresses are listed, and a name the program gave without looking it up is marked (the review of 2026-11-04)");
  check(out.includes("~/.config/Tool/id.json") && out.includes("3 files (5 kB) are there now"), "what it wrote is named: the home is made up");
  check(out.includes("at most 8.0 GB of memory and 1024 processes"), "the result says the limits it ran under");
  check($$(".modal .trial .warnbox").some(n => n.textContent.includes("asked the desktop for something that outlasts the trial"))
        && out.includes("org.x.App.desktop") && out.includes("starts at every login") && out.includes("background"),
        "an autostart entry or permission its portals left is named (the review of 2026-11-12)");
  check(out.includes("bwrap --die-with-parent") && out.includes("discarding overwrites and removes it")
        && out.includes("What swap took of it meanwhile can stay on the disk"),
        "the command that ran it can be seen, and what discarding does is said"); }
$$(".modal .trial button").find(b => b.textContent === "Discard the trial").click(); await tick(); await tick();
check(trialCalls.at(-1) === "discard" && $$(".modal .trial input[name=trial-where]").length === 2, "discarded, the start is back");
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
// on Wayland a trial says what the desktop still gives its marked connection, as the browser panel does, and when
// marking it failed (the review of 2026-11-04: it said only that the connection was marked)
Object.assign(trialStatus, { display: "wayland", wayland_context: true, wayland_risky: [{ global: "ext_data_control_manager_v1",
  what: "read and change the clipboard in the background" }] });
trialNow = { ...trialBase(), state: "ready" };
await window.openTrial(); await tick();
check(text(".modal .trial .notebox.risk").includes("This desktop still offers the program in its sandbox more than its own windows")
      && text(".modal .trial").includes("read and change the clipboard in the background")
      && text(".modal .trial").includes("Don't copy passwords") && !text(".modal .trial").includes("This is an X11 session"),
      "a trial on a desktop that still offers its marked connection the clipboard (KDE) says so");
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
Object.assign(trialStatus, { wayland_context: false, wayland_risky: [], wlroots: true });
await window.openTrial(); await tick();
check(text(".modal .trial").includes("This desktop lets any program capture the screen")
      && text(".modal .trial").includes("a program in a sandbox included"), "on wlroots without the protocol, that any program can");
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
trialNow = { ...trialBase(), state: "running", started: 1790000000, command: "/app/tool/main.py",
  how: { engine: "bubblewrap", engine_name: "bubblewrap", network: "off", display: "wayland", wayland_context: false,
         wayland_failed: true, nested: false, gpu: true, sound: false, decoys: 34, whole: "bwrap … /app/tool/main.py" },
  live: { files: 0, written: 0, decoys: 0, overflow: 0, hosts: null, decoys_seen: [] } };
await window.openTrial(); await tick();
check(text(".modal .trial .notebox.risk").includes("marking this one failed"), "a connection that couldn't be marked is said");
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
Object.assign(trialStatus, { display: "x11", wayland_context: null, wayland_risky: null, wlroots: false });
trialNow = null;
// preparing has a Stop (the never-freeze round of 2026-11-29): a copy or an unpack that takes long ends at once, and
// nothing of it is kept
{ const realPrepare = routes["POST /api/tools/trial/prepare"];
  let answer = null, stops = 0;
  routes["POST /api/tools/trial/prepare"] = () => new Promise(done => { answer = done; });
  routes["POST /api/tools/trial/prepare/stop"] = () => { stops++; answer?.({ trial: null, stopped: true }); return { stopping: true }; };
  await window.openTrial(); await tick();
  const stopBtn = () => $$(".modal .trial button").find(b => b.textContent === "Stop" || b.textContent === "Stopping…");
  check(stopBtn()?.classList.contains("hidden"), "no Stop until something is being prepared");
  $(".modal .trial input.path").value = "/home/a/Downloads/big.AppImage";
  $$(".modal .trial button").find(b => b.textContent === "Prepare it").click(); await tick();
  check(stopBtn() && !stopBtn().classList.contains("hidden") && $$(".modal .trial button").some(b => b.textContent === "Copying it in…"),
        "while it is copied in, Stop is there beside it");
  stopBtn().click(); await tick(); await tick();
  check(stops === 1 && $$("#toasts .toast").some(t => t.textContent.includes("Stopped. Nothing of it was kept."))
        && $$(".modal .trial button").some(b => b.textContent === "Prepare it"),
        "Stop ends it, says nothing was kept, and the choice is offered again");
  while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
  routes["POST /api/tools/trial/prepare"] = realPrepare;
  trialNow = null; }
// a trial ended before it filled the runtime folder says so, and what discarding it gives back
trialNow = { ...trialBase(), state: "ended", stopped: true, exit: -15, started: 1790000000,
  how: { engine: "bubblewrap", engine_name: "bubblewrap", network: "off", display: "x11", gpu: true, decoys: 34, whole: "bwrap …" },
  result: { ...trialResultData, network: "off", hosts: null, short_of_room: 120e6,
            ended: "was ended here: the memory it runs in, which your whole session shares, was nearly full" } };
await window.openTrial(); await tick();
check(text(".modal .trial").includes("ran for 2 min and was ended here: the memory it runs in, which your whole session shares, was nearly full")
      && text(".modal .trial .warnbox").includes("Less than 128 MB was left (120.0 MB) in your session's runtime folder")
      && text(".modal .trial .warnbox").includes("discard the trial to give it back"),
      "a trial ended for the room it took says so: " + text(".modal .trial").slice(0, 160));
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
trialNow = null;

// Boxes: each with what it gets and its runs in numbers; started as from the menu
{ const boxCalls = [];
  let boxRunning = false;
  routes["GET /api/tools/boxes"] = () => ({ boxes: [
    { slug: "chat-app", name: "Chat App", kind: "installed", network: "observed", gpu: true, sound: false, folder: "~/Boxes/chat-app",
      exchange: "~/Boxes/chat-app/Exchange", problem: null, launcher: true, running: boxRunning,
      runs: [{ when: 1790000000, seconds: 1260, written: 14, deleted: 2, exchange: 3, network: "observed", hosts: 5, new_hosts: 1,
               sent: 52000, failed: false }] },
    { slug: "old-tool", name: "Old Tool", kind: "appimage", network: "off", gpu: false, sound: false, folder: "~/Boxes/old-tool",
      exchange: "~/Boxes/old-tool/Exchange", problem: "its program is missing from the Box", launcher: false, running: false, runs: [] }] });
  routes["POST /api/tools/boxes/start"] = (body) => { boxCalls.push("start:" + body.box); boxRunning = true; return { ok: true }; };
  routes["POST /api/tools/boxes/clear"] = (body) => { boxCalls.push("clear:" + body.box); return { ok: true }; };
  await window.openBoxes(); await tick();
  const cards = $$(".modal .box-card");
  check(cards.length === 2 && cards[0].textContent.includes("its own network, observed") && cards[0].textContent.includes("~/Boxes/chat-app/Exchange"),
        "each Box says what it gets and where files go in and out");
  check(cards[0].textContent.includes("Its last 1 run, in numbers") && $$(".modal .box-card table.places tbody td").map(t => t.textContent).slice(1, 7).join("|")
        === "21 min|14|3|5|1|52 kB" && cards[0].textContent.includes("could check whether it contacted a site they have in mind"),
        "its runs are numbers: " + $$(".modal .box-card table.places tbody td").map(t => t.textContent).join("|"));
  check($$(".modal .box-card table.places th").map(t => t.textContent).includes("Put in Exchange"),
        "what it put in its Exchange folder is counted apart from what it wrote in its home");
  check(cards[1].textContent.includes("It can't start: its program is missing from the Box") && cards[1].textContent.includes("menu entry is missing")
        && cards[1].querySelector("button.primary").disabled, "a Box that can't start says why, and can't be started");
  cards[0].querySelector("button.primary").click(); await tick();
  check(boxCalls.join() === "start:chat-app" && $$("#toasts .toast").some(t => t.textContent.includes("Chat App is starting in its Box")),
        "Start runs it as its menu entry does");
  while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); } }

// What does this app keep?: the warning first, an app chosen, watched, ended; counts, and names only where they are the point
await window.openKeeps(); await tick();
check(text(".modal .activity .notebox.risk").includes("Administrator access for the whole time")
      && text(".modal .activity .notebox.risk").includes("until you end it"), "it says first that it needs administrator access throughout");
check($$(".modal .applist label").length === 2 && text(".modal .applist").includes("Flatpak"), "the menu's apps are listed, a Flatpak marked");
{ const find = $(".modal .activity input[type=search]");
  find.value = "bar"; find.dispatchEvent(new window.Event("input"));
  check($$(".modal .applist label").length === 1, "the list can be narrowed down");
  find.value = ""; find.dispatchEvent(new window.Event("input")); }
$$(".modal .activity button").find(b => b.textContent.startsWith("Start the app")).click(); await tick();
check(!keepsCalls.length && $$("#toasts .toast").some(t => t.textContent.includes("Choose an app first")), "nothing starts without an app chosen");
$$(".modal .applist input[type=radio]")[0].click(); await tick();
$$(".modal .activity button").find(b => b.textContent.startsWith("Start the app")).click(); await tick(); await tick();
check(keepsCalls.join() === "start:foo.desktop" && text(".modal .activity").includes("Watching Foo")
      && text(".modal .activity .tally").includes("7 files touched by the app"), "while it watches it shows counts: " + text(".modal .activity .tally"));
check(text(".modal .activity").includes("Administrator access is held until you end the watch"), "and that the access is held");
$$(".modal .activity button").find(b => b.textContent.startsWith("End the watch")).click(); await tick(); await tick();
{ const out = text(".modal .activity");
  check(keepsCalls.at(-1) === "stop" && out.includes("Foo was watched for 21 min"), "ending it shows the result: " + out.slice(0, 90));
  check(out.includes("~/.cache/thumbnails/large/0a.png") && out.includes("another program (tumblerd)") && out.includes("the app itself"),
        "the files that recorded what was opened are named, with who wrote them");
  check(out.includes("~/.config/Foo/history.db") && out.includes("written in 12 different minutes"), "and the files it writes to all the time");
  check(out.includes("Your own files are counted, never listed: 3 read") && $$(".modal table.places tbody tr").length === 5,
        "the rest is folders with counts, the user's own files only counted");
  check(out.includes("SSH keys and settings: 1 file read"), "a sensitive place it opened is said, by kind");
  check(out.includes("Not watched: /mnt/x"), "what couldn't be watched is said"); }
$$(".modal .activity button").find(b => b.textContent === "Dismiss this result").click(); await tick(); await tick();
check(keepsCalls.at(-1) === "dismiss" && $$(".modal .applist").length === 1, "dismissed, it is gone and the start is back");
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
// the watch ends itself a few minutes after the app closed, or after its panel was closed: said before it starts and
// while it runs, the closing told to the server, and the result says it ended so
routes["POST /api/tools/keeps/away"] = () => { keepsCalls.push("away"); return { job: keepsJob }; };
{ const fetch0 = window.fetch, asked = [];
  window.fetch = (path, opts) => { asked.push(path); return fetch0(path, opts); };
  await window.openKeeps(); await tick();
  window.fetch = fetch0;
  check(asked[0] === "/api/tools/keeps?panel=open", "opening the panel tells the server it is open again: " + asked[0]); }
check(text(".modal .activity").includes("It ends on its own 3 min after the app closes, or after you close this panel"),
      "before it starts, it says the watch ends itself");
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
check(keepsCalls.at(-1) === "dismiss", "a panel closed with nothing being watched tells nothing");
keepsJob = { state: "running", app: "Foo", started: 1790000000, counts: { files: 7, others: 2, events: 900, overflow: 0 }, alive: 0,
             closed: true, absent: false, not_watched: [], stopping: false, error: "", ends_at: 1790000720, away: null };
await window.openKeeps(); await tick();
check(text(".modal .activity").includes("Foo has closed. End the watch to see what it did; otherwise it ends on its own in 2 min")
      && text(".modal .activity .notebox.risk").includes("It ends on its own 3 min after Foo closes, or after you close this panel"),
      "with the app closed, it says when the watch ends itself: " + text(".modal .activity .notebox.info"));
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
check(keepsCalls.at(-1) === "away", "closed while it watches, the panel tells the server, which ends it a few minutes later");
keepsJob = { ...keepsJob, closed: false, absent: true };
await window.openKeeps(); await tick();
check(text(".modal .activity .warnbox").includes("doesn't seem to have started")
      && text(".modal .activity .warnbox").includes("Otherwise the watch ends on its own in 2 min."),
      "never seen running, it says the watch ends itself too");
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
keepsJob = { state: "done", app: "Foo", result: keepsResult, stopping: false, ended_itself: "closed" };
await window.openKeeps(); await tick();
check(text(".modal .activity").includes("The watch ended on its own: Foo hadn't been running for 3 min.")
      && text(".modal .activity").includes("Foo was watched for 21 min"), "its result says it ended itself, and is kept as End's");
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
check(keepsCalls.filter(x => x === "away").length === 2, "a finished watch's panel closed tells nothing");
keepsJob = null;

// the welcome warning: on top at start-up, read rather than clicked away; the choice is kept; the name reopens it
{ const welcomeBodies = [], opened = [];
  routes["POST /api/welcome"] = (body) => { welcomeBodies.push(body); return { show: !body.hide }; };
  routes["POST /api/open"] = (body) => { opened.push(body.link); return { ok: true, url: "https://tails.net/" }; };
  const S = window.eval("S");
  S.state.welcome = { show: true, links: { tails: "https://tails.net/", qubes: "https://www.qubes-os.org/",
                                           releases: "https://github.com/DigitalArchon/DAPrivacyKit/releases",
                                           issues: "https://github.com/DigitalArchon/DAPrivacyKit/issues" } };
  S.state.app = { version: "0.1.0.dev50", built: "2026-10-12", built_text: "12 October 2026", days: 0, old: false, text: "" };
  window.openWelcome(); await tick();
  const box = () => $(".modal.welcome");
  check(box() && text(".modal.welcome h2") === "Important privacy warning" && box().querySelector("img.welcome-banner"),
        "the warning opens with the banner as its heading");
  check(text(".modal.welcome").includes("DA Privacy Kit is in public beta") && text(".modal.welcome").includes("expect bugs")
        && text(".modal.welcome").includes("Don't rely on it yet for critical privacy matters")
        && text(".modal.welcome").includes("run commands with administrator rights"),
        "it says the app is a public beta, not to be relied on yet, and not risk-free");
  check(text(".modal.welcome").includes("in no way a replacement for, or an alternative to, Tails or Qubes OS"),
        "it says first what the tool is not");
  check(text(".modal.welcome").includes("It helps in four ways") && text(".modal.welcome").includes("It is also meant to teach")
        && text(".modal.welcome").includes("think it through for yourself"), "it says the tool is also there to learn from");
  check(!box().querySelector("input[type=checkbox]").checked, "Don't show this again starts unticked");
  box().parentElement.click(); await tick();
  check(box() !== null, "clicking beside it doesn't close it");
  box().querySelector('a.extlink[href="https://tails.net/"]').click(); await tick();
  check(opened[0] === "tails", "a link asks the app to open it in the browser, by name");
  check(text(".modal.welcome .wbeta").includes("If you find a bug, please report it")
        && box().querySelector('.wbeta a.extlink[href$="/issues"]'), "the beta notice says where to report a bug");
  check(text(".modal.welcome").includes("Version 0.1.0.dev50, built 12 October 2026."), "it says which version this is, and when it was built");
  box().querySelector("input[type=checkbox]").click();
  [...box().querySelectorAll(".buttons button")].at(-1).click(); await tick(); await tick();
  check(!box() && welcomeBodies.at(-1)?.hide === true && S.state.welcome.show === false, "I understand closes it and keeps the choice");
  $("#brand").click(); await tick();
  check(box() && box().querySelector("input[type=checkbox]").checked, "the app's name opens it again, with the choice shown");
  [...box().querySelectorAll(".buttons button")].at(-1).click(); await tick(); }

// Easy fixes: counted in the summary, a badge on the row, one dialog with what each costs; without disk
// encryption it starts with what to do until then; deletions confirmed on their own; applied together
{ const S = window.eval("S");
  const spec = (id) => S.state.catalogue.find(s => s.id === id);
  const saved = JSON.stringify(S.report.results);
  spec("enc.tmp_on_disk").easy = { option: "tmp_mount", cost: "From the next restart." };
  spec("desk.thumbnails").easy = { option: "in_memory", cost: "Thumbnails are made again after each restart." };
  spec("enc.fde_missing").meanwhile = { text: "Until the disk is encrypted, these keep the most sensitive things off it.",
                                        checks: ["enc.swap_unencrypted", "enc.tmp_on_disk"] };
  S.report.results["enc.tmp_on_disk"].easy = true;
  Object.assign(S.report.results["desk.thumbnails"], { status: "warn", effective_severity: 3, fixable: true, easy: true });
  Object.assign(S.report.results["enc.fde_missing"], { status: "fail", effective_severity: 10, how_to: true });
  window.setShow("all");
  const btn = $(".report .easy-btn");
  check(btn?.textContent === "Easy fixes (2)…", "the summary offers the Easy fixes, counted: " + btn?.textContent);
  check($("#c-enc\\.tmp_on_disk .badge.easy") && !$("#c-tel\\.location .badge.easy"), "an Easy fix's row says so, and only theirs");
  const wasOpen = S.open.has("enc.fde_missing");
  S.open.add("enc.fde_missing"); window.renderChecks();
  check(text("#c-enc\\.fde_missing .meanwhile").includes("Until then")
        && $$("#c-enc\\.fde_missing .meanwhile .trow").length === 2,
        "an unencrypted disk's details say what to do until then: " + text("#c-enc\\.fde_missing").slice(0, 200));
  if (!wasOpen) S.open.delete("enc.fde_missing");
  const step = (text, irreversible = false) => ({ kind: irreversible ? "delete" : "root", text, reversible: !irreversible,
                                                   irreversible, needs_root: !irreversible });
  const plan = (id, check_id, title, steps, blockers = []) => ({ id, check_id, title, blockers, side_effects: [],
    needs_root: true, irreversible_files: 0, steps, dry_run: "" });
  const item = (check_id, title, cost, plans, extra = {}) => ({ check_id, title, cost, kind: "finding", severity: 2,
    status: "fail", needs_root: true, blockers: [], irreversible: false, plans, ...extra });
  routes["POST /api/easy/plan"] = () => ({ admin_active: false, items: [
    item("enc.tmp_on_disk", "/tmp is on disk rather than in memory", "From the next restart.",
         [plan("e1", "enc.tmp_on_disk", "Enable tmp.mount", [step("Enable tmp.mount")])]),
    item("desk.thumbnails", "Thumbnail cache", "Thumbnails are made again after each restart.",
         [plan("e2", "desk.thumbnails", "Mount ~/.cache/thumbnails in memory",
               [step("Delete 32 files of every cached thumbnail", true), step("Add the mount unit")])], { irreversible: true }),
    item("tel.browser_telemetry", "Browser telemetry and studies", "The browser has to be closed.",
         [plan("e3", "tel.browser_telemetry", "Turn off telemetry", [step("set a pref")], ["Close Firefox first."])],
         { blockers: ["Close Firefox first."] })] });
  const easyBodies = [];
  routes["POST /api/easy/apply"] = (body) => { easyBodies.push(body); return { ok: true, admin_active: true, undone: [],
    context: S.report.context, rechecked: { "enc.tmp_on_disk": { ...S.report.results["enc.tmp_on_disk"], status: "pass", easy: false } },
    results: [{ check_id: "enc.tmp_on_disk", title: "Enable tmp.mount", ok: true, error: "", entry_id: "u1",
                entry: { id: "u1", check_id: "enc.tmp_on_disk", title: "Enable tmp.mount", applied: 1790000000, state: "applied",
                  can_revert: true, needs_root: true, via_text: "Applied as an Easy fix", steps: [
                    { text: "Enable tmp.mount", reversible: true, reverted: false, as_root: true,
                      commands: ["systemctl enable /usr/share/systemd/tmp.mount", "systemctl daemon-reload"], files: [], lines: [],
                      undo: "Revert it in the app", revert_ran: [] }] } },
              { check_id: "desk.thumbnails", title: "Mount in memory", ok: true, error: "", entry_id: "u2",
                entry: { id: "u2", check_id: "desk.thumbnails", title: "Mount in memory", applied: 1790000000, state: "applied",
                  can_revert: true, needs_root: true, via_text: "From the guide “Thumbnails”, step 2 (In memory), applied as an Easy fix",
                  steps: [{ text: "Deleted 32 files of thumbnails", reversible: false, reverted: false, as_root: false, commands: [],
                            files: [], lines: [], undo: "", revert_ran: [] }] } }] }; };
  btn.click(); await tick(); await tick();
  const m = () => $(".modal.easy-modal");
  check(m() && text(".modal.easy-modal .warnbox.first").includes("Full-disk encryption not enabled")
        && $$(".modal.easy-modal .warnbox.first .trow").length === 2
        && $$(".modal.easy-modal .warnbox.first button").some(b => b.textContent === "How to…"),
        "without disk encryption the dialog starts with it, and what to do until then");
  const boxes = [...m().querySelectorAll(".eitem input[type=checkbox]")];
  check(boxes.length === 3 && boxes[0].checked && boxes[1].checked && !boxes[2].checked && boxes[2].disabled
        && text(".modal.easy-modal .eitem.blocked").includes("Close Firefox first"), "each is ticked, except one that can't be applied now, which says why");
  check(text(".modal.easy-modal .elist").includes("What it costs you: From the next restart."), "each says what it costs");
  const apply = [...m().querySelectorAll(".buttons button")].at(-1);
  const confirmBox = () => m().querySelector(".easy-confirm");
  check(apply.disabled && apply.textContent === "Apply 2 fixes" && !confirmBox().classList.contains("hidden")
        && confirmBox().textContent.includes("Thumbnail cache: Delete 32 files"), "deleting needs its own confirmation, naming what goes");
  boxes[1].click(); await tick();
  check(!apply.disabled && apply.textContent === "Apply 1 fix" && confirmBox().classList.contains("hidden"),
        "unticked, the confirmation goes away");
  boxes[1].click(); confirmBox().querySelector("input").click(); await tick();
  check(!apply.disabled && apply.className === "danger", "confirmed, it can be applied");
  apply.click(); await tick(); await tick();
  check(easyBodies[0]?.plan_ids.join() === "e1,e2" && easyBodies[0].confirm_irreversible === true,
        "it applies the ticked plans, with the deletion confirmed");
  check(!m() && S.report.results["enc.tmp_on_disk"].status === "pass", "then it closes and the results are rechecked");
  check($$("#toasts .toast").some(t => t.textContent.includes("2 Easy fixes applied")), "and says what was done");
  { const done = $$(".modal").at(-1);
    check(done?.querySelector("h2")?.textContent === "Done: 2 fixes applied" && $$(".modal .entry").length === 2
          && done.textContent.includes("systemctl enable /usr/share/systemd/tmp.mount") && done.textContent.includes("Ran, as root:")
          && done.textContent.includes("From the guide “Thumbnails”, step 2 (In memory), applied as an Easy fix"),
          "and shows every entry made, with what each ran: " + (done?.textContent || "").slice(0, 160));
    [...done.querySelectorAll(".buttons button")].at(-1).click(); await tick(); }
  Object.assign(S.report.results, JSON.parse(saved));
  delete spec("enc.fde_missing").meanwhile;
  window.renderChecks(); }

// Easy fixes refused because a scan or fix is already running: nothing was applied, the plans are kept, and they are
// offered again
{ const apply0 = routes["POST /api/easy/apply"];
  routes["POST /api/easy/apply"] = () => ({ __status: 409, data: { error: "A scan or fix is already running." } });
  await window.openEasy(); await tick(); await tick();
  const m = $(".modal.easy-modal"), apply = [...m.querySelectorAll(".buttons button")].at(-1);
  m.querySelector(".easy-confirm input").click(); await tick();
  apply.click(); await tick(); await tick();
  check(m.isConnected && apply.textContent === "Apply 2 fixes" && !apply.disabled,
        "Easy fixes refused while a scan or fix runs are offered again: " + apply.textContent);
  // one that fails part-way: what it had changed isn't promised to be back as it was (a step can fail to go back)
  routes["POST /api/easy/apply"] = () => ({ ok: false, admin_active: true, undone: [], rechecked: {},
    results: [{ check_id: "enc.tmp_on_disk", title: "Enable tmp.mount", ok: false, error: "systemctl failed", entry_id: "u3", entry: null }] });
  apply.click(); await tick(); await tick();
  const failed = $$(".modal").at(-1);
  check(failed?.querySelector("h2")?.textContent === "Some Easy fixes weren't applied" && failed.textContent.includes("systemctl failed")
        && failed.textContent.includes("the app tries to put back") && failed.textContent.includes("what couldn't be")
        && !failed.textContent.includes("are put back"), "a failed Easy fix says what History shows: " + failed?.textContent);
  [...failed.querySelectorAll(".buttons button")].at(-1).click(); await tick();
  routes["POST /api/easy/apply"] = apply0; }

// a check whose Easy fix is the same change as another's (the server keeps one plan, saying which covers the other):
// it has no tick of its own, which applied nothing, and isn't counted; it goes with the other's
{ const plan0 = routes["POST /api/easy/plan"], apply0 = routes["POST /api/easy/apply"], bodies = [];
  const item = (check_id, title, plans, covered_by = null) => ({ check_id, title, cost: "", kind: "finding", severity: 2, status: "fail",
    needs_root: true, blockers: [], irreversible: false, covered_by, plans });
  routes["POST /api/easy/plan"] = () => ({ admin_active: false, items: [
    item("enc.coredumps_retained", "Crash dumps kept on the disk", [{ id: "c1", check_id: "enc.coredumps_retained", title: "Turn off apport",
      blockers: [], side_effects: ["This also deals with “Crash reports”."], needs_root: true, irreversible_files: 0, dry_run: "",
      steps: [{ kind: "root", text: "Disable apport", reversible: true, irreversible: false, needs_root: true }] }]),
    item("tel.crash_reports", "Crash reports", [], "Crash dumps kept on the disk")] });
  routes["POST /api/easy/apply"] = (body) => { bodies.push(body); return { __status: 409, data: { error: "A scan or fix is already running." } }; };
  await window.openEasy(); await tick(); await tick();
  const m = $(".modal.easy-modal"), apply = [...m.querySelectorAll(".buttons button")].at(-1);
  const [first, covered] = [...m.querySelectorAll(".eitem")];
  check(first.querySelector("input[type=checkbox]")?.checked && !covered.querySelector("input")
        && covered.textContent.includes("The same change as “Crash dumps kept on the disk”") && apply.textContent === "Apply 1 fix",
        "the one it goes with has its tick; it has none, and isn't counted: " + apply.textContent);
  first.querySelector("input").click(); await tick();
  check(apply.disabled && apply.textContent === "Apply", "unticked, nothing is left to apply");
  first.querySelector("input").click(); await tick();
  apply.click(); await tick(); await tick();
  check(bodies.at(-1)?.plan_ids.join() === "c1", "and Apply sends that one's plan: " + JSON.stringify(bodies.at(-1)));
  m.querySelectorAll(".buttons button")[1].click(); await tick();          // Cancel
  routes["POST /api/easy/plan"] = plan0; routes["POST /api/easy/apply"] = apply0; }

// a fix that doesn't cover this machine: "no fix here" in place of the tier, and why in the details
{ const S = window.eval("S");
  const saved = JSON.stringify(S.report.results["tel.location"]);
  Object.assign(S.report.results["tel.location"], { status: "warn", effective_severity: 3, fixable: false,
    no_fix: "GeoClue's settings file isn't there to change." });
  window.setShow("all"); S.open.add("tel.location"); window.renderChecks();
  check(text("#c-tel\\.location .badges").includes("no fix here") && !$("#c-tel\\.location .badge.tier-auto")
        && !$$("#c-tel\\.location .badges button").some(b => b.textContent === "Fix…"),
        "a fix that doesn't cover this machine shows no fix here, not auto: " + text("#c-tel\\.location .badges"));
  check(text("#c-tel\\.location .details .no-fix").includes("GeoClue's settings file"), "and the details say why");
  S.open.delete("tel.location");
  S.report.results["tel.location"] = JSON.parse(saved); window.renderChecks(); }

// what a card says of its fix comes from the catalogue's flags: what it deletes, for how long it can be undone, what
// needs administrator access, what is left to the user. A check with none has the sentences of its tier and scope
{ const S = window.eval("S"), cat = fixture.state.catalogue, base = results["tel.location"];
  const esc = (id) => `#c-${id.replace(".", "\\.")}`;
  // the row and its details of one check, found and (unless said otherwise) fixable here
  const card = async (id, over = {}) => {
    const had = S.report.results[id];
    S.report.results[id] = { ...base, id, status: "fail", effective_severity: 5, uncertain_on: [], needs_admin: false, fixable: true, ...over };
    window.setShow("all"); S.open.clear(); S.open.add(id); window.renderChecks(); await tick();
    const badges = $$(`${esc(id)} .badges .badge`).map(b => ({ word: b.textContent, title: b.title, cls: b.className }));
    const out = { words: badges.map(b => b.word), tier: badges.at(-1)?.title, admin: badges.find(b => b.word === "needs admin"),
                  about: text(`${esc(id)} .about-check`), badges, button: $(`${esc(id)} .badges button.primary`)?.title || "" };
    S.open.delete(id);
    if (had) S.report.results[id] = had; else delete S.report.results[id];
    return out; };
  const flagged = (f) => cat.filter(f).map(sp => sp.id);
  const wrong = async (ids, ok, over) => { const bad = [];
    for (const id of ids) { const c = await card(id, over); if (!ok(c)) bad.push(`${id}: ${c.words.join("|")} / ${c.about}`); }
    return bad; };
  const asYou = "Checked as you; the fix needs administrator access";
  const TIER = window.eval("TIER_TITLE"), SCOPE = window.eval("SCOPE_TITLE");         // for a check with no flag

  // deletions: never "can be undone" without saying what can't
  const only = flagged(sp => sp.deletes === "only"), also = flagged(sp => sp.deletes === "also");
  check(only.length && also.length, `the catalogue says what deletes: ${only.length} only, ${also.length} also`);
  let bad = await wrong(only, c => c.tier === "Can be cleaned after one confirmation; what it deletes can't be brought back"
    && c.about.includes(c.tier) && !c.about.includes("undone"));
  check(!bad.length, "a fix that only deletes doesn't say it can be undone: " + bad.join("; "));
  bad = await wrong(also, c => c.tier === "Can be fixed after one confirmation. What it changes can be undone; what it deletes can't"
    && c.about.includes(c.tier));
  check(!bad.length, "one that also deletes says which half can be undone: " + bad.join("; "));
  const hosts = await card("auth.ssh_known_hosts_plain", { fix_undo_days: 7 });
  check(hosts.tier === "Can be fixed after one confirmation, and undone for 7 days" && hosts.about.includes(hosts.tier),
        "a fix whose backup is kept for a while says for how long: " + hosts.about);
  const setting = await card("auth.ssh_known_hosts_plain");
  check(setting.tier === TIER.auto && !setting.about.includes("7 days"),
        "the same check's fix where it only changes a setting has no such limit: " + setting.about);
  const fine = await card("auth.ssh_known_hosts_plain", { status: "pass", fixable: false });
  check(fine.tier === TIER.auto && !fine.about.includes("7 days"), "and with no plan to go by, nothing is said of one: " + fine.about);

  // administrator access: the scope says how the check runs, not what its fix needs
  const guides = flagged(sp => sp.scope === "user" && sp.tier === "guided" && sp.root_fixes === "all");
  bad = await wrong(guides, c => c.admin?.title.startsWith(asYou) && c.admin.cls.includes("scope-system") && c.about.includes(asYou));
  check(guides.length && !bad.length, "a guide that only changes things as root is marked needs admin: " + bad.join("; "));
  const some = flagged(sp => sp.scope === "user" && sp.tier === "guided" && sp.root_fixes === "some");
  bad = await wrong(some, c => !c.admin && c.about.includes("Runs as you; some of its fixes need administrator access"));
  check(some.length && !bad.length, "one with steps of both kinds says so, without the badge: " + bad.join("; "));
  const oneStep = flagged(sp => sp.scope === "user" && sp.tier === "auto" && sp.root_fixes);
  bad = await wrong(oneStep, c => c.admin?.title === asYou && c.about.includes(asYou), { fix_root: true });
  check(oneStep.length && !bad.length, "a one-step fix planned as root on this machine is marked: " + bad.join("; "));
  bad = await wrong(oneStep, c => !c.admin && c.about.includes(SCOPE.user) && !c.about.includes("administrator access"));
  check(!bad.length, "and one that needs none here isn't: " + bad.join("; "));
  bad = await wrong(flagged(sp => sp.scope === "user" && sp.tier === "auto" && sp.root_fixes === "some"),
    c => !c.admin && c.about.includes("Checked as you; the fix may need administrator access"), { status: "pass", fixable: false });
  check(!bad.length, "with no plan to go by, it says the fix may need it: " + bad.join("; "));
  const none = await card("tel.location", { fixable: false, no_fix: "GeoClue's settings file isn't there to change." });
  check(!none.admin && !none.about.includes("the fix"), "nor is one with no fix here: " + none.words.join("|"));
  // what a check that runs as you reads, where only an administrator may: said whatever its fix needs
  const reads = flagged(sp => sp.root_reads), of = (id) => cat.find(sp => sp.id === id).root_reads;
  bad = await wrong(reads, c => c.about.includes("may need administrator access") && !c.about.includes("Runs as you. Runs"));
  check(reads.length >= 7 && !bad.length, "a check that may read as an administrator says what: " + bad.join("; "));
  const boot = await card("enc.boot_no_secureboot"), exposed = await card("net.exposed_services"), login = await card("auth.autologin");
  check(boot.about.includes(`Runs as you. Reading ${of("enc.boot_no_secureboot")} may need administrator access.`) && !boot.admin,
        "beside that it runs as you: " + boot.about);
  check(exposed.about.includes(`Runs as you; some of its fixes need administrator access. Reading ${of("net.exposed_services")} may need administrator access too`)
        && !exposed.admin, "or that some of its fixes need it: " + exposed.about);
  check(login.admin?.title === `${asYou}. Reading ${of("auth.autologin")} may need administrator access too` && login.about.includes(login.admin.title),
        "or that all do: " + login.about);
  check(!(await card("enc.trash")).about.includes("Reading"), "and one that reads only your files doesn't");
  const dmesg = await card("kern.dmesg_restrict", { fix_root: true });
  check(dmesg.tier === "Can be fixed after one confirmation, with administrator access, and undone from History"
        && dmesg.words.filter(w => w === "needs admin").length === 1, "a check that runs as root has the one badge: " + dmesg.words.join("|"));

  // guides that only explain
  const byHand = flagged(sp => sp.by_hand);
  bad = await wrong(byHand, c => c.words.at(-1) === "instructions" && c.tier === "Step-by-step instructions. You make these changes yourself"
    && c.about.includes(c.tier) && c.button.includes("you make the changes yourself") && !c.about.includes("applied one at a time"));
  check(byHand.length && !bad.length, "a guide that changes nothing itself reads as instructions: " + bad.join("; "));

  // no flags: the sentences of its tier and scope, and no badge for a fix that needs nothing
  const plain = (sp) => !sp.deletes && !sp.undo_days && !sp.root_fixes && !sp.by_hand && !sp.root_reads && sp.scope === "user";
  const autos = flagged(sp => plain(sp) && sp.tier === "auto"), stepwise = flagged(sp => plain(sp) && sp.tier === "guided");
  bad = [...await wrong(autos.slice(0, 5), c => c.tier === TIER.auto && c.about.includes(SCOPE.user) && !c.admin),
         ...await wrong(stepwise.slice(0, 5), c => c.tier === TIER.guided && c.words.at(-1) === "step by step" && !c.admin)];
  check(autos.length && stepwise.length && !bad.length, "a check with no flag keeps its tier's sentence: " + bad.join("; "));

  S.state.dev = true;
  const dev = await card(guides[0]);
  check(dev.words.includes("user") && dev.words.includes("root fix") && dev.words.at(-1) === "guided",
        "developer mode shows the scope and the fix's side by side: " + dev.words.join("|"));
  S.state.dev = false; window.renderChecks(); await tick(); }

// the message after a fix never offers to revert what it deleted
{ const step = (o) => ({ kind: "kconfig", text: "x", reversible: true, irreversible: false, needs_root: false, ...o });
  const gone = step({ kind: "delete", reversible: false, irreversible: true });
  const hint = (...steps) => window.eval("revertHint")({ steps });
  check(hint(step()) === " Revert it from History if you need to.", "a change that can be reverted says so");
  check(hint(step(), gone) === " What it changed can be reverted from History; what it deleted can't.", "beside a deletion, it says which half");
  check(hint(gone) === "" && hint(step({ kind: "command" })) === "", "and only a deletion, or only a command, offers nothing");
  const had = routes["POST /api/fix/apply"], plan0 = routes["POST /api/fix/desk.zeitgeist/plan"];
  routes["POST /api/fix/desk.zeitgeist/plan"] = () => ({ plan: { id: "pz", check_id: "desk.zeitgeist", title: "Stop the activity log and delete it",
    blockers: [], side_effects: [], needs_root: false, steps: [step({ text: "Stop it" }), { ...gone, text: "Delete it" }] }, dry_run: "", result: null });
  routes["POST /api/fix/apply"] = () => ({ ok: true, entry_id: "uz", entry: null, applied: [] });
  await window.openFix({ id: "desk.zeitgeist" }); await tick();
  const m = $$(".modal").at(-1);
  m.querySelector("label.confirm input").click(); await tick();
  [...m.querySelectorAll(".buttons button")].at(-1).click(); await tick(); await tick();
  check($$("#toasts .toast").at(-1)?.textContent
        === "Done: Stop the activity log and delete it. What it changed can be reverted from History; what it deleted can't.",
        "a fix applied that also deleted: " + $$("#toasts .toast").at(-1)?.textContent);
  while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
  if (plan0) routes["POST /api/fix/desk.zeitgeist/plan"] = plan0; else delete routes["POST /api/fix/desk.zeitgeist/plan"];
  if (had) routes["POST /api/fix/apply"] = had; else delete routes["POST /api/fix/apply"]; }

// a related chip that names a set-up opens the Tools panel
window.reveal("desk.file_manager_actions"); await tick(); await tick();
check($$(".modal .toolcard").length === TOOL_COUNT, "revealing a set-up opens the Tools panel");
while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }

// a warning is a Risk, a failure a Problem: plain words, the severity alone coloured; at one severity problems come first
{ const S = window.eval("S");
  const saved = JSON.stringify(S.report.results["net.dns_unencrypted"]);
  Object.assign(S.report.results["net.dns_unencrypted"], { status: "warn", as_warning: true });    // 3, as net.firewall_off
  window.setShow("all"); S.open.clear(); S.open.add("net.dns_unencrypted"); window.renderChecks(); await tick();
  const ids = $$("#checks-list .citem").map(e => e.id.slice(2));
  check(text("#c-net\\.dns_unencrypted .sevcol .status") === "Risk" && text("#c-net\\.firewall_off .sevcol .status") === "Problem",
        "a warning reads Risk and a failure Problem");
  check(ids.indexOf("net.firewall_off") < ids.indexOf("net.dns_unencrypted"), "at the same severity the problem comes before the risk");
  check($("#c-net\\.dns_unencrypted .sevcol .sev").title.includes("a risk, rated 2 below the problem"), "the severity's tooltip says why a risk is lower");
  check(text("#c-net\\.dns_unencrypted .details").includes("A risk, not a confirmed problem"), "and so do the details");
  S.open.delete("net.dns_unencrypted"); S.report.results["net.dns_unencrypted"] = JSON.parse(saved); window.renderChecks(); await tick(); }

// the user sees checks by their titles; ids (enc.fde_missing) only in developer mode
{ const S = window.eval("S");
  window.setShow("all"); S.open.clear(); window.renderChecks(); await tick();
  check($$("#checks-list .citem").length > 0 && !$$("#checks-list .citem .id").length, "no row shows a check's id outside developer mode");
  check(!$$("#context-list .ctx .key").length, "the context pane shows no raw key outside developer mode");
  const spec = fixture.state.catalogue.find(sp => sp.related.length && sp.modifiers.length && results[sp.id]);
  S.open.add(spec.id); window.renderChecks(); await tick();
  const row = `#c-${spec.id.replace(".", "\\.")}`;
  const chips = $$(`${row} .details .related .chip`).map(c => c.textContent);
  check(chips.length === spec.related.length && chips.every((t, i) => t === checkTitleOf(spec.related[i]) && !/^[a-z]+\.[a-z_]+$/.test(t)),
        "related checks are chips with their titles: " + chips.join(" | "));
  const mods = $$(`${row} .details .mods li`);
  check(mods.length === spec.modifiers.length && !$$(`${row} .details .mods code`).length
        && mods.every((li, i) => li.textContent.includes(spec.modifiers[i].when_text)), "a modifier's condition is shown in words, not as an expression");
  S.state.dev = true; window.renderChecks(); window.renderContext(); await tick();
  check($$("#checks-list .citem .id").length > 0 && $$(`${row} .details .mods code`).length > 0 && $$("#context-list .ctx .key").length > 0,
        "developer mode shows the ids, the expressions and the keys");
  S.state.dev = false; S.open.delete(spec.id); window.renderChecks(); window.renderContext(); await tick(); }

// a check's row and its chips are for the keyboard and a screen reader too: the row's titles are its button (Enter or
// Space opens and closes its details, and the focus stays on it as the list is drawn anew), and a chip is a button that
// shows its check, the focus going with it
{ const S = window.eval("S"), doc = window.document, na0 = $("#show-na").checked, show0 = S.show;
  const press = (el, key, code, keyCode) => { const e = new window.KeyboardEvent("keydown", { key, code, keyCode, bubbles: true,
                                                                                              cancelable: true });
                                              el.dispatchEvent(e); return e; };
  const own = (id) => $(`#c-${id.replace(".", "\\.")} .row [role=button]`);
  const opened = () => !!$("#c-tel\\.location .details");
  window.setShow("all"); S.open.clear(); window.renderChecks(); await tick();
  check(own("tel.location")?.getAttribute("tabindex") === "0" && own("tel.location").getAttribute("aria-expanded") === "false"
        && own("tel.location").textContent.startsWith(checkTitleOf("tel.location"))
        && doc.getElementById(own("tel.location").getAttribute("aria-describedby"))?.textContent.startsWith("Problem"),
        "a row's titles are its button, collapsed, read out with its status and severity");
  own("tel.location").focus();
  check(press(own("tel.location"), "Enter", "Enter", 13).defaultPrevented && opened()
        && own("tel.location").getAttribute("aria-expanded") === "true" && doc.activeElement === own("tel.location"),
        "Enter opens its details, and the focus is on the row's button as the list is drawn anew");
  check(press(doc.activeElement, " ", "Space", 32).defaultPrevented && !opened()
        && own("tel.location").getAttribute("aria-expanded") === "false" && doc.activeElement === own("tel.location"),
        "Space closes them, the page not scrolled");
  press(doc.activeElement, "Unidentified", "Space", 32);
  check(opened() && doc.activeElement === own("tel.location"), "Space is known by its code and number too");
  const fixBtn = $$("#c-tel\\.location .badges button").find(b => b.textContent === "Fix…");
  press(fixBtn, "Enter", "Enter", 13);
  check(opened() && !fixBtn.contains(own("tel.location")) && !own("tel.location").contains(fixBtn),
        "the row's own buttons are beside its button, not in it: their keys don't open or close the row");
  // its related checks: buttons the Tab key reaches, after the row's own; Enter on one (its click) shows that check
  const spec = fixture.state.catalogue.find(sp => sp.related.length && results[sp.id] && results[sp.related[0]]);
  S.open.clear(); S.open.add(spec.id); window.renderChecks(); await tick();
  const row = $(`#c-${spec.id.replace(".", "\\.")}`), chips = [...row.querySelectorAll(".details .related .chip")];
  const order = window.modalFocusables(row);
  check(chips.length === spec.related.length && chips.every(c => c.tagName === "BUTTON" && order.includes(c))
        && order[0] === own(spec.id), "related checks are buttons, reached by Tab after the row's own button");
  chips[0].focus(); chips[0].click(); await tick();
  const target = spec.related[0];
  check(S.open.has(target) && own(target)?.getAttribute("aria-expanded") === "true" && doc.activeElement === own(target),
        "a chip shows its check, opened, and the focus goes with it");
  // what changed since the last scan: buttons too
  const fresh = Object.keys(results).find(k => results[k].is_finding && !fixture.state.accepted[k]);
  S.report.changes = { previous: 1790000000, new: [fresh], resolved: [], changed: [{ id: fresh, from: 2, to: 5 }],
                       new_items: { "tel.location": ["~/.config/autostart/x.desktop"] } };
  window.renderChecks(); await tick();
  const changeChips = $$(".report .changes .chip");
  check(changeChips.length === 3 && changeChips.every(c => c.tagName === "BUTTON"), "the chips of what changed are buttons");
  changeChips[0].focus(); changeChips[0].click(); await tick();
  check(doc.activeElement === own(fresh), "and one takes the focus to its check");
  delete S.report.changes;
  S.open.clear(); $("#show-na").checked = na0; window.setShow(show0); await tick();
  doc.activeElement?.blur(); }

// closing a Fix…, Guide… or How to… dialog opened from a row puts the focus back on that row's button, though the list
// behind was drawn anew: as the plan re-checked the row before the dialog opened, and as a fix or a step applied
// re-checks it while it is open
{ const S = window.eval("S"), doc = window.document, show0 = S.show;
  const esc = () => doc.activeElement.dispatchEvent(new window.KeyboardEvent("keydown", { key: "Escape", code: "Escape",
                                                                                         keyCode: 27, bubbles: true, cancelable: true }));
  const result0 = { ...S.report.results["enc.boot_no_secureboot"] };
  S.report.results["enc.boot_no_secureboot"].how_to = true;
  routes["POST /api/fix/tel.location/plan"] = () => ({ dry_run: "", result: S.report.results["tel.location"], plan: { id: "pl",
    check_id: "tel.location", title: "Turn off location services", blockers: [], side_effects: [], needs_root: false,
    steps: [{ kind: "gsettings", text: "gsettings set org.gnome.system.location enabled false", reversible: true,
              irreversible: false, needs_root: false }] } });
  for (const id of ["kern.ptrace_scope", "enc.boot_no_secureboot"]) {
    routes[`POST /api/fix/${id}/plan`] = () => ({ dry_run: "", result: S.report.results[id],
      guide: { check_id: id, title: "Step by step", intro: "", advice: id === "enc.boot_no_secureboot", steps: [] } });
  }
  window.setShow("all"); S.open.clear(); window.renderChecks(); await tick();
  for (const [id, label] of [["tel.location", "Fix…"], ["kern.ptrace_scope", "Guide…"], ["enc.boot_no_secureboot", "How to…"]]) {
    const button = () => $$(`#c-${id.replace(".", "\\.")} .badges button`).find(b => b.textContent === label);
    const clicked = button();
    clicked.focus(); clicked.click(); await tick(); await tick();
    // the list was drawn again as the plan re-checked the row: in place now, so the button is the same one
    check($$(".modal").length === 1 && clicked.isConnected && button() === clicked,
          `${label}: the list drawn again as its dialog opened keeps the row's button`);
    esc(); await tick();
    check(!$$(".modal").length && doc.activeElement === button(), `closing ${label} puts the focus back on the row's ${label}`);
    button().focus(); button().click(); await tick(); await tick();
    window.renderChecks(); await tick();                 // what applying it does: the row re-checked behind the dialog
    esc(); await tick();
    check(!$$(".modal").length && doc.activeElement === button(),
          `and so it does when the list was drawn anew while ${label}'s dialog was open`);
    delete routes[`POST /api/fix/${id}/plan`];
  }
  S.report.results["enc.boot_no_secureboot"] = result0;
  window.setShow(show0); await tick();
  doc.activeElement?.blur(); }

// started with --browser: the page says what the user's own browser can do with it, at the top, until acknowledged
{ const S = window.eval("S");
  check(!$("#checks-list .notebox.danger"), "no browser warning in the app's window");
  S.state.in_browser = true; window.renderChecks(); await tick();
  const banner = $("#checks-list .notebox.danger");
  check(banner && banner.textContent.includes("browser extension allowed on all sites"), "in the browser, the page says what that exposes");
  banner.querySelector("button").click(); await tick();
  check(!$("#checks-list .notebox.danger"), "acknowledged, it goes for this page");
  S.state.in_browser = false; S.browserNoted = false; window.renderChecks(); await tick(); }

// the app never looks for updates by itself: a copy built more than a few months ago says so at the top, with where the
// latest is and the button that asks
{ const S = window.eval("S");
  const note = () => [...window.document.querySelectorAll("#checks-list .notebox")].find(n => n.textContent.includes("getting old"));
  window.renderChecks(); await tick();
  check(!note(), "a recent copy says nothing about its age");
  S.state.app = { ...S.state.app, days: 130, old: true }; window.renderChecks(); await tick();
  check(note() && note().textContent.includes("built on 12 October 2026, about 4 months ago")
        && note().textContent.includes("never looks for updates by itself") && note().querySelector('a.extlink[href$="/releases"]'),
        "an old copy says when it was built and where the latest is: " + note()?.textContent);
  check([...note().querySelectorAll("button")].some(b => b.textContent === "Check for updates…"),
        "the note offers Check for updates…");
  [...note().querySelectorAll("button")].find(b => b.textContent === "Not now").click(); await tick();
  check(!note(), "Not now puts it away for this page");
  S.state.app = { ...S.state.app, days: 0, old: false }; S.oldCopyNoted = false; window.renderChecks(); await tick(); }

// Check for updates…: opened from the welcome warning (and the old-copy note); nothing is asked until Check now, whose
// host is named first; a newer release is downloaded and verified, then put in place only once confirmed, the exact
// paths and the commands that do the same shown; Restart now starts the new copy and quits through Quit. Not an
// AppImage: how to update instead, nothing contacted. Closing with a verified download not put in place deletes it.
{ const S = window.eval("S");
  const calls_ = [], saved = { get: routes["GET /api/quit"], post: routes["POST /api/quit"] };
  const appimage = "/home/a/Applications/DAPrivacyKit-0.1.0b9-x86_64.AppImage";
  const base = { mode: "appimage", version: "0.1.0b9", path: appimage, problem: "", how: [], commands: [],
    hosts: { check: ["api.github.com"], download: ["github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"] },
    releases: "https://github.com/DigitalArchon/DAPrivacyKit/releases", proxy_vars: [], release: null, compare: null, job: null,
    plan: null, replaced: null, updated: null, in_browser: false };
  const rel = { version: "0.1.0b10", tag: "v0.1.0b10", published: "2026-12-01", name: "DAPrivacyKit-0.1.0b10-x86_64.AppImage",
    size: 41e6, page: "https://github.com/DigitalArchon/DAPrivacyKit/releases/tag/v0.1.0b10" };
  const keep = "/home/a/Applications/.DAPrivacyKit-0.1.0b9-x86_64.AppImage.0.1.0b9.old";
  const staged = "/home/a/Applications/.DAPrivacyKit-update-0123456789abcdef/DAPrivacyKit-0.1.0b10-x86_64.AppImage";
  const plan = { version: "0.1.0b10", from: "0.1.0b9", path: appimage, keep, staged, mode: "0755",
    verdict: { title: "Verified: made by Digital Archon", signer: "Digital Archon", key_name: "Digital Archon Release Signing",
      fingerprint: "3AA5C06133BBC05A4151EA415B5948EB785ED3AF", fingerprint_grouped: "3AA5 C061 33BB C05A 4151  EA41 5B59 48EB 785E D3AF",
      signed_at: 1795000000, notes: [] },
    commands: [`chmod 0755 ${staged}`, `ln ${appimage} ${keep}`, `mv -f ${staged} ${appimage}`],
    check: [`gpg --verify ${staged}.asc ${staged}`, `${staged} --version`], back: [`mv -f ${keep} ${appimage}`] };
  let upd = { ...base }, polls = 0;
  routes["GET /api/update"] = () => { calls_.push("get");
    if (upd.job?.state === "running" && ++polls > 1) upd = { ...upd, job: { ...upd.job, state: "done" }, plan };
    return upd; };
  routes["POST /api/update/check"] = () => { calls_.push("check"); upd = { ...upd, release: rel, compare: "newer" }; return upd; };
  routes["POST /api/update/download"] = () => { calls_.push("download"); polls = 0;
    upd = { ...upd, job: { state: "running", version: "0.1.0b10", phase: "Downloading the AppImage from github.com", done: 20e6,
                           total: 41e6, stopping: false } }; return upd; };
  routes["POST /api/update/replace"] = (body) => { calls_.push("replace:" + body.confirm);
    upd = { ...upd, plan: null, replaced: { path: appimage, keep, from: "0.1.0b9", to: "0.1.0b10", mode: "0755",
                                            back: plan.back, note: "" } }; return upd; };
  routes["POST /api/update/restart"] = () => { calls_.push("restart"); return { started: true }; };
  routes["POST /api/update/discard"] = () => { calls_.push("discard"); upd = { ...upd, plan: null, job: null }; return upd; };
  routes["POST /api/update/stop"] = () => { calls_.push("stop"); return upd; };
  routes["GET /api/quit"] = () => { calls_.push("quit?"); return { left_open: [] }; };
  routes["POST /api/quit"] = () => { calls_.push("quit"); return { ok: true }; };
  const top = () => $$("#modal-root .modal").at(-1);
  const btn = (label) => [...(top()?.querySelectorAll("button") || [])].find(b => b.textContent === label);
  const wait = () => new Promise(r => setTimeout(r, 800));
  S.state.can_quit = false;
  window.openWelcome(); await tick();
  const fromWelcome = [...$(".modal.welcome").querySelectorAll("button")].find(b => b.textContent === "Check for updates…");
  check(!!fromWelcome, "the welcome warning, beside the version, offers Check for updates…");
  fromWelcome.click(); await tick(); await tick();
  check(top()?.querySelector("h2")?.textContent === "Check for updates" && top().getAttribute("role") === "dialog",
        "it opens a dialog of its own, on top");
  check(top().textContent.includes("api.github.com") && top().textContent.includes("never asks by itself")
        && top().textContent.includes(appimage) && calls_.join() === "get", "it names the host before asking anything: " + calls_);
  btn("Check now").click(); await tick(); await tick();
  check(calls_.includes("check") && top().textContent.includes("DA Privacy Kit 0.1.0b10 is out")
        && top().textContent.includes("release-assets.githubusercontent.com") && top().textContent.includes("41.0 MB")
        && !!btn("Download and verify"), "a newer release: what the download contacts, before it starts");
  btn("Download and verify").click(); await tick(); await tick();
  check(top().textContent.includes("Downloading the AppImage from github.com") && !!btn("Stop") && top().querySelector(".obar"),
        "the download's progress, with Stop");
  { const stop = btn("Stop");                        // drawn in place as it polls: the same Stop, so a press on it lands
    await new Promise(r => setTimeout(r, 800));
    check(!btn("Stop") || btn("Stop") === stop, "the update's Stop is the same button as its progress is drawn again"); }
  await wait(); await wait();
  check(top().textContent.includes("Verified: made by Digital Archon") && top().textContent.includes("3AA5 C061 33BB C05A 4151")
        && top().textContent.includes("The file itself says it is version 0.1.0b10"), "the verdict, with the key and the version inside");
  check(top().textContent.includes("Replace this copy?") && top().textContent.includes(keep) && top().textContent.includes(staged)
        && [...top().querySelectorAll(".cmds code")].map(c => c.textContent).join("\n").includes(`mv -f ${staged} ${appimage}`)
        && [...top().querySelectorAll(".cmds code")].some(c => c.textContent === `mv -f ${keep} ${appimage}`),
        "the confirm step shows the exact paths, the commands that do the same, and the way back");
  check(!calls_.some(c => c.startsWith("replace")), "nothing is replaced before the user says so");
  btn("Replace this copy").click(); await tick(); await tick();
  check(calls_.includes("replace:true") && top().textContent.includes(`Done: ${appimage} is version 0.1.0b10 now`)
        && !!btn("Restart now") && !!btn("Later"), "replaced: Restart now or Later");
  btn("Restart now").click(); await tick(); await tick(); await tick();
  check(calls_.includes("restart") && calls_.indexOf("quit") > calls_.indexOf("restart"),
        "Restart now starts the new copy, then quits this one through Quit: " + calls_);
  check(!calls_.includes("discard") && !$$(".modal").some(m => m.querySelector("h2")?.textContent === "Check for updates"),
        "the dialog closed, and nothing was discarded after the replacement");
  while ($$(".modal").length) { $$(".modal").at(-1).querySelector(".buttons button:last-child").click(); await tick(); }
  // a verified download, its dialog closed without replacing: deleted
  upd = { ...base, release: rel, compare: "newer", plan }; calls_.length = 0;
  window.openUpdate(); await tick(); await tick();
  check(!!btn("Discard the download") && !!btn("Replace this copy"), "a verified download waits for the user's choice");
  top().querySelector(".buttons button").click(); await tick();
  check(calls_.includes("discard"), "closing the dialog deletes a download not put in place");
  // not an AppImage: how to update it instead, and nothing to click that would go online
  upd = { ...base, mode: "source", path: null, how: ["It runs from a source tree, /src: update it with git there."],
          commands: ["git -C /src pull --ff-only"] }; calls_.length = 0;
  S.state.app = { ...S.state.app, days: 130, old: true }; S.oldCopyNoted = false; window.renderChecks(); await tick();
  [...$$("#checks-list .notebox button")].find(b => b.textContent === "Check for updates…").click(); await tick(); await tick();
  check(top().textContent.includes("update it with git there") && top().textContent.includes("git -C /src pull --ff-only")
        && top().textContent.includes("Nothing was contacted") && !btn("Check now") && calls_.join() === "get",
        "a source tree says how to update it, and nothing is asked: " + calls_);
  top().querySelector(".buttons button").click(); await tick();
  check(!calls_.includes("discard") && !calls_.includes("stop"), "closing it tells the server nothing");
  S.state.app = { ...S.state.app, days: 0, old: false }; S.oldCopyNoted = false; window.renderChecks(); await tick();
  routes["GET /api/quit"] = saved.get; routes["POST /api/quit"] = saved.post; }

// dialogs for the keyboard and a screen reader: announced as dialogs, the focus inside and kept there, Escape closes
// the one on top (not a sticky one), and the focus goes back to where it was
{ const doc = window.document;
  const key = (k, shiftKey = false) => { const e = new window.KeyboardEvent("keydown", { key: k, shiftKey, bubbles: true, cancelable: true });
                                         (doc.activeElement || doc.body).dispatchEvent(e); return e; };
  const dialogs = () => $$("#modal-root .overlay .modal");
  for (const d of dialogs()) d.parentElement.remove();
  await tick();
  check(!$("#topbar").hasAttribute("inert"), "with no dialog open, the page can be reached");
  const opener = $("#history-btn");
  opener.focus();
  const field = doc.createElement("input");
  const m = window.modal({ title: "A question", body: [doc.createTextNode("Text. "), field],
                           buttons: [{ label: "No" }, { label: "Yes", kind: "primary" }] });
  const box = m.box, buttons = [...box.querySelectorAll(".buttons button")];
  check(box.getAttribute("role") === "dialog" && box.getAttribute("aria-modal") === "true"
        && doc.getElementById(box.getAttribute("aria-labelledby"))?.textContent === "A question",
        "a dialog says it is one, named by its title");
  check(doc.activeElement === box, "opening it moves the focus into it");
  check($("#topbar").hasAttribute("inert") && $("#workspace").hasAttribute("inert") && !$("#toasts").hasAttribute("inert")
        && !$("#modal-root").hasAttribute("inert"), "what is behind it can't be reached; toasts and the dialog can");
  check(key("Tab").defaultPrevented && doc.activeElement === field, "Tab goes to its first control");
  buttons.at(-1).focus();
  check(key("Tab").defaultPrevented && doc.activeElement === field, "Tab on the last control goes round to the first");
  check(key("Tab", true).defaultPrevented && doc.activeElement === buttons.at(-1), "Shift+Tab on the first goes round to the last");
  // WebKitGTK names Shift+Tab "Unidentified": it is known by its code and number (seen in the app's window on KDE)
  field.focus();
  const webkit = new window.KeyboardEvent("keydown", { key: "Unidentified", code: "Tab", keyCode: 9, shiftKey: true, bubbles: true, cancelable: true });
  field.dispatchEvent(webkit);
  check(webkit.defaultPrevented && doc.activeElement === buttons.at(-1), "Shift+Tab as WebKitGTK sends it goes round too");
  field.focus();
  check(!key("Tab").defaultPrevented, "in between, Tab is the browser's own");
  // a second dialog on top: Escape closes that one only, and the focus returns to the first
  buttons[0].focus();
  const top = window.modal({ title: "Sure?", body: "Really.", buttons: [{ label: "OK" }] });
  check(dialogs().length === 2 && box.parentElement.hasAttribute("inert") && !top.box.parentElement.hasAttribute("inert"),
        "a dialog under another is out of reach too");
  key("Escape"); await tick();
  check(dialogs().length === 1 && dialogs()[0] === box && !box.parentElement.hasAttribute("inert") && doc.activeElement === buttons[0],
        "Escape closes the dialog on top, and the focus goes back to the button that opened it");
  key("Escape"); await tick();
  check(dialogs().length === 0 && doc.activeElement === opener && !$("#topbar").hasAttribute("inert"),
        "Escape closes it; the focus is back on the page's button and the page can be reached again");
  // a sticky dialog (the welcome warning) is closed by its own buttons only
  const sticky = window.modal({ title: "Read this", body: "Important.", sticky: true, buttons: [{ label: "I understand" }] });
  key("Escape"); await tick();
  check(dialogs().length === 1, "Escape doesn't close a dialog that must be answered");
  sticky.box.querySelector(".buttons button").click(); await tick();
  check(dialogs().length === 0 && !$("#workspace").hasAttribute("inert"), "its button does");
  // one taken off the page some other way doesn't leave the page out of reach
  const gone = window.modal({ title: "Gone", body: "x" });
  gone.box.parentElement.remove(); await tick();
  check(!$("#topbar").hasAttribute("inert"), "a dialog removed without closing leaves the page reachable");
  window.toast("Saved.", "ok", 50); window.toast("It failed.", "error", 50);
  check($("#toasts .toast.ok")?.getAttribute("role") === "status" && $("#toasts .toast.error")?.getAttribute("role") === "alert",
        "toasts are read out: an error at once");
  check($("#status").getAttribute("role") === "status", "and so is the status bar, a scan's outcome among what it says");
  await new Promise(r => setTimeout(r, 80)); }

// Escape closes a panel as its Close button does: what it follows is let go, the server is told to forget a listing of
// deleted file names, and the Tools panel behind is brought up to date (the 2026-11-04 review: they went on behind it)
{ const doc = window.document;
  const esc = () => (doc.activeElement || doc.body).dispatchEvent(new window.KeyboardEvent("keydown",
    { key: "Escape", code: "Escape", keyCode: 27, bubbles: true, cancelable: true }));
  const closedAt = {};                 // each panel's polling route: how many requests had been made when it was closed
  const shut = async (route) => { esc(); await tick(); closedAt[route] = calls.length; };
  let toolsReloads = 0;
  const namesJob = routes["GET /api/tools/names/job"], namesClean = routes["GET /api/tools/names/clean"];
  routes["GET /api/tools/names/job"] = () => ({ job: { state: "running", phase: "Reading the journal", done: 1, total: 4 } });
  await window.openNames(); await tick();
  [...$$(".modal").at(-1).querySelectorAll("button")].find(b => b.textContent === "Find them").click(); await tick(); await tick();
  const forgets = namesCalls.filter(c => c === "forget").length;
  check(text(".modal .trim-progress").includes("Reading the journal"), "(Deleted file names is listing them)");
  esc(); await tick();
  // what a listing finds is kept nowhere, so closing it while it lists, or once it has listed, asks first
  const question = $$(".modal").at(-1);
  check($$(".modal").length === 2 && question.textContent.includes("Stop finding the names?")
        && namesCalls.filter(c => c === "forget").length === forgets, "Escape while it lists asks first, and forgets nothing yet");
  [...question.querySelectorAll(".buttons button")].find(b => b.textContent === "Stop and close").click(); await tick();
  closedAt["GET /api/tools/names/job"] = calls.length;
  check(!$$(".modal").length && namesCalls.filter(c => c === "forget").length === forgets + 1,
        "Stop and close closes Deleted file names, and the server is told to forget the listing");
  routes["GET /api/tools/names/clean"] = () => ({ job: { state: "running", steps: [{ label: "Rebuilding ~/Documents", state: "running" }] } });
  await window.openNamesPlan("/", ["Documents"], () => {}); await tick();
  $$(".modal").at(-1).querySelector("label.confirm input").click();
  [...$$(".modal").at(-1).querySelectorAll(".buttons button")].at(-1).click(); await tick(); await tick();
  check(text(".modal .trim-steps").includes("Rebuilding ~/Documents"), "(a clean-up is running)");
  await shut("GET /api/tools/names/clean");
  routes["POST /api/tools/trim/start"]({ mount: "/" });
  await window.openTrim(); await tick();
  check(!!$(".modal .trim-progress"), "(the TRIM test is running)");
  await shut("GET /api/tools/trim");
  routes["POST /api/tools/keeps/start"]({ app: "foo.desktop" });
  await window.openKeeps(); await tick();
  check(text(".modal .activity").includes("Watching Foo"), "(an app is being watched)");
  await shut("GET /api/tools/keeps");
  routes["POST /api/tools/trial/start"]({ network: "off", nested: false, gpu: false, sound: false });
  await window.openTrial(() => { toolsReloads++; }); await tick();
  check(text(".modal .trial").includes("is running in its sandbox"), "(a trial is running)");
  await shut("GET /api/tools/trial/status");
  check(toolsReloads === 1, "closing Try an app with Escape brings the Tools panel up to date");
  browserJob = { state: "running", name: "Tor Browser", phase: "Downloading the archive", done: 1, total: 10, stopping: false };
  await window.openBrowserTool(() => { toolsReloads++; }); await tick();
  await shut("GET /api/tools/browser");
  check(toolsReloads === 2, "and so does closing the browser panel with it");
  await window.openBoxes(); await tick();
  check($$(".modal .box-card button.primary")[0]?.textContent === "Running", "(a Box is running)");
  await shut("GET /api/tools/boxes");
  await new Promise(r => setTimeout(r, 3300));       // longer than any of them waits between two requests
  const asked = Object.entries(closedAt).filter(([route, n]) => calls.slice(n).includes(route)).map(([route]) => route);
  check(!$$(".modal").length && !asked.length, "and none of them asks the server for anything once closed: " + asked.join(", "));
  routes["GET /api/tools/names/job"] = namesJob; routes["GET /api/tools/names/clean"] = namesClean;
  trimJob = null; keepsJob = null; trialNow = null; browserJob = null; }

// Deleted file names: a start the server refuses (an app being watched) leaves Find them to try again, and a listing
// that ended without its list says why above the start
{ const start0 = routes["POST /api/tools/names/start"], job0 = routes["GET /api/tools/names/job"];
  routes["POST /api/tools/names/start"] = () => ({ __status: 409, data: { error: "An app is being watched (What does this app keep?): "
    + "end the watch first." } });
  await window.openNames(); await tick();
  const find = () => [...$$(".modal").at(-1).querySelectorAll("button")].find(b => b.textContent === "Find them");
  find().click(); await tick(); await tick();
  check(find() && !find().disabled && $$("#toasts .toast").at(-1)?.textContent.startsWith("An app is being watched"),
        "a start the server refuses leaves Find them, to try again");
  routes["POST /api/tools/names/start"] = start0;
  routes["GET /api/tools/names/job"] = () => ({ __status: 500, data: { error: "The helper stopped." } });
  find().click(); await tick(); await tick(); await tick();
  check(text(".modal .names .warnbox.bad") === "The helper stopped." && find() && !find().disabled,
        "a listing that couldn't be followed says why, with the start under it");
  routes["GET /api/tools/names/job"] = () => ({ job: null });
  find().click(); await tick(); await tick(); await tick();
  check(text(".modal .names").includes("Nothing to show: it was stopped.") && find() && !find().disabled,
        "and so does one that was stopped");
  routes["GET /api/tools/names/job"] = job0;
  $$(".modal").at(-1).querySelector(".buttons button").click(); await tick(); }

// a box "Before you start" in the browser panel goes once its guide has been applied and closed, and the panel's poll
// draws it again when it comes back (the 2026-11-04 review: it stayed, as the panel was never drawn again)
{ routes["POST /api/fix/desk.thumbnails/plan"] = () => ({ guide: { check_id: "desk.thumbnails", title: "Thumbnails", intro: "", steps: [
    { title: "Keep them in memory", text: "", commands: [], side_effects: [], done: !!toolBodies.thumbnails, inputs: [], options: [
      { label: "In memory", detail: "", recommended: true, dry_run: "", plan: { id: "th1", check_id: "desk.thumbnails",
        title: "Thumbnails in memory", blockers: [], side_effects: [], needs_root: false, irreversible_files: 0,
        steps: [{ kind: "mount", text: "Keep ~/.cache/thumbnails in memory", reversible: true, irreversible: false, needs_root: false }] } }] }] },
    dry_run: "", result: null });
  routes["POST /api/fix/apply"] = () => { toolBodies.thumbnails = true; return { ok: true, entry_id: null, entry: null, undone: [] }; };
  await window.openBrowserTool(); await tick(); await tick();
  const onDisk = () => text(".modal .browser-tool").includes("thumbnails are kept on the disk");
  check(onDisk(), "(the browser panel says thumbnails are kept on the disk)");
  $$(".modal .browser-tool button").find(b => b.textContent === "Keep thumbnails in memory…").click(); await tick(); await tick();
  $$(".modal").at(-1).querySelector(".gactions button").click(); await tick(); await tick();
  [...$$(".modal").at(-1).querySelectorAll(".buttons button")].at(-1).click(); await tick(); await tick();     // the guide's Close
  check($$(".modal").length === 1 && !onDisk(), "applied and closed, the guide's box goes from the browser panel");
  toolBodies.thumbnails = false;                         // back on the disk, by another way than this panel
  await new Promise(r => setTimeout(r, 2300));
  check(onDisk(), "and the panel's poll draws it again when it comes back");
  $$(".modal").at(-1).querySelector(".buttons button").click(); await tick();
  delete routes["POST /api/fix/desk.thumbnails/plan"]; delete routes["POST /api/fix/apply"]; }

// Before you travel: a row fixed from the checklist says done once the fix is closed, without Check again
{ const S = window.eval("S"), id = travelIds[0], r0 = S.report.results[id], spec = S.state.catalogue.find(s => s.id === id), tier0 = spec.tier;
  spec.tier = "auto";
  S.report.results[id] = { ...r0, status: "fail", effective_severity: 5, fixable: true };
  routes[`POST /api/fix/${id}/plan`] = () => ({ plan: { id: "tr1", check_id: id, title: "Fix it", blockers: [], side_effects: [],
    needs_root: false, steps: [{ kind: "setting", text: "a → b", reversible: true, irreversible: false, needs_root: false }] },
    dry_run: "", result: null });
  routes["POST /api/fix/apply"] = () => ({ ok: true, entry_id: null, entry: null, undone: [],
                                           result: { ...r0, status: "pass", effective_severity: 5 } });
  await window.openTravel(); await tick(); await tick();
  const row = () => $$(".modal .travel .trow")[0];
  check(row().classList.contains("todo"), "(a problem on the checklist is to do)");
  row().querySelector("button.primary").click(); await tick(); await tick();
  [...$$(".modal").at(-1).querySelectorAll(".buttons button")].at(-1).click(); await tick(); await tick(); await tick();   // Apply
  check($$(".modal").length === 1 && row().classList.contains("done"), "a row fixed from the checklist says done once the fix is closed");
  $$(".modal").at(-1).querySelectorAll(".buttons button")[1].click(); await tick();
  spec.tier = tier0; S.report.results[id] = r0;
  delete routes[`POST /api/fix/${id}/plan`]; delete routes["POST /api/fix/apply"]; }

// the Tools panel's set-ups: one set up from its guide shows so once the guide is closed
{ const S = window.eval("S"), f0 = S.report.results["desk.file_manager_actions"];
  routes["POST /api/fix/desk.file_manager_actions/plan"] = () => ({ guide: { check_id: "desk.file_manager_actions",
    title: "Right-click entries", intro: "", steps: [] }, dry_run: "", result: { ...f0, status: "pass", summary: "Set up in Nemo." } });
  await window.openTools(); await tick(); await tick();
  $(".modal .feature button").click(); await tick(); await tick();
  [...$$(".modal").at(-1).querySelectorAll(".buttons button")].at(-1).click(); await tick(); await tick();     // the guide's Close
  check($$(".modal").length === 1 && text(".modal .feature").includes("Set up in Nemo.") && $(".modal .feature button")?.textContent === "Review…",
        "a set-up done from its guide shows so in the Tools panel once the guide is closed: " + text(".modal .feature").slice(0, 80));
  $$(".modal").at(-1).querySelector(".buttons button").click(); await tick();
  S.report.results["desk.file_manager_actions"] = f0;
  delete routes["POST /api/fix/desk.file_manager_actions/plan"]; }

// a panel following something that runs keeps asking when a request fails, and shows what came after (the 2026-11-04
// review: one failed request froze it, an hour-long TRIM test included); after a few failures in a row it says so, once.
// The five panels are open together, one on another, so they are waited for once.
{ const fails = {}, real = {};
  let boxRunning = true;
  routes["GET /api/tools/boxes"] = () => ({ boxes: [{ slug: "chat-app", name: "Chat App", kind: "installed", network: "off", gpu: false,
    sound: false, folder: "~/Boxes/chat-app", exchange: "~/Boxes/chat-app/Exchange", problem: null, launcher: true, running: boxRunning,
    runs: [] }] });
  for (const key of ["GET /api/tools/trial/status", "GET /api/tools/keeps", "GET /api/tools/trim", "GET /api/tools/browser",
                     "GET /api/tools/boxes"]) {
    real[key] = routes[key];
    routes[key] = (b) => fails[key]-- > 0 ? { __status: 500, data: { error: "The app was busy." } } : real[key](b);
  }
  routes["POST /api/tools/trial/start"]({ network: "off", nested: false, gpu: false, sound: false });
  routes["POST /api/tools/keeps/start"]({ app: "foo.desktop" });
  routes["POST /api/tools/trim/start"]({ mount: "/" });
  browserJob = { state: "running", name: "Tor Browser", phase: "Downloading the archive", done: 1, total: 10, stopping: false };
  await window.openTrial(); await window.openKeeps(); await window.openTrim(); await window.openBrowserTool(); await window.openBoxes();
  await tick();
  const keeps = () => text(".modal .activity:not(.trial):not(.boxes)");
  check($$(".modal").length === 5 && text(".modal .trial").includes("is running in its sandbox") && keeps().includes("Watching Foo")
        && !!$(".modal .trim .trim-progress") && text(".modal .browser-tool").includes("Downloading the archive")
        && $$(".modal .box-card button.primary")[0]?.textContent === "Running", "(each follows what runs)");
  for (const t of $$("#toasts .toast")) t.remove();
  Object.assign(fails, { "GET /api/tools/trial/status": 1, "GET /api/tools/keeps": 1, "GET /api/tools/trim": 1, "GET /api/tools/boxes": 1,
                         "GET /api/tools/browser": 3 });
  trialNow = { ...trialNow, state: "ended", stopped: true, exit: -15, live: null, result: trialResultData };
  keepsJob = { state: "done", app: "Foo", result: keepsResult, stopping: false };
  trimJob = { state: "done", mount: "/", stopping: false, now: 1, result: { verdict: "pass", headline: "TRIM works on this drive.",
    lines: [], explanation: [], environment: [], offsets: [], text: "TRIM test: TRIM works", commands: [], names_mount: "/" } };
  browserJob = { state: "done", name: "Tor Browser", version: "15.0.24", verdict: { title: "Verified", signer: "Tor Browser Developers",
                 fingerprint: "EF6E286DDA85EA2A4BA7DE684E2C6E8793298290" } };
  boxRunning = false;
  await new Promise(r => setTimeout(r, 6800));      // a failed request, then the next: the Boxes' are 3 s apart
  check(text(".modal .trial").includes("was ended here"), "Try an app asks again after a failed request, and shows the result");
  check(keeps().includes("Foo was watched for"), "so does What does this app keep?");
  check(text(".modal .trim .verdict").includes("TRIM works on this drive"), "and the TRIM test");
  check(text(".modal .browser-tool").includes("Tor Browser 15.0.24 is in the RAM disk"), "and the browser panel, following a set-up");
  check($$(".modal .box-card button.primary")[0]?.textContent === "Start", "and Boxes");
  const said = $$("#toasts .toast").map(t => t.textContent);
  check(said.length === 1 && said[0].startsWith("Lost contact with the app's server (The app was busy.)"),
        "three failures in a row are said once, the others not at all: " + said.join(" | "));
  for (const key of Object.keys(real)) routes[key] = real[key];
  for (let i = 0; i < 5; i++) { $$(".modal").at(-1).querySelector(".buttons button").click(); await tick(); }
  check(!$$(".modal").length, "(all closed)");
  trialNow = null; keepsJob = null; trimJob = null; browserJob = null; }

// Escape in a search box with text in it clears the box (WebKit would only in its default action, once the dialog had
// been closed); the next Escape closes the dialog
{ await window.openKeeps(); await tick();
  const find = $(".modal .activity input[type=search]");
  const esc = () => find.dispatchEvent(new window.KeyboardEvent("keydown", { key: "Escape", code: "Escape", keyCode: 27,
                                                                             bubbles: true, cancelable: true }));
  find.focus(); find.value = "bar"; find.dispatchEvent(new window.Event("input"));
  check($$(".modal .applist label").length === 1, "(the list is narrowed down)");
  esc(); await tick();
  check($$(".modal").length === 1 && find.value === "" && $$(".modal .applist label").length === 2,
        "Escape in a search box with text in it clears the box, and the dialog stays");
  esc(); await tick();
  check(!$$(".modal").length, "the next Escape closes the dialog"); }

// Quitting while something other than the browser keeps ~/TempBrowser open (a viewer View offline… opened) asks
// first: the app would quit and leave it open, its files in it. The window's close runs quit() too.
{ let quitLeft = ["Document Viewer (opened by View offline…)"];
  const posted = [];
  routes["GET /api/quit"] = () => ({ left_open: quitLeft });
  routes["POST /api/quit"] = () => { posted.push(1); return { ok: true }; };
  await window.quit(); await tick();
  const q = $$(".modal").at(-1);
  check(q?.textContent.includes("Quit and leave ~/TempBrowser open?")
        && q.textContent.includes("Document Viewer (opened by View offline…) is using files in ~/TempBrowser, so quitting now leaves it open")
        && q.textContent.includes("not overwritten") && q.textContent.includes("Closing the window again quits all the same")
        && !posted.length, "quitting while a viewer keeps ~/TempBrowser open asks first, naming it, and doesn't quit yet");
  [...q.querySelectorAll(".buttons button")].find(b => b.textContent === "Keep the app open").click(); await tick();
  check(!$$(".modal").length && !posted.length, "Keep the app open keeps it open");
  await window.quit(); await tick();
  [...$$(".modal").at(-1).querySelectorAll(".buttons button")].find(b => b.textContent === "Quit anyway").click(); await tick();
  check(posted.length === 1 && !$$(".modal").length, "Quit anyway quits");
  await window.quit(); await tick();
  await window.quit(); await tick();                                    // the window closed again while it asks
  check(posted.length === 2 && !$$(".modal").length, "asked again while the question is open (the window closed again), it quits");
  quitLeft = [];
  await window.quit(); await tick();
  check(posted.length === 3 && !$$(".modal").length, "with nothing else keeping it open, it quits at once"); }

// The Administrator badge follows what every answer says (X-Admin-Active): access that ended by itself (idle) was
// still shown as held. Drop says "dropped" only when the server dropped it.
{ const S = window.eval("S"), fetch0 = window.fetch;
  let held = "1";
  window.fetch = async (path, opts) => { const r = await fetch0(path, opts); return { ...r, headers: { get: (k) => k === "X-Admin-Active" ? held : null } }; };
  await window.eval("api")("GET", "/api/online/status"); await tick();
  check(S.adminActive && $("#priv-badge").textContent === "Administrator", "an answer saying access is held shows it");
  held = "0";
  await window.eval("api")("GET", "/api/online/status"); await tick();
  check(!S.adminActive && $("#priv-badge").textContent === "No admin access", "an answer saying it ended (idle) puts the badge back");
  held = "1";
  await window.eval("api")("GET", "/api/online/status"); await tick();
  routes["POST /api/admin/drop"] = () => ({ __status: 500, data: { error: "The helper didn't answer." } });
  $("#status-text").textContent = "";
  await window.eval("dropAdmin")(); await tick();
  check(!$("#status-text").textContent.includes("dropped") && S.adminActive
        && $$(".toast").some(t => t.textContent.includes("couldn't be dropped")), "a Drop that failed isn't announced as dropped");
  routes["POST /api/admin/drop"] = () => ({ admin_active: false });
  held = "0";
  await window.eval("dropAdmin")(); await tick();
  check($("#status-text").textContent.includes("dropped") && !S.adminActive, "a Drop that worked says so");
  window.fetch = fetch0; }

// ------------------------------------------------------------------ drawn in place (the front-end review of 2026-11-12)
// A panel drawn anew at every poll replaced its buttons: a click is a press and a release on the same element, so one
// that came between the two was lost, the keyboard's focus went with the old button, and a "Stopping…" label set on
// the button was drawn over. patch() keeps the nodes and brings them up to date.
{ const doc = window.document, patch = window.eval("patch"), h = window.eval("h");
  const box = doc.createElement("div"); doc.body.append(box);
  let clicked = "";
  const draw = (n, label) => patch(box, h("p", { key: "p" }, `${n} done`),
    h("details", { key: "d" }, h("summary", {}, "More"), "text"),
    h("input", { type: "text", key: "typed" }), h("input", { type: "checkbox", key: "ctl", checked: n > 1 }),
    h("button", { key: "stop", onclick: () => { clicked = label; } }, label));
  draw(1, "Stop");
  const [p, det, typed, ctl, btn] = [...box.children];
  btn.focus(); det.open = true; typed.value = "half typed";
  draw(2, "Stopping…");
  check(box.children[4] === btn && doc.activeElement === btn && btn.textContent === "Stopping…" && box.children[0] === p
        && p.textContent === "2 done", "patch keeps the nodes in place, brings them up to date, and keeps the focus");
  check(det.open && typed.value === "half typed", "an open <details> stays open, and what is typed in a field drawn without a value stays");
  check(ctl.checked, "a control drawn with its state is set to it");
  btn.click();
  check(clicked === "Stopping…", "the button kept in place runs the handler it was last drawn with");
  patch(box, h("button", { key: "other" }, "Other"), h("button", { key: "stop", onclick: () => {} }, "Stop"));
  check(box.children[1] === btn && box.children[0].textContent === "Other", "keyed nodes are found where they moved to");
  box.remove(); }

{ // the online tests' strip, drawn every second: Stop now keeps the focus and its press
  const S = window.eval("S"), now = Date.now() / 1000;
  S.job = { state: "running", total: 3, results: {}, now, created: now, started: now, observe_seconds: 30, stopping: false,
            current: { id: "net.dns_leak", title: "DNS leak", started: now } };
  S.jobHidden = false; S.jobClock = 0;
  window.renderOnlineStrip();
  const stop = [...$$("#online-strip button")].find(b => b.textContent === "Stop now");
  stop.focus();
  stop.dispatchEvent(new window.MouseEvent("mousedown", { bubbles: true }));
  window.renderOnlineStrip(); window.renderOnlineStrip();                  // the strip drawn again under the press
  check([...$$("#online-strip button")].find(b => b.textContent === "Stop now") === stop && window.document.activeElement === stop,
        "the online tests' Stop now is the same button after the strip is drawn again, with the focus still on it");
  let stopped = null;
  routes["POST /api/online/stop"] = (b) => { stopped = b; return { job: { ...S.job, stopping: true } }; };
  stop.click(); await tick();
  check(stopped?.now === true, "and its click, between two drawings, lands");
  S.job = null; window.renderOnlineStrip(); delete routes["POST /api/online/stop"]; }

{ // Remove metadata's progress, drawn every 400 ms: Stop says Stopping… until the job ends, and keeps the focus
  let polls = 0, stops = 0;
  const job = { kind: "read", state: "running", phase: "Reading", done: 2, total: 10, current: "a.jpg", paths: ["/home/a/x"],
                hidden: false, selection: null, result: null, error: "" };
  const job0 = routes["GET /api/tools/metadata/job"], stop0 = routes["POST /api/tools/metadata/stop"];
  routes["GET /api/tools/metadata/job"] = () => ({ job: { ...job, done: 2 + Math.min(++polls, 7) } });
  routes["POST /api/tools/metadata/stop"] = () => { stops++; return { job }; };
  await window.openMetadata(null, []); await tick();
  const stopBtn = () => [...$$(".modal .meta-slot button")].find(b => /^Stop/.test(b.textContent));
  const first = stopBtn();
  first?.focus();
  await new Promise(r => setTimeout(r, 500));
  check(first && stopBtn() === first && window.document.activeElement === first && text(".modal .meta-slot").includes("of 10"),
        "Remove metadata's Stop is the same button, focused, as its progress moves on");
  first.click(); await tick();
  await new Promise(r => setTimeout(r, 500));
  check(stops === 1 && stopBtn() === first && first.textContent === "Stopping…" && first.disabled,
        "pressed, it says Stopping… and stays so as the progress is drawn again");
  routes["GET /api/tools/metadata/job"] = () => ({ job: { ...job, state: "stopped", result: null } });
  await new Promise(r => setTimeout(r, 500));
  routes["GET /api/tools/metadata/job"] = job0; routes["POST /api/tools/metadata/stop"] = stop0;
  while ($$(".modal").length) { $$(".modal").at(-1).querySelector(".buttons button").click(); await tick(); } }

// what is typed and chosen lives in the page's state, not in nodes drawn again: a reason for accepting a risk being typed
// as an online result arrives, a guide's input changed twice before its first plan came back
{ const S = window.eval("S"), doc = window.document;
  const id = Object.keys(S.report.results).find(k => S.report.results[k].is_finding && !S.state.accepted[k]
                                                    && S.report.results[k].status === "fail");
  const row = `#c-${id.replace(".", "\\.")}`;
  window.setShow("all"); S.open.add(id); window.renderChecks(); await tick();
  [...$$(`${row} .accept-row button`)].find(b => b.textContent === "Accept the risk…").click(); await tick();
  const note = $(`${row} .accept-row input`);
  check(doc.activeElement === note, "Accept the risk… puts the focus in the reason box");
  note.value = "lab machine"; note.dispatchEvent(new window.Event("input"));
  S.report.results["net.dns_leak"] = { ...(S.report.results["net.dns_leak"] || {}), id: "net.dns_leak", status: "pass",
    effective_severity: 3, summary: "No leak.", evidence: [], notes: [], uncertain_on: [], fixable: false };
  window.renderChecks(); await tick();                             // an online test's result arriving
  check($(`${row} .accept-row input`) === note && note.value === "lab machine" && doc.activeElement === note,
        "the reason being typed, and the focus, stay as the list is drawn again");
  [...$$(`${row} .accept-row button`)].find(b => b.textContent === "Cancel").click(); await tick();
  check(!$(`${row} .accept-row input`) && !(id in S.accepting), "Cancel closes the box and forgets the draft");
  S.open.delete(id); window.renderChecks(); await tick(); }

{ const plain = routes["POST /api/fix/desk.ephemeral_folder/plan"], waiting = [];
  await window.openGuide({ id: "desk.ephemeral_folder", tier: "feature" }); await tick();
  routes["POST /api/fix/desk.ephemeral_folder/plan"] = (body) => new Promise(r => waiting.push(() => r(plain(body))));
  const size = $(".modal .ginput input[type=number]");
  size.focus();
  size.value = "600"; size.dispatchEvent(new window.Event("change")); await tick();
  size.value = "700"; size.dispatchEvent(new window.Event("change")); await tick();
  waiting[1](); await tick(); await tick();
  waiting[0](); await tick(); await tick();
  check(text(".modal .steps code") === "mount 700 MB" && $(".modal .ginput input[type=number]") === size && size.value === "700",
        "a guide's plan answered late, for an older value, is dropped: the dry run is for the value chosen last");
  check(window.document.activeElement === size, "and the input keeps the focus as the guide is drawn again");
  routes["POST /api/fix/desk.ephemeral_folder/plan"] = plain;
  while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); } }

{ // the bridge lines being pasted stay as the browser panel is drawn again (it followed the running browser, and drew
  // over them unless the box had the focus)
  browserJob = { state: "done", name: "Tor Browser", version: "15.0.24", verdict: { title: "Verified" } };
  await window.openBrowserTool(); await tick(); await tick();
  const sel = $(".modal .browser-tool .toolcard select");
  sel.value = "custom"; sel.dispatchEvent(new window.Event("change")); await tick();
  const area = $(".modal .browser-tool .toolcard textarea");
  area.value = "obfs4 192.0.2.9:443 CD cert=y iat-mode=0"; area.dispatchEvent(new window.Event("input"));
  window.document.body.focus();
  $$(".modal .browser-tool button").find(b => b.textContent === "Refresh").click(); await tick(); await tick();
  check($(".modal .browser-tool .toolcard textarea") === area && area.value.startsWith("obfs4 192.0.2.9")
        && !$(".modal .browser-tool .toolcard textarea").closest("[hidden]"), "bridge lines typed stay as the panel is drawn again");
  while ($$(".modal").length) { $$(".modal .buttons button").at(-1).click(); await tick(); }
  browserJob = null; }

// toasts can be dismissed, wait while the pointer is on them, are never more than a few, and are all in Messages
{ const doc = window.document, S = window.eval("S");
  for (const t of $$("#toasts .toast")) t.remove();
  S.messages = []; window.eval("renderMessagesButton")();
  check($("#messages-btn").hidden, "(no Messages button before anything was said)");
  window.toast("First.", "info", 60);
  const first = $("#toasts .toast");
  first.dispatchEvent(new window.MouseEvent("mouseenter"));
  await new Promise(r => setTimeout(r, 120));
  check(first.isConnected, "a toast under the pointer waits");
  first.dispatchEvent(new window.MouseEvent("mouseleave"));
  await new Promise(r => setTimeout(r, 1600));
  check(!first.isConnected, "and goes once the pointer leaves it");
  window.toast("Refused: close Firefox first.", "error", 60000);
  const close = $("#toasts .toast .toast-close");
  check(close?.getAttribute("aria-label") === "Dismiss" && $("#toasts .toast").textContent === "Refused: close Firefox first.",
        "a toast has a Dismiss button, which adds nothing to what it says");
  close.click();
  check(!$$("#toasts .toast").length, "Dismiss takes it away");
  for (let i = 0; i < 8; i++) window.toast(`Note ${i}.`, "info", 60000);
  check($$("#toasts .toast").length === 5 && $$("#toasts .toast").at(-1).textContent === "Note 7.",
        "no more than five are shown at once, the newest last");
  check(!$("#messages-btn").hidden && $("#messages-btn").textContent === `Messages (${S.messages.length})` && S.messages.length === 10,
        "every one is in the Messages log, the status bar's button says how many");
  $("#messages-btn").click(); await tick();
  const log = $$(".modal").at(-1);
  check(log.querySelector("h2").textContent === "Messages" && log.querySelectorAll(".messages li").length === 10
        && log.querySelector(".messages li").textContent.includes("Note 7.") && log.textContent.includes("Problem: Refused: close Firefox first.")
        && log.textContent.includes("never saved"), "Messages lists them, newest first, problems marked, said to be kept nowhere");
  log.querySelector(".buttons button").click(); await tick();
  check(!S.messages.length && $("#messages-btn").hidden, "Clear empties the log");
  log.querySelectorAll(".buttons button")[1].click(); await tick();
  for (const t of $$("#toasts .toast")) t.remove(); }

// the app's server gone: one notice at the top until it answers again; a GET can be given up, a change never
{ const fetch0 = window.fetch, signals = [];
  window.fetch = async (path, opts) => { signals.push([opts.method, opts.signal]); throw new TypeError("NetworkError when attempting to fetch resource."); };
  let err = null;
  try { await window.eval("api")("GET", "/api/online/status"); } catch (e) { err = e; }
  check(err?.unreachable && err.message === "The app isn't answering." && !$("#offline").hidden
        && $("#offline").getAttribute("role") === "alert" && $("#offline").textContent.includes("The app isn't answering"),
        "no answer at all puts one notice at the top of the page");
  try { await window.eval("api")("POST", "/api/scan", {}); } catch { /* the same */ }
  check(signals[0][1] instanceof window.AbortSignal && signals[1][1] === undefined,
        "a GET carries a signal to give it up after a while; a request that changes something doesn't");
  window.fetch = fetch0;
  await window.eval("api")("GET", "/api/online/status");
  check($("#offline").hidden, "the next answer takes the notice away");
  // a change whose answer was cut off (OpenSnitch starting again ends the page's own connection): the same request again
  const sent = [];
  window.fetch = async (path, opts) => { sent.push([path, opts.body, opts.headers["X-Once"]]);
    if (sent.length < 3) throw new TypeError("Load failed");
    return { ok: true, status: 200, headers: { get: () => null }, json: async () => ({ ok: true, entry_id: "u1" }) }; };
  const made = await window.eval("change")("/api/fix/apply", { plan_id: "p1" });
  check(made.entry_id === "u1" && sent.length === 3 && sent[0][2] && sent.every(s => JSON.stringify(s) === JSON.stringify(sent[0])) && $("#offline").hidden,
        "an apply whose answer was cut off is asked for again, word for word, and its answer taken");
  await window.eval("change")("/api/fix/apply", { plan_id: "p1" });
  check(sent[3][2] && sent[3][2] !== sent[0][2], "another press is another request");
  let refused = 0;
  window.fetch = async () => { refused++; return { ok: false, status: 409, headers: { get: () => null }, json: async () => ({ error: "A scan is running." }) }; };
  try { await window.eval("change")("/api/fix/apply", { plan_id: "p1" }); } catch (e) { err = e; }
  check(refused === 1 && err.status === 409, "an answer that refuses is an answer: not asked again");
  const gone = Object.assign(new Error("The app isn't answering."), { unreachable: true });
  check(!window.eval("applyFailed")(gone).includes("Nothing was changed") && window.eval("applyFailed")(gone).includes("History"),
        "with no answer at all it isn't said that nothing was changed");
  window.fetch = fetch0; }

// what nothing caught is said, with where to report it, once per problem
{ for (const t of $$("#toasts .toast")) t.remove();
  const ev = new window.Event("unhandledrejection");
  ev.reason = new window.TypeError("x.closest is not a function");
  window.dispatchEvent(ev); window.dispatchEvent(ev);
  const said = $$("#toasts .toast");
  check(said.length === 1 && said[0].textContent.includes("Something went wrong in this page (TypeError: x.closest is not a function)")
        && [...said[0].querySelectorAll("button")].some(b => b.textContent === "Report it…"),
        "an error nothing caught is said once, with a button to report it");
  const refused = new window.Event("unhandledrejection");
  refused.reason = Object.assign(new Error("Close Firefox first."), { status: 409 });
  window.dispatchEvent(refused);
  check($$("#toasts .toast").at(-1).textContent === "Close Firefox first.", "a refusal nothing caught says what the server said");
  for (const t of $$("#toasts .toast")) t.remove(); }

// the filters say which is on in words too, before the first scan the page says what to do, and names from outside the
// app are isolated, their invisible marks shown
{ const S = window.eval("S"), report0 = S.report;
  window.setShow("findings"); await tick();
  check($$("#show button").every(b => b.getAttribute("aria-pressed") === String(b.dataset.show === "findings")),
        "the list's filters say which is on (aria-pressed), not by colour alone");
  check($$("#checks-list h3.cat-head").length > 1 && $$("#checks-list [role=list] > .citem[role=listitem]").length > 0,
        "each category is a heading over a list of its rows");
  S.report = null; window.renderChecks(); await tick();
  const first = $("#checks-list .first-run");
  check(first && first.querySelector("h2").textContent === "Scan this computer"
        && [...first.querySelectorAll("button")].some(b => b.textContent === "Scan now"), "before the first scan, one clear Scan now");
  S.report = report0; window.renderChecks(); await tick();
  const nameText = window.eval("nameText");
  const n = nameText("invoice\u202Egpj.exe");
  check(n.tagName === "BDI" && n.textContent === "invoice⟨U+202E⟩gpj.exe", "a name's reordering mark is shown, never obeyed");
  check(nameText("a\nb\u0007").textContent === "a⟨U+000A⟩b⟨U+0007⟩", "and its control characters too");
  let copied = null;
  const clip0 = Object.getOwnPropertyDescriptor(window.navigator, "clipboard");
  Object.defineProperty(window.navigator, "clipboard", { configurable: true, value: { writeText: async (t) => { copied = t; } } });
  const block = window.eval("commandBlock")(["rm -- 'photo\u202Egpj.sh'"]);
  window.document.body.append(block);
  check(block.querySelector("code").textContent === "rm -- 'photo⟨U+202E⟩gpj.sh'" && block.querySelector(".cmd-hidden"),
        "a command made with such a name shows the mark, and says so");
  block.querySelector("button").click(); await tick();
  check(copied === "rm -- 'photo\u202Egpj.sh'", "Copy copies the command as it is");
  block.remove();
  if (clip0) Object.defineProperty(window.navigator, "clipboard", clip0); else delete window.navigator.clipboard; }

// the browser panel: what to do first, then one line naming what stands in the way, the most serious box in view and
// the rest behind More; the long explanations behind More too, nothing of them left out
{ await window.openBrowserTool(); await tick(); await tick();
  const panel = $(".modal .browser-tool");
  const kids = [...panel.children];
  const at = (sel) => kids.findIndex(k => k.matches(sel));
  check(at(".lead-box") === 0 && at(".lead-box") < at(".before-start") && at(".before-start") < at(".sandbox-box")
        && at(".sandbox-box") < at(".toolgrid") && at(".toolgrid") < at("details.more-about"),
        "it opens with what it is for, then what stands in the way, how it starts, the browsers, and the rest behind More");
  const before = panel.querySelector(".before-start");
  const shown = [...before.children].filter(c => c.classList.contains("notebox"));
  const behind = before.querySelector("details.more-about");
  check(before.querySelector("h3").textContent.startsWith("Before you start:") && shown.length === 1
        && shown[0].textContent.includes("swap reaches the disk") && !behind.open
        && behind.querySelectorAll(".notebox").length >= 4 && behind.querySelector("summary").textContent.includes("More before you start"),
        "the most serious box (swap) is in view, the others behind More, all named in one line");
  check(!panel.querySelector(".sandbox-box details.more-about").open && text(".modal .sandbox-box").includes("Run it in a sandbox"),
        "the sandbox's choices are in view, what it keeps from the browser at length behind More");
  check(text(".modal .browser-tool").includes("It never updates itself") && !panel.querySelector("details.more-about:last-of-type").open,
        "the tool's long explanation is still there, behind More");
  while ($$(".modal").length) { $$(".modal").at(-1).querySelector(".buttons button:last-child").click(); await tick(); } }

// a tool opened from its tile takes the Tools panel's place, with a way back: dialogs no longer stack as deep
{ while ($$(".modal").length) { $$(".modal").at(-1).querySelector(".buttons button:last-child").click(); await tick(); }
  await window.openTools(); await tick(); await tick();
  $$(".modal .toolcard button").find(b => b.textContent === "Open the checklist…").click(); await tick(); await tick();
  check($$(".modal").length === 1 && $(".modal h2").textContent === "Before you travel"
        && $(".modal .buttons button.back-to-tools")?.textContent === "‹ Tools", "a tool opens in the Tools panel's place, with ‹ Tools");
  $(".modal .buttons button.back-to-tools").click(); await tick(); await tick();
  check($$(".modal").length === 1 && $(".modal h2").textContent === "Tools", "‹ Tools goes back to the panel");
  const trim0 = routes["GET /api/tools/trim"];
  routes["GET /api/tools/trim"] = () => ({ __status: 500, data: { error: "The helper didn't answer." } });
  $$(".modal .toolcard button").find(b => b.textContent === "Test…").click(); await tick(); await tick(); await tick();
  check($$(".modal").length === 1 && $(".modal h2").textContent === "Tools" && !$(".modal .back-to-tools")
        && $$("#toasts .toast").some(t => t.textContent === "The helper didn't answer."),
        "a tool that couldn't open says why, and the Tools panel comes back");
  routes["GET /api/tools/trim"] = trim0;
  $(".modal .buttons button:last-child").click(); await tick();
  await window.openTravel(); await tick();
  check(!$(".modal .back-to-tools"), "a tool opened any other way has no ‹ Tools");
  $(".modal .buttons button:last-child").click(); await tick(); }

// History: a change found only in the helper's own record has no check, and reads so
{ const undo0 = routes["GET /api/undo"];
  routes["GET /api/undo"] = () => ({ entries: [{ id: "r1", check_id: "", title: "Recovered: kernel.sysrq set to 176",
    applied: 1790000000, state: "applied", undone_since: null, can_revert: true, needs_root: true,
    via_text: "Found in the administrator helper's own record of its changes", steps: [] }] });
  await window.openHistory(); await tick();
  const head = $(".modal .history .entry .ehead .muted")?.textContent || "";
  check(!head.startsWith(" ·") && !head.includes(" · ·") && head.length > 0, "a recovered entry's head is its time alone: " + head);
  while ($$(".modal").length) { $$(".modal").at(-1).querySelector(".buttons button:last-child").click(); await tick(); }
  routes["GET /api/undo"] = undo0; }

// the online tests: whom they contact is what the dialog named. With other hosts in online.json since, it says so and is shown again with those
{ const S = window.eval("S"), posted = [], online0 = routes["GET /api/online"], run0 = routes["POST /api/online/run"];
  const site = ["www.debian.org", "new.example.org"];
  let shows = 0;
  routes["GET /api/online"] = () => ({ tests: [{ id: "net.tls_interception", title: "HTTPS is intercepted", hosts: [site[Math.min(shows, 1)]], default: true,
    default_why: "", with_admin: "", group: "own" }], observe_seconds: 60, settings_error: "", shown: `settings-${++shows}`, admin_active: false, vpn_active: false,
    proxy_vars: [], settings_path: "~/.config/online.json" });
  routes["POST /api/online/run"] = (b) => { posted.push(b); return b.shown === "settings-1"
    ? { __status: 409, data: { error: "The online tests' settings changed. Nobody was contacted: look at them again.", changed: true } }
    : { job: { id: "o1", state: "done", ids: b.ids, total: 1, done: 1, results: {}, titles: {}, current: null, observe_seconds: 60, now: 1790000000 } }; };
  const named = () => text(".modal .otests .hosts"), run = () => [...$$(".modal .buttons button")].find(b => b.textContent === "Run selected").click();
  await window.openOnline(); await tick();
  check(named() === "Contacts: www.debian.org", "the dialog names whom a test contacts: " + named());
  run(); await tick(); await tick(); await tick();
  check(posted[0]?.shown === "settings-1" && posted[0].ids.join() === "net.tls_interception", "Run selected says which hosts were shown");
  check($$(".modal").length === 1 && named() === "Contacts: new.example.org", "with others in the settings since, the dialog is shown again with those: " + named());
  check(S.messages.at(-1).text.includes("Nobody was contacted"), "and that nobody was contacted is said");
  run(); await tick(); await tick();
  check(posted[1]?.shown === "settings-2" && !$$(".modal").length, "and Run selected runs those");
  S.job = null; window.renderOnlineStrip();
  for (const [k, v] of [["GET /api/online", online0], ["POST /api/online/run", run0]]) { if (v) routes[k] = v; else delete routes[k]; } }

// the text's size: Ctrl+plus, Ctrl+minus, Ctrl+0 in the window, remembered
{ const doc = window.document;
  const key = (k, code) => doc.dispatchEvent(new window.KeyboardEvent("keydown", { key: k, code, ctrlKey: true, bubbles: true, cancelable: true }));
  key("=", "Equal");
  check(doc.documentElement.style.fontSize === "110%" && window.localStorage.getItem("daps-zoom") === "1.1", "Ctrl+plus makes the text bigger, remembered");
  key("-", "Minus"); key("-", "Minus");
  check(doc.documentElement.style.fontSize === "90%", "Ctrl+minus smaller");
  key("0", "Digit0");
  check(doc.documentElement.style.fontSize === "" && window.localStorage.getItem("daps-zoom") === "1", "Ctrl+0 puts it back"); }

if (failures) { console.error(`${failures} front-end checks failed`); process.exit(1); }
console.log("front-end: all checks passed");
process.exit(0);                        // (the page's own timers would keep node here for another minute)
