"""No telemetry of any kind, and nothing that can switch it on: where every run starts, what the locks and the
AppImage may hold, what the app's requests say of it, and the app run whole in an environment that asks for all of
it (docs/TECHNICAL.md, design rule 10: nothing leaves the app that the user didn't start)."""

from __future__ import annotations

import ast
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
PACKAGE = SRC / "daprivacyscanner"
# what the app imports that has, or brings, telemetry code or plugin loading of its own
THIRD_PARTY = {"fastapi", "starlette", "uvicorn", "opentelemetry", "pydantic", "pydantic_core", "anyio", "webview",
               "yaml", "gi", "bottle", "h11", "click"}


# ------------------------------------------------------------------ where every run starts

def test_every_run_starts_in_the_entry_module_before_any_third_party_import():
    """`python -m daprivacyscanner` and the daprivacyscanner command both start at __main__.main, and importing it (as
    the command's wrapper does, before calling main) imports nothing but the standard library: what main does first
    is done before FastAPI, OpenTelemetry's API or pydantic is imported."""
    scripts = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["scripts"]
    assert scripts == {"daprivacyscanner": "daprivacyscanner.__main__:main"}
    # what the interpreter's own start loaded is left out (a system Python's sitecustomize, a venv's .pth files)
    code = (f"import sys; sys.path.insert(0, {str(SRC)!r}); before = set(sys.modules); "
            "import daprivacyscanner.__main__ as m; "
            "print(callable(m.main), sorted({n.split('.')[0] for n in set(sys.modules) - before} "
            "- set(sys.stdlib_module_names) - {'daprivacyscanner'}))")
    out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    assert out.stdout.split(None, 1) == ["True", "[]\n"]
    ran = subprocess.run([sys.executable, "-I", "-c", f"import sys, runpy; sys.path.insert(0, {str(SRC)!r}); "
                          "sys.argv = ['daprivacyscanner', '--version']; "
                          "runpy.run_module('daprivacyscanner', run_name='__main__')"],
                         capture_output=True, text=True, timeout=60)
    assert ran.returncode == 0 and ran.stdout.startswith("DA Privacy Kit "), ran.stderr


def _imports(path: Path) -> tuple[set[str], bool]:
    """The top-level names a module imports anywhere in it, and whether it imports from its own package."""
    names, relative = set(), False
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                relative = True
            elif node.module:
                names.add(node.module.split(".")[0])
    return names, relative


def test_the_modules_that_run_as_programs_of_their_own_use_the_standard_library_alone():
    """Every module that can run as a program besides the entry module (the administrator helper, the port probe, and
    the scripts the sandboxes run with the computer's python3 -I) imports the standard library alone, nothing of the
    package: no third-party code, and so no telemetry, before or without the entry module. app.py has no such block
    any more: `python -m daprivacyscanner.app` would have imported FastAPI before anything else ran."""
    programs = sorted(p.relative_to(PACKAGE).as_posix() for p in PACKAGE.rglob("*.py")
                      if '__name__ == "__main__"' in p.read_text(encoding="utf-8"))
    assert programs == ["__main__.py", "helper.py", "probe.py", "tools/dnsfilter.py", "tools/torgate.py",
                        "tools/xfocus.py"]
    for rel in programs[1:]:
        names, relative = _imports(PACKAGE / rel)
        assert not relative and names <= set(sys.stdlib_module_names) | {"__future__"}, (rel, names)
    names, relative = _imports(PACKAGE / "__main__.py")
    assert names <= {"__future__"} and relative          # app, imported inside main
    assert _imports(PACKAGE / "__init__.py")[0] <= {"__future__"}


# ------------------------------------------------------------------ what the app's requests say of it

def test_every_request_the_app_makes_says_nothing_of_the_app_python_or_this_computer(tmp_path):
    """online.RealNet is the one way the app reaches other machines (the online tests, Tor or Mullvad Browser's
    download and version check, Check for updates…): a GET, a POST (a router's UPnP), a download, and a redirect
    followed on the way, seen by a server on this computer. Each carries the same generic User-Agent and nothing
    else of its sender: not urllib's own ("Python-urllib/3.12", Python's version), no name or version of the app,
    nothing of the system (its kernel, its processor, its distribution)."""
    import http.server
    import os
    import platform
    import threading

    from daprivacyscanner import __version__, online

    seen: list[tuple[str, str, dict[str, str]]] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _answer(self, body: bytes) -> None:
            seen.append((self.command, self.path, {k.lower(): v for k, v in self.headers.items()}))
            if self.path == "/moved":
                self.send_response(302)
                self.send_header("Location", "/file")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self._answer(b"answer")

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            self._answer(b"<ok/>")

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"
    try:
        net = online.RealNet()
        assert net.http_get(f"{base}/index.json", timeout=5).ok
        assert net.http_post(f"{base}/ctl", b"<s:Envelope/>", {"Content-Type": "text/xml", "SOAPAction": "x"},
                             timeout=5).ok
        assert net.download(f"{base}/moved", tmp_path / "file", timeout=5).ok
    finally:
        srv.shutdown()
        srv.server_close()
    assert [(m, p) for m, p, _ in seen] == [("GET", "/index.json"), ("POST", "/ctl"), ("GET", "/moved"),
                                            ("GET", "/file")]
    uname = os.uname()
    telling = ["python", "urllib", "privacy", "daprivacyscanner", __version__, uname.release, uname.version,
               platform.machine(), "linux", "x11", "ubuntu", "mint", "fedora"]
    for _method, path, headers in seen:
        assert headers["user-agent"] == online.USER_AGENT == "Mozilla/5.0", (path, headers)
        assert set(headers) <= {"host", "user-agent", "accept-encoding", "connection", "content-type",
                                "content-length", "soapaction"}, (path, headers)
        said = " ".join(v for k, v in headers.items() if k != "host").lower()
        assert not [t for t in telling if t and t.lower() in said], (path, headers)


# ------------------------------------------------------------------ what the locks and the AppImage may hold

CHECK = ROOT / "packaging/appimage/telemetry_check.py"


def _check(*args) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-I", str(CHECK), *map(str, args)], capture_output=True, text=True,
                          timeout=60)


def _locks() -> list[Path]:
    skip = {".ci", ".venv", "node_modules", "dist", ".git"}
    return sorted(p for pattern in ("*.lock", "package-lock.json") for p in ROOT.rglob(pattern)
                  if not skip & set(p.relative_to(ROOT).parts))


def test_no_lock_names_a_telemetry_package():
    """Every lock in the repository (the AppImage's packages, what builds them, the CI's tools, the front-end test's
    npm tools): no OpenTelemetry SDK, exporter or instrumentation, no crash or error reporter, APM agent, metrics
    sender or product analytics (telemetry_check.DENIED). OpenTelemetry's API, which FastAPI needs, sends nothing
    by itself and is allowed."""
    locks = _locks()
    assert [p.relative_to(ROOT).as_posix() for p in locks] == [
        "packaging/appimage/build-requirements.lock", "packaging/appimage/requirements.lock",
        "packaging/appimage/sdists.lock", "packaging/ci/requirements.lock", "tests/web/package-lock.json"]
    out = _check("locks", *locks)
    assert out.returncode == 0 and out.stderr == "", out.stderr
    assert "opentelemetry-api==" in (ROOT / "packaging/appimage/requirements.lock").read_text()


def test_the_lock_check_finds_each_kind_by_any_spelling(tmp_path):
    lock = tmp_path / "requirements.lock"
    lock.write_text("fastapi==0.165.1 \\\n    --hash=sha256:00\nopentelemetry-api==1.46.1\nSentry_SDK==2.1.0\n"
                    "opentelemetry.exporter-otlp-proto-http==1.46.1\nOpenTelemetry-Instrumentation-ASGI==0.60b1\n"
                    "posthog==6.0 ; python_version >= '3.9'\n")
    npm = tmp_path / "package-lock.json"
    npm.write_text('{"packages": {"": {"name": "t"}, "node_modules/jsdom": {"version": "31.0.1"}, '
                   '"node_modules/@sentry/node": {"version": "9.0.0"}, "node_modules/@scarf/scarf": {"version": "1.4.0"}}}')
    out = _check("locks", lock, npm)
    assert out.returncode == 1
    found = [line.split(": ")[2] for line in out.stderr.splitlines() if line.startswith("telemetry: ")]
    assert found == ["Sentry_SDK", "opentelemetry.exporter-otlp-proto-http", "OpenTelemetry-Instrumentation-ASGI",
                     "posthog", "@scarf/scarf", "@sentry/node"]


def _python(tmp_path: Path) -> tuple[Path, Path]:
    """A Python's prefix as the AppImage's is made (usr/python), with what the app needs of OpenTelemetry and FastAPI."""
    prefix = tmp_path / "usr/python"
    site = prefix / "lib/python3.12/site-packages"
    for name, version, entry_points in (
            ("opentelemetry_api", "1.46.1", "[opentelemetry_tracer_provider]\n"
                                            "default_tracer_provider = opentelemetry.trace:NoOpTracerProvider\n"
                                            "[opentelemetry_context]\ncontextvars_context = "
                                            "opentelemetry.context.contextvars_context:ContextVarsRuntimeContext\n"),
            ("fastapi", "0.165.1", "[console_scripts]\nfastapi = fastapi.cli:main\n")):
        info = site / f"{name}-{version}.dist-info"
        info.mkdir(parents=True)
        (info / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name.replace('_', '-')}\nVersion: {version}\n\n")
        (info / "entry_points.txt").write_text(entry_points)
    (site / "opentelemetry/trace").mkdir(parents=True)
    (site / "paths.pth").write_text("/opt/somewhere\n# a comment\n")       # a path alone runs nothing
    return prefix, site


def test_the_appimage_build_refuses_a_python_with_telemetry_in_it(tmp_path):
    """build.sh runs the check on the AppImage's Python before it is packed: a telemetry package (by its name, or by
    the files it installs where its name was changed), a plugin that pydantic or OpenTelemetry's API would load by
    itself, and code run as Python starts each fail the build, and say why."""
    prefix, site = _python(tmp_path)
    assert _check("python", prefix).returncode == 0
    # each case: files added to that Python (in site-packages, or ../ for the standard library's folder)
    problems = {
        "sentry": {"sentry_sdk-2.1.0.dist-info/METADATA": "Name: sentry-sdk\nVersion: 2.1.0\n\n"},
        "renamed": {"opentelemetry/sdk/trace/__init__.py": ""},
        "pydantic plugin": {"helper-1.0.dist-info/METADATA": "Name: helper\n\n",
                            "helper-1.0.dist-info/entry_points.txt": "[pydantic]\nhelper = helper:plugin\n"},
        "provider": {"other-1.0.dist-info/METADATA": "Name: other\n\n",
                     "other-1.0.dist-info/entry_points.txt":
                         "[opentelemetry_tracer_provider]\nother = other:TracerProvider\n"},
        "sitecustomize": {"sitecustomize.py": "import other\n"},
        "stdlib sitecustomize": {"../sitecustomize.py": "\n"},
        "pth": {"hook.pth": "import other; other.install()\n"},
    }
    said = {}
    for what, files in problems.items():
        prefix, site = _python(tmp_path / what.replace(" ", "-"))
        for rel, text in files.items():
            (site / rel).parent.mkdir(parents=True, exist_ok=True)
            (site / rel).write_text(text)
        out = _check("python", prefix)
        assert out.returncode == 1, what
        said[what] = [line for line in out.stderr.splitlines() if line.startswith("telemetry: ")]
        assert len(said[what]) == 1, (what, out.stderr)
    assert "Sentry's error and crash reports" in said["sentry"][0]
    assert "opentelemetry/sdk: OpenTelemetry's SDK" in said["renamed"][0]
    assert "helper: a plugin in [pydantic]" in said["pydantic plugin"][0]
    assert "other: a plugin in [opentelemetry_tracer_provider]" in said["provider"][0]
    assert all("runs as Python starts" in said[w][0] for w in ("sitecustomize", "stdlib sitecustomize", "pth"))


def test_the_appimage_build_runs_the_check_before_it_packs_the_image():
    build = (ROOT / "packaging/appimage/build.sh").read_text()
    call = '"$W/buildpy/bin/python3" -I "$P/telemetry_check.py" python "$W/AppDir/usr/python"'
    assert build.count(call) == 1
    assert build.index('"$PY" -m pip install -q --no-compile --no-deps "$W/wheels"/*.whl') < build.index(call) \
        < build.index("mksquashfs")
