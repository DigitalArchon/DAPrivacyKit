"""No telemetry of any kind, and nothing that can switch it on: where every run starts, what the locks and the
AppImage may hold, what the app's requests say of it, and the app run whole in an environment that asks for all of
it (docs/TECHNICAL.md, design rule 10: nothing leaves the app that the user didn't start)."""

from __future__ import annotations

import ast
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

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


CANONICAL = ROOT.parent / "SealedLore" / "src" / "sealedlore" / "no_telemetry.py"


@pytest.mark.skipif(not CANONICAL.is_file(), reason="SealedLore's repository isn't beside this one")
def test_no_telemetry_is_sealedlores_copy_byte_for_byte():
    """no_telemetry.py is the DA apps' shared module, SealedLore's copy the canonical one: byte for byte here (it names
    no app). A change is made there first, then copied."""
    import hashlib
    ours, theirs = (PACKAGE / "no_telemetry.py").read_bytes(), CANONICAL.read_bytes()
    assert ours == theirs, (f"no_telemetry.py differs from SealedLore's (sha256 {hashlib.sha256(ours).hexdigest()[:12]} "
                            f"here, {hashlib.sha256(theirs).hexdigest()[:12]} there): copy SealedLore's here")


def test_the_seal_is_the_first_thing_every_run_does():
    """__main__.main, where every run starts, calls no_telemetry.seal() before anything else, the import of app (and
    with it FastAPI, OpenTelemetry's API and pydantic) included."""
    tree = ast.parse((PACKAGE / "__main__.py").read_text(encoding="utf-8"))
    main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main")
    first = main.body[0]
    assert isinstance(first, ast.Expr) and isinstance(first.value, ast.Call)
    assert isinstance(first.value.func, ast.Name) and first.value.func.id == "seal" and not first.value.args
    assert any(isinstance(n, ast.ImportFrom) and n.module == "no_telemetry" and n.level == 1
               and [a.name for a in n.names] == ["seal"] for n in tree.body)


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
    skip = {".ci", ".venv", "node_modules", "dist", ".git", ".worktrees"}           # (.worktrees: other checkouts of it)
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
                    "posthog==6.0 ; python_version >= '3.9'\nopentelemetry-propagator-b3==1.46.1\n")
    npm = tmp_path / "package-lock.json"
    npm.write_text('{"packages": {"": {"name": "t"}, "node_modules/jsdom": {"version": "31.0.1"}, '
                   '"node_modules/@sentry/node": {"version": "9.0.0"}, "node_modules/@scarf/scarf": {"version": "1.4.0"}}}')
    out = _check("locks", lock, npm)
    assert out.returncode == 1
    found = [line.split(": ")[2] for line in out.stderr.splitlines() if line.startswith("telemetry: ")]
    assert found == ["Sentry_SDK", "opentelemetry.exporter-otlp-proto-http", "OpenTelemetry-Instrumentation-ASGI",
                     "posthog", "opentelemetry-propagator-b3", "@scarf/scarf", "@sentry/node"]
    assert out.stderr.count("no_telemetry.DENIED_DISTRIBUTIONS") == 5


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
    assert "sentry-sdk: it exists to send telemetry (the DA apps' shared list" in said["sentry"][0]
    assert "opentelemetry/sdk: telemetry code (the DA apps' shared list: no_telemetry.TELEMETRY_MODULES)" \
        in said["renamed"][0]
    assert "helper: a plugin in [pydantic]" in said["pydantic plugin"][0]
    assert "other: a plugin in [opentelemetry_tracer_provider]" in said["provider"][0]
    assert all("runs as Python starts" in said[w][0] for w in ("sitecustomize", "stdlib sitecustomize", "pth"))


def test_the_checks_lists_are_the_shared_modules():
    """One list: the lock and build check take the DA apps' shared module's (no_telemetry.denied(), TELEMETRY_MODULES),
    loaded from this source tree, which the app's own refusal at start uses too; only npm's names, which it has none
    of, are kept beside them."""
    import importlib.util

    from daprivacyscanner import no_telemetry
    spec = importlib.util.spec_from_file_location("telemetry_check", CHECK)
    check = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(check)
    assert check.SHARED == PACKAGE / "no_telemetry.py"
    assert check.shared().DENIED_DISTRIBUTIONS == no_telemetry.DENIED_DISTRIBUTIONS
    assert check.shared().TELEMETRY_MODULES == no_telemetry.TELEMETRY_MODULES
    assert not [n for n in vars(check) if n.startswith("DENIED") and not n.startswith("DENIED_NPM")]
    assert check.why_denied("opentelemetry-sdk") and not check.why_denied("opentelemetry-api")


def test_the_appimage_build_runs_the_check_before_it_packs_the_image():
    build = (ROOT / "packaging/appimage/build.sh").read_text()
    call = '"$W/buildpy/bin/python3" -I "$P/telemetry_check.py" python "$W/AppDir/usr/python"'
    assert build.count(call) == 1
    assert build.index('"$PY" -m pip install -q --no-compile --no-deps "$W/wheels"/*.whl') < build.index(call) \
        < build.index("mksquashfs")


# ------------------------------------------------------------------ the app run whole, every switch set

# An OpenTelemetry SDK and OTLP exporters, as a source install may have them beside the app, that only write down what
# was made of them; a distribution offering "fake" providers, context and propagator for OTEL_PYTHON_*_PROVIDER,
# OTEL_PYTHON_CONTEXT and OTEL_PROPAGATORS to choose, and a pydantic plugin (as Logfire's is); and a Sentry SDK.
# "made:" lines are telemetry set up; "loaded:" lines are code the environment chose, run inside the app.
FAKE_SDK = {
    "opentelemetry/sdk/__init__.py": "",
    "opentelemetry/sdk/_made.py": (
        "from fake_record import record\n"
        "class Made:\n"
        "    def __init__(self, *a, **k):\n"
        "        record(f'made: {type(self).__name__} {k.get(\"endpoint\", \"\")}')\n"
        "    def __getattr__(self, name):\n"
        "        return lambda *a, **k: None\n"),
    "opentelemetry/sdk/trace/__init__.py": "from .._made import Made\nclass TracerProvider(Made): pass\n",
    "opentelemetry/sdk/trace/export/__init__.py": "from ..._made import Made\nclass BatchSpanProcessor(Made): pass\n",
    "opentelemetry/sdk/metrics/__init__.py": "from .._made import Made\nclass MeterProvider(Made): pass\n",
    "opentelemetry/sdk/metrics/export/__init__.py":
        "from ..._made import Made\nclass PeriodicExportingMetricReader(Made): pass\n",
    "opentelemetry/sdk/_logs/__init__.py": "from .._made import Made\nclass LoggerProvider(Made): pass\n",
    "opentelemetry/sdk/_logs/export/__init__.py": "from ..._made import Made\nclass BatchLogRecordProcessor(Made): pass\n",
    "opentelemetry/exporter/__init__.py": "",
    "opentelemetry/exporter/otlp/__init__.py": "",
    "opentelemetry/exporter/otlp/proto/__init__.py": "",
    "opentelemetry/exporter/otlp/proto/http/__init__.py": "",
    "opentelemetry/exporter/otlp/proto/http/trace_exporter/__init__.py":
        "from opentelemetry.sdk._made import Made\nclass OTLPSpanExporter(Made): pass\n",
    "opentelemetry/exporter/otlp/proto/http/metric_exporter/__init__.py":
        "from opentelemetry.sdk._made import Made\nclass OTLPMetricExporter(Made): pass\n",
    "opentelemetry/exporter/otlp/proto/http/_log_exporter/__init__.py":
        "from opentelemetry.sdk._made import Made\nclass OTLPLogExporter(Made): pass\n",
    "opentelemetry/instrumentation/__init__.py": "from fake_record import record\nrecord('loaded: instrumentation')\n",
    "fake_context.py": (
        "from fake_record import record\n"
        "from opentelemetry.context.contextvars_context import ContextVarsRuntimeContext\n"
        "class Context(ContextVarsRuntimeContext):\n"
        "    def __init__(self):\n"
        "        record('loaded: the context OTEL_PYTHON_CONTEXT names')\n"
        "        super().__init__()\n"),
    "fake_propagator.py": (
        "from fake_record import record\n"
        "from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator\n"
        "class Propagator(TraceContextTextMapPropagator):\n"
        "    def __init__(self):\n"
        "        record('loaded: the propagator OTEL_PROPAGATORS names')\n"
        "        super().__init__()\n"),
    "fake_pydantic_plugin.py": (
        "from fake_record import record\n"
        "record('loaded: a pydantic plugin')\n"
        "class Plugin:\n"
        "    used = False\n"
        "    def new_schema_validator(self, *a, **k):\n"
        "        if not Plugin.used:\n"
        "            Plugin.used = True\n"
        "            record('loaded: a pydantic plugin, given the app\\'s models')\n"
        "        return None, None, None\n"
        "plugin = Plugin()\n"),
    "sentry_sdk/__init__.py": (
        "from fake_record import record\n"
        "record('loaded: sentry_sdk')\n"
        "def init(*a, **k):\n"
        "    record('made: sentry_sdk.init')\n"),
    "fake_telemetry-1.0.dist-info/METADATA": "Metadata-Version: 2.1\nName: fake-telemetry\nVersion: 1.0\n",
    "fake_telemetry-1.0.dist-info/entry_points.txt": (
        "[opentelemetry_tracer_provider]\nfake = opentelemetry.sdk.trace:TracerProvider\n"
        "[opentelemetry_meter_provider]\nfake = opentelemetry.sdk.metrics:MeterProvider\n"
        "[opentelemetry_logger_provider]\nfake = opentelemetry.sdk._logs:LoggerProvider\n"
        "[opentelemetry_context]\nfake = fake_context:Context\n"
        "[opentelemetry_propagator]\nfake = fake_propagator:Propagator\n"
        "[pydantic]\nfake = fake_pydantic_plugin:plugin\n"),
}
# the switches that ask for telemetry: FastAPI's auto-configuration, OTLP export of every signal to a collector on this
# computer, OpenTelemetry's providers, Sentry, Logfire (and its pydantic plugin), Datadog and New Relic
SWITCHES = {
    "FASTAPI_OTEL_AUTO_CONFIGURE": "true", "OTEL_SDK_DISABLED": "false", "OTEL_EXPORTER_OTLP_PROTOCOL": "http/protobuf",
    "OTEL_TRACES_EXPORTER": "otlp", "OTEL_METRICS_EXPORTER": "otlp", "OTEL_LOGS_EXPORTER": "otlp",
    "OTEL_SERVICE_NAME": "daprivacyscanner", "OTEL_RESOURCE_ATTRIBUTES": "host.name=this-computer",
    "OTEL_PYTHON_TRACER_PROVIDER": "fake", "OTEL_PYTHON_METER_PROVIDER": "fake", "OTEL_PYTHON_LOGGER_PROVIDER": "fake",
    "OTEL_PYTHON_LOGGING_AUTO_INSTRUMENTATION_ENABLED": "true",
    "SENTRY_TRACES_SAMPLE_RATE": "1.0", "SENTRY_ENVIRONMENT": "test", "SENTRY_DEBUG": "1",
    "LOGFIRE_TOKEN": "fake", "LOGFIRE_SEND_TO_LOGFIRE": "true", "LOGFIRE_PYDANTIC_PLUGIN_RECORD": "all",
    "DD_TRACE_ENABLED": "true", "NEW_RELIC_LICENSE_KEY": "fake",
}
# and two that choose code OpenTelemetry's API loads as it is imported (an unknown propagator stops the import, and
# with it FastAPI's: the app doesn't start at all)
LOADERS = {"OTEL_PYTHON_CONTEXT": "fake", "OTEL_PROPAGATORS": "fake"}


def _appdir() -> Path | None:
    """DAPRIVACYSCANNER_TEST_APPDIR: an extracted AppImage (squashfs-root) whose Python runs the app here instead of
    this one with the source tree, for a release's check."""
    import os
    folder = os.environ.get("DAPRIVACYSCANNER_TEST_APPDIR")
    return Path(folder) if folder else None


class Hostile:
    """A collector listening on this computer, the fake SDK (written down in `record`), a fake xdg-open that writes
    down the environment it was given, and the switches pointed at the collector."""

    def __init__(self, tmp_path: Path, sdk: bool, loaders: bool = False):
        import socket

        self.tmp = tmp_path
        self.record = tmp_path / "record.txt"
        self.fake = tmp_path / "fake-sdk"
        files = {**FAKE_SDK, "fake_record.py": (f"def record(what):\n    with open({str(self.record)!r}, 'a') as f:\n"
                                                f"        f.write(what + '\\n')\n")}
        for name, text in (files if sdk else {"fake_record.py": files["fake_record.py"]}).items():
            (self.fake / name).parent.mkdir(parents=True, exist_ok=True)
            (self.fake / name).write_text(text)
        self.collector = socket.socket()
        self.collector.bind(("127.0.0.1", 0))
        self.collector.listen(8)
        self.collector.setblocking(False)
        at = f"http://127.0.0.1:{self.collector.getsockname()[1]}"
        self.switches = {**SWITCHES, **(LOADERS if loaders else {}), "OTEL_EXPORTER_OTLP_ENDPOINT": at,
                         "SENTRY_DSN": f"http://public@127.0.0.1:{self.collector.getsockname()[1]}/1",
                         "LOGFIRE_BASE_URL": at, "DD_TRACE_AGENT_URL": at, "NEW_RELIC_HOST": "127.0.0.1"}
        self.bin = tmp_path / "bin"
        self.bin.mkdir()
        self.opened = tmp_path / "xdg-open-env.json"
        xdg = self.bin / "xdg-open"
        xdg.write_text(f"#!{sys.executable} -I\nimport json, os\n"
                       f"with open({str(self.opened) + '.part'!r}, 'w') as f:\n    json.dump(dict(os.environ), f)\n"
                       f"os.rename({str(self.opened) + '.part'!r}, {str(self.opened)!r})\n")
        xdg.chmod(0o755)
        # a program the app runs for its own work (as every host command is): writes down its environment
        recorder = self.bin / "record-env"
        recorder.write_text(f"#!{sys.executable} -I\nimport json, os, sys\n"
                            f"with open(sys.argv[1] + '.part', 'w') as f:\n    json.dump(dict(os.environ), f)\n"
                            f"os.rename(sys.argv[1] + '.part', sys.argv[1])\n")
        recorder.chmod(0o755)
        self.worked = tmp_path / "host-command-env.json"

    def written(self) -> list[str]:
        return self.record.read_text().splitlines() if self.record.exists() else []

    def reached(self) -> bool:
        try:
            self.collector.accept()[0].close()
            return True
        except BlockingIOError:
            return False

    def close(self) -> None:
        self.collector.close()


END_WAIT = 5.0          # seconds a process the test started is waited for once killed


def _alive(pid: int) -> bool:
    """Whether `pid` is a process still running (a zombie, ended and waiting to be reaped, isn't)."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return False
    return stat.rsplit(")", 1)[1].split()[0] != "Z"


def _descendants(pid: int) -> list[int]:
    """The processes under `pid`, children first, as /proc says now."""
    children: dict[int, list[int]] = {}
    for d in Path("/proc").iterdir():
        if d.name.isdigit():
            try:
                ppid = int((d / "stat").read_text().rsplit(")", 1)[1].split()[1])
            except (OSError, ValueError, IndexError):
                continue
            children.setdefault(ppid, []).append(int(d.name))
    out, todo = [], list(children.get(pid, []))
    while todo:
        child = todo.pop(0)
        out.append(child)
        todo += children.get(child, [])
    return out


def _naming(text: str) -> list[int]:
    """The processes, other than this one, whose command line names `text` (a test's own folder)."""
    import os
    out = []
    for d in Path("/proc").iterdir():
        if d.name.isdigit() and int(d.name) != os.getpid():
            try:
                if text.encode() in (d / "cmdline").read_bytes() and _alive(int(d.name)):
                    out.append(int(d.name))
            except OSError:
                pass
    return out


def _end(pids: list[int], limit: float = END_WAIT) -> list[int]:
    """Each of `pids` killed, then waited for `limit` seconds at most; those still running."""
    import os
    import signal
    import time
    for pid in pids:
        try:
            os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    deadline = time.monotonic() + limit
    while (left := [pid for pid in pids if _alive(pid)]) and time.monotonic() < deadline:
        time.sleep(0.02)
    return left


@pytest.fixture
def apps(tmp_path):
    """The app processes a test starts (AppProcess adds each here as soon as it is started), ended whatever the test's
    outcome, each with what it started, and waited for, a few seconds at most. Then no process may be left naming the
    test's folder (the app's, its fakes', anything they started): one found is ended too, and the test fails. A test
    whose assertion fired inside AppProcess() left its app running for hours before."""
    started: list[AppProcess] = []
    yield started
    for app in started:
        app.close()
    left = _naming(str(tmp_path))
    stuck = _end(left)
    assert not left, f"the test left processes behind: {left}" + (f", {stuck} still running" if stuck else "")


class AppProcess:
    """The real app (__main__.main, --no-open: its server, as in the browser) in a process of its own: the test's own
    folders, nothing on PATH but the fake xdg-open, the administrator helper never looked for on this computer.
    `path` goes first on its sys.path; `probe`: once the test asks (probe()), it prints OpenTelemetry's providers.
    `started` (the `apps` fixture's list) gets it as soon as its process exists; one that fails to come up is ended
    before the error goes on."""

    def __init__(self, tmp_path: Path, env: dict[str, str], started: list, path=(), probe: bool = False):
        import os
        import textwrap
        import threading

        appdir = _appdir()
        python = str(appdir / "usr/python/bin/python3") if appdir else sys.executable
        home = tmp_path / "home"
        home.mkdir(mode=0o700)
        runtime = tmp_path / "runtime"
        runtime.mkdir(mode=0o700)
        base = {"HOME": str(home), "PATH": str(tmp_path / "bin"), "LC_ALL": "C.UTF-8", "XDG_RUNTIME_DIR": str(runtime),
                **{v: str(home / rel) for v, rel in (("XDG_CONFIG_HOME", ".config"), ("XDG_DATA_HOME", ".local/share"),
                                                     ("XDG_STATE_HOME", ".local/state"), ("XDG_CACHE_HOME", ".cache"))}}
        self.trigger = tmp_path / "probe-now"
        code = textwrap.dedent(f"""
            import sys
            sys.path[:0] = {[str(p) for p in path] + ([] if appdir else [str(SRC)])!r}
            from daprivacyscanner import privileged
            privileged.INSTALLED_HELPER = privileged.Path({str(tmp_path / "no-helper/daprivacyscanner-helper")!r})
        """)
        if probe:
            code += textwrap.dedent(f"""
                import os, threading, time
                def probe():
                    while not os.path.exists({str(self.trigger)!r}):
                        time.sleep(0.02)
                    from opentelemetry import metrics, trace
                    try:
                        from opentelemetry import logs
                    except ImportError:
                        from opentelemetry import _logs as logs
                    import json
                    from daprivacyscanner import no_telemetry
                    from daprivacyscanner.host import Host
                    print("problems", json.dumps(no_telemetry.problems()), flush=True)
                    Host.local().run("record-env", {str(tmp_path / "host-command-env.json")!r})
                    print("providers", *(type(p).__name__ for p in (trace.get_tracer_provider(),
                          metrics.get_meter_provider(), logs.get_logger_provider())), flush=True)
                threading.Thread(target=probe, daemon=True).start()
            """)
        code += "from daprivacyscanner.__main__ import main\nmain(['--no-open'])\n"
        self.lines: list[str] = []
        self._eof = False
        self._changed = threading.Condition()
        self.proc = subprocess.Popen([python, "-I", "-c", code], env={**base, **env}, stdin=subprocess.DEVNULL,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd=tmp_path)
        started.append(self)
        try:
            threading.Thread(target=self._read, daemon=True).start()
            link = self.wait_for_line("http://127.0.0.1:", 60).strip()
            self.base = link.split("/?t=")[0]
            page = self.request("GET", link[len(self.base):], token=None)
            assert page[0] == 200, page
            self.token = page[1].split('data-token="', 1)[1].split('"', 1)[0]
            assert os.environ.get("DAPRIVACYSCANNER_TEST_APPDIR") is None or appdir is not None
        except BaseException:
            self.close()
            raise

    def _read(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            with self._changed:
                self.lines.append(line.rstrip("\n"))
                self._changed.notify_all()
        with self._changed:
            self._eof = True
            self._changed.notify_all()

    def wait_for_line(self, text: str, limit: float) -> str:
        import time
        deadline = time.monotonic() + limit
        with self._changed:
            while True:
                found = next((line for line in self.lines if text in line), None)
                if found is not None:
                    return found
                left = deadline - time.monotonic()
                if left <= 0 or self._eof:
                    printed = "\n".join(self.lines)
                    raise AssertionError(f"no line with {text!r} within {limit} s; it printed:\n{printed}")
                self._changed.wait(min(left, 0.2))

    def request(self, method: str, path: str, body: dict | None = None, token: str | None = "") -> tuple[int, str]:
        import json
        import urllib.error
        import urllib.request
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["X-Token"] = token or self.token
        req = urllib.request.Request(self.base + path, method=method, headers=headers,
                                     data=json.dumps(body).encode() if body is not None else None)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=20) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    def probe(self) -> tuple[list[str], list[str]]:
        """What the running app says, once asked: OpenTelemetry's providers as anything asking for one now gets them
        (the API loads one the environment names when none is set), and no_telemetry.problems(); a host command is run
        on the way, as the app runs one (Host.local), which writes down its environment."""
        import json
        self.trigger.touch()
        providers = self.wait_for_line("providers ", 20).split()[1:]
        return providers, json.loads(self.wait_for_line("problems ", 1).split(" ", 1)[1])

    def quit(self) -> int:
        """Quit, as the page's Quit does; the exit status, within 20 seconds."""
        assert self.request("POST", "/api/quit", {})[0] == 200
        return self.proc.wait(20)

    def close(self) -> None:
        """The app and everything it started, killed, and waited for END_WAIT seconds at most (the app reaped)."""
        stuck = _end(_descendants(self.proc.pid) + [self.proc.pid])
        try:
            self.proc.wait(END_WAIT)
        except subprocess.TimeoutExpired:
            pass
        assert not stuck, f"still running after {END_WAIT:g} s: {stuck}"


def _use(app: AppProcess, hostile: Hostile) -> None:
    """Requests of each kind through the app's server, a program started by the app, and its Quit."""
    import time
    assert app.request("GET", "/api/undo")[0] == 200
    assert app.request("GET", "/api/report")[0] == 400                  # no scan yet
    assert app.request("GET", "/api/no-such-thing")[0] == 404
    assert app.request("GET", "/api/undo", token="wrong")[0] == 403
    assert app.request("POST", "/api/open", {"link": 7})[0] == 400
    assert app.request("POST", "/api/open", {"link": "tails"})[0] == 200  # xdg-open, the fake, in the bin folder
    deadline = time.monotonic() + 20
    while not hostile.opened.exists():
        assert time.monotonic() < deadline, "xdg-open wasn't started"
        time.sleep(0.02)



@pytest.mark.parametrize("sdk", [True, False], ids=["the SDK beside it, as from source", "no SDK, as in the AppImage"])
def test_an_environment_that_asks_for_telemetry_gets_none(tmp_path, sdk, apps):
    """The app, started with every switch that asks for telemetry set (FastAPI's auto-configuration and OTLP export of
    every signal to a collector on this computer, OpenTelemetry's providers, Sentry, Logfire, Datadog, New Relic),
    with an SDK there to act on them and without one: it starts, answers, starts a program and quits as ever (exit 0;
    without the SDK FastAPI's auto-configuration stopped the server's start before the setting was given), and
    nothing is set up (no provider, exporter or Sentry client made) and nothing reaches the collector."""
    hostile = Hostile(tmp_path, sdk)
    app = AppProcess(tmp_path, hostile.switches, apps, path=[hostile.fake])
    try:
        _use(app, hostile)
        assert app.quit() == 0, "\n".join(app.lines)
    finally:
        app.close()
    try:
        assert not [w for w in hostile.written() if w.startswith("made:")], hostile.written()
        assert not hostile.reached(), "something reached the collector"
        assert not any("telemetry" in line.lower() or "Traceback" in line for line in app.lines), app.lines
    finally:
        hostile.close()


@pytest.mark.parametrize("sdk", [True, False], ids=["the SDK beside it, as from source", "no SDK, as in the AppImage"])
def test_every_switch_is_gone_before_any_library_reads_it(tmp_path, sdk, apps):
    """The same, with OTEL_PYTHON_CONTEXT and OTEL_PROPAGATORS too (OpenTelemetry's API loads what they name as it is
    imported; a name it doesn't know stopped FastAPI's import, and the app's start). no_telemetry.seal(), first in
    __main__.main: no code the environment chose is loaded (that context or propagator, a pydantic plugin given the
    app's models, sentry_sdk, an instrumentation); OpenTelemetry's providers are its no-op ones for good (asked after
    the start, when the API would load the ones named); the running app has no problems() to report; a program it
    runs for its own work gets none of the switches, and the off switches; and the user's browser, which it opens for
    them on a link, gets their environment as they set it, every one of those switches theirs, none of the app's off
    switches added."""
    import json
    from daprivacyscanner import no_telemetry
    hostile = Hostile(tmp_path, sdk, loaders=True)
    app = AppProcess(tmp_path, hostile.switches, apps, path=[hostile.fake], probe=True)
    try:
        _use(app, hostile)
        providers, problems = app.probe()
        assert app.quit() == 0, "\n".join(app.lines)
    finally:
        app.close()
    try:
        assert hostile.written() == [] and not hostile.reached(), hostile.written()
        assert providers == ["NoOpTracerProvider", "NoOpMeterProvider", "NoOpLoggerProvider"], providers
        assert problems == [], problems
        worked = json.loads(hostile.worked.read_text())
        assert not [k for k in worked if k in hostile.switches and worked[k] == hostile.switches[k]], worked
        assert all(worked.get(k) == v for k, (v, _why) in no_telemetry.OFF.items()), worked
        assert worked["PYDANTIC_DISABLE_PLUGINS"] == "__all__" and "OTEL_PROPAGATORS" not in worked
        opened = json.loads(hostile.opened.read_text())                  # xdg-open on a link: the user's browser
        assert {k: opened.get(k) for k in hostile.switches} == hostile.switches
        assert opened["OTEL_SDK_DISABLED"] == "false" and "PYDANTIC_DISABLE_PLUGINS" not in opened
    finally:
        hostile.close()


def test_instrumentation_loaded_before_the_app_makes_it_refuse_plainly(tmp_path, apps):
    """From source, a sitecustomize on PYTHONPATH (as OpenTelemetry's auto-instrumentation puts there) runs before
    any of the app's code: the app refuses to start, says why in a sentence, and leaves no traceback. (The AppImage's
    Python runs with -I, which reads no PYTHONPATH.)"""
    if _appdir() is not None:
        pytest.skip("the AppImage's Python reads no PYTHONPATH")
    hostile = Hostile(tmp_path, sdk=True)
    preload = tmp_path / "preload"
    preload.mkdir()
    (preload / "sitecustomize.py").write_text("import opentelemetry.instrumentation\n")
    code = f"import sys; sys.path.insert(0, {str(SRC)!r}); from daprivacyscanner.__main__ import main; main(['--version'])"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60, cwd=tmp_path,
                         env={"HOME": str(tmp_path), "PATH": str(hostile.bin), "PYTHONPATH": f"{preload}:{hostile.fake}",
                              **hostile.switches})
    hostile.close()
    assert "loaded: instrumentation" in hostile.written()                 # it did run first
    assert out.returncode != 0 and "DA Privacy Kit" not in out.stdout
    assert "Traceback" not in out.stderr and "telemetry" in out.stderr.lower(), out.stderr


# ------------------------------------------------------------------ what the app opens for the user

USERS_OWN = {"OTEL_EXPORTER_OTLP_ENDPOINT": "https://collector.example", "OTEL_SERVICE_NAME": "my-own-tools",
             "LANG": "de_DE.UTF-8"}


def _user_and_sealed(tmp_path, monkeypatch) -> tuple[dict[str, str], dict[str, str], Path]:
    """The user's environment as it was before the seal (an OTEL_ setting of their own for their tools, their locale,
    the AppImage's variables), this process's sealed one, and a program that writes down the environment it gets."""
    from daprivacyscanner import no_telemetry
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    recorder = bin_ / "record-env"
    recorder.write_text(f"#!{sys.executable} -I\nimport json, os, sys\n"
                        "with open(sys.argv[1], 'w') as f:\n    json.dump(dict(os.environ), f)\n")
    recorder.chmod(0o755)
    users = {"HOME": str(tmp_path), "PATH": str(bin_), "APPIMAGE": "/opt/DAPrivacyKit.AppImage", **USERS_OWN}
    monkeypatch.setattr(no_telemetry, "_BEFORE", dict(users))
    return users, no_telemetry.child_environment(users), recorder


def test_a_folder_opened_for_the_user_gets_their_environment_and_the_apps_own_work_the_sealed_one(tmp_path,
                                                                                                    monkeypatch):
    """host.run, as the app runs every program: one that is part of its work gets the sealed environment (no switch,
    every off switch, LC_ALL=C for output it reads); one it opens for the user (their file manager on a folder,
    for_user) gets the user's own, as they set it: their OTEL_ settings for their own tools, their locale, none of the
    app's off switches. Neither gets the AppImage's variables."""
    import json

    from daprivacyscanner import no_telemetry
    from daprivacyscanner.host import Host, SystemRunner
    users, sealed, _ = _user_and_sealed(tmp_path, monkeypatch)
    host = Host(home=tmp_path, environ=sealed, runner=SystemRunner(sealed))
    assert host.run("record-env", str(tmp_path / "work.json")).ok
    assert host.run("record-env", str(tmp_path / "user.json"), for_user=True).ok
    work, user = json.loads((tmp_path / "work.json").read_text()), json.loads((tmp_path / "user.json").read_text())
    assert not [k for k in USERS_OWN if k.startswith("OTEL_") and k in work] and work["LC_ALL"] == "C"
    assert all(work[k] == v for k, (v, _why) in no_telemetry.OFF.items())
    assert {k: user.get(k) for k in USERS_OWN} == USERS_OWN and "LC_ALL" not in user
    assert not set(no_telemetry.OFF) & set(user)
    assert "APPIMAGE" not in work and "APPIMAGE" not in user


def test_the_link_the_browser_page_and_the_users_app_are_opened_with_their_environment(tmp_path, monkeypatch):
    """The other programs the app opens for the user, each given the user's own environment: their browser on an
    About link (xdg-open), their browser on the app's page in --browser mode (webbrowser, from a process of its own:
    setting this process's environment back for the call would hand it to whatever else started meanwhile), and an
    app of theirs that "What does this app keep?" starts and watches."""
    import subprocess as sp

    from daprivacyscanner import app as app_mod, host as host_mod, server
    from daprivacyscanner.host import Host, SystemRunner
    from daprivacyscanner.tools import appwatch, menu
    users, sealed, _ = _user_and_sealed(tmp_path, monkeypatch)
    expected = {k: v for k, v in users.items() if k != "APPIMAGE"}
    given: dict[str, dict] = {}

    class Started:
        def __init__(self, argv, **kw):
            given[argv[0]] = kw["env"]
    monkeypatch.setattr(server.subprocess, "Popen", Started)
    server.default_open_url("https://tails.net/")
    assert given["xdg-open"] == expected

    def run_process(argv, timeout, **popen):
        given["browser"] = {"argv": argv, **popen["env"]}
        return sp.CompletedProcess(argv, 0)
    monkeypatch.setattr(host_mod, "run_process", run_process)
    assert app_mod.open_in_browser("file:///run/user/1000/daprivacyscanner/open.html") is True
    argv = given["browser"].pop("argv")
    assert argv[1:4] == ["-I", "-c", app_mod.OPEN_PAGE] and argv[4].startswith("file:///") and given["browser"] == expected

    host = Host(home=tmp_path, environ=sealed, runner=SystemRunner(sealed))
    appwatch.start(host, menu.App("xed", "Text Editor", ["/usr/bin/xed"], "native"), "t0k",
                   spawn=lambda argv, **kw: given.setdefault("app", kw["env"]))
    assert given["app"] == expected


# ------------------------------------------------------------------ the tests' own processes

def test_an_app_whose_start_fails_inside_the_test_is_ended_at_once(tmp_path, apps, monkeypatch):
    """What left two copies of the app running for hours: an assertion that fired inside AppProcess(), after its process
    had started, so the test never held it and nothing ended it. It is ended, with what it started, before the error
    goes on; and the `apps` fixture then finds nothing left."""
    hostile = Hostile(tmp_path, sdk=False)
    monkeypatch.setattr(AppProcess, "request", lambda self, *a, **kw: (500, "not the page"))
    try:
        with pytest.raises(AssertionError, match="not the page"):
            AppProcess(tmp_path, hostile.switches, apps, path=[hostile.fake])
    finally:
        hostile.close()
    assert len(apps) == 1 and apps[0].proc.poll() is not None
    assert _naming(str(tmp_path)) == []


def test_a_process_left_naming_the_tests_folder_is_found_and_ended(tmp_path):
    """The check the `apps` fixture makes after every test: a process whose command line names the test's folder is
    found, and ended within END_WAIT seconds."""
    import time
    proc = subprocess.Popen([sys.executable, "-I", "-c", "import time; time.sleep(120)", str(tmp_path)])
    try:
        deadline = time.monotonic() + END_WAIT
        while proc.pid not in _naming(str(tmp_path)):
            assert time.monotonic() < deadline, "the process wasn't found"
            time.sleep(0.02)
        assert _end([proc.pid]) == []
        assert proc.wait(END_WAIT) != 0 and _naming(str(tmp_path)) == []
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(END_WAIT)


# ------------------------------------------------------------------ what the app and its docs promise

USER_TEXTS = ("README.md", "SECURITY.md", "docs/MANUAL.md", "docs/TECHNICAL.md", "packaging/README.md",
              "src/daprivacyscanner/web/app.js", "src/daprivacyscanner/web/index.html", "src/daprivacyscanner/about.py")
ABSOLUTE = ("nothing leaves this", "nothing leaves the computer", "sends nothing by itself", "sends nothing about",
            "nothing can turn", "nothing that can turn", "nothing that could switch", "can't be manipulated",
            "cannot be manipulated", "telemetry of any kind", "phones home", "phone home",
            "the app never reaches the network")


def test_the_no_telemetry_promise_says_what_is_done_and_how_far_it_sees():
    """The owner's decision of 2026-12-22 (W): what users read, in the docs and on the page, says what the app does
    about telemetry and that it guards against what is known, never an absolute verdict ("nothing leaves this
    computer", "nothing can turn it on", "never phones home"). A scan is said not to use the network, which is what
    it guarantees (design rule 4)."""
    for rel in USER_TEXTS:
        text = " ".join((ROOT / rel).read_text(encoding="utf-8").split()).lower()
        found = [phrase for phrase in ABSOLUTE if phrase in text]
        assert not found, (rel, found)
    for rel in ("README.md", "docs/MANUAL.md", "docs/TECHNICAL.md"):
        text = " ".join((ROOT / rel).read_text(encoding="utf-8").split())
        assert "no telemetry, analytics or crash reporting of its own" in text, rel
        assert "can't prove that nothing else on" in text, rel
    page = (PACKAGE / "web/app.js").read_text(encoding="utf-8") + (PACKAGE / "web/index.html").read_text(encoding="utf-8")
    assert page.count("never uses the network") == 2 and "it doesn't use the network" in page
    assert "The app has no crash or error reporting" in page
