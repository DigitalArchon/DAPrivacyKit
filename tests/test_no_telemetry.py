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
