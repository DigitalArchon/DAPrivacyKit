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
