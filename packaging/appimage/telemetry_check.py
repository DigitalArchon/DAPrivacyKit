"""No telemetry in what DA Privacy Kit is built from, and nothing in the AppImage that could switch it on
(docs/TECHNICAL.md, design rule 10: nothing leaves the app that the user didn't start). The lists are the DA apps'
shared module's (src/daprivacyscanner/no_telemetry.py: denied() and TELEMETRY_MODULES), as the app's own refusal at
start uses them: one list; npm's names, which it has none of, are kept here.

    telemetry_check.py locks LOCK...    every package a lock names (pip's *.lock, npm's package-lock.json): none is a
                                        telemetry package. The tests run it on every lock in the repository.
    telemetry_check.py python PREFIX    the AppImage's Python (build.sh, before it is packed): no telemetry package
                                        installed (by its name or by what it installs), no plugin that pydantic or
                                        OpenTelemetry's API would load by themselves, and no code run as Python
                                        starts (sitecustomize, usercustomize, a .pth file's import line)

Exit status 1, with each problem and why, when anything is found. Standard library only (the build runs it with its own
Python, -I)."""

from __future__ import annotations

import configparser
import functools
import json
import re
import sys
from pathlib import Path

# npm's names for the same kinds of package, for the front-end test's tools (tests/web, never shipped): the shared
# module's list is pip's names alone
DENIED_NPM: dict[str, str] = {
    "@scarf/scarf": "install-time analytics",
    "posthog-js": "PostHog's product analytics", "posthog-node": "PostHog's product analytics",
    "mixpanel": "Mixpanel's product analytics", "mixpanel-browser": "Mixpanel's product analytics",
    "analytics-node": "Segment's analytics", "newrelic": "New Relic's agent", "dd-trace": "Datadog's tracing",
    "rollbar": "Rollbar's error reports", "applicationinsights": "Azure Application Insights' telemetry",
    "elastic-apm-node": "Elastic's APM agent", "logrocket": "LogRocket's session recording",
}
DENIED_NPM_PREFIXES: dict[str, str] = {
    "@sentry/": "Sentry's error and crash reports", "@segment/": "Segment's analytics",
    "@amplitude/": "Amplitude's product analytics", "@bugsnag/": "Bugsnag's error reports",
    "@datadog/": "Datadog's agents", "@opentelemetry/sdk-": "a part of OpenTelemetry's SDK",
    "@opentelemetry/exporter-": "an OpenTelemetry exporter", "@opentelemetry/instrumentation": "auto-instrumentation",
    "@vercel/analytics": "Vercel's analytics", "@honeybadger-io/": "Honeybadger's error reports",
    "statsig-": "Statsig's events",
}
# entry point groups whose plugins load by themselves: pydantic loads every "pydantic" plugin installed beside it as
# models are made (Logfire's is one), and OpenTelemetry's API loads providers, a context and propagators by name. Only
# the API's own entries are expected.
PLUGIN_GROUPS = re.compile(r"pydantic$|opentelemetry_\w+$")
OWN_PLUGINS = {"opentelemetry-api"}


SHARED = Path(__file__).resolve().parents[2] / "src" / "daprivacyscanner" / "no_telemetry.py"
WHY = "it exists to send telemetry (the DA apps' shared list: no_telemetry.DENIED_DISTRIBUTIONS)"


@functools.lru_cache(maxsize=1)
def shared():
    """The DA apps' shared module, no_telemetry.py, from this source tree (by its path: this runs with -I, in the
    build too): its DENIED_DISTRIBUTIONS (denied()) and TELEMETRY_MODULES are the lists, the app's refusal at start
    and these checks alike."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("no_telemetry", SHARED)
    if spec is None or spec.loader is None:
        raise SystemExit(f"{SHARED} can't be loaded")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def normalise(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def why_denied(name: str) -> str | None:
    """Why a Python distribution named `name` may not be used (the shared module's denied()), or None."""
    return WHY if shared().denied([name]) else None


def why_denied_npm(name: str) -> str | None:
    if name in DENIED_NPM:
        return DENIED_NPM[name]
    return next((why for prefix, why in DENIED_NPM_PREFIXES.items() if name.startswith(prefix)), None)


def lock_names(path: Path) -> list[str]:
    """The packages a lock names: pip's `name==version` lines, or every package in npm's package-lock.json."""
    text = path.read_text(encoding="utf-8")
    if path.name == "package-lock.json":
        data = json.loads(text)
        return sorted({info.get("name") or key.rsplit("node_modules/", 1)[-1]
                       for key, info in data.get("packages", {}).items() if key})
    return re.findall(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)==", text, re.M)


def check_locks(paths: list[Path]) -> list[str]:
    problems = []
    for path in paths:
        npm = path.name == "package-lock.json"
        for name in lock_names(path):
            why = why_denied_npm(name) if npm else why_denied(name)
            if why:
                problems.append(f"{path}: {name}: {why}")
    return problems


def _dist_name(info: Path) -> str:
    """A .dist-info folder's project name, from its METADATA (its folder's name where that can't be read)."""
    try:
        for line in (info / "METADATA").read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("Name:"):
                return line.split(":", 1)[1].strip()
            if not line:
                break
    except OSError:
        pass
    return info.name[:-len(".dist-info")].rpartition("-")[0]


def check_python(prefix: Path) -> list[str]:
    """What is wrong with the Python at `prefix` (an AppImage's usr/python), for the build to fail on."""
    problems = []
    libs = sorted(p for p in prefix.glob("lib/python3*") if p.is_dir())
    if not libs:
        return [f"{prefix}: no lib/python3* in it"]
    for lib in libs:
        site = lib / "site-packages"
        for folder in (lib, site):
            for name in ("sitecustomize.py", "usercustomize.py", "sitecustomize", "usercustomize"):
                if (folder / name).exists():
                    problems.append(f"{folder / name}: runs as Python starts, before the app")
        if not site.is_dir():
            continue
        for pth in sorted(site.glob("*.pth")):
            lines = pth.read_text(encoding="utf-8", errors="replace").splitlines()
            if any(re.match(r"import[ \t]", line) for line in lines):
                problems.append(f"{pth}: a line of it runs as Python starts, before the app")
        for info in sorted(site.glob("*.dist-info")):
            name = _dist_name(info)
            why = why_denied(name)
            if why:
                problems.append(f"{info.name}: {name}: {why}")
            entry_points = info / "entry_points.txt"
            if not entry_points.is_file() or normalise(name) in OWN_PLUGINS:
                continue
            parser = configparser.ConfigParser(delimiters=("=",), interpolation=None)
            parser.optionxform = str                 # names as written (configparser lowers them)
            try:
                parser.read_string(entry_points.read_text(encoding="utf-8", errors="replace"))
            except configparser.Error as e:
                problems.append(f"{entry_points}: can't be read ({e.__class__.__name__})")
                continue
            for group in parser.sections():
                if PLUGIN_GROUPS.match(group) and parser.options(group):
                    problems.append(f"{info.name}: {name}: a plugin in [{group}], which loads by itself")
        for module in shared().TELEMETRY_MODULES:
            path = site / module.replace(".", "/")
            if path.is_dir() or path.with_suffix(".py").is_file():
                problems.append(f"{path}: telemetry code (the DA apps' shared list: no_telemetry.TELEMETRY_MODULES)")
    return problems


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[0] not in ("locks", "python"):
        print(__doc__, file=sys.stderr)
        return 2
    paths = [Path(a) for a in argv[1:]]
    problems = check_locks(paths) if argv[0] == "locks" else [p for prefix in paths for p in check_python(prefix)]
    for problem in problems:
        print(f"telemetry: {problem}", file=sys.stderr)
    if problems:
        print("Nothing that sends telemetry, or can be switched on to, goes into DA Privacy Kit "
              "(packaging/appimage/telemetry_check.py).", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
