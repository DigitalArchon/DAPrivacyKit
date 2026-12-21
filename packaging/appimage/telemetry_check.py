"""No telemetry in what DA Privacy Kit is built from, and nothing in the AppImage that could switch it on
(docs/TECHNICAL.md, design rule 10: nothing leaves the app that the user didn't start).

    telemetry_check.py locks LOCK...    every package a lock names (pip's *.lock, npm's package-lock.json): none is a
                                        telemetry package (DENIED). The tests run it on every lock in the repository.
    telemetry_check.py python PREFIX    the AppImage's Python (build.sh, before it is packed): no telemetry package
                                        installed (by its name or by what it installs), no plugin that pydantic or
                                        OpenTelemetry's API would load by themselves, and no code run as Python
                                        starts (sitecustomize, usercustomize, a .pth file's import line)

Exit status 1, with each problem and why, when anything is found. Standard library only (the build runs it with its own
Python, -I)."""

from __future__ import annotations

import configparser
import json
import re
import sys
from pathlib import Path

# Python packages that send, or exist to send, data about a program, its use, its machine or its errors: OpenTelemetry's
# SDK, exporters and auto-instrumentation (the API alone, which FastAPI needs, sends nothing and is pinned off), crash
# and error reporters, APM agents, metrics senders, product analytics
DENIED: dict[str, str] = {
    "opentelemetry-sdk": "OpenTelemetry's SDK, which makes the API's spans, metrics and logs real",
    "opentelemetry-distro": "OpenTelemetry's auto-configuration",
    "opentelemetry-contrib-instrumentations": "OpenTelemetry's auto-instrumentation",
    "sentry-sdk": "Sentry's error and crash reports",
    "raven": "Sentry's old error and crash reports",
    "ddtrace": "Datadog's tracing and profiling",
    "datadog": "Datadog's metrics and events",
    "newrelic": "New Relic's agent",
    "logfire": "Pydantic Logfire's tracing (a pydantic plugin too)",
    "posthog": "PostHog's product analytics",
    "mixpanel": "Mixpanel's product analytics",
    "amplitude": "Amplitude's product analytics",
    "amplitude-analytics": "Amplitude's product analytics",
    "statsig": "Statsig's events",
    "statsig-python-core": "Statsig's events",
    "segment-analytics-python": "Segment's analytics",
    "analytics-python": "Segment's analytics",
    "rudder-sdk-python": "RudderStack's analytics",
    "snowplow-tracker": "Snowplow's analytics",
    "rollbar": "Rollbar's error reports",
    "bugsnag": "Bugsnag's error reports",
    "honeybadger": "Honeybadger's error reports",
    "airbrake": "Airbrake's error reports",
    "applicationinsights": "Azure Application Insights' telemetry",
    "elastic-apm": "Elastic's APM agent",
    "scout-apm": "Scout's APM agent",
    "aws-xray-sdk": "AWS X-Ray's tracing",
    "pyroscope-io": "Pyroscope's profiling",
    "statsd": "metrics sent to a StatsD server",
    "prometheus-client": "metrics served or pushed to Prometheus",
}
DENIED_PREFIXES: dict[str, str] = {
    "opentelemetry-exporter-": "an OpenTelemetry exporter, which sends spans, metrics or logs",
    "opentelemetry-instrumentation": "OpenTelemetry's auto-instrumentation",
    "opentelemetry-sdk-": "a part of OpenTelemetry's SDK",
    "opencensus": "OpenCensus' tracing and metrics",
    "azure-monitor-opentelemetry": "Azure Monitor's telemetry",
}
# npm: the front-end test's tools (tests/web), never shipped; the same kinds of package, by npm's names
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
# what such packages install, found by the files themselves (a wheel renamed, or code vendored into another package)
DENIED_MODULES: dict[str, str] = {
    "opentelemetry/sdk": DENIED["opentelemetry-sdk"],
    "opentelemetry/exporter": DENIED_PREFIXES["opentelemetry-exporter-"],
    "opentelemetry/instrumentation": DENIED_PREFIXES["opentelemetry-instrumentation"],
    "opentelemetry/distro": DENIED["opentelemetry-distro"],
    **{m: DENIED[d] for m, d in (
        ("sentry_sdk", "sentry-sdk"), ("raven", "raven"), ("ddtrace", "ddtrace"), ("datadog", "datadog"),
        ("newrelic", "newrelic"), ("logfire", "logfire"), ("posthog", "posthog"), ("mixpanel", "mixpanel"),
        ("amplitude", "amplitude"), ("statsig", "statsig"), ("segment", "segment-analytics-python"),
        ("analytics", "analytics-python"), ("rudderstack", "rudder-sdk-python"), ("snowplow_tracker", "snowplow-tracker"),
        ("rollbar", "rollbar"), ("bugsnag", "bugsnag"), ("honeybadger", "honeybadger"), ("airbrake", "airbrake"),
        ("applicationinsights", "applicationinsights"), ("elasticapm", "elastic-apm"), ("scout_apm", "scout-apm"),
        ("aws_xray_sdk", "aws-xray-sdk"), ("pyroscope", "pyroscope-io"), ("statsd", "statsd"),
        ("prometheus_client", "prometheus-client"))},
    "opencensus": DENIED_PREFIXES["opencensus"],
}
# entry point groups whose plugins load by themselves: pydantic loads every "pydantic" plugin installed beside it as
# models are made (Logfire's is one), and OpenTelemetry's API loads providers, a context and propagators by name. Only
# the API's own entries are expected.
PLUGIN_GROUPS = re.compile(r"pydantic$|opentelemetry_\w+$")
OWN_PLUGINS = {"opentelemetry-api"}


def normalise(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def why_denied(name: str) -> str | None:
    """Why a Python distribution named `name` may not be used, or None."""
    n = normalise(name)
    if n in DENIED:
        return DENIED[n]
    return next((why for prefix, why in DENIED_PREFIXES.items() if n.startswith(prefix)), None)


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
        for module, why in DENIED_MODULES.items():
            if (site / module).is_dir() or (site / f"{module}.py").is_file():
                problems.append(f"{site / module}: {why}")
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
