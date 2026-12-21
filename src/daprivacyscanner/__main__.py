"""Where every run of DA Privacy Kit begins: `python -m daprivacyscanner` (the AppImage's AppRun, scheduled scans, the
units and right-click entries the app sets up) and the `daprivacyscanner` command (pyproject's script).

Nothing here, or in the package's __init__, imports anything but the standard library (no_telemetry is the DA apps'
shared module, standard library alone), so the telemetry seal comes before any third-party package is imported: app
imports uvicorn and the server, which imports FastAPI, which brings OpenTelemetry's API (it reads OTEL_* variables as
it is imported, and loads the code OTEL_PYTHON_CONTEXT and OTEL_PROPAGATORS name) and pydantic (which loads every
plugin installed beside it as the server's routes are made). The modules that run as programs of their own (helper.py,
probe.py, tools/torgate.py, dnsfilter.py, xfocus.py) use the standard library alone (tests/test_no_telemetry.py)."""

from __future__ import annotations

from .no_telemetry import seal


def main(argv: list[str] | None = None) -> None:
    # first: the switches out of the environment, the off switches in, OpenTelemetry's providers pinned to no-ops,
    # and a refusal, said in a sentence, where telemetry code was loaded before this ran (no_telemetry.seal)
    seal()
    from .app import main as run

    run(argv)


if __name__ == "__main__":
    main()
