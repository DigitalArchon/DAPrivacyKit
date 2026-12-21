"""Where every run of DA Privacy Kit begins: `python -m daprivacyscanner` (the AppImage's AppRun, scheduled scans, the
units and right-click entries the app sets up) and the `daprivacyscanner` command (pyproject's script).

Nothing here, or in the package's __init__, imports anything but the standard library, so what `main` does first is
done before any third-party package is imported: app imports uvicorn and the server, which imports FastAPI, which
brings OpenTelemetry's API (it reads OTEL_* variables as it is imported) and pydantic (which loads every plugin
installed beside it as the server's routes are made). The modules that run as programs of their own (helper.py,
probe.py, tools/torgate.py, dnsfilter.py, xfocus.py) use the standard library alone (tests/test_no_telemetry.py)."""

from __future__ import annotations


def main(argv: list[str] | None = None) -> None:
    # no_telemetry.seal(), shared with the other DA apps, goes here first, before the import below
    from .app import main as run

    run(argv)


if __name__ == "__main__":
    main()
