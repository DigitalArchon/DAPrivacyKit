"""The review of 2026-12-28: View offline… with no room left for the viewer's own files leaves no copy of the download, and no
display of its own running."""

from __future__ import annotations

import pytest

from daprivacyscanner.tools import browser as B
from daprivacyscanner.tools import viewer as V
from test_viewer import check, host, set_up  # noqa: F401 - host is a fixture

FULL = OSError(28, "No space left on device")


def full(*_a, **_k):
    raise FULL


@pytest.mark.parametrize("where", ["own_folder", "identity_files", "snapshot"])
def test_a_view_that_finds_no_room_leaves_nothing(host, monkeypatch, where):  # noqa: F811
    set_up(host)
    private = host.home / "TempBrowser/.tor-browser-app"
    private.mkdir(parents=True, exist_ok=True)
    c, ended = check(host, "report.pdf"), []
    display = type("Display", (), {"pid": 4194400})()
    monkeypatch.setattr(V.sandbox, "own_display", lambda *a, **k: True)
    monkeypatch.setattr(V, "_start_display", lambda h, v, own, spawn: (V.sandbox.display(h, own, landlock=False), display))
    monkeypatch.setattr(B, "_end_nested", lambda h, p: ended.append(p))
    monkeypatch.setattr(*{"own_folder": (V, "own_folder"), "identity_files": (V.sandbox, "identity_files"),
                          "snapshot": (V.transfer, "snapshot")}[where], full)
    with pytest.raises((V.ViewError, OSError)) as e:
        V.view(host, "tor-browser", "report.pdf", private, None, c)
    assert "No space left on device" in str(e.value)
    if where != "snapshot":
        assert isinstance(e.value, V.ViewError)                      # said on the page, not a crash
    disk = host.home / "TempBrowser"
    assert not [p for p in disk.rglob("*") if p.is_file() and ".view-" in str(p)]
    assert ended == ([display] if where == "identity_files" else [])
