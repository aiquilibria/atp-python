"""
The conversation page is vendored from aiquilibria-desktop (app/ui/app) unchanged:
scripts/sync_conversation_ui.py --check holds the files to the SHA-256 recorded in
SOURCE, and, with ATP_DESKTOP_REPO naming a checkout, to the checkout's files.
"""

import importlib.util
import json
import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _sync():
    spec = importlib.util.spec_from_file_location(
        "sync_conversation_ui", ROOT / "scripts" / "sync_conversation_ui.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_vendored_files_match_source():
    sync = _sync()
    assert sync.check(None) == []
    source = json.loads(sync.SOURCE.read_text())
    assert source["repository"] == "aiquilibria-desktop" and source["path"] == "app/ui/app"
    assert len(source["commit"]) == 40 and source["dirty"] is False
    # The page's files, the contract, and the font with its license.
    for name in (
        "hosted.html",
        "hosted.js",
        "app.js",
        "transport-http.js",
        "verify.js",
        "markdown.js",
        "icons.js",
        "theme.js",
        "app.css",
        "HOSTED.md",
        "fonts/OFL.txt",
    ):
        assert name in source["files"]
    assert any(n.endswith(".woff2") for n in source["files"])


def test_a_changed_vendored_file_is_found(tmp_path, monkeypatch):
    sync = _sync()
    copy = tmp_path / "conversation_ui"
    import shutil

    shutil.copytree(sync.VENDORED, copy)
    monkeypatch.setattr(sync, "VENDORED", copy)
    monkeypatch.setattr(sync, "SOURCE", copy / "SOURCE")
    (copy / "app.js").chmod(0o644)
    (copy / "app.js").write_text("// changed\n")
    (copy / "extra.js").write_text("// not vendored\n")
    problems = sync.check(None)
    assert any(p.startswith("app.js: changed") for p in problems)
    assert any(p.startswith("extra.js: vendored but not in SOURCE") for p in problems)


@pytest.mark.skipif(not os.environ.get("ATP_DESKTOP_REPO"), reason="ATP_DESKTOP_REPO not set")
def test_the_vendored_files_match_the_checkout():
    sync = _sync()
    assert sync.check(Path(os.environ["ATP_DESKTOP_REPO"]).expanduser()) == []
