#!/usr/bin/env python3
"""
Vendor the conversation page of a hosted Construct from aiquilibria-desktop.

The interface has one source of truth, ``app/ui/app`` of aiquilibria-desktop (its
``HOSTED.md`` is the contract between the page and the Construct). The SDK copies the
files the hosted page needs, unchanged, into ``src/atp/construct/conversation_ui/`` and
records where they came from in ``SOURCE`` (the repository, the folder, the commit, and
the SHA-256 of each file).

    # copy the files from a checkout and rewrite SOURCE
    python scripts/sync_conversation_ui.py --repo ~/src/aiquilibria-desktop
    # check the vendored files against SOURCE (and against the checkout, when given)
    python scripts/sync_conversation_ui.py --check [--repo PATH]

The checkout defaults to ``ATP_DESKTOP_REPO``. A change to the page is made in
aiquilibria-desktop and synced here; the SDK's tests run ``--check``.
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VENDORED = ROOT / "src" / "atp" / "construct" / "conversation_ui"
SOURCE = VENDORED / "SOURCE"
REPOSITORY = "aiquilibria-desktop"
FOLDER = "app/ui/app"
REPO_ENV = "ATP_DESKTOP_REPO"

# The files of the hosted page (HOSTED.md, "Files"), and the contract itself.
FILES = [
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
]
FONTS = "fonts"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_files(folder: Path) -> list[str]:
    """The files to vendor from ``folder`` (the checkout's app/ui/app), relative."""
    fonts = sorted(
        f"{FONTS}/{p.name}"
        for p in (folder / FONTS).iterdir()
        if p.is_file() and (p.suffix == ".woff2" or p.name == "OFL.txt")
    )
    return [*FILES, *fonts]


def read_source() -> dict:
    return json.loads(SOURCE.read_text(encoding="utf-8"))


def check(repo: Path | None) -> list[str]:
    """What does not match: the vendored files against SOURCE, and, with ``repo``, the
    checkout's files against the vendored ones."""
    problems: list[str] = []
    try:
        recorded = read_source()
    except (OSError, ValueError) as e:
        return [f"SOURCE cannot be read: {e}"]
    files: dict[str, str] = recorded.get("files") or {}
    if not files:
        problems.append("SOURCE lists no files")
    for name, digest in files.items():
        path = VENDORED / name
        if not path.is_file():
            problems.append(f"{name}: missing")
        elif sha256(path) != digest:
            problems.append(f"{name}: changed since it was vendored (SHA-256 differs from SOURCE)")
    present = {
        str(p.relative_to(VENDORED))
        for p in VENDORED.rglob("*")
        if p.is_file() and p.name != "SOURCE" and "__pycache__" not in p.parts
    }
    for extra in sorted(present - set(files)):
        problems.append(f"{extra}: vendored but not in SOURCE")
    if repo is not None:
        folder = repo / FOLDER
        if not folder.is_dir():
            return [*problems, f"{folder} is not a folder"]
        wanted = source_files(folder)
        for name in sorted(set(wanted) - set(files)):
            problems.append(f"{name}: in the checkout but not vendored (sync it)")
        for name in sorted(set(files) - set(wanted)):
            problems.append(f"{name}: vendored but no longer in the checkout (sync it)")
        for name in sorted(set(files) & set(wanted)):
            if sha256(folder / name) != files[name]:
                problems.append(f"{name}: the checkout's differs from the vendored file (sync it)")
    return problems


def commit_of(repo: Path) -> str:
    out = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    )
    return out.stdout.strip()


def dirty(repo: Path, names: list[str]) -> list[str]:
    out = subprocess.run(
        ["git", "-C", str(repo), "status", "--porcelain", "--", *[f"{FOLDER}/{n}" for n in names]],
        capture_output=True,
        text=True,
        check=True,
    )
    return [line[3:] for line in out.stdout.splitlines() if line.strip()]


def sync(repo: Path, *, allow_dirty: bool = False) -> None:
    folder = repo / FOLDER
    names = source_files(folder)
    changed = dirty(repo, names)
    if changed and not allow_dirty:
        raise SystemExit(
            "the checkout has uncommitted changes to the files to vendor; commit them first "
            f"(or pass --allow-dirty): {', '.join(changed)}"
        )
    for old in VENDORED.rglob("*"):
        if old.is_file() and old.name != "SOURCE":
            old.unlink()
    files = {}
    for name in names:
        target = VENDORED / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(folder / name, target)
        files[name] = sha256(target)
    record = {
        "repository": REPOSITORY,
        "path": FOLDER,
        "commit": commit_of(repo),
        "dirty": bool(changed),
        "files": files,
    }
    SOURCE.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(f"vendored {len(files)} files of {REPOSITORY} {record['commit'][:12]} into {VENDORED}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--repo", help=f"a checkout of {REPOSITORY} (default ${REPO_ENV})")
    parser.add_argument("--check", action="store_true", help="check, change nothing")
    parser.add_argument("--allow-dirty", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    given = args.repo or os.environ.get(REPO_ENV)
    repo = Path(given).expanduser() if given else None
    if args.check:
        problems = check(repo)
        for p in problems:
            print(f"conversation_ui: {p}", file=sys.stderr)
        if not problems:
            against = f" and {repo}" if repo else ""
            print(f"conversation_ui: the vendored files match SOURCE{against}")
        return 1 if problems else 0
    if repo is None:
        parser.error(f"name the checkout with --repo or {REPO_ENV}")
    sync(repo, allow_dirty=args.allow_dirty)
    return 0


if __name__ == "__main__":
    sys.exit(main())
