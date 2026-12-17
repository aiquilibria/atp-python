"""
Files: a local MCP server that reads and writes files of its working folder.

Run as ``python -m atp.construct.servers.files`` in the folder to serve; a Construct
starts it as a local server (``atp.construct.stdio``), one process per Task. Tools:

=========  ====================================================================
``read``   ``{path, encoding?, max_bytes?}``: a file's content, as text
           (``encoding`` ``"utf-8"``, the default) or as base64 (``"base64"``),
           at most ``max_bytes`` of it (default and limit 1 MiB): ``{path,
           content, encoding, size, truncated}``.
``write``  ``{path, content, encoding?, append?, create_dirs?}``: write (or
           with ``append``, add to) a file, creating missing folders with
           ``create_dirs``: ``{path, bytes_written}``.
``list``   ``{path?}``: the entries of a folder (default: the working folder),
           by name: ``{path, entries: [{name, type, size}]}``; ``type`` is
           ``file``, ``directory``, ``symlink``, or ``other``.
``stat``   ``{path}``: ``{path, type, size, modified, mode}`` (``modified`` in
           seconds since the epoch, ``mode`` as octal text).
=========  ====================================================================

**Confinement.** Every ``path`` is taken relative to the working folder (an absolute
path must lie inside it) and resolved with every symbolic link followed; a path that
resolves outside the working folder is refused, whether it gets there with ``..``,
an absolute path, or a link, and whether or not it exists. Files are then opened by
their resolved path without following a link in its last part, so a link put there
between the check and the opening is refused too. Paths in results are relative to
the working folder. The confinement is to a folder tree, not a security boundary
against other programs that can write in it while the server runs.
"""

import base64
import os
import stat as stat_module
from typing import Any

from atp.construct.servers.base import Call, Server, Tool, ToolError, structured

MAX_READ = 1024 * 1024
ENCODINGS = ["utf-8", "base64"]

READ_INPUT = {
    "type": "object",
    "properties": {
        "path": {"type": "string", "description": "A file, relative to the working folder"},
        "encoding": {"type": "string", "enum": ENCODINGS, "description": "Default utf-8"},
        "max_bytes": {
            "type": "integer",
            "minimum": 0,
            "description": "The most bytes to read (default and limit 1048576)",
        },
    },
    "required": ["path"],
    "additionalProperties": False,
}
READ_OUTPUT = {
    "type": "object",
    "properties": {
        "path": {"type": "string"},
        "content": {"type": "string"},
        "encoding": {"type": "string", "enum": ENCODINGS},
        "size": {"type": "integer"},
        "truncated": {"type": "boolean"},
    },
    "required": ["path", "content", "encoding", "size", "truncated"],
}
WRITE_INPUT = {
    "type": "object",
    "properties": {
        "path": {"type": "string", "description": "A file, relative to the working folder"},
        "content": {"type": "string"},
        "encoding": {"type": "string", "enum": ENCODINGS, "description": "Default utf-8"},
        "append": {"type": "boolean", "description": "Add to the file instead of replacing it"},
        "create_dirs": {"type": "boolean", "description": "Create missing folders"},
    },
    "required": ["path", "content"],
    "additionalProperties": False,
}
WRITE_OUTPUT = {
    "type": "object",
    "properties": {"path": {"type": "string"}, "bytes_written": {"type": "integer"}},
    "required": ["path", "bytes_written"],
}
LIST_INPUT = {
    "type": "object",
    "properties": {
        "path": {"type": "string", "description": "A folder (default: the working folder)"}
    },
    "additionalProperties": False,
}
ENTRY_TYPES = ["file", "directory", "symlink", "other"]
LIST_OUTPUT = {
    "type": "object",
    "properties": {
        "path": {"type": "string"},
        "entries": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "type": {"type": "string", "enum": ENTRY_TYPES},
                    "size": {"type": "integer"},
                },
                "required": ["name", "type", "size"],
            },
        },
    },
    "required": ["path", "entries"],
}
STAT_INPUT = {
    "type": "object",
    "properties": {"path": {"type": "string"}},
    "required": ["path"],
    "additionalProperties": False,
}
STAT_OUTPUT = {
    "type": "object",
    "properties": {
        "path": {"type": "string"},
        "type": {"type": "string", "enum": ENTRY_TYPES},
        "size": {"type": "integer"},
        "modified": {"type": "number"},
        "mode": {"type": "string"},
    },
    "required": ["path", "type", "size", "modified", "mode"],
}


def _type(mode: int) -> str:
    if stat_module.S_ISLNK(mode):
        return "symlink"
    if stat_module.S_ISDIR(mode):
        return "directory"
    if stat_module.S_ISREG(mode):
        return "file"
    return "other"


class Files:
    """The tools, confined to ``root`` (the working folder)."""

    def __init__(self, root: str | None = None):
        self.root = os.path.realpath(root or os.getcwd())

    def resolve(self, path: str) -> str:
        """The real path of ``path``, which must lie in the working folder."""
        if "\x00" in path:
            raise ToolError("a path cannot contain a null character")
        real = os.path.realpath(os.path.join(self.root, path))
        if real != self.root and not real.startswith(self.root.rstrip(os.sep) + os.sep):
            raise ToolError(f"{path!r} is outside the working folder")
        return real

    def relative(self, real: str) -> str:
        return os.path.relpath(real, self.root)

    def _open(self, real: str, flags: int) -> int:
        try:
            return os.open(real, flags | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o644)
        except OSError as e:
            raise ToolError(f"{self.relative(real)}: {e.strerror or e}") from e

    def read(self, call: Call) -> dict[str, Any]:
        real = self.resolve(call.arguments["path"])
        encoding = call.arguments.get("encoding", "utf-8")
        limit = min(int(call.arguments.get("max_bytes", MAX_READ)), MAX_READ)
        fd = self._open(real, os.O_RDONLY)
        found = os.fstat(fd)
        if not stat_module.S_ISREG(found.st_mode):
            os.close(fd)
            raise ToolError(f"{self.relative(real)}: not a file")
        with os.fdopen(fd, "rb") as f:
            size = found.st_size
            data = f.read(limit)
        if encoding == "base64":
            content = base64.b64encode(data).decode("ascii")
        else:
            try:
                content = data.decode("utf-8")
            except UnicodeDecodeError:
                if len(data) == limit and size > limit:
                    content = data.decode("utf-8", "ignore")  # cut inside a character
                else:
                    raise ToolError(
                        f"{self.relative(real)}: not UTF-8 text; read it with encoding base64"
                    ) from None
        return structured(
            {
                "path": self.relative(real),
                "content": content,
                "encoding": encoding,
                "size": size,
                "truncated": size > len(data),
            }
        )

    def write(self, call: Call) -> dict[str, Any]:
        arguments = call.arguments
        real = self.resolve(arguments["path"])
        if real == self.root:
            raise ToolError("the working folder is not a file")
        if arguments.get("encoding", "utf-8") == "base64":
            try:
                data = base64.b64decode(arguments["content"], validate=True)
            except ValueError:
                raise ToolError("content is not base64") from None
        else:
            data = arguments["content"].encode("utf-8")
        parent = os.path.dirname(real)
        if not os.path.isdir(parent):
            if not arguments.get("create_dirs", False):
                raise ToolError(f"{self.relative(parent)}: no such folder (pass create_dirs)")
            try:
                os.makedirs(parent, exist_ok=True)
            except OSError as e:
                raise ToolError(f"{self.relative(parent)}: {e.strerror or e}") from e
            real = self.resolve(arguments["path"])  # the folders are real now
        mode = os.O_APPEND if arguments.get("append", False) else os.O_TRUNC
        fd = self._open(real, os.O_WRONLY | os.O_CREAT | mode)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
        except OSError as e:
            raise ToolError(f"{self.relative(real)}: {e.strerror or e}") from e
        return structured({"path": self.relative(real), "bytes_written": len(data)})

    def list(self, call: Call) -> dict[str, Any]:
        real = self.resolve(call.arguments.get("path", "."))
        try:
            with os.scandir(real) as found:
                entries = [
                    {
                        "name": entry.name,
                        "type": _type(entry.stat(follow_symlinks=False).st_mode),
                        "size": entry.stat(follow_symlinks=False).st_size,
                    }
                    for entry in found
                ]
        except OSError as e:
            raise ToolError(f"{self.relative(real)}: {e.strerror or e}") from e
        entries.sort(key=lambda e: str(e["name"]))
        return structured({"path": self.relative(real), "entries": entries})

    def stat(self, call: Call) -> dict[str, Any]:
        real = self.resolve(call.arguments["path"])
        try:
            found = os.lstat(real)
        except OSError as e:
            raise ToolError(f"{self.relative(real)}: {e.strerror or e}") from e
        return structured(
            {
                "path": self.relative(real),
                "type": _type(found.st_mode),
                "size": found.st_size,
                "modified": found.st_mtime,
                "mode": oct(stat_module.S_IMODE(found.st_mode)),
            }
        )


def server(root: str | None = None) -> Server:
    files = Files(root)
    return Server(
        "atp-files",
        "0.3",
        [
            Tool(
                "read",
                "Read a file of the working folder, as text or as base64.",
                READ_INPUT,
                files.read,
                READ_OUTPUT,
            ),
            Tool(
                "write",
                "Write a file in the working folder (replace it, or add to it with append).",
                WRITE_INPUT,
                files.write,
                WRITE_OUTPUT,
            ),
            Tool(
                "list",
                "List the entries of a folder inside the working folder.",
                LIST_INPUT,
                files.list,
                LIST_OUTPUT,
            ),
            Tool(
                "stat",
                "The type, size, modification time, and mode of a file or folder inside the "
                "working folder.",
                STAT_INPUT,
                files.stat,
                STAT_OUTPUT,
            ),
        ],
    )


if __name__ == "__main__":
    server().run()
