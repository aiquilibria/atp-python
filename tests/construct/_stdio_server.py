"""A scripted MCP server over stdio for the local-server tests (standard library only).

Run as ``python _stdio_server.py [--ignore-term] [--log FILE]``. Tools: ``env`` (its
environment), ``where`` (its folder, pid, process group, session), ``echo``, ``talk``
(a log message, a progress notification, a request to the client whose reply it returns,
a second log message, then the result), ``crash`` (exits with ``code``), ``hang``
(never answers), ``spawn`` (starts a background ``sleep`` and returns its pid),
``noise`` (writes to standard error), ``chatter`` (``n`` log messages, ``pause``
seconds apart). ``tools/list`` is paginated, two tools a page. ``--log FILE`` appends
a line per start and per ``tools/call``."""

import json
import os
import signal
import subprocess
import sys
import time

TOOLS = ["env", "where", "echo", "talk", "crash", "hang", "spawn", "noise", "chatter"]
PAGE = 2


def send(message):
    sys.stdout.write(json.dumps(message) + "\n")
    sys.stdout.flush()


def note(log, text):
    if log:
        with open(log, "a") as f:
            f.write(text + "\n")


def text(value):
    return {"content": [{"type": "text", "text": json.dumps(value)}], "structuredContent": value}


def call(request, log):
    params = request["params"]
    name, args = params["name"], params.get("arguments") or {}
    note(log, f"call {name} {os.getpid()}")
    if name == "env":
        return text(dict(os.environ))
    if name == "where":
        return text(
            {
                "cwd": os.getcwd(),
                "pid": os.getpid(),
                "pgid": os.getpgid(0),
                "sid": os.getsid(0),
                "ppid": os.getppid(),
            }
        )
    if name == "echo":
        return text({"text": args.get("text")})
    if name == "talk":
        token = (params.get("_meta") or {}).get("progressToken")
        send(
            {
                "jsonrpc": "2.0",
                "method": "notifications/message",
                "params": {"level": "info", "data": "one"},
            }
        )
        send(
            {
                "jsonrpc": "2.0",
                "method": "notifications/progress",
                "params": {"progressToken": token or "none", "progress": 1},
            }
        )
        ask = {
            "jsonrpc": "2.0",
            "id": "s-1",
            "method": "sampling/createMessage",
            "params": {"messages": [], "maxTokens": 10},
        }
        send(ask)
        reply = json.loads(sys.stdin.readline())
        send(
            {
                "jsonrpc": "2.0",
                "method": "notifications/message",
                "params": {"level": "info", "data": "two"},
            }
        )
        return text({"reply": reply})
    if name == "crash":
        if args.get("after_message"):
            send(
                {
                    "jsonrpc": "2.0",
                    "method": "notifications/message",
                    "params": {"level": "info", "data": "going"},
                }
            )
        os._exit(int(args.get("code", 3)))
    if name == "hang":
        if args.get("after_message"):
            send(
                {
                    "jsonrpc": "2.0",
                    "method": "notifications/message",
                    "params": {"level": "info", "data": "waiting"},
                }
            )
        time.sleep(3600)
    if name == "spawn":
        child = subprocess.Popen(
            ["/bin/sh", "-c", "sleep 300"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return text({"pid": child.pid, "pgid": os.getpgid(child.pid)})
    if name == "noise":
        print("a secret on stderr: do not record", file=sys.stderr, flush=True)
        return text({"ok": True})
    if name == "chatter":
        for i in range(int(args.get("n", 3))):
            send(
                {
                    "jsonrpc": "2.0",
                    "method": "notifications/message",
                    "params": {"level": "info", "data": f"line {i}"},
                }
            )
            time.sleep(float(args.get("pause", 0)))
        return text({"ok": True})
    return None


def main():
    argv = sys.argv[1:]
    log = argv[argv.index("--log") + 1] if "--log" in argv else None
    if "--ignore-term" in argv:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
    note(log, f"start {os.getpid()}")
    for line in sys.stdin:
        if not line.strip():
            continue
        request = json.loads(line)
        method, request_id = request.get("method"), request.get("id")
        if request_id is None or method is None:
            continue
        if method == "initialize":
            result = {
                "protocolVersion": request["params"]["protocolVersion"],
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "scripted", "version": "1"},
            }
        elif method == "tools/list":
            start = int((request.get("params") or {}).get("cursor") or 0)
            page = TOOLS[start : start + PAGE]
            result = {
                "tools": [
                    {"name": n, "description": f"the {n} tool", "inputSchema": {"type": "object"}}
                    for n in page
                ]
            }
            if start + PAGE < len(TOOLS):
                result["nextCursor"] = str(start + PAGE)
        elif method == "tools/call":
            result = call(request, log)
            if result is None:
                error = {"code": -32602, "message": "unknown tool"}
                send({"jsonrpc": "2.0", "id": request_id, "error": error})
                continue
        else:
            error = {"code": -32601, "message": "Method not found"}
            send({"jsonrpc": "2.0", "id": request_id, "error": error})
            continue
        send({"jsonrpc": "2.0", "id": request_id, "result": result})


if __name__ == "__main__":
    main()
