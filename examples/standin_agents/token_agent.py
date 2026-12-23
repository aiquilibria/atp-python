"""
A stand-in agent that is not ATP-compliant (no model, no registration, no Proofs): for
tests and local end-to-end runs of a Construct's token access (spec v0.3 §7.5, §8.5,
"Agents with token access").

For each request (A2A ``message/send``/``message/stream``, or a JSON body over HTTP) it
reads the servers it was given — ``mcp_servers``, each ``{"name", "url",
"authorization_token"}``, in the body or the message ``metadata`` — and:

1. streams a ``working`` status, when the caller accepts a stream (plain server-sent
   events, or A2A events: no ``atp/stream``, it has no Task);
2. with ``--tool CMD:TOOL``, calls that tool with ``tools/call`` at the server whose
   ``url`` ends with ``/mcp<CMD>``, presenting ``Authorization: Bearer <token>``, and
   streams the result;
3. streams its answer (``Echo: <text>``) in ``--chunks`` messages, ``--delay`` apart,
   then the final message (``{"text"}`` over HTTP, an A2A ``message``).

Run it::

    python examples/standin_agents/token_agent.py --port 8702 --tool /notes:create_note
"""

import argparse
import asyncio
import logging
from collections.abc import AsyncIterator
from typing import Any

if __package__ in (None, ""):
    from common import on_path  # type: ignore[import-not-found,no-redef]

    on_path()

from atp.construct.ports import HttpRequest, HttpResponse
from atp.core.proof import new_task_id
from standin_agents.common import (
    AgentRequest,
    ToolSpec,
    call_mcp_tool,
    common_arguments,
    json_response,
    read_request,
    serve,
    sse,
    stream_response,
    tool_spec,
)

logger = logging.getLogger("standin.token_agent")


class StandinTokenAgent:
    """The stand-in token agent as an ``HttpApp``."""

    def __init__(
        self,
        *,
        tool: ToolSpec | None = None,
        chunks: int = 3,
        delay: float = 0.0,
        verify: Any = True,
    ):
        self.tool = tool
        self.chunks = max(1, chunks)
        self.delay = delay
        self.verify = verify
        self.requests: list[AgentRequest] = []
        self.gate: asyncio.Event | None = None

    async def handle(self, request: HttpRequest) -> HttpResponse:
        if request.method != "POST":
            return json_response({"error": "POST a request"}, 405)
        try:
            read = read_request(request)
        except ValueError as e:
            return json_response({"error": str(e)}, 400)
        if isinstance(read, dict):
            return json_response(
                {
                    "jsonrpc": "2.0",
                    "id": read.get("id"),
                    "error": {"code": -32601, "message": "method not found"},
                }
            )
        self.requests.append(read)
        events = self.answer(read)
        if read.stream:
            return stream_response(self._sse(read, events))
        final: Any = None
        async for kind, value in events:
            if kind == "final":
                final = value
        if read.binding == "a2a":
            return json_response({"jsonrpc": "2.0", "id": read.rpc_id, "result": final})
        return json_response(final)

    async def _sse(
        self, read: AgentRequest, events: AsyncIterator[tuple[str, Any]]
    ) -> AsyncIterator[bytes]:
        try:
            async for _, value in events:
                if read.binding == "a2a":
                    yield sse({"jsonrpc": "2.0", "id": read.rpc_id, "result": value})
                else:
                    yield sse(value)
        finally:
            aclose = getattr(events, "aclose", None)
            if aclose is not None:
                await aclose()

    def _event(self, read: AgentRequest, ref: str, body: dict[str, Any]) -> dict[str, Any]:
        if read.binding == "a2a":
            if body.get("text") is not None:
                return {
                    "kind": "artifact-update",
                    "taskId": ref,
                    "contextId": ref,
                    "artifact": {
                        "artifactId": "answer",
                        "parts": [{"kind": "text", "text": body["text"]}],
                    },
                    "append": True,
                }
            return {
                "kind": "status-update",
                "taskId": ref,
                "contextId": ref,
                "status": {"state": "working", "message": body.get("status")},
                "final": False,
            }
        return {"type": "delta" if body.get("text") is not None else "status", **body}

    async def _use_tool(self, read: AgentRequest) -> str:
        assert self.tool is not None
        servers = read.metadata.get("mcp_servers") or []
        server = next(
            (
                s
                for s in servers
                if isinstance(s, dict) and str(s.get("url", "")).endswith("/mcp" + self.tool.cmd)
            ),
            None,
        )
        if server is None:
            return f"no server {self.tool.cmd} was given"
        answer = await call_mcp_tool(
            str(server["url"]),
            {"name": self.tool.name, "arguments": self.tool.bind(read.text)},
            headers={"authorization": f"Bearer {server.get('authorization_token')}"},
            verify=self.verify,
        )
        result = answer.get("result")
        if not isinstance(result, dict):
            return f"the tool call failed: {answer.get('error')}"
        content = result.get("content") or []
        return " ".join(str(c.get("text", "")) for c in content if isinstance(c, dict))

    async def answer(self, read: AgentRequest) -> AsyncIterator[tuple[str, Any]]:
        ref = new_task_id()  # A2A's ids only; this agent records no Task
        yield "message", self._event(read, ref, {"status": "working"})
        if self.tool is not None:
            shown = await self._use_tool(read)
            yield (
                "message",
                self._event(read, ref, {"status": f"{self.tool.cmd} {self.tool.name}: {shown}"}),
            )
        if self.gate is not None:
            await self.gate.wait()
        words = f"Echo: {read.text}".split(" ")
        size = max(1, -(-len(words) // self.chunks))
        pieces = [" ".join(words[i : i + size]) for i in range(0, len(words), size)]
        delay = self.delay * (10 if "[slow]" in read.text else 1)
        for i, piece in enumerate(pieces):
            if delay:
                await asyncio.sleep(delay)
            yield (
                "message",
                self._event(read, ref, {"text": piece + (" " if i < len(pieces) - 1 else "")}),
            )
        full = f"Echo: {read.text}"
        if read.binding == "a2a":
            yield (
                "final",
                {
                    "kind": "message",
                    "role": "agent",
                    "messageId": ref,
                    "parts": [{"kind": "text", "text": full}],
                },
            )
        else:
            yield "final", {"text": full}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0] if __doc__ else None)
    common_arguments(parser)
    parser.set_defaults(port=8702)
    args = parser.parse_args(argv)
    logging.basicConfig(level=args.log_level.upper())
    from atp.core.transport import pq_ssl_context

    # TLS 1.3 with X25519MLKEM768 to the Construct (spec §7.7), as an ATP system would.
    verify: Any = pq_ssl_context(cafile=args.ca_file)
    agent = StandinTokenAgent(
        tool=tool_spec(args), chunks=args.chunks, delay=args.delay, verify=verify
    )
    return serve(agent, args)


__all__ = ["StandinTokenAgent", "main"]

if __name__ == "__main__":
    raise SystemExit(main())
