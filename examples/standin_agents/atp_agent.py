"""
A stand-in ATP agent (no model): for tests and local end-to-end runs of a hosted
Construct (spec v0.3 §8.5).

For each request from a Construct (A2A ``message/send``/``message/stream``, or a JSON
body over HTTP, with ``caller_task_id`` the Construct's Task ``R`` and UCAN delegations
in ``metadata["atp/proofs"]`` or the ``ATP-Proofs`` header) it:

1. starts its Task ``A`` and, when the caller accepts a stream, streams a ``working``
   status (each message stamped with ``atp/stream`` from its own Task, §7.8);
2. with ``--tool CMD:TOOL``, calls that tool at the Construct's MCP endpoint
   (``{Construct url}/mcp{CMD}``, the url from the Construct's registration or
   ``--construct-url``) with a signed ``tools/call`` under the delegation for ``CMD``,
   receives the answer as any caller does (§8.2: verified against its commit, read
   again for at most 300 seconds while it cannot be read), and streams the result;
3. streams its answer (``Echo: <text>``) in ``--chunks`` messages, ``--delay`` apart;
4. records ``A`` with the context ``invoked_by`` ``R`` (the request's
   ``requester_system_uri`` and ``caller_task_id``, recorded in its trigger, §5.1) and
   the Tasks the Construct recorded for its calls as dependencies (an answer whose
   commit could not be read is listed with Integrity ``compromised`` and recorded as
   received in ``outcome["received"]``), commits it, and only then sends the final
   message with the response context (§7.3). It lists no earlier Task of its own: it did
   not rely on one;
5. answers Challenges (``atp.challenge``, §12.2) from its Proofs.

A request whose text contains ``[slow]`` waits ten times ``--delay`` between messages
(to try stopping an answer). One whose text contains ``[nocommit]`` breaks the rule of
§8.1 on purpose, for tests of a Construct (§8.5, "An agent Task that is not committed"):
the agent records its Task and answers without committing it. Run it::

    python examples/standin_agents/atp_agent.py --exchange-url https://… --api-key … \\
        --url https://agent.example:8701/ --key-dir ~/.standin/keys --data-dir ~/.standin
"""

import argparse
import asyncio
import json
import logging
import os
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    from common import on_path  # type: ignore[import-not-found,no-redef]

    on_path()

from atp.construct.ports import HttpRequest, HttpResponse
from atp.core.challenge import ChallengeHandler
from atp.core.client import ANSWER_COMMIT_SECONDS, AnswerCheck, ATPClient
from atp.core.config import ATPConfig
from atp.core.identity import ExchangeResolver
from atp.core.keys import SigningKey
from atp.core.models import Dependency
from atp.core.parts import a2a_message_part, http_request_part
from atp.core.proof import (
    build_context,
    build_outcome,
    build_proof,
    build_request_context,
    caller_of_request,
    new_task_id,
)
from atp.core.signed_requests import (
    HTTP_PROOFS_HEADER,
    META_PROOFS_KEY,
    SignedEnvelopes,
    invoke,
    mcp_args,
    mcp_tools_call_params,
)
from atp.core.storage import InMemoryProofStore, ProofStore, SQLiteProofStore
from atp.core.streams import chain_next, chain_start, stamp, with_container
from atp.core.transport import pq_ssl_context
from atp.core.ucan import Delegation, command_covers, decode_delegation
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

logger = logging.getLogger("standin.atp_agent")


class StandinAtpAgent:
    """The stand-in ATP agent as an ``HttpApp`` (``atp.construct.app.asgi`` serves it)."""

    def __init__(
        self,
        client: ATPClient,
        key: SigningKey,
        store: ProofStore,
        *,
        tool: ToolSpec | None = None,
        construct_url: str | None = None,
        chunks: int = 3,
        delay: float = 0.0,
    ):
        self.client = client
        self.key = key
        self.store = store
        self.tool = tool
        self.construct_url = construct_url
        self.chunks = max(1, chunks)
        self.delay = delay
        self.challenges = ChallengeHandler(store, client)
        self.resolver = ExchangeResolver(client)
        # §8.2: how long the commit of a call's answer is read again (tests: shorter).
        self.answer_commit_seconds = ANSWER_COMMIT_SECONDS
        self.tasks: list[str] = []
        self.uncommitted: list[str] = []  # Tasks answered without a commit ([nocommit])
        self.gate: asyncio.Event | None = None  # tests: hold the answer until set

    async def start(self, name: str, url: str) -> None:
        await self.client.register_system(name, "agent", url=url, keys=[self.key])

    @property
    def system_uri(self) -> str:
        assert self.client.system_uri is not None
        return self.client.system_uri

    async def handle(self, request: HttpRequest) -> HttpResponse:
        if request.method != "POST":
            return json_response({"error": "POST a request"}, 405)
        try:
            read = read_request(request)
        except ValueError as e:
            return json_response({"error": str(e)}, 400)
        if isinstance(read, dict):
            if read.get("method") == "atp.challenge":
                return json_response(await self.challenges.handle(read))
            return json_response(
                {
                    "jsonrpc": "2.0",
                    "id": read.get("id"),
                    "error": {"code": -32601, "message": "method not found"},
                }
            )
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

    def _delegations(self, read: AgentRequest) -> list[Delegation]:
        if read.binding == "a2a":
            encoded = list(read.metadata.get(META_PROOFS_KEY) or [])
        else:
            header = next(
                (v for k, v in read.headers.items() if k.lower() == HTTP_PROOFS_HEADER.lower()),
                "",
            )
            encoded = [p for p in header.split(",") if p]
        return [decode_delegation(p) for p in encoded]

    def _event(self, read: AgentRequest, task_id: str, root: str, body: dict[str, Any]) -> Any:
        if read.binding == "a2a":
            if body.get("text") is not None:
                return {
                    "kind": "artifact-update",
                    "taskId": task_id,
                    "contextId": root,
                    "artifact": {
                        "artifactId": "answer",
                        "parts": [{"kind": "text", "text": body["text"]}],
                    },
                    "append": True,
                }
            return {
                "kind": "status-update",
                "taskId": task_id,
                "contextId": root,
                "status": {"state": "working", "message": body.get("status")},
                "final": False,
            }
        return {"type": "delta" if body.get("text") is not None else "status", **body}

    async def _use_tool(
        self, task_id: str, text: str, delegations: list[Delegation]
    ) -> tuple[AnswerCheck | None, str]:
        """Call the tool through the Construct with the delegation for its command."""
        assert self.tool is not None
        chain = next((d for d in delegations if command_covers(d.cmd, self.tool.cmd)), None)
        if chain is None:
            return None, f"no delegation for {self.tool.cmd}"
        base = self.construct_url
        if base is None:
            base = (await self.resolver.system(chain.iss)).url
        if not base:
            return None, "the Construct registered no url"
        assert self.client.did is not None
        arguments = self.tool.bind(text)
        invocation = invoke(
            self.key,
            iss=self.client.did,
            aud=chain.iss,
            cmd=self.tool.cmd,
            args=mcp_args(self.tool.name, arguments),
            chain=[chain],
            caller_task_id=task_id,
        )
        params = mcp_tools_call_params(
            self.tool.name,
            arguments,
            SignedEnvelopes.of(invocation, [chain]),
            meta=build_request_context(task_id, requester_system_uri=self.system_uri),
        )
        url = base.rstrip("/") + "/mcp" + self.tool.cmd
        answer = await call_mcp_tool(url, params, verify=self.client.tls_verify(url))
        result = answer.get("result")
        if not isinstance(result, dict):
            return None, f"the tool call failed: {answer.get('error')}"
        # The whole JSON-RPC response, as received: recorded as such if its commit cannot be
        # read (§8.2, outcome.received).
        check = await self.client.receive_answer(
            answer, caller_task_id=task_id, wait_seconds=self.answer_commit_seconds
        )
        if not check.verified:
            logger.warning(f"The call's answer: {check.message}")
        content = result.get("content") or []
        shown = " ".join(str(c.get("text", "")) for c in content if isinstance(c, dict))
        return check, shown

    async def answer(self, read: AgentRequest) -> AsyncIterator[tuple[str, Any]]:
        """``("message", m)`` for each message as sent (stamped when streamed), then
        ``("final", reply)`` once the agent's Task is committed."""
        task_id = new_task_id()
        meta = read.metadata.get("atp_metadata") or {}
        root = str(meta.get("caller_task_id") or "")
        dependencies: list[Dependency] = []
        received: list[dict[str, Any]] = []
        binding = read.binding
        h = chain_start(task_id)
        entries: list[dict[str, Any]] = []
        delay = self.delay * (10 if "[slow]" in read.text else 1)
        completed = False

        def emitted(body: dict[str, Any]) -> Any:
            nonlocal h
            event = self._event(read, task_id, root, body)
            if not read.stream:
                return None
            message = with_container(event, binding)
            h = chain_next(h, message)
            seq = len(entries) + 1
            entries.append({"message": message, "seq": seq})
            return stamp(message, binding, seq, h.hex())

        try:
            sent = emitted({"status": "working"})
            if sent is not None:
                yield "message", sent
            if self.tool is not None:
                check, shown = await self._use_tool(task_id, read.text, self._delegations(read))
                if check is not None and check.dependency is not None:
                    dependencies.append(check.dependency)
                if check is not None and check.uncommitted:
                    received.append(check.received_entry())
                sent = emitted({"status": f"{self.tool.cmd} {self.tool.name}: {shown}"})
                if sent is not None:
                    yield "message", sent
            if self.gate is not None:
                await self.gate.wait()
            words = f"Echo: {read.text}".split(" ")
            size = max(1, -(-len(words) // self.chunks))
            pieces = [" ".join(words[i : i + size]) for i in range(0, len(words), size)]
            for i, piece in enumerate(pieces):
                if delay:
                    await asyncio.sleep(delay)
                sent = emitted({"text": piece + (" " if i < len(pieces) - 1 else "")})
                if sent is not None:
                    yield "message", sent
            full = f"Echo: {read.text}"
            reply: dict[str, Any]
            if binding == "a2a":
                reply = {
                    "kind": "message",
                    "role": "agent",
                    "messageId": task_id,
                    "contextId": root or task_id,
                    "parts": [{"kind": "text", "text": full}],
                }
            else:
                reply = {"text": full}
            outcome = build_outcome(reply)
            if received:
                outcome["received"] = received
            if read.stream:
                outcome["stream"] = entries
            await self._record(
                task_id, read, outcome, dependencies, commit="[nocommit]" not in read.text
            )
            completed = True
            context: dict[str, Any] = {
                "atp_metadata": {
                    "responder_system_uri": self.system_uri,
                    "responder_task_id": task_id,
                },
                "outcome": outcome,
            }
            if read.stream:
                context["atp_metadata"]["stream"] = {"count": len(entries), "chain": h.hex()}
            if binding == "a2a":
                yield "final", {**reply, "metadata": {"atp/response": context}}
            else:
                yield "final", {**context, "text": full}
        finally:
            if not completed:
                # The caller went away: the Task is recorded with what was sent (§7.8).
                outcome = build_outcome(
                    None,
                    status="error",
                    error={"code": "stream_interrupted", "message": "the caller disconnected"},
                )
                if entries:
                    outcome["stream"] = entries
                try:
                    await self._record(task_id, read, outcome, dependencies)
                except Exception as e:
                    logger.warning(f"Recording the interrupted Task {task_id} failed: {e}")

    async def _record(
        self,
        task_id: str,
        read: AgentRequest,
        outcome: dict[str, Any],
        dependencies: list[Dependency],
        *,
        commit: bool = True,
    ) -> None:
        if read.binding == "a2a" and read.message is not None:
            part = a2a_message_part(read.message)
        else:
            part = http_request_part(
                "POST", "/", {"content-type": "application/json"}, json.dumps(read.message).encode()
            )
        meta = read.metadata.get("atp_metadata") or {}
        # §5.1: the request is unsigned (a Construct invokes its agent with delegations
        # and its request context); its requester_system_uri and caller_task_id identify
        # the caller's Task, recorded in the trigger and named in the context.
        requester, caller_task_id = caller_of_request({"atp_metadata": meta})
        trigger: dict[str, Any] = {"source": "construct", "authenticated": False}
        if requester is not None:
            trigger["requester_system_uri"] = requester
        if caller_task_id is not None:
            trigger["caller_task_id"] = caller_task_id
        proof = build_proof(
            system_uri=self.system_uri,
            task_id=task_id,
            invocation={"method": "query", "trigger": trigger, "input": {"parts": [part]}},
            outcome=outcome,
            ttl_seconds=int(self.client.config.proof_ttl_seconds),
            system_type="agent",
            dependencies=dependencies,
            context=build_context(requester, caller_task_id),
        )
        await self.store.save(proof)
        assert self.client.system_id is not None
        if not commit:
            self.uncommitted.append(task_id)
            return
        await self.client.create_commit(self.client.system_id, task_id, proof.to_sketch())
        self.tasks.append(task_id)


def load_key(key_dir: Path) -> SigningKey:
    """The agent's signing key in ``key_dir/agent.jwk`` (created on first run, 0600)."""
    key_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = key_dir / "agent.jwk"
    if path.exists():
        return SigningKey.from_jwk(json.loads(path.read_text()))
    key = SigningKey.generate()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(key.to_jwk(private=True), f)
    return key


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0] if __doc__ else None)
    parser.add_argument("--exchange-url", required=True)
    parser.add_argument("--api-key", default=os.environ.get("ATP_API_KEY"))
    parser.add_argument("--name", default="standin-atp-agent")
    parser.add_argument("--url", required=True, help="the agent's public URL (registered)")
    parser.add_argument("--key-dir", type=Path, required=True)
    parser.add_argument("--data-dir", type=Path, required=True, help="where its Proofs are kept")
    parser.add_argument("--construct-url", help="override the Construct's registered url")
    parser.add_argument("--proof-ttl-seconds", type=int, default=7 * 86400)
    common_arguments(parser)
    args = parser.parse_args(argv)
    logging.basicConfig(level=args.log_level.upper())
    if not args.api_key:
        raise SystemExit("--api-key (or ATP_API_KEY) is required")
    key = load_key(args.key_dir)
    args.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    client = ATPClient(
        ATPConfig(
            api_key=args.api_key,
            exchange_url=args.exchange_url,
            signing_key=key,
            proof_ttl_seconds=args.proof_ttl_seconds,
            tls_context=pq_ssl_context(cafile=args.ca_file) if args.ca_file else None,
        )
    )
    store = SQLiteProofStore(client.config, str(args.data_dir / "proofs.db"))
    agent = StandinAtpAgent(
        client,
        key,
        store,
        tool=tool_spec(args),
        construct_url=args.construct_url,
        chunks=args.chunks,
        delay=args.delay,
    )
    return serve(agent, args, startup=lambda: agent.start(args.name, args.url))


__all__ = ["InMemoryProofStore", "StandinAtpAgent", "load_key", "main"]

if __name__ == "__main__":
    raise SystemExit(main())
