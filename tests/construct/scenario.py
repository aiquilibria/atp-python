"""
The delegation scenario of spec v0.3 §8.5, end to end over HTTP:

    Task R  (Construct)          dependencies [A, U3]        committed last
    Task A  (Agent)              dependencies [S, U1, U2]
    Task S  (Subagent)           dependencies [U3]
    Uses:   U1 [R]   U2 [R, U1]   U3 [R, U2, T]

U1 and U2 are calls by the agent to a CRM that is not ATP-compliant, which the
Construct proxies with a credential it holds; U3 is a call by the subagent, under an
onward delegation, to an ATP-compliant knowledge-base Toolbox the Construct links to
(its Task T). Every system verifies what it receives: delegations on receipt (§9.4),
responses against committed sketches (§8.2).

With ``over_mcp``, the Construct attaches the whole knowledge-base Toolbox as the
server ``/kb`` and links to it over MCP; the subagent reaches it at the MCP endpoint
``/mcp/kb`` — ``tools/list`` with its chain, then a signed ``tools/call`` of ``search`` —
under an onward delegation narrowed by a policy on ``.name`` and ``.arguments``.
"""

import json
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from atp.construct import (
    AgentTarget,
    Construct,
    ConstructApp,
    Grant,
    HttpProxy,
    Link,
    Route,
    Settings,
    asgi,
)
from atp.construct.local import FileObjectStore, LocalScheduler, SQLiteKeyValueStore, StaticSecrets
from atp.core.challenge import ChallengeHandler
from atp.core.client import ATPClient
from atp.core.config import ATPConfig
from atp.core.identity import ExchangeResolver
from atp.core.keys import SigningKey
from atp.core.models import Dependency
from atp.core.proof import new_task_id
from atp.core.signed_requests import (
    RequestVerifier,
    SignedEnvelopes,
    delegate,
    http_headers,
    invoke,
    mcp_args,
    mcp_tools_call_params,
)
from atp.core.ucan import decode_invocation

from ._world import Participant, Router, parse_proofs_header

CRM_TOKEN = "scenario-crm-token"
CRM = "/crm/contacts/read"
KB = "/kb/search"
KB_SERVER = "/kb"
KB_TOOL = {
    "name": "search",
    "description": "Search the knowledge base",
    "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}}},
}


@dataclass
class Outcome:
    construct: Construct
    agent: Participant
    subagent: Participant
    toolbox: Participant
    closed: Any
    tasks: dict[str, str] = field(default_factory=dict)  # R, A, S, U1, U2, U3, T
    crm_calls: list[httpx.Request] = field(default_factory=list)
    listed: list[dict[str, Any]] = field(default_factory=list)  # tools/list by the subagent
    kb_requests: list[dict[str, Any]] = field(default_factory=list)


async def _rpc_construct(method: str, params: dict[str, Any], server: str) -> dict[str, Any]:
    request = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    async with httpx.AsyncClient() as http:
        response = await http.post(f"https://construct.test/mcp{server}", json=request)
    response.raise_for_status()
    body: dict[str, Any] = response.json()
    assert "result" in body, body
    result: dict[str, Any] = body["result"]
    return result


async def _mcp_construct(
    holder: Participant,
    construct_did: str,
    chain: list,
    cmd: str,
    args: dict[str, Any],
    caller: str,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """List the tools the chain permits on the server ``cmd``'s endpoint, then call the
    one listed; returns the tools and the response context in the ``CallToolResult``'s
    ``_meta``."""
    # A listing carries no invocation: the chain travels in the proofs binding (§7.5).
    proofs = {"atp/proofs": [d.to_base64url() for d in chain]}
    listed = await _rpc_construct("tools/list", {"_meta": proofs}, cmd)
    tools = listed["tools"]
    [tool] = tools
    # The MCP binding (§7.5): cmd the server's, args {"name", "arguments"}.
    invocation = invoke(
        holder.key,
        iss=holder.did,
        aud=construct_did,
        cmd=cmd,
        args=mcp_args(tool["name"], args),
        chain=chain,
        caller_task_id=caller,
    )
    params = mcp_tools_call_params(tool["name"], args, SignedEnvelopes.of(invocation, chain))
    result = await _rpc_construct("tools/call", params, cmd)
    assert (
        result["_meta"]["_atp_task_id"]
        == (result["_meta"]["atp/response"]["atp_metadata"]["responder_task_id"])
    )
    context: dict[str, Any] = result["_meta"]["atp/response"]
    return tools, context


async def _call_construct(
    holder: Participant,
    construct_did: str,
    chain: list,
    cmd: str,
    args: dict[str, Any],
    caller: str,
) -> dict[str, Any]:
    invocation = invoke(
        holder.key,
        iss=holder.did,
        aud=construct_did,
        cmd=cmd,
        args=args,
        chain=chain,
        caller_task_id=caller,
    )
    headers = {
        **http_headers(SignedEnvelopes.of(invocation, chain)),
        "content-type": "application/json",
    }
    async with httpx.AsyncClient() as http:
        response = await http.post(
            "https://construct.test/", content=json.dumps(args), headers=headers
        )
    response.raise_for_status()
    body: dict[str, Any] = response.json()
    return body


async def _verified(holder: Participant, response: dict[str, Any], caller: str) -> Dependency:
    # §8.2 step 4: the answer's commitment names the caller's Task as its invoker.
    verified, message, dependency = await holder.client.verify_response_context(
        response, caller_task_id=caller
    )
    assert verified and dependency is not None, message
    return dependency


async def run_scenario(
    router: Router,
    exchange_url: str,
    api_key: str,
    tmp_path,
    *,
    suffix: str = "",
    subagent_omits: bool = False,
    challenge_probability: float = 1.0,
    over_mcp: bool = False,
) -> Outcome:
    def participant(name: str, kind: str, url: str | None = None) -> Participant:
        p = Participant(name + suffix, kind, url, base=exchange_url)
        p.config.api_key = api_key
        p.client = ATPClient(p.config)
        return p

    agent = await participant("scenario-agent", "agent", "https://agent.test/challenge").register()
    subagent = await participant(
        "scenario-subagent", "agent", "https://subagent.test/challenge"
    ).register()
    toolbox = await participant(
        "scenario-kb-toolbox", "toolbox", "https://kb.test/challenge"
    ).register()
    tasks: dict[str, str] = {}
    # The knowledge base: over HTTP, the single-tool server /kb/search, its policy on the
    # body; over MCP, the whole Toolbox /kb, its policy on the MCP binding's args.
    kb_cmd = KB_SERVER if over_mcp else KB
    kb_pol: list[Any] = [["like", ".arguments.q", "*"]] if over_mcp else [["like", ".q", "*"]]
    onward_pol: list[Any] = (
        [["==", ".name", "search"], ["like", ".arguments.q", "atp*"]]
        if over_mcp
        else [["like", ".q", "atp*"]]
    )
    crm_calls: list[httpx.Request] = []
    listed: list[dict[str, Any]] = []
    kb_requests: list[dict[str, Any]] = []

    # -- the Construct ------------------------------------------------------
    key = SigningKey.generate()
    client = ATPClient(
        ATPConfig(
            api_key=api_key, exchange_url=exchange_url, signing_key=key, proof_ttl_seconds=3600
        )
    )
    scheduler = LocalScheduler(auto=False)
    construct = Construct(
        client=client,
        signer=key,
        kv=SQLiteKeyValueStore(tmp_path / "scenario-kv.db"),
        objects=FileObjectStore(tmp_path / "scenario-objects"),
        secrets=StaticSecrets({"crm": json.dumps({"Authorization": f"Bearer {CRM_TOKEN}"})}),
        scheduler=scheduler,
        routes=[
            Route(CRM, HttpProxy("https://crm.test/contacts", "GET", secret="crm")),
            # Over MCP, the server /kb is the whole Toolbox: "search" is its tool.
            Route("/kb", Link("https://kb.test/mcp", did=toolbox.did, transport="mcp"))
            if over_mcp
            else Route(KB, Link("https://kb.test/", did=toolbox.did), "Search the knowledge base"),
        ],
        settings=Settings(challenge_probability=challenge_probability, hold_seconds=2.0),
    )
    await construct.start("scenario-construct" + suffix, url="https://construct.test/")
    router.mount_asgi("construct.test", asgi(ConstructApp(construct)))

    # -- the CRM (not ATP-compliant) ----------------------------------------
    async def crm(request: httpx.Request) -> httpx.Response:
        crm_calls.append(request)
        if request.headers.get("authorization") != f"Bearer {CRM_TOKEN}":
            return httpx.Response(401)
        return httpx.Response(200, json={"contacts": [{"name": "Ada", "region": "EU"}]})

    # -- the knowledge-base Toolbox (ATP-compliant) -------------------------
    async def kb(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/challenge":
            return httpx.Response(
                200,
                json=await ChallengeHandler(toolbox.store, toolbox.client).handle(request.content),
            )
        body = json.loads(request.content)
        if request.url.path == "/mcp" and body.get("method") == "tools/list":
            return httpx.Response(
                200, json={"jsonrpc": "2.0", "id": body["id"], "result": {"tools": [KB_TOOL]}}
            )
        kb_requests.append(body)
        if request.url.path == "/mcp":  # an MCP Toolbox: tools/call, signed in _meta (§7.5)
            params = body["params"]
            verifier = RequestVerifier(ExchangeResolver(toolbox.client), toolbox.did)
            await verifier.verify_mcp_tools_call(params)  # cmd "/", args {name, arguments}
            t = tasks["T"] = new_task_id()
            query = {"q": params["arguments"]["q"]}
            signed = decode_invocation(params["_meta"]["atp/invocation"])
            proof = await toolbox.record(t, query, {"hits": ["ATP spec §8.5"]}, signed=signed)
            meta = {
                "_atp_task_id": t,
                "atp/response": {
                    "atp_metadata": {
                        "responder_system_uri": toolbox.system_uri,
                        "responder_task_id": t,
                    },
                    "outcome": proof.outcome,
                },
            }
            result = {"content": [{"type": "text", "text": "ATP spec §8.5"}], "_meta": meta}
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": result})
        t = tasks["T"] = new_task_id()
        proof = await toolbox.record(t, {"q": body["q"]}, {"hits": ["ATP spec §8.5"]}, request=body)
        return httpx.Response(
            200,
            json={
                "atp_metadata": {
                    "responder_system_uri": toolbox.system_uri,
                    "responder_task_id": t,
                },
                "outcome": proof.outcome,
            },
        )

    # -- the subagent ---------------------------------------------------------
    async def subagent_endpoint(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/challenge":
            handler = ChallengeHandler(subagent.store, subagent.client)
            return httpx.Response(200, json=await handler.handle(request.content))
        body = json.loads(request.content)
        verifier = RequestVerifier(ExchangeResolver(subagent.client), subagent.did)
        chain = await verifier.verify_delegations(
            parse_proofs_header(request.headers.get("ATP-Proofs"))
        )
        s = tasks["S"] = new_task_id()
        if over_mcp:
            tools, answer = await _mcp_construct(
                subagent, construct.did, chain, KB_SERVER, {"q": body["q"]}, s
            )
            listed.extend(tools)
        else:
            answer = await _call_construct(subagent, construct.did, chain, KB, {"q": body["q"]}, s)
        tasks["U3"] = answer["atp_metadata"]["responder_task_id"]
        u3 = await _verified(subagent, answer, s)
        proof = await subagent.record(
            s, body["q"], "found", [] if subagent_omits else [u3], request=body
        )
        return httpx.Response(
            200,
            json={
                "atp_metadata": {
                    "responder_system_uri": subagent.system_uri,
                    "responder_task_id": s,
                },
                "outcome": proof.outcome,
            },
        )

    # -- the agent ------------------------------------------------------------
    async def agent_endpoint(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/challenge":
            handler = ChallengeHandler(agent.store, agent.client)
            return httpx.Response(200, json=await handler.handle(request.content))
        body = json.loads(request.content)
        r = body["atp_metadata"]["caller_task_id"]
        verifier = RequestVerifier(ExchangeResolver(agent.client), agent.did)
        crm_grant, kb_grant = [
            (await verifier.verify_delegations([p]))[0]
            for p in parse_proofs_header(request.headers.get("ATP-Proofs"))
        ]
        a = tasks["A"] = new_task_id()
        dependencies = []
        for name in ("U1", "U2"):
            answer = await _call_construct(
                agent, construct.did, [crm_grant], CRM, {"region": "EU", "limit": 5}, a
            )
            tasks[name] = answer["atp_metadata"]["responder_task_id"]
            dependencies.append(await _verified(agent, answer, a))
        onward = delegate(
            agent.key,
            iss=agent.did,
            aud=subagent.did,
            cmd=kb_cmd,
            pol=onward_pol,
            exp=kb_grant.exp,
            root_task_id=r,
            issuer_task_id=a,
            chain=[kb_grant],
        )
        context = {"atp_metadata": {"requester_system_uri": agent.system_uri, "caller_task_id": a}}
        async with httpx.AsyncClient() as http:
            sub = await http.post(
                "https://subagent.test/",
                json={"q": "atp delegation", **context},
                headers={"ATP-Proofs": ",".join(d.to_base64url() for d in (kb_grant, onward))},
            )
        dependencies.insert(0, await _verified(agent, sub.json(), a))
        # The agent's Task names R, the Task the Construct's request was made within.
        proof = await agent.record(a, body["q"], "Ada; ATP spec §8.5", dependencies, request=body)
        return httpx.Response(
            200,
            json={
                "atp_metadata": {"responder_system_uri": agent.system_uri, "responder_task_id": a},
                "outcome": proof.outcome,
            },
        )

    router.mount("crm.test", crm)
    router.mount("kb.test", kb)
    router.mount("subagent.test", subagent_endpoint)
    router.mount("agent.test", agent_endpoint)

    closed = await construct.run_task(
        AgentTarget(did=agent.did, url="https://agent.test/"),
        {"q": "EU contacts and what ATP says about delegation", "request_id": str(uuid.uuid4())},
        [
            Grant(CRM, [["==", ".region", "EU"], ["<=", ".limit", 10]], max_depth=1),
            Grant(kb_cmd, kb_pol, max_depth=2),
        ],
        deadline=datetime.now(UTC) + timedelta(minutes=5),
    )
    tasks["R"] = closed.task_id
    return Outcome(
        construct, agent, subagent, toolbox, closed, tasks, crm_calls, listed, kb_requests
    )
