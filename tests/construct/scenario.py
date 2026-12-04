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
)

from ._world import Participant, Router, parse_proofs_header

CRM_TOKEN = "e2e-crm-token"
CRM = "/crm/contacts/read"
KB = "/kb/search"


@dataclass
class Outcome:
    construct: Construct
    agent: Participant
    subagent: Participant
    toolbox: Participant
    closed: Any
    tasks: dict[str, str] = field(default_factory=dict)  # R, A, S, U1, U2, U3, T
    crm_calls: list[httpx.Request] = field(default_factory=list)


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


async def _verified(holder: Participant, response: dict[str, Any]) -> Dependency:
    verified, message, dependency = await holder.client.verify_response_context(response)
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
) -> Outcome:
    def participant(name: str, kind: str, url: str | None = None) -> Participant:
        p = Participant(name + suffix, kind, url, base=exchange_url)
        p.config.api_key = api_key
        p.client = ATPClient(p.config)
        return p

    agent = await participant("e2e-agent", "agent", "https://agent.test/challenge").register()
    subagent = await participant(
        "e2e-subagent", "agent", "https://subagent.test/challenge"
    ).register()
    toolbox = await participant("e2e-kb-toolbox", "toolbox", "https://kb.test/challenge").register()
    tasks: dict[str, str] = {}
    crm_calls: list[httpx.Request] = []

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
        kv=SQLiteKeyValueStore(tmp_path / "e2e-kv.db"),
        objects=FileObjectStore(tmp_path / "e2e-objects"),
        secrets=StaticSecrets({"crm": json.dumps({"Authorization": f"Bearer {CRM_TOKEN}"})}),
        scheduler=scheduler,
        routes=[
            Route(CRM, HttpProxy("https://crm.test/contacts", "GET", secret="crm")),
            Route(KB, Link("https://kb.test/", did=toolbox.did)),
        ],
        settings=Settings(challenge_probability=challenge_probability, hold_seconds=2.0),
    )
    await construct.start("e2e-construct" + suffix, url="https://construct.test/")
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
        t = tasks["T"] = new_task_id()
        proof = await toolbox.record(t, {"q": body["q"]}, {"hits": ["ATP spec §8.5"]})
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
        answer = await _call_construct(subagent, construct.did, chain, KB, {"q": body["q"]}, s)
        tasks["U3"] = answer["atp_metadata"]["responder_task_id"]
        u3 = await _verified(subagent, answer)
        proof = await subagent.record(s, body["q"], "found", [] if subagent_omits else [u3])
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
            dependencies.append(await _verified(agent, answer))
        onward = delegate(
            agent.key,
            iss=agent.did,
            aud=subagent.did,
            cmd=KB,
            pol=[["like", ".q", "atp*"]],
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
        dependencies.insert(0, await _verified(agent, sub.json()))
        proof = await agent.record(a, body["q"], "Ada; ATP spec §8.5", dependencies)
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
            Grant(KB, [["like", ".q", "*"]], max_depth=2),
        ],
        deadline=datetime.now(UTC) + timedelta(minutes=5),
    )
    tasks["R"] = closed.task_id
    return Outcome(construct, agent, subagent, toolbox, closed, tasks, crm_calls)
