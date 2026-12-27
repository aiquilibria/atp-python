# ATP Python SDK

> **Framework-agnostic SDK for the Agent Trust Protocol**
>
> Enable AI agents to create cryptographically verifiable proofs of their work.

[![Python 3.15+](https://img.shields.io/badge/python-3.15+-blue.svg)](https://www.python.org/downloads/)
[![ATP Spec](https://img.shields.io/badge/ATP%20spec-v0.3%20draft-teal.svg)](https://agenttrustprotocol.org/spec/v0.3)
[![Tests](https://img.shields.io/badge/tests-656%20passing-brightgreen.svg)](./tests)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](./LICENSE)

---

## 🎯 What is ATP?

The [Agent Trust Protocol (ATP)](https://agenttrustprotocol.org) is an open protocol that enables
AI agents to create **cryptographically verifiable proofs** of their task execution. It provides a
standardized way for agents to:

- ✅ **Prove they did the work** — cryptographic hashes bind task inputs and outputs
- 🔒 **Preserve privacy** — agents keep full data locally; the Exchange stores only hashes
- 🔗 **Enable verification** — any registered agent can challenge and verify any other's work
- 🌐 **Remain interoperable** — transport-agnostic protocol works with any agent framework
- 📜 **Build reputation** — committed, countersigned records establish trust over time

This branch implements the **participant side of ATP v0.3** (spec version 0.3.0, draft,
[specification](https://agenttrustprotocol.org/spec/v0.3)) — registered ML-DSA keys published as
did:web DID documents, system commit signatures, UCAN 1.0 delegation chains, signed Challenges
and delegated calls, content parts, and TLS 1.3 with X25519MLKEM768 — on top of the v0.2 core:
proof construction over SHA-256 commitments to RFC 8785 canonical JSON, local proof persistence with
TTL-based retention, system registration, Proof Sketch commitment, both sides of the JSON-RPC
`atp.challenge` flow, integrity verification against Exchange-committed sketches, and assessment
reporting across the three trust dimensions (Integrity, Quality, Compliance).

---

## 🚀 Quick Start

### Installation

The SDK needs **Python 3.15** or later, whose `ssl` module links OpenSSL 3.5 or later
(see [Transport security](#-transport-security)).

```bash
pip install -e .
# or, with uv
uv pip install -e .
```

### Your first ATP agent

```python
import asyncio
from atp import ATPClient, ATPConfig, SQLiteProofStore, atp_task

from atp import SigningKey

# The system's registered ML-DSA-65 key (spec §4.6). Generate it once and keep it;
# SigningKey.from_jwk(...) or the ATP_SIGNING_KEY env var (a private AKP JWK) restores it.
key = SigningKey.generate(kid="k1")

config = ATPConfig(
    api_key="your-exchange-api-key",
    exchange_url="https://exchange.example.com",
    signing_key=key,
)


async def main():
    async with ATPClient(config) as client:
        # 1. Register with the ATP Exchange (idempotent; safe on every startup)
        await client.register_system(
            name="my-first-agent",
            system_type="agent",
            url="https://my-agent.example.com",  # REQUIRED (§4.5): your challenge endpoint
        )

        # 2. Execute a task under an atp_task context —
        #    the proof is created, stored locally, and its sketch
        #    committed to the Exchange automatically on exit.
        store = SQLiteProofStore(config=config, db_path="proofs.db")
        async with atp_task(client, store, query="What is 2+2?") as task:
            task.set_response("4")

        print(f"Committed: {task.atp_task_id}")


asyncio.run(main())
```

### Challenging another agent

```python
proof, verified, message = await client.challenge(
    agent_url="https://other-agent.example.com",
    task_id="1f0e6c58-9f3a-4d2b-8c47-5a9e2d7b6c1a",
    target_system_id="a1b2b3",  # the Challenge is signed for its target (spec §10)
)
# verified is True only when every hash in the disclosed proof
# matches the Proof Sketch committed to the Exchange.
```

Serving the challenge side is one route: mount `ChallengeHandler` at your registered `url`. It
verifies the signed Challenge (a UCAN invocation signed with the challenger's registered key),
returns the stored proof, and answers denials with the spec's JSON-RPC error codes (`-32001` not
found, `-32002` expired — also after the Proof is deleted, `-32003` denied, `-32004` unrecognized
Exchange, `-32005` Exchange unreachable or the challenger's keys unreadable, `-32006` invalid
signed request):

```python
from atp import ChallengeHandler

handler = ChallengeHandler(store, client)


@app.post("/")  # any HTTP framework
async def atp_challenge(request):
    return await handler.handle(await request.body())
```

See [`examples`](https://github.com/aiquilibria/atp-examples) for a complete FastAPI implementation.

### Calling another system, and being called (spec v0.3 §5.1, §8.2, §9.5)

Every Task carries `atp_metadata.context`: `{}`, or `{"invoked_by": {"system_uri",
"task_id"}}` naming the Task within which its request was made. Give `atp_task` the request
it executes, its ATP request context (`request=`) or its signed invocation (`signed=`), and
the Task records what identified the caller and names it in its context; a request that
identifies no caller gives `{}`.

```python
async with atp_task(client, store, query=q, signed=invocation) as task:
    response = await call_toolbox(q, caller_task_id=task.atp_task_id)
    check = await task.receive_answer(response)  # spec §8.2
    task.set_response(answer_from(response))
```

`receive_answer` (also `ATPClient.receive_answer`, for any caller) reads the commit of the
Task the answer names, again with backoff while it cannot be read, for at most 300 seconds;
checks the outcome against `outcome_hash`, a streamed answer against its record (`received`,
`binding`), and that the commitment's context names the caller's Task; and adds the
dependency to the Task with its Integrity evaluation. An answer whose commit cannot be read
within the bound is recorded as received in the Task's outcome (`outcome.received`,
`[{system_uri, task_id, answer}]`, `answer` the response exactly as received, complete — the
whole JSON-RPC response of an MCP or A2A answer, the body of an HTTP one — or, for a
streamed answer, every message as received, the final one last; so pass `receive_answer`
the response as received), its Task listed with Integrity `compromised` and
reported with a signed assessment, and the caller's own Task is committed all the same: a
caller never holds its commit beyond the bound. An answer that names no Task is recorded
as received, with no dependency.

A system that served a request made within a caller's Task MAY check that the caller
listed it (§9.5), once the caller's Task is committed:

```python
result = await client.check_omission(
    caller_system_uri,
    caller_task_id,
    own_task_id,
    evidence=own_proof,
    signed=True,
    served_at=served_at,
)
result.state  # "listed", "pending", "omitted", or "unreadable"; result.reported
```

A caller Task with no commit by the end of its registered retention window counts as
omitted. A finding is filed (Integrity `compromised` of the caller's Task, with
`evidence_hash` the hash of the Proof of the system's own Task, which records the signed
request) only for a signed request; an unsigned request is never evidence. Commitments are
served to the parties to them (§5.2): the system's own Task names the caller's Task in its
context, which makes the system a party to the caller's commitment.

---

## 🏗️ What's in the box

| Module | Purpose |
|--------|---------|
| `atp.core.client` | `ATPClient` — registration, commits, challenges, verification, assessments |
| `atp.core.models` | `Proof`, `ProofSketch`, `Dependency`, `AssessmentRecord`, … (spec §5, §9) |
| `atp.core.hashing` | RFC 8785 canonical JSON, canonical timestamps, SHA-256 hashing (spec §5.3, §5.5) |
| `atp.core.proof` | `build_proof`, invocation / outcome builders, version 4 task ids (spec §5.1, §10) |
| `atp.core.verification` | Integrity checks that hash received objects as received (spec §5.1, §9.2) |
| `atp.core.challenge` | `ChallengeHandler` — target side of `atp.challenge` (spec §12.2) |
| `atp.core.countersignature` | System commit signature and ML-DSA-65 countersignature (spec §11.4, §11.6) |
| `atp.core.assessment_signature` | Signed assessments: `assessor_signature`, `evidence_hash` (spec §9.3) |
| `atp.core.keys` | ML-DSA-65/87 signing keys, JOSE AKP JWKs (spec §4.6, §13.3) |
| `atp.core.identity` | did:web identities, key history, DID documents, caching key resolver (spec §4.5, §4.6) |
| `atp.core.dagcbor`, `atp.core.ucan`, `atp.core.policy` | UCAN 1.0 envelopes, delegations, invocations, policy language |
| `atp.core.signed_requests` | Signed requests, receiver checks, chain verification, transport bindings (spec §7.5, §9.4) |
| `atp.core.parts` | Content parts (spec §5.6) |
| `atp.core.transport` | TLS 1.3 with X25519MLKEM768 (spec §7.7) |
| `atp.core.storage` | `SQLiteProofStore` / `InMemoryProofStore` with TTL retention |
| `atp.core.utils` | `atp_task` context manager — proof lifecycle without boilerplate |
| `atp.construct` | Construct runtime: attached servers at one MCP endpoint each, access by UCAN delegation or token, every use recorded (spec §4.3, §8.5) |
| `atp.adapters.base` | `FrameworkAdapter` — the extension point for framework integrations |

### Reading keys, with the credential you have (spec v0.3 §4.6, §11.4)

An Exchange MAY serve a system's DID document (`/systems/{id}/did.json`), key history
(`/systems/{id}/keys`), and metadata (`/systems/{id}`), and its own countersignature keys
(`/exchange/keys`), only with its credential; whether it does is the Exchange's choice
(the AIquilibria Exchange does). Every verifier in the SDK reads them with the API key of
its `ATPClient` (`Authorization: Bearer <key>`), and so works against an Exchange that
serves them openly as well as one that requires the key; the Proof archive's reader
(`ExchangeReader`) sends the key it holds, and reads without one when it has none: `ExchangeResolver` (signed
requests, delegation chains and the "is a registered Construct" check, Challenges),
`ATPClient.verify_assessment`, countersignature and grant verification. Nothing is
accepted unverified:

- a key the Exchange refuses, or a read without one at an Exchange that requires it
  (`401`), raises `ATPCredentialRequiredError` (an
  `ATPAuthError`); a signed request or Challenge whose keys cannot be read is refused
  (`-32005`, `IssuerKeysUnreadableError`);
- a system of another Exchange cannot be verified, since the verifier holds no
  credential there: `ExchangeResolver` raises `ATPForeignExchangeError` without a
  request, and the request is refused as from an unrecognized Exchange (`-32004`),
  even when that Exchange is listed in `recognized_exchanges`. Public reads between
  Exchanges belong to their interoperation (spec §16);
- a generic did:web resolver, which holds no credential, cannot resolve these DIDs.

The Proof archive of local Constructs (`atp-archive`, `atp.construct.archive_aws`) holds
its organization's API key for these reads (`deploy/local/LOCAL.md`,
`deploy/aws/HOSTED.md`).

### Routes and their authentication

Every route the SDK serves is authenticated, or answered without authentication for a
stated reason (`tests/construct/test_route_auth.py` probes each service without a
credential, with paths and JSON-RPC methods taken from the dispatching code, and fails
on any route that serves something and is not on its service's allowlist):

| Service | Route | Authentication |
|---|---|---|
| Construct | `POST /` with `ATP-Invocation` (HTTP), A2A `message/send`/`message/stream` | signed request (§7.5) |
| Construct | `POST /` `atp.challenge` | signed Challenge (§10, §12.2); unsigned is `-32003` |
| Construct | `POST /mcp<cmd>` `tools/call` | signed request, or a token (`Authorization: Bearer`) |
| Construct | `POST /mcp<cmd>` `tools/list` | the presented delegation chains or token; nothing listed without |
| Construct | `POST /mcp<cmd>` `initialize`, `ping`, notifications | none: MCP's handshake, names no tool |
| Construct | lenient address | MCP endpoints only, to a lenient token |
| Construct | `GET /conversation/…` (the page's files) | none: the bundled page, no data; it opens the session |
| Construct | `POST /conversation/api/session` | a grant signed by the Exchange, and the page's header |
| Construct | every other `/conversation/api/…` | the page session cookie, and the page's header |
| Construct on AWS | events other than HTTP (schedules, `register`, `change_key`) | IAM (`lambda:InvokeFunction`) |
| Proof archive | `PUT {url}/proofs/{task_id}` | signed upload |
| Proof archive | `POST {url}` `atp.challenge` | signed Challenge |
| Proof archive | `GET {url}/did.json` | none: the archive's own DID document, no keys |
| `atp-archive` | `/_admin/…` | `ATP_ARCHIVE_ADMIN_TOKEN` (off when unset) |
| `atp-archive` | `GET /healthz` | none: liveness |
| `atp-construct-host` | `/_admin/…` | `ATP_HOST_ADMIN_TOKEN` (off when unset) |
| `atp-construct-host` | `PUT /_atp-host/secrets` | an upload grant; its CORS preflight carries nothing |
| `atp-construct-host` | `/_atp-host/tls-ask` | none: tells the TLS terminator whether a hostname is served |
| `atp-construct-host` | `GET /healthz` | none: liveness |
| `atp-construct-host` child | `POST /_atp-host/control` | the control token, on the loopback address |
| `atp-construct-host` child | `/_atp-host/ready` | none: on the loopback address, for the supervisor |

A JSON-RPC notification (no `id`) is answered with nothing (`204`), as JSON-RPC
requires; nothing is read or released.

## 🔌 Framework adapters

ATP is deliberately framework-agnostic: an existing agent becomes an ATP participant through a
thin adapter, not a rewrite. The `FrameworkAdapter` base class in `atp.adapters.base` is the
supported extension point — implement proof capture around your framework's invocation path and
mount the challenge route.

Adapters for **MCP** (tool servers), **A2A** (agent cards + handlers), and **LangChain** are
implemented and battle-tested against this SDK, and will be released in a subsequent version.
Building your own on `FrameworkAdapter` is deliberately straightforward — the financial-research
reference pipeline wires five systems across three frameworks with a few dozen lines of glue.

---

## 🏛️ Construct runtime

`atp.construct` runs a Construct (spec v0.3 §4.3, §8.5). A Construct acts for its
*principal*, the party that invokes it: for each request of the principal it opens one
Task `R`, gives the agent it invokes access to the principal's attached servers — by
signing a UCAN delegation for each server an ATP agent may use, or by issuing a bearer
token to an agent that is not ATP-compliant — serves those servers while `R` is open,
records each call it serves as a Task of its own when it occurs, and commits `R` when the
agent's answer is verified: nothing stays open after it. Every Task carries
`atp_metadata.context`: `{}`, or `{"invoked_by": {"system_uri", "task_id"}}` naming the
Task within which its request was made (spec v0.3 §5.1).

```python
from datetime import UTC, datetime, timedelta

from atp import ATPClient, ATPConfig, SigningKey
from atp.construct import AgentTarget, Construct, ConstructApp, Grant, Link, McpProxy, Route, asgi
from atp.construct.local import EnvSecrets, FileObjectStore, LocalScheduler, SQLiteKeyValueStore

key = SigningKey.generate()
construct = Construct(
    client=ATPClient(
        ATPConfig(api_key="…", exchange_url="https://exchange.example.com", signing_key=key)
    ),
    signer=key,
    kv=SQLiteKeyValueStore("construct.db"),
    objects=FileObjectStore("proofs"),
    secrets=EnvSecrets(),  # ATP_SECRET_CRM holds the CRM credential
    scheduler=LocalScheduler(),
    routes=[
        # A whole MCP server that is not ATP-compliant: proxied with a held credential.
        Route("/crm", McpProxy("https://crm.internal/mcp", secret="crm")),
        # An ATP-compliant Toolbox: linked; its Task becomes a dependency of the Construct's Task for the call.
        Route(
            "/kb", Link("https://kb.example.com/mcp", did="did:web:…:systems:kb1", transport="mcp")
        ),
    ],
)
await construct.start("gateway", url="https://gateway.example.com/")
app = asgi(ConstructApp(construct))  # mount on any ASGI server: the one entry point

closed = await construct.run_task(
    AgentTarget(did="did:web:…:systems:a1b2b3", url="https://agent.example.com/"),
    {"q": "Summarize our EU accounts"},
    [Grant("/crm", pol=[["like", ".name", "contacts.*"]], max_depth=2), Grant("/kb")],
    deadline=datetime.now(UTC) + timedelta(minutes=10),
)
```

**Servers and exact tool names.** To its callers a Construct is an ATP Toolbox with an MCP
interface. Each route is one *attached server* at one command (`/crm`), with its own MCP
endpoint `/mcp<cmd>` (`/mcp/crm`): `tools/list` there lists the server's tools under their
exact upstream names (no prefix, no transformation) with their description and
`inputSchema`, and `tools/call` calls them by that name. The base path keeps
`atp.challenge` (JSON-RPC, §12.2), the HTTP binding (`ATP-Invocation`/`ATP-Proofs`
headers), and A2A (`message/send` with the message `metadata`). A UCAN delegation's `cmd`
names a server (`/crm`) or every server (`/`).

| Route | Backend | Tools |
|---|---|---|
| `McpProxy(url, secret=…)` | a whole MCP server | the server's, from every page of its `tools/list` |
| `Link(url, did, transport="mcp")` | a whole ATP-compliant Toolbox over MCP | the Toolbox's |
| `OpenApiProxy(openapi, url, secret)` | an HTTP API an OpenAPI 3.x document describes | one per operation, named by its `operationId` |
| `McpProxy(url, tool, secret)`, `Link(…, tool=…)` | one tool | `tool` |
| `HttpProxy(url, method, secret, name)`, `Link` over `http`/`a2a` | a plain HTTP service, a linked system | one: `name` (`tool`), default the command's last segment |

**Classification of the Construct's Tasks** (§6.2, ontology v0.3.0). Each Task the Construct
records for a call is classified `tool-use` under ontology v0.3.0
(`https://agenttrustprotocol.org/ontology/v0.3.0`) unless a more specific identifier
applies: a route's own `classification` (`Route(…, classification=…)`, or
`"classification": ["log-analysis"]` in a route entry), else
`Settings.use_classification`, else `Settings.classification`. The Construct's own Task
`R` keeps `Settings.classification`, `unclassified` (ontology v0.2.1) by default. The
SDK refuses a commit whose classification names an ontology version other than v0.2.0,
v0.2.1, or v0.3.0, or an identifier outside that version's registry (`tool-use` is
valid only under v0.3.0), and verification refuses such a Proof.

Listings are kept for `Settings.listing_ttl_seconds`; a backend whose listing fails lists
nothing and the other servers are unaffected. An OpenAPI call is forwarded as the
operation's HTTP request (path parameters substituted, query and header parameters,
`body` as the JSON request body, with the held credential).

**The MCP binding** (§7.5). A signed `tools/call` carries the invocation in
`params._meta["atp/invocation"]`; its `cmd` is the command of the endpoint called (the
server's, `/crm`; `/` for a system that defines no commands) and its `args` are exactly
`{"name": params.name, "arguments": params.arguments}`, so the tool name is under the
signature. `atp.core.signed_requests` has the helpers (`mcp_args`,
`mcp_tools_call_params`, `RequestVerifier.verify_mcp_tools_call(params, cmd=…)`), and
`ATPTaskContext.sign_mcp_tools_call` signs a call a Task makes. The Construct's onward
call to a Toolbox linked over MCP uses the same binding (`cmd` `/`). Over HTTP and A2A
the `args` are the body or data part: a single-tool server's tool arguments, or a whole
server's `{"name", "arguments"}`.

**Narrowing** is optional and done with UCAN policies on the binding's `args`, conjunctive
along the chain: every tool `[]`; one tool `[["==", ".name", "getContact"]]`; a family
`[["like", ".name", "contacts.*"]]`; several `[["or", [[…], […]]]]`; arguments
`[["==", ".name", "search"], ["like", ".arguments.q", "atp*"]]`. A listing evaluates each
chain's policies against each tool with only `.name` known, in three-valued logic
(`atp.core.policy.evaluate_name`: a statement on any other selector is unknown): a tool is
listed unless some policy is definitely false for its name. A listing carries no
invocation and is not recorded; each chain in `_meta["atp/proofs"]` is
verified (§9.4 except the policy step).

**Serve.** Each call is verified (signature, audience, time, nonce, `args` and `cmd`, and
the chain of §9.4, including `cmd`, `pol`, and `max_depth`); the Construct checks that `R`
is open, unexpired, and issued the chain's root delegation, noting the call in `R`'s record
with one conditional write; forwards; records the call as a Task whose context names the
caller's Task (the signed invocation's `iss` and `meta.atp.caller_task_id`) and whose only
dependency is the Task of the linked system it forwarded to, if any; stores its Proof;
commits it with the system signature; and only then returns the response context with
that Task as `responder_task_id`. A call failing the checks of
§7.5 is refused with `-32006` (HTTP 401); one whose chain, command, policy, depth, or Task
state does not permit it, with `-32007` (HTTP 403); a tool the server does not have, with
`-32602`. A commit the Exchange does not accept is retried for `hold_seconds`, then the
response carries `commit_pending: true` and the commit continues in the background.

**Agents that are not ATP-compliant.** A registered agent (one with a DID) signs; it is
never issued a token. For any other agent the principal may choose token access:

```python
opened = await construct.open_task(
    AgentTarget(token=TokenAccess("Support bot", lenient=False), url="https://bot.example/run"),
    {"q": "…"},
    [Grant("/crm", pol=[["==", ".name", "getContact"]])],
    deadline=deadline,
)
opened.access  # IssuedToken: token, label, lenient, expires_at, endpoints, lenient_endpoints
```

The token (256 random bits) is stored only as its hash, bound to `R`, carries the
permitted `[{cmd, pol}]`, expires at `R`'s deadline, and is invalid as soon as `R`
is committed. The agent presents it as `Authorization: Bearer <token>` on the MCP endpoints;
`run_task` sends it, with the endpoints, as `mcp_servers` (`{"type": "url", "name",
"url", "authorization_token"}`). Each call is checked (cmd, every policy, `R` open,
expiry) and recorded as a Task and committed as a signed call is; its input records the
label and the permitted `cmd`/`pol`, never the token, and its context names `R`, which
stands for the agent. An unknown, expired, or invalidated token is refused with HTTP 401,
a call outside the permitted `cmd`/`pol` with 403 (both `-32007`). `R` lists every Task
recorded for the agent's calls among its dependencies and records the agent's answer as
received. An agent that becomes ATP-compliant keeps the same endpoints
and tools, and signs instead.

**Strict and lenient addresses.** The Construct's address refuses handshakes without
ML-KEM. It may also be reached on a *lenient address*, a second hostname that accepts
classical key exchange too (`Settings.lenient_hosts`, environment
`ATP_CONSTRUCT_LENIENT_HOSTS`; the request's `Host`, or `requestContext.domainName` on
Lambda). There it serves only tokens issued with `lenient=True`, and refuses every signed
request and every other token (HTTP 403, `-32007`). Issuing a lenient token needs a
lenient host.

> **Post-quantum caveat.** On the lenient address, a client that does not offer ML-KEM
> sends its token, its requests, and the responses under classical key exchange; recorded
> traffic could be decrypted later by a quantum-capable adversary. The principal accepts
> this per invocation. Records are unaffected: signatures and commits remain ML-DSA, and
> the strict address is unchanged.

**Link.** `Link(url, did, transport=...)` forwards to an ATP-compliant Toolbox or Agent
over `http` (signed body digest in `ATP-Invocation`), `mcp` (`tools/call` in the MCP
binding, request context in `params._meta`), or `a2a` (`message/send`, in the message
`metadata`). The response context — the body, `_meta["atp/response"]` of the
`CallToolResult` (beside `_atp_task_id`), or `metadata["atp/response"]` of the reply (§7.5,
response binding) — is verified against the committed sketch, whose context must name the
Task recorded for the call, before the result is returned (an answer whose commit cannot be
read within `Settings.agent_commit_seconds` is recorded as received in the call's
`outcome.received`, its Task listed with Integrity `compromised` and reported, and the call's
Task committed; the call fails with `dependency_uncommitted` and no result, §8.2); the
Construct answers its MCP and A2A callers in the same binding.

**Close.** On an ATP agent's answer the Construct verifies its outcome against the
committed sketch, and that its context names `R` (§8.2); an answer whose commit cannot be
read within `Settings.agent_commit_seconds` (300 at most) is recorded as received, its Task
listed with Integrity `compromised` and reported, and `R` is committed all the same. It
runs the omission check (§9.5: the caller Task a call's Task names must list that Task among
its dependencies, and a caller Task still uncommitted at the end of its registered retention
window after the call counts as missing; a missing listing is reported as Integrity
`compromised` by the call's Task, with its Proof, which holds the signed request, as
evidence. A caller at another Exchange cannot be checked: the Construct holds no credential
there, so the check is logged as not possible), draws the challenge coin
(`Settings.challenge_probability`), and commits `R` after the Tasks of its calls, with its
outcome the agent's answer as received and its dependencies `[R_prev?, A]` (for a token
agent, `[R_prev?, U_1, …]`). `continues=` (on `open_task`, `run_task`,
`run_task_stream`) names the earlier Task a request continues, which `R` lists first.
`stop_task(R)` asks the request under way to stop, from any request or instance.
Scheduled events (`handle_event`) close Tasks whose agent never returns, retry pending
commits, recover streams a stopped process left, and check omissions again; the events
`run_task`, `open_task`, and `close_task` invoke an agent.

**Streams** (§7.8). When a server answers a call with a stream (MCP Streamable HTTP
`text/event-stream`, A2A `message/stream`, HTTP server-sent events), the Construct records
every message in order in the `outcome.stream` of the Task it records for the call — `{"message": m}`, plus `"seq": n`
when it was forwarded, or `"reply": e` for a request the server sent back (sampling,
elicitation, roots), which is answered with JSON-RPC `-32601` (method not supported),
POSTed to the server as MCP clients send responses, and never forwarded. A server that
does not accept that reply would wait forever, so the call ends there. A stateless MCP
server (the official SDK's `stateless_http`) has no channel for such requests and never
sends them.

A caller that accepts a stream gets one: an MCP `tools/call` whose `Accept` includes
`text/event-stream`, A2A `message/stream`, or an HTTP call with `Accept:
text/event-stream`. Each message is written to the store before it is forwarded, and
carries `atp/stream` = `{"seq": n, "chain": h_n}` (MCP: `params._meta`; A2A: the event's
`metadata`; HTTP: the event's JSON object), with `h_0 = SHA-256("atp-stream|" + U_k)`,
`h_n = SHA-256(h_(n-1) || SHA-256(JCS(message_n)))` over raw digests, hex. A message
from a server of another binding is carried as data (an MCP `notifications/message`, an
A2A `status-update`). MCP progress notifications are forwarded only when the call
carried a progress token (passed to the server); log messages always. The final message
is sent only after the Task for the call is committed and its response context carries
`atp_metadata.stream` = `{"count", "chain"}`. Wire format:

| Binding | Intermediate event | Final event |
|---|---|---|
| MCP | `event: message` / `data: <JSON-RPC notification>` | `event: message` / `data: {"jsonrpc", "id", "result": CallToolResult}` (`_meta["atp/response"]`) |
| A2A | `data: {"jsonrpc", "id", "result": <event>}` | `data: {"jsonrpc", "id", "result": <reply message>}` (`metadata["atp/response"]`) |
| HTTP | `event: message` / `data: <JSON object>` | `event: result` / `data: {"atp_metadata", "outcome"}` |

A receiver keeps intermediate messages uncommitted until the final one passes
`ATPClient.verify_stream(received, final, binding)` (`seq` without a gap, the running
hash, the messages equal to the `seq`-bearing entries of `outcome.stream`, the outcome
equal to the commit); `atp.core.streams.StreamReceiver` collects a stream as it arrives.
A stream that breaks off — the server stops, the caller disconnects, the Construct stops,
or `Settings.stream_lease_seconds` (900) passes — is committed with
`outcome.error.code` `"stream_interrupted"` and everything received; a stopped
Construct's open streams are committed from the store when their lease ends
(`Construct.recover_streams`, run at `serve` startup and by a scheduled event). A stream
from an ATP system (a linked Toolbox, an ATP agent) is checked against its committed
record; a mismatch marks its dependency Integrity `compromised` and files a signed
assessment. Clients that do not accept a stream get one complete response, as before.

`Construct.run_task_stream(...)` streams the agent's answer to the principal (an A2A agent
is sent `message/stream`; an HTTP agent is asked for server-sent events): one object per
item, `{"opened": {"task_id", "deadline"}}`, then `{"message": <event with atp/stream,
T = R>}` for each message, then `{"atp_metadata": {"responder_system_uri",
"responder_task_id": R, "stream": {"count", "chain"}[, "commit_pending"]}, "outcome",
"task_id", "agent_task_id", "omitted", "commit_pending", "stream_mismatch"}` once `R` is
committed (`stream_mismatch` says why the agent's stream does not match its record, or
is `null`). The event `run_task` with `"stream": true` answers with it
(`Construct.stream_event`).

**Local servers** (a Construct on its principal's computer). A route of kind `stdio` is an
MCP server the Construct starts itself as a child process and speaks to over the child's
standard input and output. It has no network port: the Construct is its only client.
`atp-construct serve` runs them; a hosted Construct refuses a configuration that has one.

```json
{"cmd": "/shell", "local": "shell", "cwd": "~/work/project", "env": {"PATH": "/usr/bin:/bin"}}
{"cmd": "/files", "local": "files", "cwd": "~/work/project"}
{"cmd": "/git", "description": "Git tools",
 "stdio": {"command": "/usr/local/bin/git-mcp", "args": ["--stdio"], "cwd": "~/work/project",
           "env": {"GIT_TERMINAL_PROMPT": "0"}, "timeout": 60}}
```

| Member | Meaning |
|---|---|
| `stdio.command` | The program: an absolute path, or a name looked up on the `PATH` given in `env` (else the system default). The Construct's own `PATH` is not used. |
| `stdio.args` | Its arguments, a list of strings (default: none). |
| `stdio.cwd` | The folder it starts in. Required; it must exist. `~` is expanded; in a grants file a relative path is taken from the file's folder. |
| `stdio.env` | Its environment, name to value (default: empty). The process gets exactly these variables. |
| `stdio.timeout` | The longest it may stay silent while a request is in flight, in seconds (default 30). |
| `local` | `"shell"` or `"files"`: a built-in server, with `cwd`, `env`, and `timeout` beside it in the entry. Shorthand for the `stdio` route that runs `python -I -m atp.construct.servers.shell` (or `.files`) with the Construct's Python interpreter. |

- **One process per Task.** The first call or listing of the route within a Task `R` starts
  one process for that Task and route, in its own session and process group. Calls to it
  are made one at a time. It serves the whole server, as `mcp` without `tool` does: the
  tools the process lists, under their exact names, with `{name, arguments}` as the MCP
  binding's `args`.
- **Nothing of the Construct's environment is passed on.** The Construct's environment
  holds the Exchange API key, its key settings, and the credentials of proxied services
  (`ATP_SECRET_*`); a local server sees none of it, only the variables listed in `env`.
- **Messages during a call** are handled as a streamed upstream response is (§7.8, "Streams"
  below): every message is recorded in the `outcome.stream` of the Task for the call; notifications are
  forwarded to a caller that accepts a stream, each stored first (progress only with the
  caller's progress token); a request from the server is refused with `-32601` and recorded
  with the refusal. What the process writes to standard error goes to the Construct's log
  (logger `atp.construct.stdio`), never to a record or a caller.
- **When the Task closes** (`close_task`, its deadline, or the Construct's shutdown), the
  process group is sent `SIGTERM`, and `SIGKILL` if any of it is left after
  `local_server_grace_seconds` (default 5). Background processes a tool started end with
  it. `R` is committed after its processes are gone. If the Construct itself is killed
  outright (`SIGKILL`, a power loss), it cannot end them: a server then ends when it
  notices its input has closed (the built-in ones do, and stop their jobs), but a
  background process a tool started may be left running.
- **If the process exits during a call**, stays silent past `timeout`, or the caller of a
  streamed call goes away, the call is recorded as a Task with an error outcome (`outcome.error.code`
  `server_exited` or `server_timeout`; `stream_interrupted` when messages of its stream
  had been received) and what is left of the process group is ended. The next call starts
  a fresh process, and its recorded outcome says so:
  `"process": {"restarted": true, "start": 2, "previous": {"reason": "exited", "exit_code": 1,
  "signal": null, "during": "<task_id of the Task for the call in flight, or null>"}}` (`reason` is `exited`,
  `timed_out`, `interrupted`, `protocol_error`, or `failed_to_start`). Only the Task for the first
  call after a restart carries `outcome.process`.
- **A limit on processes.** At most `max_local_servers` (default 8) are held at once, over
  all open Tasks. A call that would need one more is refused before it is recorded as a
  Task (JSON-RPC `-32603`, HTTP 503), and may be tried again when a Task has closed.

The built-in servers use only the standard library:

| Server | Tools |
|---|---|
| `shell` | `run` `{command, timeout?}` runs a command with `/bin/sh -c` in the folder and returns `{stdout, stderr, exit_code, timed_out, truncated}`; with a progress token each output line is sent as it is written. `start` `{command}`, `read_output` `{job_id, wait?}`, and `stop` `{job_id}` run long jobs, which end with the process. |
| `files` | `read`, `write`, `list`, and `stat`, confined to the folder: a path that resolves outside it, by `..`, an absolute path, or a symbolic link, is refused. |

**Safety.** A local server can do whatever its program can do in its folder with its
environment, as the user who runs the Construct. Give each one only the folder and the
variables it needs; do not point one at your home folder, and do not put credentials in
`env` unless the tools need them (a tool's output is recorded). The process group is the
Construct's reach: a program that detaches itself (`setsid`, `nohup` with a new session)
outlives the Task. The shell runs any command its caller sends; narrow who may call it
with the grant's `pol`, and prefer `files` when reading and writing files is enough.

**Store, then commit** (a Proof archive). A computer that sleeps cannot answer Challenges,
so a Construct that runs on one keeps its Proofs where a responder can answer for it.
With an archive configured (`archive_url` and `archive_did` in the config file, or
`ATP_CONSTRUCT_ARCHIVE_URL` and `ATP_CONSTRUCT_ARCHIVE_DID`; in code,
`Construct(archive=HttpProofArchive(url, did, client=…, signer=…))`), every Proof — of each
Task for a call and of `R` — is uploaded to the archive after it is written to the Construct's own
store and before its Proof Sketch is committed, so no committed Task lacks an archived
Proof. The upload is `PUT {archive_url}/proofs/{task_id}` with the Proof exactly as stored
and a signed request (`ATP-Invocation`, `cmd` `/atp/proofs/put`, `args` binding the body by
digest, `aud` the archive's DID); `deploy/aws/HOSTED.md` states the contract. The archive
of an organization's hosting (`https://<slug>.<parent>/archive`, part of its organization
template) accepts uploads from systems that registered it as their `url`, and answers
their Challenges there: set the Construct's `url` to `archive_url`. An upload
that fails is retried for `hold_seconds`; if it still fails, nothing is committed and the
call fails with a retryable error (`ProofNotArchivedError`: JSON-RPC `-32603`, HTTP 503).
For a use, the result is not returned; for a streamed use, the stream ends with the error
in place of the final message. The upload and then the commit are retried in the
background, as a pending commit is, and `close_task` may be called again for an `R` left
uncommitted. The server did act on a use that fails this way: the record of it is
committed once the archive is reachable. Without an archive (the default, and always when
hosted) nothing changes. `DirectoryProofArchive(folder)` keeps Proofs in a folder, for
tests.

**Shell recipe** for a hosted Construct (short term; a connector is the roadmap design; a
Construct on your own computer uses the local `shell` server above instead).
`examples/shell_mcp_server.py` is a small shell MCP server on the official MCP Python SDK
(`pip install 'atp-python[examples]' uvicorn`; in `mcp` 2.x `FastMCP` is named
`MCPServer`, and stateless Streamable HTTP is `streamable_http_app(stateless_http=True)`).
It requires a bearer secret, runs commands in one fixed folder with a minimal environment
(`PATH`, `HOME` = the folder, `LANG`), and has the tools `run` (a short command with a
timeout; each output line is sent as it comes as a log message and a progress
notification), and `start`, `read_output`, `stop` for jobs longer than a stream may last
(870 seconds on a hosted Construct). To attach it:

1. Create a restricted user with no sudo and no access to your files, and a dedicated
   folder it owns: `sudo useradd --system --create-home --home-dir /srv/shell-work shellmcp`.
2. Run the server as that user, on 127.0.0.1 only, with a long random secret:
   `sudo -u shellmcp env SHELL_MCP_SECRET=$(openssl rand -hex 32) SHELL_MCP_DIR=/srv/shell-work
   SHELL_MCP_ALLOWED_HOSTS=shell.example.com python examples/shell_mcp_server.py`.
3. Publish it through a tunnel whose public edge supports X25519MLKEM768. Cloudflare
   Tunnel does: Cloudflare documents hybrid post-quantum key agreement (X25519MLKEM768)
   for TLS 1.3 from clients to its edge and on the `cloudflared` connection to the edge
   (<https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-cloudflare-products/>);
   it has no documented setting that refuses visitors without it. The Construct offers
   X25519MLKEM768 first, so the hop from the Construct is post-quantum. ngrok's edge
   negotiated X25519MLKEM768 in our test (2026-12-11), but ngrok does not document it; we
   could not verify other providers. Example: `cloudflared tunnel --url
   http://127.0.0.1:8765` with a named tunnel routed to `shell.example.com`.
4. Attach it as a whole-server `mcp` route with the secret:
   `{"cmd": "/sh", "mcp": {"url": "https://shell.example.com/mcp", "secret": "shell"}}`,
   with the secret `shell` holding the bearer secret (`ATP_SECRET_SHELL` locally; the
   Construct's credential `shell` when hosted). Grant agents `/sh`, or one tool:
   `[["==", ".name", "run"]]`.

Caveats: the public address is protected only by the secret (anyone who has it can run
commands as that user); there is one shell for every Task (files, jobs, and state carry
over between Tasks, and nothing is cleaned up when a Task closes); the tunnel provider
terminates TLS and sees the commands and their output; and the shell server keeps no
record of its own: the Tasks the Construct records for the calls are the only record.

**Known limits.** The Construct does not perform an MCP `initialize` handshake or keep a
session with upstream MCP servers, so a stateful upstream that requires a session fails.
Its listing request to a Toolbox linked over MCP is unsigned, so a Toolbox that requires
signed listings shows no tools.

**Ports and backends.** The runtime depends only on ports (`atp.construct.ports`): a
key-value store with conditional writes, an object store with retention, secrets, a
`Signer`, and an optional scheduler.

| Port | `local` | `aws` (`pip install atp-python[aws]`) |
|---|---|---|
| Key-value store | SQLite (stdlib; atomic conditional statements) | DynamoDB conditional `PutItem`, TTL |
| Object store | files, create-only, retention lock | S3 Object Lock (`COMPLIANCE`), `If-None-Match` |
| Secrets | mapping or `ATP_SECRET_*` variables | SSM Parameter Store `SecureString`, cached |
| Signer | `SigningKey` | KMS `ML_DSA_65` (`RAW`, or `EXTERNAL_MU` above 4096 bytes) |
| Scheduler | in-process timers | EventBridge Scheduler one-time schedules |

`deploy/aws` holds an AWS CDK app (Lambda container behind a function URL, DynamoDB,
S3 with Object Lock in `COMPLIANCE` mode, a KMS ML-DSA-65 key, Parameter Store, and a
scheduler role, with a function policy limited to the calls the runtime makes on those
resources); `atp.construct.aws.lambda_handler` is the function's entry point. Hosted
Constructs (one organization account, N Constructs behind an API Gateway custom domain
with post-quantum TLS, one signing key per member who hosts Constructs) are deployed
instead from three CloudFormation templates released with each version
(`scripts/release_templates.py`; Template contract v5 in `deploy/aws/HOSTED.md`, which
also describes the optional lenient address and the Proof archive of local Constructs).

```bash
# The image: Debian 13 (OpenSSL 3.5) with the Lambda runtime interface client, from uv.lock.
docker build --platform linux/arm64 -f deploy/aws/Dockerfile -t atp-construct .

# Synthesize (no AWS credentials or lookups needed); the CLI and libraries stay in deploy/aws.
cd deploy/aws
uv venv .venv && uv pip install --python .venv/bin/python -r requirements.txt
npm install --prefix .cdk-cli aws-cdk@2.1149.0
PATH="$PWD/.venv/bin:$PATH" .cdk-cli/node_modules/.bin/cdk synth

# From the repository root, the template checks (skipped without the CDK libraries):
cd ../..
uv run --with-requirements deploy/aws/requirements.txt --extra dev python -m pytest tests/deploy
```

> **Note:** ATP transport requires TLS 1.3 with X25519MLKEM768 (§7.7). The image is
> built on the official Python 3.15 image (Debian 13), whose OpenSSL 3.5 offers
> X25519MLKEM768 first. The AWS Lambda
> Python base image also links OpenSSL 3.5, but Amazon Linux 2023's system crypto
> policy leaves ML-KEM out of the default groups; there `pq_tls_support()` reports why
> and https requests raise `TransportSecurityError`.

### One Task per request

A conversation is a sequence of requests, each its own Task `R` (spec v0.3 §8.5): the
next request continues the one before and lists it first among its dependencies. Nothing
stays open between requests, so there is no idle period and no event scheduled for an
open Task.

```python
closed = await construct.run_task(agent, "Summarize our EU accounts", grants, deadline=deadline)
later = await construct.run_task(
    agent, "And the US?", grants, deadline=deadline, continues=closed.task_id
)  # R' lists R first
async for line in construct.run_task_stream(
    agent, "…", grants, deadline=deadline, continues=later.task_id
):
    ...  # {"opened"}, {"message"} for each message of the answer, then the final line
```

`ClosedTask` carries `task_id`, `agent_task_id`, `dependencies`, `outcome` (the answer as
received), `calls` (the Tasks recorded for its calls), `continues`, `integrity`,
`agent_uncommitted`, `commit_pending`, and the omission and stream findings. A request
whose process stopped is committed as interrupted (§7.8, broken streams) when its lease
passes, or at startup (`atp-construct serve` calls `recover_streams(orphaned=True)`).
Stand-in agents for tests and local runs are in `examples/standin_agents`.

**The conversation page.** A hosted Construct also serves a page for its principal's
conversations, at `<its address>/conversation/`, with its API under
`/conversation/api/` (`atp.construct.conversation`, configured from the environment;
`ConstructApp` serves it, under Lambda and under `atp-construct serve`). The page is the
desktop app's interface, vendored from aiquilibria-desktop into
`src/atp/construct/conversation_ui/` (`scripts/sync_conversation_ui.py`, `--check`);
the platform's grant, the page session, where conversations and their transcripts are
kept, and how each read is verified against the Exchange's commits are in
`deploy/aws/HOSTED.md`, "Conversations".

---

## 🧭 Running a Construct

The `atp-construct` command creates and runs a Construct with keys you hold. Its
commands and flags are stable; `atp-construct COMMAND --help` lists every flag.

```bash
pip install 'atp-python[serve]'          # add [aws] for a key in AWS KMS
export ATP_API_KEY=aiq-…                 # from the Exchange console; never written to disk

# 1. Keys and config: an ML-DSA-65 key in keys/k1.jwk.json (mode 0600), the config
#    file atp-construct.json, and a grants file skeleton, grants.json.
atp-construct init --exchange-url https://exchange.example.com --name gateway \
    --url https://gateway.example.com/

# 2. Describe the servers the Construct attaches, and its agents (see "Grants file" below).
$EDITOR grants.json

# 3. Register (type construct) with the key and its key_proof (spec §4.5). Safe to rerun:
#    it records the system id and DID and checks that the key is registered.
atp-construct register

# 4. Serve on the local backend (SQLite and files under .atp-construct/). Credentials
#    of proxied services come from ATP_SECRET_<NAME>.
export ATP_SECRET_CRM=…
atp-construct serve --host 0.0.0.0 --port 8443 \
    --ssl-certfile fullchain.pem --ssl-keyfile privkey.pem

# 5. Registration, key history, and recent Tasks at the Exchange (--json for scripts).
atp-construct status

# Later: add a key and retire the current one an hour from now (spec §4.6), then
# restart serve so it signs with the new key.
atp-construct rotate-key --retire-after 3600
```

| Command | Flags | What it does |
|---|---|---|
| `init` | `--exchange-url` (or `ATP_EXCHANGE_URL`), `--name`, `--url`, `--backend local\|aws`, `--kid`, `--key-file`, `--kms-key-arn`, `--grants`, `--state-dir`, `--proof-ttl-seconds`, `--challenge-probability`, `--lenient-host`, `--force` | Generates the key (never replaces a key file) or names a KMS key, writes the config and a grants skeleton |
| `register` | `--api-key`, `--url`, `--force` | `POST /register` with `keys` and `key_proof`; records `system_id`, `system_uri`, `did` |
| `rotate-key` | `--api-key`, `--new-kid`, `--key-file`, `--kms-key-arn`, `--retire-after SECONDS`, `--keep-current` | `POST /systems/{id}/keys`, signed by the current key and the new one |
| `serve` | `--api-key`, `--host`, `--port`, `--ssl-certfile`, `--ssl-keyfile`, `--log-level` | Runs `ConstructApp` under uvicorn; registers on startup |
| `deploy-info` | `--account`, `--region` | Prints the AWS steps (image, `cdk deploy` with parameters, secrets, key); runs nothing |
| `status` | `--api-key`, `--limit`, `--json` | System record, key history, recent Tasks |

Every command takes `--config PATH` (default `ATP_CONSTRUCT_CONFIG` or
`./atp-construct.json`); the API key comes from `ATP_API_KEY` unless `--api-key` is
given. Errors print one line and exit with status 1.

**Config file** (JSON; relative paths resolve against its directory):

```json
{
  "version": 1,
  "exchange_url": "https://exchange.example.com",
  "name": "gateway",
  "url": "https://gateway.example.com/",
  "backend": "local",
  "key": {"kind": "file", "kid": "k1", "path": "keys/k1.jwk.json"},
  "grants": "grants.json",
  "state_dir": ".atp-construct",
  "proof_ttl_seconds": 7776000,
  "challenge_probability": 0.1,
  "registration": {"system_id": "a1b2b3", "system_uri": "https://exchange.example.com/systems/a1b2b3",
                   "did": "did:web:exchange.example.com:systems:a1b2b3", "registered_at": "…"},
  "previous_keys": [],
  "lenient_hosts": [],
  "archive_url": "https://acme.aiquilibria.net/archive",
  "archive_did": "did:web:acme.aiquilibria.net:archive",
  "max_local_servers": 8,
  "local_server_grace_seconds": 5
}
```

`archive_url` and `archive_did` (optional, both or neither; `ATP_CONSTRUCT_ARCHIVE_URL` and
`ATP_CONSTRUCT_ARCHIVE_DID` take precedence) name a Proof archive: every Proof is uploaded
there before it is committed ("Store, then commit" above). `max_local_servers` and
`local_server_grace_seconds` (optional) bound the local servers of the grants file.

`lenient_hosts` (or `ATP_CONSTRUCT_LENIENT_HOSTS`) names the lenient address's hostnames;
with `--ssl-certfile`, `serve` accepts classical TLS 1.3 key exchange for a ClientHello
whose SNI names one of them, and ML-KEM only for every other name (see the caveat above).
Behind a TLS terminator, that terminator must do the same and pass the `Host` header.

A key in AWS KMS is `{"kind": "kms", "kid": "kms-1", "arn": "arn:aws:kms:…"}`; the key
spec is `ML_DSA_65` with usage `SIGN_VERIFY`, and the private key never leaves KMS.

**Grants file** (JSON, or TOML when it ends in `.toml`; validated on load). Each entry of
`capabilities` is one attached server: its command and exactly one way it is served:
`proxy` (a plain HTTP service, with the credential `secret` and its one tool's `name`; or,
with `openapi` — a URL, or a file path relative to the grants file — the HTTP API that
OpenAPI document describes, `url` then optional as its base URL), `mcp` (an MCP server:
`tool`, or without `tool` the whole server), or `link` (an ATP-compliant Toolbox or Agent,
`did` and `transport` `http`, `mcp`, or `a2a`; over `mcp` without `tool`, the whole
Toolbox), `stdio` (a local server: an MCP server started as a child process, one per Task,
with `command`, `args`, `cwd`, `env`, `timeout`), or `local` (`"shell"` or `"files"`, a
built-in local server, with `cwd`, `env`, `timeout` beside it; see "Local servers" above).
`pol` and `max_depth` are the defaults access to the server is given with. Each
entry of `agents` is either an ATP agent, `{"did": …}`, or an agent that is not
ATP-compliant, `{"token": {"label": …, "lenient": false}}` (never both), with optional
`url` and `transport`.

```json
{
  "version": 1,
  "capabilities": [
    {"cmd": "/contacts", "description": "Read CRM contacts",
     "proxy": {"url": "https://crm.internal/contacts", "method": "GET", "secret": "crm",
               "name": "readContacts"},
     "pol": [["==", ".region", "EU"]], "max_depth": 1},
    {"cmd": "/notes", "mcp": {"url": "https://notes.internal/mcp", "tool": "add_note"}},
    {"cmd": "/github", "description": "GitHub (every tool of its MCP server)",
     "mcp": {"url": "https://github-mcp.internal/mcp", "secret": "github"},
     "pol": [["like", ".name", "list_*"]]},
    {"cmd": "/pets", "proxy": {"openapi": "https://pets.internal/openapi.json", "secret": "pets"}},
    {"cmd": "/kb",
     "link": {"url": "https://kb.example.com/mcp", "did": "did:web:exchange.example.com:systems:kb1",
              "transport": "mcp"}}
  ],
  "agents": [
    {"did": "did:web:exchange.example.com:systems:planner", "url": "https://planner.example/"},
    {"token": {"label": "Support bot", "lenient": false}, "url": "https://bot.example/run"}
  ]
}
```

**TLS.** With `--ssl-certfile` (and `--ssl-keyfile`), `serve` accepts TLS 1.3 only, with
the X25519MLKEM768 key exchange (and the other ML-KEM groups of §13.3) only. A client
whose ClientHello offers no ML-KEM group is refused with the TLS alert
`insufficient_security` (71), and one that does not offer TLS 1.3 with `protocol_version`
(70), as §7.7 requires (`atp.core.tls_server`: a small front reads each ClientHello and
refuses it, or relays the connection unopened to uvicorn, which terminates TLS on a
loopback port with the strict context; the application sees connections from the
loopback address). `serve` refuses to start when the interpreter's OpenSSL has no
ML-KEM. `atp-archive serve` takes the same options. Without TLS, bind to `127.0.0.1`
(the default), or put a terminator with the same behavior in front.

**AWS.** `atp-construct init --backend aws …` and then `atp-construct deploy-info
--account … --region …` print the steps for `deploy/aws`: build the image, `cdk deploy`
with `-c atp:exchangeUrl=… -c atp:constructName=… -c atp:routes='<grants as JSON>' …`,
store the Exchange API key and each proxied credential as `SecureString` parameters
under `/atp/construct/`, and register the stack's KMS key (output `SigningKeyArn`, kid
`kms-1`). A Construct already registered with a file key adds the KMS key with
`atp-construct rotate-key --kms-key-arn <SigningKeyArn> --new-kid kms-1`, since a
re-registration leaves keys unchanged (§4.5).

`serve` runs the Construct and its servers, printing each MCP endpoint; opening a Task
`R` and invoking an agent is done in code with `Construct.run_task` or `open_task`
(above), with `atp.construct.grants.load_grants(path)` giving each server's default
access (`.grants()`) and the agents (`.agents`).

---

## 🔐 Transport security

ATP v0.3 requires TLS 1.3 with the post-quantum key exchange X25519MLKEM768 (spec §7.7). The
SDK needs Python 3.15 (`SSLContext.set_groups`, new in 3.15, restricts key exchange to
chosen groups) with an `ssl` module that links OpenSSL 3.5 or later
(`python -c "import ssl; print(ssl.OPENSSL_VERSION)"`); otherwise https requests raise
`TransportSecurityError`. Pass `ATPConfig(tls_context=...)` to supply a context configured
another way.

OpenSSL 3.5 is not enough on its face: a platform crypto policy can remove ML-KEM from the
default groups (Amazon Linux 2023's does). The SDK therefore probes the configuration it will
use: it starts a TLS 1.3 handshake in memory (`ssl.MemoryBIO`, no network), reads the
ClientHello, and requires X25519MLKEM768 among its `supported_groups`. Where a policy removes
it, `pq_tls_support()` returns `(False, reason)` naming the crypto policy, and building the
context raises `TransportSecurityError`; allow the group in the policy, or pass
`ATPConfig(tls_context=...)`.

The client offers only the ML-KEM groups (`SSLContext.set_groups`): its ClientHello names
no classical group, so it never negotiates a key exchange without ML-KEM, and a server that
does not accept ML-KEM fails the handshake. It never falls back to a classical context.
Servers the SDK runs itself refuse a client without ML-KEM (`atp-construct serve` above).

## 🛠️ Development

```bash
# Tests, lint, format, and types
uv run --extra dev pytest
uv run --extra dev ruff check src tests scripts deploy examples
uv run --extra dev ruff format --check src tests scripts deploy examples
uv run --extra dev --extra serve mypy src

# cfn-lint of the CloudFormation templates: synthesizes the two hosted templates and
# the self-deploy stack (needs Node.js; the CDK libraries come through uv), then runs
# the pinned cfn-lint. Errors and warnings fail.
scripts/lint_templates.sh
```

**Pre-commit hook.** `scripts/install-hooks.sh` installs a git pre-commit hook that runs
`scripts/pre-commit.sh`: ruff check, ruff format --check, mypy, and pytest, and, when the
staged changes touch `deploy/aws/`, `src/atp/construct/`, or
`scripts/release_templates.py`, template synthesis and cfn-lint (skipped with a message
when Node.js is not installed). The scripts call `uv`; set `UV` to use another uv
command, for example `UV="uvx --from uv uv"`. `git commit --no-verify` skips the hook.

**CI.** `.github/workflows/ci.yml` runs the tests and ruff, and, for changes to those
paths, synthesizes the templates and runs cfn-lint; the release workflow lints the
templates it uploads. cfn-lint is pinned in `scripts/lint_templates.sh`. An exemption
from a cfn-lint rule is made per rule on the resource, with its reason (`cfn-lint`
metadata, as on the self-deploy stack's function).

## 📖 Protocol

- Specification: [agenttrustprotocol.org/spec/v0.2](https://agenttrustprotocol.org/spec/v0.2)
- Ontology: [agenttrustprotocol.org/ontology/v0.3.0](https://agenttrustprotocol.org/ontology/v0.3.0)
  (accepted: v0.2.0, v0.2.1, v0.3.0)
- Changelog: [agenttrustprotocol.org/changelog](https://agenttrustprotocol.org/changelog)

## 📄 License

[Apache 2.0](./LICENSE) — Copyright © 2026 AIquilibria
