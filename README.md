# ATP Python SDK

> **Framework-agnostic SDK for the Agent Trust Protocol**
>
> Enable AI agents to create cryptographically verifiable proofs of their work.

[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)
[![ATP Spec](https://img.shields.io/badge/ATP%20spec-v0.3%20draft-teal.svg)](https://agenttrustprotocol.org/spec/v0.3)
[![Tests](https://img.shields.io/badge/tests-107%20passing-brightgreen.svg)](./tests)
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
            url="https://my-agent.example.com",  # your challenge endpoint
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
Exchange, `-32005` Exchange unreachable, `-32006` invalid signed request):

```python
from atp import ChallengeHandler

handler = ChallengeHandler(store, client)


@app.post("/")  # any HTTP framework
async def atp_challenge(request):
    return await handler.handle(await request.body())
```

See [`examples`](https://github.com/aiquilibria/atp-examples) for a complete FastAPI implementation.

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
| `atp.core.keys` | ML-DSA-65/87 signing keys, JOSE AKP JWKs (spec §4.6, §13.3) |
| `atp.core.identity` | did:web identities, key history, DID documents, caching key resolver (spec §4.5, §4.6) |
| `atp.core.dagcbor`, `atp.core.ucan`, `atp.core.policy` | UCAN 1.0 envelopes, delegations, invocations, policy language |
| `atp.core.signed_requests` | Signed requests, receiver checks, chain verification, transport bindings (spec §7.5, §9.4) |
| `atp.core.parts` | Content parts (spec §5.6) |
| `atp.core.transport` | TLS 1.3 with X25519MLKEM768 (spec §7.7) |
| `atp.core.storage` | `SQLiteProofStore` / `InMemoryProofStore` with TTL retention |
| `atp.core.utils` | `atp_task` context manager — proof lifecycle without boilerplate |
| `atp.adapters.base` | `FrameworkAdapter` — the extension point for framework integrations |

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

## 🔐 Transport security

ATP v0.3 requires TLS 1.3 with the post-quantum key exchange X25519MLKEM768 (spec §7.7). The
SDK needs a Python whose `ssl` module links OpenSSL 3.5 or later
(`python -c "import ssl; print(ssl.OPENSSL_VERSION)"`); otherwise https requests raise
`TransportSecurityError`. Pass `ATPConfig(tls_context=...)` to supply a context configured
another way.

> **Note:** On Python 3.15 and later the client restricts key exchange to ML-KEM groups
> (`SSLContext.set_groups`) and refuses a server without ML-KEM. Earlier Pythons offer no way to
> restrict the groups, so the client uses OpenSSL's defaults, which offer X25519MLKEM768 first
> and so negotiate ML-KEM with every server that supports it. Enforcement then rests with the
> server: ATP servers accept only ML-KEM key exchange, and TLS 1.3 binds the negotiated group
> into the signed handshake, so it cannot be downgraded in transit. On these Pythons the client
> does not itself refuse a non-compliant server that still accepts classical key exchange.

## 🧪 Tests

```bash
uv run --extra dev pytest
```

## 📖 Protocol

- Specification: [agenttrustprotocol.org/spec/v0.2](https://agenttrustprotocol.org/spec/v0.2)
- Ontology: [agenttrustprotocol.org/ontology/v0.2.0](https://agenttrustprotocol.org/ontology/v0.2.0)
- Changelog: [agenttrustprotocol.org/changelog](https://agenttrustprotocol.org/changelog)

## 📄 License

[Apache 2.0](./LICENSE) — Copyright © 2026 AIquilibria
