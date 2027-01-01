"""
Test world for the Construct runtime: an in-process fake Exchange, an httpx router
that sends each host to an in-process handler, and small ATP participants.

The fake Exchange implements the endpoints the runtime uses (spec v0.3 §12.1) and
the commit checks that matter here: the system commit signature (§11.6), the
recomputed ``proof_hash`` and ``dependencies_hash``, the closed dependency members
(§8.4), the context and its hash (§5.1), one commit per Task (409), and, as an
Exchange MAY (§11.5), refusal of a dependency on a Task of a system registered with it
that has no commit, unless the entry carries Integrity ``compromised`` (the one
exception, §8.2); a context naming a Task not yet committed is accepted. It records
the order of commits and every assessment.
"""

import json
import time
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

import httpx

from atp.core.assessment_signature import verify_assessment_signature
from atp.core.client import ATPClient
from atp.core.config import ATPConfig
from atp.core.countersignature import verify_commit_signature
from atp.core.hashing import (
    canonical_timestamp,
    check_context,
    compute_proof_hash,
    hash_with_prefix,
    proof_hash_formula,
)
from atp.core.identity import (
    RegisteredKey,
    build_did_document,
    did_from_system_uri,
    verify_key_proof,
)
from atp.core.keys import SigningKey, VerifyingKey, b64url_decode, b64url_encode
from atp.core.models import Dependency, Proof, check_classification
from atp.core.proof import (
    build_invocation,
    build_outcome,
    build_proof,
    new_task_id,
    record_request,
)
from atp.core.signed_requests import SignedEnvelopes, http_headers, invoke
from atp.core.storage import ProofStore
from atp.core.ucan import Delegation

EXCHANGE = "https://exchange.test"
API = "/api/v1"

Handler = Callable[[httpx.Request], Awaitable[httpx.Response]]


def _json(status: int, value: Any) -> httpx.Response:
    return httpx.Response(status, json=value)


class FakeExchange:
    """An in-process ATP Exchange at ``EXCHANGE`` (see module docstring)."""

    def __init__(self, base: str = EXCHANGE):
        self.base = base
        self.systems: dict[str, dict[str, Any]] = {}
        self.by_name: dict[str, str] = {}
        self.commits: dict[tuple[str, str], dict[str, Any]] = {}
        self.commit_order: list[tuple[str, str]] = []
        self.assessments: list[dict[str, Any]] = []
        self.fail_commits = 0  # answer the next N commits with 503
        self.down = False  # answer every commit with 503
        self.rejected: list[str] = []
        self.key_proofs: set[str] = set()
        # The Exchange's clock: the recorded_at of an assessment (a test moves it).
        self.clock: Any = time.time
        # Spec v0.3 §4.6, §11.4: an Exchange MAY serve a system's record, DID document,
        # and key history, and its countersignature keys, only with its credential; this
        # one does, as the AIquilibria Exchange does, unless ``open_reads`` (an Exchange
        # that serves them without one). ``api_keys`` None accepts any bearer key; a
        # set accepts only those.
        self.api_keys: set[str] | None = None
        self.open_reads = False
        self.unauthorized: list[str] = []  # paths refused for want of a credential
        self.exchange_keys: list[dict[str, Any]] = []  # JWKs served at /exchange/keys
        # §8.4, §11.5: a dependency names a committed Task (save Integrity compromised).
        self.refuse_uncommitted_dependencies = True
        # Every read of a commitment: (path, the bearer key that read it).
        self.commit_reads: list[tuple[str, str]] = []

    def authorized(self, request: httpx.Request) -> bool:
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        token = token.strip()
        if scheme.lower() != "bearer" or not token or token == "-":
            return False
        return self.api_keys is None or token in self.api_keys

    def system_uri(self, system_id: str) -> str:
        return f"{self.base}/systems/{system_id}"

    def sketch(self, system_id: str, task_id: str) -> dict[str, Any] | None:
        commit = self.commits.get((system_id, task_id))
        return commit["proof_sketch"] if commit else None

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        # Reads are also served at the System URI ({base}/systems/{id}/…), with a credential.
        parts = (path[len(API) :] if path.startswith(API) else path).strip("/").split("/")
        body = json.loads(request.content) if request.content else None
        if request.method == "GET" and (
            parts == ["exchange", "keys"] or (parts[0] == "systems" and len(parts) >= 2)
        ):
            if not self.open_reads and not self.authorized(request):
                self.unauthorized.append(path)
                return _json(401, {"error": "an API key is required"})
        if parts == ["exchange", "keys"]:
            return _json(200, {"keys": list(self.exchange_keys)})
        if request.method == "POST" and parts == ["register"]:
            return self._register(body)
        if request.method == "POST" and parts == ["commit"]:
            return self._commit(body)
        if request.method == "POST" and parts == ["assess"]:
            return self._assess(body)
        if parts[0] == "systems" and len(parts) >= 2:
            system = self.systems.get(parts[1])
            if system is None:
                return _json(404, {"error": "system not found"})
            if len(parts) == 2:
                return _json(200, self._public(system))
            if parts[2:] == ["keys"] and request.method == "POST":
                return self._change_keys(system, body)
            if parts[2:] == ["keys"]:
                return _json(200, {"keys": system["keys"]})
            if parts[2:] == ["did.json"]:
                return _json(200, self._did_document(system))
            if parts[2:] == ["commits"] or (len(parts) == 5 and parts[4] == "commit"):
                key = request.headers.get("authorization", "").partition(" ")[2].strip()
                self.commit_reads.append((path, key))
            if parts[2:] == ["commits"]:
                limit = int(request.url.params.get("limit", "10"))
                offset = int(request.url.params.get("offset", "0"))
                found = [self.commits[k] for k in reversed(self.commit_order) if k[0] == parts[1]]
                return _json(200, found[offset : offset + limit])
            if len(parts) == 5 and parts[2] == "tasks" and parts[4] == "commit":
                commit = self.commits.get((parts[1], parts[3]))
                return _json(200, commit) if commit else _json(404, {"error": "no commit"})
            if len(parts) == 5 and parts[2] == "tasks" and parts[4] == "assessments":
                found = [
                    a
                    for a in self.assessments
                    if a["assessed_system_id"] == parts[1] and a["assessed_task_id"] == parts[3]
                ]
                return _json(
                    200, {"system_id": parts[1], "task_id": parts[3], "assessments": found}
                )
        return _json(404, {"error": "not found"})

    def _did_document(self, system: dict[str, Any]) -> dict[str, Any]:
        did = did_from_system_uri(self.system_uri(system["system_id"]))
        keys = {k["kid"]: VerifyingKey.from_jwk(k) for k in system["keys"]}
        return build_did_document(did, keys, system.get("url"))

    def _public(self, system: dict[str, Any]) -> dict[str, Any]:
        return {
            "system_uri": self.system_uri(system["system_id"]),
            "system_id": system["system_id"],
            "did": did_from_system_uri(self.system_uri(system["system_id"])),
            "type": system["type"],
            "name": system["name"],
            "status": system.get("status", "active"),
            "registered_at": system["registered_at"],
            "url": system.get("url"),
            "proof_ttl_seconds": system.get("proof_ttl_seconds"),
        }

    def _register(self, body: dict[str, Any]) -> httpx.Response:
        # §4.5: a registration MUST include the url at which Challenges are answered.
        if not isinstance(body.get("url"), str) or not body["url"]:
            return _json(400, {"error": "url is required (spec §4.5)"})
        keys = {
            k["kid"]: VerifyingKey(k["alg"], b64url_decode(k["public_key"])) for k in body["keys"]
        }
        if not verify_key_proof(body, keys):
            return _json(400, {"error": "key_proof does not verify"})
        system_id = self.by_name.get(body["name"]) or uuid.uuid4().hex[:6]
        registered_at = canonical_timestamp(datetime(2026, 1, 1, tzinfo=UTC))
        self.by_name[body["name"]] = system_id
        self.systems.setdefault(
            system_id,
            {
                "system_id": system_id,
                "name": body["name"],
                "type": body["type"],
                "url": body.get("url"),
                "proof_ttl_seconds": body.get("proof_ttl_seconds"),
                "registered_at": registered_at,
                "keys": [
                    {**key.to_jwk(kid), "valid_from": registered_at} for kid, key in keys.items()
                ],
            },
        )
        uri = self.system_uri(system_id)
        return _json(
            201,
            {
                "system_uri": uri,
                "system_id": system_id,
                "did": did_from_system_uri(uri),
                "registered_at": registered_at,
                "status": "active",
                "capabilities_registered": 0,
                "url": body.get("url"),
                "proof_ttl_seconds": body.get("proof_ttl_seconds"),
            },
        )

    def _change_keys(self, system: dict[str, Any], body: dict[str, Any]) -> httpx.Response:
        # §4.6: iat within 300 seconds, a key_proof not seen before, signed by a currently
        # valid key (authorizing) and by each new key (possession).
        now = datetime.now(UTC)
        iat = datetime.fromisoformat(body["iat"].replace("Z", "+00:00"))
        if abs((now - iat).total_seconds()) > 300:
            return self._reject(400, "iat")
        seen = json.dumps(body["key_proof"], sort_keys=True)
        if seen in self.key_proofs:
            return self._reject(409, "key_proof replayed")
        new = {
            k["kid"]: VerifyingKey(k["alg"], b64url_decode(k["public_key"]))
            for k in body.get("keys", [])
        }
        if any(k["kid"] in new for k in system["keys"]):
            return self._reject(409, "kid exists")
        current = {
            k["kid"]: VerifyingKey.from_jwk(k)
            for k in system["keys"]
            if not k.get("valid_until") or k["valid_until"] > canonical_timestamp(now)
        }
        signers = {p["kid"] for p in body["key_proof"]}
        authorizing = signers & set(current)
        if len(authorizing) != 1 or signers - set(current) != set(new):
            return self._reject(400, "key_proof signers")
        if not verify_key_proof(body, {**{k: current[k] for k in authorizing}, **new}):
            return self._reject(400, "key_proof does not verify")
        self.key_proofs.add(seen)
        stamp = canonical_timestamp(now)
        for kid, key in new.items():
            system["keys"].append({**key.to_jwk(kid), "valid_from": stamp})
        for retire in body.get("retire", []):
            for k in system["keys"]:
                if k["kid"] == retire["kid"]:
                    k["valid_until"] = retire["valid_until"]
        return _json(200, {"keys": system["keys"]})

    def _reject(self, status: int, message: str) -> httpx.Response:
        self.rejected.append(message)
        return _json(status, {"error": message})

    def _commit(self, body: dict[str, Any]) -> httpx.Response:
        if self.down or self.fail_commits > 0:
            self.fail_commits = max(0, self.fail_commits - 1)
            return _json(503, {"error": "unavailable"})
        system_id, task_id, sketch = body["system_id"], body["task_id"], body["proof"]
        system = self.systems.get(system_id)
        if system is None:
            return self._reject(404, "unknown system")
        if (system_id, task_id) in self.commits:
            return self._reject(409, "already committed")
        if sketch["atp_metadata"]["task_id"] != task_id:
            return self._reject(400, "task_id mismatch")
        uri = self.system_uri(system_id)
        crypto = sketch["cryptography"]
        if hash_with_prefix(sketch["dependencies"]) != crypto["dependencies_hash"]:
            return self._reject(400, "dependencies_hash mismatch")
        for dependency in sketch["dependencies"]:
            if not set(dependency) <= {"system_uri", "task_id", "evaluations"}:
                return self._reject(400, "dependency members")
            if self.refuse_uncommitted_dependencies and not self._committed_or_marked(dependency):
                return self._reject(400, "dependency on an uncommitted Task")
        # §5.5, §11.5: spec_version selects the formula; a v0.3 commit carries the hash
        # of its classification, whose members form the closed set of §6.1.
        meta = sketch["atp_metadata"]
        if meta["system_uri"] != uri:
            return self._reject(400, "system_uri")
        formula = proof_hash_formula(meta.get("spec_version"))
        if formula is None:
            return self._reject(400, "spec_version selects no proof_hash formula")
        classification = meta.get("classification")
        if not isinstance(classification, dict):
            return self._reject(400, "classification required")
        # §6.2, §11.5 step 7: an accepted ontology version (v0.2.0, v0.2.1, v0.3.0) and
        # identifiers from its registry.
        valid, reason = check_classification(classification)
        if not valid:
            return self._reject(400, f"classification: {reason}")
        if formula == "v0.3":
            if not set(classification) <= {"description", "ontology"} or not set(
                classification.get("ontology", {})
            ) <= {"ontology_version", "ontology_uri", "occupation", "work_activities", "capabilities"}:  # fmt: skip
                return self._reject(400, "classification members")
            if crypto.get("classification_hash") != hash_with_prefix(classification):
                return self._reject(400, "classification_hash mismatch")
            # §5.1, §11.5 step 4 and 7: the context, of the closed set, and its hash.
            if "context" not in meta:
                return self._reject(400, "context required")
            valid, reason = check_context(meta["context"])
            if not valid:
                return self._reject(400, f"context: {reason}")
            if crypto.get("context_hash") != hash_with_prefix(meta["context"]):
                return self._reject(400, "context_hash mismatch")
        elif "classification_hash" in crypto:
            return self._reject(400, "classification_hash in a v0.2.1 commit")
        elif "context_hash" in crypto or "context" in meta:
            return self._reject(400, "context in a v0.2.1 commit")
        try:
            proof_hash = compute_proof_hash(
                uri,
                task_id,
                crypto["invocation_hash"],
                crypto["outcome_hash"],
                crypto["dependencies_hash"],
                sketch["timestamp"],
                crypto.get("classification_hash"),
                crypto.get("context_hash"),
                spec_version=meta["spec_version"],
            )
        except ValueError as e:
            return self._reject(400, str(e))
        if proof_hash != body["proof_hash"]:
            return self._reject(400, "proof_hash mismatch")
        keys = [
            RegisteredKey(k["kid"], VerifyingKey.from_jwk(k), valid_from=None)
            for k in system["keys"]
        ]
        if not verify_commit_signature(
            body["system_signature"],
            proof_hash,
            keys,
            datetime.now(UTC),
            did=did_from_system_uri(uri),
        ):
            return self._reject(400, "system signature")
        now = canonical_timestamp(datetime.now(UTC))
        commit = {
            "id": str(uuid.uuid4()),
            "system_id": system_id,
            "task_id": task_id,
            "proof_sketch": sketch,
            "status": "confirmed",
            "cataloged_at": now,
            "created_at": now,
        }
        self.commits[(system_id, task_id)] = commit
        self.commit_order.append((system_id, task_id))
        return _json(
            201,
            {
                "commit_id": commit["id"],
                "system_id": system_id,
                "task_id": task_id,
                "status": "confirmed",
                "signature": None,
                "cataloged_at": now,
                "created_at": now,
                "message": "committed",
            },
        )

    def _committed_or_marked(self, dependency: dict[str, Any]) -> bool:
        """A dependency on a committed Task, outside this Exchange, or marked compromised."""
        prefix = self.base + "/systems/"
        uri = str(dependency.get("system_uri") or "")
        if not uri.startswith(prefix):
            return True
        system_id = uri[len(prefix) :]
        if system_id not in self.systems or (system_id, dependency.get("task_id")) in self.commits:
            return True
        return any(
            e.get("evaluation_type") == "integrity" and e.get("evaluation_result") == "compromised"
            for e in dependency.get("evaluations") or []
        )

    def _assess(self, body: dict[str, Any]) -> httpx.Response:
        # §9.3: the assessor's signature, with a key valid at receipt.
        system = self.systems.get(body["assessor_system_id"])
        if system is None:
            return self._reject(404, "unknown assessor")
        keys = [
            RegisteredKey(k["kid"], VerifyingKey.from_jwk(k), valid_from=None)
            for k in system["keys"]
        ]
        assessor_did = did_from_system_uri(self.system_uri(system["system_id"]))
        unsigned = {k: v for k, v in body.items() if k != "assessor_signature"}
        if not verify_assessment_signature(
            unsigned, body.get("assessor_signature"), keys, datetime.now(UTC), did=assessor_did
        ):
            return self._reject(400, "assessor signature")
        key = (body["assessor_system_id"], body["assessed_task_id"], body["dimension"])
        if any(
            (a["assessor_system_id"], a["assessed_task_id"], a["dimension"]) == key
            for a in self.assessments
        ):
            return _json(409, {"error": "duplicate"})
        now = canonical_timestamp(datetime.fromtimestamp(self.clock(), tz=UTC))
        assessment_id = str(uuid.uuid4())
        self.assessments.append(
            {
                **unsigned,
                "assessment_id": assessment_id,
                "signed_request": unsigned,  # returned exactly as signed (§9.3)
                "assessor_signature": body["assessor_signature"],
                "recorded_at": now,
            }
        )
        return _json(201, {"assessment_id": assessment_id, "recorded_at": now})


class Router(httpx.AsyncBaseTransport):
    """Send each request to the handler of its host (``host`` or ``host:port``)."""

    def __init__(self, fallback: httpx.AsyncBaseTransport | None = None):
        self.handlers: dict[str, Handler] = {}
        self.fallback = fallback
        self.requests: list[httpx.Request] = []

    def mount(self, host: str, handler: Handler) -> None:
        self.handlers[host] = handler

    def mount_asgi(self, host: str, app: Any) -> None:
        transport = httpx.ASGITransport(app=app)

        async def handler(request: httpx.Request) -> httpx.Response:
            response = await transport.handle_async_request(request)
            await response.aread()
            return httpx.Response(
                response.status_code, headers=response.headers, content=response.content
            )

        self.handlers[host] = handler

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        host = (
            request.url.host
            if request.url.port is None
            else f"{request.url.host}:{request.url.port}"
        )
        handler = self.handlers.get(host)
        if handler is None:
            if self.fallback is not None:
                return await self.fallback.handle_async_request(request)
            return httpx.Response(502, json={"error": f"no route to {host}"})
        response = await handler(request)
        response.request = request
        return response


class MemoryStore(ProofStore):
    """A minimal in-memory ``ProofStore`` without background tasks."""

    def __init__(self) -> None:
        self.records: dict[str, dict[str, Any]] = {}
        self.retained: dict[str, datetime] = {}  # later ends of retention (§5.1)

    async def save(self, proof: Proof) -> None:
        self.records[proof.task_id] = proof.model_dump(mode="json")

    async def retain(self, task_id: str, until: datetime) -> None:
        if task_id not in self.retained or until > self.retained[task_id]:
            self.retained[task_id] = until

    async def retained_until(self, task_id: str) -> datetime | None:
        return self.retained.get(task_id)

    async def get_record(self, task_id: str) -> dict[str, Any] | None:
        record = self.records.get(task_id)
        return json.loads(json.dumps(record)) if record is not None else None

    async def get(self, task_id: str) -> Proof | None:
        record = await self.get_record(task_id)
        return Proof.model_validate(record) if record is not None else None

    async def delete(self, task_id: str) -> None:
        self.records.pop(task_id, None)

    async def list(self) -> list[str]:
        return list(self.records)


class Participant:
    """A registered ATP system (agent, subagent, toolbox) for tests."""

    def __init__(
        self, name: str, system_type: str = "agent", url: str | None = None, base: str = EXCHANGE
    ):
        self.name = name
        self.system_type = system_type
        # A registration carries the url at which the system's Challenges are answered
        # (spec §4.5 MUST).
        self.url = url or f"https://{name}.test/challenge"
        self.key = SigningKey.generate()
        self.config = ATPConfig(
            api_key="test-key", exchange_url=base, signing_key=self.key, proof_ttl_seconds=3600
        )
        self.client = ATPClient(self.config)
        self.store = MemoryStore()

    async def register(self) -> Participant:
        await self.client.register_system(self.name, self.system_type, url=self.url)
        return self

    @property
    def did(self) -> str:
        assert self.client.did is not None
        return self.client.did

    @property
    def system_id(self) -> str:
        assert self.client.system_id is not None
        return self.client.system_id

    @property
    def system_uri(self) -> str:
        assert self.client.system_uri is not None
        return self.client.system_uri

    async def record(
        self,
        task_id: str,
        query: Any,
        response: Any,
        dependencies: list[Dependency] = (),  # type: ignore[assignment]
        *,
        source: str = "agent",
        context: dict[str, Any] | None = None,
        request: Any = None,
        signed: Any = None,
        commit: bool = True,
    ) -> Proof:
        """
        Record and commit a Task (§8.1). Its context (§5.1) names the caller its request
        identifies: ``signed`` (a signed invocation, recorded as a part), ``request`` (an
        unsigned request or its ATP request context), or ``context`` itself (recorded
        as an unsigned request's requester_system_uri and caller_task_id).
        """
        if signed is not None or request is not None:
            invocation, context = record_request(
                query, request=request, signed=signed, source=source
            )
        else:
            invoked_by = (context or {}).get("invoked_by") or {}
            invocation = build_invocation(
                query,
                source=source,
                requester_system_uri=invoked_by.get("system_uri"),
                caller_task_id=invoked_by.get("task_id"),
            )
        proof = build_proof(
            system_uri=self.system_uri,
            task_id=task_id,
            context=context,
            invocation=invocation,
            outcome=build_outcome(response),
            ttl_seconds=3600,
            system_type=self.system_type,
            dependencies=list(dependencies),
        )
        await self.store.save(proof)
        if commit:
            await self.client.create_commit(self.system_id, task_id, proof.to_sketch())
        return proof

    def signed_http(
        self,
        construct_did: str,
        chain: list[Delegation],
        cmd: str,
        args: dict[str, Any],
        caller_task_id: str | None,
        *,
        now: int | None = None,
        root_task_id: str | None = None,
    ) -> tuple[dict[str, str], bytes]:
        """Headers and body of a signed HTTP call to a Construct (§7.5)."""
        invocation = invoke(
            self.key,
            iss=self.did,
            aud=construct_did,
            cmd=cmd,
            args=args,
            chain=chain,
            caller_task_id=caller_task_id,
            root_task_id=root_task_id,
            now=now,
        )
        headers = http_headers(SignedEnvelopes.of(invocation, chain))
        headers["content-type"] = "application/json"
        return headers, json.dumps(args).encode()


def proofs_header(delegations: list[Delegation]) -> str:
    return ",".join(d.to_base64url() for d in delegations)


def parse_proofs_header(value: str | None) -> list[str]:
    return [p for p in (value or "").split(",") if p]


__all__ = [
    "EXCHANGE",
    "FakeExchange",
    "MemoryStore",
    "Participant",
    "Router",
    "b64url_encode",
    "new_task_id",
    "parse_proofs_header",
    "proofs_header",
]
