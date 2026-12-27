"""
ATP Utility Functions — ATP v0.2.0

Helpers for automatic ATP integration: task_id generation, response wrapping,
and proof lifecycle management.
"""

import logging
from collections.abc import Callable
from contextlib import asynccontextmanager
from contextvars import ContextVar
from datetime import UTC, datetime, timedelta
from functools import wraps
from typing import Any, TypeVar

from atp.core.client import ATPClient
from atp.core.config import ATPConfig
from atp.core.identity import did_from_system_uri
from atp.core.models import (
    DEFAULT_CLASSIFICATION,
    AssessmentDimension,
    Capability,
    Dependency,
    DependencyEvaluation,
    IntegrityAssessment,
    Proof,
)
from atp.core.proof import (
    build_error_outcome,
    build_outcome,
    build_proof,
    build_request_context,
    build_response_context,
    new_task_id,
    record_request,
)
from atp.core.signed_requests import (
    MCP_COMMAND,
    SignedEnvelopes,
    invoke,
    mcp_args,
    mcp_tools_call_params,
)
from atp.core.storage import ProofStore
from atp.core.transport import transport_security_error
from atp.core.ucan import Delegation
from atp.core.verification import check_proof_hashes, compare_with_sketch

logger = logging.getLogger(__name__)

# ContextVar that holds the currently-active ATPTaskContext (if any).
# Set by ATPTaskContext.__aenter__, reset in __aexit__.
# ATPClientSession reads this to auto-register MCP tool-call proofs as
# dependencies on the active task without any explicit plumbing in the agent.
_current_atp_task: ContextVar[ATPTaskContext | None] = ContextVar("_current_atp_task", default=None)

T = TypeVar("T")


class ATPTaskContext:
    """
    Context for an ATP task execution.

    Automatically generates atp_task_id and handles proof lifecycle.

    Usage::

        async with atp_task(client, store, query="What is 2+2?") as task:
            answer = await my_agent_logic(task.query)
            task.set_response(answer)
            # Proof automatically created and committed

        logger.info(f"Task ID: {task.atp_task_id}")
    """

    def __init__(
        self,
        client: ATPClient,
        proof_store: ProofStore,
        query: str,
        config: ATPConfig | None = None,
        classification: Capability | None = None,
        *,
        request: Any = None,
        signed: Any = None,
    ):
        self.client = client
        self.proof_store = proof_store
        self.query = query
        # The request this Task executes (spec v0.3 §5.1): its ATP request context
        # (``request``) or its signed invocation (``signed``) identifies the caller,
        # whose Task the context names (``invoked_by``).
        self.request = request
        self.signed = signed
        # Answers received without a commit that could be read (§8.2): recorded as
        # received in this Task's outcome (``outcome["received"]``).
        self._received: list[dict[str, Any]] = []
        self.config = config or client.config
        self.atp_task_id = new_task_id()
        self.response: str | None = None
        # The recorded outcome and full Proof, set when the task commits.
        self.outcome: dict[str, Any] | None = None
        self.proof: Proof | None = None
        self._committed = False
        # Task classification — defaults to unclassified when not set (ontology v0.2.1).
        self._classification: Capability = classification or DEFAULT_CLASSIFICATION
        # v0.2.0: dependencies are Dependency references, not nested sketches
        self._dependencies: list[Dependency] = []
        self._error_outcome: dict[str, Any] | None = None

    def set_response(self, response: str | Any) -> None:
        """Set the response for this task."""
        self.response = str(response) if not isinstance(response, str) else response

    def set_error(self, code: str, message: str, result: dict[str, Any] | None = None) -> None:
        """
        Record this task as failed (spec §5.1): the outcome becomes
        ``{status: "error", error: {code, message}}`` (with ``result`` for partial
        results), and the failed task is committed like any other.

        An exception escaping the ``atp_task`` block is recorded this way
        automatically, with the exception type as ``code``.
        """
        self._error_outcome = build_error_outcome(code, message, result=result)

    def add_dependent_proof(
        self,
        proof: Dependency | Proof,
        evaluations: list[DependencyEvaluation] | None = None,
    ) -> None:
        """
        Add a dependency on another agent's task.

        In v0.2.0 dependencies are flat references (system_uri + task_id),
        not nested proof copies.

        Quality (and integrity) verdicts assessed by the verifying agent should
        be passed as ``evaluations``.  They are embedded in the proof sketch
        committed to the Exchange rather than sent via a separate assessment API
        call, keeping all assessment evidence in one auditable location.

        Args:
            proof:       Dependency reference or a verified Proof (converted to Dependency).
            evaluations: Optional list of ``DependencyEvaluation`` objects recording
                         assessment verdicts for this dependency (e.g. integrity and
                         quality outcomes).

        .. TODO::
            This method currently accepts either a ``Dependency`` or a ``Proof``
            and silently converts the latter.  The mixed-type signature is clumsy and
            makes call-sites harder to reason about.  Refactor to accept only
            ``Dependency`` and provide a separate helper (e.g.
            ``Dependency.from_stored_proof(proof, evaluations=...)``) so conversions
            are explicit and the purpose of each call site is clear.
        """
        if isinstance(proof, Proof):
            dep = Dependency(
                system_uri=proof.atp_metadata.system_uri,
                task_id=proof.task_id,
                evaluations=evaluations or [],
            )
            self._dependencies.append(dep)
        elif isinstance(proof, Dependency):
            if evaluations:
                # Merge caller-supplied evaluations into an existing Dependency.
                proof = proof.model_copy(update={"evaluations": proof.evaluations + evaluations})
            self._dependencies.append(proof)
        else:
            raise TypeError(f"Expected Dependency or Proof, got {type(proof)}")

    async def _commit(self) -> None:
        """Internal: Create and commit proof sketch."""
        if self._committed or (self.response is None and self._error_outcome is None):
            return

        now = datetime.now(UTC)

        system_id = None
        if hasattr(self.client, "_registered_systems") and self.client._registered_systems:
            system_id = list(self.client._registered_systems.values())[0]

        if not system_id:
            raise RuntimeError("No registered system found. Call client.register_system() first.")

        exchange_url = self.config.exchange_url or "http://localhost:8080"
        system_uri = self.client._system_uris.get(system_id, f"{exchange_url}/systems/{system_id}")
        system_type = self.client._system_types.get(system_id, "agent")

        invocation, context = record_request(self.query, request=self.request, signed=self.signed)
        outcome = (
            self._error_outcome if self._error_outcome is not None else build_outcome(self.response)
        )
        if self._received:
            outcome = {**outcome, "received": list(self._received)}
        proof = build_proof(
            system_uri=system_uri,
            system_type=system_type,
            task_id=self.atp_task_id,
            invocation=invocation,
            outcome=outcome,
            classification=self._classification,
            dependencies=self._dependencies,
            timestamp=now,
            ttl_seconds=self.config.proof_ttl_seconds,
            context=context,
        )

        # Full Proof stays local (challenge-response); only the sketch is committed.
        await self.proof_store.save(proof)
        await self.client.create_commit(
            system_id=system_id,
            task_id=self.atp_task_id,
            proof_sketch=proof.to_sketch(),
        )

        self.proof = proof
        self.outcome = proof.outcome
        self._committed = True

    async def receive_answer(self, response: Any, **kwargs: Any) -> Any:
        """
        Receive the complete answer to a request this Task made (spec §8.2), with
        ``ATPClient.receive_answer``: its commit is read (again, for at most 300 seconds,
        while it cannot be read), the outcome and the context are checked, and the
        entry is added to this Task's dependencies. An answer whose commit could not be
        read is recorded as received in this Task's outcome (``outcome["received"]``),
        its Task listed with Integrity ``compromised``, and reported; this Task is
        committed all the same, and its Proof, the finding's evidence, is kept at least
        ``proof_ttl_seconds`` from the finding's ``recorded_at`` (spec v0.3 §5.1,
        ``ProofStore.retain``). Returns the ``AnswerCheck``.
        """
        check = await self.client.receive_answer(
            response, caller_task_id=self.atp_task_id, **kwargs
        )
        if check.dependency is not None:
            self._dependencies.append(check.dependency)
        if check.uncommitted:
            self._received.append(check.received_entry())
        if check.recorded_at is not None:
            ttl = timedelta(seconds=self.client.config.proof_ttl_seconds)
            await self.proof_store.retain(self.atp_task_id, check.recorded_at + ttl)
        return check

    def request_context(
        self,
        dependencies: list[dict[str, Any]] | None = None,
        requirements: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """
        The ATP request context for a request this Task makes (spec §7.2), with
        ``caller_task_id`` set to this Task — REQUIRED on every request made
        within a Task.
        """
        return build_request_context(
            self.atp_task_id,
            requester_system_uri=self.client.system_uri,
            dependencies=dependencies,
            requirements=requirements,
        )

    def sign_request(
        self,
        *,
        aud: str,
        cmd: str,
        args: dict[str, Any],
        chain: list[Delegation] | None = None,
    ) -> SignedEnvelopes:
        """
        Sign a request this Task makes (spec §7.5) with the client's registered key:
        ``meta.atp.caller_task_id`` is this Task, and for a delegated capability
        ``chain`` is the delegation chain held (root first). Carry the result with
        a transport binding (``http_headers``, ``with_jsonrpc_params``, ``with_meta``).
        """
        key, did = self.client.signing_key, self.client.did
        if key is None or did is None:
            raise RuntimeError("Signing a request needs a registered system and its signing key")
        invocation = invoke(
            key,
            iss=did,
            aud=aud,
            cmd=cmd,
            args=args,
            chain=chain,
            caller_task_id=self.atp_task_id,
        )
        return SignedEnvelopes.of(invocation, chain or [])

    def sign_mcp_tools_call(
        self,
        *,
        aud: str,
        name: str,
        arguments: dict[str, Any] | None = None,
        cmd: str = MCP_COMMAND,
        chain: list[Delegation] | None = None,
    ) -> dict[str, Any]:
        """
        The ``params`` of an MCP ``tools/call`` this Task makes, signed in the MCP
        binding (spec §7.5): ``cmd`` is the command of the endpoint called (``/`` for
        a system that defines none; for a Construct's server endpoint ``/mcp/crm``,
        ``/crm``), ``args`` are ``{"name": name, "arguments": arguments}``, and
        ``_meta`` carries the signed request beside the request context (§7.2).
        """
        signed = self.sign_request(aud=aud, cmd=cmd, args=mcp_args(name, arguments), chain=chain)
        return mcp_tools_call_params(name, arguments, signed, self.request_context())

    def response_context(self) -> dict[str, Any]:
        """
        The ATP response context for this task (spec §7.3): ``atp_metadata``
        identifying the responder and task, and the ``outcome`` exactly as
        recorded in the Proof. Available once the task has committed.
        """
        if self.proof is None:
            raise RuntimeError("The task has not committed; no recorded outcome yet")
        return build_response_context(self.proof)

    async def __aenter__(self):
        self._task_ctx_token = _current_atp_task.set(self)
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        _current_atp_task.reset(self._task_ctx_token)
        if exc_type is None:
            await self._commit()
            return False

        # A failed Task is recorded and committed like any other (spec §5.1);
        # the original exception still propagates.
        if self._error_outcome is None:
            self.set_error(exc_type.__name__, str(exc_val) or exc_type.__name__)
        try:
            await self._commit()
            if isinstance(exc_val, Exception):
                # Lets the caller return the §7.3 response context for the failure.
                exc_val.atp_response_context = self.response_context()  # type: ignore[attr-defined]
        except Exception as commit_error:
            logger.error(f"Failed to commit failed task {self.atp_task_id}: {commit_error}")
        return False


@asynccontextmanager
async def atp_task(
    client: ATPClient,
    proof_store: ProofStore,
    query: str,
    config: ATPConfig | None = None,
    classification: Capability | None = None,
    *,
    request: Any = None,
    signed: Any = None,
):
    """
    Async context manager for ATP tasks.

    Args:
        client: Registered ATPClient.
        proof_store: Local proof storage backend.
        query: The input query text for this task.
        config: Optional override config (defaults to client.config).
        request: The request the Task executes (its body or ATP request context,
            spec §7.2): its ``requester_system_uri`` and ``caller_task_id`` are
            recorded and the Task's context names them (spec v0.3 §5.1).
        signed: Or the signed invocation of a signed request (§7.5), recorded as a
            ``ucan/invocation`` part; the context names its ``iss`` and
            ``meta.atp.caller_task_id``.
        classification: ATP task classification (ATP v0.2.0+).
            Defaults to ``DEFAULT_CLASSIFICATION`` (``unclassified``) when
            not provided. Supply a real ``Capability`` for accurate tracking::

                from atp.core.models import Capability, Ontology
                async with atp_task(
                    client, store, query=q,
                    classification=Capability(
                        description="Customer support triage",
                        ontology=Ontology(
                            ontology_version="0.2.0",
                            ontology_uri="https://agenttrustprotocol.org/ontology/v0.2.0",
                            occupation="43-4051.00",
                            capabilities=["text-classification"],
                        ),
                    ),
                ) as task:
                    ...

    Example::

        async with atp_task(client, store, "What is 2+2?") as task:
            answer = await my_agent_logic(task.query)
            task.set_response(answer)

        logger.info(f"ATP Task ID: {task.atp_task_id}")
    """
    context = ATPTaskContext(
        client, proof_store, query, config, classification, request=request, signed=signed
    )
    async with context:
        yield context


def atp_response(
    client: ATPClient,
    proof_store: ProofStore,
    query_param: str = "query",
    response_wrapper: bool = True,
):
    """
    Decorator that automatically adds ATP proof lifecycle to functions.

    Example::

        @atp_response(client, store)
        async def my_agent(query: str) -> str:
            return "4"

        result = await my_agent(query="What is 2+2?")
        # {"atp_task_id": "...", "result": "4", "atp_committed": True,
        #  "atp_metadata": {"responder_system_uri": ..., "responder_task_id": ...},
        #  "outcome": {...the recorded outcome...}}
    """

    def decorator(func: Callable) -> Callable:
        @wraps(func)
        async def wrapper(*args, **kwargs) -> dict[str, Any] | Any:
            query = kwargs.get(query_param)
            if not query and args:
                query = args[0] if args else ""
            query = str(query)

            async with atp_task(client, proof_store, query) as task:
                if args:
                    result = await func(task.query, *args[1:], **kwargs)
                else:
                    kwargs[query_param] = task.query
                    result = await func(**kwargs)

                task.set_response(result)

            # The task has committed on leaving the context.
            if not response_wrapper:
                return result
            wrapped: dict[str, Any] = {
                "atp_task_id": task.atp_task_id,
                "result": result,
                "atp_committed": task._committed,
            }
            if task.proof is not None:
                wrapped.update(task.response_context())  # atp_metadata + outcome (§7.3)
            return wrapped

        return wrapper

    return decorator


async def challenge_and_verify(
    client: ATPClient,
    agent_url: str,
    task_id: str,
    expected_invocation: dict[str, Any] | None = None,
    expected_outcome: dict[str, Any] | None = None,
    target_system_uri: str | None = None,
    caller_task_id: str | None = None,
) -> tuple[dict, bool, str]:
    """
    Challenge an agent for proof and automatically verify against ATP Exchange.

    The *caller* (``client``) must be a registered ATP system — i.e.
    ``client.register_system()`` must have been called before invoking this
    function.  The caller's registered system acts as the assessor: it signs the
    JSON-RPC challenge request with its registered key (spec §7.5, §10) and is the
    entity whose name appears on the integrity assessment committed to the
    Exchange on success or failure.

    In ATP there are only registered systems (agents / constructs / toolboxes).
    A "bare" HTTP client that has not registered cannot assess — it has no
    accountable identity on the Exchange.  The LangChain client example
    reflects this by registering the verifier as an ATP agent before calling
    this function.

    Steps:
    1. Sign the JSON-RPC challenge for the target (its System URI names it)
    2. Verify the received Proof against its own hashes, as received (spec §5.1)
    3. Verify the hashes against the committed Proof Sketch (spec §9.2)
    4. Optionally verify invocation/outcome content
    5. Report integrity assessment to Exchange as the registered assessor

    Args:
        client: ATPClient — must have a registered system (used as assessor)
        agent_url: URL of agent to challenge
        task_id: Task ID to challenge for
        expected_invocation: Optional invocation dict to verify content
        expected_outcome: Optional outcome dict to verify content
        target_system_uri: The challenged system's System URI (the Challenge's
            ``sub``, spec §10)
        caller_task_id: The caller's Task within which the Challenge is made

    Returns:
        tuple: (proof_dict, verified, message) — ``proof_dict`` is the full
        Proof (spec §5.1) exactly as received
    """
    import httpx

    system_id = None
    if hasattr(client, "_registered_systems") and client._registered_systems:
        system_id = list(client._registered_systems.values())[0]

    if not system_id:
        return {}, False, "No registered system found. Call client.register_system() first."
    if not target_system_uri:
        return {}, False, "The target's System URI is needed to sign the Challenge (spec §10)"

    try:
        request_payload = client.challenge_request(
            task_id, did_from_system_uri(target_system_uri), caller_task_id=caller_task_id
        )
    except (RuntimeError, ValueError) as e:
        return {}, False, f"Cannot sign the Challenge: {e}"

    try:
        async with httpx.AsyncClient(verify=client.tls_verify(agent_url)) as http_client:
            response = await http_client.post(agent_url, json=request_payload, timeout=30.0)
            response.raise_for_status()
            data = response.json()

            if data.get("error"):
                return {}, False, f"Challenge failed: {data['error']}"

            stored_proof = data["result"]
    except Exception as e:
        reason = transport_security_error(e, agent_url) or e
        return {}, False, f"Challenge request failed: {reason}"

    # The result is the full Proof of spec §5.1, verified exactly as received.
    try:
        meta = stored_proof["atp_metadata"]
        proof_task_id = meta["task_id"]
        extracted_system_id = meta["system_uri"].rstrip("/").rsplit("/", 1)[-1]
    except (KeyError, TypeError, AttributeError) as e:
        return stored_proof, False, f"Invalid proof structure: {e}"

    # Resolve assessor identity — the caller must be a registered ATP system.
    # challenge_and_verify() requires registration so there is always a valid
    # assessor_system_id (we already checked this above and returned early if not).
    assessor_system_id = list(client._registered_systems.values())[0]
    assessor_name = list(client._registered_systems.keys())[0]

    # Helper: fire-and-forget integrity assessment (non-fatal)
    async def _report(assessment: IntegrityAssessment) -> None:
        try:
            await client.report_assessment(
                assessed_system_id=extracted_system_id,
                assessed_task_id=proof_task_id,
                dimension=AssessmentDimension.INTEGRITY,
                assessment=assessment,
                assessed_at=datetime.now(UTC),
                evidence=stored_proof,  # the Proof the Challenge returned (§9.3)
            )
            logger.info(
                f"Integrity assessment ({assessment.value}) submitted to Exchange — "
                f"assessor: {assessor_name} ({assessor_system_id}), "
                f"assessed: {extracted_system_id}/{proof_task_id}"
            )
        except Exception as e:
            logger.warning(f"Failed to report integrity assessment (non-fatal): {e}")

    # Step 1: the received objects must match the Proof's own hashes.
    ok, message = check_proof_hashes(stored_proof)
    if not ok:
        await _report(IntegrityAssessment.COMPROMISED)
        return stored_proof, False, message

    # Step 2: the hashes must match the committed Proof Sketch (spec §9.2).
    try:
        commit = await client.get_commit_by_system_and_task(
            system_id=extracted_system_id, task_id=proof_task_id
        )
    except Exception as e:
        # Network/exchange errors are ambiguous — no assessment reported
        return stored_proof, False, f"Failed to verify with ATP Exchange: {e}"
    ok, message = compare_with_sketch(stored_proof, commit.proof_sketch)
    if ok:
        # §9.2 step 13 for a Construct's Task for a call made with a token.
        try:
            ok, message = await client.check_token_call_listing(stored_proof)
        except Exception as e:
            return stored_proof, False, f"Failed to verify with ATP Exchange: {e}"
    if not ok:
        await _report(IntegrityAssessment.COMPROMISED)
        return stored_proof, False, message

    # Step 3: Optionally verify content
    proof_invocation = stored_proof["invocation"]
    proof_outcome = stored_proof["outcome"]
    if expected_invocation is not None and proof_invocation != expected_invocation:
        await _report(IntegrityAssessment.COMPROMISED)
        return stored_proof, False, f"Invocation content mismatch: {proof_invocation!r}"

    if expected_outcome is not None and proof_outcome != expected_outcome:
        await _report(IntegrityAssessment.COMPROMISED)
        return stored_proof, False, f"Outcome content mismatch: {proof_outcome!r}"

    # Step 4: Check catalog status — commits are always confirmed immediately
    status = commit.status.value
    if status == "confirmed":
        await _report(IntegrityAssessment.VERIFIED)
        return stored_proof, True, "✅ Verified and confirmed"
    else:
        # Unexpected state is ambiguous — no assessment reported
        return stored_proof, False, f"Commit in unexpected state: {status}"


class ATPResponseWrapper:
    """
    Wrapper for responses that includes atp_task_id.

    Example::

        return ATPResponseWrapper(atp_task_id=task_id, result=answer, atp_committed=True)
    """

    def __init__(self, atp_task_id: str, result: Any, atp_committed: bool = True, **extra_fields):
        self.atp_task_id = atp_task_id
        self.result = result
        self.atp_committed = atp_committed
        self.extra = extra_fields

    def to_dict(self) -> dict[str, Any]:
        return {
            "atp_task_id": self.atp_task_id,
            "result": self.result,
            "atp_committed": self.atp_committed,
            **self.extra,
        }

    def __repr__(self) -> str:
        return f"ATPResponseWrapper(atp_task_id={self.atp_task_id}, atp_committed={self.atp_committed})"


async def pre_challenge_dependencies(
    client: ATPClient,
    agent_dependencies: list,
    dependencies: list[Dependency | dict],
    caller_task_id: str | None = None,
) -> None:
    """
    Challenge upstream ATP proofs declared in ``ATPRequestMeta.dependencies``.

    Called by the @atp_agent pre-processing hook whenever an inbound request
    or A2A message contains ``atp_metadata.dependencies`` with one or more
    entries whose ``challenge_url`` is set.

    For each such dependency:
      1. POST JSON-RPC challenge to ``dep.challenge_url``
      2. Verify local hash integrity (invocation_hash / outcome_hash)
      3. Verify hashes against the ATP Exchange
      4. Report IntegrityAssessment (verified / compromised)
      5. Append a ``Dependency`` carrying the integrity evaluation to
         ``agent_dependencies`` (``self._atp_dependencies`` injected by
         @atp_agent) so that the agent's Proof declares it (spec §8.2).

    Dependency entries without ``challenge_url`` are silently skipped — they
    are recorded as known dependencies but cannot be challenged at call time
    (e.g. already-verified deps referenced by system_uri + task_id only).

    Args:
        client:             ATPClient instance (``self._atp_client`` from @atp_agent).
        agent_dependencies: The agent's live dependency list (``self._atp_dependencies``).
        dependencies:       List of ``Dependency`` objects or raw dicts from
                            ``atp_metadata.dependencies`` in the inbound request.
        caller_task_id:     The agent's Task within which the Challenges are made.

    A Challenge is signed for its target, so an entry needs ``system_uri`` as well
    as ``challenge_url``; entries without it are skipped with a warning.
    """
    for raw in dependencies:
        dep = Dependency(**raw) if isinstance(raw, dict) else raw
        if not dep.challenge_url:
            # No challenge URL — record as a known dependency without challenging.
            continue
        if not dep.task_id:
            logger.warning("atp_request_meta_dep_missing_task_id dep=%s", str(raw))
            continue
        if not dep.system_uri:
            logger.warning("atp_request_meta_dep_missing_system_uri dep=%s", str(raw))
            continue

        try:
            proof_dict, verified, msg = await challenge_and_verify(
                client=client,
                agent_url=dep.challenge_url,
                task_id=dep.task_id,
                target_system_uri=dep.system_uri,
                caller_task_id=caller_task_id,
            )
            if verified and proof_dict:
                agent_dependencies.append(
                    Dependency(
                        system_uri=proof_dict["atp_metadata"]["system_uri"],
                        task_id=proof_dict["atp_metadata"]["task_id"],
                        evaluations=[
                            DependencyEvaluation(
                                evaluation_type=AssessmentDimension.INTEGRITY.value,
                                evaluation_result=IntegrityAssessment.VERIFIED.value,
                                evaluated_at=datetime.now(UTC),
                            )
                        ],
                    )
                )
                logger.info(
                    "atp_request_dep_verified task_id=%s challenge_url=%s",
                    dep.task_id,
                    dep.challenge_url,
                )
            else:
                logger.warning(
                    "atp_request_dep_unverified task_id=%s msg=%s",
                    dep.task_id,
                    msg,
                )
        except Exception as e:
            logger.warning(
                "atp_request_dep_challenge_failed task_id=%s challenge_url=%s error=%s",
                dep.task_id,
                dep.challenge_url,
                str(e),
            )


__all__ = [
    "ATPTaskContext",
    "atp_task",
    "atp_response",
    "ATPResponseWrapper",
    "challenge_and_verify",
    "pre_challenge_dependencies",
]
