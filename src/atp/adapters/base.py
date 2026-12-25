"""
ATP Framework Adapter Base Interface — ATP v0.2.0

Defines the contract for framework-specific ATP adapters.
This enables consistent integration patterns across different agent frameworks.
"""

from abc import ABC, abstractmethod
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

# Avoid circular imports
if TYPE_CHECKING:
    from atp.core import ATPConfig

from atp.core import (
    ATPClient,
    Capability,
    InMemoryProofStore,
    SystemRegistration,
)
from atp.core.challenge import ChallengeHandler, ChallengePolicy
from atp.core.exceptions import ATPProofNotFoundError
from atp.core.models import DEFAULT_CLASSIFICATION
from atp.core.proof import (
    build_error_outcome,
    build_outcome,
    build_proof,
    build_response_context,
    record_request,
    require_valid_task_id,
)


class FrameworkAdapter(ABC):
    """
    Abstract base class for ATP framework adapters.

    Framework adapters wrap the core ATP client to provide framework-specific
    integration. Each adapter translates between the framework's conventions
    and ATP's core protocol.

    Design Philosophy:
    - Core ATP logic stays in atp.core (framework-agnostic)
    - Adapters handle framework-specific glue code
    - Developers can create custom adapters for any framework

    Example Frameworks:
    - A2A (Agent-to-Agent protocol)
    - LangChain (LLM application framework)
    - AutoGPT (autonomous agent framework)
    - Custom frameworks

    Example Implementation (ATP v0.2.0)::

        from atp.adapters.base import FrameworkAdapter
        from atp.core import ATPClient, ATPConfig, InMemoryProofStore

        class MyFrameworkAdapter(FrameworkAdapter):
            def __init__(self, config: ATPConfig):
                self.config = config
                self.proof_store = InMemoryProofStore(config)
                self.client = ATPClient(config)
                self.system_id = None

            async def register(self, agent_config):
                registration = await self.client.register_system(
                    name=agent_config.name,
                    system_type="agent",
                    url=agent_config.challenge_url,  # REQUIRED (spec §4.5)
                )
                self.system_id = registration.system_id
                return registration

            async def on_task_complete(self, task_id, query, response):
                # Full Proof (spec §5.1) — atp.core.proof builders
                proof = build_proof(
                    system_uri=...,
                    task_id=task_id,
                    invocation=build_invocation(query),
                    outcome=build_outcome(response),
                    ttl_seconds=self.config.proof_ttl_seconds,
                )

                # Store the full proof locally for challenge-response
                await self.proof_store.save(proof)

                # Commit only the Proof Sketch (hashes) to the Exchange
                await self.client.create_commit(
                    system_id=self.system_id,
                    task_id=task_id,
                    proof_sketch=proof.to_sketch(),
                )

            async def on_challenge(self, task_id):
                record = await self.proof_store.get_record(task_id)  # as recorded
                if not record:
                    raise ProofNotFoundError(f"No proof for task {task_id}")
                return record

    To serve the JSON-RPC ``atp.challenge`` endpoint itself (verification of the
    signed Challenge and the spec §12.2 error codes), use
    ``atp.core.ChallengeHandler`` — ``MinimalAdapter.handle_challenge`` shows the
    wiring.
    """

    @abstractmethod
    async def register(self, **kwargs) -> Any:
        """
        Register the agent/system with ATP Exchange.

        Framework adapters should call atp.core.ATPClient.register_system()
        and handle framework-specific registration logic.
        """
        pass

    @abstractmethod
    async def on_task_complete(self, task_id: str, query: str, response: str, **kwargs) -> Any:
        """
        Handle task completion with ATP proof creation and commitment.

        Framework adapters should:
        1. Build the invocation dict from query/task input (``build_invocation``)
        2. Build the outcome dict from response/task output (``build_outcome``)
        3. Assemble the full Proof with ``build_proof()`` (computes the hashes)
        4. Store the Proof locally (with content, for challenge-response)
        5. Commit ``proof.to_sketch()`` (hashes only) to the Exchange
        """
        pass

    @abstractmethod
    async def on_challenge(self, task_id: str, **kwargs) -> Any:
        """
        Handle ATP challenge request for proof.

        Framework adapters should retrieve the full proof from local storage
        and return it in a format appropriate for the framework.
        """
        pass


class MinimalAdapter(FrameworkAdapter):
    """
    Minimal reference implementation of FrameworkAdapter — ATP v0.2.0.

    This shows the simplest possible adapter implementation and can be used
    as a starting point for custom adapters.

    Usage::

        from atp.adapters.base import MinimalAdapter
        from atp.core import ATPConfig

        config = ATPConfig(api_key="...", exchange_url="...")
        adapter = MinimalAdapter(config)

        # Register
        await adapter.register(name="my-agent", url="https://my-agent.example.com/challenge")

        # On task completion
        task_id = new_task_id()  # version 4 UUID, generated before execution
        await adapter.on_task_complete(
            task_id=task_id,
            query="What is 2+2?",
            response="4"
        )

        # On challenge — mount handle_challenge on the registered url
        response = await adapter.handle_challenge(request_body)
    """

    def __init__(self, config: ATPConfig, challenge_policy: ChallengePolicy | None = None):
        """
        Initialize minimal adapter.

        Args:
            config: ATP configuration
            challenge_policy: Optional policy that may bar registered challengers
                (see ``ChallengeHandler``)
        """
        self.config = config
        self.proof_store = InMemoryProofStore(config)
        self.client = ATPClient(config)
        self.challenge_handler = ChallengeHandler(
            self.proof_store, self.client, policy=challenge_policy
        )
        self.system_id: str | None = None
        self._system_uri: str | None = None

    async def register(
        self,
        name: str = "minimal-agent",
        url: str | None = None,
        proof_ttl_seconds: int | None = None,
        capabilities: list[dict] | None = None,
        **kwargs,
    ) -> dict[str, Any]:
        """Register agent with ATP Exchange.

        Args:
            name: Agent name.
            url: REQUIRED (spec §4.5): the endpoint at which the agent's Challenges
                are answered (JSON-RPC, §12.2), served by the agent or on its behalf.
                The Exchange HEAD-checks this and stores the verification result.
                Without it the registration is refused (``ATPRegistrationError``).
            proof_ttl_seconds: How long the agent retains full proofs for
                challenge-response (seconds). Defaults to the Exchange default (90 days).
            capabilities: Explicit capability declarations to register. When omitted,
                ``DEFAULT_CLASSIFICATION`` is registered so the system appears in
                search results with at least a generic classification.
            **kwargs: Additional keyword args (``system_type`` accepted).
        """
        cap_list = capabilities or [DEFAULT_CLASSIFICATION.model_dump(mode="json")]
        registration: SystemRegistration = await self.client.register_system(
            name=name,
            system_type=kwargs.get("system_type", "agent"),
            capabilities=cap_list,
            url=url,
            proof_ttl_seconds=proof_ttl_seconds,
        )
        self.system_id = registration.system_id
        self._system_uri = registration.system_uri

        return {
            "system_uri": registration.system_uri,
            "system_id": registration.system_id,
            "status": registration.status,
            "capabilities_registered": registration.capabilities_registered,
            "url": registration.url,
            "url_verified": registration.url_verified,
            "proof_ttl_seconds": registration.proof_ttl_seconds,
        }

    async def on_task_complete(
        self,
        task_id: str,
        query: str,
        response: str | None,
        artifacts: dict[str, Any] | None = None,
        classification: Capability | None = None,
        error: dict[str, str] | None = None,
        request: Any = None,
        signed: Any = None,
        dependencies: list[Any] | None = None,
        **kwargs,
    ) -> dict[str, Any]:
        """
        Create and commit ATP v0.2.0 proof sketch for a completed task.

        The query is wrapped in an invocation dict and the response in an outcome
        dict — both canonical structures defined by ATP v0.2.0. Only the
        cryptographic hashes are sent to the Exchange; the full content stays local.

        Args:
            task_id: Unique task identifier — a version 4 UUID generated before
                execution (``atp.core.proof.new_task_id()``; spec §10).
            query: The user / caller query text.
            response: The agent response text.
            artifacts: Optional extra artifacts to include in the outcome.
            error: For a failed task, ``{"code": ..., "message": ...}``; the outcome
                is then ``{status: "error", error: {...}}`` with any ``response``
                and ``artifacts`` as partial results (spec §5.1). See
                ``on_task_failed``.
            request: The request the task executed (its body or ATP request context,
                spec §7.2): its ``requester_system_uri`` and ``caller_task_id`` are
                recorded, and the Task's context names that Task (spec v0.3 §5.1).
            signed: Or the signed invocation of a signed request (§7.5): recorded as a
                ``ucan/invocation`` part, and the context names its ``iss`` and
                ``meta.atp.caller_task_id``.
            dependencies: The Tasks this Task relied on (spec §8.4), e.g. the
                ``AnswerCheck.dependency`` of each answer it received.
            classification: ATP classification for this task. When ``None``,
                ``ATPClient.create_commit()`` automatically substitutes
                ``DEFAULT_CLASSIFICATION`` (``unclassified``).
                Provide a real ``Capability`` for accurate task-type tracking::

                    from atp.core.models import Capability, Ontology
                    await adapter.on_task_complete(
                        task_id=task_id,
                        query=q,
                        response=r,
                        classification=Capability(
                            description="Patient diagnosis",
                            ontology=Ontology(
                                ontology_version="0.2.0",
                                ontology_uri="https://agenttrustprotocol.org/ontology/v0.2.0",
                                occupation="29-1141.00",
                                capabilities=["document-question-answering"],
                            ),
                        ),
                    )
        """
        if not self.system_id:
            raise RuntimeError("Adapter not registered. Call register() first.")
        require_valid_task_id(task_id)

        now = datetime.now(UTC)
        exchange_url = self.config.exchange_url or "http://localhost:8080"
        system_uri = self._system_uri or f"{exchange_url}/systems/{self.system_id}"

        if error is not None:
            partial: dict[str, Any] | None = None
            if response is not None or artifacts is not None:
                partial = {} if response is None else {"response": response}
                if artifacts is not None:
                    partial["artifacts"] = artifacts
            outcome = build_error_outcome(error["code"], error["message"], result=partial)
        else:
            outcome = build_outcome(response)
            if artifacts is not None:
                # An extra member, recorded and hashed with the outcome (spec §5.1).
                outcome["result"]["artifacts"] = artifacts

        invocation, context = record_request(query, request=request, signed=signed)
        proof = build_proof(
            system_uri=system_uri,
            system_type=self.client._system_types.get(self.system_id, "agent"),
            task_id=task_id,
            invocation=invocation,
            outcome=outcome,
            classification=classification or DEFAULT_CLASSIFICATION,
            dependencies=list(dependencies or []),
            timestamp=now,
            ttl_seconds=self.config.proof_ttl_seconds,
            context=context,
        )

        # Store locally (full proof with content)
        await self.proof_store.save(proof)

        # Commit proof sketch to exchange (hashes only)
        commit = await self.client.create_commit(
            system_id=self.system_id,
            task_id=task_id,
            proof_sketch=proof.to_sketch(),
        )

        return {
            "task_id": task_id,
            "commit_id": commit.commit_id,
            "status": commit.status,
            # Response context for the requester (spec §7.3)
            **build_response_context(proof),
        }

    async def on_task_failed(
        self,
        task_id: str,
        query: str,
        code: str,
        message: str,
        **kwargs,
    ) -> dict[str, Any]:
        """
        Record and commit a failed task (spec §5.1): a failed Task is recorded,
        hashed, and committed like any other, with outcome
        ``{status: "error", error: {code, message}}``.
        """
        return await self.on_task_complete(
            task_id,
            query,
            kwargs.pop("response", None),
            error={"code": code, "message": message},
            **kwargs,
        )

    async def on_challenge(self, task_id: str, **kwargs) -> dict[str, Any]:
        """
        Retrieve the full proof record for an already-authorized challenge.

        Performs no challenger validation; serve the endpoint with
        ``handle_challenge`` instead.
        """
        record = await self.proof_store.get_record(task_id)

        if not record:
            raise ATPProofNotFoundError(f"No proof found for task {task_id}")

        return record  # exactly as recorded (spec §12.2)

    async def handle_challenge(self, request: Any) -> dict[str, Any] | None:
        """
        Serve one JSON-RPC 2.0 ``atp.challenge`` request (spec §12.2).

        Verifies the signed Challenge (spec §7.5, §10), then returns the full proof
        record or a JSON-RPC error (``-32001`` … ``-32006``).
        """
        return await self.challenge_handler.handle(request)


__all__ = [
    "FrameworkAdapter",
    "MinimalAdapter",
]
