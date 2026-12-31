"""
Tests for ATP utility functions.
"""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from atp.core.client import ATPClient
from atp.core.config import ATPConfig
from atp.core.storage import InMemoryProofStore
from atp.core.utils import (
    ATPResponseWrapper,
    atp_response,
    atp_task,
)


@pytest.fixture
def atp_config():
    """Create ATP config for testing."""
    return ATPConfig(
        api_key="test-key",
        exchange_url="http://test-exchange",
        proof_ttl_seconds=3600,
    )


@pytest.fixture
def proof_store(atp_config):
    """Create in-memory proof store."""
    return InMemoryProofStore(config=atp_config)


@pytest.fixture
def atp_client(atp_config):
    """Create ATP client with mocked methods."""
    client = ATPClient(config=atp_config)
    # Register a system
    client._registered_systems = {"test-agent": "test-system-id"}

    # Mock get_system to avoid network calls
    async def mock_get_system(system_id: str):
        mock_system = MagicMock()
        mock_system.system_id = system_id
        mock_system.name = "Test Agent"
        mock_system.type = "agent"
        mock_system.extensions = {}
        return mock_system

    client.get_system = mock_get_system
    return client


class TestATPTaskContext:
    """Tests for ATPTaskContext."""

    async def test_context_basic_usage(self, atp_client, proof_store):
        """Test basic context manager usage."""
        with patch.object(atp_client, "create_commit", new=AsyncMock()):
            async with atp_task(atp_client, proof_store, "test query") as task:
                assert task.query == "test query"
                assert task.atp_task_id is not None
                assert task.response is None

                task.set_response("test response")
                assert task.response == "test response"

    async def test_context_auto_commit(self, atp_client, proof_store):
        """Test automatic proof commit on context exit."""
        with patch.object(atp_client, "create_commit", new=AsyncMock()) as mock_commit:
            async with atp_task(atp_client, proof_store, "test query") as task:
                task.set_response("test response")

            # Check proof was stored
            stored = await proof_store.get(task.atp_task_id)
            assert stored is not None
            assert stored.invocation["input"]["query"] == "test query"
            assert stored.outcome["result"]["response"] == "test response"
            # Spec v0.2.1 §5.1 shapes
            assert stored.invocation == {
                "method": "query",
                "trigger": {"source": "user_api"},
                "input": {"query": "test query"},
            }
            assert stored.outcome == {
                "result": {"response": "test response", "actions": []},
                "status": "success",
                "error": None,
            }
            # The committed sketch is the Proof without its content (spec §5.2)
            sketch = mock_commit.call_args.kwargs["proof_sketch"]
            assert sketch.model_dump(mode="json") == stored.to_sketch().model_dump(mode="json")
            assert task.proof is not None and task.outcome == stored.outcome

            # Check commit was attempted
            assert mock_commit.called

    async def test_context_no_commit_without_response(self, atp_client, proof_store):
        """Test no commit if response not set."""
        with patch.object(atp_client, "create_commit", new=AsyncMock()) as mock_commit:
            async with atp_task(atp_client, proof_store, "test query") as _task:
                pass  # Don't set response

            # No commit should happen
            assert not mock_commit.called

    async def test_failed_task_is_recorded_and_committed(self, atp_client, proof_store):
        """Spec §5.1: a failed Task is recorded, hashed, and committed like any other."""
        from atp.core.hashing import hash_with_prefix

        with patch.object(atp_client, "create_commit", new=AsyncMock()) as mock_commit:
            with pytest.raises(ValueError) as info:
                async with atp_task(atp_client, proof_store, "test query") as task:
                    task.set_response("partial")
                    raise ValueError("Test error")

            assert mock_commit.called  # committed although the task failed
            stored = await proof_store.get(task.atp_task_id)
            assert stored.outcome == {
                "status": "error",
                "error": {"code": "ValueError", "message": "Test error"},
            }
            assert stored.cryptography.outcome_hash == hash_with_prefix(stored.outcome)
            sketch = mock_commit.call_args.kwargs["proof_sketch"]
            assert sketch.cryptography.outcome_hash == stored.cryptography.outcome_hash
            # The response context carries the failed outcome (§7.3).
            assert info.value.atp_response_context == task.response_context()
            assert task.response_context()["outcome"]["status"] == "error"

    async def test_explicit_error_with_partial_result(self, atp_client, proof_store):
        with patch.object(atp_client, "create_commit", new=AsyncMock()) as mock_commit:
            async with atp_task(atp_client, proof_store, "test query") as task:
                task.set_error(
                    "upstream_timeout", "Lab analyzer timed out", {"response": "partial"}
                )
            assert mock_commit.called
            assert task.outcome == {
                "status": "error",
                "error": {"code": "upstream_timeout", "message": "Lab analyzer timed out"},
                "result": {"response": "partial"},
            }


class TestATPResponse:
    """Tests for atp_response decorator."""

    async def test_decorator_basic(self, atp_client, proof_store):
        """Test basic decorator usage."""

        @atp_response(atp_client, proof_store)
        async def test_func(query: str) -> str:
            return f"Response to: {query}"

        with patch.object(atp_client, "create_commit", new=AsyncMock()):
            result = await test_func(query="test question")

            assert isinstance(result, dict)
            assert "atp_task_id" in result
            assert "result" in result
            assert "atp_committed" in result
            assert result["result"] == "Response to: test question"
            # §7.3 response context: responder identity and the recorded outcome
            assert result["atp_committed"] is True
            stored = await proof_store.get(result["atp_task_id"])
            assert result["outcome"] == stored.outcome
            assert result["atp_metadata"] == {
                "responder_system_uri": "http://test-exchange/systems/test-system-id",
                "responder_task_id": result["atp_task_id"],
            }

    async def test_decorator_without_wrapper(self, atp_client, proof_store):
        """Test decorator with response_wrapper=False."""

        @atp_response(atp_client, proof_store, response_wrapper=False)
        async def test_func(query: str) -> str:
            return f"Response to: {query}"

        with patch.object(atp_client, "create_commit", new=AsyncMock()):
            result = await test_func(query="test question")

            # Should return raw result without wrapper
            assert result == "Response to: test question"


class TestATPResponseWrapper:
    """Tests for ATPResponseWrapper class."""

    def test_wrapper_creation(self):
        """Test creating response wrapper."""
        wrapper = ATPResponseWrapper(
            atp_task_id="test-id", result="test result", atp_committed=True, extra_field="extra"
        )

        assert wrapper.atp_task_id == "test-id"
        assert wrapper.result == "test result"
        assert wrapper.atp_committed is True
        assert wrapper.extra == {"extra_field": "extra"}

    def test_wrapper_to_dict(self):
        """Test converting wrapper to dict."""
        wrapper = ATPResponseWrapper(
            atp_task_id="test-id", result="test result", atp_committed=True, custom="value"
        )

        result = wrapper.to_dict()

        assert result["atp_task_id"] == "test-id"
        assert result["result"] == "test result"
        assert result["atp_committed"] is True
        assert result["custom"] == "value"

    def test_wrapper_repr(self):
        """Test wrapper string representation."""
        wrapper = ATPResponseWrapper(atp_task_id="test-id", result="test result")

        repr_str = repr(wrapper)

        assert "ATPResponseWrapper" in repr_str
        assert "test-id" in repr_str
