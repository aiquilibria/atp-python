"""
ATP Exception Classes

Custom exceptions for ATP operations.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from atp.core.silence import Silence


class ATPError(Exception):
    """Base exception for all ATP-related errors."""

    pass


class ATPConfigError(ATPError):
    """Raised when ATP configuration is invalid or missing."""

    pass


class ATPRegistrationError(ATPError):
    """Raised when system registration fails."""

    pass


class ATPCommitError(ATPError):
    """Error during commit creation."""

    pass


class ATPQueryError(ATPError):
    """Error during commit or system query."""

    pass


class ATPNotFoundError(ATPQueryError):
    """The Exchange answered 404: the requested system or commit does not exist."""

    pass


class ATPUnrecognizedExchangeError(ATPNotFoundError):
    """A DID names a system at an Exchange this system does not recognize."""

    pass


class ATPChallengeError(ATPQueryError):
    """
    The challenged system answered ``atp.challenge`` with a JSON-RPC error (spec §12.2).

    Attributes:
        code: JSON-RPC error code (e.g. -32001 not found, -32002 expired)
        reason: ``error.data.reason`` when given
        unproducible: For -32001/-32002 when the target system is known: ``True``
            if its Proof Sketch for the task is committed and the retention window
            (registered ``proof_ttl_seconds`` after the later of the sketch timestamp
            and the latest ``recorded_at`` of the findings passed to ``challenge`` that
            cite the task's Proof, spec §5.1) has not elapsed — the target cannot
            produce a Proof it committed to, and the Challenger MAY record Integrity as
            compromised. ``False`` if not, ``None`` if it could not be determined.
            Reported only; nothing is assessed automatically.
    """

    def __init__(
        self,
        message: str,
        code: int,
        reason: str | None = None,
        unproducible: bool | None = None,
    ):
        super().__init__(message)
        self.code = code
        self.reason = reason
        self.unproducible = unproducible


class ATPVerificationError(ATPError):
    """Error during commit verification."""

    pass


class ATPNetworkError(ATPError):
    """
    Raised when network communication with backend fails.

    Attributes:
        unproducible: Set by ``ATPClient.challenge`` for a target that gave no answer
            to any attempt over the whole period (``silence.established``, spec
            §12.2): ``True`` when its Proof Sketch for the task is committed and the
            retention window (counted from the findings given) had not ended at the last
            attempt; ``False`` when not; ``None`` when not determined, and always while
            the period runs: a single unanswered attempt establishes nothing.
        silence: Set by ``ATPClient.challenge``: the record of the unanswered attempts
            (``atp.core.silence.Silence``), to journal and to resume from.
    """

    unproducible: bool | None = None
    silence: Silence | None = None


class ATPAuthError(ATPError):
    """Raised when API key authentication fails."""

    pass


class ATPCredentialRequiredError(ATPAuthError):
    """
    A read the Exchange serves only with a credential was made without one, or the
    Exchange refused the credential (401). An Exchange MAY require its credential for
    a system's DID document, key history, and metadata (spec §4.6, §12.1); where it
    does, a verifier that cannot read a key cannot verify the signature, and refuses.
    """

    pass


class ATPForeignExchangeError(ATPUnrecognizedExchangeError, ATPCredentialRequiredError):
    """
    A DID names a system of another Exchange, for which this verifier holds no
    credential: its keys and record cannot be read, so its signatures cannot be
    verified (spec v0.3 §4.6; public reads between Exchanges belong to §16). Refused
    as a system of an Exchange the receiver does not recognize (``-32004``).
    """

    pass


class ATPStorageError(ATPError):
    """Base exception for storage-related errors."""

    pass


class ATPProofNotFoundError(ATPStorageError):
    """Raised when proof is not found in storage."""

    pass


class ATPProofExpiredError(ATPStorageError):
    """Raised when proof has expired past its TTL."""

    pass


class ATPKeyError(ATPError, ValueError):
    """A key, JWK, or signature encoding is malformed or uses an unsupported algorithm."""

    pass
