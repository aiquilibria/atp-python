"""
ATP Exception Classes

Custom exceptions for ATP operations.
"""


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
            (sketch timestamp + registered ``proof_ttl_seconds``) has not elapsed —
            the target cannot produce a Proof it committed to, and the Challenger
            MAY record Integrity as compromised. ``False`` if not, ``None`` if it
            could not be determined. Reported only; nothing is assessed automatically.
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
    """Raised when network communication with backend fails."""

    pass


class ATPAuthError(ATPError):
    """Raised when API key authentication fails."""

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
