"""
The Proof archive on AWS (extra ``aws``): ``ArchiveService`` with S3 and DynamoDB,
as one Lambda function behind API Gateway (``deploy/aws/HOSTED.md``, organization
template).

=========================  ==========================================================
Proofs                     the archive bucket, ``proofs/<system_id>/<task_id>``:
                           written once (``If-None-Match: *``) with a retention
                           date, the Proof's ``expires_at``, under Object Lock in
                           ``COMPLIANCE`` mode, as a hosted Construct's Proofs are;
                           encrypted with the archive's KMS key (SSE-KMS); removed
                           by the bucket's lifecycle after that date, or after the
                           later date its lock was moved to when the Proof is cited
                           as evidence (``PutObjectRetention``, spec v0.3 §5.1)
Records and nonces         the organization's table, under the keys ``archive#…``;
                           a Proof's record names the S3 version written, and the
                           Proof is read by it (a delete marker hides nothing)
=========================  ==========================================================

The function's role may get objects of that bucket, by version too, and put them
with a retention date, use that KMS key through S3, and get and put its own items of the table:
nothing else. It cannot delete a Proof or a version of one, and no one can before
the retention date. It holds no signing key. It reads the Exchange with one API key,
the organization's archive credential, a ``SecureString`` the Exchange writes at
``/atp/archive/exchange-api-key`` (``ATP_API_KEY_PARAMETER``; the role may get that
parameter and no other): the AIquilibria Exchange serves key histories and system
records only with its credential (an Exchange MAY require one, spec §4.6). Without it the archive starts, logs the error, and
refuses every upload and Challenge (503, ``-32005``), reading the parameter again at
the next invocation; with it, again every ``ATP_PARAMETER_CACHE_SECONDS``, and at once when the Exchange
refuses the key it holds: the Exchange rotates the key by writing the parameter and
then revoking the previous key, and the invocation the previous key fails for is
answered again with the key read anew. No redeployment is needed.

The container image is the Construct's; this module is the archive function's entry
point (``python -m atp.construct.archive_aws``), a client of the Lambda Runtime API
that answers each API Gateway proxy event whole (nothing is streamed), with the body
as base64 so that a stored Proof is returned byte for byte.
"""

import asyncio
import base64
import json
import logging
import os
import time
from collections.abc import Mapping
from typing import Any

import boto3
import httpx

from atp.construct.archive_service import (
    MAX_PROOF_BYTES,
    ArchiveService,
    ArchiveSettings,
    ExchangeReader,
)
from atp.construct.aws import (
    DynamoKeyValueStore,
    ParameterStoreSecrets,
    S3ObjectStore,
    _http_request,
    is_http_event,
)
from atp.construct.lambda_runtime import RuntimeApi

logger = logging.getLogger(__name__)

TABLE_PREFIX = "archive#"
DAY_SECONDS = 86400
OBJECT_LOCK_MODE = "COMPLIANCE"  # as the hosted Constructs' Proofs (S3ObjectStore)


def service_from_env(
    env: Mapping[str, str] | None = None, *, clients: Mapping[str, Any] | None = None
) -> ArchiveService:
    """
    Build the archive from the environment:

    ===================================  ============================================
    ``ATP_EXCHANGE_URL``                 the organization's Exchange
    ``ATP_ARCHIVE_URL``                  the archive's address,
                                         ``https://<slug>.<parent>/archive``
    ``ATP_ARCHIVE_DID``                  its DID (default: the did:web DID of the url)
    ``ATP_TABLE``, ``ATP_TABLE_PREFIX``  the table and the prefix of the archive's
                                         keys (default ``archive#``)
    ``ATP_BUCKET``                       the archive bucket, created with Object
                                         Lock
    ``ATP_ARCHIVE_KMS_KEY_ID``           the KMS key of its objects (unset: the
                                         bucket's default encryption)
    ``ATP_ARCHIVE_RETENTION_DAYS``       days the bucket keeps a Proof (its
                                         lifecycle and the longest retention date
                                         it accepts; default 31)
    ``ATP_ARCHIVE_MAX_PROOF_BYTES``      the largest Proof stored (default 4 MiB)
    ``ATP_ARCHIVE_RECOGNIZED_EXCHANGES`` comma-separated base URIs of further
                                         Exchanges whose systems may challenge
    ``ATP_ARCHIVE_SYSTEM_URI_BASE``      the base of the Exchange's System URIs, when
                                         it is not ``ATP_EXCHANGE_URL``
    ``ATP_API_KEY_PARAMETER``            Parameter Store name of the archive's
                                         Exchange API key, a ``SecureString``
                                         (``/atp/archive/exchange-api-key``)
    ``ATP_API_KEY``                      the key itself (development; the parameter
                                         is preferred)
    ===================================  ============================================

    A missing parameter (the Exchange has not written it yet) leaves the archive
    without a credential: it refuses what it cannot verify.

    ``clients`` maps ``dynamodb``, ``s3``, and ``ssm`` to boto3 clients (default: new
    clients). The key is never logged.
    """
    env = os.environ if env is None else env
    clients = dict(clients or {})

    def client(name: str) -> Any:
        if name not in clients:
            clients[name] = boto3.client(name)  # type: ignore[call-overload]
        return clients[name]

    settings = ArchiveSettings(
        url=env["ATP_ARCHIVE_URL"],
        did=env.get("ATP_ARCHIVE_DID", ""),
        retention_seconds=float(env.get("ATP_ARCHIVE_RETENTION_DAYS", "31")) * DAY_SECONDS,
        max_proof_bytes=int(env.get("ATP_ARCHIVE_MAX_PROOF_BYTES", str(MAX_PROOF_BYTES))),
    )
    recognized = [
        e.strip() for e in env.get("ATP_ARCHIVE_RECOGNIZED_EXCHANGES", "").split(",") if e.strip()
    ]
    api_key = env.get("ATP_API_KEY") or None
    if not api_key and env.get("ATP_API_KEY_PARAMETER"):
        try:
            api_key = ParameterStoreSecrets(client=client("ssm"), ttl=0).get(
                env["ATP_API_KEY_PARAMETER"]
            )
        except KeyError:
            logger.error(
                f"The archive's Exchange API key parameter {env['ATP_API_KEY_PARAMETER']} "
                "does not exist (yet)"
            )
            api_key = None
    return ArchiveService(
        settings,
        ExchangeReader(
            env["ATP_EXCHANGE_URL"],
            system_uri_base=env.get("ATP_ARCHIVE_SYSTEM_URI_BASE") or None,
            api_key=api_key,
        ),
        S3ObjectStore(
            env["ATP_BUCKET"],
            client=client("s3"),
            mode=OBJECT_LOCK_MODE,
            kms_key_id=env.get("ATP_ARCHIVE_KMS_KEY_ID") or None,
        ),
        DynamoKeyValueStore(
            env["ATP_TABLE"],
            client=client("dynamodb"),
            prefix=env.get("ATP_TABLE_PREFIX", TABLE_PREFIX),
        ),
        recognized_exchanges=recognized,
    )


async def handle_event(event: Any, service: ArchiveService) -> dict[str, Any]:
    """
    Answer an API Gateway proxy event (payload 1.0) as a proxy response. The body is
    base64: a Challenge's answer carries the stored Proof exactly as uploaded.
    """
    if not isinstance(event, dict) or not is_http_event(event):
        raise ValueError("the Proof archive answers HTTP calls only")
    response = await service.handle(_http_request(event))
    return {
        "statusCode": response.status,
        "headers": dict(response.headers),
        "body": base64.b64encode(response.body).decode("ascii"),
        "isBase64Encoded": True,
    }


_service: ArchiveService | None = None


_built_at = 0.0


def _instance() -> ArchiveService:
    """
    The archive of this instance: built again while it holds no Exchange credential
    (the Exchange may write it later), and every ``ATP_PARAMETER_CACHE_SECONDS``
    (default 300) when its key comes from Parameter Store, so a rotated key is read.
    """
    global _service, _built_at
    now = time.monotonic()
    ttl = float(os.environ.get("ATP_PARAMETER_CACHE_SECONDS", "300"))
    stale = _service is not None and (
        not getattr(_service.exchange, "has_credential", True)
        or getattr(_service.exchange, "refused", False)
        or (bool(os.environ.get("ATP_API_KEY_PARAMETER")) and now - _built_at >= ttl)
    )
    if _service is None or stale:
        _service = service_from_env()
        _built_at = now
    return _service


async def _answer(event: Any) -> dict[str, Any]:
    """
    Answer an event with this instance's archive. When the Exchange refused the key
    the archive held (the Exchange rotated it: it writes the new key to the parameter
    before it revokes the old one), the parameter is read again and the event answered
    once more: a refused request stored nothing and recorded no nonce, as the archive
    verifies before it writes.
    """
    service = _instance()
    result = await handle_event(event, service)
    if getattr(service.exchange, "refused", False) and os.environ.get("ATP_API_KEY_PARAMETER"):
        logger.warning("The Exchange refused the archive's API key; reading the parameter again")
        service = _instance()
        if getattr(service.exchange, "has_credential", False):
            result = await handle_event(event, service)
    return result


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """A Lambda entry point for a managed Python runtime (the image uses ``main``)."""
    return asyncio.run(_answer(event))


async def run(
    api: RuntimeApi | None = None,
    *,
    service: ArchiveService | None = None,
    invocations: int | None = None,
) -> None:
    """Serve invocations until the instance stops (or ``invocations`` of them, for tests)."""
    api = api or RuntimeApi(os.environ["AWS_LAMBDA_RUNTIME_API"])
    served = 0
    while invocations is None or served < invocations:
        invocation = await api.next()
        served += 1
        try:
            if service is not None:
                result = await handle_event(invocation.event, service)
            else:
                result = await _answer(invocation.event)
            await api.respond(invocation.request_id, json.dumps(result).encode())
        except Exception as e:
            logger.exception(f"Invocation {invocation.request_id} failed")
            try:
                await api.error(invocation.request_id, e)
            except httpx.HTTPError:
                logger.exception("Reporting the error to the Runtime API failed")


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    asyncio.run(run())


if __name__ == "__main__":
    main()


__all__ = ["TABLE_PREFIX", "handle_event", "lambda_handler", "main", "run", "service_from_env"]
