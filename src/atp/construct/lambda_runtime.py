"""
A Lambda custom runtime for the Construct, with response streaming (spec v0.3 §7.8).

Lambda streams responses from Node.js managed runtimes and from custom runtimes; this
module is the Construct container image's runtime: a client of the Lambda Runtime API
(``AWS_LAMBDA_RUNTIME_API``) that runs one event loop for the life of the instance and
answers each invocation:

==================================  ===================================================
an HTTP call (API Gateway's proxy   streamed (``Lambda-Runtime-Function-Response-Mode:
integration with                    streaming``) in the HTTP integration format: a JSON
``ResponseTransferMode: STREAM``,   prelude ``{"statusCode", "headers"}``, eight null
or a function URL with              bytes, then the body as it comes: one JSON body, or
``InvokeMode: RESPONSE_STREAM``)    the chunks of a ``text/event-stream``
``run_task`` with                   streamed, ``application/x-ndjson``: one JSON object
``"stream": true``                  per line (``Construct.run_task_stream``); the caller
                                    uses ``InvokeWithResponseStream``
any other event (``register``,      answered whole, as ``atp.construct.aws.
``change_key``, the scheduler's,    lambda_handler`` answers it
``run_task``, …)
==================================  ===================================================

An error before the answer starts is reported to the Runtime API as the invocation's
error; a stream that fails midway ends early, and the Construct commits the use as
interrupted (its record says why). Run it as the image's entry point::

    python -m atp.construct.lambda_runtime
"""

import asyncio
import json
import logging
import os
import traceback
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any

import httpx

from atp.construct.app import ConstructApp
from atp.construct.aws import (
    CHANGE_KEY_EVENT,
    REGISTER_EVENT,
    app_from_env,
    handle_lambda_event,
    http_response,
    is_http_event,
)
from atp.construct.ports import HttpResponse
from atp.construct.runtime import EVENT

logger = logging.getLogger(__name__)

API_VERSION = "2018-06-01"
HTTP_INTEGRATION = "application/vnd.awslambda.http-integration-response"
NDJSON = "application/x-ndjson"
PRELUDE_DELIMITER = b"\0" * 8


@dataclass(frozen=True)
class Invocation:
    """One invocation from ``/runtime/invocation/next``."""

    request_id: str
    event: Any
    function_arn: str | None


class RuntimeApi:
    """The Lambda Runtime API at ``address`` (``host:port``), over plain HTTP on the host."""

    def __init__(self, address: str, client: httpx.AsyncClient | None = None):
        self.base = f"http://{address}/{API_VERSION}/runtime"
        self.client = client or httpx.AsyncClient(timeout=None)

    async def next(self) -> Invocation:
        response = await self.client.get(f"{self.base}/invocation/next")
        response.raise_for_status()
        return Invocation(
            response.headers["lambda-runtime-aws-request-id"],
            json.loads(response.content) if response.content else None,
            response.headers.get("lambda-runtime-invoked-function-arn"),
        )

    async def respond(self, request_id: str, body: bytes) -> None:
        """A whole response."""
        response = await self.client.post(
            f"{self.base}/invocation/{request_id}/response", content=body
        )
        response.raise_for_status()

    async def stream(
        self, request_id: str, chunks: AsyncIterator[bytes], content_type: str
    ) -> None:
        """A streamed response: the chunks are sent as they come (chunked encoding)."""
        response = await self.client.post(
            f"{self.base}/invocation/{request_id}/response",
            content=chunks,
            headers={
                "Lambda-Runtime-Function-Response-Mode": "streaming",
                "Content-Type": content_type,
            },
        )
        response.raise_for_status()

    async def error(self, request_id: str | None, error: BaseException) -> None:
        """The invocation's error (the initialization's, without ``request_id``)."""
        path = f"invocation/{request_id}/error" if request_id else "init/error"
        kind = type(error).__name__
        body = {
            "errorMessage": str(error),
            "errorType": kind,
            "stackTrace": traceback.format_exception(error),
        }
        await self.client.post(
            f"{self.base}/{path}",
            json=body,
            headers={"Lambda-Runtime-Function-Error-Type": f"Runtime.{kind}"},
        )


async def http_chunks(response: HttpResponse) -> AsyncIterator[bytes]:
    """An ``HttpResponse`` in the HTTP integration format: prelude, delimiter, body."""
    prelude = {"statusCode": response.status, "headers": dict(response.headers)}
    yield json.dumps(prelude).encode() + PRELUDE_DELIMITER
    if response.stream is None:
        yield response.body
        return
    try:
        async for chunk in response.stream:
            yield chunk
    finally:
        # Ended early (the platform stopped reading): the use is interrupted, committed.
        await response.stream.aclose()


async def ndjson(lines: AsyncIterator[dict[str, Any]]) -> AsyncIterator[bytes]:
    try:
        async for line in lines:
            yield json.dumps(line).encode() + b"\n"
    finally:
        aclose = getattr(lines, "aclose", None)
        if aclose is not None:
            await aclose()


async def answer(api: RuntimeApi, invocation: Invocation, app: ConstructApp) -> None:
    """Answer one invocation: streamed or whole (see the module docstring)."""
    event = invocation.event
    if isinstance(event, dict) and is_http_event(event):
        response = await http_response(event, app)
        try:
            await api.stream(invocation.request_id, http_chunks(response), HTTP_INTEGRATION)
        finally:
            # A conversation's request runs on after its principal left its stream: it is
            # recorded before the instance may be frozen (the next invocation/next).
            await app.settle()
        return
    lines = None
    if isinstance(event, dict) and event.get(EVENT) not in (REGISTER_EVENT, CHANGE_KEY_EVENT):
        lines = app.construct.stream_event(event)
    if lines is not None:
        await api.stream(invocation.request_id, ndjson(lines), NDJSON)
        return
    result = await handle_lambda_event(event, app)
    await api.respond(invocation.request_id, json.dumps(result).encode())


async def run(api: RuntimeApi | None = None, *, invocations: int | None = None) -> None:
    """
    Serve invocations until the instance stops (or ``invocations`` of them, for tests).
    The Construct is built and registered on the first (``app_from_env``).
    """
    api = api or RuntimeApi(os.environ["AWS_LAMBDA_RUNTIME_API"])
    served = 0
    while invocations is None or served < invocations:
        invocation = await api.next()
        served += 1
        try:
            app = await app_from_env(function_arn=invocation.function_arn)
            await answer(api, invocation, app)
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


__all__ = ["Invocation", "RuntimeApi", "answer", "http_chunks", "main", "run"]
