# The Construct runtime as a Lambda container image. Build context: the repository root.
#
# ATP transport is TLS 1.3 with X25519MLKEM768 (spec §7.7). The AWS Lambda Python base
# image (Amazon Linux 2023) links OpenSSL 3.5, but its system crypto policy leaves
# ML-KEM groups out of the default key exchange list, so its Python cannot reach a
# server that accepts only ML-KEM. The official Python 3.15 image (Debian 13, OpenSSL 3.5)
# offers X25519MLKEM768, and Python 3.15's SSLContext.set_groups restricts key exchange to
# it (spec §7.7). Lambda streams responses only from Node.js managed runtimes and custom
# runtimes: the entry point is the SDK's own Runtime API client
# (atp.construct.lambda_runtime), which streams HTTP responses (spec v0.3 §7.8) and
# answers other events whole. The organization's Proof archive runs the same image with
# another entry point (atp.construct.archive_aws, set by the organization template).
#
# Every dependency is pinned by uv.lock (extra "lambda"); both images are pinned by digest.

ARG PYTHON_IMAGE=python:3.15.3-slim-trixie@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f

FROM ${UV_IMAGE} AS uv

FROM ${PYTHON_IMAGE} AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/venv
WORKDIR /build
COPY pyproject.toml uv.lock README.md LICENSE NOTICE ./
COPY src ./src
RUN uv sync --frozen --no-editable --extra lambda && rm -rf /root/.cache

FROM ${PYTHON_IMAGE}
COPY --from=build /opt/venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH PYTHONUNBUFFERED=1 LAMBDA_TASK_ROOT=/var/task
WORKDIR /var/task
ENTRYPOINT ["/opt/venv/bin/python", "-m", "atp.construct.lambda_runtime"]
