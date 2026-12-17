# The Construct runtime as a Lambda container image. Build context: the repository root.
#
# ATP transport is TLS 1.3 with X25519MLKEM768 (spec §7.7). The AWS Lambda Python base
# image (Amazon Linux 2023) links OpenSSL 3.5, but its system crypto policy leaves
# ML-KEM groups out of the default key exchange list, so its Python cannot reach a
# server that accepts only ML-KEM. Debian 13's OpenSSL 3.5 offers X25519MLKEM768 first
# by default. Lambda streams responses only from Node.js managed runtimes and custom
# runtimes: the entry point is the SDK's own Runtime API client
# (atp.construct.lambda_runtime), which streams HTTP responses (spec v0.3 §7.8) and
# answers other events whole. The organization's Proof archive runs the same image with
# another entry point (atp.construct.archive_aws, set by the organization template).
#
# Every dependency is pinned by uv.lock (extra "lambda"); both images are pinned by digest.

ARG PYTHON_IMAGE=python:3.13.18-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.8.0@sha256:5778d479c0fd7995fedd44614570f38a9d849256851f2786c451c220d7bd8ccd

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
