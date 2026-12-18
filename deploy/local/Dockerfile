# The Proof archive of local Constructs for one computer (atp-archive serve):
# development without a cloud. Build context: the repository root.
#
#   docker build -f deploy/local/Dockerfile -t atp-archive-local .
#
# The process serves plain HTTP on port 8090 inside the container. Publish it on the
# computer's loopback address only (-p 127.0.0.1:8090:8090): ATP_ARCHIVE_PUBLIC_URL is
# then http://localhost:8090, which is accepted without TLS because it is loopback.
# See deploy/local/LOCAL.md.
#
# Every dependency is pinned by uv.lock (extra "serve"); both images are pinned by digest.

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
RUN uv sync --frozen --no-editable --extra serve && rm -rf /root/.cache

FROM ${PYTHON_IMAGE}
COPY --from=build /opt/venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH PYTHONUNBUFFERED=1 \
    ATP_ARCHIVE_DATA_DIR=/data ATP_ARCHIVE_PUBLIC_URL=http://localhost:8090
RUN useradd --system --uid 10001 --home-dir /data archive && mkdir /data && chown archive /data
USER archive
VOLUME /data
EXPOSE 8090
HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8090/healthz', timeout=2)"]
ENTRYPOINT ["atp-archive"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8090"]
