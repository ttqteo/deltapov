# syntax=docker/dockerfile:1.7-labs
#
# Isolated dev + test container: Python, JVM + Joern, Node, and the docker CLI, which
# drives the host daemon through a mounted /var/run/docker.sock so the pipeline can
# build sandbox images from inside this container.

# ===========================================================================
# Stage 1 — joern-builder: download/unzip Joern. Never shipped.
# ===========================================================================
FROM debian:bookworm-slim AS joern-builder

ENV DEBIAN_FRONTEND=noninteractive \
    JOERN_VERSION=v4.0.380

RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    rm -f /etc/apt/apt.conf.d/docker-clean && \
    apt-get update && apt-get install -y --no-install-recommends \
        curl ca-certificates unzip

RUN set -eux; \
    cd /opt; \
    curl -fsSL --retry 5 --retry-connrefused --http1.1 \
        "https://github.com/joernio/joern/releases/download/${JOERN_VERSION}/joern-cli.zip" \
        -o joern-cli.zip; \
    unzip -q joern-cli.zip && \
    rm joern-cli.zip

# ===========================================================================
# Stage 2 — final dev image. The zip and intermediate junk stay in stage 1.
# ===========================================================================
FROM python:3.11-slim-bookworm

ENV DEBIAN_FRONTEND=noninteractive \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_DEFAULT_TIMEOUT=120 \
    PIP_RETRIES=10 \
    PIP_PREFER_BINARY=1 \
    PIP_FIND_LINKS=/tmp/wheels

# Stable apt layer — JDK + Node + base build tools. Edit *only* when bumping
# JDK/Node majors. BuildKit cache mounts keep .deb files between builds so an
# invalidation re-extracts (no network) instead of re-downloading.
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    rm -f /etc/apt/apt.conf.d/docker-clean && \
    apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        openjdk-17-jre-headless \
        nodejs npm \
        diffutils git \
        build-essential

# Volatile apt layer — add new CLIs here. Invalidating this DOES NOT touch
# the Joern COPY below (it lives in stage 1, content-addressed).
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    apt-get install -y --no-install-recommends \
        docker.io \
        patch

# Pull the unzipped Joern across — the zip itself never enters this stage.
COPY --from=joern-builder /opt/joern-cli /opt/joern-cli
RUN ln -s /opt/joern-cli/joern        /usr/local/bin/joern && \
    ln -s /opt/joern-cli/joern-parse  /usr/local/bin/joern-parse && \
    ln -s /opt/joern-cli/joern-export /usr/local/bin/joern-export

WORKDIR /work

# Install Python deps first so they're cached across source edits.
# We deliberately do NOT use a BuildKit pip HTTP cache mount: it can persist
# corrupted bytes from a flaky-network download and cause "hash mismatch"
# failures on later builds (the cache has no integrity check).
COPY pyproject.toml ./
RUN pip install --no-cache-dir --only-binary z3-solver -e ".[dev]"

# Project source mounted via -v at runtime; the COPY here is just so
# `docker build` produces a usable image even without a volume mount.
# Use BuildKit COPY --exclude to keep results/ + workspace/ out of the
# layer (they would otherwise add ~2 GB of frozen content).
COPY --exclude=results --exclude=workspace . .
# Second install: source is present now, just (re)link the editable package.
# --no-deps skips re-resolving + re-downloading transitive deps (already
# installed by the first RUN above). This avoids any PyPI roundtrip here,
# so a flaky network during a re-build cannot corrupt anything.
RUN pip install --no-cache-dir --no-deps -e .

CMD ["pytest", "-v"]
