# PastaLean (Python -> Lean 4 prover) pinned to a commit whose upstream CI is green, with its Mathlib cache.
# Built once on the CI runner by the verify job and kept in that host's local image cache, no registry.
# Adapted from upstream's Dockerfile: it also copies TypeInfer/, which upstream's misses.
FROM ubuntu:24.04

ARG PASTALEAN_COMMIT=07540598
ENV DEBIAN_FRONTEND=noninteractive \
    ELAN_HOME=/root/.elan \
    UV_INSTALL_DIR=/usr/local/bin \
    UV_PROJECT_ENVIRONMENT=/app/.venv \
    UV_LINK_MODE=copy \
    PATH=/app/.venv/bin:/root/.elan/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    PASTALEAN_STARTUP_TIMEOUT=600

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl git build-essential zstd \
    && rm -rf /var/lib/apt/lists/*
RUN curl -sSf https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh \
    | sh -s -- -y --default-toolchain none --no-modify-path
RUN curl -LsSf https://astral.sh/uv/install.sh | sh

WORKDIR /app
RUN git clone https://github.com/siddhartha-gadgil/PastaLean.git . && git checkout "$PASTALEAN_COMMIT"
# Mathlib's prebuilt cache, several GB; then the runtime, libraries and the py2lean backend
RUN lake exe cache get && lake build PastaLean Libraries py2lean
RUN uv sync --locked --no-dev
