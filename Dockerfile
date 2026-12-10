# ============================================================
# Phase 4 Step 7: Multi-stage Dockerfile for IOAV V2X Security
#
# Stages:
#   builder     — compiles liboqs + all test/bench/pentest binaries
#   test-runner — lightweight image (~50 MB) with test binaries only
#
# The full OMNeT++/SUMO simulation runner is NOT containerized here
# because OMNeT++ 6.0.3 requires interactive license acceptance and
# a complex build chain (opp_makemake). See docs/runbook.md for
# instructions on extending this Dockerfile for full simulation.
#
# Build:
#   docker build --target test-runner -t ioav-tests .
#
# Run:
#   docker run --rm ioav-tests                                    # unit tests
#   docker run --rm --entrypoint /opt/ioav/bin/ioav_pentest ioav-tests  # pentest
#   docker run --rm --entrypoint /opt/ioav/bin/ioav_bench ioav-tests    # bench
# ============================================================

# ── Stage 1: Builder ──────────────────────────────────────────
FROM ubuntu:22.04 AS builder

ARG LIBOQS_VERSION=0.16.0
ARG LIBOQS_KEM=KEM_ml_kem_768
ARG DEBIAN_FRONTEND=noninteractive

# System build dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    cmake \
    ninja-build \
    git \
    ca-certificates \
    libssl-dev \
    libsqlite3-dev \
    && rm -rf /var/lib/apt/lists/*

# Build liboqs (pinned version, minimal KEM)
RUN git clone --depth 1 --branch "${LIBOQS_VERSION}" \
      https://github.com/open-quantum-safe/liboqs.git /tmp/liboqs && \
    cd /tmp/liboqs && mkdir build && cd build && \
    cmake -GNinja \
      -DOQS_USE_OPENSSL=ON \
      -DCMAKE_INSTALL_PREFIX=/opt/liboqs \
      -DOQS_BUILD_ONLY_LIB=ON \
      -DOQS_MINIMAL_BUILD="${LIBOQS_KEM}" .. && \
    ninja && ninja install && \
    rm -rf /tmp/liboqs

# Copy project source
COPY . /opt/veins
WORKDIR /opt/veins/src/veins/modules/application/ioav/tests

# Build all binaries: unit tests, pentest, benchmarks (compile only — no run)
RUN make -j"$(nproc)" LIBOQS_PREFIX=/opt/liboqs && \
    make build-pentest LIBOQS_PREFIX=/opt/liboqs && \
    make build-bench LIBOQS_PREFIX=/opt/liboqs && \
    make build-bench-ids LIBOQS_PREFIX=/opt/liboqs

# ── Stage 2: Test Runner (lightweight) ────────────────────────
FROM ubuntu:22.04 AS test-runner

ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    libssl3 \
    libsqlite3-0 \
    && rm -rf /var/lib/apt/lists/*

# Copy liboqs shared lib (if any) and test binaries
COPY --from=builder /opt/liboqs/lib/ /usr/local/lib/
COPY --from=builder /opt/veins/src/veins/modules/application/ioav/tests/bin/ /opt/ioav/bin/

RUN ldconfig

# Default: run unit tests
ENTRYPOINT ["/opt/ioav/bin/ioav_tests"]
CMD ["--reporter=compact"]
