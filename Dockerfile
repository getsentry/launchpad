# Build libdispatch for the strip binary. Not platform-pinned: it is linked into the
# runtime image, so it has to match whatever architecture is being built.
FROM ghcr.io/getsentry/image-mirror-library-debian:13.7-slim AS libdispatch-build

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    clang \
    cmake \
    git \
    libblocksruntime-dev \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /tmp
# Pin to specific commit hash for swift-5.9-RELEASE for security
# Commit hash: 731d5c61ab5437e0e9bbfca7d318519a9d34f395 (swift-5.9-RELEASE tag)
RUN git clone https://github.com/apple/swift-corelibs-libdispatch.git && \
    cd swift-corelibs-libdispatch && \
    # Verify we're cloning from the expected repository
    git remote -v | grep -q "github.com/apple/swift-corelibs-libdispatch" && \
    # Pin to specific commit hash instead of tag for security
    git checkout 731d5c61ab5437e0e9bbfca7d318519a9d34f395 && \
    # Verify the commit hash matches our expectation
    test "$(git rev-parse HEAD)" = "731d5c61ab5437e0e9bbfca7d318519a9d34f395" && \
    # clang 19 (Debian 13) adds -Wcast-function-type-mismatch to -Wextra, and swift-5.9 builds with -Werror.
    # Append the opt-out after libdispatch's own flags so it takes precedence.
    echo 'add_compile_options($<$<OR:$<COMPILE_LANGUAGE:C>,$<COMPILE_LANGUAGE:CXX>>:-Wno-cast-function-type-mismatch>)' \
        >> cmake/modules/DispatchCompilerWarnings.cmake && \
    mkdir build && cd build && \
    cmake .. -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_INSTALL_PREFIX=/usr && \
    make -j$(nproc) && \
    make install

# ---------------------------------------------------------------------------
# The runtime image (SEC-1090): a Docker Hardened Image to build in, and one with
# no shell and no package manager to ship. The JRE, the hand-staged shared
# libraries and the bundled strip are all carried over from the builder, because
# nothing can be installed in a stage with no shell.
# ---------------------------------------------------------------------------
FROM us-docker.pkg.dev/sentryio/dhi-mirror/python:3.14-debian13-dev AS distroless-builder

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH="/.venv/bin:$PATH" \
    UV_PROJECT_ENVIRONMENT=/.venv \
    UV_COMPILE_BYTECODE=1 \
    UV_NO_CACHE=1

# Even the -dev base is trimmed: it ships tar but no gzip, so scripts/deps cannot
# unpack its tarballs, and no `which`, which the JRE's postinst calls. Install those
# first so the JRE configures cleanly, then everything else. curl is for
# scripts/deps, build-essential for the lzfse wheel, and the JRE is copied into the
# runtime stage because the mirror carries no Java image.
RUN apt-get update && \
    apt-get install -y --no-install-recommends gzip debianutils && \
    apt-get install -y --no-install-recommends \
    build-essential \
    curl \
    openjdk-21-jre-headless \
    libbsd0 \
    libblocksruntime0 \
    && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

RUN python3 -m pip --no-cache-dir --disable-pip-version-check install 'uv==0.13.7'

WORKDIR /app

COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-install-project --no-dev

# README.md and LICENSE are only here because pyproject.toml names them; the
# project is installed editable, so the runtime stage takes src/ alone.
COPY src/ ./src/
COPY README.md LICENSE ./
RUN uv sync --frozen --no-dev

# The runtime image has no /usr/local, so deps lands here and the directory is
# copied over wholesale.
# Still the x86_64 set on every architecture: there is no aarch64-linux build of
# cwl-demangle, and scripts/strip/dist holds prebuilt x86_64 binaries. An arm64 image
# therefore carries working Python and a native JVM but cannot run the bundled Apple
# strip -- see https://github.com/getsentry/launchpad/issues/784.
COPY scripts/deps ./scripts/deps
RUN mkdir -p /usr/local/bin && \
    python3 scripts/deps --install --local-architecture=x86_64 --local-system=linux && \
    rm -rf /app/.devenv

# The four libraries the runtime base lacks, under the exact SONAMEs ld asks for
# (libdispatch and libBlocksRuntime are requested unversioned). Staged under a fixed
# path so the runtime stage needs no knowledge of the multiarch triple.
COPY --from=libdispatch-build /usr/lib/*-linux-gnu/libdispatch.so* /dist/lib/
RUN cp /usr/lib/*-linux-gnu/libbsd.so.0 /usr/lib/*-linux-gnu/libmd.so.0 /dist/lib/ && \
    cp /usr/lib/*-linux-gnu/libBlocksRuntime.so.0 /dist/lib/libBlocksRuntime.so

# Likewise the JVM, whose Debian package path carries the architecture.
RUN mkdir -p /dist/java && cp -a /usr/lib/jvm/java-21-openjdk-*/. /dist/java/


FROM us-docker.pkg.dev/sentryio/dhi-mirror/python:3.14-debian13 AS distroless

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH="/.venv/bin:/opt/java/bin:/usr/local/bin:$PATH" \
    SENTRY_OPTIONS_DIR=/etc/sentry-options

# Left root-owned: nothing writes under /app or /.venv at runtime, and the process
# should not be able to rewrite its own code.
COPY --from=distroless-builder /.venv /.venv
COPY --from=distroless-builder /app/src /app/src
# apple_strip.py finds the bundled strip by walking up to pyproject.toml. strip
# execs ld from its own directory for its internal link edit, so ld ships too
# even though no Python code names it.
COPY pyproject.toml /app/
COPY scripts/strip/dist/strip scripts/strip/dist/ld /app/scripts/strip/dist/
COPY --from=distroless-builder /usr/local/bin/ /usr/local/bin/
COPY --from=distroless-builder /dist/java/ /opt/java/
# Debian keeps the JVM's config outside the JVM tree and symlinks conf/ at it, so
# without these two the symlinks dangle and any crypto call fails with
# "Error loading java.security file".
COPY --from=distroless-builder /etc/java-21-openjdk/ /etc/java-21-openjdk/
COPY --from=distroless-builder /etc/ssl/certs/java/ /etc/ssl/certs/java/
COPY --from=distroless-builder /dist/lib/ /usr/lib/
COPY sentry-options/schemas /etc/sentry-options/schemas

WORKDIR /app

ARG LAUNCHPAD_VERSION_SHA
ENV LAUNCHPAD_VERSION_SHA=$LAUNCHPAD_VERSION_SHA

ENTRYPOINT ["launchpad"]
CMD ["worker"]


# ---------------------------------------------------------------------------
# The distroless image plus the test suite, built with `--target distroless-test`.
# Nothing can be installed or deleted in the runtime stage above because it has no
# shell, so the dev dependencies are synced in a separate builder and the test tree
# is layered onto the finished image. The distroless stage itself is untouched, so a
# production build is identical whether or not this target is ever used.
# ---------------------------------------------------------------------------
FROM distroless-builder AS distroless-test-builder

RUN uv sync --frozen --group dev


FROM distroless AS distroless-test

COPY --from=distroless-test-builder /.venv /.venv
COPY tests/ /app/tests/

# ---------------------------------------------------------------------------
# The default target. distroless-test derives FROM distroless, so it would
# otherwise be the last stage and a build with no --target would quietly produce
# the image with the test tree in it. This keeps the runtime image the default.
# ---------------------------------------------------------------------------
FROM distroless
