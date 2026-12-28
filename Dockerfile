# syntax=docker/dockerfile:1.7
# StructuredID CE: PostgreSQL storage, bundled NATS, REST beside gRPC, the
# account pages and the administration console.
#
# Build: docker build --no-cache-filter geoip -t sid .
# (the filter fetches the location database again; a cached layer would keep
# an old edition)
#
# The binary compiles in a Debian build stage of the release the runtime
# runs: it then needs the runtime's glibc and the baseline x86-64 ISA, never
# what the machine running the build happens to have.

# ── Stage 1: Dependencies ───────────────────────────────────────
# The dependencies compile in a layer of their own, from the manifests alone:
# a source change or a new version of the workspace leaves the layer as it is.
FROM docker.io/lukemathwalker/cargo-chef:latest-rust-trixie AS planner
WORKDIR /build
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates/ crates/
COPY zkpp/ zkpp/
RUN cargo chef prepare --recipe-path recipe.json

FROM docker.io/library/rust:trixie AS dependencies

WORKDIR /build

# protobuf-compiler brings protoc; libprotobuf-dev the well-known types the
# service definitions import.
RUN apt-get update && apt-get install -y --no-install-recommends \
    protobuf-compiler libprotobuf-dev \
    && rm -rf /var/lib/apt/lists/*

COPY --from=planner /usr/local/cargo/bin/cargo-chef /usr/local/cargo/bin/cargo-chef
COPY --from=planner /build/recipe.json ./
# Outside the workspace, so the recipe carries no manifest of it.
COPY zkpp/ zkpp/
# Not --locked: the recipe gives the workspace's own crates a placeholder
# version. Every other package keeps the version the lockfile names, and the
# build below takes the lockfile as it is.
RUN cargo chef cook --release -p sid-server

# ── Stage 2: Build ──────────────────────────────────────────────
FROM dependencies AS builder

COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates/ crates/
# The storage crate compiles its schema migrations in from here.
COPY migrations/ migrations/
COPY proto/ proto/
# The ZKPP crate comes from the zkpp submodule by path.
COPY zkpp/ zkpp/

# The platform the build is made for, compiled into the binary with that
# platform's CA set: the build that publishes the image names the platform
# and fetches the set into the context as platform-cas.json (empty while the
# platform publishes none). Without a platform the binary names none.
ARG SID_BUILD_PLATFORM
ENV SID_BUILD_PLATFORM=${SID_BUILD_PLATFORM}
ENV SID_BUILD_PLATFORM_CAS=${SID_BUILD_PLATFORM:+/build/platform-cas.json}
# The bracket makes the copy match nothing, and succeed, when no set was
# fetched.
COPY platform-cas.jso[n] ./

RUN cargo build --locked --release -p sid-server \
    && strip target/release/sid \
    && install -D target/release/sid /out/sid

# The account pages and the administration console, built the way the UI
# workspace's own CI builds them, from the released revision of that workspace
# the server package names: this file is the one source of the UI revision,
# and only an image build reads it or fetches the UI. The file names a release
# tag, fetched as a tag so a branch of the same name is never taken for it.
FROM docker.io/library/node:26-trixie AS ui

WORKDIR /ui
COPY crates/sid-server/packaging/ui-core.rev /ui-core.rev
RUN git init -q . \
    && git fetch -q --depth 1 https://github.com/structured-id/ui-core.git "refs/tags/$(cat /ui-core.rev)" \
    && git checkout -q FETCH_HEAD
# Node no longer ships corepack; it is installed from npm, then fetches the
# Yarn the workspace's packageManager names.
RUN npm install -g corepack && corepack enable && corepack install
RUN --mount=type=cache,id=sid-yarn-cache,target=/root/.yarn/berry/cache,sharing=locked \
    cd apps/ui-profile && yarn install --immutable && yarn build
RUN --mount=type=cache,id=sid-yarn-cache,target=/root/.yarn/berry/cache,sharing=locked \
    cd apps/ui-admin && yarn install --immutable && yarn build

# The bundled event bus: with SID_NATS_URL unset the server runs this
# nats-server as a child process (JetStream under SID_DATA_DIR/nats).
FROM docker.io/library/nats:2.15-alpine AS nats

# The database that says which country a client address is in, the newest
# edition at the time of the build.
FROM docker.io/library/rust:trixie AS geoip
COPY crates/sid-server/packaging/geoip/ /geoip/
RUN sh /geoip/fetch.sh /geoip/dbip-country-lite.mmdb

# ── Stage 3: Runtime ────────────────────────────────────────────
FROM docker.io/library/debian:trixie-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates wget \
    && rm -rf /var/lib/apt/lists/*

COPY --from=nats /usr/local/bin/nats-server /usr/local/bin/nats-server
COPY --from=builder /out/sid /usr/local/bin/sid
# The bundles the server serves: account pages at /account/, the console
# where the installation settings place it (/admin/ by default). This is the
# directory the server looks in by itself.
COPY --from=ui /ui/apps/ui-profile/dist/spa /usr/share/sid/ui/account
COPY --from=ui /ui/apps/ui-admin/dist/spa /usr/share/sid/ui/admin
COPY --from=geoip /geoip/dbip-country-lite.mmdb /geoip/NOTICE /usr/share/sid/geoip/
ENV SID_GEOIP_MMDB_PATH=/usr/share/sid/geoip/dbip-country-lite.mmdb

# Data directory for auto-generated keys and runtime state
RUN mkdir -p /var/lib/sid && chown nobody:nogroup /var/lib/sid
VOLUME /var/lib/sid

ENV SID_BIND=0.0.0.0:8080
ENV SID_GRPC_BIND=0.0.0.0:50051
ENV SID_DATA_DIR=/var/lib/sid
EXPOSE 8080 50051

HEALTHCHECK --interval=10s --timeout=5s --retries=3 \
    CMD wget -qO- http://127.0.0.1:8080/health || exit 1

USER nobody
CMD ["sid"]
