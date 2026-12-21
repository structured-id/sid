#!/usr/bin/env bash
# Dependency isolation checks for the SID workspace.
#
# Cargo unifies features across every package built together, so a successful
# workspace build can hide a package that never declared a feature it uses: a
# neighbour enabled it. These checks build and resolve packages on their own.
#
#   closure     client-facing packages: no server/storage crate in their normal
#               dependency graph, for each supported feature set and target;
#               the server links no CoordiNode database engine
#   combos [M/N]
#               each supported feature combination of each package, built
#               alone; with M/N only every N-th combination from the M-th
#   each        every feature of every package on its own (cargo-hack), in a
#               copy of the checkout because cargo-hack rewrites manifests;
#               the three parts below together
#   each-workspace [M/N]
#               every feature of the workspace packages but the server and the
#               migration tool; with M/N only cargo-hack's partition M of N
#   each-server [M/N]
#               the server's feature powerset to depth 2 with a backend; with
#               M/N only cargo-hack's partition M of N
#   each-migrate
#               the migration tool's feature powerset with a backend
#   consumers   sid-proto, sid-core and both together as dependencies of
#               projects outside this workspace
#   crypto      sid-crypto feature sets without native or foreign primitives
#   transport   the engine and message-only packages without the gRPC transport
#   all         everything above
#
# The parts run as separate CI jobs; `all` runs them one after another.
#
# Server and storage packages keep their database, broker and cache
# dependencies; only the client-facing closure is restricted.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# Targets a client-facing package is consumed on.
CLIENT_TARGETS=(
  x86_64-unknown-linux-gnu
  aarch64-unknown-linux-gnu
  x86_64-apple-darwin
  aarch64-apple-darwin
  x86_64-pc-windows-msvc
  aarch64-apple-ios
  aarch64-linux-android
)

# Crates that belong to the server, its storage or its infrastructure.
SERVER_ONLY='^(sqlx|sqlx-core|sqlx-postgres|sqlx-sqlite|sqlx-macros|sqlx-macros-core|libsqlite3-sys|sid-storage|sid-server|sid-authn|structured-id|sid-infra|sid-notify|async-nats|fred|coordinode[a-z0-9_-]*) '

# Client-facing packages and their supported feature sets ("pkg|flags").
CLIENT_SETS=(
  "sid-keys|"
  "sid-core|"
  "sid-core|--no-default-features"
  "sid-proto|"
)

# Supported feature combinations of every package ("pkg|flags"), as named in
# the package manifests.
COMBOS=(
  "sid-keys|"
  "sid-core|"
  "sid-core|--no-default-features"
  "sid-proto|"
  "sid-proto|--features grpc"
  "sid-plugin|"
  "sid-crypto|"
  "sid-crypto|--no-default-features --features primitives"
  "sid-storage|"
  "sid-storage|--no-default-features --features storage-sqlite"
  "sid-storage|--features storage-sqlite"
  "sid-authn|"
  "sid-authn|--features keyed"
  "sid-authn|--features password-operation"
  "sid-authz|"
  "structured-id|"
  "sid-admin|"
  "sid-fed|"
  "sid-i18n|"
  "sid-i18n|--no-default-features --features i18n-en"
  "sid-infra|"
  "sid-infra|--features nats"
  "sid-infra|--features redis"
  "sid-infra|--features issuer-client"
  "sid-infra|--features http"
  "sid-infra|--features grpc"
  "sid-infra|--features authn-grpc"
  "sid-infra|--features password-operation"
  "sid-infra|--features oauth-http"
  "sid-org-crypto|"
  "sid-scim|"
  "sid-notify|"
  "sid-attestation|"
  "sid-auth|"
  "sid-auth|--no-default-features"
  "sid-auth-proxy|"
  "sid-migrate|"
  "sid-migrate|--no-default-features --features storage-pg"
  "sid-migrate|--no-default-features --features storage-sqlite"
  "sid-server|"
  "sid-server|--no-default-features --features embedded-dev"
  "sid-server|--no-default-features --features storage-coordinode"
)

fail=0

check_closure() {
  local entry pkg flags target found
  for entry in "${CLIENT_SETS[@]}"; do
    pkg="${entry%%|*}"
    flags="${entry#*|}"
    for target in "${CLIENT_TARGETS[@]}"; do
      # shellcheck disable=SC2086
      found="$(cargo tree --locked -p "$pkg" $flags -e normal --target "$target" \
        --prefix none -f '{p}' | grep -E "$SERVER_ONLY" | sort -u || true)"
      if [[ -n "$found" ]]; then
        echo "FAIL closure $pkg [$flags] on $target pulls server-only crates:"
        echo "$found" | sed 's/^/    /'
        fail=1
      else
        echo "ok   closure $pkg [$flags] on $target"
      fi
    done
  done
}

# The server reaches a CoordiNode server through its network client only: no
# build of it links CoordiNode's database engine.
check_engine_closure() {
  local flags graph found
  for flags in "" "--no-default-features --features storage-coordinode"; do
    # The graph is read first: a failed read is a failed check, never an
    # empty graph that would pass.
    # shellcheck disable=SC2086
    if ! graph="$(cargo tree --locked -p sid-server $flags -e normal --prefix none -f '{p}')"; then
      echo "FAIL engine closure sid-server [$flags]: the dependency graph could not be read"
      fail=1
      continue
    fi
    found="$(printf '%s\n' "$graph" | grep -E '^coordinode-embed ' | sort -u || true)"
    if [[ -n "$found" ]]; then
      echo "FAIL engine closure sid-server [$flags] links the CoordiNode engine:"
      echo "$found" | sed 's/^/    /'
      fail=1
    else
      echo "ok   engine closure sid-server [$flags]"
    fi
  done
}

# The engine package uses the database handle its host opened: it enables no
# feature of CoordiNode's engine, so a host that leaves out multi-namespace
# tenancy gets an engine without it.
check_engine_features() {
  local graph found
  if ! graph="$(cargo tree --locked -p sid-storage --no-default-features \
    --features storage-coordinode -e normal,build,features -i coordinode-embed --prefix none)"; then
    echo "FAIL engine features: the feature graph could not be read"
    fail=1
    return
  fi
  found="$(printf '%s\n' "$graph" | grep -E '^coordinode-embed feature "(default|tenancy)"' || true)"
  if [[ -n "$found" ]]; then
    echo "FAIL engine features: sid-storage enables CoordiNode engine features:"
    echo "$found" | sed 's/^/    /'
    fail=1
  else
    echo "ok   engine features: sid-storage enables no CoordiNode engine feature"
  fi
}

check_combos() {
  local part="${1:-1/1}" entry pkg flags targets index=0
  local m="${part%%/*}" n="${part#*/}"
  for entry in "${COMBOS[@]}"; do
    index=$((index + 1))
    # Interleaved, so each part gets light and heavy packages alike.
    (( (index - m) % n == 0 )) || continue
    pkg="${entry%%|*}"
    flags="${entry#*|}"
    # Tests and benches are written for the default features, so they are
    # built there; other combinations build the library and binaries.
    targets=""
    [[ -z "$flags" ]] && targets="--all-targets"
    # shellcheck disable=SC2086
    if cargo check --locked -p "$pkg" $flags $targets; then
      echo "ok   combo $pkg [$flags]"
    else
      echo "FAIL combo $pkg [$flags]"
      fail=1
    fi
  done
}

# Download every locked dependency: the offline steps below run in a job of
# their own, with no earlier step that resolved the graph.
fetch_locked() {
  (cd "$ROOT" && cargo fetch --locked)
}

# Run cargo-hack with `$@` in a copy of the checkout: --no-dev-deps rewrites
# manifests while it runs. Dropping dev-dependencies rewrites the copy's
# lockfile, so no --locked; --offline keeps the versions the checkout locked.
hack_in_copy() {
  command -v cargo-hack >/dev/null || { echo "cargo-hack is required"; exit 2; }
  fetch_locked
  local copy
  copy="$(mktemp -d)"
  rsync -a --exclude target --exclude .git "$ROOT/" "$copy/"
  (
    cd "$copy"
    export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}/isolation-each"
    cargo hack check --offline --no-dev-deps "$@"
  ) || fail=1
  rm -rf "$copy"
}

check_each_workspace() {
  local partition=()
  [[ -n "${1:-}" ]] && partition=(--partition "$1")
  hack_in_copy --workspace --each-feature --exclude sid-server --exclude sid-migrate \
    "${partition[@]}"
}

# A server or migration build without a storage backend is not a product:
# every other feature is checked together with one of the backends.
check_each_server() {
  local partition=()
  [[ -n "${1:-}" ]] && partition=(--partition "$1")
  hack_in_copy -p sid-server --feature-powerset --depth 2 \
    --at-least-one-of storage-pg,storage-coordinode,embedded-dev "${partition[@]}"
}

check_each_migrate() {
  hack_in_copy -p sid-migrate --feature-powerset --depth 2 \
    --at-least-one-of storage-pg,storage-sqlite
}

check_each() {
  check_each_workspace
  check_each_server
  check_each_migrate
}

check_consumers() {
  local work name flags
  fetch_locked
  work="$(mktemp -d)"
  trap 'rm -rf "$work"' RETURN
  # Each consumer resolves outside the workspace with the workspace's pinned
  # versions; the lockfile is trimmed to the consumer's own graph.
  for name in sid-proto sid-core combined; do
    cp -R "$ROOT/ci/external-consumers/$name" "$work/$name"
    sed -i.bak "s|@SID@|$ROOT|g" "$work/$name/Cargo.toml"
    rm "$work/$name/Cargo.toml.bak"
    cp "$ROOT/Cargo.lock" "$work/$name/Cargo.lock"
  done
  local sets=(
    "sid-proto|"
    "sid-proto|--features grpc"
    "sid-core|"
    "sid-core|--features recovery"
    "combined|"
  )
  local entry found
  for entry in "${sets[@]}"; do
    name="${entry%%|*}"
    flags="${entry#*|}"
    # shellcheck disable=SC2086
    if (cd "$work/$name" && CARGO_TARGET_DIR="$work/target" cargo run --offline $flags); then
      echo "ok   consumer $name [$flags]"
    else
      echo "FAIL consumer $name [$flags]"
      fail=1
    fi
    # shellcheck disable=SC2086
    found="$(cd "$work/$name" && cargo tree --offline $flags -e normal --target all \
      --prefix none -f '{p}' | grep -E "$SERVER_ONLY" | sort -u || true)"
    if [[ -n "$found" ]]; then
      echo "FAIL consumer $name [$flags] pulls server-only crates:"
      echo "$found" | sed 's/^/    /'
      fail=1
    fi
  done
}

# The engine and its cores run in their host's process and sid-proto without
# `grpc` carries messages only: none links the gRPC transport, which the
# shared adapters in sid-infra own. Those adapters in turn bring no store,
# broker or cache of their own.
check_transport_closures() {
  local entry pkg flags found
  for entry in "structured-id|" "sid-proto|" "sid-core|" "sid-authz|" \
    "sid-authn|--features password-operation"; do
    pkg="${entry%%|*}"
    flags="${entry#*|}"
    # shellcheck disable=SC2086
    found="$(cargo tree --locked -p "$pkg" $flags -e normal --prefix none -f '{p}' \
      | grep -E '^(tonic|tonic-prost|tonic-types|tonic-health|tonic-reflection) ' | sort -u || true)"
    if [[ -n "$found" ]]; then
      echo "FAIL transport closure $pkg [$flags] links the gRPC transport:"
      echo "$found" | sed 's/^/    /'
      fail=1
    else
      echo "ok   transport closure $pkg [$flags]"
    fi
  done
  for flags in "--features grpc" "--features password-operation,oauth-http"; do
    # shellcheck disable=SC2086
    found="$(cargo tree --locked -p sid-infra --no-default-features $flags -e normal \
      --prefix none -f '{p}' \
      | grep -E '^(sqlx|sqlx-core|libsqlite3-sys|sid-storage|async-nats|fred|structured-proxy) ' \
      | sort -u || true)"
    if [[ -n "$found" ]]; then
      echo "FAIL adapter closure sid-infra [$flags] pulls a store, broker, cache or listener:"
      echo "$found" | sed 's/^/    /'
      fail=1
    else
      echo "ok   adapter closure sid-infra [$flags]"
    fi
  done
}

check_crypto_closures() {
  local features forbidden graph found
  local native='aws-lc-rs|aws-lc-sys|aws-lc-fips-sys|ring|cc|cmake|bindgen|openssl|openssl-sys'
  for features in std,primitives std,tls-rustcrypto,tls12 std,jwt-rustcrypto; do
    case "$features" in
      std,primitives) forbidden="$native|rustls|rustls-pki-types|rustls-webpki|jsonwebtoken" ;;
      std,tls-rustcrypto,tls12) forbidden="$native|jsonwebtoken" ;;
      std,jwt-rustcrypto) forbidden="$native|rustls|rustls-pki-types|rustls-webpki" ;;
    esac
    # Excluding dev edges keeps independent TLS test oracles out of this
    # product-closure check; build edges still expose native compilation.
    graph=$(cargo tree --locked -p sid-crypto --no-default-features \
      --features "$features" -e normal,build --prefix none -f '{p}')
    found=$(printf '%s\n' "$graph" | grep -E "^($forbidden) |$SERVER_ONLY" || true)
    if [[ -n "$found" ]]; then
      echo "FAIL crypto closure [$features]:"
      printf '%s\n' "$found"
      fail=1
    else
      echo "ok   crypto closure [$features]"
    fi
  done
}

case "${1:-all}" in
  closure) check_closure; check_engine_closure; check_engine_features ;;
  combos) check_combos "${2:-1/1}" ;;
  each) check_each ;;
  each-workspace) check_each_workspace "${2:-}" ;;
  each-server) check_each_server "${2:-}" ;;
  each-migrate) check_each_migrate ;;
  consumers) check_consumers ;;
  crypto) check_crypto_closures ;;
  transport) check_transport_closures ;;
  all) check_closure; check_engine_closure; check_engine_features; check_combos; check_each; check_consumers; check_crypto_closures; check_transport_closures ;;
  *) echo "usage: $0 [closure|combos [M/N]|each|each-workspace [M/N]|each-server [M/N]|each-migrate|consumers|crypto|transport|all]"; exit 2 ;;
esac

exit "$fail"
