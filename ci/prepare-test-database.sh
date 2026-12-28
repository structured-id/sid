#!/usr/bin/env bash
# Prepares one shared test store, named by the argument, for the setup scripts
# of .config/nextest.toml.
#
# Cargo resolves features over the packages a command names. The program is
# built over those the tests are built over, so it takes the dependencies
# they already compiled; built for its own package alone it would compile them
# all once more, with other features.
#
#   TEST_PACKAGES      the package selection of the test run; by default the
#                      whole workspace
#   TEST_BUILD_CONFIG  the `--config` value the test run was given, if any
set -euo pipefail

read -ra packages <<< "${TEST_PACKAGES:---workspace}"
# `-p` names the packages one by one, and the program belongs to sid-storage.
[[ "${packages[0]}" == --workspace ]] || packages+=(-p sid-storage)

cargo build --locked --quiet ${TEST_BUILD_CONFIG:+--config "$TEST_BUILD_CONFIG"} \
  "${packages[@]}" --all-features --example prepare_test_database
"${CARGO_TARGET_DIR:-target}/debug/examples/prepare_test_database" "$1"
