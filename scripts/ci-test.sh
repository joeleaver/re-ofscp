#!/usr/bin/env bash
# The server's test run for one CI tier (CLAUDE.md, "CI").
#
#   scripts/ci-test.sh per-pr    every test except the sampled stall suites
#   scripts/ci-test.sh landing   every test (the full suite)
#
# Integration tests need RHYPEDB_SERVER_BIN (scripts/install-rhypedb.sh) and
# the spec checkout (../ofscp or OFSCP_SPEC_DIR), as for a plain cargo test.
#
# Of the suite's ~11 minutes of test time on CI, about 9 are the two sampled
# stall suites (tests/protocol_one_stall.rs, tests/protocol_two_stalls.rs).
# They model-check the membership protocol (docs/decisions/0020-membership.md)
# and only fail when a change breaks one of its invariants, so they run once
# per landing on `develop`. Everything else runs on every PR.
#
# The long by-name runs of those suites (`#[ignore = "long: run by name"]`)
# are the release tier: .github/workflows/nightly.yml runs them every night
# and on demand. One can be run by hand with `-- --ignored --exact <name>`.
set -euo pipefail

# The sampled stall tests, by exact name. Their files' fast harness checks
# (for example `a_sweep_waits_for_the_runs_in_flight`) still run per PR.
STALL_SAMPLES=(
  one_stall_one_in_the_gap
  one_stall_two_in_the_gap
  two_stalls
)

case "${1:-}" in
  per-pr)
    skips=()
    for name in "${STALL_SAMPLES[@]}"; do
      skips+=(--skip "$name")
    done
    # --exact makes each --skip match a whole test name, not a substring.
    exec cargo test --all-targets -- --exact "${skips[@]}"
    ;;
  landing)
    exec cargo test --all-targets
    ;;
  *)
    echo "usage: $0 per-pr|landing" >&2
    exit 2
    ;;
esac
