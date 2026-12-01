#!/usr/bin/env bash
# Run every test suite in the repo and print a summary.
#
#   scripts/run_tests.sh              # all suites
#   scripts/run_tests.sh --install    # pip install every requirements.txt first
#
# Uses .venv/ at the repo root if it exists. The real-proof integration run
# needs zkage built (zk/README.md); without it, that suite is skipped.
# Every suite runs even if an earlier one fails. Exits 1 if any failed.
# The live checks (website, wallet and agent in three terminals, and
# scripts/live_retry_check.py) are separate: see ADOPTING_PKI.md and README.md.

set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ -f .venv/bin/activate ]]; then
    source .venv/bin/activate
fi

if [[ "${1:-}" == "--install" ]]; then
    # pymdoccbor is only for the PKI's optional ISO 18013-5 conformance test
    # (pki/tests/test_mdl_iso_conformance.py), which is skipped without it.
    pip install -q -r pki/requirements.txt -r website/requirements.txt \
        -r client/requirements.txt -r agent/requirements.txt pymdoccbor || exit 1
fi

results=()
failed=0

run() {
    local name="$1"; shift
    printf '\n=== %s ===\n' "$name"
    if "$@"; then
        results+=("PASS  $name")
    else
        results+=("FAIL  $name")
        failed=1
    fi
}

run "client"                     bash -c 'cd client && python -m pytest -q'
run "agent"                      python -m pytest -q agent   # from the root: agent/http.py shadows the stdlib otherwise
run "pki"                        bash -c 'cd pki && python -m pytest -q'
run "website"                    python -m unittest discover -s website/tests
run "adversarial (mock parties)" python -m pytest -q tests
run "integration (stand-in proofs)" python -m pytest -q integration --ignore=integration/test_real_baseline.py

# test_real_baseline.py needs real proofs, so it only runs in this pass.
ZKAGE="${ZKAGE_BIN:-zk/target/release/zkage}"
CIRCUITS="${ZKAGE_CIRCUITS:-zk/circuits-1attr.bin}"
if [[ -x "$ZKAGE" && -f "$CIRCUITS" ]]; then
    run "integration (real Longfellow proofs)" env ZKARMA_PROOF=real python -m pytest -q integration
else
    results+=("SKIP  integration (real Longfellow proofs): build zkage first, see zk/README.md")
fi

printf '\n=== Summary ===\n'
printf '%s\n' "${results[@]}"
exit "$failed"
