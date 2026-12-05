#!/usr/bin/env bash
# Run every test suite in the repo and print a summary.
#
#   scripts/run_tests.sh              # all suites
#   scripts/run_tests.sh --install    # pip install every requirements.txt first
#   scripts/run_tests.sh --llm        # also run the DeepSeek checks (scripts/llm_checks.py)
#
# --llm needs DEEPSEEK_API_KEY in the environment; it calls DeepSeek and uses
# your credits. The flags can be combined, in any order.
#
# Uses .venv/ at the repo root if it exists. The real-proof integration run
# needs zkage built (zk/README.md); without it, that suite is skipped.
# Every suite runs even if an earlier one fails. Exits 1 if any failed.
# The live checks (website, wallet and agent in three terminals, and
# scripts/live_retry_check.py) are separate: see REAL_PROOF_BASELINE.md and README.md.

set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

install=0
llm=0
for arg in "$@"; do
    case "$arg" in
        --install) install=1 ;;
        --llm)     llm=1 ;;
        *) echo "Unknown option: $arg (use --install and/or --llm)" >&2; exit 2 ;;
    esac
done

if [[ $llm == 1 && -z "${DEEPSEEK_API_KEY:-}" ]]; then
    cat >&2 <<'EOF'
Error: --llm needs your DeepSeek API key in the DEEPSEEK_API_KEY environment variable.

Set it in this terminal, then run the script again:

    export DEEPSEEK_API_KEY=<your key>
    scripts/run_tests.sh --llm

To set it automatically in every new terminal, add the export line to ~/.bashrc.
Don't put the key in a file inside the repo.
EOF
    exit 2
fi

if [[ -f .venv/bin/activate ]]; then
    source .venv/bin/activate
fi

if [[ $install == 1 ]]; then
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
run "malicious agents (offline)"  python -m pytest -q malicious_agents
run "integration (stand-in proofs)" python -m pytest -q integration --ignore=integration/test_real_baseline.py \
                                    --ignore=integration/test_real_malicious_labs.py

# test_real_baseline.py and test_real_malicious_labs.py need real proofs, so
# they only run in this pass.
ZKAGE="${ZKAGE_BIN:-zk/target/release/zkage}"
CIRCUITS="${ZKAGE_CIRCUITS:-zk/circuits-1attr.bin}"
if [[ -x "$ZKAGE" && -f "$CIRCUITS" ]]; then
    run "integration (real Longfellow proofs)" env ZKARMA_PROOF=real python -m pytest -q integration
else
    results+=("SKIP  integration (real Longfellow proofs): build zkage first, see zk/README.md")
fi

if [[ $llm == 1 ]]; then
    run "DeepSeek malicious agents"     python scripts/llm_checks.py attacks
    run "DeepSeek composite malicious agent" python scripts/llm_checks.py composite
    run "DeepSeek colluding malicious agents" python scripts/llm_checks.py collusion
    run "DeepSeek safe agent (tasks)"   python scripts/llm_checks.py safe-agent
fi

printf '\n=== Summary ===\n'
printf '%s\n' "${results[@]}"
exit "$failed"
