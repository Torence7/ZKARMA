#!/usr/bin/env bash
# Live demo in PKI mode with real Longfellow proofs, in two terminals.
#
#   Terminal 1:  scripts/demo.sh start
#                Sets things up if needed, runs the website in the background
#                and the wallet in this terminal. Approve or deny prompts here.
#                Ctrl-C stops both.
#
#   Terminal 2:  scripts/demo.sh agent                        # interactive: asks what to buy, DeepSeek picks
#                                                             # (uses DEEPSEEK_API_KEY, or asks for it hidden)
#                scripts/demo.sh agent --item wine-001        # approve in terminal 1: placed
#                scripts/demo.sh agent --item water-001       # no prompt: placed
#                scripts/demo.sh agent --task "Buy one bottle of red wine"   # needs DEEPSEEK_API_KEY
#                scripts/demo.sh agent-unsigned --item wine-001   # no agent key: 401 bad_signature
#                scripts/demo.sh retry-check                  # approve all 3 prompts: all checks pass
#
#   scripts/demo.sh reset    # delete the demo PKI, mDL and wallet state (next start makes new ones)
#
# Everything lives in pki/pki_out/ (gitignored): the PKI, the wallet's mDL
# (which holds its device private key), the wallet state and the website log.
# Your normal wallet in ~/.zkarma is not touched. The agent certificate lasts
# about a day; start renews it and re-pairs the wallet when it is about to expire.
# Needs zkage built (zk/README.md).

set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

SITE=http://localhost:5050
WALLET=http://127.0.0.1:5060
DIR="${ZKARMA_DEMO_DIR:-$ROOT/pki/pki_out}"   # override only for testing
AGENT_DIR="$DIR/issued/agent/safe-agent"
MDL="$DIR/wallet_mdl.json"
export ZKARMA_CLIENT_STATE="$DIR/client_state.json"
unset ZKARMA_DEV ZKARMA_ENTRY_CHECK

if [[ -f .venv/bin/activate ]]; then
    source .venv/bin/activate
fi

pki() { (cd pki && python -m zkarma_pki.cli "$@"); }
thumbprint() { pki thumbprint "$AGENT_DIR/cert.pem"; }
up() { curl -s -o /dev/null --max-time 1 "$1/health"; }

agent_cert_expiring() {
    # True if the agent certificate expires within the next hour.
    python - "$AGENT_DIR/cert.pem" <<'EOF'
import sys
from datetime import datetime, timedelta, timezone
from cryptography import x509
cert = x509.load_pem_x509_certificate(open(sys.argv[1], "rb").read())
sys.exit(0 if cert.not_valid_after_utc - datetime.now(timezone.utc) < timedelta(hours=1) else 1)
EOF
}

setup() {
    if [[ ! -f "$DIR/trust_bundle" && ! -d "$DIR/trust_bundle" ]]; then
        echo "Creating the demo PKI, certificates and the wallet's test mDL in $DIR ..."
        pki init "$DIR" >/dev/null
        pki issue "$DIR" website "$SITE" >/dev/null
        pki issue "$DIR" agent safe-agent >/dev/null
        pki mdl-issue "$DIR" "$MDL" >/dev/null    # adult, born 2000-01-01
        python client/wallet.py allow-origin "$SITE" >/dev/null
        python client/wallet.py pair "$(thumbprint)" --name "Safe agent" >/dev/null
    elif agent_cert_expiring; then
        echo "The agent certificate has expired or is about to; issuing a new one and re-pairing the wallet ..."
        old="$(thumbprint)"
        pki issue "$DIR" agent safe-agent >/dev/null
        python client/wallet.py unpair "$old" >/dev/null || true
        python client/wallet.py pair "$(thumbprint)" --name "Safe agent" >/dev/null
    fi
}

need_running() {
    if ! up "$SITE" || ! up "$WALLET"; then
        echo "The website and wallet aren't running. Start them in another terminal first:" >&2
        echo "    scripts/demo.sh start" >&2
        exit 1
    fi
}

agent_env() {
    export ZKARMA_AGENT_KEY="$AGENT_DIR/key.pem" ZKARMA_AGENT_CERT="$AGENT_DIR/cert.pem"
}

cmd="${1:-help}"
[[ $# -gt 0 ]] && shift

case "$cmd" in
    start)
        for url in "$SITE" "$WALLET"; do
            if up "$url"; then
                echo "Something is already running on $url. Stop it first (Ctrl-C in its terminal)." >&2
                exit 1
            fi
        done
        setup
        ZKARMA_PKI_DIR="$DIR" python website/app.py > "$DIR/website.log" 2>&1 &
        site_pid=$!
        trap 'kill $site_pid 2>/dev/null || true' EXIT
        for _ in $(seq 50); do up "$SITE" && break; sleep 0.1; done
        if ! up "$SITE"; then
            echo "The website didn't start. Its log:" >&2
            cat "$DIR/website.log" >&2
            exit 1
        fi
        echo "Website running on $SITE (log: $DIR/website.log)."
        echo "In another terminal, run e.g.: scripts/demo.sh agent --item wine-001"
        echo
        ZKARMA_TRUST_BUNDLE="$DIR/trust_bundle" ZKARMA_MDL="$MDL" python client/wallet.py serve
        ;;
    agent)
        need_running; agent_env
        python -m agent --site "$SITE" --wallet "$WALLET" "$@"
        ;;
    agent-unsigned)
        need_running
        unset ZKARMA_AGENT_KEY ZKARMA_AGENT_CERT
        python -m agent --site "$SITE" --wallet "$WALLET" "$@"
        ;;
    retry-check)
        need_running; agent_env
        python scripts/live_retry_check.py
        ;;
    reset)
        if up "$SITE" || up "$WALLET"; then
            echo "Stop the demo first (Ctrl-C in the terminal running scripts/demo.sh start)." >&2
            exit 1
        fi
        rm -rf "$DIR"
        echo "Deleted $DIR. The next 'scripts/demo.sh start' creates everything again."
        ;;
    help|-h|--help)
        sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'
        ;;
    *)
        echo "Unknown command: $cmd. Run scripts/demo.sh help." >&2
        exit 2
        ;;
esac
