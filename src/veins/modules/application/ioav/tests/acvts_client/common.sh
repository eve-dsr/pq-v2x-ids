# Shared helpers. Sourced by every step script.
#
# Do not run this file directly; do `source common.sh` from a step
# script that already ran `source ~/.acvts/env`.

set -euo pipefail

# ── Required env vars ───────────────────────────────────────
: "${ACVTS_CERT:?set in ~/.acvts/env}"
: "${ACVTS_KEY:?set in ~/.acvts/env}"
: "${ACVTS_TOTP_SEED:?set in ~/.acvts/env}"
: "${ACVTS_BASE_URL:?set in ~/.acvts/env}"
: "${ACVTS_STATE_DIR:?set in ~/.acvts/env}"

mkdir -p "$ACVTS_STATE_DIR/vectors"
chmod 700 "$ACVTS_STATE_DIR"

# ── TOTP generator ──────────────────────────────────────────
#
# NIST spec (Credentials wiki):
#   HMAC-SHA-256, 30-sec step, 8-digit output, leading zeros preserved.
# oathtool defaults are HMAC-SHA-1 + 6 digits → must override.
acvts_totp() {
    oathtool --totp=sha256 --digits=8 --time-step-size=30s -b "$ACVTS_TOTP_SEED"
}

# ── Envelope wrapper ────────────────────────────────────────
#
# Every ACVP body is [{"acvVersion":"1.0"}, {payload}]. This
# helper takes a raw payload (a JSON object) and wraps it.
acvts_envelope() {
    local payload="$1"
    jq -cn --argjson p "$payload" '[{acvVersion:"1.0"}, $p]'
}

# Unwrap: take the server's envelope array, return just the
# payload object (element [1]).
acvts_unwrap() {
    jq -c '.[1]'
}

# ── JWT cache ───────────────────────────────────────────────
#
# JWTs live ~30 min (per observations on Demo). Cache to disk;
# refresh if older than 25 min or if a 401 is seen mid-session.
acvts_jwt_path() { echo "$ACVTS_STATE_DIR/jwt"; }

acvts_jwt_is_fresh() {
    local p
    p="$(acvts_jwt_path)"
    [[ -s "$p" ]] && [[ $(( $(date +%s) - $(stat -c %Y "$p") )) -lt 1500 ]]
}

# ── curl wrapper ────────────────────────────────────────────
#
# Always: mTLS, JSON content-type, Bearer token, acvVersion
# envelope. Emits the raw HTTP response body to stdout. On any
# non-2xx the body is still emitted so jq-based parsers can
# read the "error" field; the HTTP code is captured in
# $ACVTS_LAST_HTTP AND written to $ACVTS_STATE_DIR/.last_http,
# so callers can recover it across the `$(...)` subshell used
# to capture the body (bash subshells can't mutate the parent's
# variables).  Callers invoke acvts_sync_status after each
# capture to refresh $ACVTS_LAST_HTTP in the parent scope.
ACVTS_LAST_HTTP=""
ACVTS_LAST_HTTP_FILE="$ACVTS_STATE_DIR/.last_http"
acvts_curl() {
    local method="$1"; shift
    local url="$1"; shift
    local body="${1:-}"
    local jwt_hdr=()

    if [[ "$url" != */login ]]; then
        # Non-login calls require the JWT
        local jwt
        jwt="$(cat "$(acvts_jwt_path)" 2>/dev/null || true)"
        [[ -n "$jwt" ]] || { echo "ERROR: no JWT, run 01_login.sh first" >&2; return 1; }
        jwt_hdr=(-H "Authorization: Bearer $jwt")
    fi

    local tmp; tmp="$(mktemp)"
    local code
    local curl_rc=0
    # Run curl without `set -e` tripping us; we want to inspect its
    # exit status and synthesize an HTTP code when the transport itself
    # failed (TLS drop, DNS, truncation, …) so callers can distinguish
    # "server said 4xx/5xx" from "network blip, try again".
    set +e
    if [[ -n "$body" ]]; then
        code="$(curl -sS --cert "$ACVTS_CERT" --key "$ACVTS_KEY"          \
                     -X "$method" "$url"                                  \
                     -H 'Content-Type: application/json'                  \
                     "${jwt_hdr[@]}"                                      \
                     --data-binary "$body"                                \
                     -o "$tmp" -w '%{http_code}' 2>/dev/null)"
        curl_rc=$?
    else
        code="$(curl -sS --cert "$ACVTS_CERT" --key "$ACVTS_KEY"          \
                     -X "$method" "$url"                                  \
                     -H 'Content-Type: application/json'                  \
                     "${jwt_hdr[@]}"                                      \
                     -o "$tmp" -w '%{http_code}' 2>/dev/null)"
        curl_rc=$?
    fi
    set -e
    if [[ "$curl_rc" -ne 0 ]]; then
        # Transport failure. Give the caller a code they can match on;
        # use "0" (never a real HTTP status) so retry loops can spot it.
        code="0"
        : > "$tmp"
    fi
    ACVTS_LAST_HTTP="$code"
    printf '%s' "$code" > "$ACVTS_LAST_HTTP_FILE"
    cat "$tmp"
    rm -f "$tmp"
}

# Refresh $ACVTS_LAST_HTTP in the calling shell from the sidecar
# file written by acvts_curl. Needed after `RESP="$(acvts_curl …)"`
# because the subshell's variable assignment does not propagate up.
acvts_sync_status() {
    ACVTS_LAST_HTTP="$(cat "$ACVTS_LAST_HTTP_FILE" 2>/dev/null || true)"
}

# ── Auto-refresh JWT on 401 ─────────────────────────────────
#
# Wraps acvts_curl; if a 401 comes back, re-runs 01_login.sh
# and retries once.
acvts_call() {
    local out
    out="$(acvts_curl "$@")" || true
    if [[ "$ACVTS_LAST_HTTP" == "401" ]]; then
        echo "INFO: JWT rejected (401); refreshing…" >&2
        "$(dirname "${BASH_SOURCE[0]}")/01_login.sh"
        out="$(acvts_curl "$@")"
    fi
    printf '%s' "$out"
}
