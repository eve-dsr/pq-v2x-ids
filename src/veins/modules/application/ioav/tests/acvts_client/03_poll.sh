#!/usr/bin/env bash
# Poll each vectorSetUrl from $ACVTS_STATE_DIR/session.json:
#   GET /acvp/v1/testSessions/{tsId}/vectorSets/{vsId}
#
# While the server is generating vectors the response payload is:
#   {"retry": 30}
# → sleep 30s, retry. When the vectors are ready the payload is
# the full ACVP request JSON (algorithm, testGroups, tests, ...).
# Save each vector set to ~/.acvts/vectors/<vsId>.req.json.

set -euo pipefail
source "$(dirname "$0")/common.sh"

[[ -s "$ACVTS_STATE_DIR/session.json" ]] || {
    echo "ERROR: run 02_register.sh first" >&2; exit 1
}

VS_URLS=$(jq -r '.[1].vectorSetUrls[]?' "$ACVTS_STATE_DIR/session.json")

for rel in $VS_URLS; do
    # rel looks like "/acvp/v1/testSessions/42/vectorSets/123"
    # $ACVTS_BASE_URL already ends with "/acvp/v1" so strip the prefix.
    url="${ACVTS_BASE_URL%/acvp/v1}${rel}"
    vsid="${rel##*/}"
    out="$ACVTS_STATE_DIR/vectors/${vsid}.req.json"

    echo "→ fetching vsId=$vsid"
    for attempt in $(seq 1 30); do
        resp="$(acvts_call GET "$url")"
        acvts_sync_status
        if [[ "$ACVTS_LAST_HTTP" == "0" ]]; then
            # Transport-level failure (TLS drop, truncated response).
            # Demo has been intermittently flaky during vector
            # generation — back off briefly and retry the same vsId.
            echo "    transient network error (attempt $attempt), retrying in 10s" >&2
            sleep 10
            continue
        fi
        if [[ "$ACVTS_LAST_HTTP" != "200" ]]; then
            echo "    HTTP $ACVTS_LAST_HTTP" >&2
            echo "$resp" | jq . >&2 || echo "$resp" >&2
            exit 1
        fi
        retry=$(echo "$resp" | acvts_unwrap 2>/dev/null | jq -r '.retry // empty' 2>/dev/null || true)
        if [[ -n "${retry:-}" ]]; then
            echo "    retry=${retry}s (attempt $attempt)"
            sleep "$retry"
            continue
        fi
        # Real vectors — strip the envelope so the harness sees the
        # plain ACVP request object.
        if ! echo "$resp" | acvts_unwrap > "$out" 2>/dev/null; then
            echo "    parse error on response (attempt $attempt), retrying in 10s" >&2
            rm -f "$out"
            sleep 10
            continue
        fi
        # Sanity check — file must be non-empty JSON.
        if ! jq -e . "$out" > /dev/null 2>&1; then
            echo "    invalid JSON written, retrying in 10s" >&2
            rm -f "$out"
            sleep 10
            continue
        fi
        echo "    saved $out"
        break
    done
done

echo "OK: $(ls "$ACVTS_STATE_DIR/vectors"/*.req.json 2>/dev/null | wc -l) vector set(s) downloaded"
