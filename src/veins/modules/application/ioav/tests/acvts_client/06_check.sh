#!/usr/bin/env bash
# GET /acvp/v1/testSessions/{tsId}/vectorSets/{vsId}/results
# Polls until every vector set reports disposition != "unreceived"
# and != "incomplete".

set -euo pipefail
source "$(dirname "$0")/common.sh"

SESSION_URL="$(jq -r '.[1].url' "$ACVTS_STATE_DIR/session.json")"
VS_URLS=$(jq -r '.[1].vectorSetUrls[]?' "$ACVTS_STATE_DIR/session.json")

pending=1
round=0
while (( pending && round < 30 )); do
    pending=0
    # Plain `((round++))` returns exit-1 when round is 0 (post-
    # increment returns the pre-value), which `set -e` treats as fatal.
    round=$((round + 1))
    for rel in $VS_URLS; do
        url="${ACVTS_BASE_URL%/acvp/v1}${rel}/results"
        vsid="${rel##*/}"
        resp="$(acvts_call GET "$url")"
        acvts_sync_status
        if [[ "$ACVTS_LAST_HTTP" == "0" ]]; then
            printf 'vsId=%-6s  network error (round %d, waiting)\n' "$vsid" "$round"
            pending=1
            continue
        fi
        if [[ "$ACVTS_LAST_HTTP" != "200" ]]; then
            echo "vsId=$vsid  HTTP $ACVTS_LAST_HTTP" >&2
            continue
        fi
        # `jq -r '.disposition // empty'` returns the empty string when
        # the server is still processing (the real ACVTS Demo returns
        # the payload with null disposition, not a {"retry": N} envelope
        # like vector-set fetch does).  Treat empty the same as the
        # documented "incomplete"/"unreceived" states.
        disp="$(echo "$resp" | acvts_unwrap | jq -r '.disposition // empty')"
        case "$disp" in
            passed|failed|error)
                printf 'vsId=%-6s  %s\n' "$vsid" "$disp"
                if [[ "$disp" != "passed" ]]; then
                    # Dump the first 20 non-passing test results for
                    # diagnosis.  `.tests[]` is the per-tc array on
                    # real ACVTS; `.results` was the older shape.
                    echo "$resp" | acvts_unwrap \
                        | jq '[.tests[]? | select(.result != "passed")] | .[:20]' >&2
                fi
                ;;
            unreceived|incomplete|"")
                printf 'vsId=%-6s  %s  (round %d, waiting)\n' \
                       "$vsid" "${disp:-grading}" "$round"
                pending=1
                ;;
            *)
                printf 'vsId=%-6s  %s  (unknown)\n' "$vsid" "$disp"
                ;;
        esac
    done
    (( pending )) && sleep 15
done

(( pending == 0 )) || { echo "WARN: gave up waiting after $round rounds" >&2; exit 2; }
echo "OK: all vector sets graded"
