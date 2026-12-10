#!/usr/bin/env bash
# POST /acvp/v1/testSessions/{tsId}/vectorSets/{vsId}/results
# Body: envelope-wrapped response JSON produced by the harness.

set -euo pipefail
source "$(dirname "$0")/common.sh"

SESSION_URL="$(jq -r '.[1].url' "$ACVTS_STATE_DIR/session.json")"

shopt -s nullglob
for rsp in "$ACVTS_STATE_DIR/vectors"/*.rsp.json; do
    vsid="$(basename "${rsp%.rsp.json}")"
    # The testSession URL is "/acvp/v1/testSessions/<tsId>"; vectorSets
    # live at "/acvp/v1/testSessions/<tsId>/vectorSets/<vsId>/results".
    url="${ACVTS_BASE_URL%/acvp/v1}${SESSION_URL}/vectorSets/${vsid}/results"

    # Response payloads run to 1–2 MB for AES-GCM and KDA-HKDF at full
    # vector-set sizes.  Passing the JSON as an `--argjson` CLI arg (as
    # acvts_envelope does) or as a curl `--data-binary` string hits
    # Linux ARG_MAX (≈2 MB incl. env).  Build the envelope via jq's
    # --slurpfile into a temp file, then pass it to curl with `@file`
    # so the kernel never sees the body on the argv.
    body_file="$(mktemp)"
    jq -cn --slurpfile p "$rsp" '[{acvVersion:"1.0"}, $p[0]]' > "$body_file"

    echo "→ uploading vsId=$vsid ($(stat -c %s "$body_file") bytes)"
    # Demo has dropped mid-upload on 1 MB+ payloads; retry a few times.
    upload_ok=0
    for attempt in 1 2 3 4 5; do
        resp="$(acvts_call POST "$url" "@$body_file")"
        acvts_sync_status
        case "$ACVTS_LAST_HTTP" in
            200|201)
                echo "    HTTP $ACVTS_LAST_HTTP — uploaded (attempt $attempt)"
                upload_ok=1
                break
                ;;
            0)
                echo "    transient network error on upload (attempt $attempt), retry in 10s" >&2
                sleep 10
                ;;
            *)
                echo "    HTTP $ACVTS_LAST_HTTP — upload FAILED" >&2
                echo "$resp" | jq . >&2 || echo "$resp" >&2
                rm -f "$body_file"
                exit 1
                ;;
        esac
    done
    rm -f "$body_file"
    (( upload_ok )) || { echo "    giving up after 5 attempts" >&2; exit 1; }
done

echo "OK: all responses uploaded"
