#!/usr/bin/env bash
# POST /acvp/v1/login
#
# Request  : [{"acvVersion":"1.0"}, {"password":"<8-digit TOTP>"}]
# Response : [{"acvVersion":"1.0"},
#             {"accessToken":"<JWT>",
#              "largeEndpointRequired":false,
#              "sizeConstraint":-1}]
#
# Saves JWT to $ACVTS_STATE_DIR/jwt.

set -euo pipefail
source "$(dirname "$0")/common.sh"

TOTP="$(acvts_totp)"
BODY="$(acvts_envelope "$(jq -cn --arg p "$TOTP" '{password:$p}')")"

RESP="$(acvts_curl POST "$ACVTS_BASE_URL/login" "$BODY")"
acvts_sync_status
if [[ "$ACVTS_LAST_HTTP" != "200" ]]; then
    echo "ERROR: login failed, HTTP $ACVTS_LAST_HTTP" >&2
    echo "$RESP" | jq . >&2 || echo "$RESP" >&2
    exit 1
fi

JWT="$(echo "$RESP" | acvts_unwrap | jq -r '.accessToken')"
LARGE="$(echo "$RESP" | acvts_unwrap | jq -r '.largeEndpointRequired')"
SIZE="$(echo "$RESP" | acvts_unwrap | jq -r '.sizeConstraint')"

printf '%s' "$JWT" > "$(acvts_jwt_path)"
chmod 600 "$(acvts_jwt_path)"

echo "OK: JWT cached ($(echo "$JWT" | wc -c) bytes)"
echo "    largeEndpointRequired=$LARGE  sizeConstraint=$SIZE"
