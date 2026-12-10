#!/usr/bin/env bash
# POST /acvp/v1/testSessions
#
# Request  : [{"acvVersion":"1.0"},
#             {"isSample":false,
#              "operation":"register",
#              "certificateRequest":true,
#              "publications":true,
#              "algorithms":[ <capability objects> ]}]
#
# Response : [{"acvVersion":"1.0"},
#             {"url":"/acvp/v1/testSessions/<id>",
#              "vectorSetUrls":["/acvp/v1/testSessions/<id>/vectorSets/<vsId>", ...],
#              "accessToken":"<optional session-scoped JWT>"}]
#
# Saves the full response to $ACVTS_STATE_DIR/session.json.

set -euo pipefail
source "$(dirname "$0")/common.sh"

# If the user didn't supply a capabilities file, build the default
# one from the four capability blocks in ACVTS_SUBMISSION.md §4.
: "${ACVTS_CAPS_FILE:=$ACVTS_STATE_DIR/capabilities.json}"
if [[ ! -s "$ACVTS_CAPS_FILE" ]]; then
    cat > "$ACVTS_CAPS_FILE" <<'EOF'
[
  {
    "algorithm": "ACVP-AES-GCM",
    "revision":  "1.0",
    "direction": ["encrypt", "decrypt"],
    "keyLen":    [256],
    "tagLen":    [128],
    "ivLen":     [96],
    "ivGen":     "external",
    "payloadLen": [{"min": 0, "max": 65536, "increment": 8}],
    "aadLen":     [{"min": 0, "max": 65536, "increment": 8}]
  },
  {
    "algorithm":     "ECDSA",
    "mode":          "sigGen",
    "revision":      "1.0",
    "componentTest": false,
    "capabilities":  [{"curve": ["P-256"], "hashAlg": ["SHA2-256"]}]
  },
  {
    "algorithm": "ECDSA",
    "mode":      "sigVer",
    "revision":  "1.0",
    "capabilities": [{"curve": ["P-256"], "hashAlg": ["SHA2-256"]}]
  },
  {
    "algorithm":        "KDA",
    "mode":             "HKDF",
    "revision":         "Sp800-56Cr2",
    "fixedInfoPattern": "uPartyInfo||vPartyInfo||l",
    "encoding":         ["concatenation"],
    "hmacAlg":          ["SHA2-256", "SHA2-384"],
    "macSaltMethods":   ["default", "random"],
    "l":                2048,
    "z":                [{"min": 224, "max": 65536, "increment": 8}],
    "saltLens":         [{"min": 8, "max": 1024, "increment": 8}],
    "usesHybridSharedSecret":     false,
    "performMultiExpansionTests": false
  },
  {
    "algorithm":     "ML-KEM",
    "mode":          "keyGen",
    "revision":      "FIPS203",
    "parameterSets": ["ML-KEM-768"]
  },
  {
    "algorithm":     "ML-KEM",
    "mode":          "encapDecap",
    "revision":      "FIPS203",
    "parameterSets": ["ML-KEM-768"],
    "functions":     ["encapsulation", "decapsulation"]
  }
]
EOF
    echo "INFO: wrote default capabilities to $ACVTS_CAPS_FILE"
fi

ALGS="$(jq -c '.' "$ACVTS_CAPS_FILE")"
# isSample=true → ~hundreds of deterministic vectors with ground-truth
#                 answers in the fetch response (fast; for debugging).
# isSample=false → 10k+ random vectors per algorithm, no ground truth;
#                  this is what Prod forces on you and what earns real
#                  cert numbers. Controlled via ACVTS_IS_SAMPLE env var
#                  (default false for Prod-readiness); flip to "true"
#                  when iterating on harness bugs.
: "${ACVTS_IS_SAMPLE:=false}"
PAYLOAD="$(jq -cn --argjson a "$ALGS" --argjson s "$ACVTS_IS_SAMPLE" '{
    isSample: $s,
    operation: "register",
    certificateRequest: true,
    publications: true,
    algorithms: $a
}')"
BODY="$(acvts_envelope "$PAYLOAD")"

RESP="$(acvts_call POST "$ACVTS_BASE_URL/testSessions" "$BODY")"
acvts_sync_status
if [[ "$ACVTS_LAST_HTTP" != "200" && "$ACVTS_LAST_HTTP" != "201" ]]; then
    echo "ERROR: register failed, HTTP $ACVTS_LAST_HTTP" >&2
    echo "$RESP" | jq . >&2 || echo "$RESP" >&2
    exit 1
fi

echo "$RESP" | jq . > "$ACVTS_STATE_DIR/session.json"
TS_URL="$(echo "$RESP" | acvts_unwrap | jq -r '.url')"
VS_URLS="$(echo "$RESP" | acvts_unwrap | jq -r '.vectorSetUrls[]?')"

# ACVP register responses embed a session-scoped JWT ("accessToken"
# in the payload) that is *required* for every subsequent call to
# /testSessions/<tsId>/...  The user-level login JWT is NOT accepted
# on these endpoints and produces HTTP 403.  Cache it over the login
# JWT so acvts_curl picks it up automatically.
SESSION_JWT="$(echo "$RESP" | acvts_unwrap | jq -r '.accessToken // empty')"
if [[ -n "$SESSION_JWT" ]]; then
    printf '%s' "$SESSION_JWT" > "$(acvts_jwt_path)"
    chmod 600 "$(acvts_jwt_path)"
    echo "    session JWT cached ($(echo "$SESSION_JWT" | wc -c) bytes)"
fi

echo "OK: test session registered"
echo "    session URL: $TS_URL"
echo "    vector sets:"
echo "$VS_URLS" | sed 's/^/      /'
