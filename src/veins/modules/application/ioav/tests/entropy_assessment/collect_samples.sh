#!/usr/bin/env bash
# Collect entropy *through the project's own code path* — not via a
# generic `openssl rand` call.  This routes every byte through
# CryptoEngine::randomBytes() (the function used at runtime for
# ECDSA nonces, X25519/ML-KEM-768 keygen, AES-GCM IV derivation
# supplements, and witness-report nonces in WitnessReport.h).
#
# The collector binary is built via `make build-entropy`.  On Linux,
# the ultimate source is /dev/urandom (kernel CSPRNG: RDSEED + jitter
# + interrupt timing), so the measured entropy rate is identical to
# what `openssl rand` would produce — but provenance now traces through
# the project's C++ translation unit, which is what a reviewer will
# expect to see for SP 800-90B / SP 800-22 claims attributed to the
# simulation.
set -euo pipefail

OUT="${1:-crng_samples.bin}"
SIZE="${2:-1048576}"         # default 1 MiB (SP 800-90B §3.1.3 minimum)
CHUNK="${3:-4096}"           # 4 KiB per randomBytes() call

# Locate the collector.  Build it on demand if missing.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TESTS_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
COLLECTOR="$TESTS_DIR/bin/ioav_entropy"

if [[ ! -x "$COLLECTOR" ]]; then
    echo "[collect_samples] building $COLLECTOR (one-off)..."
    (cd "$TESTS_DIR" && make build-entropy LIBOQS_PREFIX="${LIBOQS_PREFIX:-$HOME/local}")
fi

# Run the project collector
"$COLLECTOR" "$OUT" "$SIZE" "$CHUNK"

echo ""
echo "Collected $SIZE bytes ($(( SIZE * 8 )) bits) via CryptoEngine::randomBytes"
ls -la "$OUT"
sha256sum "$OUT"
