#pragma once
// ============================================================
// WitnessReport — Phase 3 Step 5 — authenticated geo-witness
// clearance reports.
//
// Problem this closes:
//   Pre-Phase-3, IoavRSUApp::handleMessage incremented
//   `clearanceCount[road]++` on the FIRST-EVER message it saw
//   with `isClearanceReport == true`. Any attacker on the
//   channel — real, compromised, or entirely spoofed — could
//   feed the RSU's congestion oracle by emitting a single
//   cleartext "I just drove through road X" message. The
//   existing telemetry stack verifies ECDSA signatures on every
//   beacon but that verification path was *skipped* for
//   clearance reports because they didn't carry an encrypted
//   payload. The oracle drove IDS blacklisting, so a
//   successful attack poisoned the blacklist too.
//
// The fix, modelled on IEEE 1609.2 SignedData:
//   The vehicle signs a canonical byte layout of the witness
//   report under its ECDSA private key. The RSU re-verifies
//   the signature under the vehicle's CA-attested pubkey AND
//   checks that the cert's SSP bitmask grants SSP_WITNESS_REPORT.
//   A replay nonce (64 random bits per report) feeds the Step 6
//   replay window so a captured legit report cannot be
//   re-transmitted verbatim.
//
// This header is pure-fields + ICryptoEngine — no OMNeT++
// dependency, so the sign/verify logic is unit-testable end
// to end without spinning up a sim runtime.
// ============================================================

#include "veins/modules/application/ioav/crypto/ICryptoEngine.h"

#include <openssl/evp.h>

#include <cstdint>
#include <string>
#include <vector>

namespace ioav {
namespace security {

// ── Plain-data view of a witness report ─────────────────────
//
// All the fields the signer and verifier care about, in plain
// C++ types. Production code copies these out of a SecureQuicWSM*
// (inside IoavRSUApp::handleMessage) before calling verify(),
// and into a SecureQuicWSM* before calling sign() — the adapter
// lives at the call site so this header stays OMNeT++-free.
//
// None of these fields are secret — they travel on the wire as
// cleartext — so no OPENSSL_cleanse on teardown is needed.
struct WitnessFields {
    std::string vid;             // senderVid (wsm->getVehicleId())
    std::string road;            // wsm->getVerifyRoad()
    double      passTime = 0.0;  // wsm->getPassTime()
    double      msgTimestamp = 0.0;  // wsm->getTimestamp() — wall clock when sent
    uint64_t    nonce = 0;       // wsm->getWitnessNonce() — replay nonce (64-bit)
};

// ── Canonical signing input ─────────────────────────────────
//
// Length-prefixed, memcpy-safe binary layout — same pattern as
// CertSigInput::buildCaSigInput and HandshakeProtocol::
// serializeForTranscript. Both signer and verifier call this
// single function so they can never drift.
//
// Layout:
//   uint16  vid.size()  + vid bytes
//   uint16  road.size() + road bytes
//   double  passTime
//   double  msgTimestamp
//   uint64  nonce
//
// Host byte order — same convention as every other binary
// serializer in this tree. Both peers run on the same arch
// in-sim; cross-arch interop is a Phase 4 concern.
//
// ⚠ Do NOT change this layout in place. If a future field is
// added, mint a v2 helper and keep v1 around for interop with
// peers still running the old binary.
std::vector<unsigned char> canonicalBytes(const WitnessFields& f);

// ── Sign a witness report ───────────────────────────────────
//
// Produces the raw ECDSA signature bytes. The caller is
// responsible for base64-encoding before putting them on the
// wire (IoavApp::handleSelfMsg does this via
// `crypto->base64Encode(sig)`). Returns empty on crypto
// failure — caller must check before shipping the message.
std::vector<unsigned char> sign(ICryptoEngine* crypto,
                                 EVP_PKEY* vehicleEcdsaKey,
                                 const WitnessFields& f);

// ── Verify a witness report ─────────────────────────────────
//
// Returns true iff the ECDSA signature verifies under
// `peerEcdsaPubDer` (the CA-attested pubkey from the sender's
// cert). Signature verification is ONE of six gates the
// receiver must apply; see the IoavRSUApp clearance-receive
// branch for the full sequence:
//
//   1. Peer cert lookup by vid  (rejected: no_cert)
//   2. Cert validity window     (rejected: cert_expired)
//   3. L2 binding cross-check   (rejected: cert_l2_mismatch)
//   4. SSP_WITNESS_REPORT bit   (rejected: ssp_denied)
//   5. Signature verify (THIS)  (rejected: sig_invalid)
//   6. Replay-window nonce      (rejected: replay)    [Step 6]
//
// This function enforces ONLY gate 5 — the other five are
// cheap to implement inline at the call site and keeping them
// separate lets the RSU's counters bucket each failure class
// independently.
//
// The order in which the gates run leaks timing information
// about which gate failed. That's an acceptable leak for
// sim-quality work; Phase 4 could constant-time the whole
// sequence if warranted.
bool verify(ICryptoEngine* crypto,
             const std::vector<unsigned char>& peerEcdsaPubDer,
             const WitnessFields& f,
             const std::vector<unsigned char>& signature);

}  // namespace security
}  // namespace ioav
