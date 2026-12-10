// ============================================================
// Phase 3 Step 5 — Witness report authentication tests.
//
// Before Phase 3, the RSU's `isClearanceReport` branch trusted
// any cleartext wsm that claimed `isClearanceReport == true` —
// it incremented `clearanceCount[road]++` with zero cryptographic
// verification. Any attacker on the channel (real, compromised,
// or spoofed) could feed the RSU's congestion oracle which in
// turn drove IDS blacklisting, so a single cleartext "I just
// drove through road X" message could poison the blacklist.
//
// Phase 3 Step 5 closes this by modelling the clearance report
// on IEEE 1609.2 SignedData:
//
//   * The vehicle signs a canonical byte layout of the witness
//     report under its ECDSA private key. The canonical layout
//     is minted by `canonicalBytes(WitnessFields)` which is
//     also what the RSU re-computes on receive — so the two
//     sides cannot drift.
//
//   * The RSU re-verifies under the vehicle's CA-attested
//     pubkey (from the cert cache populated at SERVER_HELLO)
//     AND checks that the cert's SSP bitmask grants
//     `SSP_WITNESS_REPORT`. Without that bit the vehicle has
//     no authorization to emit clearance reports.
//
//   * The 32-bit replay nonce travels on the wire as
//     `SecureQuicWSM::witnessNonce`. It feeds Phase 3 Step 6's
//     ReplayWindow so a captured legit report cannot be
//     retransmitted verbatim. This file does NOT test the
//     replay-window integration — that lives in
//     test_replay_window.cc and is gated on the Step 6 HALT
//     MILESTONE.
//
// The tests below exercise the *pure-fields* WitnessReport::
// sign / verify path. They do not link OMNeT++ because the
// WitnessReport helpers were written to stay OMNeT++-free for
// exactly this reason (see WitnessReport.h §28-31). The full
// end-to-end 6-gate sequence (cert lookup → validity → L2 →
// SSP → sig → replay) is exercised indirectly by the RSU-side
// integration tests in test_geo_witness.cc; these cases pin
// the individual primitives so that a regression in any one
// gate lights up a single targeted test rather than cascading
// through the full receive path.
// ============================================================

#include "catch2/catch.hpp"

#include "crypto/CryptoEngine.h"
#include "crypto/ICryptoEngine.h"
#include "crypto/OpenSslRaii.h"
#include "crypto/SimulatedCA.h"
#include "security/PsidSsp.h"
#include "security/WitnessReport.h"

#include <openssl/evp.h>

#include <cstdint>
#include <string>
#include <vector>

using ioav::security::WitnessFields;
using ioav::security::canonicalBytes;
using ioav::security::hasPermission;
using ioav::security::SSP_WITNESS_REPORT;
using ioav::security::SSP_DEFAULT_VEHICLE;
using ioav::security::SSP_TELEMETRY_SEND;
using ioav::security::SSP_V2V_HANDSHAKE;

namespace {

// Production crypto singleton. WitnessReport::sign / verify take
// an ICryptoEngine*, so every test uses the same backend as the
// production path. Tests that need failure injection go through
// MockCrypto (see test_mock_crypto.cc) — not covered here.
ICryptoEngine* engine() { return &cryptoProduction(); }

// Small hex helper for golden-byte assertions. Matches the
// toHex pattern in test_transcript.cc so the two files read
// consistently.
std::string toHex(const std::vector<unsigned char>& v) {
    static const char* kDigits = "0123456789abcdef";
    std::string out;
    out.reserve(v.size() * 2);
    for (auto b : v) {
        out.push_back(kDigits[(b >> 4) & 0xF]);
        out.push_back(kDigits[b & 0xF]);
    }
    return out;
}

// Build a stable WitnessFields tuple so every case in this file
// starts from the same baseline. Callers mutate individual fields
// as needed for the specific gate under test.
WitnessFields sampleFields() {
    WitnessFields f;
    f.vid          = "V7";
    f.road         = "edge-42";
    f.passTime     = 123.5;
    f.msgTimestamp = 456.75;
    f.nonce        = 0xDEADBEEFu;
    return f;
}

// Test fixture that provisions a single ECDSA keypair and a
// CA-signed cert bound to a particular L2 / SSP combo. Tests
// call `.provision()` once in their body and then use `.key`
// and `.pubDer` to drive sign + verify. The keypair is owned
// and freed on dtor — matching the L2Fixture pattern from
// test_l2_binding.cc.
struct WitnessFixture {
    SimulatedCA                ca;
    EVP_PKEY*                  key     = nullptr;
    std::vector<unsigned char> pubDer;
    Certificate                cert;

    ~WitnessFixture() { if (key) EVP_PKEY_free(key); }
    WitnessFixture() = default;
    WitnessFixture(const WitnessFixture&) = delete;
    WitnessFixture& operator=(const WitnessFixture&) = delete;

    void provision(const std::string& vid,
                    long l2,
                    uint32_t ssp = SSP_DEFAULT_VEHICLE,
                    double validFrom = 0.0,
                    double validUntil = 1'000'000.0)
    {
        key = CryptoEngine::generateECDSAKeyPair();
        REQUIRE(key != nullptr);
        pubDer = CryptoEngine::getECDSAPublicKeyDer(key);
        cert = ca.issueCertificate(vid, pubDer,
                                    validFrom, validUntil, l2, ssp);
    }
};

}  // namespace


// ══════════════════════════════════════════════════════════════
// 1. Happy path — sign + verify round-trip on a CA-attested key.
//
// The full end-to-end flow the production code runs:
//   vehicle side : WitnessReport::sign(crypto, key, f)  → sig
//   RSU side     : WitnessReport::verify(crypto, pubDer, f, sig) → true
// Any regression in canonicalBytes, signECDSA, or verifyECDSA
// fires this case.
// ══════════════════════════════════════════════════════════════
TEST_CASE("WitnessReport: happy path signs and verifies under CA-attested key",
          "[witness][auth][happy]")
{
    WitnessFixture fx;
    fx.provision("V7", /*l2=*/0x10);

    auto f = sampleFields();
    auto sig = ioav::security::sign(engine(), fx.key, f);
    REQUIRE_FALSE(sig.empty());

    REQUIRE(ioav::security::verify(engine(), fx.pubDer, f, sig));
}


// ══════════════════════════════════════════════════════════════
// 2. Missing signature rejected.
//
// The RSU's gate 5 rejects an empty `witnessSignature` field
// before even decoding it. Verify the pure-fields helper mirrors
// that behaviour — empty vectors must return false without
// calling into OpenSSL at all (otherwise the OpenSSL error paths
// bleed through as a success).
// ══════════════════════════════════════════════════════════════
TEST_CASE("WitnessReport: empty signature vector rejected",
          "[witness][auth][missing]")
{
    WitnessFixture fx;
    fx.provision("V7", /*l2=*/0x10);

    auto f = sampleFields();
    std::vector<unsigned char> emptySig;
    REQUIRE_FALSE(ioav::security::verify(engine(), fx.pubDer, f, emptySig));
}


// ══════════════════════════════════════════════════════════════
// 3. Tampered signature rejected.
//
// Flip one byte in the signature blob. ECDSA is catastrophic
// under any single-bit mutation — `verifyECDSA` must return
// false. This is the defining property of the gate and the
// one that closes the "attacker captured a legit clearance and
// mutated one field before re-broadcasting" vector.
// ══════════════════════════════════════════════════════════════
TEST_CASE("WitnessReport: single-byte signature flip rejected",
          "[witness][auth][tamper]")
{
    WitnessFixture fx;
    fx.provision("V7", /*l2=*/0x10);

    auto f = sampleFields();
    auto sig = ioav::security::sign(engine(), fx.key, f);
    REQUIRE_FALSE(sig.empty());

    // Flip the middle byte. ECDSA fails closed under ANY single
    // bit mutation of the signature; this case just picks one
    // representative position. Front + back are separately
    // covered by the test_transcript "constant-time compare"
    // case; here we just need one confirmation.
    auto badSig = sig;
    badSig[badSig.size() / 2] ^= 0x01;
    REQUIRE_FALSE(ioav::security::verify(engine(), fx.pubDer, f, badSig));
}


// ══════════════════════════════════════════════════════════════
// 4. Tampered fields rejected.
//
// The sender signs ONE set of canonical bytes; the receiver
// re-computes them from the received WitnessFields. If the
// attacker mutates ANY field (vid, road, passTime, timestamp,
// nonce) after signing, the re-computed canonical bytes differ
// and the verify fails.
//
// This case hits every field independently so a future change
// to the canonical layout that silently drops a field (say,
// forgetting to hash the nonce) lights up the test.
// ══════════════════════════════════════════════════════════════
TEST_CASE("WitnessReport: mutating any signed field rejects verification",
          "[witness][auth][mutate]")
{
    WitnessFixture fx;
    fx.provision("V7", /*l2=*/0x10);

    auto f   = sampleFields();
    auto sig = ioav::security::sign(engine(), fx.key, f);
    REQUIRE_FALSE(sig.empty());

    // Every mutation below copies the original fields and
    // mutates exactly one member, leaving all others untouched.
    // The verify must fail closed on every single one.
    SECTION("mutated vid") {
        auto bad = f; bad.vid = "V8";
        REQUIRE_FALSE(ioav::security::verify(engine(), fx.pubDer, bad, sig));
    }
    SECTION("mutated road") {
        auto bad = f; bad.road = "edge-99";
        REQUIRE_FALSE(ioav::security::verify(engine(), fx.pubDer, bad, sig));
    }
    SECTION("mutated passTime") {
        auto bad = f; bad.passTime = 124.0;
        REQUIRE_FALSE(ioav::security::verify(engine(), fx.pubDer, bad, sig));
    }
    SECTION("mutated msgTimestamp") {
        auto bad = f; bad.msgTimestamp = 457.0;
        REQUIRE_FALSE(ioav::security::verify(engine(), fx.pubDer, bad, sig));
    }
    SECTION("mutated nonce") {
        auto bad = f; bad.nonce = 0xCAFEBABEu;
        REQUIRE_FALSE(ioav::security::verify(engine(), fx.pubDer, bad, sig));
    }
}


// ══════════════════════════════════════════════════════════════
// 5. Wrong public key rejected.
//
// An attacker who captures a signed clearance cannot verify it
// under a DIFFERENT (attacker-controlled) public key. This is
// the natural ECDSA property; the test pins it so a regression
// that mixes up key pointers in MockCrypto would fire it.
// ══════════════════════════════════════════════════════════════
TEST_CASE("WitnessReport: signature from key A rejected under key B's pubkey",
          "[witness][auth][key-mismatch]")
{
    WitnessFixture alice, bob;
    alice.provision("ALICE", /*l2=*/0x10);
    bob.provision  ("BOB",   /*l2=*/0x20);

    auto f = sampleFields();
    f.vid = "ALICE";  // ALICE is the claimed sender

    auto sigByAlice = ioav::security::sign(engine(), alice.key, f);
    REQUIRE_FALSE(sigByAlice.empty());

    // Legit self-verify under ALICE's pubkey.
    REQUIRE(ioav::security::verify(engine(), alice.pubDer, f, sigByAlice));

    // Attacker tries to verify under BOB's pubkey — must fail.
    REQUIRE_FALSE(ioav::security::verify(engine(), bob.pubDer, f, sigByAlice));
}


// ══════════════════════════════════════════════════════════════
// 6. `hasPermission` bitmask helper — the atomic gate-4 primitive.
//
// Single-bit grant, superset match, subset deny, zero deny,
// and exact match. Pinning the helper here means the receive
// path can rely on it without sprinkling raw bit-AND expressions.
// ══════════════════════════════════════════════════════════════
TEST_CASE("WitnessReport: hasPermission exact / superset / subset semantics",
          "[witness][auth][ssp][bitmask]")
{
    // A cert with the default-vehicle SSP grants witness reports.
    REQUIRE(hasPermission(SSP_DEFAULT_VEHICLE, SSP_WITNESS_REPORT));

    // Exact single-bit match.
    REQUIRE(hasPermission(SSP_WITNESS_REPORT, SSP_WITNESS_REPORT));

    // Superset: all bits required are present, extra bits ignored.
    uint32_t superset = SSP_TELEMETRY_SEND | SSP_V2V_HANDSHAKE |
                         SSP_WITNESS_REPORT;
    REQUIRE(hasPermission(superset, SSP_WITNESS_REPORT));

    // Subset: required bits not fully present → deny.
    uint32_t subset = SSP_TELEMETRY_SEND;  // lacks witness bit
    REQUIRE_FALSE(hasPermission(subset, SSP_WITNESS_REPORT));

    // Zero bitmask denies everything.
    REQUIRE_FALSE(hasPermission(0u, SSP_WITNESS_REPORT));

    // Multi-bit required: grant requires EVERY required bit,
    // not just any overlap. This is the "all-of" semantic the
    // RSU gate relies on.
    uint32_t requireBoth = SSP_TELEMETRY_SEND | SSP_WITNESS_REPORT;
    REQUIRE(hasPermission(superset, requireBoth));
    REQUIRE_FALSE(hasPermission(SSP_TELEMETRY_SEND, requireBoth));
    REQUIRE_FALSE(hasPermission(SSP_WITNESS_REPORT, requireBoth));
}


// ══════════════════════════════════════════════════════════════
// 7. SSP denial at cert level: a cert issued WITHOUT
// `SSP_WITNESS_REPORT` fails gate 4 even though signature and
// all other gates pass.
//
// This simulates a "telemetry-only" vehicle trying to emit a
// clearance — the crypto is legit but the authorization is not.
// The test asserts the gate primitive directly; the full RSU
// receive path exercises the same check at IoavRSUApp:312-321.
// ══════════════════════════════════════════════════════════════
TEST_CASE("WitnessReport: telemetry-only cert fails SSP gate for witness report",
          "[witness][auth][ssp][denied]")
{
    WitnessFixture fx;
    // Provision with telemetry + V2V but WITHOUT SSP_WITNESS_REPORT.
    fx.provision("V7", /*l2=*/0x10,
                 /*ssp=*/SSP_TELEMETRY_SEND | SSP_V2V_HANDSHAKE);

    // Even a freshly-signed witness report must fail at gate 4.
    auto f = sampleFields();
    auto sig = ioav::security::sign(engine(), fx.key, f);
    REQUIRE_FALSE(sig.empty());

    // Signature itself still verifies (gate 5 would pass) —
    // but the cert authorization bit is absent, so the RSU
    // rejects at gate 4 before even reaching gate 5.
    REQUIRE(ioav::security::verify(engine(), fx.pubDer, f, sig));
    REQUIRE_FALSE(hasPermission(fx.cert.sspBitmask, SSP_WITNESS_REPORT));
}


// ══════════════════════════════════════════════════════════════
// 8. `canonicalBytes` layout pinning.
//
// The canonical bytes layout is a wire contract — both the
// signer and verifier call it, so any change to the field
// order or prefix width breaks every legitimate signature
// silently. This case locks the layout down with a hand-
// computed golden hex.
//
// Layout (length-prefixed, memcpy-safe, host byte order —
// same convention as HandshakeProtocol::serializeForTranscript):
//
//   uint16  vid.size()          (little-endian, host is x86_64)
//   bytes   vid
//   uint16  road.size()
//   bytes   road
//   double  passTime            (IEEE 754, host byte order)
//   double  msgTimestamp
//   uint32  nonce
//
// The expected hex below is computed from the following inputs:
//   vid           = "X"           (0x58, len=1)
//   road          = "r"           (0x72, len=1)
//   passTime      = 0.0           (8 zero bytes)
//   msgTimestamp  = 0.0           (8 zero bytes)
//   nonce         = 0x01020304    (le=04 03 02 01)
//
// Total: 2+1 + 2+1 + 8 + 8 + 4 = 26 bytes.
// ══════════════════════════════════════════════════════════════
TEST_CASE("WitnessReport: canonicalBytes layout is stable and deterministic",
          "[witness][auth][canonical]")
{
    WitnessFields f;
    f.vid          = "X";
    f.road         = "r";
    f.passTime     = 0.0;
    f.msgTimestamp = 0.0;
    f.nonce        = 0x01020304u;

    auto bytes = canonicalBytes(f);

    // Size pin — 30 bytes. Phase 6 widened nonce from uint32
    // (4 bytes) to uint64 (8 bytes), so 26 + 4 = 30.
    REQUIRE(bytes.size() == 30);

    // Golden hex dump. Comes from the layout above; host byte
    // order is little-endian on every CI runner we target
    // (x86_64 and aarch64 both), so the bytes read naturally.
    //
    //   0100        uint16(1)     vid length
    //   58          "X"
    //   0100        uint16(1)     road length
    //   72          "r"
    //   00 × 8      double(0.0)   passTime
    //   00 × 8      double(0.0)   msgTimestamp
    //   0403020100000000  uint64 LE  nonce = 0x01020304
    REQUIRE(toHex(bytes) ==
            "0100" "58"
            "0100" "72"
            "0000000000000000"
            "0000000000000000"
            "0403020100000000");

    // Determinism: two separate calls return identical bytes.
    auto bytes2 = canonicalBytes(f);
    REQUIRE(bytes == bytes2);
}


// ══════════════════════════════════════════════════════════════
// 9. `canonicalBytes` diffuses every field into the output.
//
// Weaker pin than case 8 but covers more field combinations.
// For each field, mutate it and assert the canonical bytes
// change. This protects against a future refactor that
// forgets to include one field in the layout — case 4 checks
// the same property through sign+verify, but this case
// isolates the canonicalBytes helper so a regression in ONLY
// canonicalBytes (with sign/verify still passing because they
// internally cache the old bytes) would still fire.
// ══════════════════════════════════════════════════════════════
TEST_CASE("WitnessReport: canonicalBytes changes on every field mutation",
          "[witness][auth][canonical][diffusion]")
{
    auto base = canonicalBytes(sampleFields());

    auto mutated = sampleFields();
    mutated.vid = "V8";
    REQUIRE(canonicalBytes(mutated) != base);

    mutated = sampleFields();
    mutated.road = "edge-99";
    REQUIRE(canonicalBytes(mutated) != base);

    mutated = sampleFields();
    mutated.passTime = 999.0;
    REQUIRE(canonicalBytes(mutated) != base);

    mutated = sampleFields();
    mutated.msgTimestamp = 999.0;
    REQUIRE(canonicalBytes(mutated) != base);

    mutated = sampleFields();
    mutated.nonce ^= 0x1u;
    REQUIRE(canonicalBytes(mutated) != base);
}


// ══════════════════════════════════════════════════════════════
// 10. Null pointer defence.
//
// WitnessReport::sign / verify treat nullptr for crypto or key
// as a programmer bug — they return empty / false without
// crashing. This case pins that fail-closed behaviour so a
// regression that starts dereferencing a null engine pointer
// (which would be UB) is caught immediately.
//
// Also covers the empty peer pubkey DER case, which the RSU
// receive path can hit if the cert cache was populated from a
// malformed SERVER_HELLO and no one caught it upstream.
// ══════════════════════════════════════════════════════════════
TEST_CASE("WitnessReport: null / empty inputs fail closed without crashing",
          "[witness][auth][defensive]")
{
    WitnessFixture fx;
    fx.provision("V7", /*l2=*/0x10);
    auto f = sampleFields();

    // sign with null crypto → empty sig
    auto sigNullCrypto = ioav::security::sign(nullptr, fx.key, f);
    REQUIRE(sigNullCrypto.empty());

    // sign with null key → empty sig
    auto sigNullKey = ioav::security::sign(engine(), nullptr, f);
    REQUIRE(sigNullKey.empty());

    // A good signature exists for the "happy" baseline
    auto goodSig = ioav::security::sign(engine(), fx.key, f);
    REQUIRE_FALSE(goodSig.empty());

    // verify with null crypto → false
    REQUIRE_FALSE(ioav::security::verify(nullptr, fx.pubDer, f, goodSig));

    // verify with empty peerPubDer → false (can't load the key)
    std::vector<unsigned char> emptyPub;
    REQUIRE_FALSE(ioav::security::verify(engine(), emptyPub, f, goodSig));

    // verify with a garbage DER blob → loadECDSAPublicKeyDer returns
    // nullptr, which the verify function must treat as a rejection.
    std::vector<unsigned char> garbagePub{0x00, 0x01, 0x02, 0x03};
    REQUIRE_FALSE(ioav::security::verify(engine(), garbagePub, f, goodSig));
}
