// ============================================================
// Certificate expiry enforcement tests.
//
// Phase 3 Step 2 closes the "stolen cert from yesterday still
// works" hole by:
//
//   1. Adding `validFrom` / `validUntil` fields to Certificate
//      and covering them with the CA signature (see
//      crypto/CertSigInput.h).
//   2. Re-checking the window at every receive path —
//      SimulatedCA::verifyCertificate checks it explicitly, and
//      HandshakeProtocol::verifyPeerHandshakeFields enforces it
//      via a currentTime injection.
//
// These tests exercise both layers:
//
//   ─ SimulatedCA::verifyCertificate  — the CA-local gate.
//   ─ HandshakeProtocol::verifyPeerHandshakeFields — the V2V
//     receive-path gate that production code actually calls.
//
// Time is injected as a `double currentTime` argument so a unit
// test can advance "now" without touching OMNeT++'s simTime().
// That's the point of the FakeClock abstraction — the production
// clients read `clock->now()`, but the verifier itself takes a
// `double` so it stays pure and test-friendly.
// ============================================================

#include "catch2/catch.hpp"
#include "crypto/CryptoEngine.h"
#include "crypto/ICryptoEngine.h"
#include "crypto/OpenSslRaii.h"
#include "crypto/SimulatedCA.h"
#include "security/PsidSsp.h"
#include "time/Clock.h"
#include "tls/HandshakeProtocol.h"

#include <openssl/evp.h>

#include <cstdint>
#include <string>
#include <vector>

using HandshakeProtocol::HandshakeFields;
using ioav::time::FakeClock;

namespace {

// Test defaults — only the validity window is under test here,
// so L2 and SSP are pinned to known-good values across every
// case so they never cause spurious failures.
constexpr long     kTestL2        = 0x42;
constexpr uint32_t kTestSsp       = ioav::security::SSP_DEFAULT_VEHICLE;
constexpr double   kWindowOpens   = 100.0;
constexpr double   kWindowCloses  = 900.0;
constexpr double   kInsideWindow  = 500.0;
constexpr double   kBeforeWindow  = 50.0;
constexpr double   kAfterWindow   = 950.0;

// Fixture: stand up a CA-issued identity with a configurable
// validity window and capture everything the HandshakeProtocol
// verifier needs to re-run end-to-end.
struct ExpiryFixture {
    SimulatedCA                ca;
    EVP_PKEY*                  key       = nullptr;
    std::vector<unsigned char> pubDer;
    Certificate                cert;

    ~ExpiryFixture() { if (key) EVP_PKEY_free(key); }
    ExpiryFixture() = default;
    ExpiryFixture(const ExpiryFixture&) = delete;
    ExpiryFixture& operator=(const ExpiryFixture&) = delete;

    void provision(const std::string& vid,
                    double validFrom,
                    double validUntil)
    {
        key = CryptoEngine::generateECDSAKeyPair();
        REQUIRE(key != nullptr);
        pubDer = CryptoEngine::getECDSAPublicKeyDer(key);
        cert = ca.issueCertificate(vid, pubDer, validFrom, validUntil,
                                    kTestL2, kTestSsp);
    }

    HandshakeFields buildFields(const std::string& peerVid,
                                  const std::string& x448,
                                  const std::string& kyber,
                                  int tlsStage) const
    {
        HandshakeFields f;
        f.senderVid       = cert.subjectId;
        f.peerVid         = peerVid;
        f.certB64         = CryptoEngine::base64Encode(pubDer);
        f.caSigB64        = CryptoEngine::base64Encode(cert.caSignature);
        f.x448PubB64      = x448;
        f.kyberPubB64     = kyber;
        f.kyberCtB64      = "";
        f.certValidFrom   = cert.validFrom;
        f.certValidUntil  = cert.validUntil;
        f.certL2Address   = cert.l2Address;
        f.certSspBitmask  = cert.sspBitmask;
        f.wireL2Address   = cert.l2Address;

        auto sigInput = HandshakeProtocol::buildSigInput(
                cert.subjectId, peerVid, x448, kyber, "", tlsStage);
        auto sig = CryptoEngine::signECDSA(key, sigInput);
        REQUIRE_FALSE(sig.empty());
        f.handshakeSigB64 = CryptoEngine::base64Encode(sig);
        return f;
    }
};

}  // namespace

// ──────────────────────────────────────────────────────────────
// Happy path: currentTime is inside the window → pass.
// ──────────────────────────────────────────────────────────────
TEST_CASE("Cert expiry: CA.verifyCertificate accepts a cert inside its window",
          "[cert][expiry][happy]")
{
    ExpiryFixture fx;
    fx.provision("V1", kWindowOpens, kWindowCloses);
    REQUIRE(fx.ca.verifyCertificate(fx.cert, kInsideWindow));
}

// ──────────────────────────────────────────────────────────────
// Boundary: currentTime == validFrom exactly (inclusive low end).
// ──────────────────────────────────────────────────────────────
TEST_CASE("Cert expiry: validFrom boundary is inclusive",
          "[cert][expiry][boundary]")
{
    ExpiryFixture fx;
    fx.provision("V1", kWindowOpens, kWindowCloses);
    REQUIRE(fx.ca.verifyCertificate(fx.cert, kWindowOpens));
}

// ──────────────────────────────────────────────────────────────
// Boundary: currentTime == validUntil exactly (inclusive high end).
// ──────────────────────────────────────────────────────────────
TEST_CASE("Cert expiry: validUntil boundary is inclusive",
          "[cert][expiry][boundary]")
{
    ExpiryFixture fx;
    fx.provision("V1", kWindowOpens, kWindowCloses);
    REQUIRE(fx.ca.verifyCertificate(fx.cert, kWindowCloses));
}

// ──────────────────────────────────────────────────────────────
// Past: currentTime < validFrom → reject (cert not yet valid).
// ──────────────────────────────────────────────────────────────
TEST_CASE("Cert expiry: currentTime before validFrom rejects the cert",
          "[cert][expiry][premature]")
{
    ExpiryFixture fx;
    fx.provision("V1", kWindowOpens, kWindowCloses);
    REQUIRE_FALSE(fx.ca.verifyCertificate(fx.cert, kBeforeWindow));
}

// ──────────────────────────────────────────────────────────────
// Future: currentTime > validUntil → reject (cert expired).
// ──────────────────────────────────────────────────────────────
TEST_CASE("Cert expiry: currentTime after validUntil rejects the cert",
          "[cert][expiry][expired]")
{
    ExpiryFixture fx;
    fx.provision("V1", kWindowOpens, kWindowCloses);
    REQUIRE_FALSE(fx.ca.verifyCertificate(fx.cert, kAfterWindow));
}

// ──────────────────────────────────────────────────────────────
// HandshakeProtocol gate: pure-fields verifier enforces the
// cert-expiry check even if the CA sig is pristine.
// ──────────────────────────────────────────────────────────────
TEST_CASE("Cert expiry: verifyPeerHandshakeFields rejects expired cert with reason='cert_expired'",
          "[cert][expiry][handshake][expired]")
{
    ExpiryFixture fx;
    fx.provision("ALICE", kWindowOpens, kWindowCloses);
    auto f = fx.buildFields("BOB", "X25_PUB", "KYBER_PUB", /*stage=*/10);

    std::string reason;
    REQUIRE_FALSE(HandshakeProtocol::verifyPeerHandshakeFields(
            &cryptoProduction(), fx.ca.getCaPublicDer(), f,
            /*stage=*/10, /*currentTime=*/kAfterWindow, &reason));
    REQUIRE(reason == "cert_expired");
}

// ──────────────────────────────────────────────────────────────
// HandshakeProtocol gate: premature cert also gets the
// "cert_expired" reason (the verifier collapses both
// "not yet valid" and "expired" into one category).
// ──────────────────────────────────────────────────────────────
TEST_CASE("Cert expiry: verifyPeerHandshakeFields rejects not-yet-valid cert",
          "[cert][expiry][handshake][premature]")
{
    ExpiryFixture fx;
    fx.provision("ALICE", kWindowOpens, kWindowCloses);
    auto f = fx.buildFields("BOB", "X25_PUB", "KYBER_PUB", /*stage=*/10);

    std::string reason;
    REQUIRE_FALSE(HandshakeProtocol::verifyPeerHandshakeFields(
            &cryptoProduction(), fx.ca.getCaPublicDer(), f,
            /*stage=*/10, /*currentTime=*/kBeforeWindow, &reason));
    REQUIRE(reason == "cert_expired");
}

// ──────────────────────────────────────────────────────────────
// Tamper defence: an attacker who flips `certValidUntil` on the
// wire past the real expiry cannot fool the verifier because
// the CA signature covers the validity window. The CA sig check
// fires first, not the expiry check.
// ──────────────────────────────────────────────────────────────
TEST_CASE("Cert expiry: on-wire extension of validUntil is caught by the CA signature",
          "[cert][expiry][tamper]")
{
    ExpiryFixture fx;
    fx.provision("ALICE", kWindowOpens, kWindowCloses);
    auto f = fx.buildFields("BOB", "X25_PUB", "KYBER_PUB", /*stage=*/10);

    // Attacker pushes validUntil far into the future on the wire.
    // The on-wire fields no longer match what the CA signed over,
    // so buildCaSigInput reconstructs a different byte string and
    // the signature verification fails.
    f.certValidUntil = kAfterWindow + 1e6;

    std::string reason;
    REQUIRE_FALSE(HandshakeProtocol::verifyPeerHandshakeFields(
            &cryptoProduction(), fx.ca.getCaPublicDer(), f,
            /*stage=*/10, /*currentTime=*/kAfterWindow, &reason));
    REQUIRE(reason == "ca_sig_invalid");
}

// ──────────────────────────────────────────────────────────────
// FakeClock integration: the verifier's `currentTime` is the
// value FakeClock returns. Advancing the clock past the window
// changes the verdict from pass to fail without reconstructing
// anything else.
// ──────────────────────────────────────────────────────────────
TEST_CASE("Cert expiry: FakeClock driven verdict flips when clock crosses validUntil",
          "[cert][expiry][clock]")
{
    ExpiryFixture fx;
    fx.provision("ALICE", kWindowOpens, kWindowCloses);
    auto f = fx.buildFields("BOB", "X25_PUB", "KYBER_PUB", /*stage=*/10);

    FakeClock clock(kInsideWindow);
    REQUIRE(HandshakeProtocol::verifyPeerHandshakeFields(
            &cryptoProduction(), fx.ca.getCaPublicDer(), f,
            /*stage=*/10, clock.now(), nullptr));

    // Jump past the window. Nothing on the wire changed, but
    // the verifier's verdict flips because the clock advanced.
    clock.set(kAfterWindow);
    std::string reason;
    REQUIRE_FALSE(HandshakeProtocol::verifyPeerHandshakeFields(
            &cryptoProduction(), fx.ca.getCaPublicDer(), f,
            /*stage=*/10, clock.now(), &reason));
    REQUIRE(reason == "cert_expired");
}

// ──────────────────────────────────────────────────────────────
// Zero-duration window: validFrom == validUntil — the cert is
// valid only at a single instant. Passes at t==window, fails
// everywhere else. Edge case for off-by-one in the comparison.
// ──────────────────────────────────────────────────────────────
TEST_CASE("Cert expiry: zero-duration window accepts only at the exact instant",
          "[cert][expiry][degenerate]")
{
    ExpiryFixture fx;
    const double kInstant = 500.0;
    fx.provision("V1", kInstant, kInstant);
    REQUIRE(fx.ca.verifyCertificate(fx.cert, kInstant));
    REQUIRE_FALSE(fx.ca.verifyCertificate(fx.cert, kInstant - 1e-9));
    REQUIRE_FALSE(fx.ca.verifyCertificate(fx.cert, kInstant + 1e-9));
}

// ──────────────────────────────────────────────────────────────
// Inverted window: validFrom > validUntil — the cert has no
// valid instant. Must reject at every possible time, including
// at both boundaries and anywhere in between. A CA that issues
// such a cert is buggy, but the verifier must still refuse it.
// ──────────────────────────────────────────────────────────────
TEST_CASE("Cert expiry: inverted window always rejects",
          "[cert][expiry][inverted]")
{
    ExpiryFixture fx;
    fx.provision("V1", /*validFrom=*/900.0, /*validUntil=*/100.0);

    REQUIRE_FALSE(fx.ca.verifyCertificate(fx.cert, 50.0));    // before both
    REQUIRE_FALSE(fx.ca.verifyCertificate(fx.cert, 100.0));   // at validUntil
    REQUIRE_FALSE(fx.ca.verifyCertificate(fx.cert, 500.0));   // between the two
    REQUIRE_FALSE(fx.ca.verifyCertificate(fx.cert, 900.0));   // at validFrom
    REQUIRE_FALSE(fx.ca.verifyCertificate(fx.cert, 1000.0));  // after both
}
