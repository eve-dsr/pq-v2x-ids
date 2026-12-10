// ============================================================
// SimulatedCA tests — issue, verify, revoke flows.
//
// SimulatedCA generates a fresh ECDSA P-256 key on construction
// (no persistence) and signs the canonical `buildCaSigInput`
// layout (subjectId || publicKeyDer || validFrom || validUntil
// || l2Address || sspBitmask) with that key. Tests cover the
// happy path plus tampering, expiry, revocation, impersonation,
// and — Phase 3 — the new fields the signature now covers.
// ============================================================

#include "catch2/catch.hpp"
#include "crypto/CryptoEngine.h"
#include "crypto/SimulatedCA.h"
#include "security/PsidSsp.h"

#include <openssl/evp.h>

namespace {

// Helper: a vehicle's identity bundle.
struct Vehicle {
    EVP_PKEY* key = nullptr;
    std::vector<unsigned char> pubDer;
    explicit Vehicle() {
        key = CryptoEngine::generateECDSAKeyPair();
        pubDer = CryptoEngine::getECDSAPublicKeyDer(key);
    }
    ~Vehicle() { if (key) EVP_PKEY_free(key); }
    Vehicle(const Vehicle&) = delete;
    Vehicle& operator=(const Vehicle&) = delete;
};

// A deterministic L2 and the default Phase 3 SSP bitmask for
// the pre-existing tests that do not care about the values.
// New tests for Phase 3 features pass their own.
constexpr long     kTestL2  = 0x10;
constexpr uint32_t kTestSsp = ioav::security::SSP_DEFAULT_VEHICLE;

} // namespace

TEST_CASE("CA initializes with a non-empty DER public key", "[ca][init]") {
    SimulatedCA ca;
    REQUIRE_FALSE(ca.getCaPublicDer().empty());
    REQUIRE(ca.issuedCount() == 0);
    REQUIRE(ca.revokedCount() == 0);
}

TEST_CASE("CA issues a certificate that verifies inside its validity window", "[ca][issue]") {
    SimulatedCA ca;
    Vehicle v;
    auto cert = ca.issueCertificate("V1", v.pubDer, 0.0, 1000.0, kTestL2, kTestSsp);

    REQUIRE(cert.subjectId == "V1");
    REQUIRE(cert.publicKeyDer == v.pubDer);
    REQUIRE_FALSE(cert.caSignature.empty());
    REQUIRE(cert.l2Address  == kTestL2);
    REQUIRE(cert.sspBitmask == kTestSsp);
    REQUIRE(ca.issuedCount() == 1);

    REQUIRE(ca.verifyCertificate(cert, 100.0));
}

TEST_CASE("CA rejects a certificate before validFrom", "[ca][validity]") {
    SimulatedCA ca;
    Vehicle v;
    auto cert = ca.issueCertificate("V1", v.pubDer, 50.0, 1000.0, kTestL2, kTestSsp);
    REQUIRE_FALSE(ca.verifyCertificate(cert, 49.9));
}

TEST_CASE("CA rejects a certificate after validUntil", "[ca][validity]") {
    SimulatedCA ca;
    Vehicle v;
    auto cert = ca.issueCertificate("V1", v.pubDer, 0.0, 100.0, kTestL2, kTestSsp);
    REQUIRE_FALSE(ca.verifyCertificate(cert, 100.1));
}

TEST_CASE("CA rejects a certificate after revocation", "[ca][revoke]") {
    SimulatedCA ca;
    Vehicle v;
    auto cert = ca.issueCertificate("BADGUY", v.pubDer, 0.0, 1000.0, kTestL2, kTestSsp);
    REQUIRE(ca.verifyCertificate(cert, 50.0));

    ca.revokeCertificate("BADGUY");
    REQUIRE(ca.isRevoked("BADGUY"));
    REQUIRE(ca.revokedCount() == 1);
    REQUIRE_FALSE(ca.verifyCertificate(cert, 50.0));
}

TEST_CASE("CA detects subject-id tampering on the certificate", "[ca][tamper]") {
    SimulatedCA ca;
    Vehicle v;
    auto cert = ca.issueCertificate("V1", v.pubDer, 0.0, 1000.0, kTestL2, kTestSsp);

    Certificate forged = cert;
    forged.subjectId = "ATTACKER";
    REQUIRE_FALSE(ca.verifyCertificate(forged, 50.0));
}

TEST_CASE("CA detects public-key tampering on the certificate", "[ca][tamper]") {
    SimulatedCA ca;
    Vehicle v;
    Vehicle attacker;
    auto cert = ca.issueCertificate("V1", v.pubDer, 0.0, 1000.0, kTestL2, kTestSsp);

    Certificate forged = cert;
    forged.publicKeyDer = attacker.pubDer;  // try to swap in attacker's pub key
    REQUIRE_FALSE(ca.verifyCertificate(forged, 50.0));
}

TEST_CASE("CA detects signature tampering", "[ca][tamper]") {
    SimulatedCA ca;
    Vehicle v;
    auto cert = ca.issueCertificate("V1", v.pubDer, 0.0, 1000.0, kTestL2, kTestSsp);

    Certificate forged = cert;
    forged.caSignature[0] ^= 0xFF;
    REQUIRE_FALSE(ca.verifyCertificate(forged, 50.0));
}

TEST_CASE("Two CAs do not accept each other's certificates", "[ca][isolation]") {
    SimulatedCA ca1;
    SimulatedCA ca2;
    Vehicle v;
    auto cert1 = ca1.issueCertificate("V1", v.pubDer, 0.0, 1000.0, kTestL2, kTestSsp);

    REQUIRE(ca1.verifyCertificate(cert1, 50.0));
    REQUIRE_FALSE(ca2.verifyCertificate(cert1, 50.0));
}

TEST_CASE("CA can issue many certificates and the count tracks correctly", "[ca][bulk]") {
    SimulatedCA ca;
    constexpr int N = 20;
    std::vector<std::unique_ptr<Vehicle>> fleet;
    for (int i = 0; i < N; ++i) {
        fleet.push_back(std::make_unique<Vehicle>());
        std::string id = "V" + std::to_string(i);
        auto cert = ca.issueCertificate(id, fleet.back()->pubDer, 0.0, 1000.0,
                                         static_cast<long>(0x100 + i), kTestSsp);
        REQUIRE(ca.verifyCertificate(cert, 50.0));
    }
    REQUIRE(ca.issuedCount() == N);
}

TEST_CASE("Revoking one subject does not invalidate others", "[ca][revoke]") {
    SimulatedCA ca;
    Vehicle v1, v2;
    auto c1 = ca.issueCertificate("V1", v1.pubDer, 0.0, 1000.0, 0x10, kTestSsp);
    auto c2 = ca.issueCertificate("V2", v2.pubDer, 0.0, 1000.0, 0x20, kTestSsp);
    ca.revokeCertificate("V1");
    REQUIRE_FALSE(ca.verifyCertificate(c1, 50.0));
    REQUIRE(ca.verifyCertificate(c2, 50.0));
}

TEST_CASE("CA signature covers validity window (Phase 3 Step 2)",
          "[ca][tamper][phase3]") {
    SimulatedCA ca;
    Vehicle v;
    auto cert = ca.issueCertificate("V1", v.pubDer, 0.0, 1000.0, kTestL2, kTestSsp);
    REQUIRE(ca.verifyCertificate(cert, 500.0));

    // An attacker flips validUntil in-memory to extend the cert
    // beyond its real expiry. The CA signature was computed over
    // the original value so verification must fail.
    Certificate forged = cert;
    forged.validUntil = 1'000'000.0;
    REQUIRE_FALSE(ca.verifyCertificate(forged, 500.0));

    // Same for validFrom — shifting it forward or backward
    // invalidates the signature regardless of the current time.
    forged = cert;
    forged.validFrom = -1.0;
    REQUIRE_FALSE(ca.verifyCertificate(forged, 500.0));
}

TEST_CASE("CA signature covers l2Address (Phase 3 Step 3)",
          "[ca][tamper][phase3]") {
    SimulatedCA ca;
    Vehicle v;
    auto cert = ca.issueCertificate("V1", v.pubDer, 0.0, 1000.0, 0x10, kTestSsp);
    REQUIRE(ca.verifyCertificate(cert, 500.0));

    Certificate forged = cert;
    forged.l2Address = 0x20;  // attacker rebinds to their own MAC
    REQUIRE_FALSE(ca.verifyCertificate(forged, 500.0));
}

TEST_CASE("CA signature covers sspBitmask (Phase 3 Step 5)",
          "[ca][tamper][phase3]") {
    SimulatedCA ca;
    Vehicle v;
    auto cert = ca.issueCertificate("V1", v.pubDer, 0.0, 1000.0, kTestL2,
                                     ioav::security::SSP_TELEMETRY_SEND);
    REQUIRE(ca.verifyCertificate(cert, 500.0));

    // Attacker escalates permissions by flipping the WITNESS
    // bit in the in-memory cert. Signature must catch it.
    Certificate forged = cert;
    forged.sspBitmask |= ioav::security::SSP_WITNESS_REPORT;
    REQUIRE_FALSE(ca.verifyCertificate(forged, 500.0));
}

TEST_CASE("CA rejects cert with unbound l2 (-1) even if signature is valid",
          "[ca][validity][phase3]") {
    // Phase 3 Step 3 fail-closed guard: if somehow an l2=-1 cert
    // reaches verifyCertificate, it must be rejected. Because
    // -1 passes through buildCaSigInput deterministically we CAN
    // construct a signed -1 cert (buildCaSigInput doesn't check
    // the value), and verifyCertificate is the line of defence.
    SimulatedCA ca;
    Vehicle v;
    auto cert = ca.issueCertificate("V1", v.pubDer, 0.0, 1000.0, -1L, kTestSsp);
    REQUIRE_FALSE(ca.verifyCertificate(cert, 500.0));
}
