// ============================================================
// SecurityContext unit tests — Phase 2 Step 4.
//
// Tests the pure-data surface of SecurityContext: trust set
// management, peer cert cache, counter accessors. The Wsm-
// taking verifyV2VSignature and verifyPeerHandshake methods
// live in SecurityContext.cc (production only) and are
// already covered end-to-end by `test_v2v_auth.cc` +
// `test_v2i_pop.cc`. This file exercises the NEW surface
// area added by the extraction.
// ============================================================

#include "catch2/catch.hpp"
#include "identity/VehicleIdentity.h"
#include "security/SecurityContext.h"
#include "crypto/CryptoEngine.h"
#include "crypto/ICryptoEngine.h"
#include "time/Clock.h"
#include "tls/HandshakeProtocol.h"

#include <string>
#include <vector>

// Phase 3 Step 2: SecurityContext now takes a Clock* in its ctor.
// Every test constructs a FakeClock start=1000s. The absolute
// value doesn't matter for tests that don't exercise the cert
// validity window (they set caPublicDer to garbage and expect
// a crypto-failure reason), but it does need to be non-zero so
// that any accidental expiry check against a default-constructed
// Certificate (validFrom=0, validUntil=0) fails rather than
// silently passing — this guards against a regression where the
// verifier forgets to gate on the window.
static constexpr double kTestClockStart = 1000.0;
static constexpr long   kTestL2         = 0x10;

// ──────────────────────────────────────────────────────────────
// Trust sets
// ──────────────────────────────────────────────────────────────

TEST_CASE("SecurityContext: markTrusted / markUntrusted are mutually exclusive",
          "[security][trust]") {
    VehicleIdentity id;
    id.initialize(&cryptoProduction(), "V1", kTestL2);
    ioav::time::FakeClock clock(kTestClockStart);
    SecurityContext sec(&cryptoProduction(), &id, &clock);

    REQUIRE_FALSE(sec.isTrusted("V2"));
    REQUIRE_FALSE(sec.isUntrusted("V2"));

    sec.markTrusted("V2");
    REQUIRE(sec.isTrusted("V2"));
    REQUIRE_FALSE(sec.isUntrusted("V2"));

    // Demoting to untrusted must remove from trusted.
    sec.markUntrusted("V2");
    REQUIRE_FALSE(sec.isTrusted("V2"));
    REQUIRE(sec.isUntrusted("V2"));

    // Re-promoting removes the untrusted flag.
    sec.markTrusted("V2");
    REQUIRE(sec.isTrusted("V2"));
    REQUIRE_FALSE(sec.isUntrusted("V2"));
}

TEST_CASE("SecurityContext: multiple peers tracked independently",
          "[security][trust]") {
    VehicleIdentity id;
    id.initialize(&cryptoProduction(), "V1", kTestL2);
    ioav::time::FakeClock clock(kTestClockStart);
    SecurityContext sec(&cryptoProduction(), &id, &clock);

    sec.markTrusted("V2");
    sec.markTrusted("V3");
    sec.markUntrusted("V4");

    REQUIRE(sec.isTrusted("V2"));
    REQUIRE(sec.isTrusted("V3"));
    REQUIRE(sec.isUntrusted("V4"));
    REQUIRE_FALSE(sec.isTrusted("V4"));
    REQUIRE_FALSE(sec.isUntrusted("V2"));
}

// ──────────────────────────────────────────────────────────────
// Peer cert cache
// ──────────────────────────────────────────────────────────────

TEST_CASE("SecurityContext: storePeerCert + haveCertFor + peerCert round-trip",
          "[security][cert][cache]") {
    VehicleIdentity id;
    id.initialize(&cryptoProduction(), "V1", kTestL2);
    ioav::time::FakeClock clock(kTestClockStart);
    SecurityContext sec(&cryptoProduction(), &id, &clock);

    REQUIRE_FALSE(sec.haveCertFor("V2"));

    std::vector<unsigned char> certBytes(91, 0xAB);
    sec.storePeerCert("V2", certBytes);

    REQUIRE(sec.haveCertFor("V2"));
    REQUIRE(sec.peerCert("V2") == certBytes);
}

TEST_CASE("SecurityContext: peerCerts() read-only view",
          "[security][cert][cache]") {
    VehicleIdentity id;
    id.initialize(&cryptoProduction(), "V1", kTestL2);
    ioav::time::FakeClock clock(kTestClockStart);
    SecurityContext sec(&cryptoProduction(), &id, &clock);

    sec.storePeerCert("V2", std::vector<unsigned char>(91, 0xAB));
    sec.storePeerCert("V3", std::vector<unsigned char>(91, 0xCD));

    const auto& view = sec.peerCerts();
    REQUIRE(view.size() == 2);
    REQUIRE(view.at("V2").size() == 91);
    REQUIRE(view.at("V3").size() == 91);
    REQUIRE(view.at("V2")[0] == 0xAB);
    REQUIRE(view.at("V3")[0] == 0xCD);
}

// ──────────────────────────────────────────────────────────────
// Counters
// ──────────────────────────────────────────────────────────────

TEST_CASE("SecurityContext: counters start at zero and increment monotonically",
          "[security][counters]") {
    VehicleIdentity id;
    id.initialize(&cryptoProduction(), "V1", kTestL2);
    ioav::time::FakeClock clock(kTestClockStart);
    SecurityContext sec(&cryptoProduction(), &id, &clock);

    REQUIRE(sec.verifiedCount() == 0);
    REQUIRE(sec.rejectedCount() == 0);
    REQUIRE(sec.unauthCount()   == 0);

    for (int i = 0; i < 5; ++i) sec.incVerified();
    for (int i = 0; i < 3; ++i) sec.incRejected();
    for (int i = 0; i < 2; ++i) sec.incUnauth();

    REQUIRE(sec.verifiedCount() == 5);
    REQUIRE(sec.rejectedCount() == 3);
    REQUIRE(sec.unauthCount()   == 2);
}

// ──────────────────────────────────────────────────────────────
// Identity binding
// ──────────────────────────────────────────────────────────────

TEST_CASE("SecurityContext: identity() returns the bound VehicleIdentity",
          "[security][identity]") {
    VehicleIdentity id;
    id.initialize(&cryptoProduction(), "V1", kTestL2);
    id.setCaPublicDer(std::vector<unsigned char>(91, 0xFF));

    ioav::time::FakeClock clock(kTestClockStart);
    SecurityContext sec(&cryptoProduction(), &id, &clock);
    REQUIRE(sec.identity().vid() == "V1");
    REQUIRE(sec.identity().caPublicDer().size() == 91);
    REQUIRE(sec.crypto() == &cryptoProduction());
}

TEST_CASE("SecurityContext: mutableIdentity() allows late-bound CA data",
          "[security][identity][enrollment]") {
    VehicleIdentity id;
    id.initialize(&cryptoProduction(), "V1", kTestL2);
    ioav::time::FakeClock clock(kTestClockStart);
    SecurityContext sec(&cryptoProduction(), &id, &clock);

    REQUIRE_FALSE(sec.identity().isEnrolled());

    // Simulate what IoavApp does when SERVER_HELLO arrives.
    sec.mutableIdentity().setCaAttestation(std::vector<unsigned char>(71, 0x11));
    sec.mutableIdentity().setCaPublicDer(std::vector<unsigned char>(91, 0x22));
    REQUIRE(sec.identity().isEnrolled());
}

// ──────────────────────────────────────────────────────────────
// verifyPeerHandshakeFields forwarder
// ──────────────────────────────────────────────────────────────

TEST_CASE("SecurityContext: verifyPeerHandshakeFields rejects unenrolled identity",
          "[security][handshake][no-enrollment]") {
    VehicleIdentity id;
    id.initialize(&cryptoProduction(), "V1", kTestL2);
    // NOT enrolled — caPublicDer is empty. Any verify call
    // must fail with "no_ca_pub".
    ioav::time::FakeClock clock(kTestClockStart);
    SecurityContext sec(&cryptoProduction(), &id, &clock);

    HandshakeProtocol::HandshakeFields fields;
    fields.senderVid = "V2";
    fields.peerVid   = "V1";
    std::string reason;
    bool ok = sec.verifyPeerHandshakeFields(fields, 10, &reason);
    REQUIRE_FALSE(ok);
    REQUIRE(reason == "no_ca_pub");
}

TEST_CASE("SecurityContext: verifyPeerHandshakeFields delegates to HandshakeProtocol",
          "[security][handshake][delegate]") {
    // Populate caPublicDer with garbage so the delegate returns
    // false — we're testing the FORWARDING, not the crypto.
    VehicleIdentity id;
    id.initialize(&cryptoProduction(), "V1", kTestL2);
    id.setCaPublicDer(std::vector<unsigned char>(10, 0xAB));
    ioav::time::FakeClock clock(kTestClockStart);
    SecurityContext sec(&cryptoProduction(), &id, &clock);

    HandshakeProtocol::HandshakeFields fields;
    fields.senderVid       = "V2";
    fields.peerVid         = "V1";
    fields.certB64         = "notvalidbase64";
    fields.caSigB64        = "notvalidbase64";
    fields.handshakeSigB64 = "notvalidbase64";

    std::string reason;
    bool ok = sec.verifyPeerHandshakeFields(fields, 10, &reason);
    REQUIRE_FALSE(ok);
    // Some failure code bubbled up from the delegate. We don't
    // care which one — we only care that the forwarding wired
    // the CA pubkey through correctly (it's non-empty → the
    // delegate went past the no_ca_pub early-return).
    REQUIRE(reason != "no_ca_pub");
}
