// ============================================================
// TlsHandshakeManager unit tests — Phase 2 Step 6.
//
// Pure-state-ownership tests. The 400-line state-machine
// logic stays in IoavApp (see TlsHandshakeManager.h rationale)
// so this test file covers the map/set/counter management,
// NOT the handshake semantics. The handshake semantics are
// already pinned by:
//   • test_v2v_auth.cc       (V2V CA + POP gates)
//   • test_v2i_pop.cc        (V2I POP)
//   • test_mock_crypto.cc    (TlsHybridEngine end-to-end)
//   • test_crypto_result.cc  (Checked API happy + error paths)
// ============================================================

#include "catch2/catch.hpp"
#include "tls/TlsHandshakeManager.h"
#include "tls/TlsSession.h"

#include <string>

TEST_CASE("TlsHandshakeManager: v2iSession accessor returns mutable reference",
          "[tls-mgr][v2i]") {
    TlsHandshakeManager mgr;
    TlsSession& session = mgr.v2iSession();
    session.state = TLSState::KEY_DERIVED;
    REQUIRE(mgr.v2iSession().state == TLSState::KEY_DERIVED);
}

TEST_CASE("TlsHandshakeManager: hasV2VSession is false before first access",
          "[tls-mgr][v2v][state]") {
    TlsHandshakeManager mgr;
    REQUIRE_FALSE(mgr.hasV2VSession("V2"));
}

TEST_CASE("TlsHandshakeManager: v2vSession(vid) auto-creates on access",
          "[tls-mgr][v2v][state]") {
    TlsHandshakeManager mgr;
    TlsSession& ts = mgr.v2vSession("V2");
    ts.state = TLSState::ESTABLISHED;

    REQUIRE(mgr.hasV2VSession("V2"));
    REQUIRE(mgr.v2vSession("V2").state == TLSState::ESTABLISHED);
    REQUIRE(mgr.v2vSessions().size() == 1);
}

TEST_CASE("TlsHandshakeManager: eraseV2VSession removes the entry",
          "[tls-mgr][v2v][state]") {
    TlsHandshakeManager mgr;
    mgr.v2vSession("V2").state = TLSState::KEY_DERIVED;
    mgr.v2vSession("V3").state = TLSState::ESTABLISHED;
    REQUIRE(mgr.v2vSessions().size() == 2);

    mgr.eraseV2VSession("V2");
    REQUIRE_FALSE(mgr.hasV2VSession("V2"));
    REQUIRE(mgr.hasV2VSession("V3"));
    REQUIRE(mgr.v2vSessions().size() == 1);
}

TEST_CASE("TlsHandshakeManager: V2V initiator map is per-peer",
          "[tls-mgr][v2v][initiator]") {
    TlsHandshakeManager mgr;
    mgr.setV2VInitiator("V2", true);
    mgr.setV2VInitiator("V3", false);
    REQUIRE(mgr.v2vIsInitiator("V2"));
    REQUIRE_FALSE(mgr.v2vIsInitiator("V3"));
    // Default for never-seen peer is false.
    REQUIRE_FALSE(mgr.v2vIsInitiator("V4"));
}

TEST_CASE("TlsHandshakeManager: v2vHelloSent set tracks outbound hellos",
          "[tls-mgr][v2v][hello]") {
    TlsHandshakeManager mgr;
    REQUIRE_FALSE(mgr.v2vHelloWasSent("V2"));

    mgr.markV2VHelloSent("V2");
    mgr.markV2VHelloSent("V3");
    REQUIRE(mgr.v2vHelloWasSent("V2"));
    REQUIRE(mgr.v2vHelloWasSent("V3"));
    REQUIRE(mgr.v2vHelloSentSet().size() == 2);

    mgr.clearV2VHelloSent("V2");
    REQUIRE_FALSE(mgr.v2vHelloWasSent("V2"));
    REQUIRE(mgr.v2vHelloWasSent("V3"));
}

TEST_CASE("TlsHandshakeManager: counters start at zero and increment",
          "[tls-mgr][counters]") {
    TlsHandshakeManager mgr;
    REQUIRE(mgr.handshakeFailedCount() == 0);
    REQUIRE(mgr.v2vRejectedBadCryptoCount() == 0);
    REQUIRE(mgr.v2vKeysExchangedCount() == 0);

    for (int i = 0; i < 3; ++i) mgr.incHandshakeFailed();
    for (int i = 0; i < 5; ++i) mgr.incV2VRejectedBadCrypto();
    for (int i = 0; i < 7; ++i) mgr.incV2VKeysExchanged();

    REQUIRE(mgr.handshakeFailedCount() == 3);
    REQUIRE(mgr.v2vRejectedBadCryptoCount() == 5);
    REQUIRE(mgr.v2vKeysExchangedCount() == 7);
}

TEST_CASE("TlsHandshakeManager: engine() returns the embedded TlsHybridEngine",
          "[tls-mgr][engine]") {
    TlsHandshakeManager mgr;
    TlsHybridEngine& engine = mgr.engine();
    // Sanity: can call a method on the engine without crashing.
    TlsSession ts;
    engine.generateKeyPairs(ts);
    REQUIRE(ts.x25519Public.size() == 32);
    REQUIRE(ts.kyberPublic.size()  == 1184);  // ML-KEM-768
}
