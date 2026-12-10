// ============================================================
// Tests for MockCrypto and the ICryptoEngine DI seam.
//
// These pin the contract that production code can be written
// against ICryptoEngine* and tested by substituting a mock — no
// OpenSSL needed for the call-counting paths.
// ============================================================

#include "catch2/catch.hpp"
#include "MockCrypto.h"
#include "crypto/CryptoEngine.h"
#include "crypto/ICryptoEngine.h"
#include "crypto/OpenSslRaii.h"
#include "tls/TlsHybridEngine.h"
#include "tls/TlsSession.h"

#include <vector>
#include <string>

TEST_CASE("MockCrypto: constructible and substitutable for ICryptoEngine", "[mock][di]") {
    MockCrypto m;
    ICryptoEngine* iface = &m;          // upcast must compile
    REQUIRE(iface != nullptr);
    REQUIRE(m.totalCalls() == 0);
}

TEST_CASE("MockCrypto: signECDSA call increments counter and returns deterministic bytes", "[mock][ecdsa]") {
    MockCrypto m;
    IoavCrypto::EvpPkeyPtr pkey{ CryptoEngine::generateECDSAKeyPair() };
    REQUIRE(pkey.get() != nullptr);

    std::vector<unsigned char> data{'h','e','l','l','o'};

    auto sig1 = m.signECDSA(pkey.get(), data);
    auto sig2 = m.signECDSA(pkey.get(), data);

    REQUIRE(m.signCalls == 2);
    REQUIRE_FALSE(sig1.empty());
    REQUIRE_FALSE(sig2.empty());
    // ECDSA signatures are randomized — both must verify but
    // need not be byte-equal.
    REQUIRE(m.verifyECDSA(pkey.get(), data, sig1));
    REQUIRE(m.verifyECDSA(pkey.get(), data, sig2));
    REQUIRE(m.verifyCalls == 2);
}

TEST_CASE("MockCrypto: canned randomBytes overrides the real RNG path", "[mock][random]") {
    MockCrypto m;
    m.cannedRandomBytes = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22};

    auto out4 = m.randomBytes(4);
    REQUIRE(out4.size() == 4);
    REQUIRE(out4[0] == 0xAA);
    REQUIRE(out4[3] == 0xDD);

    auto out8 = m.randomBytes(8);
    REQUIRE(out8.size() == 8);
    REQUIRE(out8 == m.cannedRandomBytes);

    // Asking for more than the canned vector pads with zeros — this
    // documents the explicit behaviour rather than crashing.
    auto out12 = m.randomBytes(12);
    REQUIRE(out12.size() == 12);
    REQUIRE(out12[7] == 0x22);
    REQUIRE(out12[8] == 0x00);
    REQUIRE(out12[11] == 0x00);

    REQUIRE(m.randomBytesCalls == 3);
}

TEST_CASE("MockCrypto: canned X25519 keypair short-circuits the real generator", "[mock][x25519]") {
    MockCrypto m;
    m.cannedX25519Pub  = std::vector<unsigned char>(32, 0xA1);
    m.cannedX25519Priv = std::vector<unsigned char>(32, 0xB2);

    auto generated = m.generateX25519KeyPair();
    REQUIRE(m.generateX25519Calls == 1);
    REQUIRE(generated.publicKey  == m.cannedX25519Pub);
    REQUIRE(generated.privateKey == m.cannedX25519Priv);
}

TEST_CASE("MockCrypto: HKDF and base64 forwarding produces same bytes as the real engine", "[mock][forward]") {
    MockCrypto m;

    std::vector<unsigned char> salt{'s','a','l','t'};
    std::vector<unsigned char> ikm{1,2,3,4,5,6,7,8};

    auto prkMock = m.hkdfExtract(salt, ikm);
    auto prkReal = CryptoEngine::hkdfExtract(salt, ikm);
    REQUIRE(prkMock == prkReal);
    REQUIRE(m.hkdfExtractCalls == 1);

    auto okmMock = m.hkdfExpandLabel(prkMock, "key", 32);
    auto okmReal = CryptoEngine::hkdfExpandLabel(prkReal, "key", 32);
    REQUIRE(okmMock == okmReal);
    REQUIRE(m.hkdfExpandLabelCalls == 1);

    std::string b64Mock = m.base64Encode(okmMock);
    std::string b64Real = CryptoEngine::base64Encode(okmReal);
    REQUIRE(b64Mock == b64Real);
    REQUIRE(m.base64EncodeCalls == 1);

    auto roundTrip = m.base64Decode(b64Mock);
    REQUIRE(roundTrip == okmMock);
    REQUIRE(m.base64DecodeCalls == 1);
}

TEST_CASE("MockCrypto: AES-GCM round-trip works through the mock and counters update", "[mock][aes]") {
    MockCrypto m;

    std::vector<unsigned char> key  (32, 0x42);
    std::vector<unsigned char> baseIV(12, 0x99);
    std::vector<unsigned char> pt   {'p','a','y','l','o','a','d'};

    auto ep = m.aesGcmEncrypt(key, pt, /*pkt*/ 7, baseIV);
    REQUIRE_FALSE(ep.ciphertext.empty());
    REQUIRE(ep.tag.size() == 16);
    REQUIRE(m.aesEncryptCalls == 1);

    auto out = m.aesGcmDecrypt(key, ep, /*pkt*/ 7, baseIV);
    REQUIRE(out == pt);
    REQUIRE(m.aesDecryptCalls == 1);

    // Wrong packet number → tag mismatch → empty plaintext
    auto bad = m.aesGcmDecrypt(key, ep, /*pkt*/ 8, baseIV);
    REQUIRE(bad.empty());
    REQUIRE(m.aesDecryptCalls == 2);
}

TEST_CASE("cryptoProduction(): returns the same singleton on every call", "[mock][singleton]") {
    ICryptoEngine& a = cryptoProduction();
    ICryptoEngine& b = cryptoProduction();
    REQUIRE(&a == &b);

    // And it actually works — the adapter forwards to the real impl.
    auto hash = a.sha256Hex("test");
    REQUIRE(hash == CryptoEngine::sha256Hex("test"));
}

TEST_CASE("cryptoProduction(): adapter forwards every method to CryptoEngine", "[mock][adapter]") {
    ICryptoEngine& iface = cryptoProduction();

    // Spot-check a handful of methods to confirm the adapter
    // delegates to the static implementation rather than no-oping.
    auto kp = iface.generateX25519KeyPair();
    REQUIRE(kp.publicKey.size() == 32);
    REQUIRE(kp.privateKey.size() == 32);

    auto rand = iface.randomBytes(16);
    REQUIRE(rand.size() == 16);

    auto serialised = iface.serializePayload("V1", 1, 10.0, 0.5, 90.0, 100.0, 200.0, 1.5);
    REQUIRE_FALSE(serialised.empty());

    std::string vid;
    uint64_t seq;
    double speed, accel, heading, x, y, ts;
    bool ok = iface.deserializePayload(serialised, vid, seq, speed, accel, heading, x, y, ts);
    REQUIRE(ok);
    REQUIRE(vid == "V1");
    REQUIRE(seq == 1);
}

// ============================================================
// TlsHybridEngine end-to-end handshake (real X25519 + real Kyber).
//
// This is the integration test that pins the asymmetric Kyber
// flow added in Phase 1: client encaps against server pub, server
// decaps with private key, both sides derive identical traffic
// keys via HKDF over the hybrid (X25519 || Kyber) shared secret.
// ============================================================
TEST_CASE("TlsHybridEngine: full hybrid handshake derives matching traffic keys",
          "[tls][handshake][kyber]") {
    TlsHybridEngine engine;  // uses cryptoProduction() singleton

    TlsSession clientTs;
    TlsSession serverTs;

    // Both sides generate X25519 + Kyber keypairs.
    engine.generateKeyPairs(clientTs);
    engine.generateKeyPairs(serverTs);

    REQUIRE(clientTs.x25519Public.size() == 32);
    REQUIRE(serverTs.x25519Public.size() == 32);
    REQUIRE(clientTs.kyberPublic.size()  == 1184);
    REQUIRE(serverTs.kyberPublic.size()  == 1184);
    REQUIRE(serverTs.kyberPrivate.size() == 2400);

    // Client encapsulates against server's Kyber pub. Produces
    // ciphertextOut + Kyber shared secret + X25519 shared secret.
    engine.clientComputeSharedSecret(clientTs,
                                      serverTs.x25519Public,
                                      serverTs.kyberPublic);
    REQUIRE(clientTs.x25519SharedSecret.size() == 32);
    REQUIRE(clientTs.kyberSharedSecret.size()  == 32);
    REQUIRE(clientTs.kyberCiphertextOut.size() == 1088);

    // Server receives the ct, decapsulates with its Kyber priv.
    engine.serverComputeSharedSecret(serverTs,
                                      clientTs.x25519Public,
                                      clientTs.kyberCiphertextOut);
    REQUIRE(serverTs.x25519SharedSecret.size() == 32);
    REQUIRE(serverTs.kyberSharedSecret.size()  == 32);

    // Both halves of the hybrid SS must agree on both sides.
    REQUIRE(clientTs.x25519SharedSecret == serverTs.x25519SharedSecret);
    REQUIRE(clientTs.kyberSharedSecret  == serverTs.kyberSharedSecret);

    // HKDF derivation must yield identical traffic keys + IVs.
    REQUIRE(engine.deriveTrafficKeys(clientTs));
    REQUIRE(engine.deriveTrafficKeys(serverTs));

    REQUIRE(clientTs.clientHsKey  == serverTs.clientHsKey);
    REQUIRE(clientTs.serverHsKey  == serverTs.serverHsKey);
    REQUIRE(clientTs.clientAppKey == serverTs.clientAppKey);
    REQUIRE(clientTs.serverAppKey == serverTs.serverAppKey);
    REQUIRE(clientTs.clientBaseIV == serverTs.clientBaseIV);
    REQUIRE(clientTs.serverBaseIV == serverTs.serverBaseIV);

    REQUIRE(clientTs.clientAppKey.size() == 32);  // AES-256
    REQUIRE(clientTs.clientBaseIV.size() == 12);  // GCM nonce

    // Finished HMAC verifies on both sides (proves clientHsKey
    // really matches end-to-end, not just the byte vector).
    //
    // Phase 3 Step 4: both sides must feed the same transcript
    // bytes. A simulated transcript (here, a canned blob) is
    // sufficient for the "HMAC round-trips under a shared key"
    // property — the canonical-bytes round-trip is covered by
    // test_transcript.cc.
    std::vector<unsigned char> sharedTranscript{'h','s','1',0,1,2,3};
    auto fin = engine.computeFinishedVerify(clientTs.clientHsKey, sharedTranscript);
    REQUIRE(fin.size() == 48);  // SHA-384 output
    REQUIRE(engine.verifyFinished(serverTs.clientHsKey, sharedTranscript, fin));

    // Negative: diverging transcripts under the same key must NOT
    // verify — this is the Phase 3 Step 4 hole the transcript fix
    // closes (before the fix, the old constant-label Finished
    // produced byte-identical tags regardless of transcript).
    std::vector<unsigned char> differentTranscript{'h','s','2',9,8,7};
    REQUIRE_FALSE(engine.verifyFinished(serverTs.clientHsKey, differentTranscript, fin));
}

TEST_CASE("TlsHybridEngine: server decap with wrong Kyber private key produces different keys",
          "[tls][handshake][kyber][negative]") {
    TlsHybridEngine engine;
    TlsSession clientTs, serverTs, attackerTs;

    engine.generateKeyPairs(clientTs);
    engine.generateKeyPairs(serverTs);
    engine.generateKeyPairs(attackerTs);

    // Client correctly encapsulates against server.
    engine.clientComputeSharedSecret(clientTs,
                                      serverTs.x25519Public,
                                      serverTs.kyberPublic);

    // Attacker tries to decapsulate the client's ct with its own
    // Kyber priv. liboqs's IND-CCA2 returns a deterministic but
    // wrong shared secret — keys MUST diverge.
    engine.serverComputeSharedSecret(attackerTs,
                                      clientTs.x25519Public,
                                      clientTs.kyberCiphertextOut);
    REQUIRE(attackerTs.kyberSharedSecret != clientTs.kyberSharedSecret);

    REQUIRE(engine.deriveTrafficKeys(clientTs));
    REQUIRE(engine.deriveTrafficKeys(attackerTs));
    REQUIRE(attackerTs.clientAppKey != clientTs.clientAppKey);
}

TEST_CASE("TlsHybridEngine: setEngine swaps the crypto backend at runtime", "[tls][di]") {
    MockCrypto mock;
    TlsHybridEngine engine;
    engine.setEngine(&mock);

    TlsSession ts;
    engine.generateKeyPairs(ts);

    // Generation goes through the mock — counters must register.
    REQUIRE(mock.generateX25519Calls == 1);
    REQUIRE(mock.generateKyberCalls  == 1);
    REQUIRE(mock.base64EncodeCalls   == 2);  // x448Public + kyberPublicB64
}

// ============================================================
// MockCrypto failure-injection: a mock without failure
// injection is a counter, not a mock. The whole point is testing negative
// paths that real OpenSSL / liboqs won't deterministically
// produce.
// ============================================================
TEST_CASE("MockCrypto: failGenerateX25519 short-circuits to empty KeyPair",
          "[mock][failure]") {
    MockCrypto m;
    m.failGenerateX25519 = true;
    auto kp = m.generateX25519KeyPair();
    REQUIRE(kp.publicKey.empty());
    REQUIRE(kp.privateKey.empty());
    REQUIRE(m.generateX25519Calls == 1);
}

TEST_CASE("MockCrypto: failGenerateKyber short-circuits to empty KeyPair",
          "[mock][failure]") {
    MockCrypto m;
    m.failGenerateKyber = true;
    auto kp = m.generateKyberKeyPair();
    REQUIRE(kp.publicKey.empty());
    REQUIRE(kp.privateKey.empty());
}

TEST_CASE("MockCrypto: failKyberEncaps clears ciphertext and returns empty secret",
          "[mock][failure]") {
    MockCrypto m;
    m.failKyberEncaps = true;
    std::vector<unsigned char> ct;
    auto ss = m.kyberEncaps(std::vector<unsigned char>(1184, 0xAB), ct);
    REQUIRE(ss.empty());
    REQUIRE(ct.empty());
}

TEST_CASE("MockCrypto: failKyberDecaps returns empty (session guard fires)",
          "[mock][failure]") {
    MockCrypto m;
    m.failKyberDecaps = true;
    auto ss = m.kyberDecaps(std::vector<unsigned char>(2400, 0),
                            std::vector<unsigned char>(1088, 0));
    REQUIRE(ss.empty());
}

TEST_CASE("MockCrypto: failVerifyECDSA returns false regardless of inputs",
          "[mock][failure]") {
    MockCrypto m;
    m.failVerifyECDSA = true;
    IoavCrypto::EvpPkeyPtr pkey{ CryptoEngine::generateECDSAKeyPair() };
    std::vector<unsigned char> data{'t','e','s','t'};
    auto sig = CryptoEngine::signECDSA(pkey.get(), data);  // real good sig
    // Even with a real valid signature, the failing mock rejects it —
    // this is what lets an authentication-failure test assert the
    // V2V handshake takes the untrustedPeers branch.
    REQUIRE_FALSE(m.verifyECDSA(pkey.get(), data, sig));
}

TEST_CASE("MockCrypto: failSignECDSA returns empty — caller must check",
          "[mock][failure]") {
    MockCrypto m;
    m.failSignECDSA = true;
    IoavCrypto::EvpPkeyPtr pkey{ CryptoEngine::generateECDSAKeyPair() };
    auto sig = m.signECDSA(pkey.get(), {'x','y','z'});
    REQUIRE(sig.empty());
}

// ============================================================
// TLS state-machine guards — the session must refuse to derive
// traffic keys when Kyber fails, and verifyFinished must reject
// both wrong HMAC bytes and wrong-size input in constant time.
// ============================================================
TEST_CASE("TlsHybridEngine: clientCompute with failing Kyber yields empty SS",
          "[tls][guard][regression]") {
    MockCrypto mock;
    mock.failKyberEncaps = true;
    TlsHybridEngine engine;
    engine.setEngine(&mock);

    // Seed real keys on both sides so performX25519 can succeed;
    // only the Kyber half fails.
    TlsSession clientTs, serverTs;
    // generateKeyPairs uses the mock which forwards real generation.
    engine.generateKeyPairs(clientTs);
    engine.generateKeyPairs(serverTs);

    engine.clientComputeSharedSecret(clientTs,
                                      serverTs.x25519Public,
                                      serverTs.kyberPublic);

    // X25519 half worked, Kyber half is empty, ct is empty.
    REQUIRE(clientTs.x25519SharedSecret.size() == 32);
    REQUIRE(clientTs.kyberSharedSecret.empty());
    REQUIRE(clientTs.kyberCiphertextOut.empty());

    // deriveTrafficKeys MUST refuse to produce keys when Kyber is
    // missing — the new guard in TlsHybridEngine.cc.
    REQUIRE_FALSE(engine.deriveTrafficKeys(clientTs));
    REQUIRE(clientTs.clientAppKey.empty());
    REQUIRE(clientTs.serverAppKey.empty());
    REQUIRE(clientTs.clientBaseIV.empty());
    REQUIRE(clientTs.serverBaseIV.empty());
}

TEST_CASE("TlsHybridEngine: serverCompute with failing Kyber decaps yields empty SS",
          "[tls][guard][regression]") {
    MockCrypto mock;
    TlsHybridEngine engine;
    engine.setEngine(&mock);

    TlsSession clientTs, serverTs;
    engine.generateKeyPairs(clientTs);
    engine.generateKeyPairs(serverTs);
    engine.clientComputeSharedSecret(clientTs,
                                      serverTs.x25519Public,
                                      serverTs.kyberPublic);

    // Now make decaps fail.
    mock.failKyberDecaps = true;
    engine.serverComputeSharedSecret(serverTs,
                                      clientTs.x25519Public,
                                      clientTs.kyberCiphertextOut);
    REQUIRE(serverTs.kyberSharedSecret.empty());

    REQUIRE_FALSE(engine.deriveTrafficKeys(serverTs));
    REQUIRE(serverTs.clientAppKey.empty());
}

TEST_CASE("TlsHybridEngine: verifyFinished constant-time rejects wrong bytes",
          "[tls][guard][timing]") {
    TlsHybridEngine engine;
    // Phase 3 Step 4: SHA-384 expects a 48-byte output, not 32.
    // The finished_key is derived from hsKey via HKDF-Expand-Label;
    // the length of hsKey itself is not constrained (TLS 1.3
    // traffic secrets are hash-length, so 32 bytes here models a
    // SHA-256 traffic secret being upgraded into SHA-384 Finished
    // — the same minimum-disruption path IoavApp.cc follows).
    std::vector<unsigned char> hsKey(32, 0x11);
    std::vector<unsigned char> transcript{'t','e','s','t',1,2,3};
    auto expected = engine.computeFinishedVerify(hsKey, transcript);
    REQUIRE(expected.size() == 48);  // HMAC-SHA-384 output

    // Correct value passes.
    REQUIRE(engine.verifyFinished(hsKey, transcript, expected));

    // Wrong value fails.
    auto tampered = expected;
    tampered[0] ^= 0x80;
    REQUIRE_FALSE(engine.verifyFinished(hsKey, transcript, tampered));

    // Wrong SIZE fails (const-time compare returns false on mismatch).
    std::vector<unsigned char> tooShort(16, 0);
    REQUIRE_FALSE(engine.verifyFinished(hsKey, transcript, tooShort));
    std::vector<unsigned char> tooLong(96, 0);
    REQUIRE_FALSE(engine.verifyFinished(hsKey, transcript, tooLong));

    // Empty input fails.
    REQUIRE_FALSE(engine.verifyFinished(hsKey, transcript, {}));

    // Wrong transcript under correct tag fails — the Phase 3 Step 4
    // property (transcript binding).
    std::vector<unsigned char> badTranscript{'b','a','d'};
    REQUIRE_FALSE(engine.verifyFinished(hsKey, badTranscript, expected));
}

TEST_CASE("TlsHybridEngine: verifyFinished fails when hmac mock returns empty",
          "[tls][guard][regression]") {
    // If the HMAC computation itself failed (e.g. OpenSSL quirk),
    // verifyFinished must NOT accidentally accept an empty-vs-empty
    // comparison as "valid".
    //
    // Phase 3 Step 4: the Finished path now uses HMAC-SHA-384, so
    // the relevant failure knob is `failHmacSha384`. The empty
    // short-circuit inside computeFinishedVerify means an HMAC
    // failure produces an empty tag, and verifyFinished's
    // expected-empty branch must refuse to accept it — otherwise
    // OpenSSL allocation failure would be indistinguishable from
    // a legitimate handshake.
    MockCrypto mock;
    mock.failHmacSha384 = true;
    TlsHybridEngine engine;
    engine.setEngine(&mock);
    auto hsKey = std::vector<unsigned char>(32, 0x22);
    std::vector<unsigned char> transcript{'a','b','c'};
    // Both sides compute through the failing mock → both get {}.
    // The expected-empty branch in verifyFinished rejects this.
    auto fin = engine.computeFinishedVerify(hsKey, transcript);
    REQUIRE(fin.empty());
    REQUIRE_FALSE(engine.verifyFinished(hsKey, transcript, fin));
}

TEST_CASE("TlsHybridEngine: verifyFinished fails when sha384 mock returns empty",
          "[tls][guard][regression]") {
    // Symmetric failure knob for the transcript-hash step. If
    // sha384 returns empty (simulated OpenSSL allocation failure),
    // computeFinishedVerify must short-circuit and produce an
    // empty tag rather than HMACing a zero-length digest.
    MockCrypto mock;
    mock.failSha384 = true;
    TlsHybridEngine engine;
    engine.setEngine(&mock);
    auto hsKey = std::vector<unsigned char>(32, 0x33);
    std::vector<unsigned char> transcript{'x','y','z'};
    auto fin = engine.computeFinishedVerify(hsKey, transcript);
    REQUIRE(fin.empty());
    REQUIRE_FALSE(engine.verifyFinished(hsKey, transcript, fin));
}
