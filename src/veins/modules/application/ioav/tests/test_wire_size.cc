// ============================================================
// Wire size of a SecureQuicWSM (revision: frame sizes).
//
// Before this revision Veins gave every frame the same length
// (dataLengthBits), so a secured BSM and a handshake message
// carrying the 1,184-byte ML-KEM-768 key occupied the same
// airtime. These tests pin the per-field count that now sets
// each frame's length (messages/WireSize.h).
// ============================================================

#include "catch2/catch.hpp"
#include "crypto/CryptoEngine.h"
#include "crypto/OpenSslRaii.h"
#include "messages/WireSize.h"

#include <cstddef>
#include <map>
#include <string>
#include <vector>

namespace {

std::size_t b64(std::size_t n) { return 4 * ((n + 2) / 3); }

} // namespace

TEST_CASE("Wire size: a secured BSM counts its header, encrypted timestamp and authentication fields",
          "[revision][wire]") {
    const auto header = CryptoEngine::serializeBsmHeader("V3", 42, 16.6, -0.4, 1.57, 812.0, 433.5, 0.0,
                                                         false, "", 0.0);
    REQUIRE(header.size() == 2 + 2 + 8 + 7 * 8 + 1 + 2);  // 7 doubles: kinematics, timestamp, claimed speed

    ioav::WireFields f;
    f.bsmHeaderBytes = header.size();
    f.otherStrings = {b64(8), b64(16), b64(12),    // ciphertext of the timestamp, GCM tag, GCM IV
                      b64(71), b64(91), b64(71)};  // ECDSA signature, certificate, CA attestation
    f.hasCertificate = true;
    const std::size_t n = ioav::wireBytes(f);
    REQUIRE(n == 4 + 8 + 71 + 12 + 24 + 16 + 96 + 124 + 96 + 28);
    // The paper's message-size table gives about 450 B for this format.
    REQUIRE(n > 400);
    REQUIRE(n < 500);
}

TEST_CASE("Wire size: the RSU's handshake reply carries the ML-KEM-768 key", "[revision][wire]") {
    ioav::WireFields f;
    f.vehicleIdBytes = 2;
    f.otherStrings = {b64(32), b64(1184),           // X25519 and ML-KEM-768 public keys
                      b64(91), b64(71), b64(71)};  // certificate, CA attestation, handshake signature
    f.hasCertificate = true;
    const std::size_t n = ioav::wireBytes(f);
    REQUIRE(n == 4 + 8 + 2 + 16 + 44 + 1580 + 124 + 96 + 96 + 28);
    REQUIRE(n > 4 * 479);  // more than four secured BSMs
}

TEST_CASE("Wire size: without a BSM header the identity and the congestion road are counted once",
          "[revision][wire]") {
    ioav::WireFields f;
    f.vehicleIdBytes = 3;
    f.congestionRoadBytes = 11;
    REQUIRE(ioav::wireBytes(f) == 4 + 8 + 3 + 16 + 11);
    // With a header, they are part of it and not added again.
    f.bsmHeaderBytes = 100;
    REQUIRE(ioav::wireBytes(f) == 4 + 8 + 100);
}

TEST_CASE("Wire size: randomized ECDSA signatures make a secured BSM 4 bytes shorter now and then",
          "[revision][wire]") {
    // A P-256 signature is DER-encoded in 70-72 bytes, but in about 0.4% of
    // signatures r or s has a leading zero byte and the encoding is 69 bytes
    // or shorter. Its Base64 form is then 92 instead of 96 characters, so the
    // frame is 4 bytes shorter on the channel. The signature uses OpenSSL's
    // random nonce, not the simulator's RNG, so two runs with the same seed
    // differ in these lengths.
    IoavCrypto::EvpPkeyPtr key{ CryptoEngine::generateECDSAKeyPair() };
    REQUIRE(key);
    const std::vector<unsigned char> msg(64, 0x42);
    std::map<std::size_t, int> der, b64;
    for (int i = 0; i < 5000; ++i) {
        const auto sig = CryptoEngine::signECDSA(key.get(), msg);
        der[sig.size()]++;
        b64[CryptoEngine::base64Encode(sig).size()]++;
    }
    REQUIRE(der.size() >= 4);              // 69 (or shorter), 70, 71, 72
    REQUIRE(b64.count(96) == 1);
    REQUIRE(b64.count(92) == 1);           // P(no short signature in 5000) < 1e-7
    REQUIRE(b64[92] < 5000 / 50);          // rare: under 2%
}
