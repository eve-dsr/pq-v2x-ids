// ============================================================
// CryptoResult — Phase 1 completion tests.
//
// Covers the three items spec'd in Phase 1 but deferred from the
// first round:
//
//   1. Errors-as-values via `IoavCrypto::Expected<T>` + thread-
//      local `CryptoError` slot + `ERR_get_error` diagnostics.
//      The `Checked` variants of every security-critical
//      CryptoEngine function must return `Expected::error` with
//      a meaningful code on failure and `Expected::value` on
//      success.
//
//   2. Property-based tests: invariants that must hold for all
//      random inputs. Catch2 `GENERATE(take(N, random(...)))`
//      gives us the generator side; shrinking is not available
//      without a full RapidCheck vendoring (documented as Phase
//      3 work). The randomized coverage still catches the class
//      of bugs the spec cares about — AES-GCM round-trip,
//      HKDF prefix invariant, Kyber encaps/decaps agreement,
//      base64 round-trip.
//
//   3. "Fuzzing without a fuzzer" — structured bad-input tests
//      for `loadECDSAPublicKeyDer` and `verifyECDSA`. Feeds the
//      parser random/crafted byte sequences and asserts the
//      only observable behaviours are "accepted" or "rejected",
//      never UB or crash. ASan + UBSan in CI catch any memory
//      errors the tests don't catch directly.
//
// All tests use the pure-fields Checked API where possible so
// that the CryptoResult layer is exercised end to end, not just
// the legacy sentinel path.
// ============================================================

#include "catch2/catch.hpp"
#include "crypto/CryptoEngine.h"
#include "crypto/CryptoResult.h"
#include "crypto/OpenSslRaii.h"

#include <openssl/evp.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <limits>
#include <random>
#include <string>
#include <vector>

using IoavCrypto::CryptoError;
using IoavCrypto::Expected;
using IoavCrypto::Status;
using IoavCrypto::getLastCryptoError;
using IoavCrypto::toString;

// ──────────────────────────────────────────────────────────────
// 1. Checked API — happy paths must return Expected::value
// ──────────────────────────────────────────────────────────────

TEST_CASE("Checked: generateX25519KeyPairChecked success",
          "[crypto][checked][x25519]") {
    auto r = CryptoEngine::generateX25519KeyPairChecked();
    REQUIRE(r.hasValue());
    REQUIRE(r.value().publicKey.size()  == 32);
    REQUIRE(r.value().privateKey.size() == 32);
}

TEST_CASE("Checked: generateKyberKeyPairChecked success with ML-KEM-768 sizes",
          "[crypto][checked][kyber]") {
    auto r = CryptoEngine::generateKyberKeyPairChecked();
    REQUIRE(r.hasValue());
    REQUIRE(r.value().publicKey.size()  == 1184);
    REQUIRE(r.value().privateKey.size() == 2400);
}

TEST_CASE("Checked: generateECDSAKeyPairChecked returns RAII-wrapped EVP_PKEY",
          "[crypto][checked][ecdsa]") {
    auto r = CryptoEngine::generateECDSAKeyPairChecked();
    REQUIRE(r.hasValue());
    // The Expected carries an EvpPkeyPtr — moving it out leaves
    // the Expected's internal variant in a valid-but-empty state.
    // This is the RAII win over the raw EVP_PKEY* API: the key
    // frees on scope exit.
    auto pkey = std::move(r).takeValue();
    REQUIRE(pkey.get() != nullptr);
}

TEST_CASE("Checked: performX25519Checked symmetric agreement",
          "[crypto][checked][x25519]") {
    auto a = CryptoEngine::generateX25519KeyPairChecked().takeValue();
    auto b = CryptoEngine::generateX25519KeyPairChecked().takeValue();
    auto ssA = CryptoEngine::performX25519Checked(a.privateKey, b.publicKey);
    auto ssB = CryptoEngine::performX25519Checked(b.privateKey, a.publicKey);
    REQUIRE(ssA.hasValue());
    REQUIRE(ssB.hasValue());
    REQUIRE(ssA.value() == ssB.value());
}

TEST_CASE("Checked: kyberEncapsChecked + kyberDecapsChecked round-trip",
          "[crypto][checked][kyber]") {
    auto kp = CryptoEngine::generateKyberKeyPairChecked().takeValue();
    std::vector<unsigned char> ct;
    auto encaps = CryptoEngine::kyberEncapsChecked(kp.publicKey, ct);
    REQUIRE(encaps.hasValue());
    REQUIRE(encaps.value().size() == 32);
    REQUIRE(ct.size() == 1088);

    auto decaps = CryptoEngine::kyberDecapsChecked(kp.privateKey, ct);
    REQUIRE(decaps.hasValue());
    REQUIRE(decaps.value() == encaps.value());
}

TEST_CASE("Checked: aesGcmEncryptChecked + aesGcmDecryptChecked round-trip",
          "[crypto][checked][aes]") {
    std::vector<unsigned char> key(32, 0x42);
    std::vector<unsigned char> iv(12, 0x99);
    std::vector<unsigned char> pt{'h','e','l','l','o'};

    auto encRes = CryptoEngine::aesGcmEncryptChecked(key, pt, 7, iv);
    REQUIRE(encRes.hasValue());

    auto decRes = CryptoEngine::aesGcmDecryptChecked(key, encRes.value(), 7, iv);
    REQUIRE(decRes.hasValue());
    REQUIRE(decRes.value() == pt);
}

TEST_CASE("Checked: signECDSAChecked + verifyECDSAChecked happy path",
          "[crypto][checked][ecdsa]") {
    auto pkey = CryptoEngine::generateECDSAKeyPairChecked().takeValue();
    std::vector<unsigned char> data{'t','e','s','t'};

    auto sig = CryptoEngine::signECDSAChecked(pkey.get(), data);
    REQUIRE(sig.hasValue());
    REQUIRE_FALSE(sig.value().empty());

    auto status = CryptoEngine::verifyECDSAChecked(pkey.get(), data, sig.value());
    REQUIRE(status.isOk());
}

// ──────────────────────────────────────────────────────────────
// 2. Checked API — failure paths must produce rich error info
// ──────────────────────────────────────────────────────────────

TEST_CASE("Checked: performX25519Checked wrong-size private key error has code+where",
          "[crypto][checked][error][x25519]") {
    std::vector<unsigned char> badPriv(16, 0xCC);
    std::vector<unsigned char> goodPub(32, 0xAA);

    auto r = CryptoEngine::performX25519Checked(badPriv, goodPub);
    REQUIRE_FALSE(r.hasValue());
    REQUIRE(r.error().code == CryptoError::InvalidInput);
    REQUIRE(r.error().where == "performX25519.size_check");
}

TEST_CASE("Checked: kyberEncapsChecked wrong-size pub produces OqsSizeMismatch",
          "[crypto][checked][error][kyber]") {
    std::vector<unsigned char> badPub(100, 0xAB);
    std::vector<unsigned char> ct;

    auto r = CryptoEngine::kyberEncapsChecked(badPub, ct);
    REQUIRE_FALSE(r.hasValue());
    REQUIRE(r.error().code == CryptoError::OqsSizeMismatch);
    REQUIRE(r.error().where == "kyberEncaps.pub_size_check");
    REQUIRE(ct.empty());  // side-effect cleared
}

TEST_CASE("Checked: kyberDecapsChecked wrong-size sk produces OqsSizeMismatch",
          "[crypto][checked][error][kyber]") {
    std::vector<unsigned char> badSk(100, 0x00);
    std::vector<unsigned char> goodCt(1088, 0x00);

    auto r = CryptoEngine::kyberDecapsChecked(badSk, goodCt);
    REQUIRE_FALSE(r.hasValue());
    REQUIRE(r.error().code == CryptoError::OqsSizeMismatch);
    REQUIRE(r.error().where == "kyberDecaps.sk_size_check");
}

TEST_CASE("Checked: aesGcmEncryptChecked wrong-size key produces InvalidInput",
          "[crypto][checked][error][aes]") {
    std::vector<unsigned char> badKey(16, 0x00);  // not 32
    std::vector<unsigned char> iv(12, 0x00);

    auto r = CryptoEngine::aesGcmEncryptChecked(badKey, {'x'}, 0, iv);
    REQUIRE_FALSE(r.hasValue());
    REQUIRE(r.error().code == CryptoError::InvalidInput);
    REQUIRE(r.error().where == "aesGcmEncrypt.size_check");
}

TEST_CASE("Checked: verifyECDSAChecked tampered signature produces VerifyFailed",
          "[crypto][checked][error][ecdsa]") {
    auto pkey = CryptoEngine::generateECDSAKeyPairChecked().takeValue();
    std::vector<unsigned char> data{'m','s','g'};

    auto sig = CryptoEngine::signECDSAChecked(pkey.get(), data).takeValue();
    sig[0] ^= 0x40;  // flip one bit

    auto status = CryptoEngine::verifyECDSAChecked(pkey.get(), data, sig);
    REQUIRE_FALSE(status.isOk());
    // One of two codes is acceptable depending on where the flip
    // lands in the DER: the ASN.1 parser may reject (VerifyFailed
    // from DigestVerifyFinal) or detect the length violation
    // (InvalidInput). Both indicate "don't trust this signature".
    REQUIRE((status.error().code == CryptoError::OpenSslVerifyFailed));
}

TEST_CASE("Checked: signECDSAChecked nullptr private key produces InvalidInput",
          "[crypto][checked][error][ecdsa]") {
    std::vector<unsigned char> data{'x'};
    auto r = CryptoEngine::signECDSAChecked(nullptr, data);
    REQUIRE_FALSE(r.hasValue());
    REQUIRE(r.error().code == CryptoError::InvalidInput);
    REQUIRE(r.error().where == "signECDSA.null_key");
}

// ──────────────────────────────────────────────────────────────
// 3. Thread-local error slot: errno-style pattern
// ──────────────────────────────────────────────────────────────

TEST_CASE("LastCryptoError: slot is populated on sentinel failure path",
          "[crypto][error][errno]") {
    IoavCrypto::clearLastCryptoError();
    // Intentionally call a sentinel function with bad input —
    // it should set the slot AND return empty.
    auto ss = CryptoEngine::performX25519({}, {});
    REQUIRE(ss.empty());

    auto err = getLastCryptoError();
    REQUIRE(err.code == CryptoError::InvalidInput);
    REQUIRE(err.where == "performX25519.size_check");
}

TEST_CASE("LastCryptoError: slot cleared on Checked success",
          "[crypto][error][errno]") {
    // Pollute the slot first.
    CryptoEngine::performX25519({}, {});
    REQUIRE(getLastCryptoError().code != CryptoError::None);

    // Now a successful Checked call should clear it.
    auto r = CryptoEngine::generateX25519KeyPairChecked();
    REQUIRE(r.hasValue());
    // Success path doesn't *clear* the slot at exit, just that
    // the Checked wrapper cleared it at entry. So after success,
    // the slot is "None" because no failure updated it.
    REQUIRE(getLastCryptoError().code == CryptoError::None);
}

TEST_CASE("toString: every CryptoError code returns a non-empty stable name",
          "[crypto][error][toString]") {
    const CryptoError codes[] = {
        CryptoError::None,
        CryptoError::InvalidInput,
        CryptoError::OpenSslAllocFailed,
        CryptoError::OpenSslKeygenFailed,
        CryptoError::OpenSslDeriveFailed,
        CryptoError::OpenSslHmacFailed,
        CryptoError::OpenSslCipherFailed,
        CryptoError::OpenSslSignFailed,
        CryptoError::OpenSslVerifyFailed,
        CryptoError::OpenSslB64Failed,
        CryptoError::OqsKemFailed,
        CryptoError::OqsSizeMismatch,
        CryptoError::HkdfFailed,
    };
    for (auto c : codes) {
        const char* s = toString(c);
        REQUIRE(s != nullptr);
        REQUIRE(std::string(s).size() > 0);
    }
}

// ──────────────────────────────────────────────────────────────
// 4. Property-based tests (random inputs, invariants)
// ──────────────────────────────────────────────────────────────
//
// These use a seeded mt19937 so failures are reproducible. Each
// property runs N iterations with fresh random inputs and
// asserts the invariant holds. No shrinking (that's a RapidCheck
// feature); if a test fails, the seed + iteration number is in
// the failure message so the reproducer is a one-line edit.

namespace {
constexpr int kPropertyIters = 64;  // balance between coverage and CI runtime
constexpr uint64_t kSeed = 0xC0FFEE00FACADE11;

std::vector<unsigned char> randomBytes(std::mt19937_64& rng, size_t n) {
    std::vector<unsigned char> buf(n);
    for (auto& b : buf) b = (unsigned char)(rng() & 0xFF);
    return buf;
}
}  // namespace

TEST_CASE("Property: AES-256-GCM Encrypt(P, K) then Decrypt = P for random P, K, IV, seq",
          "[crypto][property][aes]") {
    std::mt19937_64 rng(kSeed);
    std::uniform_int_distribution<size_t> ptLen(0, 512);
    std::uniform_int_distribution<uint64_t> seqDist(0, ~uint64_t(0));

    for (int i = 0; i < kPropertyIters; ++i) {
        auto key   = randomBytes(rng, 32);
        auto iv    = randomBytes(rng, 12);
        auto pt    = randomBytes(rng, ptLen(rng));
        uint64_t s = seqDist(rng);

        auto encRes = CryptoEngine::aesGcmEncryptChecked(key, pt, s, iv);
        INFO("iteration " << i << " ptLen=" << pt.size() << " seq=" << s);
        REQUIRE(encRes.hasValue());

        auto decRes = CryptoEngine::aesGcmDecryptChecked(key, encRes.value(), s, iv);
        REQUIRE(decRes.hasValue());
        REQUIRE(decRes.value() == pt);
    }
}

TEST_CASE("Property: HKDF-Expand shorter output is a prefix of longer output",
          "[crypto][property][hkdf]") {
    std::mt19937_64 rng(kSeed ^ 0x1111);
    for (int i = 0; i < kPropertyIters; ++i) {
        auto prk  = randomBytes(rng, 32);
        auto info = randomBytes(rng, 8 + (rng() % 40));
        size_t shortLen = 1 + (rng() % 100);
        size_t longLen  = shortLen + (rng() % 100);

        auto shortOut = CryptoEngine::hkdfExpand(prk, info, shortLen);
        auto longOut  = CryptoEngine::hkdfExpand(prk, info, longLen);
        INFO("iteration " << i << " short=" << shortLen << " long=" << longLen);
        REQUIRE(shortOut.size() == shortLen);
        REQUIRE(longOut.size()  == longLen);
        // RFC 5869 §2.3: OKM = T(1)||T(2)||... so any prefix of a
        // longer OKM must equal the shorter OKM for the same
        // (prk, info).
        for (size_t j = 0; j < shortLen; ++j) {
            REQUIRE(shortOut[j] == longOut[j]);
        }
    }
}

TEST_CASE("Property: Kyber-768 encaps/decaps agreement for random keypairs",
          "[crypto][property][kyber]") {
    for (int i = 0; i < 16; ++i) {  // Kyber keygen is slower; fewer iters
        auto kp = CryptoEngine::generateKyberKeyPairChecked();
        REQUIRE(kp.hasValue());

        std::vector<unsigned char> ct;
        auto ssEnc = CryptoEngine::kyberEncapsChecked(kp.value().publicKey, ct);
        REQUIRE(ssEnc.hasValue());

        auto ssDec = CryptoEngine::kyberDecapsChecked(kp.value().privateKey, ct);
        INFO("iteration " << i);
        REQUIRE(ssDec.hasValue());
        REQUIRE(ssDec.value() == ssEnc.value());
    }
}

TEST_CASE("Property: X25519 ECDH agreement for random keypairs",
          "[crypto][property][x25519]") {
    for (int i = 0; i < kPropertyIters; ++i) {
        auto a = CryptoEngine::generateX25519KeyPairChecked();
        auto b = CryptoEngine::generateX25519KeyPairChecked();
        REQUIRE(a.hasValue());
        REQUIRE(b.hasValue());

        auto ssA = CryptoEngine::performX25519Checked(a.value().privateKey, b.value().publicKey);
        auto ssB = CryptoEngine::performX25519Checked(b.value().privateKey, a.value().publicKey);
        INFO("iteration " << i);
        REQUIRE(ssA.hasValue());
        REQUIRE(ssB.hasValue());
        REQUIRE(ssA.value() == ssB.value());
    }
}

TEST_CASE("Property: base64Encode+Decode round-trips for random byte vectors",
          "[crypto][property][base64]") {
    std::mt19937_64 rng(kSeed ^ 0x2222);
    std::uniform_int_distribution<size_t> lenDist(0, 4096);
    for (int i = 0; i < kPropertyIters; ++i) {
        auto data = randomBytes(rng, lenDist(rng));
        auto enc  = CryptoEngine::base64Encode(data);
        auto dec  = CryptoEngine::base64Decode(enc);
        INFO("iteration " << i << " len=" << data.size());
        REQUIRE(dec == data);
    }
}

TEST_CASE("Property: serializePayload+deserializePayload round-trips for random doubles",
          "[crypto][property][payload]") {
    std::mt19937_64 rng(kSeed ^ 0x3333);
    std::uniform_real_distribution<double> dd(-1e9, 1e9);
    std::uniform_int_distribution<uint64_t> su(0, ~uint64_t(0));
    std::uniform_int_distribution<size_t> vidLen(0, 200);

    for (int i = 0; i < kPropertyIters; ++i) {
        auto vidBytes = randomBytes(rng, vidLen(rng));
        std::string vid(reinterpret_cast<const char*>(vidBytes.data()), vidBytes.size());
        uint64_t seq = su(rng);
        double speed = dd(rng), accel = dd(rng), heading = dd(rng);
        double px = dd(rng), py = dd(rng), ts = dd(rng);

        auto bytes = CryptoEngine::serializePayload(vid, seq, speed, accel, heading, px, py, ts);
        // vidLen cap is 200 in this test, well under UINT16_MAX —
        // every serialize should succeed.
        REQUIRE_FALSE(bytes.empty());

        std::string outVid;
        uint64_t outSeq = 0;
        double os=0, oa=0, oh=0, opx=0, opy=0, ots=0;
        bool ok = CryptoEngine::deserializePayload(bytes, outVid, outSeq, os, oa, oh, opx, opy, ots);
        INFO("iteration " << i << " vidSize=" << vid.size());
        REQUIRE(ok);
        REQUIRE(outVid == vid);
        REQUIRE(outSeq == seq);
        REQUIRE(std::memcmp(&os, &speed, 8)   == 0);
        REQUIRE(std::memcmp(&oa, &accel, 8)   == 0);
        REQUIRE(std::memcmp(&oh, &heading, 8) == 0);
        REQUIRE(std::memcmp(&opx, &px, 8)     == 0);
        REQUIRE(std::memcmp(&opy, &py, 8)     == 0);
        REQUIRE(std::memcmp(&ots, &ts, 8)     == 0);
    }
}

TEST_CASE("Property: ECDSA sign+verify for random messages",
          "[crypto][property][ecdsa]") {
    std::mt19937_64 rng(kSeed ^ 0x4444);
    auto pkeyRes = CryptoEngine::generateECDSAKeyPairChecked();
    REQUIRE(pkeyRes.hasValue());
    auto pkey = std::move(pkeyRes).takeValue();

    for (int i = 0; i < kPropertyIters; ++i) {
        auto msg = randomBytes(rng, 1 + (rng() % 256));
        auto sig = CryptoEngine::signECDSAChecked(pkey.get(), msg);
        REQUIRE(sig.hasValue());
        auto ok = CryptoEngine::verifyECDSAChecked(pkey.get(), msg, sig.value());
        INFO("iteration " << i);
        REQUIRE(ok.isOk());
    }
}

// ──────────────────────────────────────────────────────────────
// 5. "Fuzz without a fuzzer" — crafted bad-input tests
// ──────────────────────────────────────────────────────────────
//
// The spec asked for libFuzzer-style fuzzing of ASN.1 certificate
// parsing and signature verification. Without vendoring libFuzzer
// (which would need a separate binary and a seed corpus), we
// get most of the coverage by feeding the parsers random and
// crafted byte sequences from within the existing test binary.
// ASan + UBSan in CI catch any memory errors; these asserts
// pin the behaviour to "rejects cleanly".

TEST_CASE("Fuzz: loadECDSAPublicKeyDer with random garbage never crashes",
          "[crypto][fuzz][asn1]") {
    std::mt19937_64 rng(kSeed ^ 0xA5A5);
    std::uniform_int_distribution<size_t> lenDist(0, 300);
    for (int i = 0; i < 500; ++i) {
        auto garbage = randomBytes(rng, lenDist(rng));
        EVP_PKEY* pk = CryptoEngine::loadECDSAPublicKeyDer(garbage);
        // Accepted or rejected, both are valid — never UB.
        if (pk) EVP_PKEY_free(pk);
    }
    SUCCEED("reached end without crash");
}

TEST_CASE("Fuzz: loadECDSAPublicKeyDer with truncated-at-every-offset real DER",
          "[crypto][fuzz][asn1]") {
    // Generate a real ECDSA pubkey DER, then feed every non-empty
    // prefix of it to the parser. Many will fail; none may crash.
    auto pkey = CryptoEngine::generateECDSAKeyPairChecked().takeValue();
    auto goodDer = CryptoEngine::getECDSAPublicKeyDer(pkey.get());
    REQUIRE(goodDer.size() > 16);

    for (size_t cut = 1; cut <= goodDer.size(); ++cut) {
        std::vector<unsigned char> truncated(goodDer.begin(), goodDer.begin() + cut);
        EVP_PKEY* pk = CryptoEngine::loadECDSAPublicKeyDer(truncated);
        if (pk) EVP_PKEY_free(pk);
    }
    SUCCEED("every truncation handled without crash");
}

TEST_CASE("Fuzz: loadECDSAPublicKeyDer with bit-flipped real DER",
          "[crypto][fuzz][asn1]") {
    auto pkey = CryptoEngine::generateECDSAKeyPairChecked().takeValue();
    auto goodDer = CryptoEngine::getECDSAPublicKeyDer(pkey.get());

    std::mt19937_64 rng(kSeed ^ 0xB6B6);
    for (int i = 0; i < 256; ++i) {
        auto mutated = goodDer;
        size_t byteIdx = rng() % mutated.size();
        unsigned char bit = 1u << (rng() % 8);
        mutated[byteIdx] ^= bit;

        EVP_PKEY* pk = CryptoEngine::loadECDSAPublicKeyDer(mutated);
        // Either rejected outright, or accepted into an opaque
        // EVP_PKEY — either way, no crash.
        if (pk) EVP_PKEY_free(pk);
    }
    SUCCEED("every bit-flip handled without crash");
}

TEST_CASE("Fuzz: verifyECDSA never crashes on random signatures",
          "[crypto][fuzz][sig]") {
    auto pkey = CryptoEngine::generateECDSAKeyPairChecked().takeValue();
    std::vector<unsigned char> data{'m','e','s','s','a','g','e'};

    std::mt19937_64 rng(kSeed ^ 0xC7C7);
    std::uniform_int_distribution<size_t> lenDist(0, 150);
    for (int i = 0; i < 500; ++i) {
        auto garbage = randomBytes(rng, lenDist(rng));
        bool ok = CryptoEngine::verifyECDSA(pkey.get(), data, garbage);
        // Expected: overwhelmingly false, never crash. A
        // legitimate forgery would be a cryptographic break,
        // not a test failure.
        (void)ok;
    }
    SUCCEED("reached end without crash");
}

TEST_CASE("Fuzz: verifyECDSA with bit-flipped real signature",
          "[crypto][fuzz][sig]") {
    auto pkey = CryptoEngine::generateECDSAKeyPairChecked().takeValue();
    std::vector<unsigned char> data{'m','e','s','s','a','g','e'};

    auto sig = CryptoEngine::signECDSAChecked(pkey.get(), data).takeValue();
    REQUIRE_FALSE(sig.empty());

    std::mt19937_64 rng(kSeed ^ 0xD8D8);
    int rejections = 0;
    for (int i = 0; i < 256; ++i) {
        auto mutated = sig;
        mutated[rng() % mutated.size()] ^= (unsigned char)(1u << (rng() % 8));
        bool ok = CryptoEngine::verifyECDSA(pkey.get(), data, mutated);
        if (!ok) rejections++;
    }
    // Overwhelming majority of bit-flips should be rejected.
    // Being strict: at least 95% rejection rate.
    REQUIRE(rejections >= 243);  // 95% of 256 ≈ 243
}

TEST_CASE("Fuzz: aesGcmDecrypt never crashes on random ciphertext + tag",
          "[crypto][fuzz][aes]") {
    std::vector<unsigned char> key(32, 0x00);
    std::vector<unsigned char> iv(12, 0x00);

    std::mt19937_64 rng(kSeed ^ 0xE9E9);
    std::uniform_int_distribution<size_t> ctLen(0, 256);
    for (int i = 0; i < 500; ++i) {
        EncryptedPayload ep;
        ep.ciphertext = randomBytes(rng, ctLen(rng));
        ep.tag = randomBytes(rng, 16);
        ep.iv  = randomBytes(rng, 12);
        auto out = CryptoEngine::aesGcmDecrypt(key, ep, rng(), iv);
        // Expected: always empty (tag won't verify); never crash.
        (void)out;
    }
    SUCCEED("reached end without crash");
}
