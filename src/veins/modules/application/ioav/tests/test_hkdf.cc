// HKDF tests for the CryptoEngine helpers used in the TLS 1.3
// hybrid handshake. Implementation is RFC 5869 §2.2/§2.3 + the
// RFC 8446 §7.1 HkdfLabel wire format. KAT vectors below pin
// the wire-compatible derivation.

#include "catch2/catch.hpp"
#include "crypto/CryptoEngine.h"

#include <vector>

// ── hkdfExtract ──────────────────────────────────────────────
TEST_CASE("hkdfExtract: PRK length is always 32 bytes (SHA-256 output)", "[hkdf][extract]") {
    std::vector<unsigned char> salt(16, 0x0B);
    std::vector<unsigned char> ikm(22, 0x0B);
    auto prk = CryptoEngine::hkdfExtract(salt, ikm);
    REQUIRE(prk.size() == 32);
}

TEST_CASE("hkdfExtract: empty salt still produces a 32-byte PRK", "[hkdf][extract]") {
    std::vector<unsigned char> salt;
    std::vector<unsigned char> ikm{1, 2, 3, 4, 5};
    auto prk = CryptoEngine::hkdfExtract(salt, ikm);
    REQUIRE(prk.size() == 32);
}

TEST_CASE("hkdfExtract: same salt+ikm yields the same PRK (deterministic)", "[hkdf][extract]") {
    std::vector<unsigned char> salt{'s', 'a', 'l', 't'};
    std::vector<unsigned char> ikm{'i', 'k', 'm'};
    auto a = CryptoEngine::hkdfExtract(salt, ikm);
    auto b = CryptoEngine::hkdfExtract(salt, ikm);
    REQUIRE(a == b);
}

TEST_CASE("hkdfExtract: different salts yield different PRKs", "[hkdf][extract]") {
    std::vector<unsigned char> ikm{'i', 'k', 'm'};
    auto a = CryptoEngine::hkdfExtract({'a'}, ikm);
    auto b = CryptoEngine::hkdfExtract({'b'}, ikm);
    REQUIRE(a != b);
}

TEST_CASE("hkdfExtract: RFC 5869 A.1 known-answer", "[hkdf][extract][kat]") {
    // RFC 5869 Appendix A.1 basic test vector (SHA-256).
    std::vector<unsigned char> ikm{
        0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,
        0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,
        0x0b,0x0b};
    std::vector<unsigned char> salt{
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,
        0x0a,0x0b,0x0c};
    std::vector<unsigned char> expectedPrk{
        0x07,0x77,0x09,0x36,0x2c,0x2e,0x32,0xdf,0x0d,0xdc,
        0x3f,0x0d,0xc4,0x7b,0xba,0x63,0x90,0xb6,0xc7,0x3b,
        0xb5,0x0f,0x9c,0x31,0x22,0xec,0x84,0x4a,0xd7,0xc2,
        0xb3,0xe5};
    REQUIRE(CryptoEngine::hkdfExtract(salt, ikm) == expectedPrk);
}

// ── hkdfExpandLabel (narrow-purpose, L ≤ 32) ─────────────────
TEST_CASE("hkdfExpandLabel: requested length is honoured", "[hkdf][expand]") {
    std::vector<unsigned char> secret(32, 0x42);
    auto out16 = CryptoEngine::hkdfExpandLabel(secret, "client traffic", 16);
    auto out32 = CryptoEngine::hkdfExpandLabel(secret, "client traffic", 32);
    REQUIRE(out16.size() == 16);
    REQUIRE(out32.size() == 32);
}

TEST_CASE("hkdfExpandLabel: different labels yield different outputs", "[hkdf][expand]") {
    std::vector<unsigned char> secret(32, 0x42);
    auto a = CryptoEngine::hkdfExpandLabel(secret, "key", 16);
    auto b = CryptoEngine::hkdfExpandLabel(secret, "iv", 16);
    REQUIRE(a != b);
}

TEST_CASE("hkdfExpandLabel: same secret+label is deterministic", "[hkdf][expand]") {
    std::vector<unsigned char> secret(32, 0x77);
    auto a = CryptoEngine::hkdfExpandLabel(secret, "client traffic", 32);
    auto b = CryptoEngine::hkdfExpandLabel(secret, "client traffic", 32);
    REQUIRE(a == b);
}

TEST_CASE("hkdfExpandLabel: different secrets yield different outputs", "[hkdf][expand]") {
    auto a = CryptoEngine::hkdfExpandLabel(std::vector<unsigned char>(32, 0x01), "key", 32);
    auto b = CryptoEngine::hkdfExpandLabel(std::vector<unsigned char>(32, 0x02), "key", 32);
    REQUIRE(a != b);
}

// ── RFC 5869 §2.3 HKDF-Expand known-answer (Appendix A.1) ────
TEST_CASE("hkdfExpand: RFC 5869 A.1 known-answer (SHA-256, L=42)", "[hkdf][expand][kat]") {
    // PRK from A.1 Extract step
    std::vector<unsigned char> prk{
        0x07,0x77,0x09,0x36,0x2c,0x2e,0x32,0xdf,0x0d,0xdc,
        0x3f,0x0d,0xc4,0x7b,0xba,0x63,0x90,0xb6,0xc7,0x3b,
        0xb5,0x0f,0x9c,0x31,0x22,0xec,0x84,0x4a,0xd7,0xc2,
        0xb3,0xe5};
    std::vector<unsigned char> info{
        0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9};
    std::vector<unsigned char> expectedOkm{
        0x3c,0xb2,0x5f,0x25,0xfa,0xac,0xd5,0x7a,0x90,0x43,
        0x4f,0x64,0xd0,0x36,0x2f,0x2a,0x2d,0x2d,0x0a,0x90,
        0xcf,0x1a,0x5a,0x4c,0x5d,0xb0,0x2d,0x56,0xec,0xc4,
        0xc5,0xbf,0x34,0x00,0x72,0x08,0xd5,0xb8,0x87,0x18,
        0x58,0x65};
    REQUIRE(CryptoEngine::hkdfExpand(prk, info, 42) == expectedOkm);
}

TEST_CASE("hkdfExpand: requesting > 255*HashLen returns empty", "[hkdf][expand]") {
    std::vector<unsigned char> prk(32, 0x42);
    std::vector<unsigned char> info{'a','b','c'};
    auto out = CryptoEngine::hkdfExpand(prk, info, 255 * 32 + 1);
    REQUIRE(out.empty());
}

// ── RFC 5869 Appendix A.2 — LONG INPUTS, L=82 (3 T-blocks) ───
//
// This is the KAT that actually exercises the iterated T(i) loop
// in hkdfExpand. A.1 uses L=42 which fits in 2 blocks; A.2 uses
// L=82 which requires 3 HMAC blocks (T(1), T(2), T(3)) and
// catches any regression in the feedback of T(i-1) into the next
// HMAC input. Phase 1's first round of HKDF "compliance" work
// shipped the A.1 KAT but skipped A.2; this test closes that gap
// (iterated T(i-1) feedback was not regression-tested).
//
// IKM, salt, info copied verbatim from RFC 5869 Appendix A.2.
TEST_CASE("hkdfExtract+Expand: RFC 5869 A.2 known-answer (SHA-256, L=82, iterated)",
          "[hkdf][extract][expand][kat][rfc5869]") {
    std::vector<unsigned char> ikm{
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,
        0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10,0x11,0x12,0x13,
        0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,
        0x1e,0x1f,0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,
        0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f,0x30,0x31,
        0x32,0x33,0x34,0x35,0x36,0x37,0x38,0x39,0x3a,0x3b,
        0x3c,0x3d,0x3e,0x3f,0x40,0x41,0x42,0x43,0x44,0x45,
        0x46,0x47,0x48,0x49,0x4a,0x4b,0x4c,0x4d,0x4e,0x4f};
    std::vector<unsigned char> salt{
        0x60,0x61,0x62,0x63,0x64,0x65,0x66,0x67,0x68,0x69,
        0x6a,0x6b,0x6c,0x6d,0x6e,0x6f,0x70,0x71,0x72,0x73,
        0x74,0x75,0x76,0x77,0x78,0x79,0x7a,0x7b,0x7c,0x7d,
        0x7e,0x7f,0x80,0x81,0x82,0x83,0x84,0x85,0x86,0x87,
        0x88,0x89,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f,0x90,0x91,
        0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9a,0x9b,
        0x9c,0x9d,0x9e,0x9f,0xa0,0xa1,0xa2,0xa3,0xa4,0xa5,
        0xa6,0xa7,0xa8,0xa9,0xaa,0xab,0xac,0xad,0xae,0xaf};
    std::vector<unsigned char> info{
        0xb0,0xb1,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7,0xb8,0xb9,
        0xba,0xbb,0xbc,0xbd,0xbe,0xbf,0xc0,0xc1,0xc2,0xc3,
        0xc4,0xc5,0xc6,0xc7,0xc8,0xc9,0xca,0xcb,0xcc,0xcd,
        0xce,0xcf,0xd0,0xd1,0xd2,0xd3,0xd4,0xd5,0xd6,0xd7,
        0xd8,0xd9,0xda,0xdb,0xdc,0xdd,0xde,0xdf,0xe0,0xe1,
        0xe2,0xe3,0xe4,0xe5,0xe6,0xe7,0xe8,0xe9,0xea,0xeb,
        0xec,0xed,0xee,0xef,0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,
        0xf6,0xf7,0xf8,0xf9,0xfa,0xfb,0xfc,0xfd,0xfe,0xff};
    std::vector<unsigned char> expectedPrk{
        0x06,0xa6,0xb8,0x8c,0x58,0x53,0x36,0x1a,0x06,0x10,
        0x4c,0x9c,0xeb,0x35,0xb4,0x5c,0xef,0x76,0x00,0x14,
        0x90,0x46,0x71,0x01,0x4a,0x19,0x3f,0x40,0xc1,0x5f,
        0xc2,0x44};
    std::vector<unsigned char> expectedOkm{
        0xb1,0x1e,0x39,0x8d,0xc8,0x03,0x27,0xa1,0xc8,0xe7,
        0xf7,0x8c,0x59,0x6a,0x49,0x34,0x4f,0x01,0x2e,0xda,
        0x2d,0x4e,0xfa,0xd8,0xa0,0x50,0xcc,0x4c,0x19,0xaf,
        0xa9,0x7c,0x59,0x04,0x5a,0x99,0xca,0xc7,0x82,0x72,
        0x71,0xcb,0x41,0xc6,0x5e,0x59,0x0e,0x09,0xda,0x32,
        0x75,0x60,0x0c,0x2f,0x09,0xb8,0x36,0x77,0x93,0xa9,
        0xac,0xa3,0xdb,0x71,0xcc,0x30,0xc5,0x81,0x79,0xec,
        0x3e,0x87,0xc1,0x4c,0x01,0xd5,0xc1,0xf3,0x43,0x4f,
        0x1d,0x87};

    auto prk = CryptoEngine::hkdfExtract(salt, ikm);
    REQUIRE(prk == expectedPrk);

    auto okm = CryptoEngine::hkdfExpand(prk, info, 82);
    REQUIRE(okm.size() == 82);
    REQUIRE(okm == expectedOkm);
}

// ── RFC 5869 Appendix A.3 — ZERO salt and info, L=42 ─────────
// Extra belt-and-braces: the default-construction path (no salt
// provided) is taken by our TLS 1.3 pipeline in several places.
TEST_CASE("hkdfExtract+Expand: RFC 5869 A.3 known-answer (empty salt, empty info, L=42)",
          "[hkdf][extract][expand][kat][rfc5869]") {
    std::vector<unsigned char> ikm{
        0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,
        0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,
        0x0b,0x0b};
    // Salt absent in RFC 5869 A.3 is equivalent to a zero-length
    // salt, which (per §2.2) defaults to a HashLen-length string
    // of zeros on the HMAC side. Our hmacSha256 takes key.data()
    // with size 0, which OpenSSL HMAC treats as an empty key,
    // effectively the same HMAC result as the RFC expects.
    std::vector<unsigned char> salt;
    std::vector<unsigned char> info;
    std::vector<unsigned char> expectedPrk{
        0x19,0xef,0x24,0xa3,0x2c,0x71,0x7b,0x16,0x7f,0x33,
        0xa9,0x1d,0x6f,0x64,0x8b,0xdf,0x96,0x59,0x67,0x76,
        0xaf,0xdb,0x63,0x77,0xac,0x43,0x4c,0x1c,0x29,0x3c,
        0xcb,0x04};
    std::vector<unsigned char> expectedOkm{
        0x8d,0xa4,0xe7,0x75,0xa5,0x63,0xc1,0x8f,0x71,0x5f,
        0x80,0x2a,0x06,0x3c,0x5a,0x31,0xb8,0xa1,0x1f,0x5c,
        0x5e,0xe1,0x87,0x9e,0xc3,0x45,0x4e,0x5f,0x3c,0x73,
        0x8d,0x2d,0x9d,0x20,0x13,0x95,0xfa,0xa4,0xb6,0x1a,
        0x96,0xc8};

    auto prk = CryptoEngine::hkdfExtract(salt, ikm);
    REQUIRE(prk == expectedPrk);

    auto okm = CryptoEngine::hkdfExpand(prk, info, 42);
    REQUIRE(okm.size() == 42);
    REQUIRE(okm == expectedOkm);
}

// ── Regression: iterated Expand must be byte-prefix of any
//    larger request (catches loop-counter regressions) ───────
TEST_CASE("hkdfExpand: iterated output is byte-stable across requested lengths",
          "[hkdf][expand][regression]") {
    // A fresh regression test specifically for the multi-block
    // iteration path. If a future refactor breaks the `T(i-1)`
    // feedback or the counter increment, this fires before CI
    // touches any network state.
    std::vector<unsigned char> prk(32, 0x99);
    std::vector<unsigned char> info{'c','t','r'};
    auto a32  = CryptoEngine::hkdfExpand(prk, info, 32);   // 1 block
    auto a64  = CryptoEngine::hkdfExpand(prk, info, 64);   // 2 blocks
    auto a96  = CryptoEngine::hkdfExpand(prk, info, 96);   // 3 blocks
    auto a128 = CryptoEngine::hkdfExpand(prk, info, 128);  // 4 blocks
    REQUIRE(a32.size()  == 32);
    REQUIRE(a64.size()  == 64);
    REQUIRE(a96.size()  == 96);
    REQUIRE(a128.size() == 128);
    // Each longer output must begin with the shorter one.
    REQUIRE(std::equal(a32.begin(),  a32.end(),  a64.begin()));
    REQUIRE(std::equal(a64.begin(),  a64.end(),  a96.begin()));
    REQUIRE(std::equal(a96.begin(),  a96.end(),  a128.begin()));
}

TEST_CASE("hkdfExpand: shorter requests are a prefix of longer requests", "[hkdf][expand]") {
    // RFC 5869 §2.3: OKM = T(1)||T(2)||... — the first N bytes are
    // identical for any L >= N. (Pinning the broken truncation as
    // "the prefix doesn't hold" was the original Phase 1 landmine.)
    std::vector<unsigned char> prk(32, 0x55);
    std::vector<unsigned char> info{'l','a','b','e','l'};
    auto out16 = CryptoEngine::hkdfExpand(prk, info, 16);
    auto out64 = CryptoEngine::hkdfExpand(prk, info, 64);
    REQUIRE(out64.size() == 64);
    for (size_t i = 0; i < 16; i++) REQUIRE(out16[i] == out64[i]);
}

TEST_CASE("hkdfExpandLabel: HkdfLabel struct embeds length and label length", "[hkdf][expand][tls13]") {
    // Two outputs of different requested lengths but same label/secret
    // must NOT be prefixes of each other, because the HkdfLabel
    // includes `length` as the first 2 bytes and that changes the
    // info, which changes T(1).
    std::vector<unsigned char> secret(32, 0x33);
    auto a16 = CryptoEngine::hkdfExpandLabel(secret, "key", 16);
    auto a32 = CryptoEngine::hkdfExpandLabel(secret, "key", 32);
    REQUIRE(a16.size() == 16);
    REQUIRE(a32.size() == 32);
    // The first byte will diverge because info[0..1] = length, which
    // differs (16 vs 32) — feeds into HMAC and changes everything.
    bool diverged = false;
    for (size_t i = 0; i < 16; i++) {
        if (a16[i] != a32[i]) { diverged = true; break; }
    }
    REQUIRE(diverged);
}

TEST_CASE("hkdfExpandLabel: 'tls13 ' prefix is built into the info", "[hkdf][expand][tls13]") {
    // Sanity: if we manually call hkdfExpand with the same info that
    // hkdfExpandLabel constructs internally, we get the same answer.
    std::vector<unsigned char> secret(32, 0xAB);
    std::string prefixed = "tls13 client traffic";
    std::vector<unsigned char> info;
    info.push_back(0x00); info.push_back(0x20);   // length = 32
    info.push_back((unsigned char)prefixed.size());
    info.insert(info.end(), prefixed.begin(), prefixed.end());
    info.push_back(0);                             // empty context

    auto manual = CryptoEngine::hkdfExpand(secret, info, 32);
    auto via    = CryptoEngine::hkdfExpandLabel(secret, "client traffic", 32);
    REQUIRE(manual == via);
}

// ── End-to-end TLS 1.3 hybrid pipeline ───────────────────────
TEST_CASE("hkdfExtract+ExpandLabel pipeline derives a 32B key and 12B IV",
          "[hkdf][pipeline]") {
    auto x25519Secret = CryptoEngine::randomBytes(32);
    auto kyberSecret  = CryptoEngine::randomBytes(32);

    std::vector<unsigned char> combined;
    combined.insert(combined.end(), x25519Secret.begin(), x25519Secret.end());
    combined.insert(combined.end(), kyberSecret.begin(),  kyberSecret.end());

    auto prk    = CryptoEngine::hkdfExtract({}, combined);
    auto aesKey = CryptoEngine::hkdfExpandLabel(prk, "key", 32);
    auto baseIV = CryptoEngine::hkdfExpandLabel(prk, "iv",  12);

    REQUIRE(aesKey.size() == 32);
    REQUIRE(baseIV.size() == 12);
    // Keys and IVs should differ — labels are the only thing that
    // distinguishes them in this single-HMAC implementation.
    REQUIRE(std::vector<unsigned char>(aesKey.begin(), aesKey.begin() + 12) != baseIV);
}
