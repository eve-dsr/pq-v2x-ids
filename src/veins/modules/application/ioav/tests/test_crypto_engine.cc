// ============================================================
// CryptoEngine unit tests
//
// Covers SHA-256, HMAC-SHA256, X25519 ECDH, AES-256-GCM,
// ECDSA P-256 sign/verify, base64, simulated Kyber, randomBytes,
// and serializePayload/deserializePayload.
//
// All tests are header-only — they include the production
// CryptoEngine.h directly and link against libcrypto / libssl.
// ============================================================

#include "catch2/catch.hpp"
#include "crypto/CryptoEngine.h"
#include "crypto/SimulatedCA.h"
#include "crypto/OpenSslRaii.h"

#include <openssl/evp.h>
#include <cstdint>
#include <cstring>
#include <limits>
#include <random>
#include <set>
#include <string>
#include <vector>

// ──────────────────────────────────────────────────────────────
// SHA-256
// ──────────────────────────────────────────────────────────────
TEST_CASE("SHA-256 of empty string matches RFC 6234 KAT", "[crypto][sha256]") {
    REQUIRE(CryptoEngine::sha256Hex("") ==
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}

TEST_CASE("SHA-256 of \"abc\" matches FIPS 180-4 KAT", "[crypto][sha256]") {
    REQUIRE(CryptoEngine::sha256Hex("abc") ==
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

TEST_CASE("SHA-256 hex output is always 64 lowercase hex chars", "[crypto][sha256]") {
    auto h = CryptoEngine::sha256Hex("the quick brown fox jumps over the lazy dog");
    REQUIRE(h.size() == 64);
    for (char c : h) {
        REQUIRE(((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')));
    }
}

TEST_CASE("SHA-256 raw byte output is 32 bytes", "[crypto][sha256]") {
    std::vector<unsigned char> data{'h', 'e', 'l', 'l', 'o'};
    auto digest = CryptoEngine::sha256(data);
    REQUIRE(digest.size() == 32);
}

TEST_CASE("SHA-256 is deterministic for the same input", "[crypto][sha256]") {
    REQUIRE(CryptoEngine::sha256Hex("repeat") == CryptoEngine::sha256Hex("repeat"));
}

// ──────────────────────────────────────────────────────────────
// HMAC-SHA256
// ──────────────────────────────────────────────────────────────
TEST_CASE("HMAC-SHA256 produces 32-byte output", "[crypto][hmac]") {
    std::vector<unsigned char> key{'k', 'e', 'y'};
    std::vector<unsigned char> msg{'m', 's', 'g'};
    REQUIRE(CryptoEngine::hmacSha256(key, msg).size() == 32);
}

TEST_CASE("HMAC-SHA256 differs for different keys", "[crypto][hmac]") {
    std::vector<unsigned char> msg{'d', 'a', 't', 'a'};
    auto a = CryptoEngine::hmacSha256({'k', '1'}, msg);
    auto b = CryptoEngine::hmacSha256({'k', '2'}, msg);
    REQUIRE(a != b);
}

TEST_CASE("HMAC-SHA256 differs for different messages", "[crypto][hmac]") {
    std::vector<unsigned char> key{'s', 'a', 'm', 'e'};
    auto a = CryptoEngine::hmacSha256(key, {'m', '1'});
    auto b = CryptoEngine::hmacSha256(key, {'m', '2'});
    REQUIRE(a != b);
}

// ──────────────────────────────────────────────────────────────
// X25519 ECDH
// ──────────────────────────────────────────────────────────────
TEST_CASE("X25519 keypair has 32-byte public and private parts", "[crypto][x25519]") {
    auto kp = CryptoEngine::generateX25519KeyPair();
    REQUIRE(kp.publicKey.size() == 32);
    REQUIRE(kp.privateKey.size() == 32);
}

TEST_CASE("X25519 produces unique keypairs across calls", "[crypto][x25519]") {
    auto a = CryptoEngine::generateX25519KeyPair();
    auto b = CryptoEngine::generateX25519KeyPair();
    REQUIRE(a.privateKey != b.privateKey);
    REQUIRE(a.publicKey != b.publicKey);
}

TEST_CASE("X25519 ECDH is symmetric — both parties derive the same shared secret", "[crypto][x25519]") {
    auto alice = CryptoEngine::generateX25519KeyPair();
    auto bob = CryptoEngine::generateX25519KeyPair();
    auto aliceShared = CryptoEngine::performX25519(alice.privateKey, bob.publicKey);
    auto bobShared = CryptoEngine::performX25519(bob.privateKey, alice.publicKey);
    REQUIRE_FALSE(aliceShared.empty());
    REQUIRE(aliceShared.size() == 32);
    REQUIRE(aliceShared == bobShared);
}

TEST_CASE("X25519 different peer keys yield different shared secrets", "[crypto][x25519]") {
    auto alice = CryptoEngine::generateX25519KeyPair();
    auto bob1 = CryptoEngine::generateX25519KeyPair();
    auto bob2 = CryptoEngine::generateX25519KeyPair();
    auto s1 = CryptoEngine::performX25519(alice.privateKey, bob1.publicKey);
    auto s2 = CryptoEngine::performX25519(alice.privateKey, bob2.publicKey);
    REQUIRE(s1 != s2);
}

// ── Regression: performX25519 hardening ──────────────────────
//
// Prior to Phase 1 follow-up, performX25519 had FIVE unchecked
// EVP_* calls (CTX_new, derive_init, derive_set_peer, both
// derive() sizings). On any OpenSSL failure it returned an
// empty-or-garbage vector silently. These tests fire inputs that
// used to produce UB and assert we now return a clean empty.
TEST_CASE("performX25519: wrong-size private key returns empty", "[crypto][x25519][negative]") {
    auto peer = CryptoEngine::generateX25519KeyPair();
    std::vector<unsigned char> shortPriv(16, 0xCC);
    auto ss = CryptoEngine::performX25519(shortPriv, peer.publicKey);
    REQUIRE(ss.empty());
}

TEST_CASE("performX25519: wrong-size peer public key returns empty", "[crypto][x25519][negative]") {
    auto me = CryptoEngine::generateX25519KeyPair();
    std::vector<unsigned char> longPub(64, 0xAA);
    auto ss = CryptoEngine::performX25519(me.privateKey, longPub);
    REQUIRE(ss.empty());
}

TEST_CASE("performX25519: empty private key returns empty (not crash)", "[crypto][x25519][negative]") {
    auto peer = CryptoEngine::generateX25519KeyPair();
    auto ss = CryptoEngine::performX25519({}, peer.publicKey);
    REQUIRE(ss.empty());
}

TEST_CASE("performX25519: empty peer public key returns empty", "[crypto][x25519][negative]") {
    auto me = CryptoEngine::generateX25519KeyPair();
    auto ss = CryptoEngine::performX25519(me.privateKey, {});
    REQUIRE(ss.empty());
}

TEST_CASE("performX25519: valid inputs always yield 32-byte shared secret", "[crypto][x25519]") {
    // Belt-and-braces: across many keypairs, the output is
    // consistently 32 bytes with no silent empty regressions.
    for (int i = 0; i < 20; i++) {
        auto a = CryptoEngine::generateX25519KeyPair();
        auto b = CryptoEngine::generateX25519KeyPair();
        auto ss = CryptoEngine::performX25519(a.privateKey, b.publicKey);
        REQUIRE(ss.size() == 32);
    }
}

// ── HMAC-SHA256 hardening ─────────────────────────────────────
//
// The previous revision ignored HMAC()'s return value and built
// a vector from the `out` buffer whether the call succeeded or
// not. If HMAC failed, `len` stayed 0, producing a silently-
// empty return that downstream HKDF and TLS-Finished code would
// then operate on. These tests assert the post-condition.
TEST_CASE("hmacSha256: output is always 32 bytes for valid inputs",
          "[crypto][hmac][regression]") {
    std::vector<unsigned char> key(32, 0x42);
    std::vector<unsigned char> data{'h','e','l','l','o'};
    auto mac = CryptoEngine::hmacSha256(key, data);
    REQUIRE(mac.size() == 32);
}

TEST_CASE("hmacSha256: zero-length key still produces 32 bytes (OpenSSL accepts it)",
          "[crypto][hmac]") {
    auto mac = CryptoEngine::hmacSha256({}, {'x'});
    REQUIRE(mac.size() == 32);
}

TEST_CASE("hmacSha256: RFC 4231 Test Case 1 known-answer", "[crypto][hmac][kat]") {
    // RFC 4231 §4.2 Test Case 1 — 20-byte key of 0x0b, data="Hi There"
    std::vector<unsigned char> key(20, 0x0b);
    std::string data = "Hi There";
    std::vector<unsigned char> input(data.begin(), data.end());
    std::vector<unsigned char> expected{
        0xb0,0x34,0x4c,0x61,0xd8,0xdb,0x38,0x53,0x5c,0xa8,
        0xaf,0xce,0xaf,0x0b,0xf1,0x2b,0x88,0x1d,0xc2,0x00,
        0xc9,0x83,0x3d,0xa7,0x26,0xe9,0x37,0x6c,0x2e,0x32,
        0xcf,0xf7};
    REQUIRE(CryptoEngine::hmacSha256(key, input) == expected);
}

TEST_CASE("hmacSha256: changing one bit of key flips most output bits",
          "[crypto][hmac][avalanche]") {
    std::vector<unsigned char> key1(32, 0xAA);
    std::vector<unsigned char> key2(32, 0xAA);
    key2[0] ^= 0x01;
    std::vector<unsigned char> data{'p','a','y','l','o','a','d'};
    auto m1 = CryptoEngine::hmacSha256(key1, data);
    auto m2 = CryptoEngine::hmacSha256(key2, data);
    REQUIRE(m1 != m2);
    // Avalanche: expect at least 64 bits differ.
    int diff = 0;
    for (size_t i = 0; i < m1.size(); i++) {
        unsigned char x = m1[i] ^ m2[i];
        while (x) { diff += (x & 1); x >>= 1; }
    }
    REQUIRE(diff >= 64);
}

// ──────────────────────────────────────────────────────────────
// Kyber-768 (ML-KEM-768, REAL liboqs KEM)
// ──────────────────────────────────────────────────────────────
//
// Phase 1 completion swapped from Kyber-1024 to Kyber-768 to
// match the spec's recommended vehicular baseline (AES-192
// equivalent, ~864 B bandwidth saving per handshake). Sizes:
//   pub  = 1184 B
//   priv = 2400 B
//   ct   = 1088 B
//   ss   =   32 B
//
// These tests replace the previous "fake KEM" regression tests
// (HMAC-of-pubkeys). They pin the invariants the real KEM must
// satisfy:
//   • keys are the right RFC sizes (1184/2400/1088/32)
//   • encaps→decaps round-trips
//   • zeroing the private key breaks decapsulation
//   • a different keypair's secret cannot decapsulate the ct

TEST_CASE("Real Kyber-768 keypair is 1184/2400 bytes", "[crypto][kyber]") {
    auto kp = CryptoEngine::generateKyberKeyPair();
    REQUIRE(kp.publicKey.size()  == 1184);  // OQS_KEM_kyber_768_length_public_key
    REQUIRE(kp.privateKey.size() == 2400);  // OQS_KEM_kyber_768_length_secret_key
}

TEST_CASE("Real Kyber-768 encaps/decaps round-trip", "[crypto][kyber]") {
    auto kp = CryptoEngine::generateKyberKeyPair();
    REQUIRE(kp.publicKey.size()  == 1184);

    std::vector<unsigned char> ct;
    auto ssEncaps = CryptoEngine::kyberEncaps(kp.publicKey, ct);
    REQUIRE(ssEncaps.size() == 32);   // OQS_KEM_kyber_768_length_shared_secret
    REQUIRE(ct.size()       == 1088); // OQS_KEM_kyber_768_length_ciphertext

    auto ssDecaps = CryptoEngine::kyberDecaps(kp.privateKey, ct);
    REQUIRE(ssDecaps.size() == 32);
    REQUIRE(ssDecaps == ssEncaps);
}

TEST_CASE("Real Kyber-768: zeroing private key breaks decapsulation",
          "[crypto][kyber][real-kem]") {
    // The previous "fake KEM" test proved private keys were ignored.
    // This is the inverse — proves the new KEM IS real by showing
    // the private key is load-bearing. A zeroed sk produces a
    // shared secret that does NOT match the encapsulator's ss.
    auto kp = CryptoEngine::generateKyberKeyPair();
    REQUIRE(kp.publicKey.size()  == 1184);

    std::vector<unsigned char> ct;
    auto ssReal = CryptoEngine::kyberEncaps(kp.publicKey, ct);
    REQUIRE_FALSE(ssReal.empty());

    // Zero the private key and try to decapsulate. liboqs's IND-CCA2
    // construction returns a deterministic random-but-wrong secret on
    // ct/sk mismatch (NOT failure), so the assertion is "different",
    // not "empty".
    std::vector<unsigned char> zeroed(kp.privateKey.size(), 0x00);
    auto ssBad = CryptoEngine::kyberDecaps(zeroed, ct);
    REQUIRE(ssBad != ssReal);
}

TEST_CASE("Real Kyber-768: ciphertext encrypted under one key cannot be decapsulated by another",
          "[crypto][kyber]") {
    auto alice = CryptoEngine::generateKyberKeyPair();
    auto bob   = CryptoEngine::generateKyberKeyPair();

    std::vector<unsigned char> ct;
    auto ssForAlice = CryptoEngine::kyberEncaps(alice.publicKey, ct);
    REQUIRE_FALSE(ssForAlice.empty());

    // Bob has the wrong sk — IND-CCA2 still returns 32 bytes but they
    // are not the encapsulator's ss.
    auto ssBob = CryptoEngine::kyberDecaps(bob.privateKey, ct);
    REQUIRE(ssBob != ssForAlice);

    // Alice with her own sk recovers the right secret.
    auto ssAlice = CryptoEngine::kyberDecaps(alice.privateKey, ct);
    REQUIRE(ssAlice == ssForAlice);
}

TEST_CASE("Real Kyber-768: encaps with wrong-size pub returns empty", "[crypto][kyber]") {
    std::vector<unsigned char> garbagePub(100, 0xAB);  // not 1184
    std::vector<unsigned char> ct;
    auto ss = CryptoEngine::kyberEncaps(garbagePub, ct);
    REQUIRE(ss.empty());
    REQUIRE(ct.empty());
}

TEST_CASE("Real Kyber-768: decaps with wrong-size sk or ct returns empty", "[crypto][kyber]") {
    auto kp = CryptoEngine::generateKyberKeyPair();
    std::vector<unsigned char> ct;
    auto ss = CryptoEngine::kyberEncaps(kp.publicKey, ct);
    REQUIRE_FALSE(ss.empty());

    std::vector<unsigned char> shortSk(kp.privateKey.begin(),
                                        kp.privateKey.begin() + 100);
    REQUIRE(CryptoEngine::kyberDecaps(shortSk, ct).empty());

    std::vector<unsigned char> shortCt(ct.begin(), ct.begin() + 100);
    REQUIRE(CryptoEngine::kyberDecaps(kp.privateKey, shortCt).empty());
}

// ──────────────────────────────────────────────────────────────
// AES-256-GCM
// ──────────────────────────────────────────────────────────────
TEST_CASE("AES-256-GCM encrypts then decrypts to original plaintext", "[crypto][aes-gcm]") {
    auto key = CryptoEngine::randomBytes(32);
    auto baseIV = CryptoEngine::randomBytes(12);
    std::vector<unsigned char> pt{'h', 'e', 'l', 'l', 'o', ' ', 'v', '2', 'x'};
    auto ep = CryptoEngine::aesGcmEncrypt(key, pt, 1, baseIV);

    REQUIRE(ep.iv.size() == 12);
    REQUIRE(ep.tag.size() == 16);
    REQUIRE(ep.ciphertext.size() == pt.size());

    auto out = CryptoEngine::aesGcmDecrypt(key, ep, 1, baseIV);
    REQUIRE(out == pt);
}

TEST_CASE("AES-256-GCM tag tampering causes decryption failure", "[crypto][aes-gcm]") {
    auto key = CryptoEngine::randomBytes(32);
    auto baseIV = CryptoEngine::randomBytes(12);
    std::vector<unsigned char> pt{'s', 'e', 'c', 'r', 'e', 't'};
    auto ep = CryptoEngine::aesGcmEncrypt(key, pt, 5, baseIV);

    ep.tag[0] ^= 0xFF;
    auto out = CryptoEngine::aesGcmDecrypt(key, ep, 5, baseIV);
    REQUIRE(out.empty());
}

TEST_CASE("AES-256-GCM ciphertext tampering causes decryption failure", "[crypto][aes-gcm]") {
    auto key = CryptoEngine::randomBytes(32);
    auto baseIV = CryptoEngine::randomBytes(12);
    std::vector<unsigned char> pt{'p', 'a', 'y', 'l', 'o', 'a', 'd'};
    auto ep = CryptoEngine::aesGcmEncrypt(key, pt, 7, baseIV);

    ep.ciphertext[0] ^= 0x01;
    auto out = CryptoEngine::aesGcmDecrypt(key, ep, 7, baseIV);
    REQUIRE(out.empty());
}

TEST_CASE("AES-256-GCM wrong key causes decryption failure", "[crypto][aes-gcm]") {
    auto key1 = CryptoEngine::randomBytes(32);
    auto key2 = CryptoEngine::randomBytes(32);
    auto baseIV = CryptoEngine::randomBytes(12);
    std::vector<unsigned char> pt{'v', '2', 'x'};
    auto ep = CryptoEngine::aesGcmEncrypt(key1, pt, 11, baseIV);
    auto out = CryptoEngine::aesGcmDecrypt(key2, ep, 11, baseIV);
    REQUIRE(out.empty());
}

TEST_CASE("AES-256-GCM wrong packet number (nonce) causes decryption failure", "[crypto][aes-gcm]") {
    auto key = CryptoEngine::randomBytes(32);
    auto baseIV = CryptoEngine::randomBytes(12);
    std::vector<unsigned char> pt{'r', 'e', 'p', 'l', 'a', 'y'};
    auto ep = CryptoEngine::aesGcmEncrypt(key, pt, 100, baseIV);
    auto out = CryptoEngine::aesGcmDecrypt(key, ep, 101, baseIV);
    REQUIRE(out.empty());
}

TEST_CASE("AES-256-GCM same plaintext encrypted twice with different packet numbers yields different ciphertexts", "[crypto][aes-gcm]") {
    auto key = CryptoEngine::randomBytes(32);
    auto baseIV = CryptoEngine::randomBytes(12);
    std::vector<unsigned char> pt{'s', 'a', 'm', 'e'};
    auto ep1 = CryptoEngine::aesGcmEncrypt(key, pt, 1, baseIV);
    auto ep2 = CryptoEngine::aesGcmEncrypt(key, pt, 2, baseIV);
    REQUIRE(ep1.ciphertext != ep2.ciphertext);
    REQUIRE(ep1.iv != ep2.iv);
}

TEST_CASE("AES-256-GCM round-trip on a 1KB random message", "[crypto][aes-gcm]") {
    auto key = CryptoEngine::randomBytes(32);
    auto baseIV = CryptoEngine::randomBytes(12);
    auto pt = CryptoEngine::randomBytes(1024);
    auto ep = CryptoEngine::aesGcmEncrypt(key, pt, 42, baseIV);
    auto out = CryptoEngine::aesGcmDecrypt(key, ep, 42, baseIV);
    REQUIRE(out == pt);
}

// ──────────────────────────────────────────────────────────────
// OpenSSL failure paths — every aesGcmEncrypt/Decrypt return
// value is now checked. These tests pin the "return empty on
// failure" contract that the rest of the codebase relies on.
// ──────────────────────────────────────────────────────────────
TEST_CASE("aesGcmEncrypt: empty key (size != 32) returns empty payload",
          "[crypto][aes-gcm][failure]") {
    std::vector<unsigned char> bad;
    std::vector<unsigned char> baseIV(12, 0x42);
    std::vector<unsigned char> pt{'h','i'};
    auto ep = CryptoEngine::aesGcmEncrypt(bad, pt, 0, baseIV);
    REQUIRE(ep.ciphertext.empty());
    REQUIRE(ep.tag.empty());
}

TEST_CASE("aesGcmEncrypt: undersized base IV (size != 12) returns empty payload",
          "[crypto][aes-gcm][failure]") {
    auto key = CryptoEngine::randomBytes(32);
    std::vector<unsigned char> shortIV(8, 0x77);
    std::vector<unsigned char> pt{'h','i'};
    auto ep = CryptoEngine::aesGcmEncrypt(key, pt, 0, shortIV);
    REQUIRE(ep.ciphertext.empty());
    REQUIRE(ep.tag.empty());
}

TEST_CASE("aesGcmDecrypt: truncated tag (size != 16) returns empty plaintext",
          "[crypto][aes-gcm][failure]") {
    auto key = CryptoEngine::randomBytes(32);
    auto baseIV = CryptoEngine::randomBytes(12);
    auto pt = CryptoEngine::randomBytes(64);
    auto ep = CryptoEngine::aesGcmEncrypt(key, pt, 1, baseIV);
    REQUIRE_FALSE(ep.tag.empty());
    ep.tag.resize(8);   // Truncate the GCM tag
    auto out = CryptoEngine::aesGcmDecrypt(key, ep, 1, baseIV);
    REQUIRE(out.empty());
}

TEST_CASE("signECDSA: nullptr private key returns empty signature",
          "[crypto][ecdsa][failure]") {
    std::vector<unsigned char> data{'a','b','c'};
    auto sig = CryptoEngine::signECDSA(nullptr, data);
    REQUIRE(sig.empty());
}

TEST_CASE("verifyECDSA: nullptr public key returns false",
          "[crypto][ecdsa][failure]") {
    std::vector<unsigned char> data{'a','b','c'};
    std::vector<unsigned char> sig{0xDE, 0xAD, 0xBE, 0xEF};
    REQUIRE_FALSE(CryptoEngine::verifyECDSA(nullptr, data, sig));
}

TEST_CASE("verifyECDSA: empty signature returns false even with valid key",
          "[crypto][ecdsa][failure]") {
    EVP_PKEY* k = CryptoEngine::generateECDSAKeyPair();
    REQUIRE(k != nullptr);
    std::vector<unsigned char> data{'h','e','l','l','o'};
    std::vector<unsigned char> empty;
    REQUIRE_FALSE(CryptoEngine::verifyECDSA(k, data, empty));
    EVP_PKEY_free(k);
}

// ──────────────────────────────────────────────────────────────
// ECDSA P-256
// ──────────────────────────────────────────────────────────────
TEST_CASE("ECDSA P-256 keygen returns a non-null EVP_PKEY", "[crypto][ecdsa]") {
    EVP_PKEY* k = CryptoEngine::generateECDSAKeyPair();
    REQUIRE(k != nullptr);
    EVP_PKEY_free(k);
}

TEST_CASE("ECDSA public key DER is non-empty and parseable round-trip", "[crypto][ecdsa]") {
    EVP_PKEY* k = CryptoEngine::generateECDSAKeyPair();
    REQUIRE(k != nullptr);
    auto der = CryptoEngine::getECDSAPublicKeyDer(k);
    REQUIRE_FALSE(der.empty());

    EVP_PKEY* loaded = CryptoEngine::loadECDSAPublicKeyDer(der);
    REQUIRE(loaded != nullptr);

    EVP_PKEY_free(k);
    EVP_PKEY_free(loaded);
}

TEST_CASE("ECDSA sign/verify succeeds with matching keys and untampered data", "[crypto][ecdsa]") {
    EVP_PKEY* k = CryptoEngine::generateECDSAKeyPair();
    std::vector<unsigned char> msg{'a', 'u', 't', 'h'};
    auto sig = CryptoEngine::signECDSA(k, msg);
    REQUIRE_FALSE(sig.empty());
    REQUIRE(CryptoEngine::verifyECDSA(k, msg, sig));
    EVP_PKEY_free(k);
}

TEST_CASE("ECDSA verify fails with the wrong key", "[crypto][ecdsa]") {
    EVP_PKEY* signer = CryptoEngine::generateECDSAKeyPair();
    EVP_PKEY* impostor = CryptoEngine::generateECDSAKeyPair();
    std::vector<unsigned char> msg{'i', 'm', 'p', 'o', 's', 't', 'o', 'r'};
    auto sig = CryptoEngine::signECDSA(signer, msg);
    REQUIRE_FALSE(CryptoEngine::verifyECDSA(impostor, msg, sig));
    EVP_PKEY_free(signer);
    EVP_PKEY_free(impostor);
}

TEST_CASE("ECDSA verify fails when data is tampered after signing", "[crypto][ecdsa]") {
    EVP_PKEY* k = CryptoEngine::generateECDSAKeyPair();
    std::vector<unsigned char> msg{'o', 'r', 'i', 'g'};
    auto sig = CryptoEngine::signECDSA(k, msg);
    msg[0] ^= 0x01;
    REQUIRE_FALSE(CryptoEngine::verifyECDSA(k, msg, sig));
    EVP_PKEY_free(k);
}

TEST_CASE("ECDSA verify fails when signature bits are flipped", "[crypto][ecdsa]") {
    EVP_PKEY* k = CryptoEngine::generateECDSAKeyPair();
    std::vector<unsigned char> msg{'m', 's', 'g'};
    auto sig = CryptoEngine::signECDSA(k, msg);
    REQUIRE_FALSE(sig.empty());
    sig[sig.size() / 2] ^= 0x80;
    REQUIRE_FALSE(CryptoEngine::verifyECDSA(k, msg, sig));
    EVP_PKEY_free(k);
}

TEST_CASE("ECDSA signature for message A does NOT validate message B (message binding)",
          "[crypto][ecdsa][replay]") {
    // Sign msgA, then attempt to verify the same signature against an
    // unrelated msgB. This is the classic "replay the sig under a new
    // payload" attack — must fail, because ECDSA signs SHA-256(msg).
    EVP_PKEY* k = CryptoEngine::generateECDSAKeyPair();
    std::vector<unsigned char> msgA{'p', 'a', 'y', 'l', 'o', 'a', 'd', '_', 'A'};
    std::vector<unsigned char> msgB{'p', 'a', 'y', 'l', 'o', 'a', 'd', '_', 'B'};

    auto sigA = CryptoEngine::signECDSA(k, msgA);
    REQUIRE_FALSE(sigA.empty());
    REQUIRE(CryptoEngine::verifyECDSA(k, msgA, sigA));       // honest verify
    REQUIRE_FALSE(CryptoEngine::verifyECDSA(k, msgB, sigA)); // attacker: replay under new msg

    EVP_PKEY_free(k);
}

// ──────────────────────────────────────────────────────────────
// Base64
// ──────────────────────────────────────────────────────────────
TEST_CASE("Base64 round-trip preserves bytes", "[crypto][base64]") {
    std::vector<unsigned char> data{0x00, 0x01, 0x02, 0xFE, 0xFF, 'A', 'b', '7'};
    auto encoded = CryptoEngine::base64Encode(data);
    REQUIRE_FALSE(encoded.empty());
    auto decoded = CryptoEngine::base64Decode(encoded);
    REQUIRE(decoded == data);
}

TEST_CASE("Base64 of empty input returns empty output (both directions)", "[crypto][base64]") {
    REQUIRE(CryptoEngine::base64Encode({}).empty());
    REQUIRE(CryptoEngine::base64Decode("").empty());
}

TEST_CASE("Base64 round-trip on a random 256-byte blob", "[crypto][base64]") {
    auto data = CryptoEngine::randomBytes(256);
    auto encoded = CryptoEngine::base64Encode(data);
    auto decoded = CryptoEngine::base64Decode(encoded);
    REQUIRE(decoded == data);
}

// ──────────────────────────────────────────────────────────────
// Random bytes
// ──────────────────────────────────────────────────────────────
TEST_CASE("randomBytes returns the requested length", "[crypto][random]") {
    REQUIRE(CryptoEngine::randomBytes(0).size() == 0);
    REQUIRE(CryptoEngine::randomBytes(16).size() == 16);
    REQUIRE(CryptoEngine::randomBytes(32).size() == 32);
    REQUIRE(CryptoEngine::randomBytes(1024).size() == 1024);
}

TEST_CASE("randomBytes produces unique outputs across calls (no constant)", "[crypto][random]") {
    std::set<std::vector<unsigned char>> seen;
    for (int i = 0; i < 50; ++i) seen.insert(CryptoEngine::randomBytes(32));
    REQUIRE(seen.size() == 50);
}

// ──────────────────────────────────────────────────────────────
// Payload serialization
// ──────────────────────────────────────────────────────────────
TEST_CASE("serializePayload + deserializePayload round-trips correctly", "[crypto][payload]") {
    auto data = CryptoEngine::serializePayload("V3", 42, 14.5, -0.3, 1.57, 6400.1, 3500.2, 12.34);
    REQUIRE_FALSE(data.empty());

    std::string vid;
    uint64_t seq = 0;
    double speed = 0, accel = 0, heading = 0, posx = 0, posy = 0, ts = 0;
    REQUIRE(CryptoEngine::deserializePayload(data, vid, seq, speed, accel, heading, posx, posy, ts));
    REQUIRE(vid == "V3");
    REQUIRE(seq == 42);
    REQUIRE(speed == Approx(14.5));
    REQUIRE(accel == Approx(-0.3));
    REQUIRE(heading == Approx(1.57));
    REQUIRE(posx == Approx(6400.1));
    REQUIRE(posy == Approx(3500.2));
    REQUIRE(ts == Approx(12.34));
}

TEST_CASE("deserializePayload returns false on garbage input", "[crypto][payload]") {
    std::vector<unsigned char> garbage{'n', 'o', 't', '|', 'a', '|', 'p', 'a', 'y', 'l', 'o', 'a', 'd'};
    std::string vid;
    uint64_t seq = 0;
    double speed = 0, accel = 0, heading = 0, posx = 0, posy = 0, ts = 0;
    REQUIRE_FALSE(CryptoEngine::deserializePayload(garbage, vid, seq, speed, accel, heading, posx, posy, ts));
}

// ──────────────────────────────────────────────────────────────
// Phase 2 Step 0C: length-prefixed binary serialization regression
// tests. The legacy pipe-delimited format silently corrupted on
// vids containing '|', lost double precision via std::to_string,
// and rejected legitimate empty vids. These tests pin the
// new format's contract.
// ──────────────────────────────────────────────────────────────
namespace {
struct PayloadFields {
    std::string vid;
    uint64_t seq = 0;
    double speed = 0, accel = 0, heading = 0;
    double posx = 0, posy = 0, ts = 0;
};

bool roundTrip(const std::string& vid, uint64_t seq,
               double speed, double accel, double heading,
               double posx, double posy, double ts,
               PayloadFields& out) {
    auto bytes = CryptoEngine::serializePayload(vid, seq, speed, accel, heading,
                                                  posx, posy, ts);
    if (bytes.empty() && vid.size() <= UINT16_MAX) return false;
    return CryptoEngine::deserializePayload(bytes, out.vid, out.seq,
                                              out.speed, out.accel, out.heading,
                                              out.posx, out.posy, out.ts);
}
}  // namespace

TEST_CASE("serializePayload: vid containing '|' round-trips losslessly",
          "[crypto][payload][step0c]") {
    PayloadFields out;
    REQUIRE(roundTrip("CAR|ROGUE", 1, 10.0, 0.0, 0.0, 0.0, 0.0, 0.0, out));
    REQUIRE(out.vid == "CAR|ROGUE");
}

TEST_CASE("serializePayload: vid containing embedded '\\0' round-trips losslessly",
          "[crypto][payload][step0c]") {
    std::string vid("V\0HIDDEN", 8);  // 'V' '\0' 'H' 'I' 'D' 'D' 'E' 'N'
    PayloadFields out;
    REQUIRE(roundTrip(vid, 2, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, out));
    REQUIRE(out.vid.size() == 8);
    REQUIRE(out.vid == vid);
}

TEST_CASE("serializePayload: empty vid round-trips losslessly",
          "[crypto][payload][step0c]") {
    PayloadFields out;
    REQUIRE(roundTrip("", 99, 7.5, -1.5, 0.0, 1.0, 2.0, 3.0, out));
    REQUIRE(out.vid.empty());
    REQUIRE(out.seq == 99);
    REQUIRE(out.speed == 7.5);
}

TEST_CASE("serializePayload: max-length vid (UINT16_MAX) round-trips",
          "[crypto][payload][step0c][edge]") {
    std::string longVid(UINT16_MAX, 'X');
    PayloadFields out;
    REQUIRE(roundTrip(longVid, 1, 0, 0, 0, 0, 0, 0, out));
    REQUIRE(out.vid.size() == UINT16_MAX);
    REQUIRE(out.vid == longVid);
}

TEST_CASE("serializePayload: vid longer than UINT16_MAX returns empty",
          "[crypto][payload][step0c][edge]") {
    std::string tooLong(UINT16_MAX + 1, 'X');
    auto bytes = CryptoEngine::serializePayload(tooLong, 1, 0, 0, 0, 0, 0, 0);
    REQUIRE(bytes.empty());
}

TEST_CASE("serializePayload: doubles preserve NaN/Inf/-0.0 bit-for-bit",
          "[crypto][payload][step0c][ieee754]") {
    const double nanv  = std::numeric_limits<double>::quiet_NaN();
    const double pinf  = std::numeric_limits<double>::infinity();
    const double ninf  = -std::numeric_limits<double>::infinity();
    const double negz  = -0.0;
    const double dmax  = std::numeric_limits<double>::max();
    const double dmin  = std::numeric_limits<double>::denorm_min();

    auto bytes = CryptoEngine::serializePayload("V", 1, nanv, pinf, ninf, negz, dmax, dmin);
    REQUIRE_FALSE(bytes.empty());

    PayloadFields out;
    REQUIRE(CryptoEngine::deserializePayload(bytes, out.vid, out.seq,
                                               out.speed, out.accel, out.heading,
                                               out.posx, out.posy, out.ts));
    // memcmp the doubles bit-for-bit to assert no precision loss.
    REQUIRE(std::memcmp(&out.speed,   &nanv, 8) == 0);
    REQUIRE(std::memcmp(&out.accel,   &pinf, 8) == 0);
    REQUIRE(std::memcmp(&out.heading, &ninf, 8) == 0);
    REQUIRE(std::memcmp(&out.posx,    &negz, 8) == 0);
    REQUIRE(std::memcmp(&out.posy,    &dmax, 8) == 0);
    REQUIRE(std::memcmp(&out.ts,      &dmin, 8) == 0);
}

TEST_CASE("deserializePayload: truncated buffer returns false",
          "[crypto][payload][step0c][negative]") {
    auto good = CryptoEngine::serializePayload("V1", 1, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0);
    REQUIRE_FALSE(good.empty());

    // Strip one byte at a time from the tail and assert we never
    // accept the result.
    for (size_t cut = 1; cut <= good.size(); ++cut) {
        std::vector<unsigned char> truncated(good.begin(), good.end() - cut);
        std::string vid;
        uint64_t seq = 0;
        double s = 0, a = 0, h = 0, x = 0, y = 0, t = 0;
        REQUIRE_FALSE(CryptoEngine::deserializePayload(truncated, vid, seq, s, a, h, x, y, t));
    }
}

TEST_CASE("deserializePayload: declared vid_len > buffer size is rejected (no OOB)",
          "[crypto][payload][step0c][negative]") {
    // Build a 60-byte buffer where vid_len header claims 30000.
    std::vector<unsigned char> evil(60, 0xCC);
    evil[0] = 0x75;  // 0x7530 = 30000 — way bigger than buffer
    evil[1] = 0x30;
    std::string vid;
    uint64_t seq = 0;
    double s = 0, a = 0, h = 0, x = 0, y = 0, t = 0;
    REQUIRE_FALSE(CryptoEngine::deserializePayload(evil, vid, seq, s, a, h, x, y, t));
}

TEST_CASE("deserializePayload: random fuzz never crashes / always returns bool",
          "[crypto][payload][step0c][fuzz]") {
    std::mt19937 rng(0xDEADBEEF);
    std::uniform_int_distribution<size_t> sizeDist(0, 200);
    std::uniform_int_distribution<int> byteDist(0, 255);

    for (int iter = 0; iter < 1000; ++iter) {
        size_t n = sizeDist(rng);
        std::vector<unsigned char> buf(n);
        for (auto& b : buf) b = (unsigned char)byteDist(rng);

        std::string vid;
        uint64_t seq = 0;
        double s = 0, a = 0, h = 0, x = 0, y = 0, t = 0;
        // No assertion on the return value; assertion is "doesn't
        // crash / doesn't UB". ASan + UBSan in CI catch any
        // out-of-bounds read or unaligned access.
        bool ok = CryptoEngine::deserializePayload(buf, vid, seq, s, a, h, x, y, t);
        (void)ok;
    }
    REQUIRE(true);  // we made it here without crashing
}

TEST_CASE("serializePayload: byte size matches vid_len + 58",
          "[crypto][payload][step0c][format]") {
    auto a = CryptoEngine::serializePayload("",       1, 0, 0, 0, 0, 0, 0);
    auto b = CryptoEngine::serializePayload("V",      1, 0, 0, 0, 0, 0, 0);
    auto c = CryptoEngine::serializePayload("HELLO",  1, 0, 0, 0, 0, 0, 0);
    REQUIRE(a.size() == 0 + 58);   // 2 (len header) + 0 (vid) + 8 (seq) + 6*8 (doubles)
    REQUIRE(b.size() == 1 + 58);
    REQUIRE(c.size() == 5 + 58);
}

// ──────────────────────────────────────────────────────────────
// OpenSslRaii wrappers
// ──────────────────────────────────────────────────────────────
TEST_CASE("OpenSslRaii: EvpPkeyPtr frees the underlying key on scope exit", "[crypto][raii]") {
    // We can't observe the free directly, but we can use the wrapper
    // through a sign+verify cycle to prove .get() returns a usable
    // key and the destructor doesn't double-free / corrupt state.
    IoavCrypto::EvpPkeyPtr pkey{ CryptoEngine::generateECDSAKeyPair() };
    REQUIRE(pkey);
    std::vector<unsigned char> data{'r', 'a', 'i', 'i'};
    auto sig = CryptoEngine::signECDSA(pkey.get(), data);
    REQUIRE(CryptoEngine::verifyECDSA(pkey.get(), data, sig));
}

TEST_CASE("OpenSslRaii: empty EvpPkeyPtr is safe to destruct", "[crypto][raii]") {
    IoavCrypto::EvpPkeyPtr pkey;  // null
    REQUIRE_FALSE(pkey);
    // destructor runs at scope exit — must not crash
}

// ── Phase 5 Step 2: base64 edge cases ───────────────────────

TEST_CASE("base64Encode: empty input returns empty string", "[crypto][base64]") {
    std::vector<unsigned char> empty;
    REQUIRE(CryptoEngine::base64Encode(empty).empty());
}

TEST_CASE("base64Decode: invalid base64 returns empty", "[crypto][base64]") {
    // Single byte is not valid base64 padding
    auto result = CryptoEngine::base64Decode("!");
    REQUIRE(result.empty());
}

// ── Phase 5 Step 8: appendBigEndian64 ───────────────────────

TEST_CASE("appendBigEndian64: encodes 0x0102030405060708 correctly",
          "[crypto][seq][bigendian]") {
    std::vector<unsigned char> out;
    CryptoSizes::appendBigEndian64(out, 0x0102030405060708ULL);
    REQUIRE(out.size() == 8);
    REQUIRE(out[0] == 0x01);
    REQUIRE(out[1] == 0x02);
    REQUIRE(out[2] == 0x03);
    REQUIRE(out[3] == 0x04);
    REQUIRE(out[4] == 0x05);
    REQUIRE(out[5] == 0x06);
    REQUIRE(out[6] == 0x07);
    REQUIRE(out[7] == 0x08);
}

TEST_CASE("appendBigEndian64: zero encodes as 8 zero bytes",
          "[crypto][seq][bigendian]") {
    std::vector<unsigned char> out;
    CryptoSizes::appendBigEndian64(out, 0);
    REQUIRE(out.size() == 8);
    for (auto b : out) REQUIRE(b == 0x00);
}

TEST_CASE("SimulatedCA: verifyCertificate with corrupted CA key returns false",
          "[crypto][ca][verify]") {
    // Default ctor uses internal production crypto singleton.
    SimulatedCA ca;
    IoavCrypto::EvpPkeyPtr key{ CryptoEngine::generateECDSAKeyPair() };
    auto pubDer = CryptoEngine::getECDSAPublicKeyDer(key.get());
    auto cert = ca.issueCertificate("V1", pubDer, 0, 1e6, 100, 0x7);

    // Verify with the correct CA — should pass
    REQUIRE(ca.verifyCertificate(cert, 500.0));

    // Corrupt the CA signature — should fail
    cert.caSignature[0] ^= 0xFF;
    REQUIRE_FALSE(ca.verifyCertificate(cert, 500.0));
}

// ──────────────────────────────────────────────────────────────
// Cross-cutting: signed-and-encrypted V2X message round-trip
// ──────────────────────────────────────────────────────────────
TEST_CASE("End-to-end: serialized payload signed with ECDSA, encrypted with AES-GCM, decrypted, verified", "[crypto][e2e]") {
    EVP_PKEY* signer = CryptoEngine::generateECDSAKeyPair();
    auto key = CryptoEngine::randomBytes(32);
    auto baseIV = CryptoEngine::randomBytes(12);

    auto payload = CryptoEngine::serializePayload("V1", 7, 13.0, 0.5, 0.0, 100.0, 200.0, 9.99);
    auto sig = CryptoEngine::signECDSA(signer, payload);
    REQUIRE_FALSE(sig.empty());

    auto ep = CryptoEngine::aesGcmEncrypt(key, payload, 7, baseIV);
    auto decrypted = CryptoEngine::aesGcmDecrypt(key, ep, 7, baseIV);
    REQUIRE(decrypted == payload);

    REQUIRE(CryptoEngine::verifyECDSA(signer, decrypted, sig));
    EVP_PKEY_free(signer);
}
