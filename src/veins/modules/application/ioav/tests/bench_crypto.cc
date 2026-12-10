// ============================================================
// Phase 4 Step 3: Crypto Performance Benchmark Harness
//
// Catch2 v2.13.10 BENCHMARK suite measuring latency of all
// cryptographic primitives used in the IOAV security module.
//
// Build:  make bench LIBOQS_PREFIX=$HOME/local
// Run:    ./bin/ioav_bench --benchmark-samples=100
// ============================================================

#define CATCH_CONFIG_MAIN
#define CATCH_CONFIG_ENABLE_BENCHMARKING
#include "catch2/catch.hpp"

#include "crypto/CryptoEngine.h"
#include "crypto/OpenSslRaii.h"
#include "tls/TlsLabels.h"

#include <vector>
#include <string>
#include <cstdint>

namespace BenchConfig {
    inline constexpr size_t kSmallPayload  = 1024;    // 1 KB
    inline constexpr size_t kLargePayload  = 65536;   // 64 KB
    inline constexpr size_t kSignMsgLen    = 64;      // ECDSA message
    inline constexpr size_t kHkdfOutputLen = 32;      // standard key derivation
    inline constexpr uint64_t kPacketNum   = 42;      // arbitrary packet seq for AES-GCM nonce derivation
}

// ── Helpers ───────────────────────────────────────────────────

static std::vector<unsigned char> makePayload(size_t n) {
    std::vector<unsigned char> buf(n);
    for (size_t i = 0; i < n; ++i) buf[i] = static_cast<unsigned char>(i & 0xFF);
    return buf;
}

// ── SHA ────────────────────────────────────────────────────────

TEST_CASE("Bench: SHA-256 1 KB", "[bench][sha]") {
    auto data = makePayload(BenchConfig::kSmallPayload);
    BENCHMARK("SHA-256 1KB") {
        return CryptoEngine::sha256(data);
    };
}

TEST_CASE("Bench: SHA-384 1 KB", "[bench][sha]") {
    auto data = makePayload(BenchConfig::kSmallPayload);
    BENCHMARK("SHA-384 1KB") {
        return CryptoEngine::sha384(data);
    };
}

// ── AES-256-GCM ───────────────────────────────────────────────

TEST_CASE("Bench: AES-256-GCM encrypt/decrypt 1 KB", "[bench][aes]") {
    auto key = CryptoEngine::randomBytes(CryptoSizes::kAes256KeyLen);
    auto iv  = CryptoEngine::randomBytes(CryptoSizes::kGcmIvLen);
    auto plaintext = makePayload(BenchConfig::kSmallPayload);

    BENCHMARK("AES-256-GCM encrypt 1KB") {
        return CryptoEngine::aesGcmEncrypt(key, plaintext,
                                            BenchConfig::kPacketNum, iv);
    };

    auto ep = CryptoEngine::aesGcmEncrypt(key, plaintext,
                                           BenchConfig::kPacketNum, iv);
    BENCHMARK("AES-256-GCM decrypt 1KB") {
        return CryptoEngine::aesGcmDecrypt(key, ep,
                                            BenchConfig::kPacketNum, iv);
    };
}

TEST_CASE("Bench: AES-256-GCM encrypt 64 KB", "[bench][aes]") {
    auto key = CryptoEngine::randomBytes(CryptoSizes::kAes256KeyLen);
    auto iv  = CryptoEngine::randomBytes(CryptoSizes::kGcmIvLen);
    auto plaintext = makePayload(BenchConfig::kLargePayload);

    BENCHMARK("AES-256-GCM encrypt 64KB") {
        return CryptoEngine::aesGcmEncrypt(key, plaintext,
                                            BenchConfig::kPacketNum, iv);
    };
}

// ── X25519 ────────────────────────────────────────────────────

TEST_CASE("Bench: X25519 keypair generation", "[bench][x25519]") {
    BENCHMARK("X25519 keygen") {
        return CryptoEngine::generateX25519KeyPair();
    };
}

TEST_CASE("Bench: X25519 ECDH derive", "[bench][x25519]") {
    auto alice = CryptoEngine::generateX25519KeyPair();
    auto bob   = CryptoEngine::generateX25519KeyPair();

    BENCHMARK("X25519 ECDH") {
        return CryptoEngine::performX25519(alice.privateKey, bob.publicKey);
    };
}

// ── Kyber-768 ─────────────────────────────────────────────────

TEST_CASE("Bench: Kyber-768 keypair generation", "[bench][kyber]") {
    BENCHMARK("Kyber-768 keygen") {
        return CryptoEngine::generateKyberKeyPair();
    };
}

TEST_CASE("Bench: Kyber-768 encaps/decaps", "[bench][kyber]") {
    auto server = CryptoEngine::generateKyberKeyPair();
    std::vector<unsigned char> ct;

    BENCHMARK("Kyber-768 encaps") {
        ct.clear();
        return CryptoEngine::kyberEncaps(server.publicKey, ct);
    };

    // Pre-encaps for decaps benchmark
    std::vector<unsigned char> ctFixed;
    auto sharedEncaps = CryptoEngine::kyberEncaps(server.publicKey, ctFixed);

    BENCHMARK("Kyber-768 decaps") {
        return CryptoEngine::kyberDecaps(server.privateKey, ctFixed);
    };
}

// ── HKDF ──────────────────────────────────────────────────────

TEST_CASE("Bench: HKDF-SHA256 extract + expand", "[bench][hkdf]") {
    auto salt = CryptoEngine::randomBytes(BenchConfig::kHkdfOutputLen);
    auto ikm  = CryptoEngine::randomBytes(BenchConfig::kHkdfOutputLen);

    BENCHMARK("HKDF-SHA256 extract+expand") {
        auto prk = CryptoEngine::hkdfExtract(salt, ikm);
        return CryptoEngine::hkdfExpandLabel(prk,
            ioav::tls::labels::kClientHsTraffic, BenchConfig::kHkdfOutputLen);
    };
}

TEST_CASE("Bench: HKDF-SHA384 extract + expand", "[bench][hkdf]") {
    auto salt = CryptoEngine::randomBytes(CryptoSizes::kSha384Len);
    auto ikm  = CryptoEngine::randomBytes(CryptoSizes::kSha384Len);

    BENCHMARK("HKDF-SHA384 extract+expand") {
        auto prk = CryptoEngine::hkdfExtractSha384(salt, ikm);
        return CryptoEngine::hkdfExpandLabelSha384(prk,
            ioav::tls::labels::kClientHsTraffic, BenchConfig::kHkdfOutputLen);
    };
}

// ── ECDSA P-256 ───────────────────────────────────────────────

TEST_CASE("Bench: ECDSA P-256 sign/verify", "[bench][ecdsa]") {
    IoavCrypto::EvpPkeyPtr key{ CryptoEngine::generateECDSAKeyPair() };
    REQUIRE(key != nullptr);
    auto msg = makePayload(BenchConfig::kSignMsgLen);

    BENCHMARK("ECDSA P-256 sign") {
        return CryptoEngine::signECDSA(key.get(), msg);
    };

    auto sig = CryptoEngine::signECDSA(key.get(), msg);
    BENCHMARK("ECDSA P-256 verify") {
        return CryptoEngine::verifyECDSA(key.get(), msg, sig);
    };
}

// ── Full hybrid handshake (end-to-end) ────────────────────────

TEST_CASE("Bench: Full hybrid TLS handshake", "[bench][handshake]") {
    BENCHMARK("Hybrid handshake (keygen+encaps+decaps+HKDF)") {
        // Server generates both key types
        auto serverX = CryptoEngine::generateX25519KeyPair();
        auto serverK = CryptoEngine::generateKyberKeyPair();

        // Client generates X25519 + performs ECDH + Kyber encaps
        auto clientX = CryptoEngine::generateX25519KeyPair();
        auto x25519Secret = CryptoEngine::performX25519(
            clientX.privateKey, serverX.publicKey);

        std::vector<unsigned char> kyberCt;
        auto kyberSecret = CryptoEngine::kyberEncaps(
            serverK.publicKey, kyberCt);

        // Server side: X25519 derive + Kyber decaps
        auto serverX25519 = CryptoEngine::performX25519(
            serverX.privateKey, clientX.publicKey);
        auto serverKyber = CryptoEngine::kyberDecaps(
            serverK.privateKey, kyberCt);

        // HKDF key schedule — RFC 8446 §7.1 with SHA-384
        auto combined = x25519Secret;
        combined.insert(combined.end(),
                        kyberSecret.begin(), kyberSecret.end());

        std::vector<unsigned char> zeroSalt(CryptoSizes::kSha384Len, 0);
        auto hashEmpty = CryptoEngine::sha384({});

        // Early Secret → Derive-Secret → Handshake Secret
        auto earlySecret = CryptoEngine::hkdfExtractSha384(zeroSalt, zeroSalt);
        auto derivedHS = CryptoEngine::hkdfExpandLabelSha384(
            earlySecret, ioav::tls::labels::kDerived,
            hashEmpty, CryptoSizes::kSha384Len);
        auto hsSecret = CryptoEngine::hkdfExtractSha384(derivedHS, combined);

        auto transcriptHash = hashEmpty;  // simplified — no real transcript
        auto clientKey = CryptoEngine::hkdfExpandLabelSha384(
            hsSecret, ioav::tls::labels::kClientHsTraffic,
            transcriptHash, CryptoSizes::kAes256KeyLen);
        return clientKey;
    };
}
