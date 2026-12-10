#pragma once
#include "OpenSslRaii.h"
#include "CryptoResult.h"
#include <openssl/crypto.h>  // OPENSSL_cleanse (FV-3: KeyPair zeroizing dtor)
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>
#include <openssl/rand.h>
#include <openssl/ec.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <climits>
#include <vector>
#include <string>
#include <cstdint>

// ============================================================
// Named cryptographic size constants — RFC/NIST references.
// Every bare 32/12/16/48 in CryptoEngine.cc, TlsHybridEngine.cc,
// and SecurityContext.cc must use one of these.
// ============================================================
namespace CryptoSizes {
    inline constexpr size_t kX25519KeyLen    = 32;  // RFC 7748
    inline constexpr size_t kAes256KeyLen    = 32;  // AES-256
    inline constexpr size_t kGcmIvLen        = 12;  // TLS 1.3 nonce (NIST SP 800-38D)
    inline constexpr size_t kGcmTagLen       = 16;  // GCM auth tag (NIST SP 800-38D)
    inline constexpr size_t kNonceXorBytes   = 8;   // per-packet IV XOR width
    inline constexpr size_t kSharedSecretLen = 32;  // X25519 & Kyber-768
    inline constexpr size_t kSha256Len       = 32;  // SHA-256 output
    inline constexpr size_t kSha384Len       = 48;  // SHA-384 output
    inline constexpr size_t kSeqEncodingLen  = 8;   // sizeof(uint64_t) on wire

    // Append a uint64_t in big-endian byte order to a vector.
    // Used for packet-sequence encoding in ECDSA toSign buffers.
    inline void appendBigEndian64(std::vector<unsigned char>& out, uint64_t val) {
        for (int i = static_cast<int>(kSeqEncodingLen) - 1; i >= 0; --i)
            out.push_back(static_cast<unsigned char>((val >> (CHAR_BIT * i)) & 0xFF));
    }
}

// ============================================================
// Key Pair (raw bytes)
// ============================================================
struct KeyPair {
    std::vector<unsigned char> publicKey;
    std::vector<unsigned char> privateKey;

    // FV-3 FIX: zeroize private key material on destruction.
    // Without this, any KeyPair leaving scope leaks its privateKey
    // bytes (up to 2,400 B for Kyber-768) in freed heap memory.
    ~KeyPair() {
        if (!privateKey.empty()) {
            OPENSSL_cleanse(privateKey.data(), privateKey.size());
        }
    }
    KeyPair() = default;
    KeyPair(KeyPair&& other) noexcept
        : publicKey(std::move(other.publicKey)),
          privateKey(std::move(other.privateKey)) {}
    KeyPair& operator=(KeyPair&& other) noexcept {
        if (this != &other) {
            if (!privateKey.empty()) {
                OPENSSL_cleanse(privateKey.data(), privateKey.size());
            }
            publicKey  = std::move(other.publicKey);
            privateKey = std::move(other.privateKey);
        }
        return *this;
    }
    KeyPair(const KeyPair&) = delete;
    KeyPair& operator=(const KeyPair&) = delete;
};

// ============================================================
// AES-256-GCM Encrypted Payload
// ============================================================
struct EncryptedPayload {
    std::vector<unsigned char> ciphertext;
    std::vector<unsigned char> iv;    // 12 bytes (TLS 1.3 nonce)
    std::vector<unsigned char> tag;   // 16 bytes (GCM auth tag)
};

// ============================================================
// ECDSA P-256 Certificate (simulated PKI)
//
// Phase 3 additions:
//   • l2Address  (Step 3) binds the cert to a specific L2 MAC so
//     a stolen cert cannot be used from a different address.
//     Default -1 means "unbound" — handshake / telemetry receive
//     paths reject certs with `l2Address < 0` to avoid silent
//     privilege escalation from pre-Phase-3 state.
//   • sspBitmask (Step 5) carries IEEE 1609.2 Service-Specific
//     Permissions — a bitmask of which message classes the cert
//     holder is allowed to emit. The RSU checks the relevant
//     bit before accepting witness reports, congestion alerts,
//     etc. See security/PsidSsp.h for the bit definitions.
//
// Both fields are covered by the CA signature (see
// SimulatedCA::buildCaSigInput) so an attacker cannot flip them
// on the wire without invalidating the signature.
// ============================================================
struct Certificate {
    std::string subjectId;
    std::vector<unsigned char> publicKeyDer;
    std::vector<unsigned char> caSignature;
    double   validFrom   = 0;
    double   validUntil  = 0;
    long     l2Address   = -1;   // Phase 3 Step 3 — bound L2 MAC
    uint32_t sspBitmask  = 0;    // Phase 3 Step 5 — PSID/SSP permissions
    bool     revoked     = false;
};

// ============================================================
// CryptoEngine: Real OpenSSL-based cryptographic operations.
//
// All methods are stateless static helpers — declarations live here,
// definitions in CryptoEngine.cc. Header-only inline was 510 lines
// recompiled by every translation unit; the split cut object size
// roughly in half and made dep tracking meaningful.
//
// CryptoEngine is the *implementation*; ICryptoEngine is the
// *interface* used by production DI. The two stay separate so that:
//   1. Existing tests (test_crypto_engine.cc, test_hkdf.cc, etc.)
//      keep their `CryptoEngine::sha256(...)` static syntax.
//   2. Production code uses `crypto->sha256(...)` via an
//      `ICryptoEngine*`, swappable for MockCrypto in tests.
// The production singleton is fetched via `cryptoProduction()`
// (declared in ICryptoEngine.h), which returns a thin adapter
// that forwards to these statics.
// ============================================================
class CryptoEngine {
public:
    // ── SHA-256 ──
    static std::string sha256Hex(const std::string& input);
    static std::vector<unsigned char> sha256(const std::vector<unsigned char>& data);

    // ── HMAC-SHA256 ──
    static std::vector<unsigned char> hmacSha256(const std::vector<unsigned char>& key,
                                                  const std::vector<unsigned char>& data);

    // ── SHA-384 ──
    //
    // Phase 3 Step 4: TLS 1.3 Finished in this sim uses
    // TLS_AES_256_GCM_SHA384, so the transcript hash and the
    // HMAC inside Finished are both SHA-384 (48-byte output).
    // Declared here rather than in a separate digest module so
    // the existing CryptoEngine DI plumbing (sha256, hmacSha256,
    // hkdfExtract, hkdfExpandLabel) stays coherent and every
    // primitive routes through the same error-slot machinery.
    static std::vector<unsigned char> sha384(const std::vector<unsigned char>& data);

    // ── HMAC-SHA384 ──
    static std::vector<unsigned char> hmacSha384(const std::vector<unsigned char>& key,
                                                  const std::vector<unsigned char>& data);

    // ── HKDF with SHA-384 ──
    //
    // Phase 3 Step 4: separate entry points for the SHA-384
    // family so callers don't need to thread a HashAlg enum
    // through every HKDF call site. Byte-for-byte equivalent
    // to the SHA-256 versions except the inner HMAC is
    // SHA-384 and the max OKM length is 255*48 = 12240 bytes.
    //
    // hkdfExpandLabelSha384 produces RFC 8446 §7.1 HkdfLabel
    // bytes identical to hkdfExpandLabel (the layout does not
    // depend on the hash), then runs the SHA-384 expand.
    static std::vector<unsigned char> hkdfExtractSha384(const std::vector<unsigned char>& salt,
                                                         const std::vector<unsigned char>& ikm);
    static std::vector<unsigned char> hkdfExpandSha384(const std::vector<unsigned char>& prk,
                                                        const std::vector<unsigned char>& info,
                                                        size_t length);
    static std::vector<unsigned char> hkdfExpandLabelSha384(const std::vector<unsigned char>& secret,
                                                              const std::string& label, size_t length);

    // 4-parameter overload: includes explicit context bytes in the
    // HkdfLabel structure (RFC 8446 §7.1). The 3-param version
    // above delegates here with an empty context vector.
    static std::vector<unsigned char> hkdfExpandLabelSha384(
            const std::vector<unsigned char>& secret,
            const std::string& label,
            const std::vector<unsigned char>& context,
            size_t length);

    // ── X25519 Key Exchange ──
    // Empty KeyPair on any OpenSSL failure — caller MUST check.
    static KeyPair generateX25519KeyPair();
    static std::vector<unsigned char> performX25519(const std::vector<unsigned char>& myPrivate,
                                                     const std::vector<unsigned char>& peerPublic);

    // ── Kyber-768 / ML-KEM-768 (REAL liboqs) ──
    //
    // Phase 1 completion: swapped from Kyber-1024 to Kyber-768 for
    // spec alignment with the vehicular baseline.
    //
    // Sizes: pub=1184, priv=2400, ct=1088, shared=32 bytes.
    // Asymmetric KEM — the OLD simulatedKyberSharedSecret(pubA, pubB)
    // is GONE, because real Kyber requires the encapsulator to
    // produce both a ciphertext and a secret, and the decapsulator
    // needs the ciphertext + its own private key.
    //
    // Protocol mapping for our TLS handshake:
    //   Server: generateKyberKeyPair → send pub to client.
    //   Client: kyberEncaps(server.pub) → (ct, secret).
    //           Send ct to server in CLIENT_FINISHED.
    //   Server: kyberDecaps(server.priv, ct) → secret.
    //
    // Empty KeyPair / empty vector on any liboqs failure — callers
    // MUST check size before use.
    static KeyPair generateKyberKeyPair();
    // `outCiphertext` receives the encapsulation ciphertext (1088 B).
    // Returns the derived shared secret (32 B) on success, empty on failure.
    static std::vector<unsigned char> kyberEncaps(
            const std::vector<unsigned char>& peerPub,
            std::vector<unsigned char>& outCiphertext);
    // Decapsulates against my Kyber private key. Returns 32-byte
    // shared secret on success; empty on any liboqs failure.
    static std::vector<unsigned char> kyberDecaps(
            const std::vector<unsigned char>& myPrivate,
            const std::vector<unsigned char>& ciphertext);

    // ── AES-256-GCM ──
    // Empty result on any failure (auth fail, ctx alloc, init fail).
    static EncryptedPayload aesGcmEncrypt(const std::vector<unsigned char>& key,
                                           const std::vector<unsigned char>& plaintext,
                                           uint64_t packetNumber,
                                           const std::vector<unsigned char>& baseIV);
    static std::vector<unsigned char> aesGcmDecrypt(const std::vector<unsigned char>& key,
                                                     const EncryptedPayload& ep,
                                                     uint64_t packetNumber,
                                                     const std::vector<unsigned char>& baseIV);
    // AEAD variants: `aad` is authenticated, not encrypted. Empty AAD
    // reproduces aesGcmEncrypt / aesGcmDecrypt exactly.
    static EncryptedPayload aesGcmEncryptAad(const std::vector<unsigned char>& key,
                                              const std::vector<unsigned char>& plaintext,
                                              const std::vector<unsigned char>& aad,
                                              uint64_t packetNumber,
                                              const std::vector<unsigned char>& baseIV);
    static std::vector<unsigned char> aesGcmDecryptAad(const std::vector<unsigned char>& key,
                                                        const EncryptedPayload& ep,
                                                        const std::vector<unsigned char>& aad,
                                                        uint64_t packetNumber,
                                                        const std::vector<unsigned char>& baseIV);

    // ── Secured-BSM wire helpers (revision R1-4) ──
    // Public header (signed + GCM associated data), the 8-byte
    // confidential timestamp, and the ECDSA signature input. The
    // header covers the congestion claim too (Layer 5 acts on it);
    // OMNeT++ code builds it from a message with bsmHeaderOf().
    static std::vector<unsigned char> serializeBsmHeader(const std::string& vid, uint64_t seq,
                                                          double speed, double accel, double heading,
                                                          double posx, double posy,
                                                          double wireTimestamp = 0.0,
                                                          bool congestionReport = false,
                                                          const std::string& congestionRoad = {},
                                                          double claimedSpeed = 0.0);
    static std::vector<unsigned char> serializeTimestamp(double timestamp);
    static bool deserializeTimestamp(const std::vector<unsigned char>& data, double& timestamp);
    static std::vector<unsigned char> bsmSignatureInput(const std::vector<unsigned char>& header,
                                                         const std::string& ciphertextB64,
                                                         const std::string& tagB64,
                                                         const std::string& ivB64,
                                                         uint64_t seq);

    // ── ECDSA P-256 ──
    // generateECDSAKeyPair returns nullptr on failure. Caller owns
    // the EVP_PKEY* and must EVP_PKEY_free it (or use EvpPkeyPtr).
    static EVP_PKEY* generateECDSAKeyPair();
    static std::vector<unsigned char> getECDSAPublicKeyDer(EVP_PKEY* pkey);
    static EVP_PKEY* loadECDSAPublicKeyDer(const std::vector<unsigned char>& der);
    static std::vector<unsigned char> signECDSA(EVP_PKEY* privateKey,
                                                 const std::vector<unsigned char>& data);
    static bool verifyECDSA(EVP_PKEY* publicKey,
                             const std::vector<unsigned char>& data,
                             const std::vector<unsigned char>& signature);

    // ── Base64 ──
    static std::string base64Encode(const std::vector<unsigned char>& data);
    static std::vector<unsigned char> base64Decode(const std::string& encoded);

    // ── HKDF (RFC 5869 / RFC 8446 §7.1) ──
    // hkdfExpand: iterated T(i) = HMAC(PRK, T(i-1) || info || i),
    //             OKM = T(1)||T(2)||... up to 255*HashLen bytes.
    // hkdfExpandLabel: builds the RFC 8446 HkdfLabel struct
    //   { uint16 length; opaque "tls13 "+label; opaque context }
    // and feeds it as `info` to hkdfExpand.
    static std::vector<unsigned char> hkdfExtract(const std::vector<unsigned char>& salt,
                                                   const std::vector<unsigned char>& ikm);
    static std::vector<unsigned char> hkdfExpand(const std::vector<unsigned char>& prk,
                                                  const std::vector<unsigned char>& info,
                                                  size_t length);
    static std::vector<unsigned char> hkdfExpandLabel(const std::vector<unsigned char>& secret,
                                                       const std::string& label, size_t length);

    // ── Random bytes ──
    // Empty vector on RNG failure (entropy starvation). Caller MUST
    // check .size() == n; an all-zero buffer is catastrophic for
    // any downstream key material.
    static std::vector<unsigned char> randomBytes(size_t n);

    // ── Payload serialization for signing/encryption ──
    static std::vector<unsigned char> serializePayload(const std::string& vid, uint64_t seq,
                                                        double speed, double accel, double heading,
                                                        double posx, double posy, double timestamp);
    static bool deserializePayload(const std::vector<unsigned char>& data,
                                    std::string& vid, uint64_t& seq,
                                    double& speed, double& accel, double& heading,
                                    double& posx, double& posy, double& timestamp);

    // ════════════════════════════════════════════════════════════
    // Checked API — errors-as-values variants
    //
    // These are the production-grade "I care about errors"
    // counterparts to the sentinel-returning functions above.
    // They clear the thread-local error slot, call the sentinel
    // function, and convert the result: sentinel → Expected::error
    // with the slot contents; success → Expected::value.
    //
    // Call these when you want a structured error code + OpenSSL
    // queue information instead of just an empty vector. The
    // legacy sentinel API keeps working for everyone else —
    // migrate at your own pace.
    //
    // Convention: the `Checked` suffix signals that the function
    // returns `IoavCrypto::Expected<T>` or `IoavCrypto::Status`
    // and must be unwrapped before use.
    // ════════════════════════════════════════════════════════════

    // ── Key generation ──
    static IoavCrypto::Expected<KeyPair> generateX25519KeyPairChecked();
    static IoavCrypto::Expected<KeyPair> generateKyberKeyPairChecked();

    // ── X25519 ECDH ──
    static IoavCrypto::Expected<std::vector<unsigned char>>
    performX25519Checked(const std::vector<unsigned char>& myPrivate,
                          const std::vector<unsigned char>& peerPublic);

    // ── Kyber-768 KEM ──
    // kyberEncapsChecked still writes into an out-param for the
    // ciphertext (to avoid a tuple return), but the returned
    // Expected carries the shared secret or the error.
    static IoavCrypto::Expected<std::vector<unsigned char>>
    kyberEncapsChecked(const std::vector<unsigned char>& peerPub,
                        std::vector<unsigned char>& outCiphertext);

    static IoavCrypto::Expected<std::vector<unsigned char>>
    kyberDecapsChecked(const std::vector<unsigned char>& myPrivate,
                        const std::vector<unsigned char>& ciphertext);

    // ── AES-256-GCM ──
    static IoavCrypto::Expected<EncryptedPayload>
    aesGcmEncryptChecked(const std::vector<unsigned char>& key,
                          const std::vector<unsigned char>& plaintext,
                          uint64_t packetNumber,
                          const std::vector<unsigned char>& baseIV);

    static IoavCrypto::Expected<std::vector<unsigned char>>
    aesGcmDecryptChecked(const std::vector<unsigned char>& key,
                          const EncryptedPayload& ep,
                          uint64_t packetNumber,
                          const std::vector<unsigned char>& baseIV);

    // ── ECDSA P-256 ──
    // generateECDSAKeyPairChecked returns an EvpPkeyPtr so the
    // caller gets RAII ownership automatically. The sentinel
    // variant's raw EVP_PKEY* is still there for legacy callers.
    static IoavCrypto::Expected<IoavCrypto::EvpPkeyPtr>
    generateECDSAKeyPairChecked();

    static IoavCrypto::Expected<std::vector<unsigned char>>
    signECDSAChecked(EVP_PKEY* privateKey,
                      const std::vector<unsigned char>& data);

    // verifyECDSA's success is just "didn't fail" so it returns
    // Status (void-valued Expected) rather than a meaningless
    // bool-wrapped Expected.
    static IoavCrypto::Status
    verifyECDSAChecked(EVP_PKEY* publicKey,
                        const std::vector<unsigned char>& data,
                        const std::vector<unsigned char>& signature);
};
