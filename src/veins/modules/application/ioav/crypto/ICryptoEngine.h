#pragma once
// ============================================================
// ICryptoEngine — abstract interface for cryptographic ops.
//
// Production threads `ICryptoEngine* crypto = &cryptoProduction()`
// through TlsHybridEngine, SimulatedCA, IoavApp, IoavRSUApp. Tests
// substitute MockCrypto to count calls and inject failures without
// going near OpenSSL.
//
// All methods are stateless — no member state, no caching. The
// interface is purely for substitutability, not for object identity.
//
// CryptoEngine (the static-method class) is the *implementation*;
// the production singleton returned by `cryptoProduction()` is a
// thin adapter that forwards every virtual call to the matching
// CryptoEngine static. Existing tests that already use the static
// API don't change.
// ============================================================

#include "CryptoEngine.h"   // for KeyPair, EncryptedPayload, EVP_PKEY

#include <openssl/evp.h>
#include <vector>
#include <string>
#include <cstdint>

class ICryptoEngine {
public:
    virtual ~ICryptoEngine() = default;

    // ── SHA-256 ──
    virtual std::string sha256Hex(const std::string& input) = 0;
    virtual std::vector<unsigned char> sha256(const std::vector<unsigned char>& data) = 0;

    // ── HMAC-SHA256 ──
    virtual std::vector<unsigned char> hmacSha256(const std::vector<unsigned char>& key,
                                                   const std::vector<unsigned char>& data) = 0;

    // ── SHA-384 (Phase 3 Step 4 — TLS Finished transcript hash) ──
    virtual std::vector<unsigned char> sha384(const std::vector<unsigned char>& data) = 0;

    // ── HMAC-SHA384 (Phase 3 Step 4 — Finished verify_data) ──
    virtual std::vector<unsigned char> hmacSha384(const std::vector<unsigned char>& key,
                                                   const std::vector<unsigned char>& data) = 0;

    // ── X25519 ──
    virtual KeyPair generateX25519KeyPair() = 0;
    virtual std::vector<unsigned char> performX25519(const std::vector<unsigned char>& myPrivate,
                                                      const std::vector<unsigned char>& peerPublic) = 0;

    // ── Kyber-768 / ML-KEM-768 (real KEM via liboqs) ──
    // See CryptoEngine.h for the protocol mapping — this is an
    // asymmetric KEM, NOT a symmetric DH-style primitive.
    virtual KeyPair generateKyberKeyPair() = 0;
    virtual std::vector<unsigned char> kyberEncaps(
            const std::vector<unsigned char>& peerPub,
            std::vector<unsigned char>& outCiphertext) = 0;
    virtual std::vector<unsigned char> kyberDecaps(
            const std::vector<unsigned char>& myPrivate,
            const std::vector<unsigned char>& ciphertext) = 0;

    // ── AES-256-GCM ──
    virtual EncryptedPayload aesGcmEncrypt(const std::vector<unsigned char>& key,
                                            const std::vector<unsigned char>& plaintext,
                                            uint64_t packetNumber,
                                            const std::vector<unsigned char>& baseIV) = 0;
    virtual std::vector<unsigned char> aesGcmDecrypt(const std::vector<unsigned char>& key,
                                                      const EncryptedPayload& ep,
                                                      uint64_t packetNumber,
                                                      const std::vector<unsigned char>& baseIV) = 0;
    // AEAD with associated data (authenticated, not encrypted).
    virtual EncryptedPayload aesGcmEncryptAad(const std::vector<unsigned char>& key,
                                               const std::vector<unsigned char>& plaintext,
                                               const std::vector<unsigned char>& aad,
                                               uint64_t packetNumber,
                                               const std::vector<unsigned char>& baseIV) = 0;
    virtual std::vector<unsigned char> aesGcmDecryptAad(const std::vector<unsigned char>& key,
                                                         const EncryptedPayload& ep,
                                                         const std::vector<unsigned char>& aad,
                                                         uint64_t packetNumber,
                                                         const std::vector<unsigned char>& baseIV) = 0;

    // ── ECDSA P-256 ──
    virtual EVP_PKEY* generateECDSAKeyPair() = 0;
    virtual std::vector<unsigned char> getECDSAPublicKeyDer(EVP_PKEY* pkey) = 0;
    virtual EVP_PKEY* loadECDSAPublicKeyDer(const std::vector<unsigned char>& der) = 0;
    virtual std::vector<unsigned char> signECDSA(EVP_PKEY* privateKey,
                                                  const std::vector<unsigned char>& data) = 0;
    virtual bool verifyECDSA(EVP_PKEY* publicKey,
                              const std::vector<unsigned char>& data,
                              const std::vector<unsigned char>& signature) = 0;

    // ── Base64 ──
    virtual std::string base64Encode(const std::vector<unsigned char>& data) = 0;
    virtual std::vector<unsigned char> base64Decode(const std::string& encoded) = 0;

    // ── HKDF ──
    virtual std::vector<unsigned char> hkdfExtract(const std::vector<unsigned char>& salt,
                                                    const std::vector<unsigned char>& ikm) = 0;
    virtual std::vector<unsigned char> hkdfExpand(const std::vector<unsigned char>& prk,
                                                   const std::vector<unsigned char>& info,
                                                   size_t length) = 0;
    virtual std::vector<unsigned char> hkdfExpandLabel(const std::vector<unsigned char>& secret,
                                                        const std::string& label, size_t length) = 0;

    // ── HKDF-SHA384 (Phase 3 Step 4 — Finished key derivation) ──
    virtual std::vector<unsigned char> hkdfExtractSha384(const std::vector<unsigned char>& salt,
                                                           const std::vector<unsigned char>& ikm) = 0;
    virtual std::vector<unsigned char> hkdfExpandSha384(const std::vector<unsigned char>& prk,
                                                          const std::vector<unsigned char>& info,
                                                          size_t length) = 0;
    virtual std::vector<unsigned char> hkdfExpandLabelSha384(const std::vector<unsigned char>& secret,
                                                               const std::string& label, size_t length) = 0;

    // 4-parameter overload with explicit context (RFC 8446 §7.1).
    virtual std::vector<unsigned char> hkdfExpandLabelSha384(
            const std::vector<unsigned char>& secret,
            const std::string& label,
            const std::vector<unsigned char>& context,
            size_t length) = 0;

    // ── Random bytes ──
    virtual std::vector<unsigned char> randomBytes(size_t n) = 0;

    // ── Payload serialization ──
    virtual std::vector<unsigned char> serializePayload(const std::string& vid, uint64_t seq,
                                                         double speed, double accel, double heading,
                                                         double posx, double posy, double timestamp) = 0;
    virtual bool deserializePayload(const std::vector<unsigned char>& data,
                                     std::string& vid, uint64_t& seq,
                                     double& speed, double& accel, double& heading,
                                     double& posx, double& posy, double& timestamp) = 0;
};

// ============================================================
// cryptoProduction(): the default production singleton.
//
// Returns a Meyers-singleton ICryptoEngine reference whose methods
// forward to the CryptoEngine::* statics. Production code stores
// `ICryptoEngine* crypto = &cryptoProduction();` and is later
// rewired to a MockCrypto in tests.
// ============================================================
ICryptoEngine& cryptoProduction();

