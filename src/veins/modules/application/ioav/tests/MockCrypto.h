#pragma once
// ============================================================
// MockCrypto — counts every ICryptoEngine call and lets tests
// inject canned return values for the methods that matter.
//
// Strategy: for *deterministic* methods (sign/verify, base64,
// HKDF), forward to a real CryptoEngine so existing handshake-
// like tests still produce valid bytes. For methods we want to
// override (random, kyber, keypair generation), return canned
// vectors set on the mock instance.
//
// Per-method counters are public — tests assert on them
// directly:
//     MockCrypto m;
//     m.signECDSA(pk, data);
//     REQUIRE(m.signCalls == 1);
// ============================================================

#include "crypto/ICryptoEngine.h"
#include "crypto/CryptoEngine.h"

#include <vector>
#include <string>
#include <cstdint>

class MockCrypto : public ICryptoEngine {
public:
    // Per-method call counts
    int sha256HexCalls            = 0;
    int sha256Calls               = 0;
    int hmacSha256Calls           = 0;
    // Phase 3 Step 4 — SHA-384 family counters for TLS Finished.
    // Kept alongside sha256 so a single `totalCalls()` still
    // rolls up every primitive the handshake touches.
    int sha384Calls               = 0;
    int hmacSha384Calls           = 0;
    int hkdfExtractSha384Calls    = 0;
    int hkdfExpandSha384Calls     = 0;
    int hkdfExpandLabelSha384Calls = 0;
    int generateX25519Calls       = 0;
    int performX25519Calls        = 0;
    int generateKyberCalls        = 0;
    int kyberEncapsCalls          = 0;
    int kyberDecapsCalls          = 0;
    int aesEncryptCalls           = 0;
    int aesDecryptCalls           = 0;
    int generateECDSACalls        = 0;
    int getECDSAPublicKeyDerCalls = 0;
    int loadECDSAPublicKeyDerCalls = 0;
    int signCalls                 = 0;
    int verifyCalls               = 0;
    int base64EncodeCalls         = 0;
    int base64DecodeCalls         = 0;
    int hkdfExtractCalls          = 0;
    int hkdfExpandCalls           = 0;
    int hkdfExpandLabelCalls      = 0;
    int randomBytesCalls          = 0;
    int serializeCalls            = 0;
    int deserializeCalls          = 0;

    // Canned outputs (override-able)
    std::vector<unsigned char> cannedRandomBytes;  // returned by randomBytes() if non-empty
    // FV-3: KeyPair now has a deleted copy ctor (zeroizing dtor).
    // Store canned data as raw vectors; the mock builds a fresh
    // KeyPair from them on each call.
    std::vector<unsigned char> cannedX25519Pub;
    std::vector<unsigned char> cannedX25519Priv;
    std::vector<unsigned char> cannedKyberPub;
    std::vector<unsigned char> cannedKyberPriv;

    // ─── Failure-injection flags ──────────────────────────────
    //
    // The point of a mock is to test failure paths. These toggles
    // let tests simulate liboqs/OpenSSL returning empty/false
    // WITHOUT needing to induce real RNG starvation or invalid
    // inputs. Keeping each knob separate lets tests exercise one
    // failure at a time.
    bool failGenerateX25519 = false;      // return empty KeyPair
    bool failGenerateKyber  = false;      // return empty KeyPair
    bool failPerformX25519  = false;      // return empty shared secret
    bool failKyberEncaps    = false;      // return empty secret + empty ct
    bool failKyberDecaps    = false;      // return empty shared secret
    bool failHmacSha256     = false;      // return empty MAC
    bool failSha384         = false;      // return empty digest (Phase 3 Step 4)
    bool failHmacSha384     = false;      // return empty MAC     (Phase 3 Step 4)
    bool failSignECDSA      = false;      // return empty signature
    bool failVerifyECDSA    = false;      // return false regardless of inputs
    bool failGenerateECDSA  = false;      // return nullptr EVP_PKEY*
    bool failRandomBytes    = false;      // return empty vector
    bool failAesEncrypt     = false;      // return empty EncryptedPayload
    bool failAesDecrypt     = false;      // return empty plaintext

    // Most methods forward to the real engine — so existing crypto
    // contracts still hold and tests can assert on call counts
    // without producing garbage.
    std::string sha256Hex(const std::string& input) override {
        sha256HexCalls++;
        return CryptoEngine::sha256Hex(input);
    }
    std::vector<unsigned char> sha256(const std::vector<unsigned char>& data) override {
        sha256Calls++;
        return CryptoEngine::sha256(data);
    }
    std::vector<unsigned char> hmacSha256(const std::vector<unsigned char>& key,
                                           const std::vector<unsigned char>& data) override {
        hmacSha256Calls++;
        if (failHmacSha256) return {};
        return CryptoEngine::hmacSha256(key, data);
    }
    // Phase 3 Step 4 — SHA-384 family. Follows the same "count-then-
    // forward, unless a failure flag is set" pattern as hmacSha256.
    // Tests that want to pin the exact transcript-hash bytes can
    // leave the flags false and assert against the real OpenSSL
    // output; tests that want to exercise failure paths flip the
    // matching `failXxx` bool.
    std::vector<unsigned char> sha384(const std::vector<unsigned char>& data) override {
        sha384Calls++;
        if (failSha384) return {};
        return CryptoEngine::sha384(data);
    }
    std::vector<unsigned char> hmacSha384(const std::vector<unsigned char>& key,
                                           const std::vector<unsigned char>& data) override {
        hmacSha384Calls++;
        if (failHmacSha384) return {};
        return CryptoEngine::hmacSha384(key, data);
    }
    KeyPair generateX25519KeyPair() override {
        generateX25519Calls++;
        if (failGenerateX25519) return KeyPair{};
        if (!cannedX25519Pub.empty()) {
            KeyPair kp;
            kp.publicKey  = cannedX25519Pub;
            kp.privateKey = cannedX25519Priv;
            return kp;
        }
        return CryptoEngine::generateX25519KeyPair();
    }
    std::vector<unsigned char> performX25519(const std::vector<unsigned char>& myPrivate,
                                              const std::vector<unsigned char>& peerPublic) override {
        performX25519Calls++;
        if (failPerformX25519) return {};
        return CryptoEngine::performX25519(myPrivate, peerPublic);
    }
    KeyPair generateKyberKeyPair() override {
        generateKyberCalls++;
        if (failGenerateKyber) return KeyPair{};
        if (!cannedKyberPub.empty()) {
            KeyPair kp;
            kp.publicKey  = cannedKyberPub;
            kp.privateKey = cannedKyberPriv;
            return kp;
        }
        return CryptoEngine::generateKyberKeyPair();
    }
    std::vector<unsigned char> kyberEncaps(
            const std::vector<unsigned char>& peerPub,
            std::vector<unsigned char>& outCiphertext) override {
        kyberEncapsCalls++;
        if (failKyberEncaps) { outCiphertext.clear(); return {}; }
        return CryptoEngine::kyberEncaps(peerPub, outCiphertext);
    }
    std::vector<unsigned char> kyberDecaps(
            const std::vector<unsigned char>& myPrivate,
            const std::vector<unsigned char>& ciphertext) override {
        kyberDecapsCalls++;
        if (failKyberDecaps) return {};
        return CryptoEngine::kyberDecaps(myPrivate, ciphertext);
    }
    EncryptedPayload aesGcmEncrypt(const std::vector<unsigned char>& key,
                                    const std::vector<unsigned char>& plaintext,
                                    uint64_t packetNumber,
                                    const std::vector<unsigned char>& baseIV) override {
        aesEncryptCalls++;
        if (failAesEncrypt) return EncryptedPayload{};
        return CryptoEngine::aesGcmEncrypt(key, plaintext, packetNumber, baseIV);
    }
    std::vector<unsigned char> aesGcmDecrypt(const std::vector<unsigned char>& key,
                                              const EncryptedPayload& ep,
                                              uint64_t packetNumber,
                                              const std::vector<unsigned char>& baseIV) override {
        aesDecryptCalls++;
        if (failAesDecrypt) return {};
        return CryptoEngine::aesGcmDecrypt(key, ep, packetNumber, baseIV);
    }
    EncryptedPayload aesGcmEncryptAad(const std::vector<unsigned char>& key,
                                       const std::vector<unsigned char>& plaintext,
                                       const std::vector<unsigned char>& aad,
                                       uint64_t packetNumber,
                                       const std::vector<unsigned char>& baseIV) override {
        aesEncryptCalls++;
        if (failAesEncrypt) return EncryptedPayload{};
        return CryptoEngine::aesGcmEncryptAad(key, plaintext, aad, packetNumber, baseIV);
    }
    std::vector<unsigned char> aesGcmDecryptAad(const std::vector<unsigned char>& key,
                                                 const EncryptedPayload& ep,
                                                 const std::vector<unsigned char>& aad,
                                                 uint64_t packetNumber,
                                                 const std::vector<unsigned char>& baseIV) override {
        aesDecryptCalls++;
        if (failAesDecrypt) return {};
        return CryptoEngine::aesGcmDecryptAad(key, ep, aad, packetNumber, baseIV);
    }
    EVP_PKEY* generateECDSAKeyPair() override {
        generateECDSACalls++;
        if (failGenerateECDSA) return nullptr;
        return CryptoEngine::generateECDSAKeyPair();
    }
    std::vector<unsigned char> getECDSAPublicKeyDer(EVP_PKEY* pkey) override {
        getECDSAPublicKeyDerCalls++;
        return CryptoEngine::getECDSAPublicKeyDer(pkey);
    }
    EVP_PKEY* loadECDSAPublicKeyDer(const std::vector<unsigned char>& der) override {
        loadECDSAPublicKeyDerCalls++;
        return CryptoEngine::loadECDSAPublicKeyDer(der);
    }
    std::vector<unsigned char> signECDSA(EVP_PKEY* privateKey,
                                          const std::vector<unsigned char>& data) override {
        signCalls++;
        if (failSignECDSA) return {};
        return CryptoEngine::signECDSA(privateKey, data);
    }
    bool verifyECDSA(EVP_PKEY* publicKey,
                      const std::vector<unsigned char>& data,
                      const std::vector<unsigned char>& signature) override {
        verifyCalls++;
        if (failVerifyECDSA) return false;
        return CryptoEngine::verifyECDSA(publicKey, data, signature);
    }
    std::string base64Encode(const std::vector<unsigned char>& data) override {
        base64EncodeCalls++;
        return CryptoEngine::base64Encode(data);
    }
    std::vector<unsigned char> base64Decode(const std::string& encoded) override {
        base64DecodeCalls++;
        return CryptoEngine::base64Decode(encoded);
    }
    std::vector<unsigned char> hkdfExtract(const std::vector<unsigned char>& salt,
                                            const std::vector<unsigned char>& ikm) override {
        hkdfExtractCalls++;
        return CryptoEngine::hkdfExtract(salt, ikm);
    }
    std::vector<unsigned char> hkdfExpand(const std::vector<unsigned char>& prk,
                                           const std::vector<unsigned char>& info,
                                           size_t length) override {
        hkdfExpandCalls++;
        return CryptoEngine::hkdfExpand(prk, info, length);
    }
    std::vector<unsigned char> hkdfExpandLabel(const std::vector<unsigned char>& secret,
                                                const std::string& label, size_t length) override {
        hkdfExpandLabelCalls++;
        return CryptoEngine::hkdfExpandLabel(secret, label, length);
    }
    // HKDF-SHA384 forwards — no per-method failure flags since the
    // underlying hmacSha384 already has one and any failure inside
    // extract/expand bubbles up through that.
    std::vector<unsigned char> hkdfExtractSha384(const std::vector<unsigned char>& salt,
                                                   const std::vector<unsigned char>& ikm) override {
        hkdfExtractSha384Calls++;
        return CryptoEngine::hkdfExtractSha384(salt, ikm);
    }
    std::vector<unsigned char> hkdfExpandSha384(const std::vector<unsigned char>& prk,
                                                  const std::vector<unsigned char>& info,
                                                  size_t length) override {
        hkdfExpandSha384Calls++;
        return CryptoEngine::hkdfExpandSha384(prk, info, length);
    }
    std::vector<unsigned char> hkdfExpandLabelSha384(const std::vector<unsigned char>& secret,
                                                       const std::string& label, size_t length) override {
        hkdfExpandLabelSha384Calls++;
        return CryptoEngine::hkdfExpandLabelSha384(secret, label, length);
    }
    std::vector<unsigned char> hkdfExpandLabelSha384(const std::vector<unsigned char>& secret,
                                                       const std::string& label,
                                                       const std::vector<unsigned char>& context,
                                                       size_t length) override {
        hkdfExpandLabelSha384Calls++;
        return CryptoEngine::hkdfExpandLabelSha384(secret, label, context, length);
    }
    std::vector<unsigned char> randomBytes(size_t n) override {
        randomBytesCalls++;
        if (failRandomBytes) return {};
        if (!cannedRandomBytes.empty()) {
            // Resize/truncate the canned vector to the requested size
            if (cannedRandomBytes.size() >= n)
                return std::vector<unsigned char>(cannedRandomBytes.begin(),
                                                  cannedRandomBytes.begin() + n);
            // Pad with zeros if canned is shorter than requested
            std::vector<unsigned char> out = cannedRandomBytes;
            out.resize(n, 0);
            return out;
        }
        return CryptoEngine::randomBytes(n);
    }
    std::vector<unsigned char> serializePayload(const std::string& vid, uint64_t seq,
                                                 double speed, double accel, double heading,
                                                 double posx, double posy, double timestamp) override {
        serializeCalls++;
        return CryptoEngine::serializePayload(vid, seq, speed, accel, heading, posx, posy, timestamp);
    }
    bool deserializePayload(const std::vector<unsigned char>& data,
                             std::string& vid, uint64_t& seq,
                             double& speed, double& accel, double& heading,
                             double& posx, double& posy, double& timestamp) override {
        deserializeCalls++;
        return CryptoEngine::deserializePayload(data, vid, seq, speed, accel, heading, posx, posy, timestamp);
    }

    // Convenience: total number of crypto operations performed
    int totalCalls() const {
        return sha256HexCalls + sha256Calls + hmacSha256Calls
             + sha384Calls + hmacSha384Calls
             + hkdfExtractSha384Calls + hkdfExpandSha384Calls
             + hkdfExpandLabelSha384Calls
             + generateX25519Calls + performX25519Calls
             + generateKyberCalls + kyberEncapsCalls + kyberDecapsCalls
             + aesEncryptCalls + aesDecryptCalls
             + generateECDSACalls + getECDSAPublicKeyDerCalls
             + loadECDSAPublicKeyDerCalls + signCalls + verifyCalls
             + base64EncodeCalls + base64DecodeCalls
             + hkdfExtractCalls + hkdfExpandCalls + hkdfExpandLabelCalls
             + randomBytesCalls + serializeCalls + deserializeCalls;
    }
};
