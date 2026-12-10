// ============================================================
// CryptoEngine.cc — function bodies split out from the header.
//
// Header used to be 510 lines `static` inline functions; every
// translation unit pulled the whole OpenSSL/EVP code into its
// own object file. Definitions live here now; declarations are
// in CryptoEngine.h.
// ============================================================

#include "CryptoEngine.h"
#include "ICryptoEngine.h"
#include "OpenSslRaii.h"
#include "CryptoResult.h"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>
#include <openssl/rand.h>
#include <openssl/ec.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/params.h>   // CMVP-5 FIX: OSSL_PARAM for EVP_MAC API

using IoavCrypto::CryptoError;
using IoavCrypto::setLastCryptoError;
using IoavCrypto::setLastCryptoErrorFromOpenSsl;

// liboqs — FIPS 203 ML-KEM-768 (NOT pre-standard Kyber-768).
// ACB-1 FIX: bind to the standardized OQS_KEM_ml_kem_768_* API.
#include <oqs/oqs.h>
#include <oqs/kem_ml_kem.h>
#include "veins/modules/application/ioav/tls/TlsLabels.h"

#include <algorithm>
#include <climits>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <limits>     // CMVP-6: std::numeric_limits for safeIntLen
#include <sstream>

// ── CMVP-6 helper ────────────────────────────────────────────
//
// Safe narrowing cast for OpenSSL APIs that take `int` for buffer
// lengths (HMAC, EVP_EncryptUpdate, RAND_bytes, BIO_write, etc.).
// Returns -1 on overflow so the caller can bail before UB.
namespace {
inline int safeIntLen(size_t n, const char* where) {
    if (n > static_cast<size_t>(std::numeric_limits<int>::max())) {
        IoavCrypto::setLastCryptoError(
            IoavCrypto::CryptoError::InvalidInput, where,
            "buffer length exceeds INT_MAX");
        return -1;
    }
    return static_cast<int>(n);
}
}  // namespace

// ── SHA-256 ──────────────────────────────────────────────────
//
// CMVP-5 FIX: migrated from the deprecated one-shot SHA256()
// API to EVP_Digest().  EVP_Digest uses the EVP provider path
// which is the only path approved in FIPS mode on OpenSSL 3.1+.
std::string CryptoEngine::sha256Hex(const std::string& input)
{
    unsigned char hash[SHA256_DIGEST_LENGTH];
    unsigned int mdLen = 0;
    if (EVP_Digest(input.c_str(), input.size(), hash, &mdLen,
                   EVP_sha256(), nullptr) != 1 ||
        mdLen != SHA256_DIGEST_LENGTH) {
        OPENSSL_cleanse(hash, sizeof(hash));
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslHmacFailed,
                                       "sha256Hex.evp_digest");
        return "";
    }
    std::stringstream ss;
    for (unsigned int i = 0; i < mdLen; i++)
        ss << std::hex << std::setw(2) << std::setfill('0') << (int)hash[i];
    // FV-4 FIX: cleanse stack-local digest before return.
    OPENSSL_cleanse(hash, sizeof(hash));
    return ss.str();
}

std::vector<unsigned char> CryptoEngine::sha256(const std::vector<unsigned char>& data)
{
    std::vector<unsigned char> hash(SHA256_DIGEST_LENGTH);
    unsigned int mdLen = 0;
    if (EVP_Digest(data.data(), data.size(), hash.data(), &mdLen,
                   EVP_sha256(), nullptr) != 1 ||
        mdLen != SHA256_DIGEST_LENGTH) {
        OPENSSL_cleanse(hash.data(), hash.size());
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslHmacFailed,
                                       "sha256.evp_digest");
        return {};
    }
    return hash;
}

// ── HMAC-SHA256 ──────────────────────────────────────────────
//
// CMVP-5 FIX: migrated from the deprecated one-shot HMAC() API
// to the OpenSSL 3.0 EVP_MAC interface.  EVP_MAC_init takes
// size_t for key length, eliminating the CMVP-6 int truncation
// concern.  RAII via EvpMacPtr / EvpMacCtxPtr (OpenSslRaii.h)
// ensures cleanup on every exit path.
//
// We cleanse the stack buffer on every path so a core dump can't
// recover intermediate MAC state from the freed stack frame.
std::vector<unsigned char> CryptoEngine::hmacSha256(const std::vector<unsigned char>& key,
                                                     const std::vector<unsigned char>& data)
{
    unsigned char out[EVP_MAX_MD_SIZE] = {0};
    size_t outLen = 0;

    IoavCrypto::EvpMacPtr mac{ EVP_MAC_fetch(nullptr, "HMAC", nullptr) };
    if (!mac) {
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslHmacFailed,
                                       "hmacSha256.mac_fetch");
        return {};
    }
    IoavCrypto::EvpMacCtxPtr ctx{ EVP_MAC_CTX_new(mac.get()) };
    if (!ctx) {
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslAllocFailed,
                                       "hmacSha256.ctx_new");
        return {};
    }

    char digestName[] = "SHA256";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string("digest", digestName, 0),
        OSSL_PARAM_END
    };

    // EVP_MAC_init treats a nullptr key pointer as "no key set" even
    // when keylen is 0. The old HMAC() accepted a 0-length key, so
    // we must pass a non-null pointer to preserve that behavior.
    static const unsigned char emptyKeyByte = 0;
    const unsigned char* keyPtr = key.empty() ? &emptyKeyByte : key.data();

    if (EVP_MAC_init(ctx.get(), keyPtr, key.size(), params) != 1 ||
        EVP_MAC_update(ctx.get(), data.data(), data.size()) != 1 ||
        EVP_MAC_final(ctx.get(), out, &outLen, sizeof(out)) != 1 ||
        outLen == 0) {
        OPENSSL_cleanse(out, sizeof(out));
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslHmacFailed, "hmacSha256");
        return {};
    }
    std::vector<unsigned char> result(out, out + outLen);
    OPENSSL_cleanse(out, sizeof(out));
    return result;
}

// ── SHA-384 ──────────────────────────────────────────────────
//
// CMVP-5 FIX: migrated from deprecated SHA384() to EVP_Digest().
// Phase 3 Step 4 — transcript hash in RFC 8446 §4.4.4.
std::vector<unsigned char> CryptoEngine::sha384(const std::vector<unsigned char>& data)
{
    std::vector<unsigned char> hash(SHA384_DIGEST_LENGTH);
    unsigned int mdLen = 0;
    if (EVP_Digest(data.data(), data.size(), hash.data(), &mdLen,
                   EVP_sha384(), nullptr) != 1 ||
        mdLen != SHA384_DIGEST_LENGTH) {
        OPENSSL_cleanse(hash.data(), hash.size());
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslHmacFailed,
                                       "sha384.evp_digest");
        return {};
    }
    return hash;
}

// ── HMAC-SHA384 ──────────────────────────────────────────────
//
// CMVP-5 FIX: migrated from deprecated HMAC() to EVP_MAC.
// Mirrors hmacSha256 pattern.  The finished_key in RFC 8446
// §4.4.4 is always Hash.length bytes (48 for SHA-384) and the
// verify_data is HMAC-Hash over the transcript hash.
std::vector<unsigned char> CryptoEngine::hmacSha384(const std::vector<unsigned char>& key,
                                                     const std::vector<unsigned char>& data)
{
    unsigned char out[EVP_MAX_MD_SIZE] = {0};
    size_t outLen = 0;

    IoavCrypto::EvpMacPtr mac{ EVP_MAC_fetch(nullptr, "HMAC", nullptr) };
    if (!mac) {
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslHmacFailed,
                                       "hmacSha384.mac_fetch");
        return {};
    }
    IoavCrypto::EvpMacCtxPtr ctx{ EVP_MAC_CTX_new(mac.get()) };
    if (!ctx) {
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslAllocFailed,
                                       "hmacSha384.ctx_new");
        return {};
    }

    char digestName[] = "SHA384";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string("digest", digestName, 0),
        OSSL_PARAM_END
    };

    // Same nullptr-key guard as hmacSha256 — see comment there.
    static const unsigned char emptyKeyByte = 0;
    const unsigned char* keyPtr = key.empty() ? &emptyKeyByte : key.data();

    if (EVP_MAC_init(ctx.get(), keyPtr, key.size(), params) != 1 ||
        EVP_MAC_update(ctx.get(), data.data(), data.size()) != 1 ||
        EVP_MAC_final(ctx.get(), out, &outLen, sizeof(out)) != 1 ||
        outLen == 0) {
        OPENSSL_cleanse(out, sizeof(out));
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslHmacFailed, "hmacSha384");
        return {};
    }
    std::vector<unsigned char> result(out, out + outLen);
    OPENSSL_cleanse(out, sizeof(out));
    return result;
}

// ── X25519 Key Exchange ──────────────────────────────────────
//
// Return-value policy: any OpenSSL failure leaves the KeyPair
// empty. Callers MUST check `kp.publicKey.empty()`. On partial
// failure the private half is cleansed before return so a half-
// initialised KeyPair never leaks seed bytes.
KeyPair CryptoEngine::generateX25519KeyPair()
{
    KeyPair kp;
    IoavCrypto::EvpPkeyCtxPtr ctx{ EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr) };
    if (!ctx) {
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslAllocFailed,
                                       "generateX25519KeyPair.ctx_new_id");
        return kp;
    }

    EVP_PKEY* rawPkey = nullptr;
    if (EVP_PKEY_keygen_init(ctx.get()) != 1 ||
        EVP_PKEY_keygen(ctx.get(), &rawPkey) != 1 ||
        rawPkey == nullptr) {
        if (rawPkey) EVP_PKEY_free(rawPkey);
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslKeygenFailed,
                                       "generateX25519KeyPair.keygen");
        return kp;
    }
    IoavCrypto::EvpPkeyPtr pkey{ rawPkey };

    size_t pubLen = CryptoSizes::kX25519KeyLen;
    kp.publicKey.resize(pubLen);
    if (EVP_PKEY_get_raw_public_key(pkey.get(), kp.publicKey.data(), &pubLen) != 1) {
        kp.publicKey.clear();
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslKeygenFailed,
                                       "generateX25519KeyPair.get_raw_public");
        return kp;
    }

    size_t privLen = CryptoSizes::kX25519KeyLen;
    kp.privateKey.resize(privLen);
    if (EVP_PKEY_get_raw_private_key(pkey.get(), kp.privateKey.data(), &privLen) != 1) {
        kp.publicKey.clear();
        // Cleanse the partial private key before dropping it.
        OPENSSL_cleanse(kp.privateKey.data(), kp.privateKey.size());
        kp.privateKey.clear();
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslKeygenFailed,
                                       "generateX25519KeyPair.get_raw_private");
        return kp;
    }
    return kp;
}

// performX25519 — every EVP_* call is checked. The previous
// revision had FIVE unchecked calls (CTX_new, derive_init,
// derive_set_peer, and both derive() sizings) which would
// silently return an empty-or-uninitialised `sharedSecret` on
// any OpenSSL failure, silently poisoning every TLS shared
// secret derived downstream. RAII wrappers (EvpPkeyPtr,
// EvpPkeyCtxPtr) make failure-path cleanup automatic; we also
// cleanse the working buffer on return to avoid leaving the
// derived secret in the caller's stack frame if they copy and
// forget to zero their own copy.
std::vector<unsigned char> CryptoEngine::performX25519(const std::vector<unsigned char>& myPrivate,
                                                        const std::vector<unsigned char>& peerPublic)
{
    // Reject malformed key material before touching OpenSSL —
    // avoids an EVP_PKEY_new_raw_private_key crash on 0-length
    // input (some libcrypto builds assert instead of returning).
    if (myPrivate.size() != CryptoSizes::kX25519KeyLen || peerPublic.size() != CryptoSizes::kX25519KeyLen) {
        setLastCryptoError(CryptoError::InvalidInput, "performX25519.size_check",
                           "expected 32-byte private and public keys");
        return {};
    }

    IoavCrypto::EvpPkeyPtr myKey{
        EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr,
                                      myPrivate.data(), myPrivate.size())};
    IoavCrypto::EvpPkeyPtr peerKey{
        EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr,
                                     peerPublic.data(), peerPublic.size())};
    if (!myKey || !peerKey) {
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslAllocFailed,
                                       "performX25519.new_raw_key");
        return {};
    }

    IoavCrypto::EvpPkeyCtxPtr ctx{ EVP_PKEY_CTX_new(myKey.get(), nullptr) };
    if (!ctx) {
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslAllocFailed,
                                       "performX25519.ctx_new");
        return {};
    }

    if (EVP_PKEY_derive_init(ctx.get()) != 1) {
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslDeriveFailed,
                                       "performX25519.derive_init");
        return {};
    }
    if (EVP_PKEY_derive_set_peer(ctx.get(), peerKey.get()) != 1) {
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslDeriveFailed,
                                       "performX25519.set_peer");
        return {};
    }

    // First call with a nullptr buffer asks OpenSSL to write the
    // required output length into secretLen. Must be checked —
    // if the implementation is broken/unsupported, secretLen is
    // left untouched and we'd resize to 0, then pass a nullptr
    // data() to the second call.
    size_t secretLen = 0;
    if (EVP_PKEY_derive(ctx.get(), nullptr, &secretLen) != 1) {
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslDeriveFailed,
                                       "performX25519.derive_size");
        return {};
    }
    if (secretLen == 0) {
        setLastCryptoError(CryptoError::OpenSslDeriveFailed,
                           "performX25519.derive_size_zero",
                           "derive reported 0-byte secret");
        return {};
    }

    std::vector<unsigned char> sharedSecret(secretLen);
    if (EVP_PKEY_derive(ctx.get(), sharedSecret.data(), &secretLen) != 1) {
        OPENSSL_cleanse(sharedSecret.data(), sharedSecret.size());
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslDeriveFailed,
                                       "performX25519.derive");
        return {};
    }
    sharedSecret.resize(secretLen);
    return sharedSecret;
}

// ── Kyber-768 (ML-KEM-768, REAL liboqs) ──────────────────────
//
// Phase 1 completion: swapped from Kyber-1024 to ML-KEM-768.
// ACB-1 FIX: now binds to FIPS 203 ML-KEM-768 (the final
// standard), NOT the pre-standard CRYSTALS-Kyber Round 3
// submission. The trade-off:
//
//                      Kyber-1024   Kyber-768   Delta
//   Public key          1568 B       1184 B     -384 B
//   Private key         3168 B       2400 B     -768 B
//   Ciphertext          1568 B       1088 B     -480 B
//   Shared secret         32 B         32 B        —
//   Security            AES-256      AES-192
//
// The bandwidth win (~864 B per handshake: 384 B pub on
// SERVER_HELLO + 480 B ct on TLS_FINISHED) matters on
// bandwidth-constrained DSRC; AES-192-equivalent security is
// well above the NIST "long-term confidentiality" bar for
// V2X traffic with a single-digit-minute lifetime.
//
// All three functions return empty vectors on liboqs failure.
// Callers MUST check .size() before using the returned keys or
// shared secrets. On any failure path the partial private key /
// partial shared secret is OPENSSL_cleanse'd before return, so a
// crash-dump / heap-spray can't recover half-built material.
//
// Sizes used throughout: 1184 / 2400 / 1088 / 32. The
// downstream state-machine guards in IoavApp.cc and
// IoavRSUApp.cc must be updated in lockstep — otherwise every
// handshake fails the post-condition checks.
KeyPair CryptoEngine::generateKyberKeyPair()
{
    KeyPair kp;
    kp.publicKey.resize(OQS_KEM_ml_kem_768_length_public_key);    // 1184
    kp.privateKey.resize(OQS_KEM_ml_kem_768_length_secret_key);   // 2400
    OQS_STATUS rc = OQS_KEM_ml_kem_768_keypair(kp.publicKey.data(),
                                               kp.privateKey.data());
    if (rc != OQS_SUCCESS) {
        OPENSSL_cleanse(kp.privateKey.data(), kp.privateKey.size());
        kp.publicKey.clear();
        kp.privateKey.clear();
        setLastCryptoError(CryptoError::OqsKemFailed,
                           "generateKyberKeyPair.oqs_keypair",
                           "OQS_KEM_ml_kem_768_keypair returned non-success");
    }
    return kp;
}

std::vector<unsigned char> CryptoEngine::kyberEncaps(
        const std::vector<unsigned char>& peerPub,
        std::vector<unsigned char>& outCiphertext)
{
    outCiphertext.clear();
    if (peerPub.size() != OQS_KEM_ml_kem_768_length_public_key) {
        setLastCryptoError(CryptoError::OqsSizeMismatch,
                           "kyberEncaps.pub_size_check",
                           "expected 1184-byte ML-KEM-768 public key");
        return {};
    }

    // Size the ct BEFORE the encaps call (liboqs writes into the
    // provided buffer). On failure we cleanse + clear so the
    // caller sees an empty vector, not a half-written ct they
    // might mistakenly base64 and ship.
    outCiphertext.resize(OQS_KEM_ml_kem_768_length_ciphertext);   // 1088
    std::vector<unsigned char> sharedSecret(OQS_KEM_ml_kem_768_length_shared_secret);  // 32

    OQS_STATUS rc = OQS_KEM_ml_kem_768_encaps(outCiphertext.data(),
                                              sharedSecret.data(),
                                              peerPub.data());
    if (rc != OQS_SUCCESS) {
        OPENSSL_cleanse(outCiphertext.data(), outCiphertext.size());
        outCiphertext.clear();
        OPENSSL_cleanse(sharedSecret.data(), sharedSecret.size());
        setLastCryptoError(CryptoError::OqsKemFailed,
                           "kyberEncaps.oqs_encaps",
                           "OQS_KEM_ml_kem_768_encaps returned non-success");
        return {};
    }
    return sharedSecret;
}

std::vector<unsigned char> CryptoEngine::kyberDecaps(
        const std::vector<unsigned char>& myPrivate,
        const std::vector<unsigned char>& ciphertext)
{
    if (myPrivate.size() != OQS_KEM_ml_kem_768_length_secret_key) {
        setLastCryptoError(CryptoError::OqsSizeMismatch,
                           "kyberDecaps.sk_size_check",
                           "expected 2400-byte ML-KEM-768 secret key");
        return {};
    }
    if (ciphertext.size() != OQS_KEM_ml_kem_768_length_ciphertext) {
        setLastCryptoError(CryptoError::OqsSizeMismatch,
                           "kyberDecaps.ct_size_check",
                           "expected 1088-byte ML-KEM-768 ciphertext");
        return {};
    }

    std::vector<unsigned char> sharedSecret(OQS_KEM_ml_kem_768_length_shared_secret);  // 32
    // NB: liboqs's Kyber-768 is IND-CCA2 and deliberately NEVER
    // fails on a malformed ct — it returns a deterministic wrong
    // secret. The `rc != OQS_SUCCESS` guard is defensive for
    // future algorithms where an explicit failure path exists.
    OQS_STATUS rc = OQS_KEM_ml_kem_768_decaps(sharedSecret.data(),
                                              ciphertext.data(),
                                              myPrivate.data());
    if (rc != OQS_SUCCESS) {
        OPENSSL_cleanse(sharedSecret.data(), sharedSecret.size());
        setLastCryptoError(CryptoError::OqsKemFailed,
                           "kyberDecaps.oqs_decaps",
                           "OQS_KEM_ml_kem_768_decaps returned non-success");
        return {};
    }
    return sharedSecret;
}

// ── AES-256-GCM ──────────────────────────────────────────────
//
// Returns an empty EncryptedPayload on any OpenSSL failure.
// RAII via EvpCipherCtxPtr ensures the context is freed on
// every early return.
EncryptedPayload CryptoEngine::aesGcmEncrypt(const std::vector<unsigned char>& key,
                                              const std::vector<unsigned char>& plaintext,
                                              uint64_t packetNumber,
                                              const std::vector<unsigned char>& baseIV)
{
    return aesGcmEncryptAad(key, plaintext, {}, packetNumber, baseIV);
}

// AES-256-GCM with associated data (RFC 5116 AEAD). The AAD is
// authenticated by the tag but not encrypted. An empty AAD is
// byte-for-byte the original no-AAD behaviour above.
EncryptedPayload CryptoEngine::aesGcmEncryptAad(const std::vector<unsigned char>& key,
                                                 const std::vector<unsigned char>& plaintext,
                                                 const std::vector<unsigned char>& aad,
                                                 uint64_t packetNumber,
                                                 const std::vector<unsigned char>& baseIV)
{
    EncryptedPayload ep;
    if (key.size() != CryptoSizes::kAes256KeyLen || baseIV.size() != CryptoSizes::kGcmIvLen) {
        setLastCryptoError(CryptoError::InvalidInput, "aesGcmEncrypt.size_check",
                           "expected 32-byte key and 12-byte base IV");
        return ep;
    }

    // CMVP-4 FIX: scope-guard that cleanses partially-constructed
    // nonce and ciphertext buffer on every failure path.  Without
    // this, the IV (which reveals baseIV ⊕ packetNumber) and any
    // partial ciphertext linger in freed heap memory.
    auto cleanseEp = [&ep]() {
        if (!ep.iv.empty())         OPENSSL_cleanse(ep.iv.data(), ep.iv.size());
        if (!ep.ciphertext.empty()) OPENSSL_cleanse(ep.ciphertext.data(), ep.ciphertext.size());
        if (!ep.tag.empty())        OPENSSL_cleanse(ep.tag.data(), ep.tag.size());
    };

    ep.iv.resize(CryptoSizes::kGcmIvLen);
    std::memcpy(ep.iv.data(), baseIV.data(), CryptoSizes::kGcmIvLen);
    for (size_t i = 0; i < CryptoSizes::kNonceXorBytes; i++) {
        ep.iv[CryptoSizes::kGcmIvLen - 1 - i] ^= (unsigned char)((packetNumber >> (8 * i)) & 0xFF);
    }

    ep.ciphertext.resize(plaintext.size() + CryptoSizes::kGcmTagLen);
    ep.tag.resize(CryptoSizes::kGcmTagLen);

    IoavCrypto::EvpCipherCtxPtr ctx{ EVP_CIPHER_CTX_new() };
    if (!ctx) {
        cleanseEp();
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslAllocFailed,
                                       "aesGcmEncrypt.ctx_new");
        return EncryptedPayload{};
    }

    int len = 0, cipherLen = 0;

    // CMVP-4 FIX: unified failure lambda that cleanses ep before
    // populating the error slot and returning.
    auto fail = [&](CryptoError code, const char* where) {
        cleanseEp();
        setLastCryptoErrorFromOpenSsl(code, where);
        return EncryptedPayload{};
    };

    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1)
        return fail(CryptoError::OpenSslCipherFailed, "aesGcmEncrypt.init_cipher");
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, CryptoSizes::kGcmIvLen, nullptr) != 1)
        return fail(CryptoError::OpenSslCipherFailed, "aesGcmEncrypt.set_ivlen");
    if (EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), ep.iv.data()) != 1)
        return fail(CryptoError::OpenSslCipherFailed, "aesGcmEncrypt.init_key_iv");
    if (!aad.empty()) {
        int aadLen = safeIntLen(aad.size(), "aesGcmEncrypt.aad_len");
        if (aadLen < 0) return fail(CryptoError::InvalidInput, "aesGcmEncrypt.aad_len");
        if (EVP_EncryptUpdate(ctx.get(), nullptr, &len, aad.data(), aadLen) != 1)
            return fail(CryptoError::OpenSslCipherFailed, "aesGcmEncrypt.aad");
    }
    // CMVP-6 FIX: safe narrowing cast — EVP_EncryptUpdate takes int.
    int ptLen = safeIntLen(plaintext.size(), "aesGcmEncrypt.pt_len");
    if (ptLen < 0) return fail(CryptoError::InvalidInput, "aesGcmEncrypt.pt_len");
    if (EVP_EncryptUpdate(ctx.get(), ep.ciphertext.data(), &len,
                          plaintext.data(), ptLen) != 1)
        return fail(CryptoError::OpenSslCipherFailed, "aesGcmEncrypt.update");
    cipherLen = len;
    if (EVP_EncryptFinal_ex(ctx.get(), ep.ciphertext.data() + len, &len) != 1)
        return fail(CryptoError::OpenSslCipherFailed, "aesGcmEncrypt.final");
    cipherLen += len;
    ep.ciphertext.resize(cipherLen);
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, CryptoSizes::kGcmTagLen, ep.tag.data()) != 1)
        return fail(CryptoError::OpenSslCipherFailed, "aesGcmEncrypt.get_tag");

    return ep;
}

std::vector<unsigned char> CryptoEngine::aesGcmDecrypt(const std::vector<unsigned char>& key,
                                                        const EncryptedPayload& ep,
                                                        uint64_t packetNumber,
                                                        const std::vector<unsigned char>& baseIV)
{
    return aesGcmDecryptAad(key, ep, {}, packetNumber, baseIV);
}

std::vector<unsigned char> CryptoEngine::aesGcmDecryptAad(const std::vector<unsigned char>& key,
                                                           const EncryptedPayload& ep,
                                                           const std::vector<unsigned char>& aad,
                                                           uint64_t packetNumber,
                                                           const std::vector<unsigned char>& baseIV)
{
    if (key.size() != CryptoSizes::kAes256KeyLen || baseIV.size() != CryptoSizes::kGcmIvLen || ep.tag.size() != CryptoSizes::kGcmTagLen) {
        setLastCryptoError(CryptoError::InvalidInput, "aesGcmDecrypt.size_check",
                           "expected 32-byte key, 12-byte base IV, 16-byte tag");
        return {};
    }

    std::vector<unsigned char> iv(CryptoSizes::kGcmIvLen);
    std::memcpy(iv.data(), baseIV.data(), CryptoSizes::kGcmIvLen);
    for (size_t i = 0; i < CryptoSizes::kNonceXorBytes; i++) {
        iv[CryptoSizes::kGcmIvLen - 1 - i] ^= (unsigned char)((packetNumber >> (8 * i)) & 0xFF);
    }

    // Helper RAII to cleanse the plaintext buffer if we leave the
    // function via a failure path. On the success path we move the
    // vector out and the caller inherits it — they're responsible
    // for cleansing if they're handling true secrets.
    std::vector<unsigned char> plaintext(ep.ciphertext.size() + CryptoSizes::kGcmTagLen);

    IoavCrypto::EvpCipherCtxPtr ctx{ EVP_CIPHER_CTX_new() };
    if (!ctx) {
        OPENSSL_cleanse(plaintext.data(), plaintext.size());
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslAllocFailed,
                                       "aesGcmDecrypt.ctx_new");
        return {};
    }

    int len = 0, plainLen = 0;
    auto fail = [&](CryptoError code, const char* where) {
        OPENSSL_cleanse(plaintext.data(), plaintext.size());
        OPENSSL_cleanse(iv.data(), iv.size());
        setLastCryptoErrorFromOpenSsl(code, where);
        return std::vector<unsigned char>{};
    };
    if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1)
        return fail(CryptoError::OpenSslCipherFailed, "aesGcmDecrypt.init_cipher");
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, CryptoSizes::kGcmIvLen, nullptr) != 1)
        return fail(CryptoError::OpenSslCipherFailed, "aesGcmDecrypt.set_ivlen");
    if (EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), iv.data()) != 1)
        return fail(CryptoError::OpenSslCipherFailed, "aesGcmDecrypt.init_key_iv");
    if (!aad.empty()) {
        int aadLen = safeIntLen(aad.size(), "aesGcmDecrypt.aad_len");
        if (aadLen < 0) return fail(CryptoError::InvalidInput, "aesGcmDecrypt.aad_len");
        if (EVP_DecryptUpdate(ctx.get(), nullptr, &len, aad.data(), aadLen) != 1)
            return fail(CryptoError::OpenSslCipherFailed, "aesGcmDecrypt.aad");
    }
    // CMVP-6 FIX: safe narrowing cast — EVP_DecryptUpdate takes int.
    int ctIntLen = safeIntLen(ep.ciphertext.size(), "aesGcmDecrypt.ct_len");
    if (ctIntLen < 0) return fail(CryptoError::InvalidInput, "aesGcmDecrypt.ct_len");
    if (EVP_DecryptUpdate(ctx.get(), plaintext.data(), &len,
                          ep.ciphertext.data(), ctIntLen) != 1)
        return fail(CryptoError::OpenSslCipherFailed, "aesGcmDecrypt.update");
    plainLen = len;
    // PROD-4: copy tag to a mutable buffer before passing to
    // EVP_CIPHER_CTX_ctrl. The (void*) cast of a const .data()
    // pointer was technically undefined behavior — OpenSSL's
    // SET_TAG only reads the bytes, but the API takes void*.
    std::vector<unsigned char> mutableTag(ep.tag.begin(), ep.tag.end());
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, CryptoSizes::kGcmTagLen, mutableTag.data()) != 1)
        return fail(CryptoError::OpenSslCipherFailed, "aesGcmDecrypt.set_tag");

    int ret = EVP_DecryptFinal_ex(ctx.get(), plaintext.data() + len, &len);
    if (ret <= 0) return fail(CryptoError::OpenSslCipherFailed, "aesGcmDecrypt.final_auth_fail");
    plainLen += len;
    // Cleanse the "tail" of the buffer beyond the real plaintext
    // length — the EVP path may have left intermediate state there.
    if ((size_t)plainLen < plaintext.size()) {
        OPENSSL_cleanse(plaintext.data() + plainLen, plaintext.size() - plainLen);
    }
    OPENSSL_cleanse(iv.data(), iv.size());
    plaintext.resize(plainLen);
    return plaintext;
}

// ── ECDSA P-256 ──────────────────────────────────────────────
EVP_PKEY* CryptoEngine::generateECDSAKeyPair()
{
    EVP_PKEY* pkey = nullptr;
    IoavCrypto::EvpPkeyCtxPtr ctx{ EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr) };
    if (!ctx) {
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslAllocFailed,
                                       "generateECDSAKeyPair.ctx_new_id");
        return nullptr;
    }

    if (EVP_PKEY_keygen_init(ctx.get()) != 1 ||
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx.get(), NID_X9_62_prime256v1) <= 0 ||
        EVP_PKEY_keygen(ctx.get(), &pkey) != 1) {
        if (pkey) { EVP_PKEY_free(pkey); pkey = nullptr; }
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslKeygenFailed,
                                       "generateECDSAKeyPair.keygen");
        return nullptr;
    }
    return pkey;
}

std::vector<unsigned char> CryptoEngine::getECDSAPublicKeyDer(EVP_PKEY* pkey)
{
    unsigned char* buf = nullptr;
    int len = i2d_PUBKEY(pkey, &buf);
    if (len <= 0) {
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslKeygenFailed,
                                       "getECDSAPublicKeyDer.i2d_PUBKEY");
        return {};
    }
    std::vector<unsigned char> der(buf, buf + len);
    OPENSSL_free(buf);
    return der;
}

EVP_PKEY* CryptoEngine::loadECDSAPublicKeyDer(const std::vector<unsigned char>& der)
{
    if (der.empty()) {
        setLastCryptoError(CryptoError::InvalidInput,
                           "loadECDSAPublicKeyDer.empty_input",
                           "empty DER vector");
        return nullptr;
    }
    const unsigned char* p = der.data();
    EVP_PKEY* pk = d2i_PUBKEY(nullptr, &p, (long)der.size());
    if (!pk) {
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslKeygenFailed,
                                       "loadECDSAPublicKeyDer.d2i_PUBKEY");
    }
    return pk;
}

std::vector<unsigned char> CryptoEngine::signECDSA(EVP_PKEY* privateKey,
                                                    const std::vector<unsigned char>& data)
{
    std::vector<unsigned char> signature;
    if (!privateKey) {
        setLastCryptoError(CryptoError::InvalidInput, "signECDSA.null_key",
                           "nullptr private key");
        return signature;
    }

    IoavCrypto::EvpMdCtxPtr mdctx{ EVP_MD_CTX_new() };
    if (!mdctx) {
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslAllocFailed,
                                       "signECDSA.mdctx_new");
        return signature;
    }

    if (EVP_DigestSignInit(mdctx.get(), nullptr, EVP_sha256(), nullptr, privateKey) != 1) {
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslSignFailed,
                                       "signECDSA.init");
        return signature;
    }
    if (EVP_DigestSignUpdate(mdctx.get(), data.data(), data.size()) != 1) {
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslSignFailed,
                                       "signECDSA.update");
        return signature;
    }

    size_t sigLen = 0;
    if (EVP_DigestSignFinal(mdctx.get(), nullptr, &sigLen) != 1) {
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslSignFailed,
                                       "signECDSA.final_size");
        return signature;
    }
    signature.resize(sigLen);
    if (EVP_DigestSignFinal(mdctx.get(), signature.data(), &sigLen) != 1) {
        // CMVP-7 FIX: cleanse partial DER-encoded signature before
        // clearing.  A partial (r) component with a known message
        // leaks the ECDSA ephemeral nonce k.
        OPENSSL_cleanse(signature.data(), signature.size());
        signature.clear();
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslSignFailed,
                                       "signECDSA.final");
        return signature;
    }
    signature.resize(sigLen);
    return signature;
}

bool CryptoEngine::verifyECDSA(EVP_PKEY* publicKey,
                                const std::vector<unsigned char>& data,
                                const std::vector<unsigned char>& signature)
{
    if (!publicKey || signature.empty()) {
        setLastCryptoError(CryptoError::InvalidInput, "verifyECDSA.input_check",
                           "null pubkey or empty signature");
        return false;
    }

    IoavCrypto::EvpMdCtxPtr mdctx{ EVP_MD_CTX_new() };
    if (!mdctx) {
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslAllocFailed,
                                       "verifyECDSA.mdctx_new");
        return false;
    }

    if (EVP_DigestVerifyInit(mdctx.get(), nullptr, EVP_sha256(), nullptr, publicKey) != 1) {
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslVerifyFailed,
                                       "verifyECDSA.init");
        return false;
    }
    if (EVP_DigestVerifyUpdate(mdctx.get(), data.data(), data.size()) != 1) {
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslVerifyFailed,
                                       "verifyECDSA.update");
        return false;
    }
    int ret = EVP_DigestVerifyFinal(mdctx.get(), signature.data(), signature.size());
    if (ret != 1) {
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslVerifyFailed,
                                       "verifyECDSA.final");
        return false;
    }
    return true;
}

// ── Base64 ───────────────────────────────────────────────────
std::string CryptoEngine::base64Encode(const std::vector<unsigned char>& data)
{
    if (data.empty()) return "";
    // CMVP-6 FIX: safe narrowing cast — BIO_write takes int.
    int dataLen = safeIntLen(data.size(), "base64Encode.data_len");
    if (dataLen < 0) return "";
    BIO* b64 = BIO_new(BIO_f_base64());
    if (!b64) return "";
    BIO* mem = BIO_new(BIO_s_mem());
    if (!mem) { BIO_free(b64); return ""; }
    b64 = BIO_push(b64, mem);
    BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
    if (BIO_write(b64, data.data(), dataLen) <= 0) {
        BIO_free_all(b64);
        return "";
    }
    if (BIO_flush(b64) != 1) {
        BIO_free_all(b64);
        return "";
    }

    BUF_MEM* bufPtr = nullptr;
    BIO_get_mem_ptr(b64, &bufPtr);
    if (!bufPtr || !bufPtr->data) {
        BIO_free_all(b64);
        return "";
    }
    std::string result(bufPtr->data, bufPtr->length);
    BIO_free_all(b64);
    return result;
}

std::vector<unsigned char> CryptoEngine::base64Decode(const std::string& encoded)
{
    if (encoded.empty()) return {};
    // CMVP-6 FIX: safe narrowing casts — BIO_new_mem_buf / BIO_read take int.
    int encLen = safeIntLen(encoded.size(), "base64Decode.enc_len");
    if (encLen < 0) return {};
    BIO* b64 = BIO_new(BIO_f_base64());
    if (!b64) return {};
    BIO* mem = BIO_new_mem_buf(encoded.data(), encLen);
    if (!mem) { BIO_free(b64); return {}; }
    mem = BIO_push(b64, mem);
    BIO_set_flags(mem, BIO_FLAGS_BASE64_NO_NL);

    std::vector<unsigned char> result(encoded.size());
    int len = BIO_read(mem, result.data(), encLen);
    if (len > 0) result.resize(len);
    else result.clear();
    BIO_free_all(mem);
    return result;
}

// ── HKDF (RFC 5869 / RFC 8446 §7.1) ──────────────────────────
std::vector<unsigned char> CryptoEngine::hkdfExtract(const std::vector<unsigned char>& salt,
                                                      const std::vector<unsigned char>& ikm)
{
    return hmacSha256(salt, ikm);
}

std::vector<unsigned char> CryptoEngine::hkdfExpand(const std::vector<unsigned char>& prk,
                                                     const std::vector<unsigned char>& info,
                                                     size_t length)
{
    if (length > 255 * CryptoSizes::kSha256Len) {
        setLastCryptoError(CryptoError::InvalidInput, "hkdfExpand.length_check",
                           "length > 255*HashLen (RFC 5869 §2.3)");
        return {};
    }
    // Pre-size okm so we can write by index — growing via insert()
    // would reallocate and leave keystream fragments in freed buffers
    // that we can't cleanse later.
    std::vector<unsigned char> okm(length);
    std::vector<unsigned char> tPrev;
    size_t written = 0;
    unsigned char counter = 1;
    while (written < length) {
        std::vector<unsigned char> hmacInput;
        hmacInput.reserve(tPrev.size() + info.size() + 1);
        hmacInput.insert(hmacInput.end(), tPrev.begin(), tPrev.end());
        hmacInput.insert(hmacInput.end(), info.begin(), info.end());
        hmacInput.push_back(counter);
        auto tNext = hmacSha256(prk, hmacInput);
        // If HMAC silently failed (empty return from the new
        // hardened hmacSha256), abort Expand — we refuse to
        // produce short OKM that would be mistaken for success.
        if (tNext.empty()) {
            OPENSSL_cleanse(okm.data(), okm.size());
            OPENSSL_cleanse(tPrev.data(), tPrev.size());
            OPENSSL_cleanse(hmacInput.data(), hmacInput.size());
            // hmacSha256 already set the error; upgrade the code
            // to HkdfFailed so callers can distinguish.
            setLastCryptoError(CryptoError::HkdfFailed, "hkdfExpand.hmac_inner",
                               "inner hmacSha256 returned empty");
            return {};
        }
        // Cleanse the previous block before we overwrite it —
        // tPrev contains raw PRK-keyed keystream.
        OPENSSL_cleanse(tPrev.data(), tPrev.size());
        OPENSSL_cleanse(hmacInput.data(), hmacInput.size());
        tPrev = std::move(tNext);
        size_t take = std::min<size_t>(tPrev.size(), length - written);
        std::memcpy(okm.data() + written, tPrev.data(), take);
        written += take;
        counter++;
    }
    OPENSSL_cleanse(tPrev.data(), tPrev.size());
    return okm;
}

std::vector<unsigned char> CryptoEngine::hkdfExpandLabel(const std::vector<unsigned char>& secret,
                                                          const std::string& label, size_t length)
{
    // RFC 8446 §7.1 HkdfLabel:
    //   struct { uint16 length; opaque label<7..255>; opaque context<0..255>; } HkdfLabel
    std::string prefixed = ioav::tls::labels::kTls13Prefix + label;
    if (prefixed.size() > 255) {
        setLastCryptoError(CryptoError::InvalidInput, "hkdfExpandLabel.label_too_long",
                           "tls13 prefix + label exceeds 255 bytes");
        return {};
    }
    if (length > 0xFFFF) {
        setLastCryptoError(CryptoError::InvalidInput, "hkdfExpandLabel.length_too_long",
                           "length exceeds uint16 max");
        return {};
    }

    std::vector<unsigned char> info;
    info.reserve(2 + 1 + prefixed.size() + 1);
    info.push_back((unsigned char)((length >> 8) & 0xFF));
    info.push_back((unsigned char)(length & 0xFF));
    info.push_back((unsigned char)prefixed.size());
    info.insert(info.end(), prefixed.begin(), prefixed.end());
    info.push_back(0);  // contextLen = 0 (empty context)

    return hkdfExpand(secret, info, length);
}

// ── HKDF-SHA384 ──────────────────────────────────────────────
//
// Phase 3 Step 4. Byte-for-byte identical to the SHA-256 family
// except for three changes:
//   1. Uses hmacSha384 as the compression function.
//   2. Hash.length is 48, so the per-iteration T(i) block is
//      48 bytes and the maximum OKM length is 255*48 = 12240.
//   3. The HkdfLabel layout in hkdfExpandLabelSha384 is the
//      same as the SHA-256 version — the TLS 1.3 spec doesn't
//      parameterize the label bytes on the hash.
//
// We deliberately do NOT factor these into a generic
// hkdfExpandWithMac(Mac, ...) helper: the SHA-256 family lives
// in a handful of stable call sites and adding an indirection
// layer would hurt readability without enabling anything. If
// SHA-512 arrives, copy-paste a third family and accept the
// ~60 extra lines.
std::vector<unsigned char> CryptoEngine::hkdfExtractSha384(const std::vector<unsigned char>& salt,
                                                             const std::vector<unsigned char>& ikm)
{
    return hmacSha384(salt, ikm);
}

std::vector<unsigned char> CryptoEngine::hkdfExpandSha384(const std::vector<unsigned char>& prk,
                                                            const std::vector<unsigned char>& info,
                                                            size_t length)
{
    // 255 * 48 = 12240 — the RFC 5869 ceiling for SHA-384.
    if (length > 255 * CryptoSizes::kSha384Len) {
        setLastCryptoError(CryptoError::InvalidInput, "hkdfExpandSha384.length_check",
                           "length > 255*HashLen (RFC 5869 §2.3)");
        return {};
    }
    std::vector<unsigned char> okm(length);
    std::vector<unsigned char> tPrev;
    size_t written = 0;
    unsigned char counter = 1;
    while (written < length) {
        std::vector<unsigned char> hmacInput;
        hmacInput.reserve(tPrev.size() + info.size() + 1);
        hmacInput.insert(hmacInput.end(), tPrev.begin(), tPrev.end());
        hmacInput.insert(hmacInput.end(), info.begin(), info.end());
        hmacInput.push_back(counter);
        auto tNext = hmacSha384(prk, hmacInput);
        if (tNext.empty()) {
            OPENSSL_cleanse(okm.data(), okm.size());
            OPENSSL_cleanse(tPrev.data(), tPrev.size());
            OPENSSL_cleanse(hmacInput.data(), hmacInput.size());
            setLastCryptoError(CryptoError::HkdfFailed, "hkdfExpandSha384.hmac_inner",
                               "inner hmacSha384 returned empty");
            return {};
        }
        OPENSSL_cleanse(tPrev.data(), tPrev.size());
        OPENSSL_cleanse(hmacInput.data(), hmacInput.size());
        tPrev = std::move(tNext);
        size_t take = std::min<size_t>(tPrev.size(), length - written);
        std::memcpy(okm.data() + written, tPrev.data(), take);
        written += take;
        counter++;
    }
    OPENSSL_cleanse(tPrev.data(), tPrev.size());
    return okm;
}

// 4-parameter overload: builds RFC 8446 §7.1 HkdfLabel with explicit
// context bytes.
//
//   struct HkdfLabel {
//     uint16 length;
//     opaque label<7..255>;     // "tls13 " || Label
//     opaque context<0..255>;   // Hash(Messages) or ""
//   };
//
std::vector<unsigned char> CryptoEngine::hkdfExpandLabelSha384(
        const std::vector<unsigned char>& secret,
        const std::string& label,
        const std::vector<unsigned char>& context,
        size_t length)
{
    std::string prefixed = ioav::tls::labels::kTls13Prefix + label;
    if (prefixed.size() > 255) {
        setLastCryptoError(CryptoError::InvalidInput, "hkdfExpandLabelSha384.label_too_long",
                           "tls13 prefix + label exceeds 255 bytes");
        return {};
    }
    if (context.size() > 255) {
        setLastCryptoError(CryptoError::InvalidInput, "hkdfExpandLabelSha384.context_too_long",
                           "context exceeds 255 bytes");
        return {};
    }
    if (length > 0xFFFF) {
        setLastCryptoError(CryptoError::InvalidInput, "hkdfExpandLabelSha384.length_too_long",
                           "length exceeds uint16 max");
        return {};
    }

    std::vector<unsigned char> info;
    info.reserve(2 + 1 + prefixed.size() + 1 + context.size());
    info.push_back((unsigned char)((length >> 8) & 0xFF));
    info.push_back((unsigned char)(length & 0xFF));
    info.push_back((unsigned char)prefixed.size());
    info.insert(info.end(), prefixed.begin(), prefixed.end());
    info.push_back((unsigned char)context.size());
    info.insert(info.end(), context.begin(), context.end());

    return hkdfExpandSha384(secret, info, length);
}

// 3-parameter convenience overload: delegates to the 4-param version
// with an empty context vector. Existing callers that do not supply
// a transcript hash continue to work unchanged.
std::vector<unsigned char> CryptoEngine::hkdfExpandLabelSha384(const std::vector<unsigned char>& secret,
                                                                 const std::string& label, size_t length)
{
    return hkdfExpandLabelSha384(secret, label, {}, length);
}

// ── Random bytes ─────────────────────────────────────────────
std::vector<unsigned char> CryptoEngine::randomBytes(size_t n)
{
    std::vector<unsigned char> buf(n);
    if (n == 0) return buf;
    // CMVP-6 FIX: safe narrowing cast — RAND_bytes takes int.
    int intN = safeIntLen(n, "randomBytes.len");
    if (intN < 0) {
        buf.clear();
        return buf;
    }
    if (RAND_bytes(buf.data(), intN) != 1) {
        // PROD-5: cleanse partial output before clearing, and
        // populate the thread-local error slot so callers that
        // check getLastCryptoError() see a meaningful code.
        OPENSSL_cleanse(buf.data(), buf.size());
        buf.clear();
        setLastCryptoErrorFromOpenSsl(CryptoError::OpenSslAllocFailed,
                                       "randomBytes.RAND_bytes");
    }
    return buf;
}

// ── Payload serialization for signing/encryption ─────────────
//
// Phase 2 Step 0C: replaced the legacy pipe-delimited string
// format. The old format had three failure modes:
//   1. `vid` containing '|' corrupted the parse silently
//      (off-by-one field shift on deserialise).
//   2. `std::to_string(double)` is locale-dependent on some
//      stdlib builds and uses 6 significant digits — round-trip
//      for `simTime().dbl()` lost sub-microsecond precision.
//   3. Empty `vid` produced `"|seq|speed|..."` which deserialised
//      as a parse failure (getline returned false on the first
//      empty token).
//
// New layout (big-endian header, host-endian doubles via memcpy):
//   uint16_t vid_len      (BE)
//   uint8_t  vid_bytes[vid_len]
//   uint64_t seq          (BE)
//   double   speed        (IEEE 754 binary64, host endian)
//   double   accel
//   double   heading
//   double   posx
//   double   posy
//   double   timestamp
//
// Total: 2 + vid_len + 8 + 6*8 = vid_len + 58 bytes.
// Fixed-length tail makes truncation detection trivial; the
// uint16 vid length cap (65535) is checked at write time and
// the deserialiser refuses any vid_len that doesn't fit in the
// remaining buffer (prevents OOB read on tampered ciphertexts).
//
// We use memcpy for the doubles — never reinterpret_cast — to
// satisfy strict-aliasing rules. Host endian is chosen for the
// double payload because every consumer is the same binary on
// the same machine; the integer header is BE so packet captures
// stay greppable.
namespace {

// Payload wire format: uint16 vidLen, char[vidLen] vid,
//   uint64 seq, double speed, double accel, double heading,
//   double posx, double posy, double timestamp.
constexpr size_t kPayloadDoubleFieldCount = 6;  // speed, accel, heading, posx, posy, timestamp
constexpr size_t kPayloadFixedTail = sizeof(uint64_t)
                                    + kPayloadDoubleFieldCount * sizeof(double);

inline void appendU16BE(std::vector<unsigned char>& buf, uint16_t v) {
    buf.push_back((unsigned char)((v >> 8) & 0xFF));
    buf.push_back((unsigned char)(v       & 0xFF));
}
inline void appendU64BE(std::vector<unsigned char>& buf, uint64_t v) {
    for (int i = static_cast<int>(sizeof(uint64_t)) - 1; i >= 0; --i) {
        buf.push_back((unsigned char)((v >> (CHAR_BIT * i)) & 0xFF));
    }
}
inline void appendDouble(std::vector<unsigned char>& buf, double v) {
    static_assert(sizeof(double) == sizeof(uint64_t), "double must be 8 bytes");
    unsigned char tmp[sizeof(double)];
    std::memcpy(tmp, &v, sizeof(double));
    buf.insert(buf.end(), tmp, tmp + sizeof(double));
}

inline uint16_t readU16BE(const unsigned char* p) {
    return (uint16_t)((uint16_t(p[0]) << 8) | uint16_t(p[1]));
}
inline uint64_t readU64BE(const unsigned char* p) {
    uint64_t v = 0;
    for (size_t i = 0; i < sizeof(uint64_t); ++i) {
        v = (v << CHAR_BIT) | uint64_t(p[i]);
    }
    return v;
}
inline double readDouble(const unsigned char* p) {
    double v;
    std::memcpy(&v, p, sizeof(double));
    return v;
}

}  // namespace

// ── Secured-BSM header (revision R1-4) ───────────────────────
// Every cleartext field a receiver acts on. It is covered by the
// ECDSA signature and passed to AES-GCM as associated data, so it
// is integrity-protected for every receiver without being
// encrypted. Layout: uint16 vidLen, vid, uint64 seq, then speed,
// accel, heading, posx, posy, the cleartext timestamp (0 when it
// travels inside the ciphertext), a congestion-report flag byte,
// uint16 roadLen, road, and the claimed speed (same encodings as
// serializePayload). The claim fields are always encoded, so a
// claim cannot be added to, or stripped from, a signed message.
std::vector<unsigned char> CryptoEngine::serializeBsmHeader(const std::string& vid, uint64_t seq,
                                                            double speed, double accel, double heading,
                                                            double posx, double posy,
                                                            double wireTimestamp,
                                                            bool congestionReport,
                                                            const std::string& congestionRoad,
                                                            double claimedSpeed)
{
    if (vid.size() > UINT16_MAX || congestionRoad.size() > UINT16_MAX) return {};
    std::vector<unsigned char> buf;
    buf.reserve(2 + vid.size() + sizeof(uint64_t) + 7 * sizeof(double) + 3 + congestionRoad.size());
    appendU16BE(buf, (uint16_t)vid.size());
    buf.insert(buf.end(), vid.begin(), vid.end());
    appendU64BE(buf, seq);
    appendDouble(buf, speed);
    appendDouble(buf, accel);
    appendDouble(buf, heading);
    appendDouble(buf, posx);
    appendDouble(buf, posy);
    appendDouble(buf, wireTimestamp);
    buf.push_back(congestionReport ? 1 : 0);
    appendU16BE(buf, (uint16_t)congestionRoad.size());
    buf.insert(buf.end(), congestionRoad.begin(), congestionRoad.end());
    appendDouble(buf, claimedSpeed);
    return buf;
}

std::vector<unsigned char> CryptoEngine::serializeTimestamp(double timestamp)
{
    std::vector<unsigned char> buf;
    appendDouble(buf, timestamp);
    return buf;
}

bool CryptoEngine::deserializeTimestamp(const std::vector<unsigned char>& data, double& timestamp)
{
    if (data.size() != sizeof(double)) return false;
    timestamp = readDouble(data.data());
    return true;
}

// Bytes covered by the per-message ECDSA signature: the public
// header followed by the on-wire (base64) ciphertext, tag and IV
// and the big-endian packet number. Signer and both verifiers
// (RSU Layer 0, neighbouring vehicles) call this one function.
std::vector<unsigned char> CryptoEngine::bsmSignatureInput(const std::vector<unsigned char>& header,
                                                           const std::string& ciphertextB64,
                                                           const std::string& tagB64,
                                                           const std::string& ivB64,
                                                           uint64_t seq)
{
    std::vector<unsigned char> out(header.begin(), header.end());
    out.insert(out.end(), ciphertextB64.begin(), ciphertextB64.end());
    out.insert(out.end(), tagB64.begin(), tagB64.end());
    out.insert(out.end(), ivB64.begin(), ivB64.end());
    appendU64BE(out, seq);
    return out;
}

std::vector<unsigned char> CryptoEngine::serializePayload(const std::string& vid, uint64_t seq,
                                                           double speed, double accel, double heading,
                                                           double posx, double posy, double timestamp)
{
    // Reject vids longer than the wire format can encode. The
    // simulator never produces vids this long, but we cap
    // explicitly so a buggy caller can't write past the field.
    if (vid.size() > UINT16_MAX) return {};

    std::vector<unsigned char> buf;
    buf.reserve(2 + vid.size() + kPayloadFixedTail);

    appendU16BE(buf, (uint16_t)vid.size());
    buf.insert(buf.end(), vid.begin(), vid.end());
    appendU64BE(buf, seq);
    appendDouble(buf, speed);
    appendDouble(buf, accel);
    appendDouble(buf, heading);
    appendDouble(buf, posx);
    appendDouble(buf, posy);
    appendDouble(buf, timestamp);

    return buf;
}

bool CryptoEngine::deserializePayload(const std::vector<unsigned char>& data,
                                       std::string& vid, uint64_t& seq,
                                       double& speed, double& accel, double& heading,
                                       double& posx, double& posy, double& timestamp)
{
    // Minimum buffer = 2 (vid_len) + 0 (empty vid) + fixed tail
    if (data.size() < 2 + kPayloadFixedTail) return false;

    const unsigned char* p = data.data();
    uint16_t vidLen = readU16BE(p);
    p += 2;

    // The header claims `vidLen` bytes of vid, then the fixed
    // tail. Check the buffer has enough room for both BEFORE
    // reading either — protects against OOB reads on truncated
    // or maliciously-truncated ciphertexts.
    if (data.size() < 2 + size_t(vidLen) + kPayloadFixedTail) return false;

    vid.assign(reinterpret_cast<const char*>(p), vidLen);
    p += vidLen;

    seq = readU64BE(p);                p += 8;
    speed     = readDouble(p);         p += 8;
    accel     = readDouble(p);         p += 8;
    heading   = readDouble(p);         p += 8;
    posx      = readDouble(p);         p += 8;
    posy      = readDouble(p);         p += 8;
    timestamp = readDouble(p);
    return true;
}

// ════════════════════════════════════════════════════════════
// Checked API — errors-as-values wrappers
//
// Every wrapper has the same three-step shape:
//   1. clearLastCryptoError()
//   2. call the sentinel variant
//   3. on sentinel → return Expected::makeError(getLastCryptoError())
//      on success  → return Expected::makeValue(std::move(result))
//
// The sentinel variants (above) already populate the thread-
// local error slot on every failure path, so we just read it
// here. The only subtlety is the "success path" check for each
// return type, which differs per function:
//   - KeyPair:                    publicKey.empty()
//   - std::vector<unsigned char>: empty()
//   - EncryptedPayload:           ciphertext.empty() && tag.empty()
//   - EVP_PKEY*:                  nullptr
//   - bool:                       false
// ════════════════════════════════════════════════════════════

// CMVP-3 FIX: every Checked wrapper now calls ERR_clear_error()
// before clearLastCryptoError() to drain any stale entries from
// OpenSSL's per-thread error queue.  Without this, a prior
// successful call that pushed an info-level BIO entry could
// pollute the opensslErr field of the NEXT failure, causing
// misattributed error codes under high-volume ACVP testing.

IoavCrypto::Expected<KeyPair> CryptoEngine::generateX25519KeyPairChecked()
{
    ERR_clear_error();
    IoavCrypto::clearLastCryptoError();
    KeyPair kp = generateX25519KeyPair();
    if (kp.publicKey.empty()) {
        return IoavCrypto::Expected<KeyPair>::makeError(IoavCrypto::getLastCryptoError());
    }
    return IoavCrypto::Expected<KeyPair>::makeValue(std::move(kp));
}

IoavCrypto::Expected<KeyPair> CryptoEngine::generateKyberKeyPairChecked()
{
    ERR_clear_error();
    IoavCrypto::clearLastCryptoError();
    KeyPair kp = generateKyberKeyPair();
    if (kp.publicKey.empty()) {
        return IoavCrypto::Expected<KeyPair>::makeError(IoavCrypto::getLastCryptoError());
    }
    return IoavCrypto::Expected<KeyPair>::makeValue(std::move(kp));
}

IoavCrypto::Expected<std::vector<unsigned char>>
CryptoEngine::performX25519Checked(const std::vector<unsigned char>& myPrivate,
                                    const std::vector<unsigned char>& peerPublic)
{
    ERR_clear_error();
    IoavCrypto::clearLastCryptoError();
    auto ss = performX25519(myPrivate, peerPublic);
    if (ss.empty()) {
        return IoavCrypto::Expected<std::vector<unsigned char>>::makeError(
                IoavCrypto::getLastCryptoError());
    }
    return IoavCrypto::Expected<std::vector<unsigned char>>::makeValue(std::move(ss));
}

IoavCrypto::Expected<std::vector<unsigned char>>
CryptoEngine::kyberEncapsChecked(const std::vector<unsigned char>& peerPub,
                                   std::vector<unsigned char>& outCiphertext)
{
    ERR_clear_error();
    IoavCrypto::clearLastCryptoError();
    auto ss = kyberEncaps(peerPub, outCiphertext);
    if (ss.empty()) {
        return IoavCrypto::Expected<std::vector<unsigned char>>::makeError(
                IoavCrypto::getLastCryptoError());
    }
    return IoavCrypto::Expected<std::vector<unsigned char>>::makeValue(std::move(ss));
}

IoavCrypto::Expected<std::vector<unsigned char>>
CryptoEngine::kyberDecapsChecked(const std::vector<unsigned char>& myPrivate,
                                   const std::vector<unsigned char>& ciphertext)
{
    ERR_clear_error();
    IoavCrypto::clearLastCryptoError();
    auto ss = kyberDecaps(myPrivate, ciphertext);
    if (ss.empty()) {
        return IoavCrypto::Expected<std::vector<unsigned char>>::makeError(
                IoavCrypto::getLastCryptoError());
    }
    return IoavCrypto::Expected<std::vector<unsigned char>>::makeValue(std::move(ss));
}

IoavCrypto::Expected<EncryptedPayload>
CryptoEngine::aesGcmEncryptChecked(const std::vector<unsigned char>& key,
                                     const std::vector<unsigned char>& plaintext,
                                     uint64_t packetNumber,
                                     const std::vector<unsigned char>& baseIV)
{
    ERR_clear_error();
    IoavCrypto::clearLastCryptoError();
    EncryptedPayload ep = aesGcmEncrypt(key, plaintext, packetNumber, baseIV);
    // Failure sentinel: both ciphertext and tag are empty on any error path.
    if (ep.ciphertext.empty() && ep.tag.empty()) {
        return IoavCrypto::Expected<EncryptedPayload>::makeError(
                IoavCrypto::getLastCryptoError());
    }
    return IoavCrypto::Expected<EncryptedPayload>::makeValue(std::move(ep));
}

IoavCrypto::Expected<std::vector<unsigned char>>
CryptoEngine::aesGcmDecryptChecked(const std::vector<unsigned char>& key,
                                     const EncryptedPayload& ep,
                                     uint64_t packetNumber,
                                     const std::vector<unsigned char>& baseIV)
{
    ERR_clear_error();
    IoavCrypto::clearLastCryptoError();
    auto pt = aesGcmDecrypt(key, ep, packetNumber, baseIV);
    if (pt.empty()) {
        return IoavCrypto::Expected<std::vector<unsigned char>>::makeError(
                IoavCrypto::getLastCryptoError());
    }
    return IoavCrypto::Expected<std::vector<unsigned char>>::makeValue(std::move(pt));
}

IoavCrypto::Expected<IoavCrypto::EvpPkeyPtr>
CryptoEngine::generateECDSAKeyPairChecked()
{
    ERR_clear_error();
    IoavCrypto::clearLastCryptoError();
    EVP_PKEY* raw = generateECDSAKeyPair();
    if (!raw) {
        return IoavCrypto::Expected<IoavCrypto::EvpPkeyPtr>::makeError(
                IoavCrypto::getLastCryptoError());
    }
    return IoavCrypto::Expected<IoavCrypto::EvpPkeyPtr>::makeValue(
            IoavCrypto::EvpPkeyPtr{ raw });
}

IoavCrypto::Expected<std::vector<unsigned char>>
CryptoEngine::signECDSAChecked(EVP_PKEY* privateKey,
                                 const std::vector<unsigned char>& data)
{
    ERR_clear_error();
    IoavCrypto::clearLastCryptoError();
    auto sig = signECDSA(privateKey, data);
    if (sig.empty()) {
        return IoavCrypto::Expected<std::vector<unsigned char>>::makeError(
                IoavCrypto::getLastCryptoError());
    }
    return IoavCrypto::Expected<std::vector<unsigned char>>::makeValue(std::move(sig));
}

IoavCrypto::Status
CryptoEngine::verifyECDSAChecked(EVP_PKEY* publicKey,
                                   const std::vector<unsigned char>& data,
                                   const std::vector<unsigned char>& signature)
{
    ERR_clear_error();
    IoavCrypto::clearLastCryptoError();
    bool ok = verifyECDSA(publicKey, data, signature);
    if (!ok) {
        return IoavCrypto::Status::fromError(IoavCrypto::getLastCryptoError());
    }
    return IoavCrypto::Status::ok();
}

// ============================================================
// ProductionCryptoEngine — adapter that implements ICryptoEngine
// by forwarding every call to the matching CryptoEngine static.
// File-local because no caller needs the type — only the
// `cryptoProduction()` factory hands out the singleton reference.
// ============================================================
namespace {

class ProductionCryptoEngine : public ICryptoEngine {
public:
    std::string sha256Hex(const std::string& input) override {
        return CryptoEngine::sha256Hex(input);
    }
    std::vector<unsigned char> sha256(const std::vector<unsigned char>& data) override {
        return CryptoEngine::sha256(data);
    }
    std::vector<unsigned char> hmacSha256(const std::vector<unsigned char>& key,
                                           const std::vector<unsigned char>& data) override {
        return CryptoEngine::hmacSha256(key, data);
    }
    // ── SHA-384 family (Phase 3 Step 4 — TLS Finished) ──
    // Each override is a one-line forward. The adapter exists purely
    // so that production DI sites (`crypto->sha384(...)`) resolve to
    // the same byte sequences as the legacy static API used by tests.
    std::vector<unsigned char> sha384(const std::vector<unsigned char>& data) override {
        return CryptoEngine::sha384(data);
    }
    std::vector<unsigned char> hmacSha384(const std::vector<unsigned char>& key,
                                           const std::vector<unsigned char>& data) override {
        return CryptoEngine::hmacSha384(key, data);
    }
    KeyPair generateX25519KeyPair() override {
        return CryptoEngine::generateX25519KeyPair();
    }
    std::vector<unsigned char> performX25519(const std::vector<unsigned char>& myPrivate,
                                              const std::vector<unsigned char>& peerPublic) override {
        return CryptoEngine::performX25519(myPrivate, peerPublic);
    }
    KeyPair generateKyberKeyPair() override {
        return CryptoEngine::generateKyberKeyPair();
    }
    std::vector<unsigned char> kyberEncaps(
            const std::vector<unsigned char>& peerPub,
            std::vector<unsigned char>& outCiphertext) override {
        return CryptoEngine::kyberEncaps(peerPub, outCiphertext);
    }
    std::vector<unsigned char> kyberDecaps(
            const std::vector<unsigned char>& myPrivate,
            const std::vector<unsigned char>& ciphertext) override {
        return CryptoEngine::kyberDecaps(myPrivate, ciphertext);
    }
    EncryptedPayload aesGcmEncrypt(const std::vector<unsigned char>& key,
                                    const std::vector<unsigned char>& plaintext,
                                    uint64_t packetNumber,
                                    const std::vector<unsigned char>& baseIV) override {
        return CryptoEngine::aesGcmEncrypt(key, plaintext, packetNumber, baseIV);
    }
    std::vector<unsigned char> aesGcmDecrypt(const std::vector<unsigned char>& key,
                                              const EncryptedPayload& ep,
                                              uint64_t packetNumber,
                                              const std::vector<unsigned char>& baseIV) override {
        return CryptoEngine::aesGcmDecrypt(key, ep, packetNumber, baseIV);
    }
    EncryptedPayload aesGcmEncryptAad(const std::vector<unsigned char>& key,
                                       const std::vector<unsigned char>& plaintext,
                                       const std::vector<unsigned char>& aad,
                                       uint64_t packetNumber,
                                       const std::vector<unsigned char>& baseIV) override {
        return CryptoEngine::aesGcmEncryptAad(key, plaintext, aad, packetNumber, baseIV);
    }
    std::vector<unsigned char> aesGcmDecryptAad(const std::vector<unsigned char>& key,
                                                 const EncryptedPayload& ep,
                                                 const std::vector<unsigned char>& aad,
                                                 uint64_t packetNumber,
                                                 const std::vector<unsigned char>& baseIV) override {
        return CryptoEngine::aesGcmDecryptAad(key, ep, aad, packetNumber, baseIV);
    }
    EVP_PKEY* generateECDSAKeyPair() override {
        return CryptoEngine::generateECDSAKeyPair();
    }
    std::vector<unsigned char> getECDSAPublicKeyDer(EVP_PKEY* pkey) override {
        return CryptoEngine::getECDSAPublicKeyDer(pkey);
    }
    EVP_PKEY* loadECDSAPublicKeyDer(const std::vector<unsigned char>& der) override {
        return CryptoEngine::loadECDSAPublicKeyDer(der);
    }
    std::vector<unsigned char> signECDSA(EVP_PKEY* privateKey,
                                          const std::vector<unsigned char>& data) override {
        return CryptoEngine::signECDSA(privateKey, data);
    }
    bool verifyECDSA(EVP_PKEY* publicKey,
                      const std::vector<unsigned char>& data,
                      const std::vector<unsigned char>& signature) override {
        return CryptoEngine::verifyECDSA(publicKey, data, signature);
    }
    std::string base64Encode(const std::vector<unsigned char>& data) override {
        return CryptoEngine::base64Encode(data);
    }
    std::vector<unsigned char> base64Decode(const std::string& encoded) override {
        return CryptoEngine::base64Decode(encoded);
    }
    std::vector<unsigned char> hkdfExtract(const std::vector<unsigned char>& salt,
                                            const std::vector<unsigned char>& ikm) override {
        return CryptoEngine::hkdfExtract(salt, ikm);
    }
    std::vector<unsigned char> hkdfExpand(const std::vector<unsigned char>& prk,
                                           const std::vector<unsigned char>& info,
                                           size_t length) override {
        return CryptoEngine::hkdfExpand(prk, info, length);
    }
    std::vector<unsigned char> hkdfExpandLabel(const std::vector<unsigned char>& secret,
                                                const std::string& label, size_t length) override {
        return CryptoEngine::hkdfExpandLabel(secret, label, length);
    }
    // ── HKDF-SHA384 (Phase 3 Step 4 — Finished key derivation) ──
    // Byte-for-byte equivalent to the SHA-256 variants above but
    // the inner HMAC and T(i) width are 48 bytes. Kept as separate
    // entry points so callers never have to thread a HashAlg enum
    // through every HKDF call site.
    std::vector<unsigned char> hkdfExtractSha384(const std::vector<unsigned char>& salt,
                                                   const std::vector<unsigned char>& ikm) override {
        return CryptoEngine::hkdfExtractSha384(salt, ikm);
    }
    std::vector<unsigned char> hkdfExpandSha384(const std::vector<unsigned char>& prk,
                                                  const std::vector<unsigned char>& info,
                                                  size_t length) override {
        return CryptoEngine::hkdfExpandSha384(prk, info, length);
    }
    std::vector<unsigned char> hkdfExpandLabelSha384(const std::vector<unsigned char>& secret,
                                                       const std::string& label, size_t length) override {
        return CryptoEngine::hkdfExpandLabelSha384(secret, label, length);
    }
    std::vector<unsigned char> hkdfExpandLabelSha384(const std::vector<unsigned char>& secret,
                                                       const std::string& label,
                                                       const std::vector<unsigned char>& context,
                                                       size_t length) override {
        return CryptoEngine::hkdfExpandLabelSha384(secret, label, context, length);
    }
    std::vector<unsigned char> randomBytes(size_t n) override {
        return CryptoEngine::randomBytes(n);
    }
    std::vector<unsigned char> serializePayload(const std::string& vid, uint64_t seq,
                                                 double speed, double accel, double heading,
                                                 double posx, double posy, double timestamp) override {
        return CryptoEngine::serializePayload(vid, seq, speed, accel, heading, posx, posy, timestamp);
    }
    bool deserializePayload(const std::vector<unsigned char>& data,
                             std::string& vid, uint64_t& seq,
                             double& speed, double& accel, double& heading,
                             double& posx, double& posy, double& timestamp) override {
        return CryptoEngine::deserializePayload(data, vid, seq, speed, accel, heading, posx, posy, timestamp);
    }
};

}  // namespace

ICryptoEngine& cryptoProduction()
{
    // Meyers singleton — initialised once on first call, thread-safe
    // under C++11 (function-local static initialisation guarantee).
    static ProductionCryptoEngine instance;
    return instance;
}

