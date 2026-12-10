#pragma once
// RAII wrappers for OpenSSL resources used in CryptoEngine.h.
// Zero-cost `std::unique_ptr` aliases with stateless deleters.
//
// Usage:
//     IoavCrypto::EvpPkeyPtr pkey{ CryptoEngine::generateECDSAKeyPair() };
//     auto sig = CryptoEngine::signECDSA(pkey.get(), data);
//     // pkey is automatically EVP_PKEY_free'd at scope exit

#include <openssl/bio.h>
#include <openssl/evp.h>

#include <memory>

namespace IoavCrypto {

struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* p) const noexcept { if (p) EVP_PKEY_free(p); }
};

struct EvpPkeyCtxDeleter {
    void operator()(EVP_PKEY_CTX* p) const noexcept { if (p) EVP_PKEY_CTX_free(p); }
};

struct EvpMdCtxDeleter {
    void operator()(EVP_MD_CTX* p) const noexcept { if (p) EVP_MD_CTX_free(p); }
};

struct EvpCipherCtxDeleter {
    void operator()(EVP_CIPHER_CTX* p) const noexcept { if (p) EVP_CIPHER_CTX_free(p); }
};

struct BioDeleter {
    void operator()(BIO* p) const noexcept { if (p) BIO_free_all(p); }
};

// CMVP-5 FIX: RAII wrappers for the OpenSSL 3.0 EVP_MAC API used
// by the migrated hmacSha256/hmacSha384 (replacing the deprecated
// one-shot HMAC() function).
struct EvpMacDeleter {
    void operator()(EVP_MAC* p) const noexcept { if (p) EVP_MAC_free(p); }
};
struct EvpMacCtxDeleter {
    void operator()(EVP_MAC_CTX* p) const noexcept { if (p) EVP_MAC_CTX_free(p); }
};

using EvpPkeyPtr      = std::unique_ptr<EVP_PKEY,       EvpPkeyDeleter>;
using EvpPkeyCtxPtr   = std::unique_ptr<EVP_PKEY_CTX,   EvpPkeyCtxDeleter>;
using EvpMdCtxPtr     = std::unique_ptr<EVP_MD_CTX,     EvpMdCtxDeleter>;
using EvpCipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, EvpCipherCtxDeleter>;
using BioPtr          = std::unique_ptr<BIO,            BioDeleter>;
using EvpMacPtr       = std::unique_ptr<EVP_MAC,        EvpMacDeleter>;
using EvpMacCtxPtr    = std::unique_ptr<EVP_MAC_CTX,    EvpMacCtxDeleter>;

} // namespace IoavCrypto
