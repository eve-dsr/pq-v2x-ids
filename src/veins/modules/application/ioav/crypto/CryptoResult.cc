// ============================================================
// CryptoResult.cc — toString() + thread-local error slot impl.
//
// Two pieces of state here:
//   1. The `CryptoError → const char*` name table (pure data).
//   2. A thread-local `lastError` + its getters/setters.
//
// Both are tiny. They live in their own translation unit so the
// header stays dependency-free (the <openssl/err.h> in the
// header is only there for the declaration of ERR_get_error;
// the actual queue-draining lives in this .cc).
// ============================================================

#include "CryptoResult.h"

#include <openssl/err.h>

#include <cstring>

namespace IoavCrypto {

// Per-thread last-error slot. `thread_local` guarantees each
// thread has its own instance, which matches OpenSSL's own
// thread-local error queue semantics exactly.
//
// The simulator is single-threaded (OMNeT++ scheduler), so in
// practice there's one instance. Phase 2's Prometheus HTTP
// exposer thread is explicitly forbidden from calling into
// CryptoEngine, so no cross-thread concerns exist today.
static thread_local CryptoErrorInfo tlsLastError{};

const char* toString(CryptoError e)
{
    switch (e) {
        case CryptoError::None:                 return "None";
        case CryptoError::InvalidInput:         return "InvalidInput";
        case CryptoError::OpenSslAllocFailed:   return "OpenSslAllocFailed";
        case CryptoError::OpenSslKeygenFailed:  return "OpenSslKeygenFailed";
        case CryptoError::OpenSslDeriveFailed:  return "OpenSslDeriveFailed";
        case CryptoError::OpenSslHmacFailed:    return "OpenSslHmacFailed";
        case CryptoError::OpenSslCipherFailed:  return "OpenSslCipherFailed";
        case CryptoError::OpenSslSignFailed:    return "OpenSslSignFailed";
        case CryptoError::OpenSslVerifyFailed:  return "OpenSslVerifyFailed";
        case CryptoError::OpenSslB64Failed:     return "OpenSslB64Failed";
        case CryptoError::OqsKemFailed:         return "OqsKemFailed";
        case CryptoError::OqsSizeMismatch:      return "OqsSizeMismatch";
        case CryptoError::HkdfFailed:           return "HkdfFailed";
    }
    return "Unknown";
}

void setLastCryptoError(CryptoError code, const char* where, const char* detail)
{
    tlsLastError.code       = code;
    tlsLastError.opensslErr = 0;
    tlsLastError.where      = where ? where : "";
    tlsLastError.detail     = detail ? detail : "";
}

void setLastCryptoErrorFromOpenSsl(CryptoError code, const char* where)
{
    // FV-5 FIX: pop the NEWEST error first. ERR_peek_last_error()
    // reads the most-recently-pushed entry (the one that just
    // failed), then we drain the entire queue. This prevents a
    // stale warning from a prior successful call from masking the
    // real failure during high-volume ACVP testing.
    unsigned long top = ERR_peek_last_error();
    // Now drain the entire queue to prevent cross-call leakage.
    while (ERR_get_error() != 0) { /* drain */ }

    tlsLastError.code       = code;
    tlsLastError.opensslErr = top;
    tlsLastError.where      = where ? where : "";

    if (top != 0) {
        char buf[256];
        ERR_error_string_n(top, buf, sizeof(buf));
        tlsLastError.detail.assign(buf);
    } else {
        tlsLastError.detail.clear();
    }
}

const CryptoErrorInfo& getLastCryptoError()
{
    return tlsLastError;
}

void clearLastCryptoError()
{
    tlsLastError.code       = CryptoError::None;
    tlsLastError.opensslErr = 0;
    tlsLastError.where.clear();
    tlsLastError.detail.clear();
}

}  // namespace IoavCrypto
