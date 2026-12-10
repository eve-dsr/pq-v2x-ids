#pragma once
// ============================================================
// CryptoResult — errors-as-values for the CryptoEngine layer.
//
// Phase 1 completion: the previous revision returned sentinels
// (empty vectors, nullptr, bool) from every OpenSSL/liboqs
// wrapper. Callers HAD to check, but there was no rich error
// information — no OpenSSL queue code, no "what failed", no
// call-site name. Diagnostics required prose logging at every
// call site.
//
// This header adds two things:
//
//   1. A thread-local last-error slot (errno pattern). Every
//      failure path inside CryptoEngine.cc populates it with a
//      structured `CryptoErrorInfo`. Callers who want rich
//      diagnostics call `getLastCryptoError()`; callers who
//      don't, ignore it — the legacy sentinel API is unchanged.
//
//   2. A minimal `Expected<T>` type (errors-as-values via
//      std::variant) and `*Checked` variants of each OpenSSL-
//      touching function that return `Expected<T>`. The Checked
//      variants are thin shims over the legacy sentinel
//      functions: they clear the error slot, call the sentinel,
//      and convert the result. Migrate one caller at a time.
//
// DESIGN NOTES:
//
// - Why not std::expected? It's C++23 and GCC 12+ / Clang 16+
//   only. The OMNeT++ build defaults to C++14 (the 32
//   `inline constexpr` warnings on every build are proof), and
//   tests are C++17. A cross-codebase compiler bump is its own
//   project. `Expected<T>` here is a minimal hand-rolled type
//   with the same intent — the spec asked for errors-as-values,
//   not specifically std::expected the C++23 type. If/when the
//   codebase moves to C++23, swap the body with `using Expected
//   = std::expected<T, CryptoErrorInfo>;` and delete this file.
//
// - Thread-local storage is fine: OMNeT++ is a single-threaded
//   simulator (the scheduler thread does everything), and the
//   test binary is also single-threaded at this point. If/when
//   Prometheus adds an HTTP exposer thread (Phase 2 Step 10),
//   that thread MUST NOT call into CryptoEngine — it reads
//   metric atomics only.
// ============================================================

#include <openssl/err.h>

#include <optional>
#include <string>
#include <utility>
#include <variant>

namespace IoavCrypto {

// ── Error taxonomy ───────────────────────────────────────────
//
// Every CryptoEngine failure produces one of these codes. Kept
// narrow and stable so callers can do exact-match comparisons
// in tests without parsing free-form strings.
enum class CryptoError {
    None = 0,
    InvalidInput,          // wrong-size key/ciphertext/etc; caller bug
    OpenSslAllocFailed,    // EVP_*_new() / BIO_new() returned nullptr
    OpenSslKeygenFailed,   // EVP_PKEY_keygen / get_raw_*_key failed
    OpenSslDeriveFailed,   // EVP_PKEY_derive (X25519 ECDH)
    OpenSslHmacFailed,     // HMAC() returned nullptr or len==0
    OpenSslCipherFailed,   // EVP_Encrypt/Decrypt/Ctrl (AES-GCM)
    OpenSslSignFailed,     // EVP_DigestSign* (ECDSA)
    OpenSslVerifyFailed,   // EVP_DigestVerifyFinal (ECDSA)
    OpenSslB64Failed,      // BIO base64 path
    OqsKemFailed,          // liboqs kyber keypair/encaps/decaps
    OqsSizeMismatch,       // liboqs expected size != provided
    HkdfFailed,            // HMAC failure inside Expand loop
};

// Human-readable name for a CryptoError code. Useful for
// logging and test failure messages. Stable strings.
const char* toString(CryptoError e);

// ── Structured error info ────────────────────────────────────
//
// Every failure carries:
//   - the enum code (for exact-match comparison)
//   - the OpenSSL thread-local error queue head (from
//     ERR_get_error()) — an unsigned long packing the library,
//     reason, and function OpenSSL blames. Zero if the failure
//     was pre-flight (e.g. wrong-size input).
//   - a `where` tag: short, stable, free of numbers, usable as
//     a counter label. Convention: "function.substep", e.g.
//     "performX25519.derive_init" or "kyberEncaps.size_check".
//   - an optional `detail` string for debug runs. Never has a
//     newline; never has a secret.
struct CryptoErrorInfo {
    CryptoError    code       = CryptoError::None;
    unsigned long  opensslErr = 0;
    std::string    where;
    std::string    detail;

    bool isOk() const { return code == CryptoError::None; }
};

// ── Thread-local last-error slot (errno pattern) ─────────────
//
// Every failure path inside CryptoEngine.cc should call
// `setLastCryptoError(...)` before returning its sentinel. The
// Checked wrapper variants clear the slot before delegating and
// read it after. Callers who use the sentinel API and also want
// rich error info can call `getLastCryptoError()` themselves.
void setLastCryptoError(CryptoError code, const char* where, const char* detail = "");
void setLastCryptoErrorFromOpenSsl(CryptoError code, const char* where);
const CryptoErrorInfo& getLastCryptoError();
void clearLastCryptoError();

// ── Minimal Expected<T> ──────────────────────────────────────
//
// Errors-as-values wrapper. std::variant<T, CryptoErrorInfo>
// under the hood. Public API is deliberately small: `hasValue`,
// `value`, `error`, plus explicit `bool` for idiomatic checks.
// Construct via the static factories to avoid ambiguity when
// T and CryptoErrorInfo are both implicitly convertible.
template <typename T>
class Expected {
    std::variant<T, CryptoErrorInfo> data_;
    bool ok_;

    struct ValueTag {};
    struct ErrorTag {};
    Expected(T v, ValueTag) : data_(std::in_place_index<0>, std::move(v)), ok_(true) {}
    Expected(CryptoErrorInfo e, ErrorTag) : data_(std::in_place_index<1>, std::move(e)), ok_(false) {}

public:
    static Expected makeValue(T v)              { return Expected(std::move(v), ValueTag{}); }
    static Expected makeError(CryptoErrorInfo e) { return Expected(std::move(e), ErrorTag{}); }

    bool hasValue() const              { return ok_; }
    explicit operator bool() const     { return ok_; }

    const T& value() const &           { return std::get<0>(data_); }
    T&        value() &                { return std::get<0>(data_); }
    T&&       takeValue() &&           { return std::move(std::get<0>(data_)); }

    const CryptoErrorInfo& error() const { return std::get<1>(data_); }

    // Convenience: unwrap or return `fallback`. Useful when the
    // caller wants to keep the legacy sentinel semantics.
    T valueOr(T fallback) const {
        return ok_ ? std::get<0>(data_) : std::move(fallback);
    }
};

// Void-valued Expected: for operations whose success is just
// "didn't fail" (e.g. verifyECDSA). Avoids awkward `bool`
// wrapping of a bool.
class Status {
    std::optional<CryptoErrorInfo> err_;
public:
    static Status ok()                             { return Status{}; }
    static Status fromError(CryptoErrorInfo e)      { Status s; s.err_ = std::move(e); return s; }

    bool isOk() const                  { return !err_.has_value(); }
    explicit operator bool() const     { return isOk(); }
    const CryptoErrorInfo& error() const { return *err_; }
};

}  // namespace IoavCrypto
