#pragma once
// Centralised TLS 1.3 HKDF label constants (RFC 8446 s7.1).
//
// Every hkdfExpandLabel call in TlsHybridEngine.cc and the
// "tls13 " wire-format prefix in CryptoEngine.cc must use
// these instead of bare string literals. A single-character
// typo in an HKDF label silently derives wrong keys — constexpr
// eliminates that risk at compile time.

namespace ioav {
namespace tls {
namespace labels {

// Wire-format prefix prepended to every label by hkdfExpandLabel
// (RFC 8446 s7.1: "tls13 " || Label).
inline constexpr const char* kTls13Prefix       = "tls13 ";

// TLS 1.3 key schedule labels
inline constexpr const char* kClientHsTraffic   = "c hs traffic";
inline constexpr const char* kServerHsTraffic   = "s hs traffic";
inline constexpr const char* kClientApTraffic   = "c ap traffic";
inline constexpr const char* kServerApTraffic   = "s ap traffic";
// ACB-2 FIX: RFC 8446 §7.3 — traffic keys and IVs are derived
// from the traffic secret via "key" and "iv" labels, NOT custom
// per-direction labels. The old "c ap iv" / "s ap iv" labels
// do not exist in the RFC.
inline constexpr const char* kKey               = "key";
inline constexpr const char* kIv                = "iv";
inline constexpr const char* kFinished          = "finished";

// RFC 8446 §7.1 Derive-Secret intermediate label. Used in the
// two Extract→Derive-Secret→Extract transitions:
//   Derive-Secret(., "derived", "")  where "" is Hash("").
inline constexpr const char* kDerived           = "derived";

}  // namespace labels
}  // namespace tls
}  // namespace ioav
