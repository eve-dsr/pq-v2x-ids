// ============================================================
// WitnessReport.cc — canonical-bytes + sign + verify bodies.
//
// See WitnessReport.h for the rationale and layout description.
// This .cc compiles into both the OMNeT++ production library
// AND the standalone Catch2 test binary because it has no
// OMNeT++ dependency at all — only ICryptoEngine + OpenSSL.
// ============================================================

#include "WitnessReport.h"

#include <cstring>  // std::memcpy

namespace ioav {
namespace security {

std::vector<unsigned char> canonicalBytes(const WitnessFields& f)
{
    std::vector<unsigned char> out;
    // Pre-reserve — same overshoot-slightly pattern as
    // HandshakeProtocol::serializeForTranscript. The std::vector
    // will free any excess on move-return.
    out.reserve(2 + f.vid.size() +
                2 + f.road.size() +
                sizeof(double) * 2 +
                sizeof(uint64_t));

    auto appendU16 = [&out](uint16_t v) {
        unsigned char buf[2];
        std::memcpy(buf, &v, sizeof(v));
        out.insert(out.end(), buf, buf + sizeof(v));
    };
    auto appendU64 = [&out](uint64_t v) {
        unsigned char buf[8];
        std::memcpy(buf, &v, sizeof(v));
        out.insert(out.end(), buf, buf + sizeof(v));
    };
    auto appendDouble = [&out](double v) {
        unsigned char buf[8];
        std::memcpy(buf, &v, sizeof(v));
        out.insert(out.end(), buf, buf + sizeof(v));
    };
    auto appendLenStr = [&](const std::string& s) {
        // uint16 length prefix — caps each string at 65535 bytes
        // which is comfortably above any road name or vid length
        // we'd ever see in the sim. A future 128 KiB identifier
        // would need a uint32 prefix; that's a v2 layout and
        // must be guarded by a version byte.
        appendU16(static_cast<uint16_t>(s.size()));
        out.insert(out.end(), s.begin(), s.end());
    };

    appendLenStr(f.vid);
    appendLenStr(f.road);
    appendDouble(f.passTime);
    appendDouble(f.msgTimestamp);
    appendU64(f.nonce);

    return out;
}

std::vector<unsigned char> sign(ICryptoEngine* crypto,
                                 EVP_PKEY* vehicleEcdsaKey,
                                 const WitnessFields& f)
{
    // Defensive: both args are required. An empty key or null
    // crypto pointer is a programmer bug, not a user error, so
    // returning empty-and-failing-loudly is the right behaviour
    // (the caller's size check catches it). We do NOT assert —
    // asserts fire in debug-only builds, and a silent release
    // build returning an empty signature is exactly the "ship
    // broken crypto" path Phase 1 was rewritten to prevent.
    if (!crypto || !vehicleEcdsaKey) return {};

    auto toSign = canonicalBytes(f);
    return crypto->signECDSA(vehicleEcdsaKey, toSign);
}

bool verify(ICryptoEngine* crypto,
             const std::vector<unsigned char>& peerEcdsaPubDer,
             const WitnessFields& f,
             const std::vector<unsigned char>& signature)
{
    if (!crypto) return false;
    if (peerEcdsaPubDer.empty() || signature.empty()) return false;

    // Load the peer's pubkey DER. If the DER is malformed,
    // loadECDSAPublicKeyDer returns nullptr — treat that as a
    // verification failure (it almost certainly is one: if the
    // cert was CA-signed over the real DER, then a decode
    // failure here means the in-memory cache was tampered with
    // or the DER was mangled in-flight).
    EVP_PKEY* pub = crypto->loadECDSAPublicKeyDer(peerEcdsaPubDer);
    if (!pub) return false;

    auto toVerify = canonicalBytes(f);
    bool ok = crypto->verifyECDSA(pub, toVerify, signature);

    // RAII would be cleaner but ICryptoEngine returns raw
    // EVP_PKEY* to keep the interface C-friendly. Free here
    // before returning so the key's storage is released on
    // every exit path including the verify-fail case.
    EVP_PKEY_free(pub);
    return ok;
}

}  // namespace security
}  // namespace ioav
