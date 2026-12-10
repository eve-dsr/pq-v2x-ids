#pragma once
// ============================================================
// CertSigInput.h — canonical byte layout for CA-cert signatures.
//
// Phase 3 Step 2 shares this helper between SimulatedCA (which
// produces + verifies the CA signature inside its own
// `verifyCertificate`) and HandshakeProtocol (which re-verifies
// the CA signature on the V2V receive path using the same
// bytes). A single definition here means the two cannot drift;
// any schema change breaks both sides at compile time.
//
// No external dependencies beyond libstdc++ headers — safe to
// include from both OMNeT++-tainted TUs and pure-test TUs.
//
// CANONICAL LAYOUT (all numerics in host byte order, same as
// every other binary serializer in this tree):
//
//   uint32  subjectId.size()    + subjectId bytes
//   uint32  publicKeyDer.size() + publicKeyDer bytes
//   double  validFrom
//   double  validUntil
//   int64   l2Address
//   uint32  sspBitmask
//
// ACAD-8: Host byte order is acceptable here because both the
// signer (SimulatedCA::issueCertificate) and verifier
// (SimulatedCA::verifyCertificate, HandshakeProtocol::
// verifyPeerHandshakeFields) run in the same OMNeT++ process on
// the same host. Cross-platform certificate exchange would
// require network byte order (big-endian), but this simulation
// never serializes certificates to disk or sends them across
// heterogeneous machines.
//
// ⚠ Do NOT change this layout in place. If a future scheme
// change is needed, introduce a second version of the helper
// and a `Certificate::layoutVersion` field so old and new
// certs can coexist during the transition.
// ============================================================

#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

namespace ioav {
namespace crypto {

inline std::vector<unsigned char> buildCaSigInput(
        const std::string& subjectId,
        const std::vector<unsigned char>& publicKeyDer,
        double   validFrom,
        double   validUntil,
        long     l2Address,
        uint32_t sspBitmask)
{
    std::vector<unsigned char> out;
    out.reserve(4 + subjectId.size() + 4 + publicKeyDer.size()
                + sizeof(double) * 2 + sizeof(int64_t) + sizeof(uint32_t));

    auto appendU32 = [&out](uint32_t v) {
        unsigned char buf[4];
        std::memcpy(buf, &v, sizeof(v));
        out.insert(out.end(), buf, buf + sizeof(v));
    };
    auto appendI64 = [&out](int64_t v) {
        unsigned char buf[8];
        std::memcpy(buf, &v, sizeof(v));
        out.insert(out.end(), buf, buf + sizeof(v));
    };
    auto appendDouble = [&out](double v) {
        unsigned char buf[8];
        std::memcpy(buf, &v, sizeof(v));
        out.insert(out.end(), buf, buf + sizeof(v));
    };

    if (subjectId.size() > UINT32_MAX) {
        throw std::length_error("CertSigInput: subjectId exceeds uint32 max");
    }
    appendU32(static_cast<uint32_t>(subjectId.size()));
    out.insert(out.end(), subjectId.begin(), subjectId.end());

    if (publicKeyDer.size() > UINT32_MAX) {
        throw std::length_error("CertSigInput: publicKeyDer exceeds uint32 max");
    }
    appendU32(static_cast<uint32_t>(publicKeyDer.size()));
    out.insert(out.end(), publicKeyDer.begin(), publicKeyDer.end());

    appendDouble(validFrom);
    appendDouble(validUntil);
    appendI64(static_cast<int64_t>(l2Address));
    appendU32(sspBitmask);

    return out;
}

}  // namespace crypto
}  // namespace ioav
