// ============================================================
// SimulatedCA.cc — bodies split out from the header.
//
// Phase 2 Step 8: moved every method body into this .cc so the
// header no longer drags <iostream>, openssl/evp.h, or the
// full CryptoEngine symbol table into every TU that includes
// SimulatedCA.h. The IoavRSUApp.cc compile is measurably
// faster post-split.
//
// Phase 3 Steps 2/3/5: extended the CA signature input to
// cover the cert validity window, the bound L2 address, and
// the SSP bitmask. The canonical layout lives in
// `crypto/CertSigInput.h` so SimulatedCA and HandshakeProtocol
// share one definition and cannot drift.
// ============================================================

#include "SimulatedCA.h"
#include "CertSigInput.h"
#include "OpenSslRaii.h"
#include "../app/Logger.h"

#include <openssl/evp.h>

#include <iostream>
#include <sstream>
#include <vector>

using ioav::crypto::buildCaSigInput;

SimulatedCA::SimulatedCA()
    : SimulatedCA(&cryptoProduction()) {}

SimulatedCA::SimulatedCA(ICryptoEngine* engine)
    : crypto(engine)
{
    caKey = crypto->generateECDSAKeyPair();
    if (caKey) {
        caPublicDer = crypto->getECDSAPublicKeyDer(caKey);
        ioav::log::crypto().info("Certificate Authority initialized (ECDSA P-256, {} byte public key)",
                                  caPublicDer.size());
    } else {
        ioav::log::crypto().error("FATAL: ECDSA keygen failed — CA is non-functional");
    }
}

SimulatedCA::~SimulatedCA()
{
    if (caKey) EVP_PKEY_free(caKey);
}

Certificate SimulatedCA::issueCertificate(const std::string& subjectId,
                                            const std::vector<unsigned char>& subjectPublicKeyDer,
                                            double   validFrom,
                                            double   validUntil,
                                            long     l2Address,
                                            uint32_t sspBitmask)
{
    Certificate cert;
    // Phase 5 Step 11: guard against zombie CA (keygen failed in ctor).
    if (!caKey) {
        ioav::log::crypto().error("issueCertificate called on non-functional CA — "
                                   "returning empty cert for '{}'", subjectId);
        return cert;
    }

    cert.subjectId    = subjectId;
    cert.publicKeyDer = subjectPublicKeyDer;
    cert.validFrom    = validFrom;
    cert.validUntil   = validUntil;
    cert.l2Address    = l2Address;
    cert.sspBitmask   = sspBitmask;
    cert.revoked      = false;

    // CA signs the canonical layout — see buildCaSigInput above
    // for the exact field order. Any change here must happen in
    // buildCaSigInput so verify stays in lockstep.
    std::vector<unsigned char> toSign = buildCaSigInput(
        subjectId, subjectPublicKeyDer, validFrom, validUntil,
        l2Address, sspBitmask);
    cert.caSignature = crypto->signECDSA(caKey, toSign);

    issuedCerts[subjectId] = cert;

    {
        std::ostringstream oss;
        oss << "Certificate issued for '" << subjectId
            << "' (valid " << validFrom << " - " << validUntil
            << ", L2=0x" << std::hex << l2Address << std::dec
            << ", ssp=0x" << std::hex << sspBitmask << std::dec
            << ", sig=" << cert.caSignature.size() << " bytes)";
        ioav::log::crypto().info(oss.str());
    }
    return cert;
}

bool SimulatedCA::verifyCertificate(const Certificate& cert, double currentTime) const
{
    if (!caKey) return false;
    if (revokedIds.count(cert.subjectId) || cert.revoked) return false;
    if (currentTime < cert.validFrom || currentTime > cert.validUntil) return false;

    // L2 binding guard — a cert that arrives with `l2Address < 0`
    // predates Phase 3 or was crafted by an attacker against an
    // old stub. Fail closed rather than fall back to "unbound".
    if (cert.l2Address < 0) return false;

    // Exact same canonical layout used at issue time. If these
    // two calls drift by a single byte, every cert verifies false.
    std::vector<unsigned char> toVerify = buildCaSigInput(
        cert.subjectId, cert.publicKeyDer, cert.validFrom, cert.validUntil,
        cert.l2Address, cert.sspBitmask);

    IoavCrypto::EvpPkeyPtr caPub{ crypto->loadECDSAPublicKeyDer(caPublicDer) };
    if (!caPub) return false;
    return crypto->verifyECDSA(caPub.get(), toVerify, cert.caSignature);
}

void SimulatedCA::revokeCertificate(const std::string& subjectId)
{
    revokedIds.insert(subjectId);
    if (issuedCerts.count(subjectId)) {
        issuedCerts[subjectId].revoked = true;
    }
    ioav::log::crypto().warn("Certificate REVOKED for '{}'", subjectId);
}

std::vector<unsigned char> SimulatedCA::signData(
        const std::vector<unsigned char>& data) const
{
    if (!caKey) return {};
    return crypto->signECDSA(caKey, data);
}

bool SimulatedCA::verifyCertWithKey(
        const Certificate& cert,
        double currentTime,
        const std::vector<unsigned char>& externalCaPubDer) const
{
    if (externalCaPubDer.empty()) return false;
    if (cert.revoked) return false;
    if (currentTime < cert.validFrom || currentTime > cert.validUntil) return false;
    if (cert.l2Address < 0) return false;

    std::vector<unsigned char> toVerify = buildCaSigInput(
        cert.subjectId, cert.publicKeyDer, cert.validFrom, cert.validUntil,
        cert.l2Address, cert.sspBitmask);

    IoavCrypto::EvpPkeyPtr pub{ crypto->loadECDSAPublicKeyDer(externalCaPubDer) };
    if (!pub) return false;
    return crypto->verifyECDSA(pub.get(), toVerify, cert.caSignature);
}
