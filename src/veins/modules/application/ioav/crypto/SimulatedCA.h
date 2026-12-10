#pragma once
// ============================================================
// SimulatedCA — Certificate Authority for V2X PKI.
//
// Issues ECDSA P-256 certificates, manages revocation.
// Phase 2 Step 8: split into .h (declarations) + .cc
// (definitions). Previously this header was 110 lines of
// inline `std::cout`-heavy bodies that every TU including
// it had to recompile. The split cut the transitive include
// surface for IoavRSUApp.cc in half.
//
// Crypto operations go through an injected `ICryptoEngine*`
// so tests can substitute MockCrypto and observe call counts.
// The default ctor uses the production singleton; tests pass
// an explicit pointer.
// ============================================================

#include "CryptoEngine.h"
#include "ICryptoEngine.h"

#include <openssl/evp.h>

#include <map>
#include <set>
#include <string>
#include <vector>

class SimulatedCA {
public:
    SimulatedCA();
    explicit SimulatedCA(ICryptoEngine* engine);
    ~SimulatedCA();

    SimulatedCA(const SimulatedCA&)            = delete;
    SimulatedCA& operator=(const SimulatedCA&) = delete;

    // Issue a certificate. Phase 3 Steps 2/3/5: the CA signs
    //   subjectId || publicKeyDer || validFrom || validUntil
    //             || l2Address    || sspBitmask
    // via the canonical `buildCaSigInput` helper so both issue
    // and verify sides produce byte-identical input. Changing
    // any covered field invalidates the signature.
    //
    // `l2Address`  : the L2 MAC the cert is bound to. Must be
    //                ≥ 0; -1 is reserved as "unbound" which the
    //                receive paths reject.
    // `sspBitmask` : IEEE 1609.2 Service-Specific Permissions.
    //                See security/PsidSsp.h for bit definitions.
    Certificate issueCertificate(const std::string& subjectId,
                                  const std::vector<unsigned char>& subjectPublicKeyDer,
                                  double   validFrom,
                                  double   validUntil,
                                  long     l2Address,
                                  uint32_t sspBitmask);

    // Verify a certificate: checks CA signature (covering the
    // Phase 3 fields above), the validity window, and revocation.
    bool verifyCertificate(const Certificate& cert, double currentTime) const;

    // Revoke a certificate (e.g., when attacker detected).
    void revokeCertificate(const std::string& subjectId);

    bool isRevoked(const std::string& subjectId) const {
        return revokedIds.count(subjectId) > 0;
    }

    const std::vector<unsigned char>& getCaPublicDer() const { return caPublicDer; }

    // TK-2: Sign arbitrary data with the CA's private key.
    // Used for signing THREAT_ALERT messages so vehicles can
    // verify the alert originated from a legitimate RSU.
    std::vector<unsigned char> signData(const std::vector<unsigned char>& data) const;

    // PF-4: Verify a certificate against an EXTERNAL CA public
    // key (DER-encoded). Used by EDGE RSUs to re-verify certs
    // synced from the CORE RSU, ensuring a compromised CORE
    // cannot inject fake certificates undetected.
    bool verifyCertWithKey(const Certificate& cert,
                           double currentTime,
                           const std::vector<unsigned char>& externalCaPubDer) const;

    size_t issuedCount()  const { return issuedCerts.size(); }
    size_t revokedCount() const { return revokedIds.size(); }

private:
    ICryptoEngine*                      crypto = nullptr;  // Injected, not owned
    EVP_PKEY*                           caKey  = nullptr;  // CA's ECDSA private key
    std::vector<unsigned char>          caPublicDer;       // DER-encoded CA pubkey
    std::map<std::string, Certificate>  issuedCerts;
    std::set<std::string>               revokedIds;
};
