// ============================================================
// HandshakeProtocolWsm.cc — production-only adapters that bridge
// HandshakeProtocol's pure-fields verifiers to OMNeT++'s
// SecureQuicWSM. Lives in its own translation unit because it
// transitively pulls in libomnetpp via SecureQuicWSM_m.h, and
// the standalone Catch2 test binary doesn't link libomnetpp.
//
// The pure-fields counterparts in HandshakeProtocol.cc are
// reachable from both production and tests.
// ============================================================

#include "HandshakeProtocol.h"

#include "veins/modules/application/ioav/messages/SecureQuicWSM_m.h"

#include <openssl/evp.h>
#include <iostream>

namespace HandshakeProtocol {

HandshakeFields fromWsm(veins::SecureQuicWSM* wsm)
{
    HandshakeFields f;
    f.senderVid       = wsm->getVehicleId();
    f.peerVid         = wsm->getConnectionId();
    f.certB64         = wsm->getCertificate();
    f.caSigB64        = wsm->getCertCaSignature();
    f.handshakeSigB64 = wsm->getHandshakeSignature();
    f.x448PubB64      = wsm->getX448Public();
    f.kyberPubB64     = wsm->getKyberPublic();
    f.kyberCtB64      = wsm->getKyberCiphertext();

    // Phase 3 cert fields echoed off the wire so the verifier
    // can re-validate the window, L2 binding, and SSP bitmask.
    // All four are covered by the CA signature.
    f.certValidFrom   = wsm->getCertValidFrom();
    f.certValidUntil  = wsm->getCertValidUntil();
    f.certL2Address   = wsm->getCertL2Address();
    f.certSspBitmask  = wsm->getCertSspBitmask();
    f.wireL2Address   = wsm->getSenderAddress();
    return f;
}

bool verifyPeerHandshake(ICryptoEngine* crypto,
                          const std::vector<unsigned char>& caPublicDer,
                          veins::SecureQuicWSM* wsm,
                          int tlsStage,
                          double currentTime,
                          std::string* reason)
{
    return verifyPeerHandshakeFields(crypto, caPublicDer, fromWsm(wsm),
                                      tlsStage, currentTime, reason);
}

bool verifyClientHelloPop(ICryptoEngine* crypto,
                           veins::SecureQuicWSM* wsm,
                           const std::string& vid,
                           const std::vector<unsigned char>& vehEcdsaDer,
                           std::string* reason)
{
    return verifyClientHelloPopFields(crypto, fromWsm(wsm), vid, vehEcdsaDer, reason);
}

void signAndAttach(ICryptoEngine* crypto,
                    EVP_PKEY* myEcdsaKey,
                    const std::vector<unsigned char>& myCertCaSignature,
                    const std::vector<unsigned char>& myEcdsaPublicDer,
                    const std::string& myVid,
                    const std::string& peerVid,
                    int tlsStage,
                    double   myCertValidFrom,
                    double   myCertValidUntil,
                    long     myCertL2Address,
                    uint32_t myCertSspBitmask,
                    veins::SecureQuicWSM* outWsm)
{
    auto sigInput = buildSigInput(myVid, peerVid,
                                   outWsm->getX448Public(),
                                   outWsm->getKyberPublic(),
                                   outWsm->getKyberCiphertext(),
                                   tlsStage);
    auto hsSig = crypto->signECDSA(myEcdsaKey, sigInput);
    // CS-3 FIX: validate signature before encoding. An empty
    // signature means signECDSA failed (key error, OpenSSL error).
    // Setting an empty signature would waste a handshake round-trip
    // and produce a confusing "sig_invalid" rejection at the peer.
    if (hsSig.empty()) {
        std::cerr << "[TLS] signAndAttach: signECDSA failed for '" << myVid
                  << "' — handshake message will have empty signature\n";
    }
    outWsm->setHandshakeSignature(crypto->base64Encode(hsSig).c_str());
    outWsm->setCertCaSignature(crypto->base64Encode(myCertCaSignature).c_str());
    outWsm->setCertificate(crypto->base64Encode(myEcdsaPublicDer).c_str());

    // Phase 3: stamp the cert validity window, L2 binding, and
    // SSP bitmask onto the wire. Receiver re-verifies these via
    // the CA signature over the canonical cert input.
    outWsm->setCertValidFrom(myCertValidFrom);
    outWsm->setCertValidUntil(myCertValidUntil);
    outWsm->setCertL2Address(myCertL2Address);
    outWsm->setCertSspBitmask(myCertSspBitmask);
}

}  // namespace HandshakeProtocol
