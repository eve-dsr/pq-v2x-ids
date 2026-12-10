// ============================================================
// SecurityContext.cc — Wsm-taking helpers (production-only).
//
// Contains the two methods that need to touch SecureQuicWSM
// fields (`verifyV2VSignature` and `verifyPeerHandshake`). The
// header stays OMNeT++-free; this .cc is only linked into the
// OMNeT++ build, not the standalone test binary.
//
// Both functions lift their implementation from IoavApp.cc
// verbatim — the old member functions — and replace the
// `this->caPublicDer`, `this->crypto`, `this->myVid` reads
// with SecurityContext members. Logic is unchanged.
// ============================================================

#include "SecurityContext.h"

#include "veins/modules/application/ioav/crypto/CryptoEngine.h"
#include "veins/modules/application/ioav/messages/SecureQuicWSM_m.h"
#include "veins/modules/application/ioav/security/BsmHeader.h"
#include "veins/modules/application/ioav/tls/HandshakeProtocol.h"

#include <climits>
#include <openssl/evp.h>

bool SecurityContext::verifyV2VSignature(veins::SecureQuicWSM* wsm)
{
    // Lifted verbatim from IoavApp::verifyV2VSignature.
    // Builds the canonical "data to verify" buffer from the
    // wsm's on-wire fields and calls crypto->verifyECDSA with
    // the sender's claimed pubkey. Does NOT check CA signing
    // here — that's verifyPeerHandshake's job. This path is
    // used for the data-plane signature gate, where we trust
    // the sender's pubkey (TRUST-on-first-sig pattern) until
    // a later mismatch demotes them.
    std::string sigB64  = wsm->getEcdsaSignature();
    std::string certB64 = wsm->getCertificate();
    if (sigB64.empty() || certB64.empty()) return false;

    // Revision R1-4: the signature covers the public header
    // (kinematics, timestamp, congestion claim), which a
    // neighbouring vehicle reads but cannot check against the
    // RSU-bound ciphertext.
    uint64_t seq = wsm->getPacketNumber();
    const auto header = bsmHeaderOf(*wsm);
    const auto toVerify = CryptoEngine::bsmSignatureInput(
            header, wsm->getEncryptedPayload(), wsm->getGcmTag(), wsm->getGcmIV(), seq);

    auto signature    = crypto_->base64Decode(sigB64);
    auto senderPubDer = crypto_->base64Decode(certB64);

    EVP_PKEY* senderPub = crypto_->loadECDSAPublicKeyDer(senderPubDer);
    if (!senderPub) return false;

    bool valid = crypto_->verifyECDSA(senderPub, toVerify, signature);
    EVP_PKEY_free(senderPub);
    return valid;
}

bool SecurityContext::verifyPeerHandshake(veins::SecureQuicWSM* wsm,
                                            int tlsStage,
                                            std::string* reason)
{
    // Thin wrapper around HandshakeProtocol::verifyPeerHandshake
    // — the pure-fields verifier already handles the full
    // four-step CA + expiry + L2 + POP check as of Phase 3
    // Step 2. We just thread caPublicDer from the attached
    // VehicleIdentity and `clock->now()` for the expiry gate.
    return HandshakeProtocol::verifyPeerHandshake(
            crypto_,
            identity_->caPublicDer(),
            wsm,
            tlsStage,
            clock_->now(),
            reason);
}
