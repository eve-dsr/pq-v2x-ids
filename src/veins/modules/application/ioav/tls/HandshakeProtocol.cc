// ============================================================
// HandshakeProtocol.cc — pure-fields helpers, no OMNeT++ dependency.
//
// This translation unit operates entirely on `HandshakeFields`
// (a plain-data struct of std::string members) and so it links
// into both the production OMNeT++ build AND the standalone
// Catch2 unit test binary. The wsm-taking wrappers
// (`fromWsm`, `verifyPeerHandshake(SecureQuicWSM*)`,
// `verifyClientHelloPop(SecureQuicWSM*)`, `signAndAttach`) live
// in `HandshakeProtocolWsm.cc` because their bodies need
// `SecureQuicWSM_m.h`, which transitively pulls in libomnetpp
// headers — and the test binary doesn't link libomnetpp.
//
// This split keeps the security-critical sig-input format and
// verification logic unit-testable end-to-end without needing
// to spin up an OMNeT++ runtime.
// ============================================================

#include "HandshakeProtocol.h"
#include "veins/modules/application/ioav/crypto/CertSigInput.h"
#include "veins/modules/application/ioav/crypto/OpenSslRaii.h"  // CMVP-2 FIX: EvpPkeyPtr RAII
#include "veins/modules/application/ioav/IdsConfig.h"

#include <openssl/evp.h>

#include <cstring>
#include <limits>
#include <stdexcept>

namespace HandshakeProtocol {

std::vector<unsigned char> buildSigInput(const std::string& senderVid,
                                          const std::string& peerVid,
                                          const std::string& x448PubB64,
                                          const std::string& kyberPubB64,
                                          const std::string& kyberCtB64,
                                          int tlsStage)
{
    std::vector<unsigned char> buf;
    buf.reserve(senderVid.size() + peerVid.size() + x448PubB64.size()
                + kyberPubB64.size() + kyberCtB64.size() + 8);
    buf.insert(buf.end(), senderVid.begin(),  senderVid.end());  buf.push_back('|');
    buf.insert(buf.end(), peerVid.begin(),    peerVid.end());    buf.push_back('|');
    buf.insert(buf.end(), x448PubB64.begin(), x448PubB64.end()); buf.push_back('|');
    buf.insert(buf.end(), kyberPubB64.begin(),kyberPubB64.end());buf.push_back('|');
    buf.insert(buf.end(), kyberCtB64.begin(), kyberCtB64.end()); buf.push_back('|');
    buf.push_back((unsigned char)(tlsStage & 0xFF));
    return buf;
}

namespace {
inline void setReason(std::string* reason, const char* why) {
    if (reason) *reason = why;
}
}  // namespace

bool verifyPeerHandshakeFields(ICryptoEngine* crypto,
                                const std::vector<unsigned char>& caPublicDer,
                                const HandshakeFields& f,
                                int tlsStage,
                                double currentTime,
                                std::string* reason)
{
    if (caPublicDer.empty()) {
        setReason(reason, "no_ca_pub");
        return false;
    }

    if (f.certB64.empty() || f.caSigB64.empty() || f.handshakeSigB64.empty()) {
        setReason(reason, "missing_fields");
        return false;
    }

    auto senderPubDer   = crypto->base64Decode(f.certB64);
    auto caSignature    = crypto->base64Decode(f.caSigB64);
    auto handshakeSig   = crypto->base64Decode(f.handshakeSigB64);
    if (senderPubDer.empty() || caSignature.empty() || handshakeSig.empty()) {
        setReason(reason, "base64_decode_failed");
        return false;
    }

    // Step 1: verify the CA signature over the canonical cert
    // input (Phase 3 layout — see crypto/CertSigInput.h). Covers
    // subjectId, publicKeyDer, validFrom, validUntil, l2Address,
    // and sspBitmask so any on-wire tamper invalidates the sig.
    auto caToVerify = ioav::crypto::buildCaSigInput(
        f.senderVid, senderPubDer,
        f.certValidFrom, f.certValidUntil,
        f.certL2Address, f.certSspBitmask);

    // CMVP-2 FIX: RAII wrapper prevents EVP_PKEY leak if
    // verifyECDSA throws (virtual dispatch, std::bad_alloc).
    IoavCrypto::EvpPkeyPtr caPub{ crypto->loadECDSAPublicKeyDer(caPublicDer) };
    if (!caPub) {
        setReason(reason, "ca_pub_load_failed");
        return false;
    }
    bool caOk = crypto->verifyECDSA(caPub.get(), caToVerify, caSignature);
    if (!caOk) {
        setReason(reason, "ca_sig_invalid");
        return false;
    }

    // Step 2: cert validity window. Inclusive on both ends —
    // a cert that fires on its validFrom instant is still valid,
    // a cert at its validUntil instant too. Past/future rejected.
    if (currentTime < f.certValidFrom || currentTime > f.certValidUntil) {
        setReason(reason, "cert_expired");
        return false;
    }

    // Step 3: L2 binding. Fail closed on an unbound cert
    // (pre-Phase-3 stub) so the upgrade is one-way.
    if (f.certL2Address < 0) {
        setReason(reason, "cert_l2_unbound");
        return false;
    }
    if (f.wireL2Address != f.certL2Address) {
        setReason(reason, "cert_l2_mismatch");
        return false;
    }

    // Step 4: verify the peer's own signature over the canonical
    // handshake input.
    auto hsInput = buildSigInput(f.senderVid, f.peerVid,
                                  f.x448PubB64, f.kyberPubB64, f.kyberCtB64,
                                  tlsStage);
    // CMVP-2 FIX: RAII wrapper — matches caPub pattern above.
    IoavCrypto::EvpPkeyPtr senderPub{ crypto->loadECDSAPublicKeyDer(senderPubDer) };
    if (!senderPub) {
        setReason(reason, "sender_pub_load_failed");
        return false;
    }
    bool hsOk = crypto->verifyECDSA(senderPub.get(), hsInput, handshakeSig);
    if (!hsOk) {
        setReason(reason, "handshake_sig_invalid");
        return false;
    }

    setReason(reason, "ok");
    return true;
}

bool verifyL2Binding(long wireL2, long certL2)
{
    // Unbound certs are explicitly rejected — pre-Phase-3
    // binary state must not accidentally pass the check.
    if (certL2 < 0) return false;
    return wireL2 == certL2;
}

// ── serializeForTranscript (Phase 3 Step 4) ─────────────────
//
// Canonical bytes for appending a handshake message to the
// running TLS 1.3 transcript. Both sender and receiver call
// this same function so drift is impossible without a manual
// code mistake. See the header block comment for the layout
// rationale.
//
// Byte ordering is host-native (same convention as every other
// binary serializer in this tree — CryptoEngine::serializePayload,
// CertSigInput::buildCaSigInput). Both peers in the sim run on
// the same architecture; cross-architecture interop was never a
// goal. If it becomes one, swap every appendXxx helper for a
// htonll-style wrapper in a single commit.
std::vector<unsigned char> serializeForTranscript(int tlsStage,
                                                    const HandshakeFields& f)
{
    std::vector<unsigned char> out;
    // Rough pre-reservation to avoid reallocation churn during
    // the ~10 append calls below. Overshoot slightly; free space
    // is cheap and the std::vector will free it on move.
    out.reserve(1 + /*stage*/
                2 + f.senderVid.size() +
                2 + f.peerVid.size() +
                2 + f.certB64.size() +
                2 + f.caSigB64.size() +
                2 + f.handshakeSigB64.size() +
                2 + f.x448PubB64.size() +
                2 + f.kyberPubB64.size() +
                2 + f.kyberCtB64.size() +
                sizeof(double) * 2 +
                sizeof(int64_t) +
                sizeof(uint32_t));

    auto appendU8 = [&out](uint8_t v) {
        out.push_back(v);
    };
    auto appendU16 = [&out](uint16_t v) {
        unsigned char buf[2];
        std::memcpy(buf, &v, sizeof(v));
        out.insert(out.end(), buf, buf + sizeof(v));
    };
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
    auto appendLenStr = [&](const std::string& s) {
        // Per-field length cap — prevents memory-pressure DoS
        // (8 fields × 65535 bytes = 524 KB per handshake message).
        if (s.size() > IdsConfig::MAX_HANDSHAKE_FIELD_BYTES)
            throw std::length_error(
                "serializeForTranscript: field exceeds MAX_HANDSHAKE_FIELD_BYTES ("
                + std::to_string(IdsConfig::MAX_HANDSHAKE_FIELD_BYTES) + ")");
        // Defense-in-depth: guard the uint16_t cast even though
        // MAX_HANDSHAKE_FIELD_BYTES fires first at 2048.
        if (s.size() > std::numeric_limits<uint16_t>::max())
            throw std::length_error(
                "serializeForTranscript: field exceeds uint16 max");
        appendU16(static_cast<uint16_t>(s.size()));
        out.insert(out.end(), s.begin(), s.end());
    };

    appendU8(static_cast<uint8_t>(tlsStage));
    appendLenStr(f.senderVid);
    appendLenStr(f.peerVid);
    appendLenStr(f.certB64);
    appendLenStr(f.caSigB64);
    appendLenStr(f.handshakeSigB64);
    appendLenStr(f.x448PubB64);
    appendLenStr(f.kyberPubB64);
    appendLenStr(f.kyberCtB64);
    appendDouble(f.certValidFrom);
    appendDouble(f.certValidUntil);
    appendI64(static_cast<int64_t>(f.certL2Address));
    appendU32(f.certSspBitmask);

    return out;
}

bool verifyClientHelloPopFields(ICryptoEngine* crypto,
                                 const HandshakeFields& f,
                                 const std::string& vid,
                                 const std::vector<unsigned char>& vehEcdsaDer,
                                 std::string* reason)
{
    if (vehEcdsaDer.empty()) {
        setReason(reason, "no_cert");
        return false;
    }

    if (f.handshakeSigB64.empty()) {
        setReason(reason, "no_handshake_sig");
        return false;
    }

    auto handshakeSig = crypto->base64Decode(f.handshakeSigB64);
    if (handshakeSig.empty()) {
        setReason(reason, "handshake_sig_b64_failed");
        return false;
    }

    // Vehicle signs with peerVid="RSU" and tlsStage=0; the
    // kyberCt slot is empty because Kyber encapsulation hasn't
    // happened yet (it happens in TLS_FINISHED against the
    // RSU's pub).
    auto sigInput = buildSigInput(vid, /*peerVid=*/"RSU",
                                   f.x448PubB64, f.kyberPubB64, /*kyberCtB64=*/"",
                                   /*tlsStage=*/0);

    // CMVP-2 FIX: RAII wrapper — prevents leak on throw.
    IoavCrypto::EvpPkeyPtr vehPub{ crypto->loadECDSAPublicKeyDer(vehEcdsaDer) };
    if (!vehPub) {
        setReason(reason, "veh_pub_load_failed");
        return false;
    }
    bool ok = crypto->verifyECDSA(vehPub.get(), sigInput, handshakeSig);

    if (!ok) {
        setReason(reason, "pop_sig_invalid");
        return false;
    }
    setReason(reason, "ok");
    return true;
}

}  // namespace HandshakeProtocol
