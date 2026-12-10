#pragma once
#include "TlsSession.h"
#include "veins/modules/application/ioav/crypto/ICryptoEngine.h"

#include <cstring>
#include <stdexcept>
#include <vector>

// ============================================================
// TlsHybridEngine — orchestrates X25519 + Kyber hybrid handshake.
//
// All crypto goes through an injected `ICryptoEngine*` so tests
// can substitute MockCrypto. Default ctor uses the production
// singleton; tests pass an explicit pointer or call setEngine().
//
// HEADER/BODY SPLIT: prior to Phase 1 hardening every method was
// inline in this header — every translation unit that included
// TlsHybridEngine.h paid the full cost of recompiling key-
// schedule code. Method bodies now live in TlsHybridEngine.cc.
// ============================================================
class TlsHybridEngine {
    ICryptoEngine* crypto = &cryptoProduction();

public:
    TlsHybridEngine() = default;
    // CS-2 FIX: validate non-null on injection to prevent UB.
    explicit TlsHybridEngine(ICryptoEngine* engine) : crypto(engine) {
        if (!crypto) throw std::invalid_argument("TlsHybridEngine: ICryptoEngine* cannot be null");
    }

    // Late-binding setter for the OMNeT++ initialize() pattern
    // where the owning module wires DI after construction.
    void setEngine(ICryptoEngine* engine) {
        if (!engine) throw std::invalid_argument("TlsHybridEngine::setEngine: ICryptoEngine* cannot be null");
        crypto = engine;
    }

    // ── Generate real X25519 + real Kyber-768 (ML-KEM-768) key pairs ──
    //
    // Call on BOTH sides. On the encapsulator (client) side only
    // the Kyber public is transmitted; the private half is kept
    // for future handshakes. On the decapsulator (server) side
    // the private half is needed to decaps the peer's ct.
    void generateKeyPairs(TlsSession& ts);

    // ── ENCAPSULATOR ("client" in V2I, "responder" in V2V): ──
    //
    // X25519 derive + Kyber encapsulate against the peer's pub.
    // Fills ts.kyberCiphertextOut with the 1088-byte ct that the
    // caller must ship to the peer.
    void clientComputeSharedSecret(TlsSession& ts,
                                    const std::vector<unsigned char>& peerX25519Public,
                                    const std::vector<unsigned char>& peerKyberPublic);

    // ── DECAPSULATOR ("server" in V2I, "initiator" in V2V): ──
    //
    // X25519 derive + Kyber decapsulate using our own Kyber priv
    // against the peer's ciphertext. Fills ts.kyberSharedSecret.
    void serverComputeSharedSecret(TlsSession& ts,
                                    const std::vector<unsigned char>& peerX25519Public,
                                    const std::vector<unsigned char>& peerKyberCiphertext);

    // ── TLS 1.3 HKDF key schedule (SHA-384 throughout) ──
    //
    // Implements the full RFC 8446 §7.1 key schedule using
    // HKDF-SHA384 for cipher suite TLS_AES_256_GCM_SHA384:
    //
    //   Early Secret    = HKDF-Extract(0, 0)
    //   derivedHS       = Derive-Secret(ES, "derived", "")
    //   Handshake Secret = HKDF-Extract(derivedHS, X25519||ML-KEM)
    //   derivedMS       = Derive-Secret(HS, "derived", "")
    //   Master Secret   = HKDF-Extract(derivedMS, 0)
    //
    // All Derive-Secret / Expand-Label calls pass the transcript
    // hash (SHA-384 of ts.transcriptBuffer) as context, per
    // RFC 8446 §7.1. The hybrid shared secret is concatenated
    // per draft-ietf-tls-hybrid-design §3.2.
    bool deriveTrafficKeys(TlsSession& ts);

    // ── Finished verify_data (RFC 8446 §4.4.4) ──
    //
    // Phase 3 Step 4 upgrade. The old version HMAC-SHA256'd a
    // constant 16-byte label ("FINISHED_VERIFY\0") which did
    // NOT actually authenticate the handshake sequence — two
    // peers that shared a handshake key but had SEEN different
    // handshakes produced the same verify tag. That's
    // indistinguishable from RFC 8446's Finished requirement on
    // paper but catastrophic in practice: a Kyber ct swap, a
    // cert swap, or an ephemeral-key swap all produced identical
    // Finished bytes because the tag never covered the transcript.
    //
    // The new version SHA-384s the running transcript buffer
    // (accumulated by the caller via
    // `HandshakeProtocol::serializeForTranscript(...)` at each
    // handshake step) and HMAC-SHA-384s the digest under a
    // finished_key = HKDF-Expand-Label(hsKey, "finished", "", 48).
    // Any bit flip in any handshake field flips every bit of the
    // output, so a cert/Kyber/ephemeral swap attack is caught.
    //
    // `transcript` is the caller's full accumulated buffer. The
    // implementation does NOT cleanse it (the caller owns the
    // buffer and is responsible for clearing it after Finished
    // has been verified).
    //
    // Return value: 48-byte verify_data on success, empty vector
    // on any crypto failure (checked via the MockCrypto failure
    // injection test suite).
    std::vector<unsigned char> computeFinishedVerify(
            const std::vector<unsigned char>& hsKey,
            const std::vector<unsigned char>& transcript);

    // Constant-time compare via CRYPTO_memcmp. Returns false on
    // mismatch, empty input, or size mismatch. See the body in
    // TlsHybridEngine.cc for the full negative-path enumeration.
    bool verifyFinished(const std::vector<unsigned char>& hsKey,
                        const std::vector<unsigned char>& transcript,
                        const std::vector<unsigned char>& received);
};
