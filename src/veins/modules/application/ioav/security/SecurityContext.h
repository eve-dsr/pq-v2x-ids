#pragma once
// ============================================================
// SecurityContext — DI root for trust + verification state.
//
// Phase 2 Step 4 (HALT MILESTONE): owns the peer-trust state
// previously scattered across IoavApp as four sibling members
// (`trustedPeers`, `untrustedPeers`, `peerCerts`, the three
// signature-counters) and the two verifier helpers that
// operate on them (`verifyV2VSignature`, `verifyPeerHandshake`).
//
// The class is deliberately thin — it's a coherent bag of trust
// state plus convenience wrappers for the existing
// `HandshakeProtocol::*` functions. `verifyPeerHandshake` in
// particular is a one-liner that forwards to the pure-fields
// version defined in Phase 1.
//
// Why a separate class? Because Step 5 (TelemetryEngine) and
// Step 6 (TlsHandshakeManager) both need to consult trust
// state + call the verifiers, and passing four independent
// references is worse than passing one `SecurityContext&`.
// When those two classes land they hold a non-owning pointer
// to the IoavApp's SecurityContext.
//
// State OWNED here:
//   • trustedPeers      : peers we've verified
//   • untrustedPeers    : peers we've rejected
//   • peerCerts         : cached peer ECDSA pubkeys
//   • signature counters for finish() summary
//
// State NOT owned here (passed by reference when needed):
//   • VehicleIdentity (for caPublicDer + ecdsaKey)
//   • ICryptoEngine* (injected at construction)
//
// The two-diff HALT strategy from the plan: first this header
// + trust-set accessors (no behaviour change in IoavApp), then
// IoavApp switches from direct member access to SecurityContext
// delegation. Each diff compiles and passes tests.
// ============================================================

#include "veins/modules/application/ioav/crypto/ICryptoEngine.h"
#include "veins/modules/application/ioav/identity/VehicleIdentity.h"
#include "veins/modules/application/ioav/time/Clock.h"
#include "veins/modules/application/ioav/tls/HandshakeProtocol.h"

#include <map>
#include <set>
#include <string>
#include <vector>

// Forward-declared so the header stays OMNeT++-free. Anything
// that takes a SecureQuicWSM* has its body in SecurityContext.cc
// (the Wsm-adapter file) which is production-only.
namespace veins { class SecureQuicWSM; }

class SecurityContext {
public:
    // `crypto`, `identity`, and `clock` must outlive this
    // SecurityContext. IoavApp embeds all four by value with
    // declaration order clock → identity → secCtx → … so
    // destruction order is reverse and secCtx sees live
    // dependencies throughout its lifetime.
    //
    // Phase 3 Step 2: the Clock* is threaded in so the
    // verifier wrappers can feed `clock->now()` into
    // `HandshakeProtocol::verifyPeerHandshakeFields` for the
    // cert-validity-window check without callers having to
    // carry a Clock through every call site.
    SecurityContext(ICryptoEngine* crypto,
                     VehicleIdentity* identity,
                     ioav::time::Clock* clock)
        : crypto_(crypto), identity_(identity), clock_(clock) {}

    ICryptoEngine*         crypto()         const { return crypto_; }
    const VehicleIdentity& identity()       const { return *identity_; }
    VehicleIdentity&       mutableIdentity()      { return *identity_; }
    ioav::time::Clock*     clock()          const { return clock_; }

    // ── Trust set management ──
    void markTrusted(const std::string& peerVid) {
        trustedPeers_.insert(peerVid);
        untrustedPeers_.erase(peerVid);
    }
    void markUntrusted(const std::string& peerVid) {
        untrustedPeers_.insert(peerVid);
        trustedPeers_.erase(peerVid);
    }
    // Remove from trusted without promoting to untrusted.
    // Used by the THREAT_ALERT handler in IoavApp which
    // explicitly demotes-and-rejects in two discrete steps.
    void unmarkTrusted(const std::string& peerVid) {
        trustedPeers_.erase(peerVid);
    }
    // LF-2 FIX: Remove from untrusted without promoting to trusted.
    // Symmetric counterpart to unmarkTrusted.
    void unmarkUntrusted(const std::string& peerVid) {
        untrustedPeers_.erase(peerVid);
    }
    bool isTrusted(const std::string& peerVid) const {
        return trustedPeers_.count(peerVid) > 0;
    }
    bool isUntrusted(const std::string& peerVid) const {
        return untrustedPeers_.count(peerVid) > 0;
    }

    // ── Peer certificate cache ──
    void storePeerCert(const std::string& peerVid,
                        std::vector<unsigned char> der) {
        peerCerts_[peerVid] = std::move(der);
    }
    bool haveCertFor(const std::string& peerVid) const {
        return peerCerts_.count(peerVid) > 0;
    }
    const std::vector<unsigned char>& peerCert(const std::string& peerVid) const {
        return peerCerts_.at(peerVid);
    }

    // ── Counters (read/write — writes go through helpers below) ──
    int verifiedCount() const { return v2vSignatureVerified_; }
    int rejectedCount() const { return v2vSignatureFailed_; }
    int unauthCount()   const { return v2vHandshakeRejectedUnauth_; }

    void incVerified()  { ++v2vSignatureVerified_; }
    void incRejected()  { ++v2vSignatureFailed_; }
    void incUnauth()    { ++v2vHandshakeRejectedUnauth_; }

    // ── Verification helpers ──
    //
    // Both functions delegate to HandshakeProtocol's existing
    // implementations, passing the `caPublicDer` from the
    // attached VehicleIdentity. Defined in SecurityContext.cc
    // (production-only) because they take a SecureQuicWSM*.
    //
    // Phase 3 Step 2: `verifyPeerHandshake` internally pulls
    // `clock_->now()` so all call sites automatically get
    // cert expiry + L2 binding + SSP checks without threading
    // a double through every path.
    bool verifyV2VSignature(veins::SecureQuicWSM* wsm);
    bool verifyPeerHandshake(veins::SecureQuicWSM* wsm, int tlsStage,
                              std::string* reason = nullptr);

    // ── Pure-fields verifier forwarder for tests ──
    //
    // Tests can call this with a HandshakeFields struct
    // constructed directly, exercising the trust-counter
    // increment paths without needing a SecureQuicWSM.
    // The clock is injected so the FakeClock-based cert
    // expiry tests work without allocating a SimTime context.
    bool verifyPeerHandshakeFields(const HandshakeProtocol::HandshakeFields& fields,
                                     int tlsStage,
                                     std::string* reason = nullptr) {
        return HandshakeProtocol::verifyPeerHandshakeFields(
                crypto_, identity_->caPublicDer(), fields, tlsStage,
                clock_->now(), reason);
    }

    // For the `for` loop over peerCerts in retryPendingV2VHandshakes
    // we expose a read-only view of the map. Callers must not
    // mutate the returned reference.
    const std::map<std::string, std::vector<unsigned char>>& peerCerts() const {
        return peerCerts_;
    }

private:
    ICryptoEngine*     crypto_;
    VehicleIdentity*   identity_;
    ioav::time::Clock* clock_;  // Phase 3 Step 2 — non-owning

    std::set<std::string>                              trustedPeers_;
    std::set<std::string>                              untrustedPeers_;
    std::map<std::string, std::vector<unsigned char>>  peerCerts_;

    int v2vSignatureVerified_        = 0;
    int v2vSignatureFailed_          = 0;
    int v2vHandshakeRejectedUnauth_  = 0;
};
