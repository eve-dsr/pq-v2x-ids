#pragma once
// ============================================================
// TlsHandshakeManager — state ownership for the V2I + V2V
// TLS 1.3 hybrid handshakes.
//
// Phase 2 Step 6 (HALT MILESTONE): owns every TLS session
// the vehicle holds and every piece of derived handshake
// bookkeeping. Previously this state was sprinkled across
// ~15 IoavApp members:
//
//   • tlsSessionData          — V2I session with the RSU
//   • v2vSessions             — per-peer V2V sessions
//   • v2vIsInitiator          — which side am I on each V2V?
//   • v2vHelloSent            — set of peers we've sent V2V_HELLO to
//   • tlsHandshakeFailed      — V2I failure counter
//   • v2vHandshakeRejectedBadCrypto — V2V crypto-failure counter
//   • v2vKeysExchanged        — V2V success counter
//   • tlsEngine               — the TlsHybridEngine instance
//
// This class consolidates them into one coherent object.
// Method surface intentionally lean — the 400 lines of state-
// machine logic in IoavApp::onWSM stay in IoavApp for now
// because they call into `populateWSM()`, `sendDown()`, and
// the OMNeT++ scheduler, none of which this class can touch.
// Step 7 (façade cleanup) can split the handler bodies out
// once the state split has proven stable in end-to-end runs.
//
// SAFETY notes
// ------------
// 1. Every accessor returns a mutable reference because the
//    IoavApp handlers mutate the sessions in-place. We don't
//    bother with `const` variants — everything here is
//    vehicle-local state, single-threaded, short-lived.
//
// 2. The state-machine POST-CONDITION guards added in Phase 1
//    (`kyberCiphertextOut.size() == 1088`, etc.) remain in the
//    IoavApp handlers. Moving them here would require moving
//    the entire `tlsEstablished = true` and `return;` control
//    flow too, which is the whole point of NOT doing a full
//    extraction in this step.
//
// 3. `TlsHybridEngine` is held by value here. It has a
//    `setEngine(ICryptoEngine*)` accessor so IoavApp can wire
//    up DI after construction (needed because the OMNeT++
//    ctor doesn't have the ICryptoEngine* yet).
// ============================================================

#include "TlsHybridEngine.h"
#include "TlsSession.h"

#include <map>
#include <set>
#include <string>

class TlsHandshakeManager {
public:
    TlsHandshakeManager() = default;

    // ── DI wire-up (called from IoavApp::initialize) ──
    void setCryptoEngine(ICryptoEngine* crypto) {
        tlsEngine_.setEngine(crypto);
    }

    // ── TlsHybridEngine passthrough ──
    //
    // Returns a reference so IoavApp can call the same
    // methods it used to call on its own `tlsEngine` member
    // without changing the call-site syntax.
    TlsHybridEngine& engine() { return tlsEngine_; }

    // ── V2I session state ──
    TlsSession&       v2iSession()       { return v2iSession_; }
    const TlsSession& v2iSession() const { return v2iSession_; }

    // ── V2V session map ──
    std::map<std::string, TlsSession>& v2vSessions()             { return v2vSessions_; }
    const std::map<std::string, TlsSession>& v2vSessions() const { return v2vSessions_; }
    bool hasV2VSession(const std::string& peerVid) const {
        return v2vSessions_.count(peerVid) > 0;
    }
    TlsSession& v2vSession(const std::string& peerVid) {
        return v2vSessions_[peerVid];
    }
    void eraseV2VSession(const std::string& peerVid) {
        v2vSessions_.erase(peerVid);
    }

    // ── V2V initiator map ──
    void setV2VInitiator(const std::string& peerVid, bool initiator) {
        v2vIsInitiator_[peerVid] = initiator;
    }
    bool v2vIsInitiator(const std::string& peerVid) const {
        auto it = v2vIsInitiator_.find(peerVid);
        return it != v2vIsInitiator_.end() ? it->second : false;
    }

    // ── v2vHelloSent set ──
    void markV2VHelloSent(const std::string& peerVid) {
        v2vHelloSent_.insert(peerVid);
    }
    void clearV2VHelloSent(const std::string& peerVid) {
        v2vHelloSent_.erase(peerVid);
    }
    bool v2vHelloWasSent(const std::string& peerVid) const {
        return v2vHelloSent_.count(peerVid) > 0;
    }
    const std::set<std::string>& v2vHelloSentSet() const {
        return v2vHelloSent_;
    }

    // ── Counters ──
    void incHandshakeFailed()       { ++tlsHandshakeFailed_; }
    void incV2VRejectedBadCrypto()  { ++v2vHandshakeRejectedBadCrypto_; }
    void incV2VKeysExchanged()      { ++v2vKeysExchanged_; }

    int handshakeFailedCount()      const { return tlsHandshakeFailed_; }
    int v2vRejectedBadCryptoCount() const { return v2vHandshakeRejectedBadCrypto_; }
    int v2vKeysExchangedCount()     const { return v2vKeysExchanged_; }

private:
    TlsHybridEngine                    tlsEngine_;
    TlsSession                         v2iSession_;
    std::map<std::string, TlsSession>  v2vSessions_;
    std::map<std::string, bool>        v2vIsInitiator_;
    std::set<std::string>              v2vHelloSent_;

    int tlsHandshakeFailed_          = 0;
    int v2vHandshakeRejectedBadCrypto_ = 0;
    int v2vKeysExchanged_            = 0;
};
