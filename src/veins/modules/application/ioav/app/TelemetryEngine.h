#pragma once
// ============================================================
// TelemetryEngine — per-vehicle telemetry counter + sequence state.
//
// Phase 2 Step 5: extracts the per-vehicle state that drives
// the telemetry send/receive path out of IoavApp. Owns:
//
//   • pktSeq            — monotonic outgoing V2I sequence number
//   • v2vSeqOut         — per-peer V2V sequence number for GCM nonce
//   • v2vSendCycle      — round-robin counter ("V2V every 3rd tick")
//   • v2vRetryCycle     — handshake retry counter ("retry every 15 ticks")
//   • v2vDecryptLogCount — per-peer decrypt log limiter
//   • 4 V2V packet counters (received / encrypted-sent / encrypted-received / decrypt-fail)
//
// This class deliberately does NOT take over the wsm-building
// orchestration — that stays in IoavApp because it needs
// `populateWSM()` (inherited from TraCIDemo11p), `sendDown()`,
// and `mobility->getPositionAt()`. Step 7 (façade cleanup)
// can push more state here if the split proves stable; for
// now this extraction is deliberately conservative because
// Step 6 (TlsHandshakeManager) is the real state-machine
// HALT MILESTONE risk and we don't want to compound extraction
// risk in the same commit.
//
// Observability: every counter has a `get*` accessor so the
// existing IoavApp::finish() summary can inline the read
// without touching private state.
// ============================================================

#include <cstdint>
#include <map>
#include <string>

class TelemetryEngine {
public:
    // Intervals configurable via .ned parameters (IoavApp.ned:
    // v2vSendInterval, v2vRetryInterval). Defaults preserve
    // backward compatibility with the original hardcoded values.
    explicit TelemetryEngine(int v2vSendInterval = 3,
                             int v2vRetryInterval = 15)
        : v2vSendInterval_(v2vSendInterval > 0 ? v2vSendInterval : 3)
        , v2vRetryInterval_(v2vRetryInterval > 0 ? v2vRetryInterval : 15)
    {}

    // ── Monotonic sequence numbers ──
    uint64_t nextPktSeq()          { return ++pktSeq_; }
    uint64_t currentPktSeq() const { return pktSeq_; }

    uint64_t nextV2VSeq(const std::string& peerVid) {
        return ++v2vSeqOut_[peerVid];
    }

    // ── Send cycles ──
    //
    // Returns true on "send this tick". Resets nothing; the
    // counter increments on every call regardless of the
    // modulo result. Intervals come from constructor parameters
    // (no hardcoded magic numbers).
    bool shouldSendV2VThisTick() {
        ++v2vSendCycle_;
        return (v2vSendCycle_ % v2vSendInterval_) == 0;
    }
    bool shouldRetryHandshakesThisTick() {
        ++v2vRetryCycle_;
        return (v2vRetryCycle_ % v2vRetryInterval_) == 0;
    }

    // ── Per-peer decrypt log limiter ──
    //
    // Increments the peer's decrypt-log counter and returns
    // true if the log for this peer hasn't exceeded the
    // per-peer limit yet (default 2). IoavApp prints a
    // decrypt-success log line only if this returns true.
    bool shouldLogDecrypt(const std::string& peerVid, int limit = 2) {
        return ++v2vDecryptLogCount_[peerVid] <= limit;
    }

    // ── Packet counters ──
    void incPacketsReceived()       { ++v2vPacketsReceived_; }
    void incEncryptedSent()         { ++v2vEncryptedSent_; }
    void incEncryptedReceived()     { ++v2vEncryptedReceived_; }
    void incDecryptFailed()         { ++v2vDecryptFailed_; }

    int  packetsReceived()    const { return v2vPacketsReceived_; }
    int  encryptedSent()      const { return v2vEncryptedSent_; }
    int  encryptedReceived()  const { return v2vEncryptedReceived_; }
    int  decryptFailed()      const { return v2vDecryptFailed_; }

private:
    uint64_t pktSeq_ = 0;
    int      v2vSendInterval_;
    int      v2vRetryInterval_;
    int      v2vSendCycle_  = 0;
    int      v2vRetryCycle_ = 0;

    std::map<std::string, uint64_t> v2vSeqOut_;
    std::map<std::string, int>      v2vDecryptLogCount_;

    int v2vPacketsReceived_    = 0;
    int v2vEncryptedSent_      = 0;
    int v2vEncryptedReceived_  = 0;
    int v2vDecryptFailed_      = 0;
};
