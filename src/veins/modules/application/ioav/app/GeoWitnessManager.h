#pragma once
// ============================================================
// GeoWitnessManager — geographic verification protocol state.
//
// Phase 2 Step 3: owns the `recentRoads` history and the
// `pendingClearances` timer → (road, passTime) map previously
// sprinkled across IoavApp.
//
// Responsibilities
// ----------------
//   1. Note the current road on every SEND_TELEMETRY tick
//      (noteCurrentRoad). Roads older than 60 s are pruned.
//
//   2. On an incoming VERIFY_CONGESTION request, decide if
//      this vehicle is a valid witness (it passed the road
//      within 60 s). If yes, return a `PendingClearance`
//      struct that the caller schedules via
//      `scheduleAt(now + jitter, clrMsg)`. If no, return
//      nullopt and the caller drops the request.
//
//   3. Track the pending clearance messages by cMessage*
//      pointer so the caller can look up the (road, passTime)
//      pair when the timer fires.
//
// Why is scheduling in the caller? Because cMessage* + the
// OMNeT++ scheduler are tied to the cModule lifecycle. The
// manager stays crypto-free, network-free, and unit-testable
// with synthetic timestamps.
//
// The `pendingClearances` map uses `void*` (not cMessage*) so
// the header doesn't pull in OMNeT++ types — the test binary
// links only pure C++17. The caller casts its cMessage* to
// void* on insertion and back on lookup; the manager never
// dereferences the pointer, only uses it as a key.
// ============================================================

#include <map>
#include <optional>
#include <string>
#include <utility>

// Return value of handleVerifyRequest. The caller schedules a
// timer at `simTime() + delay` and later calls
// `recordPending(clrMsg, ...)` once the timer cMessage is
// allocated so a later lookup can pull out (road, passTime).
struct PendingClearance {
    std::string road;
    double      passTime;
    double      jitter;     // seconds — random delay the caller schedules with
};

class GeoWitnessManager {
public:
    GeoWitnessManager() = default;

    // Called on every SEND_TELEMETRY tick from IoavApp. Records
    // the current road with timestamp `now`. Empty roads and
    // the sentinel "unknown_road" are ignored.
    void noteCurrentRoad(double now, const std::string& road) {
        if (road.empty() || road == "unknown_road") return;
        recentRoads_[road] = now;
    }

    // Prunes recentRoads entries older than `maxAgeSeconds`
    // relative to `now`. Called in the same tick as
    // noteCurrentRoad so stale entries never accumulate.
    void pruneStale(double now, double maxAgeSeconds = 60.0) {
        for (auto it = recentRoads_.begin(); it != recentRoads_.end(); ) {
            if (now - it->second > maxAgeSeconds) it = recentRoads_.erase(it);
            else ++it;
        }
    }

    // True iff this vehicle is a valid witness for `road` —
    // i.e. it passed the road within the last 60 s.
    bool canWitness(double now, const std::string& road) const {
        auto it = recentRoads_.find(road);
        if (it == recentRoads_.end()) return false;
        return (now - it->second) < 60.0;
    }

    // Decide whether to respond to a VERIFY_CONGESTION request.
    // Returns a PendingClearance on success, nullopt on "not a
    // witness". The caller is responsible for generating the
    // random jitter and passing it in; the manager returns the
    // road + passTime pair so the caller can reconstruct both
    // for the timer callback.
    //
    // `jitterSeconds` is passed in rather than generated inside
    // because the manager has no access to the OMNeT++ RNG.
    std::optional<PendingClearance> handleVerifyRequest(double now,
                                                          const std::string& road,
                                                          double jitterSeconds) const {
        if (!canWitness(now, road)) return std::nullopt;
        PendingClearance p;
        p.road     = road;
        p.passTime = recentRoads_.at(road);
        p.jitter   = jitterSeconds;
        return p;
    }

    // Record a pending-clearance timer. The caller has just
    // allocated `clrMsg` (via new cMessage) and scheduled it;
    // this stores the (road, passTime) so the caller can look
    // them up in its handleSelfMsg when the timer fires.
    //
    // `timerKey` is the caller's cMessage* cast to void* to
    // keep OMNeT++ out of this header.
    void recordPending(const void* timerKey,
                        const std::string& road,
                        double passTime) {
        pendingClearances_[timerKey] = {road, passTime};
    }

    // True iff the given timer key is a pending clearance.
    bool isClearancePending(const void* timerKey) const {
        return pendingClearances_.count(timerKey) > 0;
    }

    // Remove and return the pending clearance data for a
    // timer key. Caller must check isClearancePending first
    // (the return value is undefined if not present).
    PendingClearance consumePending(const void* timerKey) {
        auto it = pendingClearances_.find(timerKey);
        PendingClearance p;
        if (it != pendingClearances_.end()) {
            p.road     = it->second.first;
            p.passTime = it->second.second;
            p.jitter   = 0.0;  // no longer relevant at fire time
            pendingClearances_.erase(it);
        }
        return p;
    }

    // For cleanup paths (destructor, BLOCK_CMD) — returns every
    // timer key currently pending so the caller can cancelAndDelete
    // them. Does NOT erase the entries (the caller's loop over
    // the returned vector does that via consumePending).
    std::vector<const void*> allPendingKeys() const {
        std::vector<const void*> keys;
        keys.reserve(pendingClearances_.size());
        for (const auto& kv : pendingClearances_) keys.push_back(kv.first);
        return keys;
    }

    // ── Observability helpers (tests + finish() summary) ──
    size_t recentRoadsSize() const      { return recentRoads_.size(); }
    size_t pendingClearancesSize() const { return pendingClearances_.size(); }
    const std::map<std::string, double>& recentRoads() const { return recentRoads_; }

private:
    std::map<std::string, double>                                     recentRoads_;
    std::map<const void*, std::pair<std::string, double>>              pendingClearances_;
};
