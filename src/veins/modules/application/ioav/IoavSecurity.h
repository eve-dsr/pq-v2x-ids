#pragma once
// ============================================================
// IoavSecurity.h — IDS detector declarations.
//
// Phase 2 Step 8: split from 242-line header-only into .h +
// .cc. Every TU that includes this header (IoavApp.cc,
// IoavRSUApp.cc, and their transitive consumers) previously
// paid the full cost of recompiling MLAnomalyDetector's
// matrix-inversion code + NativeAIDefense's multi-layer
// verdict pipeline. The bodies now live in IoavSecurity.cc;
// only POD structs + small inline accessors remain in the
// header.
//
// Contents (in order):
//   1. Verdict          — IDS output (label, risk, logCode)
//   2. VehicleProfile   — rolling-window behaviour snapshot
//   3. MLAnomalyDetector— Mahalanobis-distance 4D detector
//   4. FrequencyTracker — message-rate anomaly detector
//   5. TimestampChecker — future/stale/backwards timestamps
//   6. DuplicateIdDetector — vid-claims-multiple-senders
//   7. NativeAIDefense  — multi-layer verdict orchestrator
//   8. QuicSession + SecurityManager — replay detection
// ============================================================

#include "IdsConfig.h"
#include "security/ReplayWindow.h"

#include <cstdint>
#include <deque>
#include <map>
#include <set>
#include <string>
#include <vector>

struct Verdict {
    std::string label;
    double      risk;
    int         logCode;
};

// Revision R1-8: every Layer-6 sub-check is evaluated independently
// on every packet; the caller decides which enabled sub-check acts.
// (The submitted build returned on a physics violation before the
// Mahalanobis score was computed, even when physics enforcement was
// switched off, so the Mahalanobis-only ablation never scored the
// attack.)
struct L6Result {
    bool   physicsViolation = false;  // v > PHYS_MAX_SPEED or |a| > PHYS_MAX_ACCEL
    bool   mlScored         = false;  // model trained, score valid
    double mahalScore       = -1.0;   // squared Mahalanobis distance (-1 = not scored)
    bool   mlAnomalous      = false;  // score > tau on this packet
    int    mlStreak         = 0;      // consecutive anomalous packets (this vehicle, this RSU)
    bool   mlIsolate        = false;  // mlStreak >= required streak
    bool   driftIsolate     = false;  // behaviour-drift condition held for its streak
};

// ── Vehicle rolling-window profile ───────────────────────────
struct VehicleProfile {
    std::deque<double> speeds, accels, jerks, interPacketDts;
    double lastSpeed = -1.0;
    double lastAccel = 0.0;
    double lastTime  = -1.0;
    double lastSeen  = 0.0;   // P2-3 FIX: for stale-vehicle eviction

    // R2-FP FIX: hysteresis state for the ML / behavior-drift branches.
    // A single anomaly-score spike (e.g., a sharp brake event that
    // produces |jerk|=30+ m/s^3 for one packet) should NOT block
    // an honest vehicle; real attackers sustain the condition for
    // multiple packets.  We count CONSECUTIVE ISOLATE verdicts
    // issued by the ML / behavior layers; the call-site only
    // executes defense once the count crosses the threshold.
    // Resets to 0 on any SAFE verdict.
    int mlIsolateStreak       = 0;
    int behaviorIsolateStreak = 0;

    // FP FIX: total authenticated samples seen for THIS vehicle (not the
    // 30-sample window). The global Mahalanobis model freezes after ~2000
    // aggregate samples — dominated by early main-corridor traffic — so it
    // flags out-of-distribution-but-honest driving (e.g. side-road merges)
    // as anomalies. We therefore refuse to ML-BLOCK a vehicle until we have
    // observed IT for at least a full training window, so a short-lived
    // honest vehicle on atypical roads is never blocked on the global model.
    long totalSamples = 0;

    static constexpr int WINDOW_SIZE = IdsConfig::PROFILE_WINDOW_SIZE;

    void addSample(double s, double a, double j, double d);
    bool hasEnoughData() const {
        return (int)speeds.size() >= IdsConfig::PROFILE_MIN_SAMPLES;
    }
    // Per-vehicle "trained" gate for ML enforcement: observed for at least
    // as many packets as the model itself needs to train.
    bool profileTrained() const {
        return totalSamples >= IdsConfig::ML_TRAINING_PACKETS;
    }
};

// ── 4D Mahalanobis anomaly detector ──────────────────────────
class MLAnomalyDetector {
public:
    MLAnomalyDetector();

    void   train(const std::vector<double>& f);
    void   freezeModel();
    bool   isTrained() const { return is_trained; }
    // R2-ROC FIX: const-qualified — reads mean/inv_cov but mutates
    // no state, so it's safe from `scorePeek(...) const`.
    double computeAnomalyScore(const std::vector<double>& f) const;
    bool   isAnomaly(const std::vector<double>& f);

    // WP2.4: NED-driven Mahalanobis decision threshold for sweep.
    // Default initialised to IdsConfig::ML_MAHAL_THRESHOLD = 200.
    void   setMahalThreshold(double tau) { mahal_threshold = tau; }
    double getMahalThreshold() const     { return mahal_threshold; }

    // Online learning — Phase 3b Step 8.
    // Called with non-anomalous samples after freeze. Accumulates
    // recent samples and triggers retrainFromRecent() every
    // ML_RETRAIN_INTERVAL packets.
    void   onlineTrain(const std::vector<double>& f);
    void   retrainFromRecent();

private:
    static constexpr int TRAINING_THRESHOLD = IdsConfig::ML_TRAINING_PACKETS;
    static constexpr int N_FEATURES         = IdsConfig::ML_FEATURE_COUNT;

    int  training_packets = 0;
    bool is_trained       = false;

    std::vector<double>              sum_features;
    std::vector<double>              mean;
    std::vector<std::vector<double>> sum_outer;
    std::vector<std::vector<double>> inv_cov;
    std::vector<std::vector<double>> cov_;   // persistent covariance (for correct blending)
    double mahal_threshold = IdsConfig::ML_MAHAL_THRESHOLD;

    bool invertMatrix(const std::vector<std::vector<double>>& mat,
                      std::vector<std::vector<double>>& inv);

    // Online learning state — Phase 3b Step 8.
    int packets_since_retrain_ = 0;
    std::deque<std::vector<double>> recent_samples_;
};

// ── Message-rate anomaly detector ────────────────────────────
class FrequencyTracker {
public:
    bool   checkFrequency(const std::string& vid, double currentTime);
    double getRate(const std::string& vid);

    // P2-3 FIX: evict per-vehicle state for vehicles not seen
    // within `maxAge` seconds. Prevents unbounded map growth.
    void evictStale(double now, double maxAge = IdsConfig::STALE_VEHICLE_EVICTION_S) {
        for (auto it = records.begin(); it != records.end(); )
            if (now - it->second.lastSeen > maxAge) it = records.erase(it);
            else ++it;
    }

private:
    struct FreqRecord {
        std::deque<double> timestamps;
        int                totalMessages = 0;
        double             lastSeen = 0.0;   // P2-3 FIX
    };
    std::map<std::string, FreqRecord> records;
    double windowSeconds        = IdsConfig::FREQ_WINDOW_SECONDS;
    double maxMessagesPerSecond = IdsConfig::FREQ_MAX_MSGS_PER_SEC;
};

// ── Timestamp anomaly detector ───────────────────────────────
class TimestampChecker {
public:
    bool checkTimestamp(const std::string& vid, double msgTimestamp, double currentTime);
    int  getAnomalyCount(const std::string& vid);

    // P2-3 FIX: evict stale per-vehicle state.
    void evictStale(double now, double maxAge = IdsConfig::STALE_VEHICLE_EVICTION_S) {
        for (auto it = records.begin(); it != records.end(); )
            if (now - it->second.lastSeen > maxAge) it = records.erase(it);
            else ++it;
    }

private:
    struct TimestampRecord {
        double lastTimestamp = -1.0;
        int    anomalyCount  = 0;
        double lastSeen = 0.0;   // P2-3 FIX
    };
    std::map<std::string, TimestampRecord> records;
    double maxClockSkew = IdsConfig::TS_MAX_CLOCK_SKEW_S;
    double maxStaleness = IdsConfig::TS_MAX_STALENESS_S;
};

// ── Duplicate-vid detector ───────────────────────────────────
class DuplicateIdDetector {
public:
    bool checkDuplicate(const std::string& vid, long senderAddress, double currentTime = 0.0);
    int  getAddressCount(const std::string& vid);

    // P2-3 FIX: evict stale per-vehicle state.
    void evictStale(double now, double maxAge = IdsConfig::STALE_VEHICLE_EVICTION_S) {
        for (auto it = lastSeenTimes_.begin(); it != lastSeenTimes_.end(); ) {
            if (now - it->second > maxAge) {
                senderAddresses.erase(it->first);
                it = lastSeenTimes_.erase(it);
            } else {
                ++it;
            }
        }
    }

private:
    std::map<std::string, std::set<long>> senderAddresses;
    std::map<std::string, double>         lastSeenTimes_;  // P2-3 FIX
};

// ── Multi-layer IDS orchestrator ─────────────────────────────
class NativeAIDefense {
public:
    int totalInspected = 0;
    int physicsVetoes  = 0;
    int mlAnomalies    = 0;
    int behaviorDrifts = 0;

    // CVE-3 FIX: `trainable` gates ML training. Pass false for
    // vehicles without established TLS sessions to prevent
    // unauthenticated sources from poisoning the ML model during
    // the training phase or via online learning.
    Verdict inspect(const std::string& vid, double speed, double t, bool trainable = true);

    // Revision R1-8: all sub-checks, independently (see L6Result).
    L6Result inspectAll(const std::string& vid, double speed, double t, bool trainable = true);

    // Revision R1-2: consecutive anomalous packets needed before the
    // Mahalanobis / drift sub-checks isolate a sender (default = the
    // submitted value IdsConfig::ML_ISOLATE_STREAK_REQ = 2).
    void setMlIsolateStreak(int n)       { mlIsolateStreakReq_ = n > 0 ? n : 1; }
    void setBehaviorIsolateStreak(int n) { behaviorIsolateStreakReq_ = n > 0 ? n : 1; }
    int  mlIsolateStreak() const         { return mlIsolateStreakReq_; }

    // Step 7 (P4): continuous Mahalanobis score for ROC curve generation.
    // Updated by inspect() on every call; -1.0 when model is not yet trained.
    double getLastMahalScore() const { return lastMahalScore_; }

    // R2-ROC FIX: read-only Mahalanobis score for bypass paths
    // (e.g., geographic witness vetoes) that short-circuit before
    // the main ML check at inspect(). Computes the feature vector
    // against the LAST KNOWN clean observation for the vehicle,
    // then queries the trained ML model — never mutates `profiles`
    // (no addSample, no lastSpeed/Time update) and never trains.
    // Returns -1.0 if the model is not yet trained, or if the
    // vehicle has no prior clean observation to anchor dt/accel.
    //
    // Rationale: attacker packets with intentionally off-distribution
    // speeds must be scored so the ROC curve has positive-class data,
    // but they must NOT update the vehicle's baseline profile (which
    // downstream checks compare against).
    double scorePeek(const std::string& vid, double speed, double t) const;

    // P2-3 FIX: evict stale per-vehicle profiles.
    void evictStale(double now, double maxAge = IdsConfig::STALE_VEHICLE_EVICTION_S) {
        for (auto it = profiles.begin(); it != profiles.end(); )
            if (now - it->second.lastSeen > maxAge) it = profiles.erase(it);
            else ++it;
    }

    // WP2.4: forward setter so IoavRSUApp can plumb the NED-driven
    // Mahalanobis threshold from the simulation parameter into the
    // detector at init.
    void setMahalThreshold(double tau) { mlDetector.setMahalThreshold(tau); }

    // Scalability study: real in-memory footprint of the per-vehicle IDS
    // state (the term that scales with vehicle count). Exact for the
    // deque contents; the fixed Mahalanobis model is a small constant
    // captured by sizeof(*this).
    size_t stateBytes() const {
        size_t b = sizeof(*this);
        for (const auto& kv : profiles) {
            const VehicleProfile& p = kv.second;
            b += sizeof(VehicleProfile) + kv.first.capacity();
            b += (p.speeds.size() + p.accels.size()
                  + p.jerks.size() + p.interPacketDts.size()) * sizeof(double);
        }
        return b;
    }

private:
    MLAnomalyDetector                     mlDetector;
    std::map<std::string, VehicleProfile> profiles;
    double                                lastMahalScore_ = -1.0;
    int mlIsolateStreakReq_       = IdsConfig::ML_ISOLATE_STREAK_REQ;
    int behaviorIsolateStreakReq_ = IdsConfig::BEHAVIOR_ISOLATE_STREAK_REQ;
};

// ── QUIC replay detection ────────────────────────────────────
//
// Phase 3 Step 6: SecurityManager now layers a per-peer
// `ReplayWindow` over the legacy high-water-mark check. The
// high-water mark stayed (it catches strict reordering attacks
// the window cannot, e.g. seq=N replayed an hour later when
// the window has long evicted N) and the window adds the
// "fresh-seq stale-payload" coverage that the high-water mark
// alone misses.
//
// API note: the timestamped overload `isReplay(vid, seq, now)`
// is the one new callers should use — it consults BOTH gates.
// The 2-arg legacy overload remains for the small handful of
// callers that don't have a wall-clock handy; they get only
// the high-water-mark check (which is what they had before).
//
// Window/maxEntries default to the same constants as
// IoavRSUApp's `replayWindowSeconds` / `replayMaxEntries`
// .ned defaults so behaviour is consistent across send /
// receive paths even when the OMNeT++ ned harness isn't loaded.
struct QuicSession {
    uint64_t largestReceived = 0;
    double   lastSeen = 0.0;   // P2-3 FIX: for stale eviction
};

class QuicEngine {
public:
    bool validatePacket(QuicSession& s, uint64_t p) {
        if (p <= s.largestReceived) return false;
        s.largestReceived = p;
        return true;
    }
};

// P3-3: SecurityManager is NOT thread-safe. All calls must originate
// from the OMNeT++ simulation thread. The Prometheus HTTP exposer
// thread must NOT call into this class — use MetricsRegistry atomics
// for cross-thread metric reads.
class SecurityManager {
public:
    // Defaults match IoavRSUApp.ned defaults so behaviour
    // is identical between the witness gate (which builds
    // ReplayWindow from .ned params) and the IDS replay
    // check that goes through SecurityManager.
    static constexpr double      kDefaultWindowSeconds = 5.0;
    static constexpr std::size_t kDefaultMaxEntries    = 1024;

    SecurityManager() = default;

    // Legacy 2-arg overload — high-water-mark only. Callers
    // without a wall-clock keep their existing behaviour.
    bool isReplay(const std::string& v, uint64_t p) {
        if (sessions.find(v) == sessions.end()) sessions[v] = QuicSession();
        return !quic.validatePacket(sessions[v], p);
    }

    // P2-3 FIX: evict stale per-vehicle replay state.
    void evictStale(double now, double maxAge = IdsConfig::STALE_VEHICLE_EVICTION_S) {
        for (auto it = sessions.begin(); it != sessions.end(); ) {
            if (now - it->second.lastSeen > maxAge) {
                windows.erase(it->first);
                it = sessions.erase(it);
            } else {
                ++it;
            }
        }
    }

    // Phase 3 Step 6 timestamped overload. Both gates run:
    //   1. ReplayWindow.tryAccept(p, now) — sliding window
    //   2. QuicEngine.validatePacket(s, p) — high-water mark
    // A reject from EITHER gate fires the replay verdict.
    bool isReplay(const std::string& v, uint64_t p, double now) {
        // P2-3 FIX: update lastSeen for eviction.
        sessions[v].lastSeen = now;

        // Window gate first — it's O(1) amortized and the more
        // discriminating of the two for the "fresh seq stale
        // payload" attack class.
        auto wit = windows.find(v);
        if (wit == windows.end()) {
            wit = windows.emplace(std::piecewise_construct,
                                   std::forward_as_tuple(v),
                                   std::forward_as_tuple(
                                       kDefaultWindowSeconds,
                                       kDefaultMaxEntries))
                      .first;
        }
        if (!wit->second.tryAccept(p, now)) return true;

        // Then high-water mark.
        return isReplay(v, p);
    }

private:
    std::map<std::string, QuicSession>                sessions;
    std::map<std::string, ioav::security::ReplayWindow> windows;
    QuicEngine                                         quic;
};
