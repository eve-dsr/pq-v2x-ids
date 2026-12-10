// ============================================================
// IoavSecurity tests — frequency, timestamp, duplicate-id,
// Mahalanobis ML detector, NativeAIDefense physics veto, and
// the QUIC-style replay detector.
// ============================================================

#include "catch2/catch.hpp"
#include "IoavSecurity.h"
#include "IdsConfig.h"

#include <string>
#include <vector>

// ──────────────────────────────────────────────────────────────
// FrequencyTracker
// ──────────────────────────────────────────────────────────────
TEST_CASE("FrequencyTracker: normal 2 Hz traffic is not flagged", "[ids][freq]") {
    FrequencyTracker ft;
    std::string vid = "V1";
    bool flagged = false;
    for (int i = 0; i < 10; ++i) {
        if (ft.checkFrequency(vid, i * 0.5)) flagged = true;
    }
    REQUIRE_FALSE(flagged);
}

TEST_CASE("FrequencyTracker: 50 Hz flood is detected as anomalous", "[ids][freq]") {
    FrequencyTracker ft;
    std::string vid = "ATTACKER";
    bool flagged = false;
    for (int i = 0; i < 30; ++i) {
        if (ft.checkFrequency(vid, i * 0.02)) {
            flagged = true;
            break;
        }
    }
    REQUIRE(flagged);
}

TEST_CASE("FrequencyTracker: getRate is approximately the input rate", "[ids][freq]") {
    FrequencyTracker ft;
    std::string vid = "V2";
    for (int i = 0; i < 6; ++i) ft.checkFrequency(vid, i * 1.0);  // 1 Hz
    REQUIRE(ft.getRate(vid) == Approx(1.0).margin(0.2));
}

TEST_CASE("FrequencyTracker: independent vehicles do not interfere", "[ids][freq]") {
    FrequencyTracker ft;
    for (int i = 0; i < 30; ++i) ft.checkFrequency("FLOOD", i * 0.02);
    bool honest = false;
    for (int i = 0; i < 5; ++i) {
        if (ft.checkFrequency("HONEST", i * 1.0)) honest = true;
    }
    REQUIRE_FALSE(honest);
}

TEST_CASE("FrequencyTracker: fewer than 3 samples never flags", "[ids][freq][boundary]") {
    FrequencyTracker ft;
    // Even two back-to-back messages within 1ms should NOT flag because of
    // the < 3 samples early-return at IoavSecurity.h:115.
    REQUIRE_FALSE(ft.checkFrequency("V1", 1.000));
    REQUIRE_FALSE(ft.checkFrequency("V1", 1.0001));
}

TEST_CASE("FrequencyTracker: rate just below ETSI 10 Hz limit is safe, just above is flagged",
          "[ids][freq][boundary]") {
    FrequencyTracker ft;
    std::string safeVid = "SAFE";
    std::string badVid  = "BAD";
    // Produce a rate of ~9 Hz over 10 samples (below ETSI CAM max 10 Hz)
    for (int i = 0; i < 10; ++i) ft.checkFrequency(safeVid, i * (1.0 / 9.0));
    REQUIRE(ft.getRate(safeVid) < IdsConfig::FREQ_MAX_MSGS_PER_SEC);

    // Produce a rate of ~15 Hz. Walk timestamps and assert the first
    // sample after the 3-sample warmup that pushes rate over 10 is flagged.
    bool flagged = false;
    for (int i = 0; i < 20; ++i) {
        if (ft.checkFrequency(badVid, i * (1.0 / 15.0))) flagged = true;
    }
    REQUIRE(flagged);
    REQUIRE(ft.getRate(badVid) > IdsConfig::FREQ_MAX_MSGS_PER_SEC);
}

// ──────────────────────────────────────────────────────────────
// TimestampChecker
// ──────────────────────────────────────────────────────────────
TEST_CASE("TimestampChecker: in-window timestamp is accepted", "[ids][timestamp]") {
    TimestampChecker tc;
    REQUIRE_FALSE(tc.checkTimestamp("V1", 100.0, 100.5));
}

TEST_CASE("TimestampChecker: future timestamp beyond clock skew is rejected", "[ids][timestamp]") {
    TimestampChecker tc;
    REQUIRE(tc.checkTimestamp("V1", 200.0, 100.0));  // 100s ahead
    REQUIRE(tc.getAnomalyCount("V1") == 1);
}

TEST_CASE("TimestampChecker: stale (>10s old) timestamp is rejected", "[ids][timestamp]") {
    TimestampChecker tc;
    REQUIRE(tc.checkTimestamp("V1", 50.0, 100.0));  // 50s old
}

TEST_CASE("TimestampChecker: monotonicity violation (large backwards jump) is rejected", "[ids][timestamp]") {
    TimestampChecker tc;
    REQUIRE_FALSE(tc.checkTimestamp("V1", 100.0, 100.1));  // accept first
    REQUIRE(tc.checkTimestamp("V1", 95.0, 100.2));         // backwards jump
}

// ──────────────────────────────────────────────────────────────
// DuplicateIdDetector
// ──────────────────────────────────────────────────────────────
TEST_CASE("DuplicateIdDetector: single sender is not flagged", "[ids][dupid]") {
    DuplicateIdDetector d;
    REQUIRE_FALSE(d.checkDuplicate("V1", 0xAAAA));
    REQUIRE_FALSE(d.checkDuplicate("V1", 0xAAAA));
    REQUIRE(d.getAddressCount("V1") == 1);
}

TEST_CASE("DuplicateIdDetector: same vehicle id from two L2 addresses is detected", "[ids][dupid]") {
    DuplicateIdDetector d;
    REQUIRE_FALSE(d.checkDuplicate("V1", 0xAAAA));
    REQUIRE(d.checkDuplicate("V1", 0xBBBB));
    REQUIRE(d.getAddressCount("V1") == 2);
}

// ──────────────────────────────────────────────────────────────
// MLAnomalyDetector
// ──────────────────────────────────────────────────────────────
TEST_CASE("MLAnomalyDetector: untrained returns score=0 and not anomaly", "[ids][ml]") {
    MLAnomalyDetector m;
    std::vector<double> f{15.0, 0.3, 0.1, 0.1};
    REQUIRE(m.computeAnomalyScore(f) == Approx(0.0));
    REQUIRE_FALSE(m.isAnomaly(f));
    REQUIRE_FALSE(m.isTrained());
}

TEST_CASE("MLAnomalyDetector: freezes after threshold and accepts in-distribution samples", "[ids][ml]") {
    MLAnomalyDetector m;
    // 200 samples that look like normal urban driving (small noise around mean).
    for (int i = 0; i < IdsConfig::ML_TRAINING_PACKETS + 50; ++i) {
        double s = 14.0 + (i % 5) * 0.2;
        double a = 0.2 + (i % 3) * 0.05;
        double j = 0.05 + (i % 2) * 0.01;
        double dt = 0.1 + (i % 4) * 0.01;
        m.train({s, a, j, dt});
    }
    REQUIRE(m.isTrained());

    // An in-distribution sample should not be flagged.
    REQUIRE_FALSE(m.isAnomaly({14.0, 0.2, 0.05, 0.1}));
}

TEST_CASE("MLAnomalyDetector: clearly out-of-distribution sample IS flagged as anomaly", "[ids][ml][boundary]") {
    MLAnomalyDetector m;
    // Train on a tight cluster around (14, 0.2, 0.05, 0.1) so that a
    // far-away query point crosses the squared-Mahalanobis threshold.
    for (int i = 0; i < IdsConfig::ML_TRAINING_PACKETS + 50; ++i) {
        double s = 14.0 + (i % 3) * 0.01;
        double a = 0.2 + (i % 2) * 0.005;
        double j = 0.05;
        double dt = 0.1;
        m.train({s, a, j, dt});
    }
    REQUIRE(m.isTrained());

    // In-distribution → should be SAFE
    REQUIRE_FALSE(m.isAnomaly({14.0, 0.2, 0.05, 0.1}));

    // Wildly out of distribution (ghost teleport): very high speed, very
    // high accel, very high jerk, very short dt. Squared Mahalanobis distance
    // should exceed the 200 threshold by orders of magnitude.
    auto score = m.computeAnomalyScore({100.0, 50.0, 25.0, 0.001});
    REQUIRE(score > IdsConfig::ML_MAHAL_THRESHOLD);
    REQUIRE(m.isAnomaly({100.0, 50.0, 25.0, 0.001}));
}

// ──────────────────────────────────────────────────────────────
// NativeAIDefense (physics layer)
// ──────────────────────────────────────────────────────────────
TEST_CASE("NativeAIDefense: speed > 50 m/s triggers physics veto", "[ids][physics]") {
    NativeAIDefense d;
    auto v = d.inspect("V1", 60.0, 1.0);
    REQUIRE(v.label == "ISOLATE");
    REQUIRE(v.logCode == 2);
    REQUIRE(d.physicsVetoes == 1);
}

TEST_CASE("NativeAIDefense: a teleport (huge dt-derived accel) triggers physics veto", "[ids][physics]") {
    NativeAIDefense d;
    auto v1 = d.inspect("V1", 14.0, 1.0);
    REQUIRE(v1.label == "SAFE");
    // Next sample 0.1s later at 30 m/s → accel = 160 m/s² → veto
    auto v2 = d.inspect("V1", 30.0, 1.1);
    REQUIRE(v2.label == "ISOLATE");
    REQUIRE(v2.logCode == 2);
}

TEST_CASE("NativeAIDefense: realistic urban driving is SAFE during training", "[ids][native]") {
    NativeAIDefense d;
    bool anyIsolate = false;
    // Smooth speed variation: max delta per 0.1s step is ~0.05 m/s ⇒ |accel| ~ 0.5 m/s²
    for (int i = 0; i < 50; ++i) {
        double speed = 14.0 + 0.05 * (i % 5);
        auto v = d.inspect("V1", speed, i * 0.1);
        if (v.label == "ISOLATE") anyIsolate = true;
    }
    REQUIRE_FALSE(anyIsolate);
}

// ──────────────────────────────────────────────────────────────
// SecurityManager / QuicEngine replay detection
// ──────────────────────────────────────────────────────────────
TEST_CASE("SecurityManager: monotonically increasing packet numbers are accepted", "[ids][replay]") {
    SecurityManager sm;
    for (uint64_t p = 1; p <= 10; ++p) {
        REQUIRE_FALSE(sm.isReplay("V1", p));
    }
}

TEST_CASE("SecurityManager: replayed packet (same number) is flagged", "[ids][replay]") {
    SecurityManager sm;
    REQUIRE_FALSE(sm.isReplay("V1", 5));
    REQUIRE(sm.isReplay("V1", 5));
}

TEST_CASE("SecurityManager: out-of-order (lower) packet number is flagged", "[ids][replay]") {
    SecurityManager sm;
    REQUIRE_FALSE(sm.isReplay("V1", 10));
    REQUIRE(sm.isReplay("V1", 9));
}

TEST_CASE("SecurityManager: independent vehicles have independent state", "[ids][replay]") {
    SecurityManager sm;
    REQUIRE_FALSE(sm.isReplay("V1", 5));
    REQUIRE_FALSE(sm.isReplay("V2", 1));
    REQUIRE(sm.isReplay("V1", 5));
    REQUIRE_FALSE(sm.isReplay("V2", 2));
}

// ──────────────────────────────────────────────────────────────
// IdsConfig boundary behaviour — these tests drive the actual
// detectors right up to the threshold values declared in
// IdsConfig.h. If IoavSecurity.h and IdsConfig.h ever drift
// apart, the detector's response at the IdsConfig boundary
// changes and these tests fail. This is the real drift guard;
// the tautological "IdsConfig::X == 50.0" style test was not.
// ──────────────────────────────────────────────────────────────
TEST_CASE("IdsConfig: NativeAIDefense physics veto triggers just above PHYS_MAX_SPEED_MPS",
          "[ids][config][boundary]") {
    NativeAIDefense d;
    // Exactly at the threshold → SAFE (detector uses strict `>`).
    auto vAt = d.inspect("V1", IdsConfig::PHYS_MAX_SPEED_MPS, 1.0);
    REQUIRE(vAt.label == "SAFE");
    // Just above → ISOLATE with logCode 2 (physics veto).
    auto vOver = d.inspect("V2", IdsConfig::PHYS_MAX_SPEED_MPS + 0.01, 1.0);
    REQUIRE(vOver.label == "ISOLATE");
    REQUIRE(vOver.logCode == 2);
}

TEST_CASE("IdsConfig: NativeAIDefense physics veto triggers just above PHYS_MAX_ACCEL_MPS2",
          "[ids][config][boundary]") {
    NativeAIDefense d;
    // Establish a prior sample so `accel` is computed on the next inspect.
    (void)d.inspect("V1", 10.0, 1.0);
    // Next inspect 0.1s later at speed chosen so |accel| just exceeds threshold.
    double vNext = 10.0 + (IdsConfig::PHYS_MAX_ACCEL_MPS2 + 0.1) * 0.1;
    auto vOver = d.inspect("V1", vNext, 1.1);
    REQUIRE(vOver.label == "ISOLATE");
    REQUIRE(vOver.logCode == 2);
}

TEST_CASE("IdsConfig: MLAnomalyDetector freezes after exactly ML_TRAINING_PACKETS samples",
          "[ids][config][boundary]") {
    MLAnomalyDetector m;
    for (int i = 0; i < IdsConfig::ML_TRAINING_PACKETS - 1; ++i) {
        m.train({14.0, 0.2, 0.05, 0.1});
        REQUIRE_FALSE(m.isTrained());
    }
    m.train({14.0, 0.2, 0.05, 0.1});
    REQUIRE(m.isTrained());
}

TEST_CASE("IdsConfig: TimestampChecker rejects exactly TS_MAX_STALENESS_S+epsilon",
          "[ids][config][boundary]") {
    TimestampChecker tc;
    double now = 1000.0;
    // Just inside the staleness window
    REQUIRE_FALSE(tc.checkTimestamp("V1", now - IdsConfig::TS_MAX_STALENESS_S + 0.01, now));
    // Just outside
    REQUIRE(tc.checkTimestamp("V2", now - IdsConfig::TS_MAX_STALENESS_S - 0.01, now));
}

TEST_CASE("IdsConfig: TimestampChecker rejects timestamps more than TS_MAX_CLOCK_SKEW_S ahead",
          "[ids][config][boundary]") {
    TimestampChecker tc;
    double now = 1000.0;
    REQUIRE_FALSE(tc.checkTimestamp("V1", now + IdsConfig::TS_MAX_CLOCK_SKEW_S - 0.01, now));
    REQUIRE(tc.checkTimestamp("V2", now + IdsConfig::TS_MAX_CLOCK_SKEW_S + 0.01, now));
}
