// ============================================================
// Phase 4 Step 4: IDS Pipeline Benchmark Harness
//
// Catch2 v2.13.10 BENCHMARK suite measuring latency of every
// IDS detector in the IOAV security module.
//
// Build:  make bench-ids LIBOQS_PREFIX=$HOME/local
// Run:    ./bin/ioav_bench_ids --benchmark-samples=50
// ============================================================

#define CATCH_CONFIG_MAIN
#define CATCH_CONFIG_ENABLE_BENCHMARKING
#include "catch2/catch.hpp"

#include "IoavSecurity.h"
#include "IdsConfig.h"
#include "security/ReplayWindow.h"

#include <vector>
#include <string>
#include <cmath>

namespace BenchIdsConfig {
    inline constexpr int kVehicleCount      = 100;
    inline constexpr int kPacketsPerVehicle  = 100;
    inline constexpr int kTrainingPackets    = IdsConfig::ML_TRAINING_PACKETS;
    inline constexpr int kFeatureCount       = IdsConfig::ML_FEATURE_COUNT;
    inline constexpr double kWindowSeconds   = 5.0;
    inline constexpr size_t kMaxEntries      = 1024;
}

// ── MLAnomalyDetector ─────────────────────────────────────────

TEST_CASE("Bench: MLAnomalyDetector::train", "[bench][ids][ml]") {
    MLAnomalyDetector det;
    std::vector<std::vector<double>> samples;
    for (int i = 0; i < BenchIdsConfig::kTrainingPackets; ++i) {
        samples.push_back({14.0 + (i % 5) * 0.1, 0.3, 0.1, 0.05});
    }

    BENCHMARK("ML train (200 samples + freeze)") {
        MLAnomalyDetector d;
        for (auto& s : samples) d.train(s);
        d.freezeModel();
        return d.isTrained();
    };
}

TEST_CASE("Bench: MLAnomalyDetector::computeAnomalyScore", "[bench][ids][ml]") {
    MLAnomalyDetector det;
    for (int i = 0; i < BenchIdsConfig::kTrainingPackets; ++i) {
        det.train({14.0 + (i % 5) * 0.1, 0.3, 0.1, 0.05});
    }
    det.freezeModel();
    REQUIRE(det.isTrained());

    std::vector<double> query = {14.5, 0.3, 0.1, 0.05};
    BENCHMARK("ML anomalyScore (single query)") {
        return det.computeAnomalyScore(query);
    };
}

TEST_CASE("Bench: MLAnomalyDetector::onlineTrain (amortized)", "[bench][ids][ml]") {
    MLAnomalyDetector det;
    for (int i = 0; i < BenchIdsConfig::kTrainingPackets; ++i) {
        det.train({14.0 + (i % 5) * 0.1, 0.3, 0.1, 0.05});
    }
    det.freezeModel();

    int counter = 0;
    BENCHMARK("ML onlineTrain (amortized, includes retrain)") {
        det.onlineTrain({14.5 + (counter % 3) * 0.1, 0.3, 0.1, 0.05});
        ++counter;
        return counter;
    };
}

// ── FrequencyTracker ──────────────────────────────────────────

TEST_CASE("Bench: FrequencyTracker::checkFrequency", "[bench][ids][freq]") {
    FrequencyTracker ft;
    int msgIdx = 0;

    BENCHMARK("FrequencyTracker check (100 vehicles)") {
        std::string vid = "V" + std::to_string(msgIdx % BenchIdsConfig::kVehicleCount);
        double t = 10.0 + msgIdx * 0.1;
        ++msgIdx;
        return ft.checkFrequency(vid, t);
    };
}

// ── TimestampChecker ──────────────────────────────────────────

TEST_CASE("Bench: TimestampChecker::checkTimestamp", "[bench][ids][ts]") {
    TimestampChecker tc;
    int msgIdx = 0;

    BENCHMARK("TimestampChecker check (100 vehicles)") {
        std::string vid = "V" + std::to_string(msgIdx % BenchIdsConfig::kVehicleCount);
        double now = 10.0 + msgIdx * 0.1;
        double msgTs = now - 0.05;  // 50ms old — normal
        ++msgIdx;
        return tc.checkTimestamp(vid, msgTs, now);
    };
}

// ── ReplayWindow ──────────────────────────────────────────────

TEST_CASE("Bench: ReplayWindow::tryAccept (sequential)", "[bench][ids][replay]") {
    BENCHMARK("ReplayWindow sequential accept") {
        // Fresh window per iteration — measures accept latency, not eviction
        ioav::security::ReplayWindow rw(BenchIdsConfig::kWindowSeconds, BenchIdsConfig::kMaxEntries);
        for (uint64_t seq = 1; seq <= 100; ++seq) {
            rw.tryAccept(seq, 10.0 + seq * 0.001);
        }
        return rw.size();
    };
}

TEST_CASE("Bench: ReplayWindow::tryAccept (adversarial 50% dup)", "[bench][ids][replay]") {
    BENCHMARK("ReplayWindow adversarial (50% dup)") {
        // Fresh window per iteration — measures mixed accept/reject latency
        ioav::security::ReplayWindow rw(BenchIdsConfig::kWindowSeconds, BenchIdsConfig::kMaxEntries);
        for (uint64_t seq = 1; seq <= 100; ++seq) {
            double now = 10.0 + seq * 0.001;
            // Even seqs are fresh, odd seqs replay the previous
            uint64_t testSeq = (seq % 2 == 0) ? seq : seq - 1;
            rw.tryAccept(testSeq, now);
        }
        return rw.size();
    };
}

// ── NativeAIDefense (end-to-end) ──────────────────────────────

TEST_CASE("Bench: NativeAIDefense::inspect (end-to-end)", "[bench][ids][e2e]") {
    NativeAIDefense defense;
    // NativeAIDefense has a single shared MLAnomalyDetector, not
    // per-vehicle. After V0 trains the model (200 packets → freeze),
    // all subsequent vehicles use V0's frozen model for detection.
    // This benchmark therefore measures post-freeze anomaly scoring
    // on a single-vehicle trained model — which is the production
    // hot path since the model freezes early in the simulation.
    for (int i = 0; i < BenchIdsConfig::kTrainingPackets + 50; ++i) {
        defense.inspect("V0", 14.0 + (i % 5) * 0.1, 1.0 + i * 0.1);
    }

    int pktIdx = 0;
    BENCHMARK("NativeAIDefense inspect (full pipeline, post-freeze)") {
        std::string vid = "V" + std::to_string(pktIdx % BenchIdsConfig::kVehicleCount);
        double speed = 14.0 + (pktIdx % 5) * 0.1;
        double t = 100.0 + pktIdx * 0.1;
        ++pktIdx;
        return defense.inspect(vid, speed, t);
    };
}
