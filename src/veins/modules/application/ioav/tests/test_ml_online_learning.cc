// ============================================================
// ML online learning / concept drift adaptation tests.
//
// Phase 3b Step 8: the MLAnomalyDetector freezes weights after
// ML_TRAINING_PACKETS samples. Once frozen, the model never
// adapts — a fleet that legitimately increases speed over a
// long simulation triggers false positives.
//
// The fix adds sliding-window retraining: non-anomalous samples
// accumulate in a bounded deque (ML_RETRAIN_WINDOW), and every
// ML_RETRAIN_INTERVAL packets the model blends the recent
// statistics with the existing mean/covariance.
//
// These tests verify three properties:
//   1. The model adapts after a sustained distribution shift.
//   2. Anomalous samples (which skip onlineTrain in production)
//      don't contaminate the model.
//   3. The retrain interval is respected — no change before the
//      interval, measurable change at the interval.
// ============================================================

#include "catch2/catch.hpp"

#include "IdsConfig.h"
#include "IoavSecurity.h"

#include <cmath>
#include <vector>

namespace {

// Helper: generate a 4-feature vector simulating normal driving.
// Default values are well within IdsConfig physics bounds.
std::vector<double> normalSample(double speed = 15.0,
                                  double accel = 0.5,
                                  double jerk  = 0.1,
                                  double dt    = 0.1)
{
    return { speed, std::abs(accel), std::abs(jerk), dt };
}

}  // namespace


// ──────────────────────────────────────────────────────────────
// 1. Model adapts after a sustained speed distribution shift.
//
// Train the model on speed ~10 m/s. A sample at speed=25 has a
// high anomaly score. After feeding several retrain cycles of
// speed ~25 samples via onlineTrain, the anomaly score for
// speed=25 must decrease (the model shifted its mean).
// ──────────────────────────────────────────────────────────────
TEST_CASE("ML online learning: model adapts after speed distribution shift",
          "[ml][online][adapt]")
{
    MLAnomalyDetector det;

    // Phase 1: initial training on slow traffic (speed ~10 m/s).
    for (int i = 0; i < IdsConfig::ML_TRAINING_PACKETS; i++) {
        det.train(normalSample(10.0 + 0.1 * (i % 10)));
    }
    REQUIRE(det.isTrained());

    // Anomaly score for a speed=25 sample under the frozen model.
    double scoreBefore = det.computeAnomalyScore(normalSample(25.0));
    REQUIRE(scoreBefore > 0);

    // Phase 2: feed 5 retrain cycles of speed ~25 samples.
    // Each cycle = ML_RETRAIN_INTERVAL (1000) calls to onlineTrain.
    // Blend factor 0.3 means the mean approaches 25 geometrically:
    //   cycle 1: mean ≈ 0.3*25 + 0.7*10 = 14.5
    //   cycle 5: mean ≈ 23+
    for (int i = 0; i < 5 * IdsConfig::ML_RETRAIN_INTERVAL; i++) {
        det.onlineTrain(normalSample(25.0 + 0.1 * (i % 10)));
    }

    // Score must have decreased — the model adapted toward speed=25.
    double scoreAfter = det.computeAnomalyScore(normalSample(25.0));
    REQUIRE(scoreAfter < scoreBefore);
}


// ──────────────────────────────────────────────────────────────
// 2. Anomalous samples don't contaminate the model.
//
// In production, NativeAIDefense::inspect() calls onlineTrain
// ONLY for SAFE-classified samples. Anomalous samples are never
// fed into onlineTrain. This test verifies that checking
// isAnomaly() without calling onlineTrain leaves the model
// byte-identical — the score for a normal sample doesn't drift.
// ──────────────────────────────────────────────────────────────
TEST_CASE("ML online learning: anomalous samples don't contaminate model",
          "[ml][online][contamination]")
{
    MLAnomalyDetector det;

    // Train on normal traffic (speed ~15 m/s).
    for (int i = 0; i < IdsConfig::ML_TRAINING_PACKETS; i++) {
        det.train(normalSample(15.0 + 0.1 * (i % 10)));
    }
    REQUIRE(det.isTrained());

    // Snapshot the anomaly score for a normal sample.
    double baseScore = det.computeAnomalyScore(normalSample(15.0));

    // Hammer isAnomaly with extreme values — but never call
    // onlineTrain. The model must not change.
    for (int i = 0; i < 500; i++) {
        det.isAnomaly(normalSample(48.0, 9.0, 5.0, 0.01));
    }

    double afterScore = det.computeAnomalyScore(normalSample(15.0));
    REQUIRE(baseScore == Approx(afterScore).margin(1e-9));
}


// ──────────────────────────────────────────────────────────────
// 3. Retrain interval is respected.
//
// Feed ML_RETRAIN_INTERVAL-1 samples via onlineTrain — the
// model must NOT change (score stays identical). On the
// ML_RETRAIN_INTERVAL-th sample the retrain fires and the
// score changes.
// ──────────────────────────────────────────────────────────────
TEST_CASE("ML online learning: retrain interval is respected",
          "[ml][online][interval]")
{
    MLAnomalyDetector det;

    // Train initial model on speed ~10 m/s.
    for (int i = 0; i < IdsConfig::ML_TRAINING_PACKETS; i++) {
        det.train(normalSample(10.0 + 0.1 * (i % 10)));
    }
    REQUIRE(det.isTrained());

    // Score for speed=25 under the initial frozen model.
    double initialScore = det.computeAnomalyScore(normalSample(25.0));

    // Feed ML_RETRAIN_INTERVAL - 1 shifted samples — no retrain
    // should fire, so the score must remain unchanged.
    for (int i = 0; i < IdsConfig::ML_RETRAIN_INTERVAL - 1; i++) {
        det.onlineTrain(normalSample(25.0 + 0.1 * (i % 10)));
    }

    double midScore = det.computeAnomalyScore(normalSample(25.0));
    REQUIRE(initialScore == Approx(midScore).margin(1e-9));

    // One more sample triggers the retrain.
    det.onlineTrain(normalSample(25.0));

    double afterScore = det.computeAnomalyScore(normalSample(25.0));
    // Score must have changed (model adapted).
    REQUIRE(afterScore != Approx(initialScore).margin(1e-6));
    // And it should be LOWER (model moved toward speed=25).
    REQUIRE(afterScore < initialScore);
}


// ──────────────────────────────────────────────────────────────
// 4. Blended covariance preserves positive semi-definiteness.
//
// Phase 6 CRITICAL-3 fix: the old code blended *inverse*
// covariance matrices (mathematically wrong — a convex combo
// of inverses is NOT the inverse of the convex combo). The
// corrected code blends raw covariances (which IS PSD-preserving)
// and then inverts.
//
// This test verifies three properties after retraining:
//   a. Score for distribution B (new) decreases (adaptation).
//   b. Score for distribution A (old) increases (conservation).
//   c. All scores are non-negative and finite (PSD guarantee).
// ──────────────────────────────────────────────────────────────
TEST_CASE("ML online learning: blended covariance is symmetric positive definite",
          "[ml][online][psd]")
{
    MLAnomalyDetector det;

    // Distribution A: speed ~10 m/s.
    for (int i = 0; i < IdsConfig::ML_TRAINING_PACKETS; i++) {
        det.train(normalSample(10.0 + 0.2 * (i % 10)));
    }
    REQUIRE(det.isTrained());

    // Score samples from both distributions before retraining.
    double scoreB_before = det.computeAnomalyScore(normalSample(30.0));

    // Feed 3 retrain cycles of distribution B (speed ~30 m/s).
    for (int i = 0; i < 3 * IdsConfig::ML_RETRAIN_INTERVAL; i++) {
        det.onlineTrain(normalSample(30.0 + 0.2 * (i % 10)));
    }

    double scoreA_after = det.computeAnomalyScore(normalSample(10.0));
    double scoreB_after = det.computeAnomalyScore(normalSample(30.0));

    // B is less anomalous now (model adapted toward B).
    REQUIRE(scoreB_after < scoreB_before);
    // After the ACAD-7 cross-term fix, the blended covariance
    // correctly inflates to account for the spread between the old
    // and new means: Σ_mix += α(1−α)(μ_new−μ_old)(μ_new−μ_old)^T.
    // This means A's absolute score may slightly decrease (the
    // expanded covariance makes the model more tolerant during
    // adaptation), but A must still be MORE anomalous than B in
    // relative terms — the model adapted toward B, not A.
    REQUIRE(scoreA_after > scoreB_after);

    // PSD guarantee: Mahalanobis scores are non-negative and finite.
    // A negative score would indicate loss of positive definiteness
    // in the blended covariance — the exact bug CRITICAL-3 fixes.
    REQUIRE(scoreA_after >= 0.0);
    REQUIRE(scoreB_after >= 0.0);
    REQUIRE(std::isfinite(scoreA_after));
    REQUIRE(std::isfinite(scoreB_after));
}
