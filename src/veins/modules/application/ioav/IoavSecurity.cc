// ============================================================
// IoavSecurity.cc — bodies split out from the header.
//
// Phase 2 Step 8: every non-trivial IDS detector body lives
// here. The header keeps only POD struct layouts + small
// inline accessors. Each TU that includes IoavSecurity.h no
// longer drags <iostream>, <cmath>, and 200 lines of
// Mahalanobis + frequency-tracker logic into its compile.
// ============================================================

#include "IoavSecurity.h"
#include "IdsConfig.h"
#include "app/Logger.h"

#include <algorithm>
#include <cmath>
#include <sstream>

// ── VehicleProfile ───────────────────────────────────────────

void VehicleProfile::addSample(double s, double a, double j, double d)
{
    if (totalSamples < (1L << 40)) ++totalSamples;  // FP FIX: per-vehicle observation count
    speeds.push_back(s);
    accels.push_back(a);
    jerks.push_back(j);
    interPacketDts.push_back(d);
    while ((int)speeds.size()         > WINDOW_SIZE) speeds.pop_front();
    while ((int)accels.size()         > WINDOW_SIZE) accels.pop_front();
    while ((int)jerks.size()          > WINDOW_SIZE) jerks.pop_front();
    while ((int)interPacketDts.size() > WINDOW_SIZE) interPacketDts.pop_front();
}

// ── MLAnomalyDetector ────────────────────────────────────────

MLAnomalyDetector::MLAnomalyDetector()
    : sum_features(N_FEATURES, 0),
      mean(N_FEATURES, 0),
      sum_outer(N_FEATURES, std::vector<double>(N_FEATURES, 0)),
      inv_cov(N_FEATURES, std::vector<double>(N_FEATURES, 0)),
      cov_(N_FEATURES, std::vector<double>(N_FEATURES, 0))
{}

bool MLAnomalyDetector::invertMatrix(const std::vector<std::vector<double>>& mat,
                                       std::vector<std::vector<double>>& inv)
{
    const int n = N_FEATURES;
    std::vector<std::vector<double>> aug(n, std::vector<double>(2 * n, 0.0));
    for (int i = 0; i < n; i++) {
        for (int j = 0; j < n; j++) aug[i][j] = mat[i][j];
        aug[i][n + i] = 1.0;
    }
    for (int i = 0; i < n; i++) {
        int mx = i;
        for (int k = i + 1; k < n; k++) {
            if (std::abs(aug[k][i]) > std::abs(aug[mx][i])) mx = k;
        }
        std::swap(aug[i], aug[mx]);
        if (std::abs(aug[i][i]) < IdsConfig::MATRIX_SINGULARITY_TOL) return false;
        double p = aug[i][i];
        for (int j = 0; j < 2 * n; j++) aug[i][j] /= p;
        for (int k = 0; k < n; k++) {
            if (k == i) continue;
            double f = aug[k][i];
            for (int j = 0; j < 2 * n; j++) aug[k][j] -= f * aug[i][j];
        }
    }
    inv.resize(n, std::vector<double>(n));
    for (int i = 0; i < n; i++)
        for (int j = 0; j < n; j++)
            inv[i][j] = aug[i][n + j];
    return true;
}

void MLAnomalyDetector::train(const std::vector<double>& f)
{
    if (is_trained || (int)f.size() != N_FEATURES) return;
    for (int i = 0; i < N_FEATURES; i++) {
        sum_features[i] += f[i];
        for (int j = 0; j < N_FEATURES; j++) sum_outer[i][j] += f[i] * f[j];
    }
    if (++training_packets >= TRAINING_THRESHOLD) freezeModel();
}

void MLAnomalyDetector::freezeModel()
{
    double n = (double)training_packets;
    for (int i = 0; i < N_FEATURES; i++) mean[i] = sum_features[i] / n;
    // Bessel's correction: divide by (n-1) for an unbiased sample
    // covariance estimator. The previous `/ n` underestimates
    // variance, producing progressively tighter decision boundaries
    // as training size grows — exactly the wrong direction for an
    // IDS that should be *more* confident, not more permissive.
    std::vector<std::vector<double>> cov(N_FEATURES, std::vector<double>(N_FEATURES));
    for (int i = 0; i < N_FEATURES; i++) {
        for (int j = 0; j < N_FEATURES; j++) {
            cov[i][j] = (sum_outer[i][j] - n * mean[i] * mean[j]) / (n - 1.0);
        }
        cov[i][i] += IdsConfig::COV_REGULARIZATION;
    }
    cov_ = cov;  // persist raw covariance for correct online blending
    if (!invertMatrix(cov_, inv_cov)) {
        ioav::log::security().warn("singular covariance at freeze, using diagonal fallback");
        for (int i = 0; i < N_FEATURES; i++) {
            for (int j = 0; j < N_FEATURES; j++) {
                inv_cov[i][j] = (i == j) ? 1.0 / std::max(cov_[i][i], IdsConfig::COV_REGULARIZATION) : 0.0;
            }
        }
    }
    is_trained = true;
    static_assert(N_FEATURES == 4, "Log output below assumes exactly 4 features");
    {
        std::ostringstream oss;
        oss << "Model FROZEN. Mean=[" << mean[0] << "," << mean[1]
            << "," << mean[2] << "," << mean[3]
            << "] Threshold=" << mahal_threshold;
        ioav::log::security().info(oss.str());
    }
}

double MLAnomalyDetector::computeAnomalyScore(const std::vector<double>& f) const
{
    if (!is_trained || (int)f.size() != N_FEATURES) return 0;
    // R2-FIX: guard against NaN/Inf features (corrupted TraCI input).
    // NaN > threshold is false, so corrupted input would silently pass
    // all IDS checks without this guard.
    for (int i = 0; i < N_FEATURES; i++) {
        if (!std::isfinite(f[i])) return mahal_threshold + 1.0;  // force anomaly
    }
    std::vector<double> d(N_FEATURES);
    for (int i = 0; i < N_FEATURES; i++) d[i] = f[i] - mean[i];
    double sq = 0;
    for (int i = 0; i < N_FEATURES; i++) {
        for (int j = 0; j < N_FEATURES; j++) {
            sq += d[i] * inv_cov[i][j] * d[j];
        }
    }
    return std::isfinite(sq) ? sq : mahal_threshold + 1.0;
}

bool MLAnomalyDetector::isAnomaly(const std::vector<double>& f)
{
    return computeAnomalyScore(f) > mahal_threshold;
}

// ── Online learning (Phase 3b Step 8) ────────────────────────

void MLAnomalyDetector::onlineTrain(const std::vector<double>& f)
{
    if (!is_trained || (int)f.size() != N_FEATURES) return;

    recent_samples_.push_back(f);
    while ((int)recent_samples_.size() > IdsConfig::ML_RETRAIN_WINDOW) {
        recent_samples_.pop_front();
    }

    if (++packets_since_retrain_ >= IdsConfig::ML_RETRAIN_INTERVAL) {
        retrainFromRecent();
        packets_since_retrain_ = 0;
    }
}

void MLAnomalyDetector::retrainFromRecent()
{
    if ((int)recent_samples_.size() < IdsConfig::ML_RETRAIN_WINDOW) {
        ioav::log::security().info("Retrain skipped: insufficient samples ({} < {})",
                                     recent_samples_.size(), IdsConfig::ML_RETRAIN_WINDOW);
        return;
    }

    const double blend = IdsConfig::ML_RETRAIN_BLEND;
    const int n = (int)recent_samples_.size();

    // Compute new mean from recent samples.
    std::vector<double> newMean(N_FEATURES, 0.0);
    for (const auto& s : recent_samples_) {
        for (int i = 0; i < N_FEATURES; i++) newMean[i] += s[i];
    }
    for (int i = 0; i < N_FEATURES; i++) newMean[i] /= n;

    // Abort if any feature mean is non-finite (NaN/Inf from upstream
    // corruption would permanently poison the model via blending).
    for (int i = 0; i < N_FEATURES; i++) {
        if (!std::isfinite(newMean[i])) {
            ioav::log::security().warn("Retrain aborted: non-finite mean in feature {}", i);
            return;
        }
    }

    // ── CRITICAL FIX (KILLER-4 + ACAD-1 + ACAD-7) ──
    //
    // Save oldMean BEFORE blending, because:
    //   1. newCov must be centered on newMean, not the blended mean
    //      (KILLER-4: centering on blended mean underestimates variance)
    //   2. The mixture covariance cross-term needs (newMean - oldMean)
    //      (ACAD-7: omitting it loses inter-component spread)
    std::vector<double> oldMean = mean;

    // Compute covariance from recent samples centered on **newMean**
    // (not the blended mean — centering on a mean different from
    // the one the data was sampled around systematically biases
    // every off-diagonal element toward zero).
    std::vector<std::vector<double>> newCov(N_FEATURES,
                                              std::vector<double>(N_FEATURES, 0.0));
    for (const auto& s : recent_samples_) {
        for (int i = 0; i < N_FEATURES; i++) {
            for (int j = 0; j < N_FEATURES; j++) {
                newCov[i][j] += (s[i] - newMean[i]) * (s[j] - newMean[j]);
            }
        }
    }
    // Bessel's correction: divide by (n-1) for unbiased estimator
    for (int i = 0; i < N_FEATURES; i++) {
        for (int j = 0; j < N_FEATURES; j++) newCov[i][j] /= (n - 1.0);
        newCov[i][i] += IdsConfig::COV_REGULARIZATION;
    }

    // NOW blend the mean (after newCov is computed on the original newMean).
    for (int i = 0; i < N_FEATURES; i++) {
        mean[i] = blend * newMean[i] + (1.0 - blend) * oldMean[i];
    }

    // Blend RAW covariance matrices with cross-term correction.
    // The mixture covariance of two distributions with different
    // means requires the cross-term to account for the inter-
    // component spread (ACAD-7):
    //
    //   Σ_mix = α·Σ_new + (1-α)·Σ_old
    //         + α·(1-α)·(μ_new - μ_old)(μ_new - μ_old)^T
    //
    // Without this term, blending two distributions with identical
    // covariances but different means produces a result that is
    // NARROWER than either component — the IDS becomes progressively
    // more permissive after every retrain that shifts the mean.
    for (int i = 0; i < N_FEATURES; i++) {
        for (int j = 0; j < N_FEATURES; j++) {
            double crossTerm = blend * (1.0 - blend)
                             * (newMean[i] - oldMean[i])
                             * (newMean[j] - oldMean[j]);
            cov_[i][j] = blend * newCov[i][j]
                       + (1.0 - blend) * cov_[i][j]
                       + crossTerm;
        }
    }

    // Re-invert the blended covariance for Mahalanobis scoring.
    if (!invertMatrix(cov_, inv_cov)) {
        ioav::log::security().warn("singular blended covariance in retrain, using diagonal fallback");
        for (int i = 0; i < N_FEATURES; i++) {
            for (int j = 0; j < N_FEATURES; j++) {
                inv_cov[i][j] = (i == j) ? 1.0 / std::max(cov_[i][i], IdsConfig::COV_REGULARIZATION) : 0.0;
            }
        }
    }

    static_assert(N_FEATURES == 4, "Log output below assumes exactly 4 features");
    {
        std::ostringstream oss;
        oss << "Model RETRAINED. Mean=[" << mean[0] << "," << mean[1]
            << "," << mean[2] << "," << mean[3] << "]";
        ioav::log::security().info(oss.str());
    }
}

// ── FrequencyTracker ─────────────────────────────────────────

bool FrequencyTracker::checkFrequency(const std::string& vid, double currentTime)
{
    FreqRecord& rec = records[vid];
    rec.lastSeen = currentTime;  // P2-3 FIX: track for eviction
    rec.timestamps.push_back(currentTime);
    rec.totalMessages++;

    while (!rec.timestamps.empty() && (currentTime - rec.timestamps.front()) > windowSeconds) {
        rec.timestamps.pop_front();
    }

    if ((int)rec.timestamps.size() < IdsConfig::FREQ_MIN_SAMPLES) return false;

    double elapsed = rec.timestamps.back() - rec.timestamps.front();
    if (elapsed < IdsConfig::MIN_ELAPSED_S) return false;

    double rate = (double)(rec.timestamps.size() - 1) / elapsed;
    // R2-FP FIX: allow FREQ_JITTER_TOLERANCE headroom over the spec max
    // (see IdsConfig.h). A strict `> 10.0` fires at 10.0159 msg/s due to
    // OMNeT++ sim-time FP accumulation at exactly 10 Hz beaconing,
    // misclassifying V4/V5 etc. as flooders. The tolerance yields an
    // effective 11 msg/s threshold, still far below any flooder rate.
    const double effectiveThreshold =
            maxMessagesPerSecond * (1.0 + IdsConfig::FREQ_JITTER_TOLERANCE);
    return rate > effectiveThreshold;
}

double FrequencyTracker::getRate(const std::string& vid)
{
    FreqRecord& rec = records[vid];
    if (rec.timestamps.size() < 2) return 0;
    double elapsed = rec.timestamps.back() - rec.timestamps.front();
    if (elapsed < IdsConfig::MIN_ELAPSED_S) return 0;
    return (double)(rec.timestamps.size() - 1) / elapsed;
}

// ── TimestampChecker ─────────────────────────────────────────

bool TimestampChecker::checkTimestamp(const std::string& vid, double msgTimestamp, double currentTime)
{
    TimestampRecord& rec = records[vid];
    rec.lastSeen = currentTime;  // P2-3 FIX: track for eviction

    if (msgTimestamp > currentTime + maxClockSkew) {
        rec.anomalyCount++;
        return true;
    }
    if (currentTime - msgTimestamp > maxStaleness) {
        rec.anomalyCount++;
        return true;
    }
    if (rec.lastTimestamp > 0
            && msgTimestamp < rec.lastTimestamp - IdsConfig::TS_MAX_BACKWARDS_S) {
        rec.anomalyCount++;
        return true;
    }
    rec.lastTimestamp = msgTimestamp;
    return false;
}

int TimestampChecker::getAnomalyCount(const std::string& vid)
{
    return records.count(vid) ? records[vid].anomalyCount : 0;
}

// ── DuplicateIdDetector ──────────────────────────────────────

bool DuplicateIdDetector::checkDuplicate(const std::string& vid, long senderAddress, double currentTime)
{
    senderAddresses[vid].insert(senderAddress);
    lastSeenTimes_[vid] = currentTime;  // P2-3 FIX: track for eviction
    return senderAddresses[vid].size() > 1;
}

int DuplicateIdDetector::getAddressCount(const std::string& vid)
{
    return senderAddresses.count(vid) ? (int)senderAddresses[vid].size() : 0;
}

// ── NativeAIDefense ──────────────────────────────────────────

L6Result NativeAIDefense::inspectAll(const std::string& vid, double speed, double t, bool trainable)
{
    L6Result r;
    totalInspected++;
    VehicleProfile& vp = profiles[vid];
    vp.lastSeen = t;  // P2-3 FIX: track for eviction
    double accel = 0, jerk = 0, dt = IdsConfig::DEFAULT_DT_S;
    if (vp.lastTime > 0) {
        dt = t - vp.lastTime;
        // Clamp negative dt from out-of-order messages — a negative
        // inter-packet time is physically impossible and would
        // corrupt the rolling window, feature vector, and ML model.
        if (dt < 0) dt = IdsConfig::DEFAULT_DT_S;
        if (dt > IdsConfig::MIN_DT_FOR_ACCEL_S) {
            accel = (speed - vp.lastSpeed) / dt;
            jerk  = (accel - vp.lastAccel) / dt;
        }
    }
    static_assert(IdsConfig::ML_FEATURE_COUNT == 4,
                  "Feature vector below assumes exactly 4 features");
    std::vector<double> f = { speed, std::abs(accel), std::abs(jerk), dt };
    vp.addSample(speed, accel, jerk, dt);
    vp.lastSpeed = speed;
    vp.lastAccel = accel;
    vp.lastTime  = t;

    // (1) Physics veto — single packet, no hysteresis.
    r.physicsViolation = speed > IdsConfig::PHYS_MAX_SPEED_MPS
                      || std::abs(accel) > IdsConfig::PHYS_MAX_ACCEL_MPS2;
    if (r.physicsViolation) physicsVetoes++;

    // (2) Mahalanobis score — computed whether or not (1) fired.
    if (!mlDetector.isTrained()) {
        // CVE-3 FIX: only train on TLS-authenticated, physics-legal packets.
        if (trainable && !r.physicsViolation) mlDetector.train(f);
        vp.mlIsolateStreak = 0;
    } else {
        r.mlScored    = true;
        r.mahalScore  = mlDetector.computeAnomalyScore(f);
        r.mlAnomalous = r.mahalScore > mlDetector.getMahalThreshold();
        if (r.mlAnomalous) {
            vp.mlIsolateStreak++;
        } else {
            vp.mlIsolateStreak = 0;
        }
        r.mlStreak  = vp.mlIsolateStreak;
        r.mlIsolate = vp.mlIsolateStreak >= mlIsolateStreakReq_;
        if (r.mlIsolate) mlAnomalies++;
    }

    // (3) Behavioural drift — independent of the ML model's training state.
    if (vp.hasEnoughData()) {
        // Two-pass variance (numerically stable — avoids catastrophic
        // cancellation from the naive E[X^2]-E[X]^2 formula).
        double n  = (double)vp.speeds.size();
        double sS = 0;
        for (double s : vp.speeds) sS += s;
        double mS = sS / n;
        double vS = 0;
        for (double s : vp.speeds) { double d = s - mS; vS += d * d; }
        vS /= (n - 1.0);  // LF-1 FIX: Bessel's correction, consistent with ML model
        double cv = (mS > IdsConfig::CV_MIN_MEAN_SPEED_MPS) ? std::sqrt(vS) / mS : 0;

        double nD  = (double)vp.interPacketDts.size();
        double sDt = 0;
        for (double d : vp.interPacketDts) sDt += d;
        double mD = sDt / nD;
        double vD = 0;
        for (double d : vp.interPacketDts) { double dd = d - mD; vD += dd * dd; }
        vD /= (nD - 1.0);  // LF-1 FIX: Bessel's correction for inter-packet dt variance
        double cvD = (mD > IdsConfig::MIN_ELAPSED_S) ? std::sqrt(vD) / mD : 0;

        if (cv > IdsConfig::CV_SPEED_THRESHOLD && cvD > IdsConfig::CV_DT_THRESHOLD) {
            vp.behaviorIsolateStreak++;
            if (vp.behaviorIsolateStreak >= behaviorIsolateStreakReq_) {
                r.driftIsolate = true;
                behaviorDrifts++;
            }
        } else {
            vp.behaviorIsolateStreak = 0;
        }
    }

    // Online learning on every packet that was not isolated (same rule as
    // the submitted build): physics-legal, and not isolated by the
    // Mahalanobis or drift sub-check. A single above-threshold packet still
    // inside the hysteresis window IS used for retraining; the paper's
    // "200 non-anomalous packets" wording is corrected to "200 packets that
    // were not isolated".
    if (trainable && r.mlScored && !r.physicsViolation && !r.mlIsolate && !r.driftIsolate) {
        mlDetector.onlineTrain(f);
    }

    lastMahalScore_ = r.mahalScore;
    return r;
}

// Backward-compatible single-verdict wrapper (unit tests, tools):
// first triggered sub-check wins, all sub-checks enforced.
Verdict NativeAIDefense::inspect(const std::string& vid, double speed, double t, bool trainable)
{
    const L6Result r = inspectAll(vid, speed, t, trainable);
    if (r.physicsViolation) {
        lastMahalScore_ = -1.0;  // R2-FIX: physics path reports no ML score
        return { "ISOLATE", IdsConfig::RISK_PHYSICS_VETO, IdsConfig::LOG_PHYSICS_VETO };
    }
    if (r.mlIsolate)    return { "ISOLATE", IdsConfig::RISK_ML_ANOMALY, IdsConfig::LOG_ML_ANOMALY };
    if (r.driftIsolate) return { "ISOLATE", IdsConfig::RISK_BEHAVIOR_DRIFT, IdsConfig::LOG_BEHAVIOR_DRIFT };
    return { "SAFE", 0, 0 };
}

// R2-ROC FIX: read-only Mahalanobis score peek.
//
// Used by the geographic-witness branch in IoavRSUApp.cc to
// annotate fake-congestion packets with a continuous anomaly score
// WITHOUT polluting the vehicle's ML baseline or per-vehicle state.
// The score is computed against the attacker's claimed speed but
// anchored to the LAST CLEAN observation (last benign speed / time)
// for dt + accel + jerk features — so intentionally off-distribution
// claims produce a plausibly large score.
//
// Returns -1.0 when:
//   • the ML model is not yet trained (warm-up window);
//   • we have no prior observation for this vid to compute accel/jerk.
// The ROC generator (scripts/generate_roc.py) filters rows with
// mahalScore < 0, so these "unknown" rows are harmless in the curve.
double NativeAIDefense::scorePeek(const std::string& vid, double speed, double t) const
{
    if (!mlDetector.isTrained()) return -1.0;

    auto it = profiles.find(vid);
    if (it == profiles.end()) return -1.0;

    const VehicleProfile& vp = it->second;
    if (vp.lastTime <= 0) return -1.0;  // no anchor for dt/accel

    double dt = t - vp.lastTime;
    if (dt < 0) dt = IdsConfig::DEFAULT_DT_S;
    double accel = 0, jerk = 0;
    if (dt > IdsConfig::MIN_DT_FOR_ACCEL_S) {
        accel = (speed - vp.lastSpeed) / dt;
        jerk  = (accel - vp.lastAccel) / dt;
    }
    static_assert(IdsConfig::ML_FEATURE_COUNT == 4,
                  "scorePeek: feature vector layout must match inspect()");
    const std::vector<double> f = { speed, std::abs(accel), std::abs(jerk), dt };
    return mlDetector.computeAnomalyScore(f);
}
