#pragma once
// Centralised tunable thresholds for the Ioav IDS pipeline.
//
// IoavApp.cc and AttackScoring.h currently read from this header.
// IoavSecurity.h still has inline copies of most values — those
// pairs are covered by boundary tests in tests/test_ids_security.cc
// that drive each detector to the IdsConfig::* value and assert
// the detector flips exactly there. If the two sides drift, the
// boundary tests fail.

#include <cstddef>
#include <cstdint>

namespace IdsConfig {

// ── Mahalanobis ML detector ──────────────────────────────────
// AW-3 NOTE: chi-sq(4 DOF, p=0.001) = 18.47. Threshold 200 is
// deliberately lenient (p ≈ 10^{-42}) to serve as a "last resort"
// detector behind the physics veto and frequency checks. The ML
// layer only fires on extreme outliers (e.g. speed jumps >10σ).
// A tighter threshold (20-50) would improve detection rates but
// increase false positives during high-dynamics driving. Tuning
// should be informed by a ROC curve at various thresholds.
inline constexpr int    ML_TRAINING_PACKETS  = 2000;   // R2-FIX: 10x for 10 Hz BSM — trains for ~33s, reaches highway steady-state (was 200 at 1 Hz)
inline constexpr double ML_MAHAL_THRESHOLD   = 200.0;   // squared Mahalanobis distance
inline constexpr int    ML_FEATURE_COUNT     = 4;       // speed, accel, jerk, dt
// R2-FP FIX: require N consecutive anomaly verdicts before blocking
// (hysteresis). Eliminates 1-packet Mahalanobis spikes from honest
// vehicles (sharp brake events produce |jerk|=30+ for a single
// packet). Real smart attackers sustain the anomaly for many
// packets (fake-congestion spams claimedSpeed at 10 Hz), so a 2-
// packet window still catches them with sub-200 ms delay.
inline constexpr int    ML_ISOLATE_STREAK_REQ       = 2;
inline constexpr int    BEHAVIOR_ISOLATE_STREAK_REQ = 2;

// ── Vehicle profile sliding window ───────────────────────────
inline constexpr int    PROFILE_WINDOW_SIZE  = 30;
inline constexpr int    PROFILE_MIN_SAMPLES  = 10;

// ── Physics veto (NativeAIDefense) ───────────────────────────
// 50 m/s ≈ 180 km/h — ETSI EN 302 637-2 §A.1 upper bound.
// 10 m/s² ≈ 1.02 g — 28% margin above ABS hard-brake (~7.85 m/s²,
// UN ECE Reg 13). Avoids false positives on sport cars.
inline constexpr double PHYS_MAX_SPEED_MPS   = 50.0;
inline constexpr double PHYS_MAX_ACCEL_MPS2  = 10.0;

// ── Frequency tracker (ETSI TS 102 687 §5.3 DCC) ────────────
inline constexpr double FREQ_WINDOW_SECONDS   = 5.0;
inline constexpr double FREQ_MAX_MSGS_PER_SEC = 10.0;   // ETSI EN 302 637-2 §B.2: CAM max 10 Hz
// R2-FP FIX: honest 10 Hz vehicles drift to 10.01–10.02 msg/s under
// OMNeT++ floating-point timestamp accumulation (see V4/V5 FP
// blocking in 300 s runs). The jitter tolerance gives ~10 %
// headroom so the check still catches realistic flooders
// (>= 11 msg/s; attacks typically saturate at 50+ Hz) without
// burning benign beaconing at the ETSI max. 1.10 × 10 = 11.0
// msg/s is the effective fire threshold.
inline constexpr double FREQ_JITTER_TOLERANCE = 0.10;
inline constexpr int    FREQ_MIN_SAMPLES      = 3;

// ── Timestamp checker (SAE J2945/1 §5.2.4; IEEE 1609.2 §5.2.3.2.3) ─
inline constexpr double TS_MAX_CLOCK_SKEW_S   = 2.0;    // GPS cold-start drift tolerance
inline constexpr double TS_MAX_STALENESS_S    = 10.0;   // SAE upper bound for safety relevance
inline constexpr double TS_MAX_BACKWARDS_S    = 0.5;    // wireless reordering tolerance

// ── P2-3 FIX: Stale-vehicle eviction ────────────────────────────
// Maximum age (seconds) of inactive per-vehicle IDS state before
// eviction. Prevents unbounded memory growth from departed vehicles.
// 120 s = 2 full broadcastTrafficAlerts cycles (5 s each × 24).
inline constexpr double STALE_VEHICLE_EVICTION_S = 120.0;

// ── Geographic IDS (RSU) ─────────────────────────────────────
// A vehicle that claims `claimedSpeed < actualMeanSpeed *
// FAKE_CONGESTION_RATIO` is flagged as faking congestion. The
// `actualMeanSpeed > MIN_ROAD_SPEED_MPS` guard avoids false
// positives on roads that are genuinely slow.
inline constexpr double GEO_FAKE_CONGESTION_RATIO = 0.5;
inline constexpr double GEO_MIN_ROAD_SPEED_MPS    = 4.0;
inline constexpr double GEO_WITNESS_DELAY_S       = 0.5;
inline constexpr double GEO_WITNESS_RADIUS_M      = 100.0;
inline constexpr double GEO_WITNESS_FRESHNESS_S   = 8.0;

// ── Smart attacker scoring ───────────────────────────────────
// Used by AttackScoring::scoreTargets (called from IoavApp.cc).
// Roads must have been passed between LO and HI seconds ago to
// be eligible. Witnesses within WITNESS_RADIUS in the last
// WITNESS_FRESHNESS subtract WITNESS_PENALTY from the score.
inline constexpr double ATK_RECON_LO_S        = 8.0;
inline constexpr double ATK_RECON_HI_S        = 20.0;
inline constexpr double ATK_WITNESS_PENALTY   = 40.0;
inline constexpr double ATK_TRUST_PHASE_S     = 20.0;
inline constexpr double ATK_RECON_PHASE_S     = 40.0;
inline constexpr double ATK_FIRE_DELAY_LO_S   = 1.0;
inline constexpr double ATK_FIRE_DELAY_HI_S   = 2.0;
inline constexpr double ATK_FAKE_SPEED_LO_MPS = 3.0;
inline constexpr double ATK_FAKE_SPEED_HI_MPS = 3.5;

// ── Handshake transcript field cap ───────────────────────────
// Per-field length cap for serializeForTranscript. Prevents
// memory-pressure DoS from pathological inputs (8 fields at
// 65535 bytes each = 524 KB per message). 2048 is generous for
// the sim (base64 certs ~120 B, keys ~60 B, sigs ~150 B).
inline constexpr std::size_t MAX_HANDSHAKE_FIELD_BYTES = 2048;

// ── ML numerical tolerances ─────────────────────────────────
inline constexpr double MATRIX_SINGULARITY_TOL = 1e-12;
inline constexpr double COV_REGULARIZATION     = 0.01;
inline constexpr double MIN_ELAPSED_S          = 0.001;
inline constexpr double MIN_DT_FOR_ACCEL_S     = 0.0001;
inline constexpr double DEFAULT_DT_S           = 0.1;
inline constexpr double CV_SPEED_THRESHOLD     = 2.5;
inline constexpr double CV_DT_THRESHOLD        = 1.5;

// ── Behavior drift CV guard ─────────────────────────────────
// Division-by-zero guard for coefficient of variation: skip CV
// computation when the mean speed is below this (m/s). Without
// this, a near-zero mean produces astronomical CV values.
inline constexpr double CV_MIN_MEAN_SPEED_MPS = 1.0;

// ── ML online learning / concept drift ──────────────────────
inline constexpr int    ML_RETRAIN_INTERVAL = 200;    // packets between retrain (R2-F1: triggers at 50 veh × 10 Hz)
inline constexpr int    ML_RETRAIN_WINDOW   = 200;    // sliding sample window
inline constexpr double ML_RETRAIN_BLEND    = 0.3;    // new = blend*new + (1-blend)*old

// ── Verdict risk scores & log codes ─────────────────────────
inline constexpr double RISK_PHYSICS_VETO      = 1.0;
inline constexpr double RISK_ML_ANOMALY        = 0.99;
inline constexpr double RISK_BEHAVIOR_DRIFT    = 0.85;
inline constexpr int    LOG_PHYSICS_VETO       = 2;
inline constexpr int    LOG_ML_ANOMALY         = 3;
inline constexpr int    LOG_BEHAVIOR_DRIFT     = 4;

} // namespace IdsConfig
