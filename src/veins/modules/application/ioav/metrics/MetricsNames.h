#pragma once
// Centralised Prometheus counter-name constants.
//
// Every ioav_* counter in IoavRSUApp.cc and IoavApp.cc must use
// one of these instead of a bare string literal. Registry::counter()
// auto-creates on first access, so a typo would silently create
// a second counter — constexpr eliminates that risk at compile time.

namespace ioav {
namespace metrics {
namespace names {

// Witness report gates (RSU receive path, 6-gate pipeline)
inline constexpr const char* kWitnessRejectNoCert          = "ioav_witness_reject_no_cert_total";
inline constexpr const char* kWitnessRejectCertExpired     = "ioav_witness_reject_cert_expired_total";
inline constexpr const char* kWitnessRejectL2Mismatch      = "ioav_witness_reject_l2_mismatch_total";
inline constexpr const char* kWitnessRejectSspDenied       = "ioav_witness_reject_ssp_denied_total";
inline constexpr const char* kWitnessRejectSigInvalid      = "ioav_witness_reject_sig_invalid_total";
inline constexpr const char* kWitnessRejectAeadFailed      = "ioav_witness_reject_aead_failed_total";
inline constexpr const char* kWitnessRejectReplayOverflow  = "ioav_witness_reject_replay_overflow_total";
inline constexpr const char* kWitnessRejectReplayDuplicate = "ioav_witness_reject_replay_duplicate_total";
inline constexpr const char* kWitnessAccepted              = "ioav_witness_accepted_total";

// IDS counters
inline constexpr const char* kIdsReplayAttacks             = "ioav_ids_replay_attacks_total";

// Vehicle-side counters (IoavApp.cc TELEMETRY receive path)
inline constexpr const char* kTelemetryMissingSig          = "ioav_telemetry_missing_sig_total";
inline constexpr const char* kTelemetryL2Mismatch          = "ioav_telemetry_l2_mismatch_total";
inline constexpr const char* kTelemetryMalformedCert       = "ioav_telemetry_malformed_cert_total";
inline constexpr const char* kUnhandledException           = "ioav_unhandled_exception_total";

// Crypto-latency event-loop model (WP4)
//   ioav_crypto_packets_charged_total: cumulative count of
//     received WSMs that incurred a per-packet crypto-pipeline
//     charge against the RSU's processing budget.
//   ioav_crypto_queue_overflow_total: cumulative count of
//     packets whose queue wait exceeded SAE J2945/1 freshness
//     budget (cryptoQueueDropThreshold, default 50 ms).
inline constexpr const char* kCryptoPacketsChargedTotal    = "ioav_crypto_packets_charged_total";
inline constexpr const char* kCryptoQueueOverflowTotal     = "ioav_crypto_queue_overflow_total";

}  // namespace names
}  // namespace metrics
}  // namespace ioav
