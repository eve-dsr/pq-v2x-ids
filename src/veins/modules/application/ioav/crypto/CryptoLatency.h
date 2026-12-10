// crypto/CryptoLatency.h
// ----------------------------------------------------------------
// Per-operation cryptographic-processing latency budgets used by
// the OMNeT++ event-loop crypto-latency model (WP4 paper revision).
//
// Reference values are wall-clock timings measured on an ARM
// Cortex-A72 @ 1.5 GHz with OpenSSL 3.x and liboqs 0.9.x — the
// same hardware envelope that automotive-grade ECUs (NXP S32G,
// Qualcomm SA8155P infotainment+ADAS subsystems) expose at the
// Application Tile.  Numbers are reproduced (rounded) in the
// paper's "Cryptographic Operation Latency" table; this header
// is the single source of truth for the simulation model.
//
// Usage:
//   * Sender side: schedule sendDown() at simTime() +
//     V2X_TX_PIPELINE_S so the deferred dispatch reflects the
//     time spent encrypting + signing.
//   * Receiver side (Option A): a queue accountant on the RSU
//     charges V2X_RX_PIPELINE_S per received-and-authenticated
//     WSM, allowing measurement of cryptoQueueMaxWait and
//     cryptoQueueOverflows under high vehicle density.
//
// The cryptoLatencyEnabled / cryptoLatencyScale NED parameters
// gate the model at run-time so an ablation can compare modeled
// vs. zero-time crypto execution.
// ----------------------------------------------------------------

#ifndef IOAV_CRYPTO_LATENCY_H
#define IOAV_CRYPTO_LATENCY_H

namespace IoavCrypto {
namespace Latency {

// ── Per-primitive latencies (seconds) ──────────────────────────
inline constexpr double ECDSA_SIGN_S       = 305e-6;  // P-256/SHA-256
inline constexpr double ECDSA_VERIFY_S     = 605e-6;  // P-256/SHA-256
inline constexpr double AES_GCM_ENCRYPT_S  =   2e-6;  // 128-byte payload
inline constexpr double AES_GCM_DECRYPT_S  =   2e-6;  // 128-byte payload
inline constexpr double HKDF_SCHEDULE_S    = 120e-6;  // full TLS 1.3 schedule
inline constexpr double X25519_DERIVE_S    = 150e-6;  // ECDH derive
inline constexpr double MLKEM_ENCAPS_S     =  60e-6;  // ML-KEM-768 encapsulate
inline constexpr double MLKEM_DECAPS_S     =  70e-6;  // ML-KEM-768 decapsulate
inline constexpr double MAHAL_INSPECT_S    =   5e-6;  // 4D Mahalanobis + buffer push

// ── Aggregate pipeline budgets ─────────────────────────────────

// Sender side: AES-GCM encrypt + ECDSA sign on the outbound BSM.
// Order matches the IoavApp::signEncryptAndSend() and
// IoavApp::sendV2VEncrypted() call paths.
inline constexpr double V2X_TX_PIPELINE_S = AES_GCM_ENCRYPT_S
                                           + ECDSA_SIGN_S;       // ~307 us

// Receiver side: ECDSA verify + AES-GCM decrypt + Mahalanobis
// inspect on the inbound BSM.  The Mahalanobis cost is included
// here because it is on the per-packet hot path inside onWSM
// (NativeAIDefense::inspect).
inline constexpr double V2X_RX_PIPELINE_S = ECDSA_VERIFY_S
                                           + AES_GCM_DECRYPT_S
                                           + MAHAL_INSPECT_S;    // ~612 us

// Handshake one-shot: classical + post-quantum KEMs + HKDF +
// ECDSA sign of the proof-of-possession + ECDSA verify of the
// peer's PoP.  Used by handshake-initiation deferral.
inline constexpr double HANDSHAKE_PIPELINE_S = X25519_DERIVE_S
                                              + MLKEM_ENCAPS_S
                                              + MLKEM_DECAPS_S
                                              + HKDF_SCHEDULE_S
                                              + ECDSA_SIGN_S
                                              + ECDSA_VERIFY_S;  // ~1210 us

// ── SAE J2945/1 freshness bound (drop threshold) ───────────────
// Receiver-side queue waits exceeding this budget mark the BSM
// as effectively dropped (counted as cryptoQueueOverflows).
// Default mirrored in IoavRSUApp.ned but kept here as the
// canonical numeric reference.
inline constexpr double SAE_J2945_FRESHNESS_DROP_S = 0.05;  // 50 ms

}  // namespace Latency
}  // namespace IoavCrypto

#endif  // IOAV_CRYPTO_LATENCY_H
