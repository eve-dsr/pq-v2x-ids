#pragma once
// ============================================================
// PsidSsp.h — IEEE 1609.2 PSID / SSP authorization constants.
//
// Phase 3 Step 5: witness-report authentication.
//
// IEEE 1609.2 splits authorization into two concepts:
//
//   PSID (Provider Service Identifier) — the application domain
//       the cert is valid for. All V2X safety traffic in this
//       sim uses a single PSID (`PSID_V2X_SAFETY`). Real V2X
//       stacks allocate PSIDs per service class (BSM = 0x20,
//       SPAT/MAP = 0x8002, etc.).
//
//   SSP (Service-Specific Permissions) — a per-cert bitmask
//       describing which *message types within the PSID* the
//       holder is allowed to emit. The receiving side checks
//       the bit(s) relevant to the message class before
//       accepting it.
//
// This sim's CA (SimulatedCA) covers the SSP bitmask inside the
// cert's CA signature input, so an attacker cannot flip bits on
// the wire to escalate their own permissions. See
// SimulatedCA.cc::buildCaSigInput.
//
// The bitmask lives in `Certificate::sspBitmask` and travels on
// the wire as `SecureQuicWSM::certSspBitmask`. The wire copy is
// the one readers use for authorization checks — if it ever
// drifts from the in-memory cert the CA verify step catches it.
// ============================================================

#include <cstdint>

namespace ioav {
namespace security {

// ── PSID ────────────────────────────────────────────────────
//
// Single application domain covering BSM + V2V handshake +
// witness reports + congestion alerts. Real V2X stacks split
// this across multiple PSIDs; we use one constant for the sim.
// Value 0x20 matches the BSM (Basic Safety Message) PSID in
// IEEE 1609.2 Annex C so anyone familiar with the standard can
// read the constant at a glance.
constexpr uint32_t PSID_V2X_SAFETY = 0x20;

// ── SSP bitmask bits ────────────────────────────────────────
//
// Each bit grants the cert holder the right to emit one class
// of V2X message. The receiver checks the bit(s) relevant to
// the message before accepting it. Ordering is stable — bits
// are never renumbered once shipped.
constexpr uint32_t SSP_TELEMETRY_SEND   = 1u << 0;  // beacon telemetry
constexpr uint32_t SSP_V2V_HANDSHAKE    = 1u << 1;  // initiate V2V session
constexpr uint32_t SSP_WITNESS_REPORT   = 1u << 2;  // geo-witness clearance
constexpr uint32_t SSP_CONGESTION_ALERT = 1u << 3;  // broadcast congestion
constexpr uint32_t SSP_EMERGENCY_BRAKE  = 1u << 4;  // reserved — default-deny

// Default bitmask issued by the CA to every legitimate vehicle
// at enrollment time. SSP_CONGESTION_ALERT and SSP_EMERGENCY_BRAKE
// are withheld by default because only the RSU and emergency
// vehicles should emit those classes. A vehicle that sends an
// alert without the bit set is treated as an attacker.
//
// The .ned parameter `IoavRSUApp.defaultSspBitmask` overrides this
// value, so test scenarios can tighten or loosen the default
// without touching code.
constexpr uint32_t SSP_DEFAULT_VEHICLE =
    SSP_TELEMETRY_SEND | SSP_V2V_HANDSHAKE | SSP_WITNESS_REPORT;

// ── Authorization helper ────────────────────────────────────
//
// Returns true iff the cert's SSP bitmask grants *every* bit
// in `required`. This is the only function callers should use
// — a raw `ssp & required` compare is easy to get wrong when
// required has multiple bits and the caller wants "all" rather
// than "any".
//
// Example:
//   if (!hasPermission(cert.sspBitmask, SSP_WITNESS_REPORT)) {
//       reject();  // vehicle cannot emit clearance reports
//   }
inline bool hasPermission(uint32_t ssp, uint32_t required) noexcept
{
    return (ssp & required) == required;
}

}  // namespace security
}  // namespace ioav
