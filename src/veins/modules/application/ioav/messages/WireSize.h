#pragma once
// ============================================================
// wireBytes — size of a SecureQuicWSM on the air (revision:
// frame sizes).
//
// Veins gives a data frame `dataLengthBits` (1,024 bit by
// default) whatever it carries, so before this revision every
// secured BSM, handshake message and alert occupied the same
// airtime. The applications now set each frame's length from
// this count just before it reaches the MAC (sendDown /
// sendDelayedDown in IoavApp and IoavRSUApp).
//
// The count follows the per-field wire cost of the paper's
// message-size table: text and Base64 fields at their
// transmitted length, numeric fields at their binary size.
// This header has no OMNeT++ dependency, so the unit tests can
// exercise it; WireSizeOf.h fills WireFields from a message.
// ============================================================

#include <cstddef>
#include <vector>

namespace ioav {

struct WireFields {
    // BSM-type messages (TELEMETRY, V2V_SECURE, CLEARANCE_REPORT):
    // the public header exactly as bsmHeaderOf serializes it
    // (identity, sequence number, kinematics, cleartext timestamp,
    // congestion claim). 0 for every other message.
    std::size_t bsmHeaderBytes = 0;
    // Counted separately only when there is no BSM header, which
    // already contains them.
    std::size_t vehicleIdBytes = 0;
    std::size_t congestionRoadBytes = 0;
    // Every other non-empty string field: keys, ciphertexts, GCM
    // tag and IV, signatures, certificates, road ids.
    std::vector<std::size_t> otherStrings;
    bool hasCertificate = false;
    bool isClearanceReport = false;
};

inline constexpr std::size_t kTypeAndFlagsBytes    = 4;   // message type, TLS stage, flags
inline constexpr std::size_t kSenderAddressBytes   = 8;
inline constexpr std::size_t kSeqAndTimestampBytes = 16;  // without a BSM header
inline constexpr std::size_t kCertMetadataBytes    = 28;  // validity window 16, L2 binding 8, SSP bitmask 4
inline constexpr std::size_t kWitnessFieldsBytes   = 16;  // pass time and nonce

inline std::size_t wireBytes(const WireFields& f)
{
    std::size_t n = kTypeAndFlagsBytes + kSenderAddressBytes;
    if (f.bsmHeaderBytes > 0) n += f.bsmHeaderBytes;
    else n += f.vehicleIdBytes + kSeqAndTimestampBytes + f.congestionRoadBytes;
    for (std::size_t s : f.otherStrings) n += s;
    if (f.hasCertificate) n += kCertMetadataBytes;
    if (f.isClearanceReport) n += kWitnessFieldsBytes;
    return n;
}

} // namespace ioav
