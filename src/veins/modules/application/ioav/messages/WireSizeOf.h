#pragma once
// ============================================================
// wireBytesOf — WireSize.h's count for a SecureQuicWSM.
//
// OMNeT++ build only (needs SecureQuicWSM_m.h); the unit tests
// exercise ioav::wireBytes directly.
// ============================================================

#include "veins/modules/application/ioav/messages/WireSize.h"
#include "veins/modules/application/ioav/security/BsmHeader.h"

#include <cstring>

inline bool carriesBsmHeader(const veins::SecureQuicWSM& w)
{
    const char* n = w.getName();
    return !w.isHandshake() && (std::strcmp(n, "TELEMETRY") == 0 || std::strcmp(n, "V2V_SECURE") == 0 ||
                                std::strcmp(n, "CLEARANCE_REPORT") == 0);
}

inline std::size_t wireBytesOf(const veins::SecureQuicWSM& w)
{
    ioav::WireFields f;
    if (carriesBsmHeader(w)) {
        f.bsmHeaderBytes = bsmHeaderOf(w).size();
    }
    else {
        f.vehicleIdBytes = std::strlen(w.getVehicleId());
        f.congestionRoadBytes = std::strlen(w.getCongestionRoad());
    }
    for (const char* s : {w.getConnectionId(), w.getX448Public(), w.getKyberPublic(), w.getKyberCiphertext(),
                          w.getEncryptedPayload(), w.getGcmTag(), w.getGcmIV(), w.getEcdsaSignature(),
                          w.getCertificate(), w.getCertCaSignature(), w.getHandshakeSignature(),
                          w.getMigrateToRsu(), w.getBlockedRoad(), w.getVerifyRoad(), w.getWitnessSignature()}) {
        if (s && *s) f.otherStrings.push_back(std::strlen(s));
    }
    f.hasCertificate = w.getCertificate()[0] != '\0';
    f.isClearanceReport = w.isClearanceReport();
    return ioav::wireBytes(f);
}
