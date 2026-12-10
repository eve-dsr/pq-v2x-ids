#pragma once
// ============================================================
// bsmHeaderOf — public header of a secured BSM (revision R1-4).
//
// Builds CryptoEngine::serializeBsmHeader from the wire fields of
// a message: identity, sequence number, kinematics, the cleartext
// timestamp and the congestion claim. The sender signs it and
// binds it as AES-GCM associated data; RSUs and neighbouring
// vehicles rebuild it from the received message. Every call site
// uses this one function, so sender and receivers cannot disagree
// on which fields are protected.
//
// OMNeT++ build only (needs SecureQuicWSM_m.h); the unit tests
// exercise serializeBsmHeader directly.
// ============================================================

#include "veins/modules/application/ioav/crypto/CryptoEngine.h"
#include "veins/modules/application/ioav/messages/SecureQuicWSM_m.h"

#include <vector>

inline std::vector<unsigned char> bsmHeaderOf(const veins::SecureQuicWSM& w)
{
    return CryptoEngine::serializeBsmHeader(
            w.getVehicleId(), w.getPacketNumber(), w.getSpeed(), w.getAcceleration(),
            w.getHeading(), w.getPosx(), w.getPosy(), w.getTimestamp(),
            w.isFakeCongestion(), w.getCongestionRoad(), w.getClaimedSpeed());
}
