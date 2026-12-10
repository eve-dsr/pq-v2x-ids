// ============================================================
// VehicleIdentity.cc — implementation of `initialize()`.
//
// Everything else is header-inlined (pure accessors), so this
// .cc exists primarily to contain the one call that depends on
// CryptoEngine's OpenSSL-touching code. That keeps the header
// light (no CryptoEngine.h in the include surface) and stops
// every TU that sees VehicleIdentity.h from pulling in
// OpenSSL's 4-MB header tree.
// ============================================================

#include "VehicleIdentity.h"

#include "veins/modules/application/ioav/crypto/CryptoEngine.h"

void VehicleIdentity::initialize(ICryptoEngine* crypto, const std::string& vid, long l2Address)
{
    vid_        = vid;
    l2Address_  = l2Address;  // Phase 3 Step 3 — baked in at identity init

    // Use the Checked API so a keygen failure populates the
    // thread-local last-error slot via the CryptoResult layer
    // added in Phase 1 completion. Callers can then inspect
    // `IoavCrypto::getLastCryptoError()` to see exactly which
    // OpenSSL step blew up.
    auto keyResult = CryptoEngine::generateECDSAKeyPairChecked();
    if (!keyResult.hasValue()) {
        // Leave ecdsaKey_ default-constructed (null) and the
        // DER vector empty. ecdsaKey() returns nullptr; every
        // downstream consumer already guards on that path
        // because the sentinel return contract has been in
        // place since Phase 1.
        return;
    }

    ecdsaKey_       = std::move(keyResult).takeValue();
    ecdsaPublicDer_ = crypto->getECDSAPublicKeyDer(ecdsaKey_.get());
}
