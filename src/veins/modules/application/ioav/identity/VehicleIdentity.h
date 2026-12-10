#pragma once
// ============================================================
// VehicleIdentity — per-vehicle crypto identity.
//
// Phase 2 Step 1: pulls `myVid`, `myCertCaSignature`,
// `caPublicDer` out of IoavApp AND `ecdsaKey` / `ecdsaPublicDer`
// out of TlsSession into a single coherent class. These fields
// all share one lifecycle (set once at enrollment, read for the
// remainder of the simulation) but were scattered across two
// unrelated places, forcing every consumer to reach into both.
//
// TlsSession now holds only session state (handshake ephemeral
// pubs/privs, traffic keys, IVs). The per-identity ECDSA
// keypair moves here where it belongs.
//
// Consumers hold a `VehicleIdentity*` (non-owning) or embed one
// by value. The crypto backend is injected (not owned); the
// ECDSA key is owned via an RAII unique_ptr so the destructor
// releases it deterministically even if the owning IoavApp
// module is torn down mid-simulation.
//
// RISK NOTES:
//   - Declaration order matters: embed VehicleIdentity BEFORE
//     tlsSessionData in any class that holds both, so the
//     identity lives at least as long as any TlsSession that
//     reads its ECDSA key. Reverse order would let the key
//     free while a TlsSession still holds a raw pointer.
//   - The Checked API (CryptoEngine::generateECDSAKeyPairChecked)
//     is used internally so a keygen failure is a visible
//     error (via getLastCryptoError()), not a silent nullptr.
// ============================================================

#include "veins/modules/application/ioav/crypto/ICryptoEngine.h"
#include "veins/modules/application/ioav/crypto/OpenSslRaii.h"

#include <openssl/evp.h>

#include <cstdint>
#include <string>
#include <vector>

class VehicleIdentity {
public:
    VehicleIdentity() = default;
    ~VehicleIdentity() = default;  // EvpPkeyPtr destructor frees EVP_PKEY

    VehicleIdentity(const VehicleIdentity&)            = delete;
    VehicleIdentity& operator=(const VehicleIdentity&) = delete;
    VehicleIdentity(VehicleIdentity&&)                 = default;
    VehicleIdentity& operator=(VehicleIdentity&&)      = default;

    // Populate the identity. Generates a fresh ECDSA P-256
    // keypair via `crypto->generateECDSAKeyPair()`. Must be
    // called exactly once per instance, and BEFORE any other
    // method. On crypto failure the keypair is empty and
    // `ecdsaKey()` returns nullptr — callers can use
    // `IoavCrypto::getLastCryptoError()` to diagnose.
    //
    // `crypto` is non-owning; it must outlive this identity.
    //
    // Phase 3 Step 3: `l2Address` is the L2 MAC (LAddress::L2Type)
    // inherited from BaseApplLayer::myId. It's baked into the
    // identity so the vehicle can cross-check its own cert binding
    // and reject a cert that was issued for a different MAC.
    void initialize(ICryptoEngine* crypto, const std::string& vid, long l2Address = -1);

    // ── Read-only accessors ──
    const std::string& vid() const                        { return vid_; }
    EVP_PKEY* ecdsaKey() const                             { return ecdsaKey_.get(); }
    const std::vector<unsigned char>& ecdsaPublicDer() const { return ecdsaPublicDer_; }
    const std::vector<unsigned char>& caAttestation() const  { return caAttestation_; }
    const std::vector<unsigned char>& caPublicDer() const    { return caPublicDer_; }
    long     l2Address()      const { return l2Address_; }

    // ── Phase 3 cert state (re-emitted on every handshake) ──
    //
    // When the RSU issues this vehicle a certificate (SERVER_HELLO
    // path), we cache the window + L2 binding + SSP bitmask so
    // every outgoing V2V handshake can stamp them back onto the
    // wire unchanged. The receiver re-verifies the CA signature
    // over these exact bytes, so any mutation between RSU issuance
    // and V2V emission invalidates the signature.
    double   certValidFrom()  const { return certValidFrom_; }
    double   certValidUntil() const { return certValidUntil_; }
    uint32_t sspBitmask()     const { return sspBitmask_; }

    // ── Late-bound enrollment state (RSU → vehicle) ──
    //
    // Phase 2: two setters exist for backward-compatible call sites
    // that set the CA attestation and CA pubkey separately.
    //
    // Phase 3 Step 2: the preferred path is `setEnrollment(...)`
    // — a single setter that takes EVERY field the CA returned
    // at once, so callers cannot forget one. The old two setters
    // remain for the unit tests that populate state piecemeal.
    void setCaAttestation(std::vector<unsigned char> attestation) {
        caAttestation_ = std::move(attestation);
    }
    void setCaPublicDer(std::vector<unsigned char> der) {
        caPublicDer_ = std::move(der);
    }

    // Multi-arg setter: captures every CA-issued field atomically.
    // Used by IoavApp when it receives a SERVER_HELLO carrying the
    // full Phase 3 cert bundle (CA sig + validity window + L2
    // binding via constructor argument + SSP bitmask).
    void setEnrollment(std::vector<unsigned char> caAttestation,
                        std::vector<unsigned char> caPublic,
                        double   validFrom,
                        double   validUntil,
                        uint32_t sspBitmaskBits)
    {
        caAttestation_  = std::move(caAttestation);
        caPublicDer_    = std::move(caPublic);
        certValidFrom_  = validFrom;
        certValidUntil_ = validUntil;
        sspBitmask_     = sspBitmaskBits;
    }

    // True iff the RSU has issued this identity a CA-signed
    // attestation AND we've learned the CA's pubkey. Guards
    // the V2V handshake path (don't ship a V2V_HELLO before
    // enrollment because the recipient will reject it).
    bool isEnrolled() const {
        return !caAttestation_.empty() && !caPublicDer_.empty();
    }

private:
    std::string                vid_ = "UNKNOWN";
    IoavCrypto::EvpPkeyPtr      ecdsaKey_;          // RAII; owns the EVP_PKEY
    std::vector<unsigned char> ecdsaPublicDer_;
    std::vector<unsigned char> caAttestation_;      // myCertCaSignature
    std::vector<unsigned char> caPublicDer_;        // CA pubkey learned via SERVER_HELLO

    // Phase 3 Step 3: L2 MAC we'll bind into every outgoing
    // handshake. Default -1 matches the "unbound" sentinel in
    // the Certificate struct and is rejected by the verifier.
    long     l2Address_      = -1;

    // Phase 3 Step 2: cert validity window cached from SERVER_HELLO.
    // Both default to 0 so an un-enrolled vehicle can't accidentally
    // pass the verifier's window check (currentTime is never 0).
    double   certValidFrom_  = 0.0;
    double   certValidUntil_ = 0.0;

    // Phase 3 Step 5: SSP permissions bitmask — which message
    // classes this vehicle is authorized to emit. Default 0 means
    // "no permissions", so an un-enrolled vehicle's messages are
    // rejected by every SSP gate.
    uint32_t sspBitmask_     = 0;
};
