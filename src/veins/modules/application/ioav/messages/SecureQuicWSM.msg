import veins.modules.messages.BaseFrame1609_4;
namespace veins;

cplusplus {{
#include "veins/modules/messages/BaseFrame1609_4_m.h"
}}

packet SecureQuicWSM extends BaseFrame1609_4 {
    // Veins 6.0 addressing
    long senderAddress;

    // Identity & Handshake
    string vehicleId;
    string connectionId;    // HMAC tag (legacy, kept for TLS_FINISHED proof)
    bool isHandshake = false;
    int tlsStage = 0;       // 0: ClientHello  1: ServerHello  2: Finished

    // PQ-TLS Hybrid Keys (base64-encoded raw bytes)
    string x448Public;       // X25519 public key (base64)
    string kyberPublic;      // Kyber-768 / ML-KEM-768 public key (base64)
    string kyberCiphertext;  // Kyber-768 / ML-KEM-768 KEM ciphertext (base64) — client→server in CLIENT_FINISHED

    // QUIC & Telemetry (cleartext fields for IDS — also inside encrypted payload)
    bool isDatagram = false;
    uint64 packetNumber = 0;
    double speed;
    double acceleration;
    double heading;
    double gap;

    // Coordinates for AI IDS
    double posx;
    double posy;

    // AES-256-GCM Encrypted Payload (base64-encoded)
    string encryptedPayload;   // AES-256-GCM ciphertext of serialized telemetry
    string gcmTag;             // 16-byte GCM authentication tag (base64)
    string gcmIV;              // 12-byte nonce / IV (base64)

    // ECDSA P-256 Digital Signature (base64-encoded)
    string ecdsaSignature;     // Signature over (encryptedPayload || gcmTag || gcmIV || packetNumber)
    string certificate;        // Sender's ECDSA public key (base64 DER)

    // CA-issued attestation of (vehicleId || certificate). Verifies
    // the sender's ECDSA pubkey belongs to the claimed vid. Without
    // this field, an attacker could impersonate any vid in V2V_HELLO
    // by attaching their own ECDSA pubkey — the cert chain back to
    // the RSU's CA was missing in Phase 1. See IoavApp::verifyPeerCert.
    //
    // Phase 3 Step 2/3/5: the CA signature input now covers the
    // validity window, the bound L2 address, and the SSP bitmask
    // below. Changing any of these fields on the wire without
    // re-signing the cert causes verifyCertificate to fail.
    string certCaSignature;

    // Cert validity window (Phase 3 Step 2). Both peers check
    //   clock->now() ∈ [certValidFrom, certValidUntil]
    // before trusting the cert. Covered by the CA signature so
    // an attacker cannot extend their own stolen cert.
    double certValidFrom  = 0;
    double certValidUntil = 0;

    // Cert-bound L2 address (Phase 3 Step 3). The receiver checks
    //   wsm->getSenderAddress() == certL2Address
    // so a stolen cert cannot be used from a different MAC. Covered
    // by the CA signature. Default -1 means "unbound" which the
    // handshake verifier treats as an authorization failure.
    long certL2Address = -1;

    // IEEE 1609.2 Service-Specific Permissions bitmask (Phase 3
    // Step 5). The RSU checks the SSP_WITNESS_REPORT bit before
    // accepting a clearance report, the SSP_TELEMETRY_SEND bit
    // before accepting a beacon, etc. Covered by the CA signature
    // so an attacker cannot escalate their own permissions.
    uint32 certSspBitmask = 0;

    // Sender's ECDSA signature over (vid || connectionId || x448Public
    // || kyberPublic || kyberCiphertext || tlsStage). Proves the
    // sender owns the ECDSA private key matching `certificate`, and
    // binds the signature to *this* handshake's ephemeral values so
    // a captured (cert, caSignature) tuple can't be replayed with
    // swapped pubs. Computed before sendDown and verified before
    // any KEM work begins on the receive side.
    string handshakeSignature;

    // Dual-purpose field
    string migrateToRsu;
    string blockedRoad;

    // Attack message fields
    bool isFakeCongestion = false;
    bool isFakeBraking = false;
    string congestionRoad;
    double claimedSpeed;
    double timestamp;

    // Geographic verification (RSU → vehicles → RSU)
    bool   isVerifyRequest   = false;
    bool   isClearanceReport = false;
    string verifyRoad        = "";
    double passTime          = 0;

    // Phase 3 Step 5: witness report authentication. The vehicle
    // signs the canonical bytes of (vid, verifyRoad, passTime,
    // timestamp, witnessNonce) under its ECDSA key; the RSU
    // verifies with the peer cert pubkey *after* checking cert
    // validity (Step 2), L2 binding (Step 3), and SSP bitmask
    // (this step). `witnessNonce` is a random 64-bit value that
    // feeds into the replay window (Step 6) so a recorded legit
    // clearance cannot be replayed verbatim.
    // Phase 6: widened from uint32 to uint64 to eliminate
    // birthday-bound collision risk at fleet scale (>10k vehicles).
    string witnessSignature  = "";
    uint64 witnessNonce      = 0;
}
