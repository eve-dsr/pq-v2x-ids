#pragma once
// ============================================================
// HandshakeProtocol — shared wire-format helpers for the V2X
// handshake signature scheme. Both `IoavApp` (vehicle, V2V +
// the Phase 2 V2I CLIENT_HELLO POP signature) and `IoavRSUApp`
// (RSU, V2I POP verification) call into these.
//
// Phase 1 left these helpers as private members on IoavApp,
// which forced the RSU to either copy-paste the byte format or
// go without verification — the latter shipped, leaving the V2I
// auth bypass that this header closes. The single source of
// truth here means signer and verifier can never drift.
//
// All functions are `static`-style free functions in the
// HandshakeProtocol namespace; nothing here holds state.
// ============================================================

#include "veins/modules/application/ioav/crypto/ICryptoEngine.h"

#include <openssl/evp.h>

#include <cstdint>
#include <string>
#include <vector>

// Forward-declared so this header doesn't pull in
// SecureQuicWSM_m.h (which transitively requires libomnetpp).
// The unit-test build links the pure-fields verifiers below
// without ever materialising a SecureQuicWSM instance; the
// production build picks up the full message header via
// HandshakeProtocolWsm.cc.
namespace veins { class SecureQuicWSM; }

namespace HandshakeProtocol {

// ── Plain-data view of a handshake message ───────────────────
//
// All the fields the verifiers and signers care about, as plain
// strings. Production code populates this from a SecureQuicWSM*
// via `fromWsm()`; tests construct one directly so they don't
// need to link the OMNeT++ message base classes (cMessage et al)
// into the unit-test binary. The two paths share the same
// verifier core, so any drift between test and prod would have
// to be a manual mistake in the wsm-to-fields adapter.
//
// Phase 3: certValidFrom/certValidUntil/certL2Address/
// certSspBitmask were added so the receive path can re-validate
// the cert's expiry window, L2 binding, and SSP permissions in
// addition to the CA signature — see `verifyPeerHandshakeFields`
// below. All four are part of the CA signature input (see
// crypto/CertSigInput.h) so flipping any of them on the wire
// without touching `caSigB64` fails verification.
struct HandshakeFields {
    std::string senderVid;       // wsm->getVehicleId()
    std::string peerVid;         // wsm->getConnectionId()
    std::string certB64;         // wsm->getCertificate()
    std::string caSigB64;        // wsm->getCertCaSignature()
    std::string handshakeSigB64; // wsm->getHandshakeSignature()
    std::string x448PubB64;      // wsm->getX448Public()
    std::string kyberPubB64;     // wsm->getKyberPublic()
    std::string kyberCtB64;      // wsm->getKyberCiphertext()

    // Phase 3 additions — default 0 / -1 / 0 means "uninitialised"
    // which the verifier treats as a failure (cert_expired,
    // cert_l2_unbound, etc.) so tests cannot forget to set them.
    double   certValidFrom  = 0.0;
    double   certValidUntil = 0.0;
    long     certL2Address  = -1;
    uint32_t certSspBitmask = 0;

    // L2 address on the wire (`wsm->getSenderAddress()`). The
    // verifier cross-checks this against `certL2Address` after
    // the CA signature passes — a stolen cert from L2=A cannot
    // be used from L2=B even if every other field is pristine.
    long     wireL2Address  = -1;
};

// Adapter: copy every field a verifier needs out of an OMNeT++
// SecureQuicWSM* into a HandshakeFields struct. Defined in the
// .cc to avoid pulling the message header into pure-test TUs.
HandshakeFields fromWsm(veins::SecureQuicWSM* wsm);

// ── Canonical handshake-signing input ────────────────────────
//
// The byte string the handshake signature covers, computed
// IDENTICALLY by signer and verifier. Layout:
//   senderVid '|' peerVid '|' x448PubB64 '|' kyberPubB64 '|'
//   kyberCtB64 '|' (uint8 tlsStage)
//
// All transported-as-base64 strings are signed in their on-wire
// base64 form — that's lexically unambiguous and avoids a
// base64 decode on the signing path. The trailing tlsStage
// byte distinguishes V2V_HELLO (10) from V2V_KEY_REPLY (11)
// from CLIENT_HELLO (0) so a captured signature for one stage
// can't be replayed as another.
std::vector<unsigned char> buildSigInput(const std::string& senderVid,
                                          const std::string& peerVid,
                                          const std::string& x448PubB64,
                                          const std::string& kyberPubB64,
                                          const std::string& kyberCtB64,
                                          int tlsStage);

// ── V2V handshake verifier (pure-fields, unit-testable) ──────
//
// Four-step gate (ALL must pass). Phase 3 extended the original
// two-step gate with validity-window and L2-binding checks:
//
//   1. CA signature over the canonical cert-sig input
//      (`crypto/CertSigInput.h`) verifies under the receiver's
//      `caPublicDer`. The CA-signed bytes cover subjectId,
//      publicKeyDer, validFrom, validUntil, l2Address, and
//      sspBitmask so an attacker can't tamper with any of
//      those without invalidating the signature.
//
//   2. Cert validity window: `currentTime` must fall inside
//      `[f.certValidFrom, f.certValidUntil]` (inclusive).
//      Rejects expired or not-yet-valid certs — closes the
//      "stolen cert from yesterday still works" hole.
//
//   3. L2 binding: `f.wireL2Address` must equal
//      `f.certL2Address`. Rejects certs being used from a
//      different MAC than the one the CA bound them to.
//
//   4. Sender's own ECDSA signature over the canonical
//      `buildSigInput(...)` verifies under the now-attested
//      pubkey — proves possession of the matching priv key
//      AND binds the signature to THIS handshake's ephemeral
//      values (so a captured tuple can't be replayed with
//      swapped pubs).
//
// `currentTime` is injected by the caller (production reads
// `clock->now()`, tests pass a FakeClock value). This keeps the
// function clock-agnostic and unit-testable without OMNeT++.
//
// Returns false on any failure; on the false path, *reason
// (if non-null) holds one of:
//   "no_ca_pub"           — caPublicDer was empty
//   "missing_fields"      — certB64/caSigB64/handshakeSigB64 empty
//   "base64_decode_failed"— any of the above failed to decode
//   "ca_sig_invalid"      — CA signature did not verify
//   "cert_expired"        — currentTime outside validity window
//   "cert_l2_unbound"     — certL2Address < 0
//   "cert_l2_mismatch"    — wireL2Address != certL2Address
//   "handshake_sig_invalid" — peer's own signature failed
// so callers can route to a counter without parsing log lines.
bool verifyPeerHandshakeFields(ICryptoEngine* crypto,
                                const std::vector<unsigned char>& caPublicDer,
                                const HandshakeFields& f,
                                int tlsStage,
                                double currentTime,
                                std::string* reason = nullptr);

// Production wrapper: extracts fields from a SecureQuicWSM* and
// delegates to the pure-fields verifier above.
bool verifyPeerHandshake(ICryptoEngine* crypto,
                          const std::vector<unsigned char>& caPublicDer,
                          veins::SecureQuicWSM* wsm,
                          int tlsStage,
                          double currentTime,
                          std::string* reason = nullptr);

// ── V2I CLIENT_HELLO POP verifier (pure-fields) ──────────────
//
// One-step gate: the vehicle's own ECDSA signature over
// `buildSigInput(vid, "RSU", x448Pub, kyberPub, "", 0)` must
// verify under the pubkey it ships in the `certificate` field.
// Proves possession of the priv key matching the claimed
// pubkey — the RSU can then issue a CA cert for it without the
// impersonation hole.
//
// Note: this is POP only. It does NOT prove the vehicle has any
// claim to the `vid` it sent — that's enforced separately by
// the RSU's first-cert-wins lockout. Together they close the
// V2I auth bypass.
bool verifyClientHelloPopFields(ICryptoEngine* crypto,
                                 const HandshakeFields& f,
                                 const std::string& vid,
                                 const std::vector<unsigned char>& vehEcdsaDer,
                                 std::string* reason = nullptr);

// Production wrapper around the pure-fields version.
bool verifyClientHelloPop(ICryptoEngine* crypto,
                           veins::SecureQuicWSM* wsm,
                           const std::string& vid,
                           const std::vector<unsigned char>& vehEcdsaDer,
                           std::string* reason = nullptr);

// ── Sign-and-attach helper ───────────────────────────────────
//
// Builds the canonical sig input from the wsm's already-set
// ephemeral fields, signs it under `myEcdsaKey`, base64-encodes
// the signature + the CA attestation + the cert DER, and
// stores all three on the wsm. Caller MUST set the ephemeral
// fields (x448Public, kyberPublic, kyberCiphertext, vid,
// connectionId) BEFORE calling this — the signature covers the
// final wire values.
//
// `myCertCaSignature` may be empty: at CLIENT_HELLO time the
// vehicle hasn't enrolled yet, and the V2I POP path doesn't
// need it. V2V handshakes always have a non-empty attestation
// because the vehicle enrolled during V2I before initiating
// V2V.
//
// Phase 3: the cert validity window + L2 binding + SSP bitmask
// are written to the wsm alongside the CA signature so the
// receiver can re-validate all of them. At CLIENT_HELLO time
// the vehicle has no cert yet — caller passes validFrom=0,
// validUntil=0, l2Address=-1, sspBitmask=0; the V2I POP path
// ignores all four.
void signAndAttach(ICryptoEngine* crypto,
                    EVP_PKEY* myEcdsaKey,
                    const std::vector<unsigned char>& myCertCaSignature,
                    const std::vector<unsigned char>& myEcdsaPublicDer,
                    const std::string& myVid,
                    const std::string& peerVid,
                    int tlsStage,
                    double   myCertValidFrom,
                    double   myCertValidUntil,
                    long     myCertL2Address,
                    uint32_t myCertSspBitmask,
                    veins::SecureQuicWSM* outWsm);

// ── L2 binding helper ────────────────────────────────────────
//
// Returns true iff `wireL2 == certL2`. Also returns false if
// `certL2 < 0` (unbound — pre-Phase-3 cert). Used by the V2V
// receive path and the telemetry receive path so the two cannot
// drift. One-liner body lives in .cc for symmetry.
bool verifyL2Binding(long wireL2, long certL2);

// ── Transcript serialiser (Phase 3 Step 4) ───────────────────
//
// Emits the canonical byte layout for a single handshake message
// to be APPENDED to the running TLS transcript. Both sender and
// receiver feed the SAME bytes through the SAME function so the
// two transcripts match byte-for-byte even in the presence of
// wire-encoding ambiguities (string lengths, encoding of ints,
// etc.). RFC 8446 Finished verify_data is then computed over
// SHA-384(transcriptBuffer) under a "finished_key" HKDF-expanded
// from the handshake traffic key — see
// `TlsHybridEngine::computeFinishedVerify`.
//
// Layout (length-prefixed, host byte order, memcpy-safe, mirrors
// the `buildCaSigInput` pattern from crypto/CertSigInput.h):
//
//   uint8   tlsStage
//   uint16  senderVid.size()       + senderVid bytes
//   uint16  peerVid.size()         + peerVid bytes
//   uint16  certB64.size()         + certB64 bytes
//   uint16  caSigB64.size()        + caSigB64 bytes
//   uint16  handshakeSigB64.size() + handshakeSigB64 bytes
//   uint16  x448PubB64.size()      + x448PubB64 bytes
//   uint16  kyberPubB64.size()     + kyberPubB64 bytes
//   uint16  kyberCtB64.size()      + kyberCtB64 bytes
//   double  certValidFrom
//   double  certValidUntil
//   int64   certL2Address
//   uint32  certSspBitmask
//
// Note: `wireL2Address` is NOT part of the transcript because it
// is not attested by the CA and the attacker controls it on the
// wire. Including it would let an attacker force a transcript
// mismatch trivially. The L2 binding check fires separately
// inside verifyPeerHandshakeFields.
//
// ⚠ Do NOT change this layout in place. If a future field is
// added, mint a v2 helper and keep v1 for interop with peers
// still running the old sim binary.
std::vector<unsigned char> serializeForTranscript(int tlsStage,
                                                    const HandshakeFields& f);

}  // namespace HandshakeProtocol
