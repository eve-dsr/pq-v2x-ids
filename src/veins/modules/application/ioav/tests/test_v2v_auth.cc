// ============================================================
// V2V handshake authentication tests.
//
// These pin the security guarantee Phase 1's follow-up added to
// the V2V_HELLO / V2V_KEY_REPLY handlers: before touching any
// KEM state, a receiver must verify (a) the peer's cert is
// CA-signed, (b) the cert's validity window and L2 binding hold,
// and (c) the peer's own signature over the handshake payload
// binds to these specific ephemeral values.
//
// Prior to the Phase 1 work the V2V_HELLO handler did
// `trustedPeers.insert(peerVid)` with ZERO verification — anyone
// on the wire could claim any vid and be added to trust
// immediately. Every attack test in this file corresponds to an
// attack the production gate now rejects.
//
// Phase 3 Step 2/3/5: the production verifier was extended with
// cert-expiry, L2-binding, and SSP-bitmask gates. The tests in
// `test_cert_expiry.cc`, `test_l2_binding.cc`, and the witness
// tests cover those gates in isolation; this file stays focused
// on the original CA-sig + handshake-sig attack surface and
// configures every HandshakeFields so the expiry/L2 gates pass.
//
// We delegate to `HandshakeProtocol::verifyPeerHandshakeFields`
// directly rather than maintaining a local mirror. Previously
// the file carried a verbatim copy of the verifier; when Phase 3
// extended the CA-sig input layout (see `crypto/CertSigInput.h`)
// the copy drifted silently and the build broke. Going through
// the production function means any future drift is caught at
// the first test run.
// ============================================================

#include "catch2/catch.hpp"
#include "crypto/CryptoEngine.h"
#include "crypto/ICryptoEngine.h"
#include "crypto/OpenSslRaii.h"
#include "crypto/SimulatedCA.h"
#include "security/PsidSsp.h"
#include "tls/HandshakeProtocol.h"

#include <openssl/evp.h>

#include <cstdint>
#include <string>
#include <vector>

using HandshakeProtocol::HandshakeFields;

namespace {

// ── Test-wide constants ────────────────────────────────────
//
// Named constants rather than literals so the "why this number?"
// question has one answer per name, and so tweaking them in one
// place propagates everywhere.
constexpr double   kTestValidFrom  = 0.0;
constexpr double   kTestValidUntil = 1'000'000.0;     // 11.5 days — far beyond kTestNow
constexpr double   kTestNow        = 500.0;           // inside the window
constexpr long     kTestAliceL2    = 0x10;
constexpr long     kTestBobL2      = 0x20;
constexpr long     kTestCarolL2    = 0x30;
constexpr uint32_t kTestSsp        = ioav::security::SSP_DEFAULT_VEHICLE;

struct V2VIdentity {
    std::string                vid;
    EVP_PKEY*                  ecdsaKey = nullptr;
    std::vector<unsigned char> ecdsaPubDer;
    std::vector<unsigned char> certCaSignature;
    long                       l2Address  = -1;
    double                     validFrom  = 0.0;
    double                     validUntil = 0.0;
    uint32_t                   ssp        = 0;

    ~V2VIdentity() { if (ecdsaKey) EVP_PKEY_free(ecdsaKey); }
    V2VIdentity() = default;
    V2VIdentity(const V2VIdentity&) = delete;
    V2VIdentity& operator=(const V2VIdentity&) = delete;
};

// Stand up a CA-enrolled identity bound to a specific L2 MAC so
// the Phase 3 L2 binding check has a stable value to verify
// against.
void provisionIdentity(V2VIdentity& id,
                        const std::string& vid,
                        long l2Address,
                        SimulatedCA& ca)
{
    id.vid        = vid;
    id.l2Address  = l2Address;
    id.validFrom  = kTestValidFrom;
    id.validUntil = kTestValidUntil;
    id.ssp        = kTestSsp;

    id.ecdsaKey = CryptoEngine::generateECDSAKeyPair();
    REQUIRE(id.ecdsaKey != nullptr);
    id.ecdsaPubDer = CryptoEngine::getECDSAPublicKeyDer(id.ecdsaKey);

    auto cert = ca.issueCertificate(vid, id.ecdsaPubDer,
                                     kTestValidFrom, kTestValidUntil,
                                     l2Address, kTestSsp);
    id.certCaSignature = cert.caSignature;
}

// Build a signed HandshakeFields the way the production sender
// would: populates every Phase-3 field with the identity's own
// values, signs the canonical handshake input under the sender's
// ECDSA key, and returns the base64-encoded tuple ready for the
// verifier. Tests that want to mutate anything (attack vectors)
// mutate the returned struct before calling `verify()`.
HandshakeFields buildFields(const V2VIdentity& sender,
                             const std::string& peerVid,
                             const std::string& x448PubB64,
                             const std::string& kyberPubB64,
                             const std::string& kyberCtB64,
                             int tlsStage)
{
    HandshakeFields f;
    f.senderVid       = sender.vid;
    f.peerVid         = peerVid;
    f.certB64         = CryptoEngine::base64Encode(sender.ecdsaPubDer);
    f.caSigB64        = CryptoEngine::base64Encode(sender.certCaSignature);
    f.x448PubB64      = x448PubB64;
    f.kyberPubB64     = kyberPubB64;
    f.kyberCtB64      = kyberCtB64;
    f.certValidFrom   = sender.validFrom;
    f.certValidUntil  = sender.validUntil;
    f.certL2Address   = sender.l2Address;
    f.certSspBitmask  = sender.ssp;
    f.wireL2Address   = sender.l2Address;   // legit: wire L2 matches bound L2

    auto sigInput = HandshakeProtocol::buildSigInput(
            sender.vid, peerVid, x448PubB64, kyberPubB64, kyberCtB64, tlsStage);
    auto sig = CryptoEngine::signECDSA(sender.ecdsaKey, sigInput);
    REQUIRE_FALSE(sig.empty());
    f.handshakeSigB64 = CryptoEngine::base64Encode(sig);
    return f;
}

// Thin shim that forwards to the production verifier with a
// fixed "current time" inside the cert validity window, so
// tests don't have to care about the expiry gate (covered
// separately in test_cert_expiry.cc).
bool verify(const std::vector<unsigned char>& caPublicDer,
             const HandshakeFields& f,
             int tlsStage,
             std::string* reason = nullptr)
{
    return HandshakeProtocol::verifyPeerHandshakeFields(
            &cryptoProduction(), caPublicDer, f, tlsStage, kTestNow, reason);
}

}  // namespace

// ──────────────────────────────────────────────────────────────
// Happy path: a correctly-built V2V_HELLO from a CA-blessed peer
// passes the verification gate.
// ──────────────────────────────────────────────────────────────
TEST_CASE("V2V auth: valid CA-signed handshake passes verification",
          "[v2v][auth][happy]")
{
    SimulatedCA ca;
    V2VIdentity alice, bob;
    provisionIdentity(alice, "ALICE", kTestAliceL2, ca);
    provisionIdentity(bob,   "BOB",   kTestBobL2,   ca);

    auto f = buildFields(alice, bob.vid,
                          "ALICE_X25519_PUB", "ALICE_KYBER_PUB", /*kyberCt=*/"",
                          /*stage=*/10);
    std::string reason;
    REQUIRE(verify(ca.getCaPublicDer(), f, 10, &reason));
    REQUIRE(reason == "ok");
}

// ──────────────────────────────────────────────────────────────
// ATTACK 1: forged vid with attacker's own ECDSA key.
// The attacker generates its own ECDSA key and claims vid="ALICE"
// but has no CA signature over the canonical cert-sig input. The
// CA attestation step rejects.
// ──────────────────────────────────────────────────────────────
TEST_CASE("V2V auth: attacker with own ECDSA key cannot claim another vid",
          "[v2v][auth][attack][impersonation]")
{
    SimulatedCA ca;
    V2VIdentity bob;
    provisionIdentity(bob, "BOB", kTestBobL2, ca);

    // Attacker: has an ECDSA key but NO cert from the CA.
    IoavCrypto::EvpPkeyPtr attackerKey{ CryptoEngine::generateECDSAKeyPair() };
    auto attackerPubDer = CryptoEngine::getECDSAPublicKeyDer(attackerKey.get());

    // Attacker self-signs bogus "ca bytes" with their own key.
    // Any byte layout will do since the production verifier is
    // going to re-run buildCaSigInput under the receiver's CA
    // pubkey and see that the signature doesn't match.
    const std::string claimedVid = "ALICE";
    std::vector<unsigned char> forgedCaBytes;
    forgedCaBytes.insert(forgedCaBytes.end(), claimedVid.begin(), claimedVid.end());
    forgedCaBytes.insert(forgedCaBytes.end(), attackerPubDer.begin(), attackerPubDer.end());
    auto forgedCaSig = CryptoEngine::signECDSA(attackerKey.get(), forgedCaBytes);

    // Build a HandshakeFields claiming to be ALICE with the
    // attacker's pub + forged CA sig. Sign the handshake under
    // the attacker's priv (the test ONLY exercises the CA sig
    // failure — the handshake sig is incidentally consistent).
    HandshakeFields f;
    f.senderVid       = claimedVid;
    f.peerVid         = bob.vid;
    f.certB64         = CryptoEngine::base64Encode(attackerPubDer);
    f.caSigB64        = CryptoEngine::base64Encode(forgedCaSig);
    f.x448PubB64      = "ATTACKER_X25519";
    f.kyberPubB64     = "ATTACKER_KYBER";
    f.kyberCtB64      = "";
    f.certValidFrom   = kTestValidFrom;
    f.certValidUntil  = kTestValidUntil;
    f.certL2Address   = kTestAliceL2;
    f.certSspBitmask  = kTestSsp;
    f.wireL2Address   = kTestAliceL2;
    auto hsInput = HandshakeProtocol::buildSigInput(
            claimedVid, bob.vid, f.x448PubB64, f.kyberPubB64, "", 10);
    f.handshakeSigB64 = CryptoEngine::base64Encode(
            CryptoEngine::signECDSA(attackerKey.get(), hsInput));

    std::string reason;
    REQUIRE_FALSE(verify(ca.getCaPublicDer(), f, 10, &reason));
    REQUIRE(reason == "ca_sig_invalid");
}

// ──────────────────────────────────────────────────────────────
// ATTACK 2: cert swap. Attacker uses a legitimate cert (ALICE's
// real CA-signed cert) but signs the handshake with their OWN
// ECDSA key. The CA step passes (the cert is real) but the
// handshake-signature step fails because the attacker doesn't
// own ALICE's private key.
// ──────────────────────────────────────────────────────────────
TEST_CASE("V2V auth: attacker replaying a legit cert cannot forge the handshake signature",
          "[v2v][auth][attack][replay]")
{
    SimulatedCA ca;
    V2VIdentity alice, bob;
    provisionIdentity(alice, "ALICE", kTestAliceL2, ca);
    provisionIdentity(bob,   "BOB",   kTestBobL2,   ca);

    IoavCrypto::EvpPkeyPtr attackerKey{ CryptoEngine::generateECDSAKeyPair() };

    auto f = buildFields(alice, bob.vid,
                          "ATTACKER_EPHEMERAL_PUB", "ATTACKER_EPHEMERAL_KYBER", "",
                          /*stage=*/10);
    // Overwrite the handshake sig with one computed by the
    // attacker's key — everything else stays as ALICE's real
    // tuple, so the CA sig check passes but the hs sig fails.
    auto hsInput = HandshakeProtocol::buildSigInput(
            alice.vid, bob.vid,
            f.x448PubB64, f.kyberPubB64, f.kyberCtB64, /*stage=*/10);
    f.handshakeSigB64 = CryptoEngine::base64Encode(
            CryptoEngine::signECDSA(attackerKey.get(), hsInput));

    std::string reason;
    REQUIRE_FALSE(verify(ca.getCaPublicDer(), f, 10, &reason));
    REQUIRE(reason == "handshake_sig_invalid");
}

// ──────────────────────────────────────────────────────────────
// ATTACK 3: replay across handshakes. Attacker captures a legit
// (cert, caSig, x448Pub, kyberPub, handshakeSig) tuple from a
// previous ALICE→BOB handshake and replays it to CAROL. Since
// the signature includes peerVid ("BOB") baked in, CAROL rejects.
// ──────────────────────────────────────────────────────────────
TEST_CASE("V2V auth: captured tuple from one peer does not replay to another peer",
          "[v2v][auth][attack][cross-peer-replay]")
{
    SimulatedCA ca;
    V2VIdentity alice, bob, carol;
    provisionIdentity(alice, "ALICE", kTestAliceL2, ca);
    provisionIdentity(bob,   "BOB",   kTestBobL2,   ca);
    provisionIdentity(carol, "CAROL", kTestCarolL2, ca);

    // Legit ALICE → BOB handshake: the signature is computed over
    // peerVid="BOB" and baked into the HandshakeFields.
    auto aliceToBob = buildFields(alice, bob.vid,
                                    "ALICE_X25519", "ALICE_KYBER", "",
                                    /*stage=*/10);

    // CAROL receives what looks like an ALICE→CAROL handshake
    // using ALICE's real cert + CA sig + ephemeral pubs, but the
    // signature was computed against peerVid="BOB". The verifier
    // uses carol.vid in the signing input reconstruction, so
    // the sig fails.
    HandshakeFields replayed = aliceToBob;
    replayed.peerVid = carol.vid;   // naive attacker re-addresses the tuple

    std::string reason;
    REQUIRE_FALSE(verify(ca.getCaPublicDer(), replayed, 10, &reason));
    REQUIRE(reason == "handshake_sig_invalid");
}

// ──────────────────────────────────────────────────────────────
// ATTACK 4: replay across stages. Captured V2V_HELLO (stage 10)
// signature replayed into a V2V_KEY_REPLY (stage 11) slot is
// rejected because the stage byte is inside the signed input.
// ──────────────────────────────────────────────────────────────
TEST_CASE("V2V auth: stage byte is bound to the signature (V2V_HELLO sig cannot be reused as V2V_KEY_REPLY)",
          "[v2v][auth][attack][stage-confusion]")
{
    SimulatedCA ca;
    V2VIdentity alice, bob;
    provisionIdentity(alice, "ALICE", kTestAliceL2, ca);
    provisionIdentity(bob,   "BOB",   kTestBobL2,   ca);

    auto f10 = buildFields(alice, bob.vid, "X25", "KYB", "", /*stage=*/10);

    // BOB correctly accepts the stage=10 signature for a V2V_HELLO.
    std::string okReason;
    REQUIRE(verify(ca.getCaPublicDer(), f10, 10, &okReason));

    // But the SAME signature presented for stage=11 (V2V_KEY_REPLY)
    // is rejected — the verifier rebuilds the sig input with the
    // stage byte it expects, not what the attacker claimed.
    std::string badReason;
    REQUIRE_FALSE(verify(ca.getCaPublicDer(), f10, 11, &badReason));
    REQUIRE(badReason == "handshake_sig_invalid");
}

// ──────────────────────────────────────────────────────────────
// ATTACK 5: ephemeral-swap replay. Captured legit sig is replayed
// with different X25519/Kyber pubs. Signature must bind to the
// exact bytes the handler accepts.
// ──────────────────────────────────────────────────────────────
TEST_CASE("V2V auth: replaying a sig with swapped ephemeral public keys fails",
          "[v2v][auth][attack][ephemeral-swap]")
{
    SimulatedCA ca;
    V2VIdentity alice, bob;
    provisionIdentity(alice, "ALICE", kTestAliceL2, ca);
    provisionIdentity(bob,   "BOB",   kTestBobL2,   ca);

    auto orig = buildFields(alice, bob.vid, "ORIG_X", "ORIG_KY", "", 10);

    // Swap the X25519 pub — signature is over ORIG_X, verifier
    // rebuilds with SWAPPED_X, mismatch → reject.
    HandshakeFields xSwap = orig;
    xSwap.x448PubB64 = "SWAPPED_X";
    std::string xReason;
    REQUIRE_FALSE(verify(ca.getCaPublicDer(), xSwap, 10, &xReason));
    REQUIRE(xReason == "handshake_sig_invalid");

    // Same for the Kyber pub.
    HandshakeFields kySwap = orig;
    kySwap.kyberPubB64 = "SWAPPED_KY";
    std::string kyReason;
    REQUIRE_FALSE(verify(ca.getCaPublicDer(), kySwap, 10, &kyReason));
    REQUIRE(kyReason == "handshake_sig_invalid");
}

// ──────────────────────────────────────────────────────────────
// Edge: missing fields. An empty cert/caSig/hsSig must cause an
// early rejection, not a fall-through to crypto calls that
// receive empty buffers.
// ──────────────────────────────────────────────────────────────
TEST_CASE("V2V auth: missing cert field is rejected", "[v2v][auth][edge]")
{
    SimulatedCA ca;
    V2VIdentity alice, bob;
    provisionIdentity(alice, "ALICE", kTestAliceL2, ca);
    provisionIdentity(bob,   "BOB",   kTestBobL2,   ca);

    auto f = buildFields(alice, bob.vid, "X", "Y", "", 10);
    f.certB64.clear();

    std::string reason;
    REQUIRE_FALSE(verify(ca.getCaPublicDer(), f, 10, &reason));
    REQUIRE(reason == "missing_fields");
}

TEST_CASE("V2V auth: missing CA signature field is rejected", "[v2v][auth][edge]")
{
    SimulatedCA ca;
    V2VIdentity alice, bob;
    provisionIdentity(alice, "ALICE", kTestAliceL2, ca);
    provisionIdentity(bob,   "BOB",   kTestBobL2,   ca);

    auto f = buildFields(alice, bob.vid, "X", "Y", "", 10);
    f.caSigB64.clear();

    std::string reason;
    REQUIRE_FALSE(verify(ca.getCaPublicDer(), f, 10, &reason));
    REQUIRE(reason == "missing_fields");
}

TEST_CASE("V2V auth: missing handshake signature is rejected", "[v2v][auth][edge]")
{
    SimulatedCA ca;
    V2VIdentity alice, bob;
    provisionIdentity(alice, "ALICE", kTestAliceL2, ca);
    provisionIdentity(bob,   "BOB",   kTestBobL2,   ca);

    auto f = buildFields(alice, bob.vid, "X", "Y", "", 10);
    f.handshakeSigB64.clear();

    std::string reason;
    REQUIRE_FALSE(verify(ca.getCaPublicDer(), f, 10, &reason));
    REQUIRE(reason == "missing_fields");
}

TEST_CASE("V2V auth: no CA public key means every handshake is rejected",
          "[v2v][auth][edge]")
{
    SimulatedCA ca;
    V2VIdentity alice, bob;
    provisionIdentity(alice, "ALICE", kTestAliceL2, ca);
    provisionIdentity(bob,   "BOB",   kTestBobL2,   ca);

    auto f = buildFields(alice, bob.vid, "X", "Y", "", 10);

    // Receiver hasn't learned the CA pub yet → reject by construction.
    std::string reason;
    REQUIRE_FALSE(verify(/*caPublicDer=*/{}, f, 10, &reason));
    REQUIRE(reason == "no_ca_pub");
}

// ──────────────────────────────────────────────────────────────
// Canonicalisation pin: the handshake-sig input must be byte-
// stable across calls with the same arguments. Any drift in
// `HandshakeProtocol::buildSigInput` breaks both sender and
// verifier, so pinning it here flags the change early.
// ──────────────────────────────────────────────────────────────
TEST_CASE("V2V auth: signing input is canonicalised — same bytes produce same sig",
          "[v2v][auth][canonical]")
{
    auto a = HandshakeProtocol::buildSigInput("A", "B", "PX", "PK", "CT", 10);
    auto b = HandshakeProtocol::buildSigInput("A", "B", "PX", "PK", "CT", 10);
    REQUIRE(a == b);

    // Different senderVid → different bytes.
    auto c = HandshakeProtocol::buildSigInput("A2", "B", "PX", "PK", "CT", 10);
    REQUIRE(a != c);

    // Different peerVid → different bytes (cross-peer replay defense).
    auto d = HandshakeProtocol::buildSigInput("A", "B2", "PX", "PK", "CT", 10);
    REQUIRE(a != d);

    // Different stage → different bytes (stage-confusion defense).
    auto e = HandshakeProtocol::buildSigInput("A", "B", "PX", "PK", "CT", 11);
    REQUIRE(a != e);
}
