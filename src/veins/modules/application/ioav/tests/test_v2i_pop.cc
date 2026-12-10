// ============================================================
// V2I CLIENT_HELLO proof-of-possession tests.
//
// Pin the security guarantee Phase 2 Step 0A added to the RSU
// CLIENT_HELLO handler: before issuing a CA-signed certificate,
// the RSU must verify the sender owns the ECDSA private key
// matching the pubkey it ships in the `certificate` field.
//
// Prior to this work the RSU at IoavRSUApp.cc:278 called
// `ca.issueCertificate(vid, vehEcdsaDer, ...)` with ZERO
// verification — an attacker sends `CLIENT_HELLO` claiming
// `vid="V0"` with their own ECDSA pubkey, the RSU obediently
// signs a cert binding "V0" to the attacker's key, and the
// attacker becomes indistinguishable from the legitimate V0 to
// every V2V peer. Symmetric to the V2V auth bypass closed in
// Phase 1.
//
// We test the pure-fields verifier `verifyClientHelloPopFields`
// directly so the test binary doesn't need to link the OMNeT++
// libomnetpp runtime. The wsm-taking wrapper is a one-line
// adapter that calls the pure verifier; if it ever drifts, the
// `HandshakeFields fromWsm()` function in HandshakeProtocolWsm.cc
// is the only place to look.
// ============================================================

#include "catch2/catch.hpp"
#include "crypto/CryptoEngine.h"
#include "crypto/OpenSslRaii.h"
#include "tls/HandshakeProtocol.h"

#include <openssl/evp.h>

#include <string>
#include <vector>

namespace {

// Build the canonical fields a vehicle ships in CLIENT_HELLO,
// then sign them with the vehicle's ECDSA private key, returning
// both the populated HandshakeFields and the raw vehEcdsaDer for
// the verifier to use.
struct V2IClientHelloFixture {
    std::string vid;
    EVP_PKEY* ecdsaKey = nullptr;
    std::vector<unsigned char> vehEcdsaDer;
    HandshakeProtocol::HandshakeFields fields;
    std::string handshakeSigB64;  // populated by sign() below

    ~V2IClientHelloFixture() { if (ecdsaKey) EVP_PKEY_free(ecdsaKey); }
    V2IClientHelloFixture(const V2IClientHelloFixture&) = delete;
    V2IClientHelloFixture& operator=(const V2IClientHelloFixture&) = delete;
    V2IClientHelloFixture() = default;

    void provision(const std::string& v) {
        vid = v;
        ecdsaKey = CryptoEngine::generateECDSAKeyPair();
        REQUIRE(ecdsaKey != nullptr);
        vehEcdsaDer = CryptoEngine::getECDSAPublicKeyDer(ecdsaKey);
        REQUIRE_FALSE(vehEcdsaDer.empty());

        // Populate the wire fields the way IoavApp's CLIENT_HELLO
        // builder would: x448Public is set, kyberPublic is empty
        // (Phase 2 Step 0B removed it), kyberCt is empty (Kyber
        // encapsulation hasn't happened yet at CLIENT_HELLO time).
        fields.senderVid       = vid;        // unused by pop verifier
        fields.peerVid         = "RSU";      // unused by pop verifier
        fields.certB64         = "";         // unused by pop verifier
        fields.caSigB64        = "";         // not yet enrolled
        fields.x448PubB64      = "VEH_X25519_PUB_PLACEHOLDER";
        fields.kyberPubB64     = "";         // Phase 2 Step 0B
        fields.kyberCtB64      = "";
    }

    // Sign the canonical CLIENT_HELLO sig input with our ECDSA
    // private key and store the base64 in fields.handshakeSigB64.
    // Mirrors what HandshakeProtocol::signAndAttach does on the
    // wsm side.
    void sign() {
        auto sigInput = HandshakeProtocol::buildSigInput(
                vid, /*peerVid=*/"RSU",
                fields.x448PubB64, fields.kyberPubB64, /*kyberCtB64=*/"",
                /*tlsStage=*/0);
        auto sig = CryptoEngine::signECDSA(ecdsaKey, sigInput);
        REQUIRE_FALSE(sig.empty());
        fields.handshakeSigB64 = CryptoEngine::base64Encode(sig);
    }
};

}  // namespace

// ──────────────────────────────────────────────────────────────
// Happy path: a correctly-signed CLIENT_HELLO from a vehicle that
// owns the priv key matching its claimed cert verifies cleanly.
// ──────────────────────────────────────────────────────────────
TEST_CASE("V2I POP: valid CLIENT_HELLO with correct signature passes",
          "[v2i][pop][happy]") {
    V2IClientHelloFixture fixture;
    fixture.provision("V0");
    fixture.sign();

    std::string reason;
    bool ok = HandshakeProtocol::verifyClientHelloPopFields(
            &cryptoProduction(), fixture.fields, fixture.vid,
            fixture.vehEcdsaDer, &reason);
    REQUIRE(ok);
    REQUIRE(reason == "ok");
}

// ──────────────────────────────────────────────────────────────
// ATTACK 1: tampered signature. Attacker captures a legitimate
// CLIENT_HELLO and flips one bit of the handshake signature.
// The RSU's verifier must reject — even a single-bit tamper
// invalidates ECDSA.
// ──────────────────────────────────────────────────────────────
TEST_CASE("V2I POP: tampered handshake signature is rejected",
          "[v2i][pop][attack][tamper]") {
    V2IClientHelloFixture fixture;
    fixture.provision("V1");
    fixture.sign();

    // Decode the base64 sig, flip a bit, re-encode.
    auto sig = CryptoEngine::base64Decode(fixture.fields.handshakeSigB64);
    REQUIRE(sig.size() > 5);
    sig[3] ^= 0x40;
    fixture.fields.handshakeSigB64 = CryptoEngine::base64Encode(sig);

    std::string reason;
    bool ok = HandshakeProtocol::verifyClientHelloPopFields(
            &cryptoProduction(), fixture.fields, fixture.vid,
            fixture.vehEcdsaDer, &reason);
    REQUIRE_FALSE(ok);
    REQUIRE(reason == "pop_sig_invalid");
}

// ──────────────────────────────────────────────────────────────
// ATTACK 2: pubkey/privkey mismatch. Attacker sends a legitimate
// vehicle's pubkey (e.g. captured from a previous handshake) but
// signs with their OWN ECDSA priv key. The verifier loads the
// claimed pubkey and the signature does not verify under it.
// ──────────────────────────────────────────────────────────────
TEST_CASE("V2I POP: pubkey/privkey mismatch is rejected",
          "[v2i][pop][attack][mismatch]") {
    V2IClientHelloFixture victim;
    victim.provision("V2");

    V2IClientHelloFixture attacker;
    attacker.provision("V2");  // attacker claims same vid

    // The attacker signs with HIS OWN priv key over the canonical
    // input that uses the SAME ephemeral fields as victim's.
    auto sigInput = HandshakeProtocol::buildSigInput(
            "V2", "RSU",
            victim.fields.x448PubB64, "", "", 0);
    auto attackerSig = CryptoEngine::signECDSA(attacker.ecdsaKey, sigInput);
    REQUIRE_FALSE(attackerSig.empty());

    // Construct the wire fields: victim's ephemeral pub, attacker's sig
    HandshakeProtocol::HandshakeFields f = victim.fields;
    f.handshakeSigB64 = CryptoEngine::base64Encode(attackerSig);

    // Verifier loads the VICTIM's pubkey (because the wire `cert`
    // field, which the RSU base64-decodes into `vehEcdsaDer`,
    // contains the victim's pubkey). Sig was made with attacker's
    // priv → must not verify under victim's pub.
    std::string reason;
    bool ok = HandshakeProtocol::verifyClientHelloPopFields(
            &cryptoProduction(), f, "V2", victim.vehEcdsaDer, &reason);
    REQUIRE_FALSE(ok);
    REQUIRE(reason == "pop_sig_invalid");
}

// ──────────────────────────────────────────────────────────────
// ATTACK 3: missing handshake signature entirely. The attacker
// builds a CLIENT_HELLO without the new POP field, hoping the
// RSU is lenient. The verifier rejects on missing field.
// ──────────────────────────────────────────────────────────────
TEST_CASE("V2I POP: missing handshakeSignature is rejected",
          "[v2i][pop][attack][missing]") {
    V2IClientHelloFixture fixture;
    fixture.provision("V3");
    // Deliberately do NOT call fixture.sign(); leave the field empty.

    std::string reason;
    bool ok = HandshakeProtocol::verifyClientHelloPopFields(
            &cryptoProduction(), fixture.fields, fixture.vid,
            fixture.vehEcdsaDer, &reason);
    REQUIRE_FALSE(ok);
    REQUIRE(reason == "no_handshake_sig");
}

// ──────────────────────────────────────────────────────────────
// ATTACK 4: replay across handshakes. Attacker captures a valid
// CLIENT_HELLO and replays it with a different x448 pub, hoping
// the signature still verifies on the swapped wire bytes. Since
// the signature covers x448PubB64, the verifier rejects.
// ──────────────────────────────────────────────────────────────
TEST_CASE("V2I POP: replay with swapped x448 pub is rejected",
          "[v2i][pop][attack][replay]") {
    V2IClientHelloFixture fixture;
    fixture.provision("V4");
    fixture.sign();

    // Swap the x448 pub for a different value AFTER signing.
    // The signature was bound to the original; the verifier
    // rebuilds the canonical input with the new value and sees
    // a mismatch.
    fixture.fields.x448PubB64 = "DIFFERENT_X25519_PUB";

    std::string reason;
    bool ok = HandshakeProtocol::verifyClientHelloPopFields(
            &cryptoProduction(), fixture.fields, fixture.vid,
            fixture.vehEcdsaDer, &reason);
    REQUIRE_FALSE(ok);
    REQUIRE(reason == "pop_sig_invalid");
}

// ──────────────────────────────────────────────────────────────
// ATTACK 5: stage byte tampering. Attacker takes a V2V_HELLO
// signature (stage=10) and replays it as a CLIENT_HELLO (stage=0).
// The signed input includes the stage byte, so the verifier
// rebuilds with stage=0 and the sig fails.
// ──────────────────────────────────────────────────────────────
TEST_CASE("V2I POP: V2V_HELLO signature replayed as CLIENT_HELLO is rejected",
          "[v2i][pop][attack][stage]") {
    V2IClientHelloFixture fixture;
    fixture.provision("V5");

    // Sign with stage=10 (V2V_HELLO) but ship as stage=0 (CLIENT_HELLO)
    auto sigInput10 = HandshakeProtocol::buildSigInput(
            "V5", "RSU", fixture.fields.x448PubB64, "", "", /*stage=*/10);
    auto sig10 = CryptoEngine::signECDSA(fixture.ecdsaKey, sigInput10);
    REQUIRE_FALSE(sig10.empty());
    fixture.fields.handshakeSigB64 = CryptoEngine::base64Encode(sig10);

    // verifyClientHelloPopFields hardcodes stage=0 in the rebuilt
    // canonical input, so the verifier sees a different byte
    // string than the signer used.
    std::string reason;
    bool ok = HandshakeProtocol::verifyClientHelloPopFields(
            &cryptoProduction(), fixture.fields, fixture.vid,
            fixture.vehEcdsaDer, &reason);
    REQUIRE_FALSE(ok);
    REQUIRE(reason == "pop_sig_invalid");
}

// ──────────────────────────────────────────────────────────────
// REGRESSION: empty kyberPublic on CLIENT_HELLO still verifies.
// Phase 2 Step 0B removed the dead `setKyberPublic` call from
// the vehicle CLIENT_HELLO builder. This test pins the contract
// that the verifier accepts an empty kyberPublic — i.e. nobody
// adds the read back without seeing this test fail.
// ──────────────────────────────────────────────────────────────
TEST_CASE("V2I POP: empty kyberPublic in CLIENT_HELLO still verifies",
          "[v2i][pop][regression][step0b]") {
    V2IClientHelloFixture fixture;
    fixture.provision("V6");
    REQUIRE(fixture.fields.kyberPubB64.empty());  // sanity
    fixture.sign();

    std::string reason;
    bool ok = HandshakeProtocol::verifyClientHelloPopFields(
            &cryptoProduction(), fixture.fields, fixture.vid,
            fixture.vehEcdsaDer, &reason);
    REQUIRE(ok);
}

// ──────────────────────────────────────────────────────────────
// REGRESSION: a CLIENT_HELLO that DID populate kyberPublic
// (e.g. a stale client running the pre-Step-0B code) still
// verifies as long as it signed over the same value. Backward
// compatibility — the verifier doesn't care whether the field
// is empty or populated, as long as the signature covers it.
// ──────────────────────────────────────────────────────────────
TEST_CASE("V2I POP: pre-Step-0B client with populated kyberPublic still verifies",
          "[v2i][pop][backcompat]") {
    V2IClientHelloFixture fixture;
    fixture.provision("V7");
    fixture.fields.kyberPubB64 = "LEGACY_KYBER_PUB_FROM_STALE_CLIENT";
    fixture.sign();

    std::string reason;
    bool ok = HandshakeProtocol::verifyClientHelloPopFields(
            &cryptoProduction(), fixture.fields, fixture.vid,
            fixture.vehEcdsaDer, &reason);
    REQUIRE(ok);
}

// ──────────────────────────────────────────────────────────────
// REGRESSION: empty vehEcdsaDer is rejected (defends against an
// uninitialised receiver state where base64Decode of an empty
// `cert` field returned an empty vector).
// ──────────────────────────────────────────────────────────────
TEST_CASE("V2I POP: empty vehEcdsaDer is rejected",
          "[v2i][pop][regression][edge]") {
    V2IClientHelloFixture fixture;
    fixture.provision("V8");
    fixture.sign();

    std::vector<unsigned char> emptyDer;

    std::string reason;
    bool ok = HandshakeProtocol::verifyClientHelloPopFields(
            &cryptoProduction(), fixture.fields, fixture.vid,
            emptyDer, &reason);
    REQUIRE_FALSE(ok);
    REQUIRE(reason == "no_cert");
}
