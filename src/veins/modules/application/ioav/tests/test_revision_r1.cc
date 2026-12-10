// ============================================================
// Revision tests.
//
//   * The public BSM header (kinematics, cleartext
//     timestamp, congestion claim) is covered by the ECDSA
//     signature and bound to AES-GCM as associated data.
//   * Every Layer-6 sub-check is evaluated independently
//     (the Mahalanobis score is computed even when the physics veto
//     fires), and statistical isolation needs N consecutive
//     anomalous packets.
// ============================================================

#include "catch2/catch.hpp"
#include "crypto/CryptoEngine.h"
#include "crypto/OpenSslRaii.h"
#include "IoavSecurity.h"
#include "IdsConfig.h"

#include <cmath>
#include <string>
#include <vector>

namespace {

std::vector<unsigned char> bytes(size_t n, unsigned char seed) {
    std::vector<unsigned char> v(n);
    for (size_t i = 0; i < n; ++i) v[i] = static_cast<unsigned char>(seed + 7 * i);
    return v;
}

// Benign trajectory: smooth speed around 14-15 m/s at 10 Hz.
void trainOnBenign(NativeAIDefense& ids, const std::string& vid, double& t, double& lastSpeed) {
    for (int i = 0; i < IdsConfig::ML_TRAINING_PACKETS + 100; ++i) {
        t += 0.1;
        lastSpeed = 14.5 + 0.5 * std::sin(i * 0.05);
        ids.inspectAll(vid, lastSpeed, t, /*trainable=*/true);
    }
}

}  // namespace

// ── AEAD with associated data ────────────────────────────────

TEST_CASE("AES-GCM AAD: empty AAD is byte-identical to the original API", "[revision][aead]") {
    const auto key = bytes(32, 1), iv = bytes(12, 9), pt = bytes(40, 3);
    auto legacy = CryptoEngine::aesGcmEncrypt(key, pt, 77, iv);
    auto noAad  = CryptoEngine::aesGcmEncryptAad(key, pt, {}, 77, iv);
    REQUIRE_FALSE(legacy.tag.empty());
    REQUIRE(legacy.ciphertext == noAad.ciphertext);
    REQUIRE(legacy.tag == noAad.tag);
    REQUIRE(legacy.iv == noAad.iv);
    REQUIRE(CryptoEngine::aesGcmDecryptAad(key, noAad, {}, 77, iv) == pt);
}

TEST_CASE("AES-GCM AAD: the header is authenticated; any change fails the tag", "[revision][aead]") {
    const auto key = bytes(32, 5), iv = bytes(12, 11);
    const auto header = CryptoEngine::serializeBsmHeader("V6", 42, 16.6, 0.0, 1.2, 1000.0, 2000.0);
    const auto pt = CryptoEngine::serializeTimestamp(46.25);
    auto ep = CryptoEngine::aesGcmEncryptAad(key, pt, header, 42, iv);
    REQUIRE(ep.ciphertext.size() == pt.size());

    // Correct header decrypts and yields the timestamp.
    auto dec = CryptoEngine::aesGcmDecryptAad(key, ep, header, 42, iv);
    double ts = 0.0;
    REQUIRE(CryptoEngine::deserializeTimestamp(dec, ts));
    REQUIRE(ts == Approx(46.25));

    // A modified speed in the header (e.g. 16.6 -> 3.0) fails.
    const auto forged = CryptoEngine::serializeBsmHeader("V6", 42, 3.0, 0.0, 1.2, 1000.0, 2000.0);
    REQUIRE(CryptoEngine::aesGcmDecryptAad(key, ep, forged, 42, iv).empty());
    // So does a different vehicle id, and dropping the AAD altogether.
    const auto otherVid = CryptoEngine::serializeBsmHeader("V1", 42, 16.6, 0.0, 1.2, 1000.0, 2000.0);
    REQUIRE(CryptoEngine::aesGcmDecryptAad(key, ep, otherVid, 42, iv).empty());
    REQUIRE(CryptoEngine::aesGcmDecrypt(key, ep, 42, iv).empty());
}

TEST_CASE("BSM timestamp encoding: round trip and size check", "[revision][aead]") {
    double ts = 0.0;
    REQUIRE(CryptoEngine::deserializeTimestamp(CryptoEngine::serializeTimestamp(123.5), ts));
    REQUIRE(ts == Approx(123.5));
    REQUIRE_FALSE(CryptoEngine::deserializeTimestamp(bytes(7, 0), ts));
    REQUIRE_FALSE(CryptoEngine::deserializeTimestamp(bytes(9, 0), ts));
}

TEST_CASE("BSM signature covers the public header, not only the ciphertext", "[revision][signature]") {
    IoavCrypto::EvpPkeyPtr key{ CryptoEngine::generateECDSAKeyPair() };
    REQUIRE(key);
    const auto pubDer = CryptoEngine::getECDSAPublicKeyDer(key.get());
    IoavCrypto::EvpPkeyPtr pub{ CryptoEngine::loadECDSAPublicKeyDer(pubDer) };
    REQUIRE(pub);

    const std::string ct = "Y3Q=", tag = "dGFn", iv = "aXY=";
    const auto header = CryptoEngine::serializeBsmHeader("V6", 42, 16.6, 0.0, 1.2, 1000.0, 2000.0);
    const auto sig = CryptoEngine::signECDSA(key.get(), CryptoEngine::bsmSignatureInput(header, ct, tag, iv, 42));
    REQUIRE_FALSE(sig.empty());

    REQUIRE(CryptoEngine::verifyECDSA(pub.get(), CryptoEngine::bsmSignatureInput(header, ct, tag, iv, 42), sig));

    // A neighbour reading a modified header (speed or position) must reject it.
    const auto slower = CryptoEngine::serializeBsmHeader("V6", 42, 3.0, 0.0, 1.2, 1000.0, 2000.0);
    REQUIRE_FALSE(CryptoEngine::verifyECDSA(pub.get(), CryptoEngine::bsmSignatureInput(slower, ct, tag, iv, 42), sig));
    const auto moved = CryptoEngine::serializeBsmHeader("V6", 42, 16.6, 0.0, 1.2, 1000.0, 2500.0);
    REQUIRE_FALSE(CryptoEngine::verifyECDSA(pub.get(), CryptoEngine::bsmSignatureInput(moved, ct, tag, iv, 42), sig));
    // And a different sequence number.
    REQUIRE_FALSE(CryptoEngine::verifyECDSA(pub.get(), CryptoEngine::bsmSignatureInput(header, ct, tag, iv, 43), sig));
}

TEST_CASE("BSM header: the congestion claim and the cleartext timestamp are protected too",
          "[revision][aead][signature]") {
    // Layer 5 acts on the claim (flag, road, claimed speed), so it
    // must be as tamper-evident as the kinematics.
    auto hdr = [](double wireTs, bool claim, const std::string& road, double claimed) {
        return CryptoEngine::serializeBsmHeader("V6", 42, 3.2, 0.0, 0.0, 0.0, 0.0,
                                                wireTs, claim, road, claimed);
    };
    const auto key = bytes(32, 5), iv = bytes(12, 11);
    const auto header = hdr(0.0, true, "313351521#1", 3.2);
    const auto pt = CryptoEngine::serializeTimestamp(46.25);
    auto ep = CryptoEngine::aesGcmEncryptAad(key, pt, header, 42, iv);
    REQUIRE(CryptoEngine::aesGcmDecryptAad(key, ep, header, 42, iv) == pt);
    // Another road, another claimed speed, a stripped claim, or a
    // cleartext timestamp added to the header all fail the tag.
    REQUIRE(CryptoEngine::aesGcmDecryptAad(key, ep, hdr(0.0, true, "313351521#0", 3.2), 42, iv).empty());
    REQUIRE(CryptoEngine::aesGcmDecryptAad(key, ep, hdr(0.0, true, "313351521#1", 12.0), 42, iv).empty());
    REQUIRE(CryptoEngine::aesGcmDecryptAad(key, ep, hdr(0.0, false, "313351521#1", 3.2), 42, iv).empty());
    REQUIRE(CryptoEngine::aesGcmDecryptAad(key, ep, hdr(46.25, true, "313351521#1", 3.2), 42, iv).empty());

    IoavCrypto::EvpPkeyPtr key2{ CryptoEngine::generateECDSAKeyPair() };
    REQUIRE(key2);
    IoavCrypto::EvpPkeyPtr pub{ CryptoEngine::loadECDSAPublicKeyDer(
            CryptoEngine::getECDSAPublicKeyDer(key2.get())) };
    REQUIRE(pub);
    const std::string ct = "Y3Q=", tag = "dGFn", ivB64 = "aXY=";

    // A signed benign BSM cannot be turned into a congestion report.
    const auto benign = hdr(0.0, false, "", 0.0);
    const auto sig = CryptoEngine::signECDSA(key2.get(),
            CryptoEngine::bsmSignatureInput(benign, ct, tag, ivB64, 42));
    REQUIRE(CryptoEngine::verifyECDSA(pub.get(),
            CryptoEngine::bsmSignatureInput(benign, ct, tag, ivB64, 42), sig));
    REQUIRE_FALSE(CryptoEngine::verifyECDSA(pub.get(),
            CryptoEngine::bsmSignatureInput(header, ct, tag, ivB64, 42), sig));

    // Before a session exists the timestamp travels in cleartext and
    // the signature covers it.
    const auto sigPre = CryptoEngine::signECDSA(key2.get(),
            CryptoEngine::bsmSignatureInput(hdr(10.0, false, "", 0.0), "", "", "", 7));
    REQUIRE(CryptoEngine::verifyECDSA(pub.get(),
            CryptoEngine::bsmSignatureInput(hdr(10.0, false, "", 0.0), "", "", "", 7), sigPre));
    REQUIRE_FALSE(CryptoEngine::verifyECDSA(pub.get(),
            CryptoEngine::bsmSignatureInput(hdr(13.0, false, "", 0.0), "", "", "", 7), sigPre));
}

// ── Independent Layer-6 sub-checks ───────────────────────────

TEST_CASE("inspectAll: the Mahalanobis score is computed even when the physics veto fires",
          "[revision][l6]") {
    NativeAIDefense ids;
    double t = 0.0, v = 0.0;
    trainOnBenign(ids, "V6", t, v);

    // Single-step fake claim: ~14.5 -> 3.0 m/s in 0.1 s (about 115 m/s^2).
    t += 0.1;
    const L6Result r = ids.inspectAll("V6", 3.0, t, /*trainable=*/true);
    REQUIRE(r.physicsViolation);
    REQUIRE(r.mlScored);
    REQUIRE(r.mahalScore > IdsConfig::ML_MAHAL_THRESHOLD);
    REQUIRE(r.mlAnomalous);
    // One anomalous packet never isolates on its own (streak 1 < 2).
    REQUIRE(r.mlStreak == 1);
    REQUIRE_FALSE(r.mlIsolate);
}

TEST_CASE("inspectAll: statistical isolation needs N consecutive anomalous packets",
          "[revision][l6]") {
    for (int required : {2, 3, 5}) {
        NativeAIDefense ids;
        ids.setMlIsolateStreak(required);
        double t = 0.0, v = 0.0;
        trainOnBenign(ids, "V3", t, v);

        // Physics-legal but statistically extreme braking: 0.9 m/s per
        // 100 ms (9 m/s^2) — below the 10 m/s^2 veto, far outside the
        // benign distribution.
        int isolatedAt = -1;
        for (int k = 1; k <= 8; ++k) {
            t += 0.1;
            v -= 0.9;
            const L6Result r = ids.inspectAll("V3", v, t, true);
            REQUIRE_FALSE(r.physicsViolation);
            REQUIRE(r.mlAnomalous);
            REQUIRE(r.mlStreak == k);
            if (r.mlIsolate && isolatedAt < 0) isolatedAt = k;
        }
        REQUIRE(isolatedAt == required);
    }
}

TEST_CASE("inspectAll: a clean packet resets the anomaly streak", "[revision][l6]") {
    NativeAIDefense ids;
    ids.setMlIsolateStreak(3);
    double t = 0.0, v = 0.0;
    trainOnBenign(ids, "V2", t, v);

    t += 0.1; v -= 0.9;
    REQUIRE(ids.inspectAll("V2", v, t, true).mlStreak == 1);
    t += 0.1; v -= 0.9;
    REQUIRE(ids.inspectAll("V2", v, t, true).mlStreak == 2);
    // Several smooth packets at constant speed: streak returns to zero.
    L6Result r;
    for (int k = 0; k < 5; ++k) { t += 0.1; r = ids.inspectAll("V2", v, t, true); }
    REQUIRE_FALSE(r.mlAnomalous);
    REQUIRE(r.mlStreak == 0);
    REQUIRE_FALSE(r.mlIsolate);
}

TEST_CASE("inspect(): the single-verdict wrapper keeps the submitted semantics", "[revision][l6]") {
    NativeAIDefense ids;
    double t = 0.0, v = 0.0;
    trainOnBenign(ids, "V6", t, v);
    t += 0.1;
    const Verdict verdict = ids.inspect("V6", 3.0, t, true);
    REQUIRE(verdict.label == "ISOLATE");
    REQUIRE(verdict.logCode == IdsConfig::LOG_PHYSICS_VETO);
    REQUIRE(ids.getLastMahalScore() == Approx(-1.0));
}

// ── The attacker's SELECT checks are reported ────────────────
#include "attacker/SmartCongestionAttacker.h"

TEST_CASE("SmartCongestionAttacker: SELECT report lists the scored candidates and the witness-free choice",
          "[revision][attacker]") {
    // Deterministic RNG; trust phase ends at 1 s, SELECT at 21 s.
    SmartCongestionAttacker atk([](double lo, double) { return lo; }, 1.0, 21.0);
    atk.onInit("V6");
    auto tick = [&](double t, const char* road, double x, double y) {
        TickContext ctx;
        ctx.now = t;
        ctx.currentRoad = road;
        ctx.position = { x, y };
        atk.onTick(ctx);
    };
    tick(0.0, "R1", 0.0, 0.0);        // passed 21 s before SELECT: outside the 8-20 s window
    tick(5.0, "R2", 100.0, 0.0);      // RECON starts; R2 passed 16 s before SELECT
    tick(8.0, "R3", 400.0, 0.0);      // R3 passed 13 s before SELECT
    // A fresh witness standing on R2 (within 100 m, seen 1 s before SELECT).
    VehicleObs w;
    w.posx = 105.0; w.posy = 0.0; w.speed = 15.0; w.lastSeen = 20.0;
    atk.onObserveVehicle("V2", w);
    tick(21.0, "R4", 700.0, 0.0);     // SELECT

    const auto& rep = atk.selectionReport();
    REQUIRE(rep.time == Approx(21.0));
    REQUIRE(rep.observedVehicles == 1);
    REQUIRE(rep.candidates.size() == 2);          // R2 and R3; R1 too old, R4 too recent
    REQUIRE_FALSE(rep.best.fellBack);
    REQUIRE(rep.chosenRoad == "R3");              // R2 loses 40 points for its witness
    for (const auto& c : rep.candidates) {
        if (c.road == "R2") { REQUIRE(c.witnesses == 1); REQUIRE(c.score == Approx(16.0 - 40.0)); }
        if (c.road == "R3") { REQUIRE(c.witnesses == 0); REQUIRE(c.score == Approx(13.0)); }
    }
    auto spec = atk.takeFakeMessage();
    REQUIRE(spec.has_value());
    REQUIRE(spec->roadId == "R3");
}
