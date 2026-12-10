// ============================================================
// Phase 3 Step 4 — TLS 1.3 Finished transcript hashing tests.
//
// These cases pin the SHA-384 primitives and the upgraded
// `TlsHybridEngine::computeFinishedVerify` / `verifyFinished`
// against:
//   • Published FIPS 180-4 / RFC 4231 KATs (sha384, hmacSha384)
//   • Round-trip of hkdfExpandLabelSha384 ("finished" label)
//   • Deterministic non-zero output on an empty transcript
//   • Single-byte diffusion across the transcript (the attack
//     that Phase 3 closes — Phase 1's fixed-label Finished would
//     have passed this test with identical tags, the transcript
//     upgrade guarantees it never can again)
//   • Two peers with matching hsKey + matching transcript agree
//   • Two peers with matching hsKey but different transcripts
//     disagree — this is the "ephemeral/cert/Kyber swap" hole
//     the transcript closes
//   • verifyFinished rejects a single-byte-flipped tag under
//     a constant-time compare (CRYPTO_memcmp negative path)
//
// None of these cases need OMNeT++ — they all run inside the
// pure C++17 + Catch2 binary against the production CryptoEngine
// statics (and through TlsHybridEngine with the default
// cryptoProduction() adapter). Failure injection via MockCrypto
// is out of scope here; test_crypto_engine.cc already exercises
// the OpenSSL error paths for sha384/hmacSha384.
// ============================================================

#include "catch2/catch.hpp"

#include "crypto/CryptoEngine.h"
#include "crypto/ICryptoEngine.h"
#include "tls/TlsHybridEngine.h"

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace {

// Reuse a single production engine instance. Every call is
// stateless so it can be shared across test cases without worry.
ICryptoEngine* engine() { return &cryptoProduction(); }

// Hex helper — turn an arbitrary vector into a lowercase hex
// string so expected KATs read naturally from the RFC.
std::string toHex(const std::vector<unsigned char>& v) {
    static const char* kDigits = "0123456789abcdef";
    std::string out;
    out.reserve(v.size() * 2);
    for (auto b : v) {
        out.push_back(kDigits[(b >> 4) & 0xF]);
        out.push_back(kDigits[b & 0xF]);
    }
    return out;
}

// Build a 48-byte "handshake key" with a deterministic pattern
// so every test gets the same bytes without touching the RNG.
// The first byte is a salt so different tests can produce
// non-colliding hsKey vectors without needing explicit asserts
// on them.
std::vector<unsigned char> makeHsKey(unsigned char salt) {
    std::vector<unsigned char> k(48);
    for (size_t i = 0; i < k.size(); ++i) {
        k[i] = static_cast<unsigned char>((salt + i * 7) & 0xFF);
    }
    return k;
}

}  // namespace


// ── Case 1: SHA-384 KAT ("abc" from FIPS 180-4) ─────────────
//
// FIPS 180-4 §6.2.2 example: SHA-384("abc") =
//   cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed
//   8086072ba1e7cc2358baeca134c825a7
TEST_CASE("SHA-384 KAT: FIPS 180-4 \"abc\"",
          "[transcript][sha384][kat]")
{
    const std::string msg = "abc";
    std::vector<unsigned char> input(msg.begin(), msg.end());
    auto digest = engine()->sha384(input);
    REQUIRE(digest.size() == 48);
    REQUIRE(toHex(digest) ==
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
            "8086072ba1e7cc2358baeca134c825a7");
}

// ── Case 2: HMAC-SHA384 KAT (RFC 4231 test case 1) ──────────
//
// Key  = 0x0b * 20 bytes
// Data = "Hi There"  (8 bytes)
// PRF  = HMAC-SHA-384
// Expected (RFC 4231 §4.2):
//   afd03944d84895626b0825f4ab46907f
//   15f9dadbe4101ec682aa034c7cebc59c
//   faea9ea9076ede7f4af152e8b2fa9cb6
TEST_CASE("HMAC-SHA384 KAT: RFC 4231 test case 1",
          "[transcript][hmac-sha384][kat]")
{
    std::vector<unsigned char> key(20, 0x0b);
    std::string data = "Hi There";
    std::vector<unsigned char> dataBytes(data.begin(), data.end());
    auto mac = engine()->hmacSha384(key, dataBytes);
    REQUIRE(mac.size() == 48);
    REQUIRE(toHex(mac) ==
            "afd03944d84895626b0825f4ab46907f"
            "15f9dadbe4101ec682aa034c7cebc59c"
            "faea9ea9076ede7f4af152e8b2fa9cb6");
}

// ── Case 3: HKDF-Expand-Label "finished" round-trip ─────────
//
// Asserts only that the HkdfLabel pipeline produces the
// requested length, is non-zero, and is stable across calls.
// The exact bytes are implementation-dependent (they depend on
// the HkdfLabel layout, which is covered in test_hkdf.cc for
// the SHA-256 path); here we're pinning the SHA-384 variant
// behaves consistently.
TEST_CASE("hkdfExpandLabelSha384: \"finished\" label produces stable 48-byte output",
          "[transcript][hkdf-sha384][finished]")
{
    std::vector<unsigned char> secret(48, 0x42);
    auto a = engine()->hkdfExpandLabelSha384(secret, "finished", 48);
    auto b = engine()->hkdfExpandLabelSha384(secret, "finished", 48);

    REQUIRE(a.size() == 48);
    REQUIRE(b.size() == 48);
    REQUIRE(a == b);  // deterministic under the same inputs

    // And the output is not the all-zero vector — that would be
    // a smoking-gun failure mode for an OpenSSL HMAC wiring bug.
    std::vector<unsigned char> zeros(48, 0x00);
    REQUIRE(a != zeros);

    // Changing the label produces a different output — sanity
    // check that the HkdfLabel bytes actually flow through.
    auto other = engine()->hkdfExpandLabelSha384(secret, "derived", 48);
    REQUIRE(other.size() == 48);
    REQUIRE(a != other);
}

// ── Case 4: Empty transcript → deterministic non-zero tag ───
//
// An empty transcript is legitimate on a fresh handshake (before
// any message has been appended). The Finished tag must still
// compute to a stable non-zero value so that a peer receiving
// this tag can verify it deterministically.
TEST_CASE("computeFinishedVerify: empty transcript yields stable non-zero tag",
          "[transcript][finished][empty]")
{
    TlsHybridEngine tls;  // default-ctor picks up cryptoProduction()
    auto hsKey = makeHsKey(0x11);
    std::vector<unsigned char> emptyTranscript;

    auto tag1 = tls.computeFinishedVerify(hsKey, emptyTranscript);
    auto tag2 = tls.computeFinishedVerify(hsKey, emptyTranscript);

    REQUIRE(tag1.size() == 48);
    REQUIRE(tag1 == tag2);

    // Not all-zero — would indicate hmacSha384 short-circuited.
    std::vector<unsigned char> zeros(48, 0x00);
    REQUIRE(tag1 != zeros);
}

// ── Case 5: Single-byte diffusion across the transcript ─────
//
// Flipping ONE byte anywhere in the transcript must flip at
// least one byte in the verify_data — ideally many bytes. This
// is the defining property of a cryptographic hash + MAC and
// the test that would have pinned Phase 1's FIXED-LABEL bug
// (where computeFinishedVerify didn't see the transcript at all,
// so no input mutation could produce a different tag).
TEST_CASE("computeFinishedVerify: one-byte transcript change changes tag",
          "[transcript][finished][diffusion]")
{
    TlsHybridEngine tls;
    auto hsKey = makeHsKey(0x22);

    // Build a plausible 200-byte transcript. The exact contents
    // don't matter — we only care that mutation → tag change.
    std::vector<unsigned char> transcript(200);
    for (size_t i = 0; i < transcript.size(); ++i) {
        transcript[i] = static_cast<unsigned char>(i & 0xFF);
    }

    auto tagBase = tls.computeFinishedVerify(hsKey, transcript);
    REQUIRE(tagBase.size() == 48);

    // Flip byte 100 and recompute — tag must differ.
    auto transcript2 = transcript;
    transcript2[100] ^= 0x01;
    auto tagFlipped = tls.computeFinishedVerify(hsKey, transcript2);
    REQUIRE(tagFlipped.size() == 48);
    REQUIRE(tagBase != tagFlipped);

    // Flip the LAST byte — edge case that a subtle off-by-one
    // in the underlying SHA-384 length accounting could miss.
    auto transcript3 = transcript;
    transcript3.back() ^= 0x80;
    auto tagLast = tls.computeFinishedVerify(hsKey, transcript3);
    REQUIRE(tagLast.size() == 48);
    REQUIRE(tagBase != tagLast);

    // Flip the FIRST byte — same rationale, different edge.
    auto transcript4 = transcript;
    transcript4.front() ^= 0x80;
    auto tagFirst = tls.computeFinishedVerify(hsKey, transcript4);
    REQUIRE(tagFirst.size() == 48);
    REQUIRE(tagBase != tagFirst);
}

// ── Case 6: Two peers with the same hsKey + transcript agree ─
//
// This is the "happy path" for Finished: client and server
// both compute the verify_data over the same bytes with the
// same key and must arrive at identical 48-byte tags. If they
// don't, the handshake fails silently.
TEST_CASE("computeFinishedVerify: matching inputs → matching tags (peer agreement)",
          "[transcript][finished][agreement]")
{
    TlsHybridEngine tlsClient;
    TlsHybridEngine tlsServer;

    auto hsKey = makeHsKey(0x33);
    std::vector<unsigned char> transcript = {
        't', 'r', 'a', 'n', 's', 'c', 'r', 'i', 'p', 't',
        0x00, 0x01, 0x02, 0x03, 0xFF, 0xFE
    };

    auto tagClient = tlsClient.computeFinishedVerify(hsKey, transcript);
    auto tagServer = tlsServer.computeFinishedVerify(hsKey, transcript);

    REQUIRE(tagClient.size() == 48);
    REQUIRE(tagServer.size() == 48);
    REQUIRE(tagClient == tagServer);

    // And verifyFinished should accept what computeFinishedVerify
    // produced — closing the round-trip loop.
    REQUIRE(tlsServer.verifyFinished(hsKey, transcript, tagClient));
    REQUIRE(tlsClient.verifyFinished(hsKey, transcript, tagServer));
}

// ── Case 7: Same hsKey, different transcripts → different tag ─
//
// THE attack the transcript upgrade closes. In Phase 1 the
// Finished verify data was `HMAC(hsKey, "FINISHED_VERIFY\0")`,
// so two peers that happened to derive the same hsKey (from
// key reuse, weak RNG, cross-session leakage, a broken DH, etc.)
// would produce identical Finished tags EVEN THOUGH they had
// seen different handshake messages. An attacker could splice
// pieces of two handshakes together and the Finished would
// still verify.
//
// Under the transcript upgrade, two handshakes that diverge by
// so much as one byte produce different verify_data, so a
// splicing attack is immediately caught by the Finished check.
TEST_CASE("computeFinishedVerify: same hsKey + different transcript → different tag",
          "[transcript][finished][attack-closed]")
{
    TlsHybridEngine tls;

    auto hsKey = makeHsKey(0x44);

    // Transcript A — a plausible ClientHello + ServerHello.
    std::vector<unsigned char> transcriptA = {
        0x00, 0x00, 0x0A,  // stage=0 (ClientHello), vid len=10
        'c', 'l', 'i', 'e', 'n', 't', 'V', '0', '0', '1',
        0x01,              // stage=1 (ServerHello)
        0x00, 0x03, 'R', 'S', 'U',
    };

    // Transcript B — same prefix, but the RSU pubkey bytes
    // differ (simulated here by flipping the stage marker).
    // Real attack would be a cert / ephemeral / Kyber swap.
    std::vector<unsigned char> transcriptB = transcriptA;
    transcriptB[transcriptB.size() - 1] ^= 0xFF;

    auto tagA = tls.computeFinishedVerify(hsKey, transcriptA);
    auto tagB = tls.computeFinishedVerify(hsKey, transcriptB);

    REQUIRE(tagA.size() == 48);
    REQUIRE(tagB.size() == 48);
    REQUIRE(tagA != tagB);

    // The verifier must not accept B's tag against A's transcript.
    // (This is the whole point of the transcript upgrade —
    // Phase 1's fixed-label Finished would have WRONGLY passed
    // this check because the tag didn't depend on the transcript.)
    REQUIRE_FALSE(tls.verifyFinished(hsKey, transcriptA, tagB));
    REQUIRE_FALSE(tls.verifyFinished(hsKey, transcriptB, tagA));
}

// ── Case 8: verifyFinished rejects tampered / empty tags ────
//
// Covers the constant-time compare's negative paths:
//   (a) a one-byte-flipped tag is rejected (bit-flip attack)
//   (b) an empty received tag is rejected (missing field)
//   (c) a size-mismatched tag is rejected (truncation / length
//       confusion on the wire)
TEST_CASE("verifyFinished: rejects tampered, empty, and truncated tags",
          "[transcript][finished][constant-time]")
{
    TlsHybridEngine tls;

    auto hsKey = makeHsKey(0x55);
    std::vector<unsigned char> transcript(64, 0xA5);

    auto expected = tls.computeFinishedVerify(hsKey, transcript);
    REQUIRE(expected.size() == 48);

    // (a) The pristine tag verifies.
    REQUIRE(tls.verifyFinished(hsKey, transcript, expected));

    // (a′) Flipping any single bit anywhere breaks verification.
    auto tampered = expected;
    tampered[23] ^= 0x01;
    REQUIRE_FALSE(tls.verifyFinished(hsKey, transcript, tampered));

    tampered = expected;
    tampered.front() ^= 0x80;
    REQUIRE_FALSE(tls.verifyFinished(hsKey, transcript, tampered));

    tampered = expected;
    tampered.back() ^= 0x01;
    REQUIRE_FALSE(tls.verifyFinished(hsKey, transcript, tampered));

    // (b) Empty received tag → reject (size mismatch short-circuit).
    std::vector<unsigned char> empty;
    REQUIRE_FALSE(tls.verifyFinished(hsKey, transcript, empty));

    // (c) Truncated received tag (47 bytes) → reject.
    std::vector<unsigned char> truncated(expected.begin(), expected.begin() + 47);
    REQUIRE_FALSE(tls.verifyFinished(hsKey, transcript, truncated));

    // (c′) Extended received tag (49 bytes) → reject.
    auto extended = expected;
    extended.push_back(0x00);
    REQUIRE_FALSE(tls.verifyFinished(hsKey, transcript, extended));
}
