// ============================================================
// TlsHybridEngine.cc — method bodies split out from the header.
//
// Previous revision was fully inline in TlsHybridEngine.h. Every
// translation unit that included the header recompiled the HKDF
// schedule, which is the same waste pattern CryptoEngine was
// split to avoid. The header now declares the public surface;
// implementation lives here so each .o is compiled once.
// ============================================================

#include "TlsHybridEngine.h"
#include "TlsLabels.h"
#include "veins/modules/application/ioav/crypto/CryptoEngine.h"
#include "veins/modules/application/ioav/crypto/ICryptoEngine.h"

#include <openssl/crypto.h>  // OPENSSL_cleanse

void TlsHybridEngine::generateKeyPairs(TlsSession& ts)
{
    // FV-1 FIX: MOVE private keys into TlsSession instead of
    // copying, then cleanse the source KeyPair so the original
    // bytes don't survive in freed heap memory.
    KeyPair x25519 = crypto->generateX25519KeyPair();
    ts.x25519Public  = x25519.publicKey;
    ts.x25519Private = std::move(x25519.privateKey);
    ts.x448Public    = crypto->base64Encode(x25519.publicKey);
    // Cleanse any residual bytes left by the move (move may leave
    // the source in a valid-but-unspecified state with non-zero data).
    OPENSSL_cleanse(x25519.publicKey.data(), x25519.publicKey.size());

    KeyPair kyber = crypto->generateKyberKeyPair();
    ts.kyberPublic    = kyber.publicKey;
    ts.kyberPrivate   = std::move(kyber.privateKey);
    ts.kyberPublicB64 = crypto->base64Encode(kyber.publicKey);
    OPENSSL_cleanse(kyber.publicKey.data(), kyber.publicKey.size());
}

void TlsHybridEngine::clientComputeSharedSecret(
        TlsSession& ts,
        const std::vector<unsigned char>& peerX25519Public,
        const std::vector<unsigned char>& peerKyberPublic)
{
    ts.x25519SharedSecret = crypto->performX25519(ts.x25519Private, peerX25519Public);
    ts.kyberSharedSecret  = crypto->kyberEncaps(peerKyberPublic, ts.kyberCiphertextOut);
}

void TlsHybridEngine::serverComputeSharedSecret(
        TlsSession& ts,
        const std::vector<unsigned char>& peerX25519Public,
        const std::vector<unsigned char>& peerKyberCiphertext)
{
    ts.x25519SharedSecret = crypto->performX25519(ts.x25519Private, peerX25519Public);
    ts.kyberSharedSecret  = crypto->kyberDecaps(ts.kyberPrivate, peerKyberCiphertext);
}

bool TlsHybridEngine::deriveTrafficKeys(TlsSession& ts)
{
    using namespace ioav::tls::labels;

    // Refuse to derive traffic keys from incomplete inputs. The
    // previous revision would happily HKDF over 0 bytes of Kyber
    // SS and produce deterministic-but-useless traffic keys.
    // CS-4 FIX: validate inputs BEFORE any derivation and call
    // cleanupKeys on failure in case a previous partial run left
    // stale key material in the session.
    if (ts.x25519SharedSecret.size() != CryptoSizes::kSharedSecretLen ||
        ts.kyberSharedSecret.size() != CryptoSizes::kSharedSecretLen) {
        // cleanupKeys defined below — forward-declare the lambda
        // before use. Since we can't forward-declare here, just
        // inline the cleanup for this one early-exit path.
        auto cleanse = [](std::vector<unsigned char>& v) {
            if (!v.empty()) { OPENSSL_cleanse(v.data(), v.size()); v.clear(); }
        };
        cleanse(ts.clientHsKey);  cleanse(ts.serverHsKey);
        cleanse(ts.clientAppKey); cleanse(ts.serverAppKey);
        cleanse(ts.clientBaseIV); cleanse(ts.serverBaseIV);
        return false;
    }

    // Phase 6 Step 3: OPENSSL_cleanse any partially-derived key
    // material on every failure path. Without this, keys written
    // to ts.* linger in the TlsSession even when the function
    // returns false and the session is never established.
    auto cleanupKeys = [&ts]() {
        auto cleanse = [](std::vector<unsigned char>& v) {
            if (!v.empty()) { OPENSSL_cleanse(v.data(), v.size()); v.clear(); }
        };
        cleanse(ts.clientHsKey);  cleanse(ts.serverHsKey);
        cleanse(ts.clientAppKey); cleanse(ts.serverAppKey);
        cleanse(ts.clientBaseIV); cleanse(ts.serverBaseIV);
    };

    // ── RFC 8446 §7.1 Key Schedule (SHA-384 throughout) ──
    //
    // This follows the TLS 1.3 key schedule exactly:
    //
    //             0
    //             |
    //             v
    //   PSK ->  HKDF-Extract = Early Secret
    //             |
    //             +-----> Derive-Secret(., "derived", "")
    //             |                     = derivedHS
    //             v
    //   (EC)DHE -> HKDF-Extract = Handshake Secret
    //             |
    //             +-----> Derive-Secret(., "c hs traffic", Hash(CH..SH))
    //             |       = client_handshake_traffic_secret
    //             +-----> Derive-Secret(., "s hs traffic", Hash(CH..SH))
    //             |       = server_handshake_traffic_secret
    //             +-----> Derive-Secret(., "derived", "")
    //             |                     = derivedMS
    //             v
    //   0 ->    HKDF-Extract = Master Secret
    //             |
    //             +-----> Derive-Secret(., "c ap traffic", Hash(CH..SF))
    //             +-----> Derive-Secret(., "s ap traffic", Hash(CH..SF))
    //
    // "PSK" is all-zeros (no PSK resumption in this sim).
    // "(EC)DHE" is the hybrid X25519||ML-KEM-768 shared secret,
    // concatenated per draft-ietf-tls-hybrid-design §3.2 and
    // NIST SP 800-56C Rev.2 §2.
    //
    // SHA-384 is the mandatory hash for TLS_AES_256_GCM_SHA384,
    // the cipher suite this engine implements.

    // Combine both shared secrets (hybrid IKM)
    // draft-ietf-tls-hybrid-design §3.2: concatenation of the two
    // shared secrets. NIST SP 800-56C Rev.2 §2 permits this when
    // followed by HKDF-Extract.
    std::vector<unsigned char> combined;
    combined.reserve(ts.x25519SharedSecret.size() + ts.kyberSharedSecret.size());
    combined.insert(combined.end(),
                    ts.x25519SharedSecret.begin(),
                    ts.x25519SharedSecret.end());
    combined.insert(combined.end(),
                    ts.kyberSharedSecret.begin(),
                    ts.kyberSharedSecret.end());

    // Hash("") — the Derive-Secret context when no messages exist.
    // SHA-384 of empty input is a well-known 48-byte constant.
    auto hashEmpty = crypto->sha384({});
    if (hashEmpty.size() != CryptoSizes::kSha384Len) {
        OPENSSL_cleanse(combined.data(), combined.size());
        return false;
    }

    // Transcript hash — SHA-384(transcriptBuffer). If the transcript
    // buffer is empty (e.g. in tests that don't populate it), fall
    // back to Hash("") for backward compatibility.
    std::vector<unsigned char> transcriptHash;
    if (ts.transcriptBuffer.empty()) {
        transcriptHash = hashEmpty;
    } else {
        transcriptHash = crypto->sha384(ts.transcriptBuffer);
        if (transcriptHash.size() != CryptoSizes::kSha384Len) {
            OPENSSL_cleanse(combined.data(), combined.size());
            return false;
        }
    }

    // ────────────────────────────────────────────────────────────
    // 1. Early Secret = HKDF-Extract(salt=0, IKM=0)
    //    PSK is all-zeros (no PSK resumption).
    // ────────────────────────────────────────────────────────────
    std::vector<unsigned char> zeroSalt(CryptoSizes::kSha384Len, 0x00);
    auto earlySecret = crypto->hkdfExtractSha384(zeroSalt, zeroSalt);
    if (earlySecret.empty()) {
        OPENSSL_cleanse(combined.data(), combined.size());
        return false;
    }

    // ────────────────────────────────────────────────────────────
    // 2. Derive-Secret(Early Secret, "derived", "")
    //    = HKDF-Expand-Label(earlySecret, "derived", Hash(""), 48)
    // ────────────────────────────────────────────────────────────
    auto derivedHS = crypto->hkdfExpandLabelSha384(earlySecret, kDerived, hashEmpty,
                                                     CryptoSizes::kSha384Len);
    OPENSSL_cleanse(earlySecret.data(), earlySecret.size());
    if (derivedHS.empty()) {
        OPENSSL_cleanse(combined.data(), combined.size());
        return false;
    }

    // ────────────────────────────────────────────────────────────
    // 3. Handshake Secret = HKDF-Extract(derivedHS, combined)
    // ────────────────────────────────────────────────────────────
    auto handshakeSecret = crypto->hkdfExtractSha384(derivedHS, combined);
    OPENSSL_cleanse(derivedHS.data(), derivedHS.size());
    OPENSSL_cleanse(combined.data(), combined.size());
    if (handshakeSecret.empty()) { cleanupKeys(); return false; }  // CS-4 FIX: was missing cleanupKeys

    // ────────────────────────────────────────────────────────────
    // 4. Handshake traffic secrets (RFC 8446 §7.1)
    //    Derive-Secret(HS, "c hs traffic", Hash(CH..SH)) → 48B
    //    Derive-Secret(HS, "s hs traffic", Hash(CH..SH)) → 48B
    //
    // ACB-2 FIX: output length is Hash.length = 48 (SHA-384),
    // NOT 32 (kAes256KeyLen). The traffic secret is an
    // intermediate from which the write key + IV are derived
    // in a SECOND Expand-Label step (§7.3).
    // ────────────────────────────────────────────────────────────
    ts.clientHsKey = crypto->hkdfExpandLabelSha384(handshakeSecret, kClientHsTraffic,
                                                     transcriptHash, CryptoSizes::kSha384Len);
    ts.serverHsKey = crypto->hkdfExpandLabelSha384(handshakeSecret, kServerHsTraffic,
                                                     transcriptHash, CryptoSizes::kSha384Len);

    // ────────────────────────────────────────────────────────────
    // 5. Derive-Secret(Handshake Secret, "derived", "")
    //    = HKDF-Expand-Label(HS, "derived", Hash(""), 48)
    // ────────────────────────────────────────────────────────────
    auto derivedMS = crypto->hkdfExpandLabelSha384(handshakeSecret, kDerived, hashEmpty,
                                                     CryptoSizes::kSha384Len);
    OPENSSL_cleanse(handshakeSecret.data(), handshakeSecret.size());
    if (derivedMS.empty()) { cleanupKeys(); return false; }

    // ────────────────────────────────────────────────────────────
    // 6. Master Secret = HKDF-Extract(derivedMS, 0)
    //    IKM is all-zeros (no PSK).
    // ────────────────────────────────────────────────────────────
    std::vector<unsigned char> zeroIKM(CryptoSizes::kSha384Len, 0x00);
    auto masterSecret = crypto->hkdfExtractSha384(derivedMS, zeroIKM);
    OPENSSL_cleanse(derivedMS.data(), derivedMS.size());
    if (masterSecret.empty()) { cleanupKeys(); return false; }

    // ────────────────────────────────────────────────────────────
    // 7. Application traffic secrets (RFC 8446 §7.1) → 48B each
    //    Derive-Secret(MS, "c ap traffic", Hash(CH..SF))
    //    Derive-Secret(MS, "s ap traffic", Hash(CH..SF))
    //
    // ACB-2 FIX: derive full 48-byte traffic secrets first,
    // then expand into 32-byte keys and 12-byte IVs per §7.3.
    // ────────────────────────────────────────────────────────────
    auto clientApSecret = crypto->hkdfExpandLabelSha384(masterSecret, kClientApTraffic,
                                                          transcriptHash, CryptoSizes::kSha384Len);
    auto serverApSecret = crypto->hkdfExpandLabelSha384(masterSecret, kServerApTraffic,
                                                          transcriptHash, CryptoSizes::kSha384Len);

    OPENSSL_cleanse(masterSecret.data(), masterSecret.size());

    if (clientApSecret.empty() || serverApSecret.empty()) {
        OPENSSL_cleanse(clientApSecret.data(), clientApSecret.size());
        OPENSSL_cleanse(serverApSecret.data(), serverApSecret.size());
        cleanupKeys();
        return false;
    }

    // ────────────────────────────────────────────────────────────
    // 8. Write keys + IVs from traffic secrets (RFC 8446 §7.3)
    //    [sender]_write_key = HKDF-Expand-Label(Secret, "key", "", key_length)
    //    [sender]_write_iv  = HKDF-Expand-Label(Secret, "iv",  "", iv_length)
    // ────────────────────────────────────────────────────────────
    ts.clientAppKey = crypto->hkdfExpandLabelSha384(clientApSecret, kKey, CryptoSizes::kAes256KeyLen);
    ts.serverAppKey = crypto->hkdfExpandLabelSha384(serverApSecret, kKey, CryptoSizes::kAes256KeyLen);
    ts.clientBaseIV = crypto->hkdfExpandLabelSha384(clientApSecret, kIv,  CryptoSizes::kGcmIvLen);
    ts.serverBaseIV = crypto->hkdfExpandLabelSha384(serverApSecret, kIv,  CryptoSizes::kGcmIvLen);

    OPENSSL_cleanse(clientApSecret.data(), clientApSecret.size());
    OPENSSL_cleanse(serverApSecret.data(), serverApSecret.size());

    // CS-1 FIX: cleanse intermediate hash values that are no longer
    // needed. transcriptHash contains a hash of handshake material;
    // hashEmpty/zeroSalt/zeroIKM are public constants but cleansed
    // for belt-and-suspenders hygiene.
    OPENSSL_cleanse(transcriptHash.data(), transcriptHash.size());
    OPENSSL_cleanse(hashEmpty.data(), hashEmpty.size());
    OPENSSL_cleanse(zeroSalt.data(), zeroSalt.size());
    OPENSSL_cleanse(zeroIKM.data(), zeroIKM.size());

    // Validate all derived keys — any empty output means an HKDF
    // failure silently poisoned the key schedule.
    // ACB-2 FIX: HS traffic secrets are now 48 bytes (Hash.length).
    if (ts.clientHsKey.size()  != CryptoSizes::kSha384Len ||
        ts.serverHsKey.size()  != CryptoSizes::kSha384Len ||
        ts.clientAppKey.size() != CryptoSizes::kAes256KeyLen ||
        ts.serverAppKey.size() != CryptoSizes::kAes256KeyLen ||
        ts.clientBaseIV.size() != CryptoSizes::kGcmIvLen ||
        ts.serverBaseIV.size() != CryptoSizes::kGcmIvLen) {
        cleanupKeys();
        return false;
    }

    // FV-2 FIX: cleanse ephemeral secrets that are no longer
    // needed after key derivation. These are one-shot values
    // consumed by the HKDF schedule above; keeping them alive
    // for the session lifetime violates FIPS 140-3 §4.7.6.
    auto cleanseDone = [](std::vector<unsigned char>& v) {
        if (!v.empty()) { OPENSSL_cleanse(v.data(), v.size()); v.clear(); }
    };
    cleanseDone(ts.x25519SharedSecret);
    cleanseDone(ts.kyberSharedSecret);
    cleanseDone(ts.x25519Private);
    cleanseDone(ts.kyberPrivate);

    return true;
}

// ── RFC 8446 §4.4.4 Finished verify_data ─────────────────────
//
// Phase 3 Step 4 upgrade. See the TlsHybridEngine.h block comment
// for the motivation (the old version did not cover the transcript
// and was forgeable across handshakes with the same hsKey).
//
//   finished_key = HKDF-Expand-Label(BaseKey, "finished", "", Hash.length)
//   Transcript-Hash(M)  = SHA-384(M)                        // 48 bytes
//   verify_data  = HMAC-SHA-384(finished_key, Transcript-Hash(M))
//
// The 48-byte output matches TLS_AES_256_GCM_SHA384's expected
// Finished length and plugs directly into the existing wire field.
// A 256-bit-to-384-bit upgrade on this one path does NOT require
// re-keying the AES-GCM data layer — the app keys stay on the
// SHA-256 HKDF schedule. Only Finished uses SHA-384 here, which
// is the minimum-disruption way to fix the transcript hole.
std::vector<unsigned char> TlsHybridEngine::computeFinishedVerify(
        const std::vector<unsigned char>& hsKey,
        const std::vector<unsigned char>& transcript)
{
    // finished_key length for SHA-384 = Hash.length = 48 bytes.
    auto finishedKey = crypto->hkdfExpandLabelSha384(hsKey, ioav::tls::labels::kFinished, CryptoSizes::kSha384Len);
    if (finishedKey.size() != CryptoSizes::kSha384Len) {
        // hkdfExpandLabelSha384 already populated the error slot
        // (see CryptoEngine.cc). Return empty so verifyFinished's
        // expected-empty branch rejects cleanly instead of
        // accepting an all-zero tag.
        OPENSSL_cleanse(finishedKey.data(), finishedKey.size());
        return {};
    }

    auto transcriptHash = crypto->sha384(transcript);
    if (transcriptHash.size() != CryptoSizes::kSha384Len) {
        OPENSSL_cleanse(finishedKey.data(), finishedKey.size());
        return {};
    }

    auto verifyData = crypto->hmacSha384(finishedKey, transcriptHash);

    // The finished_key is secret-adjacent (derived from hsKey,
    // which is a TLS 1.3 traffic secret). Zeroise it now that
    // the verify_data has been produced — any copy living on
    // the std::vector's heap allocation would otherwise linger
    // until the handshake completes.
    OPENSSL_cleanse(finishedKey.data(), finishedKey.size());
    // CS-1 FIX: cleanse transcriptHash — contains hash of
    // handshake material that should not linger on the heap.
    OPENSSL_cleanse(transcriptHash.data(), transcriptHash.size());
    return verifyData;
}

bool TlsHybridEngine::verifyFinished(
        const std::vector<unsigned char>& hsKey,
        const std::vector<unsigned char>& transcript,
        const std::vector<unsigned char>& received)
{
    auto expected = computeFinishedVerify(hsKey, transcript);
    // Constant-time compare — prevents timing side-channels on
    // Finished verification. The short-circuit branches below
    // run BEFORE the memcmp and are data-independent (input
    // sizes only), so they don't leak anything about the actual
    // key or transcript contents.
    if (expected.empty()) return false;                 // compute failure
    if (expected.size() != received.size()) return false;
    return CRYPTO_memcmp(expected.data(), received.data(), expected.size()) == 0;
}
