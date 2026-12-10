#pragma once
#include <openssl/crypto.h>   // OPENSSL_cleanse
#include <string>
#include <vector>

enum class TLSState {
    CLIENT_HELLO,
    SERVER_HELLO,
    KEY_DERIVED,
    ESTABLISHED
};

// ============================================================
// TlsSession — ephemeral state for one TLS 1.3 hybrid session.
//
// Holds ONLY per-session material: the X25519 and Kyber-768
// ephemeral keypairs, derived shared secrets, and HKDF-expanded
// traffic keys + base IVs. Identity state (the long-lived
// ECDSA keypair and its DER pubkey) now lives in
// `VehicleIdentity`, not here — Phase 2 Step 1 moved them out
// because their lifecycle is per-vehicle, not per-session.
//
// Consequence: TlsSession is now a pure data struct with no
// owned OS resources. It's movable and destructible without
// any EVP_PKEY_free calls.
// ============================================================
struct TlsSession {
    TLSState state = TLSState::CLIENT_HELLO;

    // ── X25519 Key Exchange (real ECDH) ──
    std::vector<unsigned char> x25519Public;      // 32 bytes
    std::vector<unsigned char> x25519Private;     // 32 bytes
    std::vector<unsigned char> x25519SharedSecret;// 32 bytes (ECDH result)

    // ── Kyber-768 / ML-KEM-768 (real liboqs KEM) ──
    std::vector<unsigned char> kyberPublic;         // 1184 bytes
    std::vector<unsigned char> kyberPrivate;        // 2400 bytes (server/decapsulator only)
    std::vector<unsigned char> kyberSharedSecret;   // 32 bytes
    // The encapsulator side (client) produces a ciphertext that
    // must be sent to the decapsulator. We stash it here so the
    // handshake state machine can base64-encode it into the
    // CLIENT_FINISHED/V2V message.
    std::vector<unsigned char> kyberCiphertextOut;  // 1088 bytes on client side

    // ── TLS 1.3 Traffic Keys (derived via HKDF) ──
    std::vector<unsigned char> clientHsKey;       // 32 bytes
    std::vector<unsigned char> serverHsKey;       // 32 bytes
    std::vector<unsigned char> clientAppKey;      // 32 bytes — AES-256-GCM key for vehicle→RSU
    std::vector<unsigned char> serverAppKey;      // 32 bytes — AES-256-GCM key for RSU→vehicle

    // ── Base IVs for AES-256-GCM nonce construction ──
    std::vector<unsigned char> clientBaseIV;      // 12 bytes
    std::vector<unsigned char> serverBaseIV;      // 12 bytes

    // Legacy string accessors (for backward compat with TlsHybridEngine::deriveHandshakeKeys)
    // These are now just base64 representations used in the .msg fields
    std::string x448Public;        // base64 of x25519Public (name kept for .msg compat)
    std::string kyberPublicB64;    // base64 of kyberPublic

    // ── TLS 1.3 handshake transcript (Phase 3 Step 4) ──
    //
    // Running accumulation of the canonical bytes for every
    // handshake message in order. Both sides append the exact
    // same bytes — see `HandshakeProtocol::serializeForTranscript`
    // for the length-prefixed layout that guarantees sender and
    // receiver cannot drift.
    //
    // Fed to `TlsHybridEngine::computeFinishedVerify` / `verifyFinished`
    // which SHA-384 the buffer and HMAC-SHA-384 the digest under a
    // finished_key = HKDF-Expand-Label(hsKey, "finished", ...).
    // RFC 8446 §4.4.4 Finished verify_data:
    //   verify_data = HMAC(finished_key, Transcript-Hash(...))
    //
    // Cleared once the handshake establishes — there's no reason
    // to keep the plaintext transcript around after Finished has
    // been checked, and wiping it reduces memory pressure on
    // long-lived V2V sessions.
    std::vector<unsigned char> transcriptBuffer;

    TlsSession() = default;

    // PROD-1: Custom destructor that OPENSSL_cleanse's all key
    // material before deallocation. Without this, traffic keys,
    // shared secrets, and private-key bytes survive in freed heap
    // memory until the page is reused — a cold-boot or /proc/mem
    // attack can recover them.
    ~TlsSession() {
        auto cleanse = [](std::vector<unsigned char>& v) {
            if (!v.empty()) { OPENSSL_cleanse(v.data(), v.size()); v.clear(); }
        };
        cleanse(x25519Private);
        cleanse(x25519SharedSecret);
        cleanse(kyberPrivate);
        cleanse(kyberSharedSecret);
        cleanse(clientHsKey);
        cleanse(serverHsKey);
        cleanse(clientAppKey);
        cleanse(serverAppKey);
        cleanse(clientBaseIV);
        cleanse(serverBaseIV);
        cleanse(transcriptBuffer);
    }

    TlsSession(const TlsSession&)            = delete;  // prevent accidental deep-copy of secrets
    TlsSession& operator=(const TlsSession&) = delete;

    // CMVP-1 FIX: custom move constructor that cleanses the source's
    // secret vectors after the move.  The `= default` move ctor does
    // NOT guarantee that the source object's key material is zeroized.
    // ISO C++17 §23.3.11.3: std::vector(vector&&) transfers buffer
    // ownership (pointer swap on libstdc++) leaving the source in a
    // valid-but-unspecified state — typically empty, but NOT guaranteed.
    // A non-conforming allocator, debug STL, or libc++ SBO could leave
    // key material in the source.  The custom move-assignment (below)
    // already handles this; the move ctor must match.
    TlsSession(TlsSession&& other) noexcept
        : state(other.state),
          x25519Public(std::move(other.x25519Public)),
          x25519Private(std::move(other.x25519Private)),
          x25519SharedSecret(std::move(other.x25519SharedSecret)),
          kyberPublic(std::move(other.kyberPublic)),
          kyberPrivate(std::move(other.kyberPrivate)),
          kyberSharedSecret(std::move(other.kyberSharedSecret)),
          kyberCiphertextOut(std::move(other.kyberCiphertextOut)),
          clientHsKey(std::move(other.clientHsKey)),
          serverHsKey(std::move(other.serverHsKey)),
          clientAppKey(std::move(other.clientAppKey)),
          serverAppKey(std::move(other.serverAppKey)),
          clientBaseIV(std::move(other.clientBaseIV)),
          serverBaseIV(std::move(other.serverBaseIV)),
          x448Public(std::move(other.x448Public)),
          kyberPublicB64(std::move(other.kyberPublicB64)),
          transcriptBuffer(std::move(other.transcriptBuffer))
    {
        // Belt-and-suspenders: cleanse the source's secret vectors.
        // On libstdc++ the source vectors are empty (pointer swap)
        // and these calls are no-ops.  On implementations that leave
        // residual data, this guarantees zeroization of the moved-from
        // object.
        auto cleanse = [](std::vector<unsigned char>& v) {
            if (!v.empty()) { OPENSSL_cleanse(v.data(), v.size()); v.clear(); }
        };
        cleanse(other.x25519Private);
        cleanse(other.x25519SharedSecret);
        cleanse(other.kyberPrivate);
        cleanse(other.kyberSharedSecret);
        cleanse(other.clientHsKey);
        cleanse(other.serverHsKey);
        cleanse(other.clientAppKey);
        cleanse(other.serverAppKey);
        cleanse(other.clientBaseIV);
        cleanse(other.serverBaseIV);
        cleanse(other.transcriptBuffer);
    }

    // Custom move-assignment: cleanse old values before overwrite.
    TlsSession& operator=(TlsSession&& other) noexcept {
        if (this != &other) {
            // Cleanse our current key material before it's abandoned
            auto cleanse = [](std::vector<unsigned char>& v) {
                if (!v.empty()) { OPENSSL_cleanse(v.data(), v.size()); v.clear(); }
            };
            cleanse(x25519Private);
            cleanse(x25519SharedSecret);
            cleanse(kyberPrivate);
            cleanse(kyberSharedSecret);
            cleanse(clientHsKey);
            cleanse(serverHsKey);
            cleanse(clientAppKey);
            cleanse(serverAppKey);
            cleanse(clientBaseIV);
            cleanse(serverBaseIV);
            cleanse(transcriptBuffer);

            // Move all members from other
            state              = other.state;
            x25519Public       = std::move(other.x25519Public);
            x25519Private      = std::move(other.x25519Private);
            x25519SharedSecret = std::move(other.x25519SharedSecret);
            kyberPublic        = std::move(other.kyberPublic);
            kyberPrivate       = std::move(other.kyberPrivate);
            kyberSharedSecret  = std::move(other.kyberSharedSecret);
            kyberCiphertextOut = std::move(other.kyberCiphertextOut);
            clientHsKey        = std::move(other.clientHsKey);
            serverHsKey        = std::move(other.serverHsKey);
            clientAppKey       = std::move(other.clientAppKey);
            serverAppKey       = std::move(other.serverAppKey);
            clientBaseIV       = std::move(other.clientBaseIV);
            serverBaseIV       = std::move(other.serverBaseIV);
            x448Public         = std::move(other.x448Public);
            kyberPublicB64     = std::move(other.kyberPublicB64);
            transcriptBuffer   = std::move(other.transcriptBuffer);
        }
        return *this;
    }
};
