#include "veins/modules/application/traci/TraCIDemo11p.h"
#include "veins/modules/application/ioav/messages/SecureQuicWSM_m.h"
#include "tls/TlsHybridEngine.h"
#include "tls/TlsHandshakeManager.h"
#include "tls/HandshakeProtocol.h"
#include "crypto/CryptoEngine.h"
#include "crypto/CryptoLatency.h"
#include "crypto/ICryptoEngine.h"
#include "identity/VehicleIdentity.h"
#include "security/SecurityContext.h"
#include "security/BsmHeader.h"
#include "messages/WireSizeOf.h"
#include "security/PsidSsp.h"
#include "security/WitnessReport.h"
#include "security/ReplayWindow.h"
#include "time/Clock.h"
#include "metrics/MetricsRegistry.h"
#include "metrics/MetricsNames.h"
#include "attacker/AttackerBehavior.h"
#include "attacker/SmartCongestionAttacker.h"
#include "attacker/KinematicRamp.h"
#include "app/GeoWitnessManager.h"
#include "app/TelemetryEngine.h"
#include "AttackScoring.h"
#include "app/Logger.h"
#include <openssl/crypto.h>  // OPENSSL_cleanse (Phase 3 Step 4 transcript wipe)
#include <algorithm>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <random>

using namespace veins;

// Phase 2 Step 7 (façade cleanup): the two static flags
// s_anyAttackerSelected and s_vehiclesInitialized were declared
// but never read or written. Removed.

// ── Simulation Fidelity Notes (P3-2) ──
// * MetricsRegistry is a process-local singleton — breaks in parallel
//   OMNeT++ (OpenMPI). Not a concern for single-process simulation.
// * Path loss alpha=2.0 (free-space) — no fading or shadowing modeled.
// * Base64 encoding on wire adds ~33% overhead vs real binary DER/COER.
// * TraCI update interval is 1.0 s — sub-second vehicle state not
//   visible to OMNeT++.
class IoavApp : public TraCIDemo11p {
    // Injected crypto backend. Default is the production singleton;
    // tests substitute MockCrypto via the (currently TODO) DI hook
    // in OMNeT++ ned parameters.
    ICryptoEngine* crypto = &cryptoProduction();

    // ============================================================
    // Production clock (Phase 3 Step 1)
    //
    // Wraps `simTime().dbl()` behind the ioav::time::Clock
    // interface so every class that needs "current time"
    // (SecurityContext, TelemetryEngine's replay window,
    // certificate-window checks) can pull from a single
    // injected pointer. Tests inject a FakeClock instead.
    //
    // DECLARATION ORDER: clock must be declared BEFORE every
    // class that captures a Clock* in its initializer list
    // (secCtx right now; TelemetryEngine in Step 6). C++'s
    // member-init order follows declaration order, so putting
    // clock first guarantees a live pointer when the dependent
    // member constructs. Destruction runs in reverse — the
    // dependents die first, clock last.
    // ============================================================
    ioav::time::SimTimeClock clock_;

    // ============================================================
    // Per-vehicle crypto identity (Phase 2 Step 1)
    //
    // Owns the ECDSA P-256 keypair + DER pubkey + the CA
    // attestation + the learned CA pubkey. Declared BEFORE
    // tlsSessionData so destruction order is identity-last:
    // any TlsSession in flight that reads the ECDSA key via
    // identity.ecdsaKey() is guaranteed to see a live pointer.
    //
    // `myVid` below is a cached local copy of `identity.vid()`
    // kept for the ~50 existing call sites; Step 7 (façade
    // cleanup) will fold them into `identity.vid()` directly.
    // ============================================================
    VehicleIdentity identity;

    // ============================================================
    // Security context (Phase 2 Step 4 — HALT MILESTONE)
    //
    // Owns trustedPeers / untrustedPeers / peerCerts + the
    // three V2V signature counters. Wraps ICryptoEngine*
    // and the VehicleIdentity reference. Declared AFTER
    // identity so the construction order is crypto pointer
    // first, identity ctor, THEN SecurityContext sees both
    // initialised. Destruction runs in reverse — secCtx dies
    // first, identity dies last, crypto singleton never dies.
    //
    // Phase 3 Step 2: clock_ is threaded in so the verifier
    // wrappers can feed `clock_.now()` into the pure-fields
    // verifier for the cert-validity-window check.
    // ============================================================
    SecurityContext secCtx { crypto, &identity, &clock_ };

    bool tlsEstablished = false;
    std::string myVid = "UNKNOWN";
    bool isAttacker = false;
    cMessage* telemetryTimer = nullptr;

    // AW-7: TLS CLIENT_HELLO retry with exponential backoff.
    // If the initial CLIENT_HELLO or SERVER_HELLO is lost to
    // MAC-layer collisions, re-send after an increasing delay.
    // The timer is a persistent member so we can cancel it when
    // SERVER_HELLO arrives — prevents the race condition where a
    // retry regenerates keys while the first SERVER_HELLO is in
    // flight, causing HMAC mismatch on TLS_FINISHED.
    cMessage* tlsRetryTimer_ = nullptr;
    // P0-2 FIX: Track one-shot self-messages so the destructor can
    // cancelAndDelete them if the module is destroyed before they fire.
    cMessage* startTlsMsg_   = nullptr;
    cMessage* attackFireMsg_  = nullptr;
    // Revision R1-5 (attackerRamp): the kinematically consistent attacker
    // slows to its claimed speed, holds it, and releases it after the claim.
    cMessage* rampHoldMsg_    = nullptr;
    cMessage* rampReleaseMsg_ = nullptr;
    double rampTarget_ = 0.0;
    // Revision R1-5 (attackerTimingMatched): the claim is sent in the next
    // telemetry slot, in place of that slot's regular BSM.
    bool claimAtNextBeacon_ = false;
    int tlsRetryCount_ = 0;
    static constexpr int TLS_MAX_RETRIES = 5;
    static constexpr double TLS_RETRY_BASE_S = 1.0;

    // Phase 2 Step 5: per-vehicle counters + sequence state
    // live in the TelemetryEngine. IoavApp continues to own
    // the wsm-building orchestration because populateWSM and
    // sendDown are cModule-bound.
    TelemetryEngine telemetry;

    // ============================================================
    // Per-peer V2V sliding replay windows (Phase 3 Step 6)
    //
    // Every incoming V2V_SECURE packet goes through a per-peer
    // ReplayWindow keyed by the sender's vid before the AES-GCM
    // decrypt step. A captured legit packet re-transmitted within
    // `replayWindowSeconds` is rejected as "duplicate"; a flood
    // of distinct seqs hitting the same peer is rejected as
    // "overflow" — both bump v2vReplayRejected and drop the msg.
    //
    // Window width + maxEntries come from the .ned parameters
    // `replayWindowSeconds` and `replayMaxEntries`. ReplayWindow
    // has no default ctor (deliberate: zero-width window would
    // accept everything) so we lazy-insert via v2vWindowFor(vid)
    // below rather than operator[].
    //
    // RATIONALE (vs. pre-Phase-3 QuicEngine::validatePacket):
    //   The old high-water mark was a MONOTONICITY gate not a
    //   replay gate — an attacker who captured seq=42 and delayed
    //   it by an hour still landed "after" the current high-water
    //   mark on a quiet session. The sliding window remembers
    //   every recently-accepted seq for `replayWindowSeconds` and
    //   rejects verbatim re-transmission during that span.
    // ============================================================
    std::map<std::string, ioav::security::ReplayWindow> v2vReplayWindows;
    int v2vReplayRejected = 0;

    // P1-2 FIX: cache par() values once at init, not on every new peer.
    double cachedReplayWindowSeconds_ = 5.0;
    std::size_t cachedReplayMaxEntries_ = 1024;
    // R2-CRITICAL: cache beaconInterval so telemetry timer uses NED param, not hardcoded 1.0s.
    double cachedBeaconInterval_ = 0.1;  // default matches 10 Hz ETSI
    bool   stopOnThreatAlert_ = false;   // revision R1-2: halt in lane when revoked (submitted behaviour)

    // WP4: per-vehicle crypto-latency tx model.
    bool   cryptoLatencyEnabled_ = true;
    double cryptoLatencyScale_   = 1.0;
    long   cryptoTxDeferredCount_ = 0;

    // Lazy-insert accessor — constructs the per-peer window on
    // first use with cached parameter values.
    ioav::security::ReplayWindow& v2vWindowFor(const std::string& vid) {
        auto it = v2vReplayWindows.find(vid);
        if (it == v2vReplayWindows.end()) {
            // P1-2 FIX: use cached par() values instead of re-reading.
            auto emp = v2vReplayWindows.emplace(
                    std::piecewise_construct,
                    std::forward_as_tuple(vid),
                    std::forward_as_tuple(cachedReplayWindowSeconds_, cachedReplayMaxEntries_));
            it = emp.first;
        }
        return it->second;
    }

    int congestionWarnings = 0;
    int brakingWarnings = 0;
    // warningActive removed: Phase 2 Step 7 (dead field).

    // ============================================================
    // V2I + V2V TLS 1.3 (Phase 2 Step 6 — HALT MILESTONE)
    //
    // Owns tlsEngine, tlsSessionData (V2I), v2vSessions (V2V),
    // v2vIsInitiator, v2vHelloSent, and the three handshake
    // counters. IoavApp's ~400-line state-machine handlers
    // stay put for now (they need populateWSM + sendDown);
    // Step 7 can split the bodies out once this state split
    // has proven stable in an end-to-end sim run.
    // ============================================================
    TlsHandshakeManager tls;

    // Legacy aliases for the existing ~200 call sites. These
    // are inline references — zero runtime cost — and let the
    // extraction ship without a 200-line mechanical rewrite.
    // Step 7 can fold them into direct `tls.*` calls.
    TlsHybridEngine& tlsEngine { tls.engine() };
    TlsSession&      tlsSessionData { tls.v2iSession() };

    // ============================================================
    // V2V FULL TLS: X25519 key exchange + AES-256-GCM encryption
    //
    // Note: caPublicDer and myCertCaSignature USED to live here
    // as bare std::vectors. Phase 2 Step 1 moved them into
    // `identity` — see identity.caPublicDer() and
    // identity.caAttestation(). The legacy member names are
    // preserved as inline const-ref accessors below so the
    // ~20 existing call sites still compile unchanged.
    // ============================================================
    const std::vector<unsigned char>& caPublicDer       { identity.caPublicDer() };
    const std::vector<unsigned char>& myCertCaSignature { identity.caAttestation() };
    std::map<std::string, TlsSession>& v2vSessions { tls.v2vSessions() };
    // P3-1 FIX: adapter structs (V2VInitiatorAdapter, V2VHelloSentAdapter,
    // TrustSetAdapter, CounterRef) removed — all ~42 call sites now use
    // direct calls to tls.* and secCtx.* methods.

    // peerCerts: const-ref to secCtx's internal map for range-for loops.
    const std::map<std::string, std::vector<unsigned char>>& peerCerts { secCtx.peerCerts() };

    // ============================================================
    // Attacker State Machine (Phase 2 Step 2)
    //
    // All attacker-specific state lives inside
    // `std::unique_ptr<AttackerBehavior> attacker`. The bool
    // `isAttacker` is kept as a cached copy for the ~8 fast-path
    // `if (isAttacker) return;` guards sprinkled across this
    // class; they avoid a vtable dispatch on every packet.
    // Step 7 (façade cleanup) can fold these into direct calls
    // to `attacker->isAttacker()` if we ever need an attacker
    // that wants to BE observed by those handlers.
    //
    // VehicleObs and the phase enum live in AttackerBehavior.h.
    // ============================================================
    std::unique_ptr<AttackerBehavior> attacker = std::make_unique<NoOpAttacker>();

    // The fake-message spec pulled from the attacker on the
    // tick it armed. Consumed by the ATTACK_FIRE self-message
    // handler, which turns it into a real SecureQuicWSM via
    // sendFakeCongestion(). Only valid between arming and
    // firing — the attacker has no way to arm twice.
    std::optional<FakeMessageSpec> pendingFakeMessage_;

    // Geographic verification state (Phase 2 Step 3).
    // Owns recentRoads + pendingClearances internally. All
    // road-history inserts and verify-request handling route
    // through this manager; it's pure-data and unit-tested.
    GeoWitnessManager geoWitness;

    // ============================================================
    // Helper: ECDSA sign + AES-256-GCM encrypt (V2I) + send
    // ============================================================
    void signEncryptAndSend(SecureQuicWSM* wsm) {
        uint64_t seq = wsm->getPacketNumber();
        double ts = wsm->getTimestamp();

        // Revision R1-4: the header (identity, kinematics, congestion
        // claim) is public by design (neighbours read it), so it is
        // not encrypted. It is signed and passed to AES-GCM as
        // associated data (bsmHeaderOf). With a session, the sender
        // timestamp travels only inside the ciphertext and is 0 on
        // the wire; without one, the cleartext timestamp is signed.
        const bool encrypt = !tlsSessionData.clientAppKey.empty() && !tlsSessionData.clientBaseIV.empty();
        if (encrypt) wsm->setTimestamp(0.0);
        const auto header = bsmHeaderOf(*wsm);

        if (encrypt) {
            auto ep = crypto->aesGcmEncryptAad(tlsSessionData.clientAppKey,
                                               CryptoEngine::serializeTimestamp(ts), header,
                                               seq, tlsSessionData.clientBaseIV);
            wsm->setEncryptedPayload(crypto->base64Encode(ep.ciphertext).c_str());
            wsm->setGcmTag(crypto->base64Encode(ep.tag).c_str());
            wsm->setGcmIV(crypto->base64Encode(ep.iv).c_str());
        }

        if (identity.ecdsaKey()) {
            auto toSign = CryptoEngine::bsmSignatureInput(
                    header, wsm->getEncryptedPayload(), wsm->getGcmTag(),
                    wsm->getGcmIV(), seq);

            auto sig = crypto->signECDSA(identity.ecdsaKey(), toSign);
            if (sig.empty()) {
                // Signing failed — do NOT send unsigned packet.
                delete wsm;
                return;
            }
            wsm->setEcdsaSignature(crypto->base64Encode(sig).c_str());
            wsm->setCertificate(crypto->base64Encode(identity.ecdsaPublicDer()).c_str());
            // Phase 3b: stamp cert binding fields so overheard V2I
            // telemetry passes L2 binding checks at peer vehicles.
            wsm->setCertL2Address(identity.l2Address());
            wsm->setCertCaSignature(crypto->base64Encode(myCertCaSignature).c_str());
            wsm->setCertValidFrom(identity.certValidFrom());
            wsm->setCertValidUntil(identity.certValidUntil());
            wsm->setCertSspBitmask(identity.sspBitmask());
        }

        // WP4: defer transmission by V2X TX pipeline cost (encrypt + sign).
        sendWsmWithLatency(wsm);
    }

    // verifyV2VSignature moved to SecurityContext.cc (Phase 2
    // Step 4). This thin inline delegate keeps the existing
    // call sites compiling unchanged.
    bool verifyV2VSignature(SecureQuicWSM* wsm) {
        return secCtx.verifyV2VSignature(wsm);
    }

    // ============================================================
    // V2V AUTH: build the canonical byte string that every
    // handshake signature covers. Keeping the signer and verifier
    // in one place guarantees they can't drift — any change to
    // the schema must touch this one method.
    //
    // The signed input binds:
    //   - sender's claimed vid          (identity)
    //   - addressed peer vid            (connectionId, prevents cross-peer replay)
    //   - sender's ephemeral x25519 pub
    //   - sender's ephemeral kyber pub
    //   - sender's kyber ciphertext     (only populated in KEY_REPLY)
    //   - tlsStage byte                 (distinguishes V2V_HELLO from V2V_KEY_REPLY)
    //
    // All transported-as-base64 strings are signed in their on-
    // the-wire base64 form; that's lexically unambiguous and
    // avoids a base64 decode on the signing path.
    // ============================================================
    // The handshake-signing helpers (buildHandshakeSigInput,
    // verifyPeerHandshake, signOutgoingV2VHandshake) used to live
    // here as private members. They moved to
    // tls/HandshakeProtocol.h so the RSU side can use the same
    // canonical sig format for V2I CLIENT_HELLO POP verification.
    // Single source of truth: signer and verifier can never drift.
    //
    // Thin wrapper that keeps the existing call sites in this
    // class clean while routing through the shared implementation.
    // Logs the rejection reason locally because HandshakeProtocol
    // is intentionally logging-agnostic (Phase 6 migrated to ioav::log
    // facade).
    bool verifyPeerHandshake(SecureQuicWSM* wsm, int tlsStage) {
        // Route through SecurityContext which already knows the
        // clock (Phase 3 Step 2 wired `clock_` into secCtx so
        // `verifyPeerHandshake` internally calls `clock_->now()`
        // for the cert-expiry gate).
        std::string reason;
        bool ok = secCtx.verifyPeerHandshake(wsm, tlsStage, &reason);
        if (!ok) {
            ioav::log::security().warn("{} V2V handshake from '{}' (stage {}) REJECTED — {}", myVid, wsm->getVehicleId(), tlsStage, reason);
        }
        return ok;
    }

    // Thin wrapper around HandshakeProtocol::signAndAttach that
    // pulls the identity material from this vehicle's tlsSessionData
    // + myCertCaSignature.
    //
    // Phase 3: the Phase 3 cert fields (validity window + L2
    // binding + SSP bitmask) are forwarded from `identity` so
    // the outgoing handshake wire carries the exact bytes the CA
    // signed. Any mutation between cert issuance and re-emission
    // would break the CA signature on the receiver side.
    void signOutgoingV2VHandshake(SecureQuicWSM* wsm, const std::string& peerVid, int tlsStage) {
        HandshakeProtocol::signAndAttach(
                crypto,
                identity.ecdsaKey(),
                myCertCaSignature,
                identity.ecdsaPublicDer(),
                myVid,
                peerVid,
                tlsStage,
                identity.certValidFrom(),
                identity.certValidUntil(),
                identity.l2Address(),
                identity.sspBitmask(),
                wsm);
    }

    // ============================================================
    // V2V TLS: Initiate X25519 key exchange with a peer
    // ============================================================
    void initiateV2VKeyExchange(const std::string& peerVid) {
        if (tls.v2vHelloWasSent(peerVid)) return;
        if (v2vSessions.count(peerVid) && v2vSessions[peerVid].state == TLSState::ESTABLISHED) return;
        if (secCtx.isUntrusted(peerVid)) return;
        if (myVid == "UNKNOWN" || !tlsEstablished) return;
        // Don't start a V2V handshake if we haven't received our
        // own CA attestation yet — the peer would reject the hello.
        if (myCertCaSignature.empty()) return;

        tls.markV2VHelloSent(peerVid);

        // Generate per-peer X25519 + Kyber key pairs.
        // v2vSeqOut for this peer is initialised to 0 on first
        // nextV2VSeq() call via std::map default insertion.
        TlsSession& v2vTs = v2vSessions[peerVid];
        tlsEngine.generateKeyPairs(v2vTs);
        tls.setV2VInitiator(peerVid, true);  // P3-1: direct call replaces adapter

        SecureQuicWSM* hello = new SecureQuicWSM("V2V_HELLO");
        populateWSM(hello);
        hello->setIsHandshake(true);
        hello->setTlsStage(10);
        hello->setVehicleId(myVid.c_str());
        hello->setSenderAddress(myId);
        hello->setRecipientAddress(LAddress::L2BROADCAST());
        hello->setX448Public(v2vTs.x448Public.c_str());
        hello->setKyberPublic(v2vTs.kyberPublicB64.c_str());
        hello->setConnectionId(peerVid.c_str());  // target peer vid
        // Sign & attach cert + CA sig. signOutgoingV2VHandshake must
        // be called LAST (after all ephemeral fields are set) so the
        // signature covers the final wire values.
        signOutgoingV2VHandshake(hello, peerVid, /*tlsStage=*/10);

        // CVE-4 FIX (initiator side): start V2V transcript with our
        // own V2V_HELLO. The responder appends the same V2V_HELLO
        // from fromWsm(msg). The initiator will later append the
        // V2V_KEY_REPLY before deriveTrafficKeys, ensuring both
        // sides derive from the same transcript.
        v2vTs.transcriptBuffer.clear();
        auto v2vChTranscript = HandshakeProtocol::serializeForTranscript(
                /*tlsStage=*/10, HandshakeProtocol::fromWsm(hello));
        v2vTs.transcriptBuffer.insert(v2vTs.transcriptBuffer.end(),
                v2vChTranscript.begin(), v2vChTranscript.end());

        sendDown(hello);

        ioav::log::tls().info("{} → {} V2V_HELLO sent (X25519: {}B, signed)", myVid, peerVid, v2vTs.x25519Public.size());
    }

    // ============================================================
    // V2V TLS: Send AES-256-GCM encrypted telemetry to all V2V peers
    // ============================================================
    void sendV2VEncrypted() {
        if (myVid == "UNKNOWN") return;

        for (auto& kv : v2vSessions) {
            const std::string& peerVid = kv.first;
            TlsSession& v2vTs = kv.second;

            if (v2vTs.state != TLSState::ESTABLISHED) continue;
            if (secCtx.isUntrusted(peerVid)) continue;

            uint64_t seq = telemetry.nextV2VSeq(peerVid);

            double speed = 0, accel = 0, heading = 0, px = 0, py = 0;
            if (mobility) {
                speed = mobility->getSpeed();
                heading = mobility->getHeading().getRad();
                auto pos = mobility->getPositionAt(simTime());
                px = pos.x; py = pos.y;
            }

            auto plaintext = crypto->serializePayload(myVid, seq, speed, accel, heading, px, py, simTime().dbl());

            // Initiator (client) encrypts with clientAppKey; Responder (server) with serverAppKey
            const bool iAmInitiator = tls.v2vIsInitiator(peerVid);
            auto& encKey = iAmInitiator ? v2vTs.clientAppKey : v2vTs.serverAppKey;
            auto& encIV  = iAmInitiator ? v2vTs.clientBaseIV : v2vTs.serverBaseIV;

            auto ep = crypto->aesGcmEncrypt(encKey, plaintext, seq, encIV);

            SecureQuicWSM* wsm = new SecureQuicWSM("V2V_SECURE");
            populateWSM(wsm);
            wsm->setIsHandshake(false);
            wsm->setVehicleId(myVid.c_str());
            wsm->setSenderAddress(myId);
            wsm->setRecipientAddress(LAddress::L2BROADCAST());
            wsm->setConnectionId(peerVid.c_str());  // intended recipient
            wsm->setPacketNumber(seq);
            wsm->setEncryptedPayload(crypto->base64Encode(ep.ciphertext).c_str());
            wsm->setGcmTag(crypto->base64Encode(ep.tag).c_str());
            wsm->setGcmIV(crypto->base64Encode(ep.iv).c_str());
            // ACAD-3: cleartext speed/position alongside encrypted payload.
            //
            // These fields are intentionally duplicated in plaintext
            // so the RSU's IDS (Mahalanobis ML detector, frequency
            // tracker, geo-witness, speed/gap checks) can inspect them
            // without decrypting. The encrypted payload carries the
            // same values inside the AES-256-GCM ciphertext — integrity
            // and replay protection come from the GCM tag + ECDSA
            // signature, not from hiding the speed value. Since
            // revision R1-4 the signature covers the cleartext header
            // itself (bsmHeaderOf), so a modified field fails it.
            wsm->setSpeed(speed);
            wsm->setPosx(px);
            wsm->setPosy(py);
            wsm->setTimestamp(simTime().dbl());

            // Sign V2V packet with ECDSA
            if (identity.ecdsaKey()) {
                // Revision R1-4: the signature also covers the public header.
                const auto header = bsmHeaderOf(*wsm);
                auto toSign = CryptoEngine::bsmSignatureInput(
                        header, wsm->getEncryptedPayload(), wsm->getGcmTag(),
                        wsm->getGcmIV(), seq);
                auto sig = crypto->signECDSA(identity.ecdsaKey(), toSign);
                if (sig.empty()) {
                    // Signing failed — do NOT send unsigned V2V packet.
                    delete wsm;
                    continue;
                }
                wsm->setEcdsaSignature(crypto->base64Encode(sig).c_str());
                wsm->setCertificate(crypto->base64Encode(identity.ecdsaPublicDer()).c_str());
            }

            // WP4: defer transmission by V2X TX pipeline cost (encrypt + sign).
            sendWsmWithLatency(wsm);
            telemetry.incEncryptedSent();

            // Log first 2 per peer.
            if (seq <= 2) {
                ioav::log::crypto().info("{} → {} AES-256-GCM encrypted (seq={}, {} bytes)", myVid, peerVid, seq, ep.ciphertext.size());
            }
        }
    }

    // selectAttackTarget() moved into SmartCongestionAttacker
    // (Phase 2 Step 2). The scoring logic now lives in
    // `AttackScoring::scoreTargets` + the attacker's own
    // `selectTarget()` private method; the ATTACK_FIRE
    // scheduling happens in the SEND_TELEMETRY handler once
    // `attacker->takeFakeMessage()` returns a non-null spec.

    std::string getCurrentRoad() {
        if (mobility && mobility->getCommandInterface()) {
            try {
                return mobility->getCommandInterface()->vehicle(myVid).getRoadId();
            } catch (const std::exception&) {
                // TraCI throws cRuntimeError (derives from std::runtime_error)
                // when the vehicle is not yet known to SUMO. Fall through.
            }
        }
        return "unknown_road";
    }

public:
    virtual ~IoavApp() {
        if (tlsRetryTimer_) { cancelAndDelete(tlsRetryTimer_); tlsRetryTimer_ = nullptr; }
        if (telemetryTimer) { cancelAndDelete(telemetryTimer); telemetryTimer = nullptr; }
        // P0-2 FIX: cancel one-shot messages that haven't fired yet.
        if (startTlsMsg_)  { cancelAndDelete(startTlsMsg_);  startTlsMsg_  = nullptr; }
        if (attackFireMsg_) { cancelAndDelete(attackFireMsg_); attackFireMsg_ = nullptr; }
        if (rampHoldMsg_)    { cancelAndDelete(rampHoldMsg_);    rampHoldMsg_    = nullptr; }
        if (rampReleaseMsg_) { cancelAndDelete(rampReleaseMsg_); rampReleaseMsg_ = nullptr; }
        // Cancel every pending clearance timer the geo-witness
        // manager is tracking. cancelAndDelete takes a cMessage*,
        // which is what we recorded into the manager under the
        // void*-keyed map. Cast back on retrieval.
        for (const void* k : geoWitness.allPendingKeys()) {
            cMessage* msg = static_cast<cMessage*>(const_cast<void*>(k));
            cancelAndDelete(msg);
            (void)geoWitness.consumePending(k);
        }
    }

    virtual void initialize(int stage) override {
        TraCIDemo11p::initialize(stage);
        if (stage == 1) {
            // Wire DI: the TlsHandshakeManager's engine reuses
            // our crypto pointer so a single MockCrypto
            // substitution covers every code path.
            tls.setCryptoEngine(crypto);
            telemetryTimer = new cMessage("SEND_TELEMETRY");
            // P0-2 FIX: store in member so destructor can cancel on early teardown.
            startTlsMsg_ = new cMessage("START_TLS");
            scheduleAt(simTime() + 2.0, startTlsMsg_);

            // Phase 5 Step 7: read cycle intervals from .ned params.
            int sendInt  = par("v2vSendInterval").intValue();
            int retryInt = par("v2vRetryInterval").intValue();
            telemetry = TelemetryEngine(sendInt, retryInt);

            // P1-2 FIX: cache replay-window par() values once at init.
            cachedReplayWindowSeconds_ = par("replayWindowSeconds").doubleValue();
            cachedReplayMaxEntries_ = static_cast<std::size_t>(par("replayMaxEntries").intValue());
            // R2-CRITICAL: use NED beaconInterval for telemetry timer, not hardcoded 1.0s.
            cachedBeaconInterval_ = par("beaconInterval").doubleValue();
            stopOnThreatAlert_    = par("stopOnThreatAlert").boolValue();
            // WP4: cache crypto-latency model params
            cryptoLatencyEnabled_ = par("cryptoLatencyEnabled").boolValue();
            cryptoLatencyScale_   = par("cryptoLatencyScale").doubleValue();
        }
    }

    // WP4: send a freshly-built outbound WSM, optionally deferred by
    // the V2X TX pipeline budget (AES-GCM encrypt + ECDSA sign).
    // Falls back to immediate sendDown() when the latency model is
    // disabled, preserving the legacy zero-time behaviour for
    // ablation runs.  Centralises the decision so every send path
    // (V2I telemetry, V2V encrypted, fake congestion, threat alert)
    // gets the same accounting.
    void sendWsmWithLatency(SecureQuicWSM* wsm) {
        if (cryptoLatencyEnabled_) {
            const double txCost =
                IoavCrypto::Latency::V2X_TX_PIPELINE_S * cryptoLatencyScale_;
            sendDelayedDown(wsm, SimTime(txCost, SIMTIME_S));
            cryptoTxDeferredCount_++;
        } else {
            sendDown(wsm);
        }
    }

    // Revision (frame sizes): every frame leaves with its wire size
    // (WireSizeOf.h) plus the application header, instead of the
    // fixed dataLengthBits Veins would give it.
    void sendDown(cMessage* msg) override {
        sizeFrame(msg);
        TraCIDemo11p::sendDown(msg);
    }
    void sendDelayedDown(cMessage* msg, simtime_t delay) override {
        sizeFrame(msg);
        TraCIDemo11p::sendDelayedDown(msg, delay);
    }
    void sizeFrame(cMessage* msg) {
        if (auto* w = dynamic_cast<SecureQuicWSM*>(msg)) {
            const std::size_t bytes = wireBytesOf(*w);
            w->setBitLength(headerLength + 8 * static_cast<int64_t>(bytes));
            auto& st = wireStats_[w->getName()];
            st.first += bytes;
            st.second++;
        }
    }
    std::map<std::string, std::pair<double, long>> wireStats_;  // name -> (bytes, frames)

    virtual void handleSelfMsg(cMessage* msg) override {
        if (strcmp(msg->getName(), "START_TLS") == 0) {
            if (mobility) myVid = mobility->getExternalId();

            // ── Attacker selection from .ned parameters ──
            //
            // Phase 5 Step 6: parameterized attacker — reads
            // attackerVehicleId and attackProbability from the .ned
            // file. Deterministic mode (default "V6") preserves
            // backward compat; probabilistic mode ("*") rolls the
            // dice per vehicle using attackProbability.
            {
                std::string attackerVid = par("attackerVehicleId").stdstringValue();
                double attackProb = par("attackProbability").doubleValue();
                auto uniformFn = [this](double lo, double hi) { return this->uniform(lo, hi); };

                bool shouldAttack = false;
                if (attackerVid == "*") {
                    // Probabilistic: each vehicle independently decides
                    shouldAttack = (uniform(0.0, 1.0) < attackProb);
                } else {
                    // Deterministic: named vehicle is always the attacker
                    shouldAttack = (myVid == attackerVid);
                }

                if (shouldAttack) {
                    // Phase 6 Step 4: wire orphaned NED params to attacker.
                    // minTrustPhase / maxTrustPhase control the random
                    // trust-phase duration; reconPhase is offset by the
                    // same delta so the total attack timeline shifts.
                    double minTP = par("minTrustPhase").doubleValue();
                    double maxTP = par("maxTrustPhase").doubleValue();
                    double trustPhase = uniform(minTP, maxTP);
                    double reconPhase = trustPhase
                        + (IdsConfig::ATK_RECON_PHASE_S - IdsConfig::ATK_TRUST_PHASE_S);
                    attacker   = std::make_unique<SmartCongestionAttacker>(
                        uniformFn, trustPhase, reconPhase,
                        par("atkClaimSpeedLo").doubleValue(),
                        par("atkClaimSpeedHi").doubleValue());
                    isAttacker = true;
                    ioav::log::attacker().info("{} selected as attacker (reconPhase={}s, fires ~t={}s)", myVid, reconPhase, reconPhase + IdsConfig::ATK_FIRE_DELAY_HI_S);
                    ioav::log::attacker().info("{} TRUST PHASE — appearing legitimate, planning attack", myVid);
                } else {
                    attacker   = std::make_unique<NoOpAttacker>();
                    isAttacker = false;
                    ioav::log::app().info("{} is a legitimate vehicle", myVid);
                }
            }
            attacker->onInit(myVid);

            // Generate X25519 + Kyber ephemeral keys for V2I TLS.
            // ECDSA identity + DER pub now come from the
            // VehicleIdentity member (Phase 2 Step 1).
            //
            // Phase 3 Step 3: thread `myId` (the L2 MAC inherited
            // from BaseApplLayer) into the identity so every
            // outgoing V2V handshake stamps the bound MAC onto the
            // wire. The receiver cross-checks against
            // `wsm->getSenderAddress()` to reject a stolen cert
            // replayed from a different MAC.
            tlsEngine.generateKeyPairs(tlsSessionData);
            identity.initialize(crypto, myVid, myId);

            ioav::log::tls().info("{} generated REAL X25519 key pair ({} bytes)", myVid, tlsSessionData.x25519Public.size());
            ioav::log::tls().info("{} generated ECDSA P-256 identity ({} bytes DER)", myVid, identity.ecdsaPublicDer().size());

            // Send CLIENT_HELLO to RSU.
            //
            // Phase 2 Step 0A: this message now carries a
            // proof-of-possession signature (handshakeSignature
            // field) so the RSU can verify the sender owns the
            // ECDSA private key matching the pubkey BEFORE
            // issuing a CA cert. The vehicle hasn't enrolled
            // yet, so myCertCaSignature is empty here — the POP
            // sig alone is what proves ownership of the priv key.
            //
            // Phase 2 Step 0B: kyberPublic is no longer set on
            // CLIENT_HELLO. The RSU stopped reading it (it never
            // touched the vehicle's Kyber pub for V2I) and
            // shipping ~2 KB of dead bytes per handshake on a
            // bandwidth-constrained DSRC channel was wasteful.
            // The kyberPublic field STAYS in SecureQuicWSM.msg —
            // V2V_HELLO and SERVER_HELLO still use it.
            SecureQuicWSM* wsm = new SecureQuicWSM("CLIENT_HELLO");
            populateWSM(wsm);
            wsm->setIsHandshake(true);
            wsm->setTlsStage(0);
            wsm->setVehicleId(myVid.c_str());
            wsm->setSenderAddress(myId);
            wsm->setRecipientAddress(LAddress::L2BROADCAST());
            wsm->setX448Public(tlsSessionData.x448Public.c_str());
            wsm->setCertificate(crypto->base64Encode(identity.ecdsaPublicDer()).c_str());
            // Sign LAST — the POP sig must cover the final wire
            // values of x448Public, certificate, and the empty
            // kyberPublic / kyberCiphertext. signAndAttach
            // overwrites certificate to keep the encoding
            // canonical even if base64 differs.
            //
            // Phase 3: CLIENT_HELLO pre-dates cert issuance so
            // the vehicle has no window / L2 / SSP to stamp yet.
            // Pass the sentinel values (0, 0, -1, 0); the RSU's
            // `verifyClientHelloPopFields` ignores them and only
            // validates the POP signature fields.
            HandshakeProtocol::signAndAttach(
                    crypto,
                    identity.ecdsaKey(),
                    /*caSig=*/{},  // not enrolled yet
                    identity.ecdsaPublicDer(),
                    myVid,
                    /*peerVid=*/"RSU",
                    /*tlsStage=*/0,
                    /*validFrom=*/0.0,
                    /*validUntil=*/0.0,
                    /*l2Address=*/-1,
                    /*sspBitmask=*/0u,
                    wsm);

            // Phase 3 Step 4: start accumulating the TLS 1.3
            // transcript. CLIENT_HELLO is always the first
            // message, so clear the buffer before appending to
            // avoid leftover state from a previous aborted
            // handshake attempt.
            tlsSessionData.transcriptBuffer.clear();
            auto chTranscript = HandshakeProtocol::serializeForTranscript(
                    /*tlsStage=*/0, HandshakeProtocol::fromWsm(wsm));
            tlsSessionData.transcriptBuffer.insert(
                    tlsSessionData.transcriptBuffer.end(),
                    chTranscript.begin(), chTranscript.end());

            sendDown(wsm);

            // AW-7: schedule first TLS retry in case SERVER_HELLO
            // is lost to MAC-layer collisions.
            tlsRetryCount_ = 0;
            if (!tlsRetryTimer_) tlsRetryTimer_ = new cMessage("TLS_RETRY");
            if (tlsRetryTimer_->isScheduled()) cancelEvent(tlsRetryTimer_);
            scheduleAt(simTime() + TLS_RETRY_BASE_S + uniform(0.0, 1.0),
                       tlsRetryTimer_);

            startTlsMsg_ = nullptr;  // P0-2: consumed — prevent double-free in dtor
            delete msg;
        }
        else if (msg == tlsRetryTimer_) {
            // AW-7 FIX: Re-send CLIENT_HELLO if TLS handshake hasn't
            // completed. Uses exponential backoff to reduce collision
            // probability under heavy channel load.
            //
            // IMPORTANT: we reuse the SAME ephemeral keys from the
            // original CLIENT_HELLO. Regenerating keys would create a
            // race condition: if the RSU already processed the first
            // CLIENT_HELLO and sent SERVER_HELLO, the retry would
            // overwrite the RSU's session with new keys, causing
            // HMAC mismatch on TLS_FINISHED.
            if (!tlsEstablished && tlsRetryCount_ < TLS_MAX_RETRIES) {
                tlsRetryCount_++;
                ioav::log::tls().info("{} TLS retry #{} — re-sending CLIENT_HELLO (same keys)", myVid, tlsRetryCount_);

                SecureQuicWSM* wsm = new SecureQuicWSM("CLIENT_HELLO");
                populateWSM(wsm);
                wsm->setIsHandshake(true);
                wsm->setTlsStage(0);
                wsm->setVehicleId(myVid.c_str());
                wsm->setSenderAddress(myId);
                wsm->setRecipientAddress(LAddress::L2BROADCAST());
                wsm->setX448Public(tlsSessionData.x448Public.c_str());
                wsm->setCertificate(crypto->base64Encode(identity.ecdsaPublicDer()).c_str());
                HandshakeProtocol::signAndAttach(
                        crypto, identity.ecdsaKey(), /*caSig=*/{},
                        identity.ecdsaPublicDer(), myVid, /*peerVid=*/"RSU",
                        /*tlsStage=*/0, /*validFrom=*/0.0, /*validUntil=*/0.0,
                        /*l2Address=*/-1, /*sspBitmask=*/0u, wsm);

                tlsSessionData.transcriptBuffer.clear();
                auto chTranscript = HandshakeProtocol::serializeForTranscript(
                        /*tlsStage=*/0, HandshakeProtocol::fromWsm(wsm));
                tlsSessionData.transcriptBuffer.insert(
                        tlsSessionData.transcriptBuffer.end(),
                        chTranscript.begin(), chTranscript.end());
                sendDown(wsm);

                // Exponential backoff: 1s, 2s, 4s, 8s, 16s (reuse timer)
                double backoff = TLS_RETRY_BASE_S * (1 << tlsRetryCount_) + uniform(0.0, 0.5);
                scheduleAt(simTime() + backoff, tlsRetryTimer_);
            }
            // Don't delete — tlsRetryTimer_ is a persistent member
        }
        else if (strcmp(msg->getName(), "SEND_TELEMETRY") == 0) {
            double now = simTime().dbl();

            // Track current road for geographic verification (all
            // vehicles). GeoWitnessManager handles the empty/
            // "unknown_road" filtering and the 60 s prune.
            std::string curRoad = getCurrentRoad();
            geoWitness.noteCurrentRoad(now, curRoad);
            geoWitness.pruneStale(now, 60.0);

            if (claimAtNextBeacon_) {
                claimAtNextBeacon_ = false;
                fireAttack();  // in place of this slot's regular BSM
            }
            else {
                sendTelemetry();
            }

            // Phase 2 Step 2: drive the attacker state machine
            // via its virtual interface. For a legitimate
            // vehicle this calls NoOpAttacker::onTick which is
            // a no-op; for V6 it drives the SmartCongestionAttacker
            // through TRUST → RECON → SELECT → DONE. All of
            // the observedVehicles / roadPositions /
            // chosenAttackRoad state is encapsulated inside
            // the attacker strategy.
            {
                TickContext ctx;
                ctx.now         = now;
                ctx.currentRoad = curRoad;
                if (mobility) {
                    auto pos = mobility->getPositionAt(simTime());
                    ctx.position = { pos.x, pos.y };
                }
                attacker->onTick(ctx);

                // If the attacker just transitioned to DONE it
                // arms a fake-message spec we can pull out
                // here. We schedule ATTACK_FIRE with a small
                // random delay to stagger it off the regular
                // telemetry burst (MAC collision avoidance).
                if (auto spec = attacker->takeFakeMessage()) {
                    pendingFakeMessage_ = *spec;
                    // P0-2 FIX: store in member for destructor cleanup.
                    attackFireMsg_ = new cMessage("ATTACK_FIRE");
                    const auto ramp = (par("attackerRamp").boolValue() && traciVehicle && mobility)
                            ? ioav::planRamp(mobility->getSpeed(), spec->claimedSpeed, par("atkRampDecel").doubleValue())
                            : ioav::RampPlan{};
                    if (ramp.duration > 0) {
                        // Slow down to the claim first, so that the fabricated
                        // BSM continues the motion of the BSMs before it.
                        rampTarget_ = spec->claimedSpeed;
                        traciVehicle->slowDown(rampTarget_, SimTime(ramp.duration));
                        rampHoldMsg_ = new cMessage("RAMP_HOLD");
                        scheduleAt(simTime() + ramp.duration, rampHoldMsg_);
                        scheduleAt(simTime() + ramp.duration + uniform(IdsConfig::ATK_FIRE_DELAY_LO_S,
                                                                       IdsConfig::ATK_FIRE_DELAY_HI_S), attackFireMsg_);
                        ioav::log::attacker().info("{} RAMP: slowing from {} to {} m/s over {} s ({} m/s^2)", myVid,
                                mobility->getSpeed(), rampTarget_, ramp.duration, ramp.decel);
                    }
                    else {
                        scheduleAt(simTime() + uniform(IdsConfig::ATK_FIRE_DELAY_LO_S,
                                                        IdsConfig::ATK_FIRE_DELAY_HI_S), attackFireMsg_);
                    }
                    if (auto* smart = dynamic_cast<SmartCongestionAttacker*>(attacker.get())) {
                        const auto& rep = smart->selectionReport();
                        ioav::log::attacker().info("{} SELECT at t={}: observed {} vehicles; passed {} roads in the last 60 s, {} inside the {}-{} s window",
                                myVid, rep.time, rep.observedVehicles, rep.roadsPassed, rep.candidates.size(),
                                IdsConfig::ATK_RECON_LO_S, IdsConfig::ATK_RECON_HI_S);
                        for (const auto& c : rep.candidates) {
                            ioav::log::attacker().info("{} SELECT candidate '{}': passed {} s ago, {} witnesses within {} m, score {}",
                                    myVid, c.road, c.timeSince, c.witnesses, IdsConfig::GEO_WITNESS_RADIUS_M, c.score);
                        }
                        if (rep.best.fellBack) {
                            ioav::log::attacker().info("{} SELECT: no eligible road, fell back to last road passed '{}'", myVid, rep.chosenRoad);
                        } else {
                            ioav::log::attacker().info("{} SELECT chose '{}' (score {}, {} witnesses, passed {} s ago)",
                                    myVid, rep.chosenRoad, rep.best.bestScore, rep.best.bestWitnesses, rep.best.bestTimeSince);
                        }
                    }
                    ioav::log::attacker().info("{} armed fake-congestion for '{}' at {} m/s", myVid, spec->roadId, spec->claimedSpeed);
                }
            }

            // V2V encrypted data every 3rd cycle.
            if (!isAttacker) {
                if (telemetry.shouldSendV2VThisTick()) {
                    sendV2VEncrypted();
                }
                if (telemetry.shouldRetryHandshakesThisTick()) {
                    retryPendingV2VHandshakes();
                }
            }

            scheduleAt(simTime() + cachedBeaconInterval_, telemetryTimer);
        }
        else if (msg == rampHoldMsg_) {
            // The slowDown has ended; hold the claimed speed until after the claim.
            traciVehicle->setSpeed(rampTarget_);
            ioav::log::attacker().info("{} RAMP: holding {} m/s (actual {} m/s)", myVid, rampTarget_, mobility->getSpeed());
            rampHoldMsg_ = nullptr;
            delete msg;
        }
        else if (msg == rampReleaseMsg_) {
            traciVehicle->setSpeed(-1);
            ioav::log::attacker().info("{} RAMP: speed control released", myVid);
            rampReleaseMsg_ = nullptr;
            delete msg;
        }
        else if (strcmp(msg->getName(), "ATTACK_FIRE") == 0) {
            attackFireMsg_ = nullptr;  // P0-2: consumed — prevent double-free in dtor
            delete msg;
            if (par("attackerTimingMatched").boolValue()) {
                // Timing-matched: no extra message. The claim takes the
                // place of the next regular BSM (SEND_TELEMETRY).
                claimAtNextBeacon_ = true;
                ioav::log::attacker().info("{} TIMED: claim deferred to the next regular BSM slot", myVid);
            }
            else {
                fireAttack();
            }
        }
        else if (geoWitness.isClearancePending(msg)) {
            auto fired = geoWitness.consumePending(msg);
            sendClearanceReport(fired.road, fired.passTime);
            delete msg;
        }
        else {
            TraCIDemo11p::handleSelfMsg(msg);
        }
    }

    // ============================================================
    // V2V: Retry pending V2V handshakes (resend V2V_HELLO)
    // ============================================================
    void retryPendingV2VHandshakes() {
        if (myVid == "UNKNOWN" || !tlsEstablished) return;
        if (myCertCaSignature.empty()) return;  // we can't sign our own hellos yet

        std::vector<std::string> pendingPeers;
        for (const auto& peerVid : tls.v2vHelloSentSet()) {
            if (!v2vSessions.count(peerVid) || v2vSessions[peerVid].state != TLSState::ESTABLISHED) {
                pendingPeers.push_back(peerVid);
            }
        }

        for (const auto& peerVid : pendingPeers) {
            if (secCtx.isUntrusted(peerVid)) continue;
            if (!v2vSessions.count(peerVid)) continue;

            TlsSession& v2vTs = v2vSessions[peerVid];

            SecureQuicWSM* hello = new SecureQuicWSM("V2V_HELLO");
            populateWSM(hello);
            hello->setIsHandshake(true);
            hello->setTlsStage(10);
            hello->setVehicleId(myVid.c_str());
            hello->setSenderAddress(myId);
            hello->setRecipientAddress(LAddress::L2BROADCAST());
            hello->setX448Public(v2vTs.x448Public.c_str());
            hello->setKyberPublic(v2vTs.kyberPublicB64.c_str());
            hello->setConnectionId(peerVid.c_str());
            signOutgoingV2VHandshake(hello, peerVid, /*tlsStage=*/10);

            // ── FIX: re-serialize transcript after RETRY signing ──
            // ECDSA is non-deterministic (random per-signature nonce k),
            // so the RETRY's signature differs from the original HELLO's.
            // The responder will serialize the RETRY (with the new sig)
            // into *its* transcript; the initiator must do the same,
            // otherwise SHA-384(transcript) diverges and HKDF derives
            // different AES-256-GCM keys on each side.
            v2vTs.transcriptBuffer.clear();
            auto retryTranscript = HandshakeProtocol::serializeForTranscript(
                    /*tlsStage=*/10, HandshakeProtocol::fromWsm(hello));
            v2vTs.transcriptBuffer.insert(v2vTs.transcriptBuffer.end(),
                    retryTranscript.begin(), retryTranscript.end());

            sendDown(hello);

            ioav::log::tls().info("{} → {} V2V_HELLO RETRY (pending session, signed)", myVid, peerVid);
        }

        // Also initiate with trusted peers we haven't tried yet (higher-vid fallback)
        for (const auto& kv : peerCerts) {
            const std::string& peerVid = kv.first;
            if (tls.v2vHelloWasSent(peerVid)) continue;
            if (v2vSessions.count(peerVid) && v2vSessions[peerVid].state == TLSState::ESTABLISHED) continue;
            if (secCtx.isUntrusted(peerVid)) continue;
            // Higher-vid vehicle initiates after timeout (lower-vid's V2V_HELLO may have been lost)
            initiateV2VKeyExchange(peerVid);
        }
    }

    // ============================================================
    // Normal Telemetry (broadcast, V2I encrypted)
    // ============================================================
    void sendTelemetry() {
        if (!tlsEstablished && !isAttacker) return;
        if (myVid == "UNKNOWN") return;

        SecureQuicWSM* wsm = new SecureQuicWSM("TELEMETRY");
        populateWSM(wsm);
        wsm->setIsHandshake(false);
        wsm->setSenderAddress(myId);
        wsm->setRecipientAddress(LAddress::L2BROADCAST());

        uint64_t seq = telemetry.nextPktSeq();
        double speed = 0, accel = 0, heading = 0, px = 0, py = 0;
        if (mobility) {
            speed = mobility->getSpeed();
            heading = mobility->getHeading().getRad();
            auto pos = mobility->getPositionAt(simTime());
            px = pos.x;
            py = pos.y;
        }

        wsm->setPacketNumber(seq);
        wsm->setVehicleId(myVid.c_str());
        wsm->setSpeed(speed);
        wsm->setAcceleration(accel);
        wsm->setHeading(heading);
        wsm->setPosx(px);
        wsm->setPosy(py);
        wsm->setTimestamp(simTime().dbl());
        signEncryptAndSend(wsm);
    }

    // ============================================================
    // Attack: Fake congestion (single attack type)
    //
    // Phase 2 Step 2: the road, speed, and accel now come from
    // the attacker strategy's `takeFakeMessage()` spec stored
    // in `pendingFakeMessage_` when ATTACK_FIRE was armed. All
    // crypto + wire construction stays here because it needs
    // TraCIDemo11p::populateWSM + signEncryptAndSend.
    // ============================================================
    // Sends the armed fabricated BSM: at ATTACK_FIRE, or in the next
    // telemetry slot when attackerTimingMatched is set.
    void fireAttack() {
        // Capture the target road BEFORE sendFakeCongestion
        // consumes pendingFakeMessage_ so we can log it.
        std::string firedRoad = pendingFakeMessage_.has_value()
                ? pendingFakeMessage_->roadId : std::string("<none>");
        sendFakeCongestion();
        ioav::log::attacker().info("{} fires SMART fake congestion at t={} on '{}' (threshold-evasion: claiming >=3.0 m/s)", myVid, simTime(), firedRoad);
        if (rampTarget_ > 0 && !rampReleaseMsg_) {
            rampReleaseMsg_ = new cMessage("RAMP_RELEASE");
            scheduleAt(simTime() + par("atkRampRelease").doubleValue(), rampReleaseMsg_);
        }
    }

    void sendFakeCongestion() {
        if (!pendingFakeMessage_.has_value()) return;
        const FakeMessageSpec& spec = *pendingFakeMessage_;

        SecureQuicWSM* wsm = new SecureQuicWSM("TELEMETRY");
        populateWSM(wsm);
        wsm->setIsHandshake(false);
        wsm->setVehicleId(myVid.c_str());
        wsm->setSenderAddress(myId);
        wsm->setRecipientAddress(LAddress::L2BROADCAST());
        wsm->setIsFakeCongestion(true);

        wsm->setCongestionRoad(spec.roadId.c_str());
        wsm->setClaimedSpeed(spec.claimedSpeed);
        if (par("attackerRamp").boolValue() && mobility) {
            // Kinematically consistent: the BSM reports the vehicle's actual
            // motion, as sendTelemetry does.
            wsm->setSpeed(mobility->getSpeed());
            wsm->setAcceleration(0.0);
            wsm->setHeading(mobility->getHeading().getRad());
            const auto pos = mobility->getPositionAt(simTime());
            wsm->setPosx(pos.x);
            wsm->setPosy(pos.y);
        }
        else {
            wsm->setSpeed(spec.claimedSpeed);
            wsm->setAcceleration(spec.claimedAccel);
        }
        wsm->setTimestamp(simTime().dbl());
        wsm->setPacketNumber(telemetry.nextPktSeq());
        signEncryptAndSend(wsm);

        pendingFakeMessage_.reset();
    }

    // ============================================================
    // Geographic IDS: Send clearance report to RSU
    //
    // Phase 3 Step 5: every clearance report is now an authenticated
    // IEEE-1609.2-style SignedData PDU. The vehicle:
    //   1. Generates a 32-bit replay nonce via the injected RNG.
    //   2. Populates the cert attestation fields (validity window,
    //      L2 binding, SSP bitmask, caSignature) so the RSU can
    //      re-run the four-step cert gate on receive.
    //   3. Signs the canonical witness bytes (vid, road, passTime,
    //      timestamp, nonce) under its ECDSA private key.
    //   4. Writes the base64-encoded signature into
    //      `witnessSignature` on the wire.
    //
    // If we haven't received our CA attestation yet we do NOT emit
    // the clearance — the RSU would reject it at the cert-lookup
    // gate anyway and it would just clutter the IDS logs. This also
    // prevents the pre-Phase-2 "anonymous clearance spam" from
    // re-opening.
    // ============================================================
    void sendClearanceReport(const std::string& road, double whenPassed) {
        if (myCertCaSignature.empty()) {
            ioav::log::geo().info("{} skipping clearance for road '{}' — not yet CA-attested", myVid, road);
            return;
        }
        if (!identity.ecdsaKey()) {
            ioav::log::geo().info("{} skipping clearance for road '{}' — no ECDSA key", myVid, road);
            return;
        }

        SecureQuicWSM* wsm = new SecureQuicWSM("CLEARANCE_REPORT");
        populateWSM(wsm);
        wsm->setIsHandshake(false);
        wsm->setVehicleId(myVid.c_str());
        wsm->setSenderAddress(myId);
        wsm->setRecipientAddress(LAddress::L2BROADCAST());
        wsm->setIsClearanceReport(true);
        wsm->setVerifyRoad(road.c_str());
        wsm->setPassTime(whenPassed);
        wsm->setTimestamp(clock_.now());
        wsm->setPacketNumber(telemetry.nextPktSeq());

        // ── Phase 3 Step 5: attach cert attestation + SSP ──
        //
        // These are exactly the same four fields the V2V handshake
        // puts on the wire (see signOutgoingV2VHandshake) — the RSU
        // runs the identical cert gate on receive so they MUST be
        // populated consistently with what the CA signed at enrol
        // time. Pulling them straight out of `identity` guarantees
        // byte-for-byte equivalence with the CA signature input.
        wsm->setCertificate(crypto->base64Encode(identity.ecdsaPublicDer()).c_str());
        wsm->setCertCaSignature(crypto->base64Encode(myCertCaSignature).c_str());
        wsm->setCertValidFrom(identity.certValidFrom());
        wsm->setCertValidUntil(identity.certValidUntil());
        wsm->setCertL2Address(identity.l2Address());
        wsm->setCertSspBitmask(identity.sspBitmask());

        // ── Phase 3 Step 5 / Phase 6 Step 5: replay nonce ──
        //
        // Phase 6: widened from 32 to 64 random bits to eliminate
        // birthday-bound collision risk at fleet scale (>10k vehicles).
        // Decoded little-endian from an 8-byte randomBytes() draw.
        // Reading through ICryptoEngine (not rand() or /dev/urandom)
        // keeps the RNG behind DI so MockCrypto can pin it to a known
        // value for tests.
        //
        // The witness fields are assembled into a WitnessReport::
        // WitnessFields struct and signed by WitnessReport::sign,
        // which in turn calls canonicalBytes and signECDSA under
        // the same engine the rest of the sim uses. Both signer and
        // verifier call the same canonicalBytes helper so they can
        // never drift.
        auto nonceBytes = crypto->randomBytes(8);
        uint64_t nonce = 0;
        if (nonceBytes.size() == 8) {
            for (int i = 0; i < 8; i++)
                nonce |= static_cast<uint64_t>(nonceBytes[i]) << (8 * i);
        }
        wsm->setWitnessNonce(nonce);

        ioav::security::WitnessFields wf;
        wf.vid          = myVid;
        wf.road         = road;
        wf.passTime     = whenPassed;
        wf.msgTimestamp = wsm->getTimestamp();
        wf.nonce        = nonce;

        auto sigBytes = ioav::security::sign(crypto, identity.ecdsaKey(), wf);
        if (sigBytes.empty()) {
            ioav::log::geo().info("{} WitnessReport::sign FAILED — dropping clearance", myVid);
            delete wsm;
            return;
        }
        wsm->setWitnessSignature(crypto->base64Encode(sigBytes).c_str());

        // Deliver via signEncryptAndSend so the usual per-message
        // ECDSA-over-payload signature also gets written — the RSU's
        // telemetry path trusts that signature for general auth;
        // the witness-specific signature is the Phase 3 addition on
        // top of, not instead of, the existing one.
        signEncryptAndSend(wsm);

        { std::ostringstream hx; hx << "0x" << std::hex << nonce;
          ioav::log::geo().info("{} reports road '{}' was CLEAR (passed at t={}, nonce={})", myVid, road, whenPassed, hx.str()); }
    }

    // ============================================================
    // Handle incoming messages — V2I + V2V
    // ============================================================
    virtual void onWSM(BaseFrame1609_4* frame) override {
        SecureQuicWSM* msg = dynamic_cast<SecureQuicWSM*>(frame);
        if (!msg) return;

        // ── Geographic verification request from RSU ──
        //
        // GeoWitnessManager owns the witness-eligibility logic;
        // this handler just shapes the IO (jitter generation,
        // cMessage scheduling) that the manager can't touch
        // because it doesn't link OMNeT++.
        if (msg->isVerifyRequest()) {
            std::string road = msg->getVerifyRoad();
            double curTime = simTime().dbl();
            // 0–500 ms jitter to stagger responses across the
            // witness set (avoids MAC-layer collision).
            double jitter = uniform(0.0, 0.5);
            auto pc = geoWitness.handleVerifyRequest(curTime, road, jitter);
            if (pc.has_value()) {
                cMessage* clrMsg = new cMessage("SEND_CLEARANCE");
                geoWitness.recordPending(clrMsg, pc->road, pc->passTime);
                scheduleAt(simTime() + pc->jitter, clrMsg);
            }
            return;
        }

        // ── RSU control messages ──
        if (strcmp(msg->getName(), "BLOCK_CMD") == 0) {
            if (std::string(msg->getVehicleId()) == myVid) {
                // Stop sending telemetry
                if (telemetryTimer && telemetryTimer->isScheduled()) cancelEvent(telemetryTimer);
                tlsEstablished = false;
                isAttacker = false;  // stop attack behavior

                findHost()->getDisplayString().setTagArg("i", 1, "red");
                if (mobility && mobility->getCommandInterface()) {
                    try {
                        std::string vid = mobility->getExternalId();
                        // Turn dark red to indicate blocked
                        mobility->getCommandInterface()->vehicle(vid).setColor(TraCIColor(180, 0, 0, 255));
                        // Force vehicle to slow down and stop over 5 seconds
                        mobility->getCommandInterface()->vehicle(vid).slowDown(0, SimTime(5, SIMTIME_S));
                        // Set max speed to 0 so it stays stopped permanently
                        mobility->getCommandInterface()->vehicle(vid).setSpeed(0);
                    } catch (const std::exception& e) {
                        ioav::log::security().warn("{} TraCI stop failed: {}", myVid, e.what());
                    }
                }
                ioav::log::security().warn("{} received BLOCK_CMD — stopping vehicle on road", myVid);
            }
            return;
        }

        if (strcmp(msg->getName(), "CONGESTION_ALERT") == 0) {
            if (isAttacker) return;
            congestionWarnings++;
            findHost()->getDisplayString().setTagArg("i", 1, "yellow");
            if (mobility && mobility->getCommandInterface()) {
                try {
                    mobility->getCommandInterface()->vehicle(myVid).setColor(TraCIColor(255, 255, 0, 255));
                } catch (const std::exception&) { /* vehicle gone */ }
            }
            return;
        }

        if (strcmp(msg->getName(), "BRAKING_ALERT") == 0) {
            if (isAttacker) return;
            brakingWarnings++;
            findHost()->getDisplayString().setTagArg("i", 1, "orange");
            if (mobility && mobility->getCommandInterface()) {
                try {
                    mobility->getCommandInterface()->vehicle(myVid).setColor(TraCIColor(255, 165, 0, 255));
                } catch (const std::exception&) { /* vehicle gone */ }
            }
            return;
        }

        if (strcmp(msg->getName(), "THREAT_ALERT") == 0) {
            // TK-2 FIX: verify the RSU's ECDSA signature before acting.
            // Without this, any node on the 802.11p channel could forge
            // a THREAT_ALERT and mass-revoke vehicles via DoS.
            //
            // The vehicle uses the CA public key received during TLS
            // enrollment (stored in identity.caPublicDer()) to verify.
            // Vehicles that haven't enrolled yet (caPublicDer empty)
            // ignore THREAT_ALERTs — they have no trust state to corrupt.
            if (caPublicDer.empty()) return;  // Not enrolled, ignore
            {
                std::string sigB64 = msg->getEcdsaSignature();
                std::string caPubB64 = msg->getCertificate();
                if (sigB64.empty() || caPubB64.empty()) {
                    ioav::log::security().warn("{} ignoring unsigned THREAT_ALERT", myVid);
                    return;  // Unsigned alert → ignore
                }
                // Reconstruct signed data: vid || timestamp (BE microseconds)
                std::string alertVidStr = msg->getVehicleId();
                std::vector<unsigned char> alertData(alertVidStr.begin(), alertVidStr.end());
                uint64_t alertTs = static_cast<uint64_t>(msg->getTimestamp() * 1e6);
                CryptoSizes::appendBigEndian64(alertData, alertTs);
                auto sig = crypto->base64Decode(sigB64);
                // Verify against the CA pubkey we received during enrollment
                IoavCrypto::EvpPkeyPtr caPub{ crypto->loadECDSAPublicKeyDer(caPublicDer) };
                if (!caPub || !crypto->verifyECDSA(caPub.get(), alertData, sig)) {
                    ioav::log::security().warn("{} THREAT_ALERT signature INVALID — ignoring forged alert", myVid);
                    return;
                }
            }

            std::string threatVid = msg->getVehicleId();

            // If this THREAT_ALERT is about ME — I've been caught, stop immediately
            if (threatVid == myVid) {
                if (!tlsEstablished && !isAttacker) return;  // already blocked, ignore duplicates
                if (telemetryTimer && telemetryTimer->isScheduled()) cancelEvent(telemetryTimer);
                tlsEstablished = false;
                isAttacker = false;
                findHost()->getDisplayString().setTagArg("i", 1, "red");
                // Revision R1-2: a revoked vehicle stops sending (its
                // credentials are gone) but keeps driving. The submitted
                // build also halted it in its lane permanently
                // (stopOnThreatAlert = true reproduces that).
                if (stopOnThreatAlert_ && mobility && mobility->getCommandInterface()) {
                    try {
                        std::string vid = mobility->getExternalId();
                        mobility->getCommandInterface()->vehicle(vid).setColor(TraCIColor(180, 0, 0, 255));
                        mobility->getCommandInterface()->vehicle(vid).slowDown(0, SimTime(5, SIMTIME_S));
                        mobility->getCommandInterface()->vehicle(vid).setSpeed(0);
                    } catch (const std::exception& e) {
                        ioav::log::security().warn("{} TraCI stop failed: {}", myVid, e.what());
                    }
                }
                ioav::log::security().warn("{} received THREAT_ALERT — credentials revoked{}", myVid,
                                           stopOnThreatAlert_ ? ", vehicle STOPPED on road" : ", telemetry stopped");
                return;
            }

            if (isAttacker) return;  // attackers ignore alerts about OTHER vehicles
            secCtx.markUntrusted(threatVid);
            secCtx.unmarkTrusted(threatVid);
            if (myVid != "UNKNOWN") {
                ioav::log::security().info("{} marked '{}' as UNTRUSTED (RSU threat alert)", myVid, threatVid);
            }
            findHost()->getDisplayString().setTagArg("i", 1, "green");
            if (mobility && mobility->getCommandInterface()) {
                try {
                    mobility->getCommandInterface()->vehicle(myVid).setColor(TraCIColor(0, 255, 0, 255));
                } catch (const std::exception&) { /* vehicle gone */ }
            }
            return;
        }

        // ============================================================
        // V2I TLS HANDSHAKE — SERVER_HELLO from RSU
        //
        // Real Kyber-768 (ML-KEM-768) KEM: vehicle is the
        // encapsulator. We receive RSU's Kyber public, kyberEncaps
        // against it, and send the resulting ciphertext back in
        // TLS_FINISHED. The RSU then decapsulates with its private
        // key. Both sides arrive at the same 32-byte Kyber shared
        // secret. Sizes: pub=1184, priv=2400, ct=1088, ss=32.
        //
        // SAFETY: every step is guarded. On ANY crypto failure we
        // refuse to advance the session state, drop the reply on
        // the floor, and log the specific field that failed. A
        // prior revision unconditionally set tlsEstablished=true
        // after clientComputeSharedSecret regardless of whether
        // the crypto actually produced valid output — that's the
        // bug this guards against.
        // ============================================================
        if (msg->isHandshake() && msg->getTlsStage() == 1) {
            // Guard: ignore duplicate SERVER_HELLOs from other RSUs
            // once our TLS session is already established.
            //
            // AW-1 NOTE: The vehicle does NOT authenticate the RSU's
            // identity in this handshake. Real TLS 1.3 uses
            // CertificateVerify (RFC 8446 §4.4.3) for server auth.
            // In production V2X, RSU identity would be verified via
            // IEEE 1609.2 enrollment certificates from a root CA.
            // This simulation assumes trusted RSU infrastructure.
            if (tlsEstablished) return;

            // AW-7 fix: cancel the retry timer — SERVER_HELLO arrived,
            // no need to retry. This prevents the race condition where
            // a retry overwrites RSU session state.
            if (tlsRetryTimer_ && tlsRetryTimer_->isScheduled()) {
                cancelEvent(tlsRetryTimer_);
            }

            std::vector<unsigned char> rsuX25519Pub = crypto->base64Decode(msg->getX448Public());
            std::vector<unsigned char> rsuKyberPub = crypto->base64Decode(msg->getKyberPublic());

            // Phase 3 Step 2/3/5: the RSU now stamps the cert
            // validity window + L2 binding + SSP bitmask alongside
            // the CA signature. We enroll the identity atomically
            // via `setEnrollment(...)` so every field arrives in
            // lockstep — there's no window where the identity
            // is half-enrolled (caSig set but validFrom missing).
            //
            // If either the CA pubkey or the attestation is missing,
            // we skip enrollment entirely — a half-baked SERVER_HELLO
            // should not populate partial state that downstream V2V
            // handshakes would try to re-emit.
            std::string caKeyB64 = msg->getConnectionId();
            std::string caSigB64 = msg->getCertCaSignature();
            if (!caKeyB64.empty() && !caSigB64.empty()) {
                const double   rxValidFrom  = msg->getCertValidFrom();
                const double   rxValidUntil = msg->getCertValidUntil();
                const uint32_t rxSspBitmask = msg->getCertSspBitmask();
                // Sanity-check the L2 the RSU bound us to against
                // our own L2. A mismatch means the RSU issued a
                // cert bound to a different MAC — reject enrollment
                // rather than silently accepting a cert we cannot
                // use. This prevents a misconfigured RSU from
                // poisoning our local cert cache.
                const long rxL2 = msg->getCertL2Address();
                if (rxL2 != identity.l2Address()) {
                    { std::ostringstream hx; hx << "0x" << std::hex << identity.l2Address() << " got 0x" << rxL2;
                      ioav::log::security().info("{} SERVER_HELLO cert L2 mismatch — expected {} — enrollment REFUSED", myVid, hx.str()); }
                    tls.incHandshakeFailed();  // P3-1: direct call replaces CounterRef adapter
                    return;
                }
                // Phase 5 Step 3: validate base64Decode before enrollment.
                auto decodedCaSig = crypto->base64Decode(caSigB64);
                auto decodedCaKey = crypto->base64Decode(caKeyB64);
                if (decodedCaSig.empty() || decodedCaKey.empty()) {
                    ioav::log::security().info("{} SERVER_HELLO malformed base64 CA data — enrollment REFUSED", myVid);
                    tls.incHandshakeFailed();  // P3-1: direct call replaces CounterRef adapter
                    return;
                }
                identity.setEnrollment(
                        decodedCaSig,
                        decodedCaKey,
                        rxValidFrom,
                        rxValidUntil,
                        rxSspBitmask);
                { std::ostringstream hx; hx << "L2=0x" << std::hex << rxL2 << ", ssp=0x" << rxSspBitmask;
                  ioav::log::security().info("{} enrolled — CA pub {} B, attestation {} B, window [{},{}], {}", myVid, caPublicDer.size(), myCertCaSignature.size(), rxValidFrom, rxValidUntil, hx.str()); }
            }

            // Pre-flight: the RSU must have sent a 32-byte X25519
            // pub and a 1184-byte Kyber-768 pub. Reject early.
            if (rsuX25519Pub.size() != 32 || rsuKyberPub.size() != 1184) {
                ioav::log::tls().warn("{} SERVER_HELLO has wrong-size keys (x25519={}B, kyber={}B) — handshake ABORTED", myVid, rsuX25519Pub.size(), rsuKyberPub.size());
                tls.incHandshakeFailed();  // P3-1: direct call replaces CounterRef adapter
                return;
            }

            ioav::log::tls().info("{} received RSU X25519 public ({} bytes), Kyber pub ({} bytes)", myVid, rsuX25519Pub.size(), rsuKyberPub.size());

            // Client side: X25519 derive + Kyber encaps. Encaps fills
            // tlsSessionData.kyberCiphertextOut with the 1088-byte ct
            // we must transmit in TLS_FINISHED.
            tlsEngine.clientComputeSharedSecret(tlsSessionData, rsuX25519Pub, rsuKyberPub);

            // Post-condition: both halves of the hybrid SS must
            // have the RFC-mandated sizes, and the Kyber ct we
            // must ship back must be 1088 bytes. Anything else
            // means the crypto silently failed.
            if (tlsSessionData.x25519SharedSecret.size() != 32 ||
                tlsSessionData.kyberSharedSecret.size()  != 32 ||
                tlsSessionData.kyberCiphertextOut.size() != 1088) {
                ioav::log::tls().warn("{} clientComputeSharedSecret FAILED (x25519SS={}B, kyberSS={}B, kyberCt={}B) — handshake ABORTED", myVid, tlsSessionData.x25519SharedSecret.size(), tlsSessionData.kyberSharedSecret.size(), tlsSessionData.kyberCiphertextOut.size());
                tls.incHandshakeFailed();  // P3-1: direct call replaces CounterRef adapter
                return;
            }

            ioav::log::tls().info("{} X25519 shared secret ({} bytes, REAL ECDH) + Kyber shared secret ({} bytes, real KEM)", myVid, tlsSessionData.x25519SharedSecret.size(), tlsSessionData.kyberSharedSecret.size());

            // Phase 3 Step 4: append SERVER_HELLO bytes to the
            // running TLS 1.3 transcript BEFORE deriveTrafficKeys.
            // deriveTrafficKeys uses SHA384(transcriptBuffer) as the
            // context for HKDF-Expand-Label — the transcript MUST
            // contain {CLIENT_HELLO ∥ SERVER_HELLO} at that point,
            // matching the RSU's transcript state when it calls the
            // same function in the TLS_FINISHED handler (RFC 8446
            // §7.1: handshake keys use Hash(CH..SH)).
            auto shTranscript = HandshakeProtocol::serializeForTranscript(
                    /*tlsStage=*/1, HandshakeProtocol::fromWsm(msg));
            tlsSessionData.transcriptBuffer.insert(
                    tlsSessionData.transcriptBuffer.end(),
                    shTranscript.begin(), shTranscript.end());

            if (!tlsEngine.deriveTrafficKeys(tlsSessionData)) {
                ioav::log::tls().warn("{} deriveTrafficKeys FAILED — handshake ABORTED", myVid);
                tls.incHandshakeFailed();  // P3-1: direct call replaces CounterRef adapter
                return;
            }

            ioav::log::tls().info("{} HKDF complete — appKey={}... IV={}...", myVid, crypto->base64Encode(tlsSessionData.clientAppKey).substr(0, 12), crypto->base64Encode(tlsSessionData.clientBaseIV).substr(0, 8));

            // Finished verify_data now covers the full transcript
            // — see TlsHybridEngine::computeFinishedVerify for the
            // RFC 8446 §4.4.4 derivation. Output is 48 bytes
            // (SHA-384), not the old 32 (SHA-256 constant-label
            // forgery hole).
            auto finishedHmac = tlsEngine.computeFinishedVerify(
                    tlsSessionData.clientHsKey, tlsSessionData.transcriptBuffer);
            if (finishedHmac.size() != 48) {
                ioav::log::tls().warn("{} computeFinishedVerify FAILED — handshake ABORTED", myVid);
                tls.incHandshakeFailed();  // P3-1: direct call replaces CounterRef adapter
                return;
            }

            // Send TLS_FINISHED x3 for reliability on the unreliable
            // 802.11p broadcast channel. MAC-layer collisions can
            // silently drop the single-shot packet, leaving the RSU
            // in SERVER_HELLO and the vehicle in a phantom ESTABLISHED
            // state. Stagger by 100 ms to avoid self-collision.
            std::string hmacB64 = crypto->base64Encode(finishedHmac);
            std::string kyberCtB64 = crypto->base64Encode(tlsSessionData.kyberCiphertextOut);
            long rsuL2 = msg->getSenderAddress();
            for (int i = 0; i < 3; i++) {
                SecureQuicWSM* reply = new SecureQuicWSM("TLS_FINISHED");
                populateWSM(reply);
                reply->setIsHandshake(true);
                reply->setTlsStage(2);
                reply->setVehicleId(myVid.c_str());
                reply->setSenderAddress(myId);
                reply->setRecipientAddress(LAddress::L2Type(rsuL2));
                reply->setConnectionId(hmacB64.c_str());
                reply->setKyberCiphertext(kyberCtB64.c_str());
                if (i == 0) {
                    sendDown(reply);
                } else {
                    sendDelayedDown(reply, SimTime(i * 100, SIMTIME_MS));
                }
            }

            tlsEstablished = true;
            tlsSessionData.state = TLSState::ESTABLISHED;

            // Phase 3 Step 4: wipe the transcript now that the
            // handshake is established. Finished has been computed
            // and shipped — there's no further use for the plaintext
            // handshake bytes, and holding them on the heap for the
            // life of the session just adds memory pressure and
            // marginal leak surface.
            OPENSSL_cleanse(tlsSessionData.transcriptBuffer.data(),
                            tlsSessionData.transcriptBuffer.size());
            tlsSessionData.transcriptBuffer.clear();

            findHost()->getDisplayString().setTagArg("i", 1, "green");
            if (mobility && mobility->getCommandInterface()) {
                try {
                    mobility->getCommandInterface()->vehicle(mobility->getExternalId()).setColor(TraCIColor(0, 255, 0, 255));
                } catch (const std::exception&) { /* vehicle gone */ }
            }
            ioav::log::tls().info("{} V2I TLS 1.3 ESTABLISHED (X25519 + Kyber hybrid, AES-256-GCM)", myVid);

            if (!telemetryTimer->isScheduled()) {
                scheduleAt(simTime() + cachedBeaconInterval_, telemetryTimer);
            }
            return;
        }

        // ============================================================
        // V2V TLS: V2V_HELLO — peer requests key exchange
        //
        // SAFETY: this handler has a three-stage gate.
        //   (1) verifyPeerHandshake: peer's cert must be CA-signed
        //       AND the peer's handshake signature must verify.
        //   (2) size gate: peer's X25519 + Kyber pubs must be the
        //       RFC-mandated sizes before touching KEM.
        //   (3) post-condition: after clientComputeSharedSecret,
        //       all secret sizes must match expected lengths.
        // Prior to Phase 1 hardening, step 1 was ENTIRELY MISSING
        // and step 3 was absent, letting an attacker bootstrap
        // trust with zero authentication.
        // ============================================================
        if (msg->isHandshake() && msg->getTlsStage() == 10) {
            std::string peerVid = msg->getVehicleId();
            std::string targetVid = msg->getConnectionId();

            // Only respond if addressed to us
            if (targetVid != myVid) return;
            if (myVid == "UNKNOWN" || !tlsEstablished) return;
            if (secCtx.isUntrusted(peerVid)) return;

            // Already have established session? Skip
            if (v2vSessions.count(peerVid) && v2vSessions[peerVid].state == TLSState::ESTABLISHED) return;

            // STAGE 1: authenticate BEFORE generating any keys.
            // Verifying the peer proves: (a) their cert is
            // CA-blessed, (b) they own the ECDSA privkey matching
            // it, (c) the signature binds to these specific
            // ephemeral values (replay-protected).
            if (!verifyPeerHandshake(msg, /*tlsStage=*/10)) {
                secCtx.incUnauth();
                secCtx.markUntrusted(peerVid);  // don't entertain future hellos from this vid
                return;
            }

            // STAGE 2: size-check peer inputs before doing any KEM.
            auto peerX25519 = crypto->base64Decode(msg->getX448Public());
            auto peerKyber  = crypto->base64Decode(msg->getKyberPublic());
            if (peerX25519.size() != 32 || peerKyber.size() != 1184) {
                ioav::log::tls().warn("{} V2V_HELLO from '{}' has wrong-size pubs (x25519={}B, kyber={}B) — REJECTED", myVid, peerVid, peerX25519.size(), peerKyber.size());
                tls.incV2VRejectedBadCrypto();  // P3-1: direct call replaces CounterRef adapter
                return;
            }

            // Handle collision: both sent V2V_HELLO to each other
            if (tls.v2vHelloWasSent(peerVid)) {
                if (myVid < peerVid) return; // I'm initiator (lower vid wins), wait for their V2V_KEY_REPLY
                // They win as initiator — I become responder
                tls.clearV2VHelloSent(peerVid);
                v2vSessions.erase(peerVid);
            }

            // Generate V2V keys as responder. v2vSeqOut for
            // this peer is initialised on first nextV2VSeq()
            // via std::map default insertion.
            TlsSession& v2vTs = v2vSessions[peerVid];
            tlsEngine.generateKeyPairs(v2vTs);
            tls.setV2VInitiator(peerVid, false);  // P3-1: direct call replaces adapter

            // V2V responder plays the encapsulator role: encaps
            // against the initiator's Kyber pub, ship the ct back
            // in V2V_KEY_REPLY. The initiator decapsulates.
            tlsEngine.clientComputeSharedSecret(v2vTs, peerX25519, peerKyber);

            // STAGE 3: every derived byte must have the right size.
            if (v2vTs.x25519SharedSecret.size() != 32 ||
                v2vTs.kyberSharedSecret.size()  != 32 ||
                v2vTs.kyberCiphertextOut.size() != 1088) {
                ioav::log::tls().warn("{} clientComputeSharedSecret for '{}' produced bad sizes (x25519SS={}B, kyberSS={}B, kyberCt={}B) — REJECTED", myVid, peerVid, v2vTs.x25519SharedSecret.size(), v2vTs.kyberSharedSecret.size(), v2vTs.kyberCiphertextOut.size());
                v2vSessions.erase(peerVid);  // drop the half-built session
                tls.incV2VRejectedBadCrypto();  // P3-1: direct call replaces CounterRef adapter
                return;
            }

            // CVE-4 FIX: accumulate V2V_HELLO into the transcript
            // before deriveTrafficKeys so the key schedule is bound
            // to the actual handshake messages (RFC 8446 §7.1).
            // Without this, transcriptHash = SHA384("") = constant
            // for all V2V sessions, breaking transcript binding.
            v2vTs.transcriptBuffer.clear();
            auto v2vHelloTranscript = HandshakeProtocol::serializeForTranscript(
                    /*tlsStage=*/10, HandshakeProtocol::fromWsm(msg));
            v2vTs.transcriptBuffer.insert(v2vTs.transcriptBuffer.end(),
                    v2vHelloTranscript.begin(), v2vHelloTranscript.end());

            if (!tlsEngine.deriveTrafficKeys(v2vTs)) {
                ioav::log::tls().warn("{} deriveTrafficKeys for '{}' FAILED — REJECTED", myVid, peerVid);
                v2vSessions.erase(peerVid);
                tls.incV2VRejectedBadCrypto();  // P3-1: direct call replaces CounterRef adapter
                return;
            }

            v2vTs.state = TLSState::ESTABLISHED;
            tls.incV2VKeysExchanged();  // P3-1: direct call replaces CounterRef adapter

            ioav::log::tls().info("{} ↔ {} X25519 shared secret ({} bytes, REAL ECDH)", myVid, peerVid, v2vTs.x25519SharedSecret.size());
            ioav::log::tls().info("{} ↔ {} HKDF derived AES-256-GCM keys — appKey={}... IV={}...", myVid, peerVid, crypto->base64Encode(v2vTs.clientAppKey).substr(0, 12), crypto->base64Encode(v2vTs.clientBaseIV).substr(0, 8));

            // Send V2V_KEY_REPLY: responder X25519 pub + Kyber ciphertext.
            // Signed + CA-attested so the initiator can also verify US.
            // LF-5 FIX: send x3 with 100ms stagger for reliability on
            // the lossy 802.11p channel, matching the V2I TLS_FINISHED pattern.
            std::string v2vKyberCtB64 = crypto->base64Encode(v2vTs.kyberCiphertextOut);
            for (int i = 0; i < 3; i++) {
                SecureQuicWSM* reply = new SecureQuicWSM("V2V_KEY_REPLY");
                populateWSM(reply);
                reply->setIsHandshake(true);
                reply->setTlsStage(11);
                reply->setVehicleId(myVid.c_str());
                reply->setSenderAddress(myId);
                reply->setRecipientAddress(LAddress::L2BROADCAST());
                reply->setX448Public(v2vTs.x448Public.c_str());
                reply->setKyberPublic(v2vTs.kyberPublicB64.c_str());
                reply->setKyberCiphertext(v2vKyberCtB64.c_str());
                reply->setConnectionId(peerVid.c_str());  // addressed back to initiator
                signOutgoingV2VHandshake(reply, peerVid, /*tlsStage=*/11);
                if (i == 0) {
                    // CVE-4 FIX (responder side): append the V2V_KEY_REPLY
                    // we just built to the responder's transcript for
                    // completeness. Both sides derive keys from
                    // transcript = [V2V_HELLO only]; this append is
                    // post-derive record-keeping (the initiator does
                    // the same after its deriveTrafficKeys call).
                    auto v2vReplyTranscript = HandshakeProtocol::serializeForTranscript(
                            /*tlsStage=*/11, HandshakeProtocol::fromWsm(reply));
                    v2vTs.transcriptBuffer.insert(v2vTs.transcriptBuffer.end(),
                            v2vReplyTranscript.begin(), v2vReplyTranscript.end());
                    sendDown(reply);
                } else {
                    sendDelayedDown(reply, SimTime(i * 100, SIMTIME_MS));
                }
            }

            secCtx.markTrusted(peerVid);

            ioav::log::tls().info("{} ↔ {} V2V SESSION ESTABLISHED (X25519 + Kyber, AES-256-GCM, authenticated)", myVid, peerVid);
            return;
        }

        // ============================================================
        // V2V TLS: V2V_KEY_REPLY — peer responds to our V2V_HELLO
        //
        // Same three-stage gate as V2V_HELLO responder: authenticate,
        // size-check, then post-condition-verify.
        // ============================================================
        if (msg->isHandshake() && msg->getTlsStage() == 11) {
            std::string peerVid = msg->getVehicleId();
            std::string targetVid = msg->getConnectionId();

            if (targetVid != myVid) return;
            if (!v2vSessions.count(peerVid)) return;

            TlsSession& v2vTs = v2vSessions[peerVid];
            if (v2vTs.state == TLSState::ESTABLISHED) return; // already done

            // STAGE 1: peer (responder) must prove their identity.
            if (!verifyPeerHandshake(msg, /*tlsStage=*/11)) {
                secCtx.incUnauth();
                secCtx.markUntrusted(peerVid);
                v2vSessions.erase(peerVid);
                return;
            }

            // STAGE 2: size-check before touching KEM.
            auto peerX25519  = crypto->base64Decode(msg->getX448Public());
            auto peerKyberCt = crypto->base64Decode(msg->getKyberCiphertext());
            if (peerX25519.size() != 32 || peerKyberCt.size() != 1088) {
                ioav::log::tls().warn("{} V2V_KEY_REPLY from '{}' has wrong-size fields (x25519={}B, kyberCt={}B) — REJECTED", myVid, peerVid, peerX25519.size(), peerKyberCt.size());
                v2vSessions.erase(peerVid);
                tls.incV2VRejectedBadCrypto();  // P3-1: direct call replaces CounterRef adapter
                return;
            }

            // V2V initiator plays the decapsulator role: read
            // responder's X25519 pub + Kyber ct, derive X25519 ECDH
            // and decaps the Kyber ct with our own Kyber priv.
            tlsEngine.serverComputeSharedSecret(v2vTs, peerX25519, peerKyberCt);

            // STAGE 3: post-condition on the derived SS.
            if (v2vTs.x25519SharedSecret.size() != 32 ||
                v2vTs.kyberSharedSecret.size()  != 32) {
                ioav::log::tls().warn("{} serverComputeSharedSecret for '{}' produced bad sizes (x25519SS={}B, kyberSS={}B) — REJECTED", myVid, peerVid, v2vTs.x25519SharedSecret.size(), v2vTs.kyberSharedSecret.size());
                v2vSessions.erase(peerVid);
                tls.incV2VRejectedBadCrypto();  // P3-1: direct call replaces CounterRef adapter
                return;
            }

            // CVE-4 FIX (initiator side): derive keys from the SAME
            // transcript the responder used — [V2V_HELLO only].
            // The responder derives keys BEFORE building V2V_KEY_REPLY
            // (it needs the derived keys to exist before the session
            // is ESTABLISHED), so at deriveTrafficKeys time it only
            // had [V2V_HELLO] in its transcript. We must match that.
            // The V2V_KEY_REPLY is appended AFTER key derivation for
            // transcript completeness (mirrors the responder's
            // post-derive append at the send site).
            if (!tlsEngine.deriveTrafficKeys(v2vTs)) {
                ioav::log::tls().warn("{} deriveTrafficKeys for '{}' FAILED — REJECTED", myVid, peerVid);
                v2vSessions.erase(peerVid);
                tls.incV2VRejectedBadCrypto();  // P3-1: direct call replaces CounterRef adapter
                return;
            }

            // Post-derive: append V2V_KEY_REPLY for transcript record.
            auto v2vReplyTranscript = HandshakeProtocol::serializeForTranscript(
                    /*tlsStage=*/11, HandshakeProtocol::fromWsm(msg));
            v2vTs.transcriptBuffer.insert(v2vTs.transcriptBuffer.end(),
                    v2vReplyTranscript.begin(), v2vReplyTranscript.end());

            v2vTs.state = TLSState::ESTABLISHED;
            tls.incV2VKeysExchanged();  // P3-1: direct call replaces CounterRef adapter

            secCtx.markTrusted(peerVid);

            ioav::log::tls().info("{} ↔ {} X25519 shared secret ({} bytes, REAL ECDH)", myVid, peerVid, v2vTs.x25519SharedSecret.size());
            ioav::log::tls().info("{} ↔ {} HKDF derived AES-256-GCM keys — appKey={}... IV={}...", myVid, peerVid, crypto->base64Encode(v2vTs.clientAppKey).substr(0, 12), crypto->base64Encode(v2vTs.clientBaseIV).substr(0, 8));
            ioav::log::tls().info("{} ↔ {} V2V SESSION ESTABLISHED (X25519 + Kyber, AES-256-GCM, authenticated)", myVid, peerVid);
            return;
        }

        // ============================================================
        // V2V SECURE: Receive AES-256-GCM encrypted V2V data from peer
        // ============================================================
        if (strcmp(msg->getName(), "V2V_SECURE") == 0 && !msg->isHandshake()) {
            std::string senderVid = msg->getVehicleId();
            std::string targetVid = msg->getConnectionId();

            // RECON: V2V_SECURE has cleartext posx/posy/speed even
            // when payload is encrypted. Feed it to the attacker
            // strategy — NoOpAttacker ignores, SmartCongestionAttacker
            // uses it during its RECON phase.
            if (isAttacker && senderVid != myVid) {
                VehicleObs obs;
                obs.posx = msg->getPosx(); obs.posy = msg->getPosy();
                obs.speed = msg->getSpeed(); obs.lastSeen = simTime().dbl();
                attacker->onObserveVehicle(senderVid, obs);
            }

            // Only process if addressed to us
            if (targetVid != myVid) return;
            if (!v2vSessions.count(senderVid)) return;

            TlsSession& v2vTs = v2vSessions[senderVid];
            if (v2vTs.state != TLSState::ESTABLISHED) return;

            telemetry.incEncryptedReceived();

            // ── Phase 3 Step 6: sliding-window replay guard ──
            //
            // Gate the packet BEFORE we do anything expensive
            // (base64 decode, AES-GCM decrypt, ECDSA verify).
            // The per-peer ReplayWindow rejects duplicates of
            // any packetNumber we've already accepted from this
            // same peer within `replayWindowSeconds`, and
            // rejects "overflow" if an attacker floods distinct
            // seqs to exhaust the window.
            //
            // We use the PACKET NUMBER as the replay key because
            // it is the field that must be unique per AES-GCM
            // session (TLS 1.3 uses it as the nonce) — and we
            // use simTime().dbl() as the `now` input so the
            // sliding evict advances with the sim clock, not
            // with any attacker-controlled embedded timestamp.
            uint64_t seq = msg->getPacketNumber();
            std::string replayReason;
            if (!v2vWindowFor(senderVid).tryAccept(
                    seq, simTime().dbl(), &replayReason)) {
                v2vReplayRejected++;
                ioav::log::security().warn("{} ← {} V2V_SECURE seq={} REJECTED ({})", myVid, senderVid, seq, replayReason);
                return;
            }

            // Decrypt with V2V pairwise key
            // If I'm initiator, peer is responder → peer encrypted with serverAppKey → decrypt with serverAppKey
            // If I'm responder, peer is initiator → peer encrypted with clientAppKey → decrypt with clientAppKey
            bool iAmInitiator = tls.v2vIsInitiator(senderVid);
            auto& decKey = iAmInitiator ? v2vTs.serverAppKey : v2vTs.clientAppKey;
            auto& decIV = iAmInitiator ? v2vTs.serverBaseIV : v2vTs.clientBaseIV;

            EncryptedPayload ep;
            ep.ciphertext = crypto->base64Decode(msg->getEncryptedPayload());
            ep.tag = crypto->base64Decode(msg->getGcmTag());
            ep.iv = crypto->base64Decode(msg->getGcmIV());

            auto plaintext = crypto->aesGcmDecrypt(decKey, ep, seq, decIV);

            if (plaintext.empty()) {
                telemetry.incDecryptFailed();
                ioav::log::crypto().info("{} ← {} AES-256-GCM DECRYPTION FAILED seq={} — TAMPERED!", myVid, senderVid, seq);
                return;
            }

            // Log first 2 decryptions per peer.
            if (telemetry.shouldLogDecrypt(senderVid)) {
                ioav::log::crypto().info("{} ← {} AES-256-GCM DECRYPTED (seq={}, {} bytes)", myVid, senderVid, seq, plaintext.size());
            }
            return;
        }

        // ============================================================
        // V2V: Verify ECDSA on broadcast TELEMETRY + initiate key exchange
        // ============================================================
        if (strcmp(msg->getName(), "TELEMETRY") == 0 && !msg->isHandshake()) {
            std::string senderVid = msg->getVehicleId();

            // Skip own messages, skip if not yet ready
            if (senderVid == myVid) return;
            if (myVid == "UNKNOWN" || !tlsEstablished) return;
            if (secCtx.isUntrusted(senderVid)) return;

            // RECON: passively record nearby vehicle positions
            // from cleartext broadcast fields. Routed through
            // the attacker interface; NoOpAttacker drops it.
            if (isAttacker) {
                VehicleObs obs;
                obs.posx = msg->getPosx(); obs.posy = msg->getPosy();
                obs.speed = msg->getSpeed(); obs.lastSeen = simTime().dbl();
                attacker->onObserveVehicle(senderVid, obs);
            }

            telemetry.incPacketsReceived();

            std::string sigB64 = msg->getEcdsaSignature();
            std::string certB64 = msg->getCertificate();

            // Phase 5 Step 1: invert the guard — empty sig/cert means
            // REJECT, not skip. The old code silently accepted unsigned
            // TELEMETRY packets (auth bypass).
            if (sigB64.empty() || certB64.empty()) {
                secCtx.incRejected();
                secCtx.markUntrusted(senderVid);
                ioav::metrics::Registry::instance().counter(
                    ioav::metrics::names::kWitnessRejectSigInvalid,
                    "TELEMETRY with missing signature or certificate").increment();
                ioav::log::security().warn("{} REJECTED '{}' — missing signature or certificate", myVid, senderVid);
            } else {
                bool sigValid = verifyV2VSignature(msg);

                if (sigValid) {
                    // Phase 3b audit fix: L2 binding on TELEMETRY path.
                    // Without this, a stolen cert can be used from any MAC.
                    if (!HandshakeProtocol::verifyL2Binding(
                            msg->getSenderAddress(), msg->getCertL2Address())) {
                        ioav::metrics::Registry::instance().counter(
                            ioav::metrics::names::kWitnessRejectL2Mismatch,
                            "Telemetry L2 binding failures").increment();
                        secCtx.markUntrusted(senderVid);
                        ioav::log::security().warn("{} L2 mismatch for '{}' — UNTRUSTED!", myVid, senderVid);
                    } else {
                        secCtx.incVerified();
                        if (!secCtx.haveCertFor(senderVid)) {
                            // Phase 5 Step 3: validate base64Decode before storing.
                            auto decodedCert = crypto->base64Decode(certB64);
                            if (decodedCert.empty()) {
                                secCtx.incRejected();
                                secCtx.markUntrusted(senderVid);
                                ioav::log::security().warn("{} malformed cert from '{}' — UNTRUSTED!", myVid, senderVid);
                            } else {
                                secCtx.storePeerCert(senderVid, decodedCert);
                                secCtx.markTrusted(senderVid);
                                ioav::log::app().info("{} verified peer '{}' ECDSA signature — TRUSTED", myVid, senderVid);

                                // Initiate V2V key exchange (collision handled in V2V_HELLO handler)
                                initiateV2VKeyExchange(senderVid);
                            }
                        }
                    }
                } else {
                    secCtx.incRejected();
                    secCtx.markUntrusted(senderVid);
                    ioav::log::security().warn("{} FAILED to verify '{}' signature — UNTRUSTED!", myVid, senderVid);
                }
            }
        }
    }

    // ============================================================
    // Summary
    // ============================================================
    virtual void finish() override {
        for (const auto& kv : wireStats_) {
            recordScalar(("wireBytesMean:" + kv.first).c_str(), kv.second.first / kv.second.second);
            recordScalar(("wireFrames:" + kv.first).c_str(), kv.second.second);
        }
        if (myVid != "UNKNOWN") {
            ioav::log::app().info("{} | Pkts: {} | V2I-TLS: {} | AES-256-GCM: {} | ECDSA: {} | V2V-sessions: {} | V2V-encrypted-sent: {} | V2V-encrypted-rcvd: {} | V2V-decrypt-fails: {} | V2V-replay-rejected: {}",
                    myVid, telemetry.currentPktSeq(),
                    (tlsEstablished ? "ESTABLISHED" : "BLOCKED"),
                    (!tlsSessionData.clientAppKey.empty() ? "ACTIVE" : "INACTIVE"),
                    (identity.ecdsaKey() ? "SIGNING" : "NONE"),
                    tls.v2vKeysExchangedCount(), telemetry.encryptedSent(),
                    telemetry.encryptedReceived(), telemetry.decryptFailed(),
                    v2vReplayRejected);

            // List V2V TLS sessions
            if (!v2vSessions.empty()) {
                std::ostringstream ss;
                for (auto& kv : v2vSessions) {
                    std::string stStr = (kv.second.state == TLSState::ESTABLISHED) ? "EST" : "PENDING";
                    ss << kv.first << "(" << stStr;
                    if (kv.second.state == TLSState::ESTABLISHED) {
                        ss << ",key=" << crypto->base64Encode(kv.second.clientAppKey).substr(0, 8) << "...";
                    }
                    ss << ") ";
                }
                ioav::log::tls().info("{}: {}", myVid, ss.str());
            }
        }
        // Phase 4 Step 2: write Prometheus metrics to disk
        std::string mpath = par("metricsPath").stdstringValue();
        if (!mpath.empty()) {
            if (!ioav::metrics::Registry::instance().writeTextfile(mpath)) {
                std::cerr << "[VEHICLE] WARNING: metrics write failed to '" << mpath << "'\n";
            }
        }

        TraCIDemo11p::finish();
    }
};

Define_Module(IoavApp);
