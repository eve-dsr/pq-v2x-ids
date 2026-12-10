#include "veins/modules/application/traci/TraCIDemoRSU11p.h"
#include "veins/modules/application/ioav/messages/SecureQuicWSM_m.h"
#include "IoavSecurity.h"
#include "IdsConfig.h"
#include "storage/SQLiteLogger.h"
#include "tls/TlsHybridEngine.h"
#include "tls/HandshakeProtocol.h"
#include "crypto/CryptoEngine.h"
#include "crypto/CryptoLatency.h"
#include "crypto/ICryptoEngine.h"
#include "crypto/SimulatedCA.h"
#include "security/PsidSsp.h"
#include "security/BsmHeader.h"
#include "messages/WireSizeOf.h"
#include "security/WitnessReport.h"
#include "security/ReplayWindow.h"
#include "metrics/MetricsRegistry.h"
#include "metrics/MetricsNames.h"
#include "app/Logger.h"
#include "veins/modules/mobility/traci/TraCIScenarioManager.h"
#include "veins/modules/mobility/traci/TraCIConstants.h"

#include <openssl/crypto.h>  // OPENSSL_cleanse (Phase 3 Step 4 transcript wipe)
#include <iomanip>           // std::setprecision for crypto-latency summary
#include <sstream>           // std::ostringstream for crypto-latency summary
#include <ctime>             // clock_gettime — real per-RSU CPU accounting (scalability study)
#include <fstream>           // /proc/self/status peak-RSS read (scalability study)
#include <sys/resource.h>    // getrusage peak-RSS read on macOS (no /proc)
#include <map>
#include <string>
#include <unordered_map>

using namespace veins;

// ── Scalability study: real CPU + memory probes ──────────────────────
// The simulator executes the actual OpenSSL/liboqs + IDS code on every
// BSM (no stubs), so process CPU time spent inside onWSM is genuine
// crypto+IDS CPU. The OMNeT++ event loop is single-threaded, so the
// CPU-clock delta across a synchronous handler is exactly that
// handler's cost.
namespace {
struct CpuProbe {
    double&  acc;
    timespec t0;
    explicit CpuProbe(double& a) : acc(a) {
        clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t0);
    }
    ~CpuProbe() {
        timespec t1;
        clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t1);
        acc += (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) * 1e-9;
    }
};
// Like CpuProbe but only accumulates when `active` — used to isolate the
// REAL TLS-handshake CPU (X25519 ECDH + ML-KEM-768 decap + HKDF + ECDSA
// PoP verify) as a subset of the per-message CPU total.
struct CondCpuProbe {
    double&  acc;
    bool     active;
    timespec t0;
    CondCpuProbe(double& a, bool on) : acc(a), active(on) {
        if (active) clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t0);
    }
    ~CondCpuProbe() {
        if (!active) return;
        timespec t1;
        clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t1);
        acc += (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) * 1e-9;
    }
};
inline long readPeakRssKb() {
#if defined(__APPLE__)
    // macOS has no /proc; getrusage reports ru_maxrss in BYTES here
    // (Linux reports kilobytes), so convert to kB for the same scalar.
    struct rusage ru {};
    if (getrusage(RUSAGE_SELF, &ru) != 0) return 0;
    return static_cast<long>(ru.ru_maxrss / 1024);
#endif
    std::ifstream st("/proc/self/status");
    std::string key;
    long kb = 0;
    while (st >> key) {
        if (key == "VmHWM:") { st >> kb; break; }
        st.ignore(1 << 20, '\n');
    }
    return kb;
}
} // namespace
using namespace veins::TraCIConstants;

// ── Simulation Fidelity Notes (P3-2) ──
// * EDGE RSU cache assumes static RSU topology (no hot-add/remove).
// * vehicleTable eviction uses sim-time, not wall-clock.
// * broadcastCertSync/backboneRevoke simulate wired backbone via
//   direct cross-module invocation — zero latency, infinite bandwidth.
class IoavRSUApp : public TraCIDemoRSU11p {
public:
    // P1-1 FIX: public accessor — other RSU instances use this
    // instead of reaching into the private member directly.
    bool isCore() const { return isCore_; }

protected:
    // Injected crypto backend. Default is the production singleton;
    // tests substitute MockCrypto via the OMNeT++ initialize() hook.
    ICryptoEngine* crypto = &cryptoProduction();

    // .ned-wired parameters (read in initialize)
    bool enableReplayCheck_ = true;
    bool isCore_ = false;
    // R2-M9: ablation study toggles
    bool enableFrequencyCheck_ = true;
    bool enableTimestampCheck_  = true;
    bool enableGeoCheck_        = true;
    bool enablePhysicsCheck_    = true;
    bool enableMlCheck_         = true;
    bool enableBehaviorCheck_   = true;
    // Revision R1-2 / R1-6 / R1-8 parameters
    bool physicalEnforcement_ = false;   // stop/remove blocked vehicles in SUMO (submitted behaviour)
    double lastL6Score_ = -1.0;          // Mahalanobis score of the current packet (-1 = not scored)

    // Junction-internal connector -> the edge it leads into. Shared by
    // all RSU instances (loaded once per path).
    static std::unordered_map<std::string, std::string>& internalEdgeMap() {
        static std::unordered_map<std::string, std::string> m;
        return m;
    }
    static void loadInternalEdgeMap(const std::string& path) {
        static std::string loadedPath;
        if (path.empty() || path == loadedPath) return;
        std::ifstream in(path);
        if (!in) throw cRuntimeError("internalEdgeMap: cannot open '%s'", path.c_str());
        auto& m = internalEdgeMap();
        m.clear();
        std::string line;
        std::getline(in, line);  // header
        auto trim = [](std::string v) {
            // Tolerate CRLF files and stray whitespace: a trailing '\r' in an
            // edge id makes the TraCI lookup fail (seen with csv.writer's
            // default \r\n line terminator).
            while (!v.empty() && (v.back() == '\r' || v.back() == ' ' || v.back() == '\t')) v.pop_back();
            size_t i = 0;
            while (i < v.size() && (v[i] == ' ' || v[i] == '\t')) ++i;
            return v.substr(i);
        };
        while (std::getline(in, line)) {
            auto comma = line.find(',');
            if (comma == std::string::npos) continue;
            m[trim(line.substr(0, comma))] = trim(line.substr(comma + 1));
        }
        loadedPath = path;
    }
    static std::string resolveRoadForGeo(const std::string& road) {
        if (!road.empty() && road[0] == ':') {
            const auto& m = internalEdgeMap();
            auto it = m.find(road);
            if (it != m.end()) return it->second;
        }
        return road;
    }
    // Simulation-only ground-truth label (never consulted by any IDS layer).
    static bool isGroundTruthAttack(const SecureQuicWSM* wsm) {
        return wsm->isFakeCongestion() || wsm->isFakeBraking();
    }

    // PF-4: CORE CA public key stored on EDGE RSUs.
    // Received during the first CERT_SYNC from the CORE RSU.
    // Used to re-verify CA signatures on synced certificates,
    // preventing a compromised CORE from injecting fake certs.
    std::vector<unsigned char> coreCaPublicDer_;

    // Multi-layer IDS
    SecurityManager secManager;
    NativeAIDefense aiBrain;
    FrequencyTracker freqTracker;
    TimestampChecker tsChecker;
    DuplicateIdDetector dupIdDetector;

    // Hybrid PQ-TLS 1.3 Engine (X25519 + Kyber-768 / ML-KEM-768)
    TlsHybridEngine tlsEngine;
    std::map<std::string, TlsSession> vehicleTlsSessions;

    // PKI: Certificate Authority
    SimulatedCA ca;

    // Per-vehicle certificates (issued by CA during TLS handshake)
    std::map<std::string, Certificate> vehicleCerts;

    // Aggregated vehicle data
    struct VehicleData {
        double speed = 0, acceleration = 0, heading = 0;
        double posx = 0, posy = 0;
        double lastSeen = 0;
        std::string roadId;
    };
    std::map<std::string, VehicleData> vehicleTable;

    // IDS state
    std::set<std::string> blockedVehicles;
    omnetpp::cOutVector blockedAttackerLog;

    // Geographic IDS: pending congestion claims awaiting witness reports
    std::map<std::string, std::string> pendingClaims;    // road → claimant vehicleId
    std::map<std::string, int>         clearanceCount;   // road → witness count
    std::map<cMessage*, std::string>   verifyTimers;     // timer → road (3s witness collection)
    std::map<cMessage*, std::string>   sendVerifyTimers; // timer → road (delayed VERIFY_CONGESTION)

    // R2-REALISM: backbone (CORE↔EDGE fiber) delayed delivery.
    // Each timer carries a payload of everything receiveCertSync() needs.
    struct BackboneCertSyncPayload {
        IoavRSUApp* target;
        std::string vid;
        Certificate cert;
        std::vector<unsigned char> clientAppKey;
        std::vector<unsigned char> clientBaseIV;
        std::vector<unsigned char> serverAppKey;
        std::vector<unsigned char> serverBaseIV;
        std::vector<unsigned char> coreCaPublicDer;
    };
    struct BackboneRevokePayload {
        IoavRSUApp* target;
        std::string vid;
    };
    std::map<cMessage*, BackboneCertSyncPayload> backboneSyncTimers;
    std::map<cMessage*, BackboneRevokePayload>   backboneRevokeTimers;
    double backboneLatency_ = 0.005;  // set from NED in initialize()
    int    backboneSyncDelivered_ = 0;
    int    backboneRevokesDelivered_ = 0;

    // R2-REALISM: RSU availability (outage) model.
    bool     rsuOnline_           = true;
    double   outageProbability_   = 0.001;
    double   outagePollInterval_  = 60.0;
    double   outageMeanDuration_  = 10.0;
    cMessage* outagePollTimer_    = nullptr;
    cMessage* outageRecoverTimer_ = nullptr;
    int      outageEvents_        = 0;
    double   outageTotalSeconds_  = 0.0;

    // WP4: cryptographic-processing latency model (event-loop).
    bool     cryptoLatencyEnabled_     = true;
    double   cryptoLatencyScale_       = 1.0;
    double   cryptoQueueDropThreshold_ = 0.05;          // 50 ms = SAE J2945/1
    double   cryptoNextAvailable_      = 0.0;           // simTime when crypto core is next free
    double   cryptoQueueMaxWait_       = 0.0;           // worst observed wait (s)
    double   cryptoQueueTotalWait_     = 0.0;           // sum of waits (for mean)
    long     cryptoQueueOverflows_     = 0;             // packets exceeding drop threshold
    long     cryptoPacketsCharged_     = 0;             // packets that hit the budget
    cOutVector cryptoQueueDepthVec_;                    // time-series for plotting
    cOutVector cryptoQueueWaitVec_;                     // time-series for plotting

    // Scalability study: real CPU accounting for the crypto+IDS path.
    double   rsuCpuSeconds_   = 0.0;   // accumulated process CPU-s inside onWSM
    long     rsuBsmProcessed_ = 0;     // BSMs that entered the crypto+IDS path
    // Real TLS-handshake CPU, isolated as a subset of rsuCpuSeconds_.
    double   rsuHandshakeCpuSeconds_    = 0.0;  // CPU-s inside handshake-msg processing
    long     rsuHandshakeMsgsProcessed_ = 0;    // CLIENT_HELLO + TLS_FINISHED msgs seen
    long     rsuHandshakesCompleted_    = 0;    // sessions reaching ESTABLISHED (real)

    // WP2.4: Mahalanobis decision threshold (NED-driven; default 200).
    double   mahalThreshold_ = 200.0;

    // IDS counters
    int replayAttacks = 0;
    int frequencyAnomalies = 0;
    int timestampAnomalies = 0;
    int duplicateIdAlerts = 0;
    int fakeCongestionDetected = 0;
    int tlsSessionCount = 0;
    int gcmDecryptFails = 0;
    int ecdsaVerifyFails = 0;
    int certVerifyFails = 0;

    // Phase 2 Step 0A: V2I CLIENT_HELLO POP gate counters.
    // clientHelloPopFails: handshake signature didn't verify against
    //   the claimed pubkey — sender does not own the priv key.
    // clientHelloVidConflicts: a different pubkey arrived for an
    //   already-enrolled vid — refused under first-cert-wins.
    int clientHelloPopFails = 0;
    int clientHelloVidConflicts = 0;

    // Phase 3 Step 5: witness-report auth gate counters.
    // Each counter labels ONE rejection reason so the post-run
    // dump can bucket failures cleanly. Pre-Phase-3, every
    // clearance was silently accepted — these six rejects are
    // the gap we're plugging.
    //
    //   witnessAcceptedCount   : passed all 6 gates + recorded
    //   witnessNoCertCount     : no cert cached for this vid yet
    //   witnessCertExpiredCount: cert validity window missed
    //   witnessL2MismatchCount : cert.l2Address != sender's L2
    //   witnessSspDeniedCount  : cert lacks SSP_WITNESS_REPORT
    //   witnessSigFailCount    : canonical-bytes signature invalid
    //   witnessAeadFailCount   : AES-GCM payload holding the signed
    //                            sender timestamp could not be opened
    //   witnessReplayCount     : nonce already in replay window
    //                            (duplicate or overflow — Phase 3
    //                            Step 6)
    int witnessAcceptedCount    = 0;
    int witnessNoCertCount      = 0;
    int witnessCertExpiredCount = 0;
    int witnessL2MismatchCount  = 0;
    int witnessSspDeniedCount   = 0;
    int witnessSigFailCount     = 0;
    int witnessAeadFailCount    = 0;
    int witnessReplayCount      = 0;

    // Phase 3 Step 6: per-peer sliding replay window for
    // authenticated witness reports. Keyed by vid so each vehicle
    // has its own independent nonce space (two vehicles may
    // legitimately mint the same 32-bit nonce by chance). The
    // window size and maxEntries come from the .ned parameters
    // `replayWindowSeconds` and `replayMaxEntries` — see
    // `windowFor(vid)` below for lazy construction.
    //
    // We deliberately do NOT use std::map<string,ReplayWindow>
    // with a default ctor because ReplayWindow has no default
    // ctor (the window/max parameters must come from .ned at
    // runtime). Instead we use a helper that inserts on demand,
    // forwarding the par() values to the ReplayWindow ctor.
    std::map<std::string, ioav::security::ReplayWindow> witnessReplayWindows;

    // P1-2 FIX: cache par() values read on every new-peer ReplayWindow
    // construction.  par() does a hash-map lookup inside OMNeT++ each
    // call — harmless at low peer counts but O(peers × par_overhead).
    double cachedReplayWindowSeconds_ = 5.0;
    std::size_t cachedReplayMaxEntries_ = 1024;

    // P2-2 FIX: cache EDGE RSU pointers — replaces O(numRsu) dynamic_cast
    // loop on every cert-sync and revocation broadcast.  Lazy-init because
    // OMNeT++ module initialization order is undefined (other RSUs may not
    // have set isCore_ yet during our initialize()).
    std::vector<IoavRSUApp*> edgeRsuCache_;
    bool edgeRsuCacheValid_ = false;

    const std::vector<IoavRSUApp*>& edgeRsus() {
        if (!edgeRsuCacheValid_) {
            edgeRsuCache_.clear();
            cModule* scenario = getParentModule()->getParentModule();
            int numRsu = scenario->par("numRsu").intValue();
            for (int i = 0; i < numRsu; ++i) {
                cModule* rsuMod = scenario->getSubmodule("rsu", i);
                if (!rsuMod || rsuMod == getParentModule()) continue;  // skip self
                cModule* app = rsuMod->getSubmodule("appl");
                if (!app) continue;
                auto* rsu = dynamic_cast<IoavRSUApp*>(app);
                if (rsu && !rsu->isCore()) {  // P1-1 accessor
                    edgeRsuCache_.push_back(rsu);
                }
            }
            edgeRsuCacheValid_ = true;
        }
        return edgeRsuCache_;
    }

    cMessage* aggregateTimer = nullptr;
    SQLiteLogger dbLogger;
    std::map<cMessage*, std::string> pendingRemoves;  // timer → vehicleId

    virtual void initialize(int stage) override {
        TraCIDemoRSU11p::initialize(stage);
        if (stage == 0) {
            // Wire DI: TLS engine reuses our crypto pointer so a single
            // MockCrypto substitution covers every code path.
            tlsEngine.setEngine(crypto);
            blockedAttackerLog.setName("Blocked_Attackers");
            aggregateTimer = new cMessage("RSU_AGGREGATE_TIMER");
            scheduleAt(simTime() + 5.0, aggregateTimer);
            std::string dbPath = par("dbPath").stdstringValue();
            if (!dbLogger.init(dbPath)) {
                std::cerr << "[RSU] WARNING: SQLite init failed for '"
                          << dbPath << "' — telemetry will not be logged\n";
            }
            enableReplayCheck_ = par("enableReplayCheck").boolValue();
            isCore_ = par("isCore").boolValue();
            // R2-M9: ablation study toggles
            enableFrequencyCheck_ = par("enableFrequencyCheck").boolValue();
            enableTimestampCheck_ = par("enableTimestampCheck").boolValue();
            enableGeoCheck_       = par("enableGeoCheck").boolValue();
            enablePhysicsCheck_   = par("enablePhysicsCheck").boolValue();
            enableMlCheck_        = par("enableMlCheck").boolValue();
            enableBehaviorCheck_  = par("enableBehaviorCheck").boolValue();
            // Revision parameters (see IoavRSUApp.ned)
            physicalEnforcement_  = par("physicalEnforcement").boolValue();
            aiBrain.setMlIsolateStreak(par("mlIsolateStreak").intValue());
            aiBrain.setBehaviorIsolateStreak(par("behaviorIsolateStreak").intValue());
            loadInternalEdgeMap(par("internalEdgeMap").stdstringValue());
            // P1-2 FIX: cache replay-window par() values once at init.
            cachedReplayWindowSeconds_ = par("replayWindowSeconds").doubleValue();
            cachedReplayMaxEntries_ = static_cast<std::size_t>(par("replayMaxEntries").intValue());
            // R2-REALISM: backbone latency + outage params
            backboneLatency_    = par("backboneLatency").doubleValue();
            outageProbability_  = par("outageProbability").doubleValue();
            outagePollInterval_ = par("outagePollInterval").doubleValue();
            outageMeanDuration_ = par("outageMeanDuration").doubleValue();
            if (outageProbability_ > 0.0 && outagePollInterval_ > 0.0) {
                outagePollTimer_ = new cMessage("RSU_OUTAGE_POLL");
                scheduleAt(simTime() + outagePollInterval_, outagePollTimer_);
            }
            // WP4: crypto-latency model
            cryptoLatencyEnabled_     = par("cryptoLatencyEnabled").boolValue();
            cryptoLatencyScale_       = par("cryptoLatencyScale").doubleValue();
            cryptoQueueDropThreshold_ = par("cryptoQueueDropThreshold").doubleValue();
            cryptoQueueDepthVec_.setName("cryptoQueueDepth");
            cryptoQueueWaitVec_.setName("cryptoQueueWait");
            // WP2.4: Mahalanobis threshold for L6 ML layer
            mahalThreshold_ = par("mahalThreshold").doubleValue();
            aiBrain.setMahalThreshold(mahalThreshold_);
            ioav::log::rsu().info("Initialized as {} node with SimulatedCA (ECDSA P-256), AES-256-GCM decryption, 7-layer IDS; backbone_latency={}s, outage_p={}, crypto_latency={}, mahal_tau={}",
                                  isCore_ ? "CORE" : "EDGE", backboneLatency_, outageProbability_,
                                  cryptoLatencyEnabled_ ? "on" : "off", mahalThreshold_);
        }
    }

    virtual ~IoavRSUApp() {
        if (aggregateTimer) { cancelAndDelete(aggregateTimer); aggregateTimer = nullptr; }
        for (auto& kv : pendingRemoves) { cancelAndDelete(kv.first); }
        pendingRemoves.clear();
        for (auto& kv : verifyTimers) { cancelAndDelete(kv.first); }
        verifyTimers.clear();
        for (auto& kv : sendVerifyTimers) { cancelAndDelete(kv.first); }
        sendVerifyTimers.clear();
        // R2-REALISM: backbone + outage timer cleanup
        for (auto& kv : backboneSyncTimers) { cancelAndDelete(kv.first); }
        backboneSyncTimers.clear();
        for (auto& kv : backboneRevokeTimers) { cancelAndDelete(kv.first); }
        backboneRevokeTimers.clear();
        if (outagePollTimer_) { cancelAndDelete(outagePollTimer_); outagePollTimer_ = nullptr; }
        if (outageRecoverTimer_) { cancelAndDelete(outageRecoverTimer_); outageRecoverTimer_ = nullptr; }
    }

    // Revision (frame sizes): every frame leaves with its wire size
    // (WireSizeOf.h) plus the application header, instead of the
    // fixed dataLengthBits Veins would give it.
    void sendDown(cMessage* msg) override {
        sizeFrame(msg);
        TraCIDemoRSU11p::sendDown(msg);
    }
    void sendDelayedDown(cMessage* msg, simtime_t delay) override {
        sizeFrame(msg);
        TraCIDemoRSU11p::sendDelayedDown(msg, delay);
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
        if (msg == aggregateTimer) {
            broadcastTrafficAlerts();
            scheduleAt(simTime() + 5.0, aggregateTimer);
        } else if (pendingRemoves.count(msg)) {
            std::string vid = pendingRemoves[msg];
            pendingRemoves.erase(msg);
            // Remove vehicle from SUMO (disappears from map after 5s red pause)
            auto* mgr = TraCIScenarioManagerAccess().get();
            if (mgr && mgr->getCommandInterface()) {
                try {
                    // Untrack from Veins subscriptions BEFORE vaporizing,
                    // so stale subscription responses won't crash the sim
                    mgr->untrackVehicle(vid);
                    mgr->getCommandInterface()->vehicle(vid).removeVehicle();
                    ioav::log::rsu().warn("{} REMOVED from simulation (vaporized)", vid);
                } catch (const std::exception& e) {
                    // Vehicle may have already left the network
                    ioav::log::rsu().warn("{} remove skipped (already gone): {}", vid, e.what());
                }
            }
            delete msg;
        } else if (sendVerifyTimers.count(msg)) {
            // Channel is clear 500ms after the attack burst — now broadcast VERIFY_CONGESTION
            std::string road = sendVerifyTimers[msg];
            sendVerifyTimers.erase(msg);

            SecureQuicWSM* req = new SecureQuicWSM("VERIFY_CONGESTION");
            populateWSM(req);
            req->setIsHandshake(false);
            req->setIsVerifyRequest(true);
            req->setVerifyRoad(road.c_str());
            req->setSenderAddress(myId);
            req->setRecipientAddress(LAddress::L2BROADCAST());
            sendDown(req);
            ioav::log::geo().info("VERIFY_CONGESTION broadcast — asking peer vehicles about road '{}'", road);

            // 3-second window to collect peer witness responses
            cMessage* t = new cMessage("GEO_VERIFY_DECISION");
            verifyTimers[t] = road;
            scheduleAt(simTime() + 3.0, t);
            delete msg;

        } else if (verifyTimers.count(msg)) {
            // Peer witness corroboration summary (attacker already blocked by TraCI above)
            std::string road = verifyTimers[msg];
            verifyTimers.erase(msg);
            std::string claimant = pendingClaims.count(road) ? pendingClaims[road] : "";
            int witnesses = clearanceCount.count(road) ? clearanceCount[road] : 0;

            ioav::log::geo().info("Road '{}' — peer corroboration: {} vehicle(s) confirm road was CLEAR{}",
                                  road, witnesses,
                                  claimant.empty() ? "" : " (attacker: '" + claimant + "')");

            pendingClaims.erase(road);
            clearanceCount.erase(road);
            delete msg;
        } else if (backboneSyncTimers.count(msg)) {
            // R2-REALISM: backbone CERT_SYNC arrived at target EDGE after fiber latency.
            // If target is currently offline, requeue with another fiber-latency
            // delay so the cert eventually lands when the RSU recovers (matches
            // real fiber TX-queue behaviour — data buffers at the backhaul until
            // the NIC comes back up).  Prevents a permanent auth gap.
            auto p = std::move(backboneSyncTimers[msg]);
            backboneSyncTimers.erase(msg);
            if (!p.target) { delete msg; return; }
            if (p.target->rsuOnline_) {
                p.target->receiveCertSync(p.vid, p.cert,
                                          p.clientAppKey, p.clientBaseIV,
                                          p.serverAppKey, p.serverBaseIV,
                                          p.coreCaPublicDer);
                backboneSyncDelivered_++;
                delete msg;
            } else {
                backboneSyncTimers[msg] = std::move(p);
                scheduleAt(simTime() + backboneLatency_, msg);
            }
        } else if (backboneRevokeTimers.count(msg)) {
            auto p = std::move(backboneRevokeTimers[msg]);
            backboneRevokeTimers.erase(msg);
            if (!p.target) { delete msg; return; }
            if (p.target->rsuOnline_) {
                p.target->receiveRevocation(p.vid);
                backboneRevokesDelivered_++;
                delete msg;
            } else {
                backboneRevokeTimers[msg] = std::move(p);
                scheduleAt(simTime() + backboneLatency_, msg);
            }
        } else if (msg == outagePollTimer_) {
            // R2-REALISM: availability poll — roll Bernoulli for outage.
            if (rsuOnline_ && uniform(0, 1) < outageProbability_) {
                rsuOnline_ = false;
                double dur = exponential(outageMeanDuration_);
                outageEvents_++;
                outageTotalSeconds_ += dur;
                outageRecoverTimer_ = new cMessage("RSU_OUTAGE_RECOVER");
                scheduleAt(simTime() + dur, outageRecoverTimer_);
                ioav::log::rsu().warn("RSU OUTAGE triggered for {:.2f}s (power/antenna fault simulation)", dur);
            }
            // Re-arm poll timer
            scheduleAt(simTime() + outagePollInterval_, outagePollTimer_);
        } else if (msg == outageRecoverTimer_) {
            // R2-REALISM: outage recovery
            rsuOnline_ = true;
            ioav::log::rsu().info("RSU recovered from outage, resuming normal operation");
            cancelAndDelete(outageRecoverTimer_);
            outageRecoverTimer_ = nullptr;
        } else {
            TraCIDemoRSU11p::handleSelfMsg(msg);
        }
    }

    // ============================================================
    // DATA AGGREGATION: Broadcast traffic alerts
    // ============================================================
    void broadcastTrafficAlerts() {
        // R2-REALISM: skip alert broadcast while RSU is offline.
        if (!rsuOnline_) return;
        // P2-3 FIX: evict stale per-vehicle IDS state.  Runs every 5 s
        // (aggregate timer cycle), so departed vehicles are cleaned up
        // within STALE_VEHICLE_EVICTION_S + 5 s.
        {
            double now = simTime().dbl();
            double evictBefore = now - IdsConfig::STALE_VEHICLE_EVICTION_S;
            for (auto it = vehicleTable.begin(); it != vehicleTable.end(); )
                if (it->second.lastSeen < evictBefore) it = vehicleTable.erase(it);
                else ++it;
            freqTracker.evictStale(now);
            tsChecker.evictStale(now);
            dupIdDetector.evictStale(now);
            aiBrain.evictStale(now);
            secManager.evictStale(now);
        }

        if (vehicleTable.empty()) return;

        double totalSpeed = 0;
        int count = 0;
        for (auto& kv : vehicleTable) {
            if (blockedVehicles.count(kv.first)) continue;
            totalSpeed += kv.second.speed;
            count++;
        }
        if (count == 0) return;
        double avgSpeed = totalSpeed / count;

        ioav::log::rsu().info("t={} | Vehicles: {} | Avg speed: {} m/s | Blocked: {}",
                              simTime(), count, avgSpeed, blockedVehicles.size());

        if (avgSpeed < 2.0 && count > 1) {
            SecureQuicWSM* alert = new SecureQuicWSM("CONGESTION_ALERT");
            populateWSM(alert);
            alert->setSenderAddress(myId);
            alert->setRecipientAddress(LAddress::L2BROADCAST());
            alert->setCongestionRoad("aggregated");
            alert->setSpeed(avgSpeed);
            sendDown(alert);
        }
    }

    // ============================================================
    // V2X IDS: Process incoming messages
    // ============================================================
    virtual void onWSM(BaseFrame1609_4* frame) override {
        SecureQuicWSM* wsm = dynamic_cast<SecureQuicWSM*>(frame);
        if (!wsm) return;

        // R2-REALISM: RSU outage gate — drop all incoming WSMs while
        // offline (power outage / antenna fault simulation).
        if (!rsuOnline_) return;

        // ─────────────────────────────────────────────────────────────
        // WP4: cryptographic-processing queue accountant (Option A).
        // Charge V2X_RX_PIPELINE_S (~612 us) against the RSU's single-
        // core crypto budget for every WSM carrying an ECDSA signature
        // (i.e., everything except VERIFY_CONGESTION solicitations and
        // unsigned utility traffic).  Packets whose queue wait exceeds
        // cryptoQueueDropThreshold_ are counted as overflows; they are
        // NOT dropped here (the IDS still gets to verdict them) but the
        // overflow counter exposes capacity exhaustion in the metrics.
        // ─────────────────────────────────────────────────────────────
        if (cryptoLatencyEnabled_
                && wsm->getEcdsaSignature() != nullptr
                && wsm->getEcdsaSignature()[0] != '\0') {
            const double now = simTime().dbl();
            const double rxCost =
                IoavCrypto::Latency::V2X_RX_PIPELINE_S * cryptoLatencyScale_;
            double waitTime = 0.0;
            if (cryptoNextAvailable_ <= now) {
                cryptoNextAvailable_ = now + rxCost;
            } else {
                waitTime = cryptoNextAvailable_ - now;
                cryptoNextAvailable_ += rxCost;
            }
            if (waitTime > cryptoQueueMaxWait_) cryptoQueueMaxWait_ = waitTime;
            cryptoQueueTotalWait_ += waitTime;
            if (waitTime > cryptoQueueDropThreshold_) cryptoQueueOverflows_++;
            cryptoPacketsCharged_++;
            cryptoQueueDepthVec_.record(cryptoNextAvailable_ - now);
            cryptoQueueWaitVec_.record(waitTime);
        }

        std::string vid = wsm->getVehicleId();

        // ── Early filter: VERIFY_CONGESTION requests from CORE RSU ──
        // These are broadcast solicitations (no vehicleId, no ECDSA).
        // Vehicles handle them; RSUs must not feed them into the IDS
        // pipeline (which would try to block the empty-string vid).
        if (wsm->isVerifyRequest() && !wsm->isClearanceReport()) return;

        // Revision: frames without a vehicle id are RSU-originated
        // broadcasts (e.g. CONGESTION_ALERT), not vehicle messages.
        // The submitted build fed them into Layer 0, which logged a
        // "missing signature" block for the empty id.
        if (vid.empty()) return;

        // Scalability study: begin real CPU accounting for the crypto+IDS
        // work below (real OpenSSL/liboqs verify+decrypt + the IDS pipeline).
        CpuProbe _cpuProbe(rsuCpuSeconds_);
        ++rsuBsmProcessed_;
        // Isolate REAL TLS-handshake CPU (subset of the total above) so
        // metric #1 (avg handshake time/vehicle) is measured, not modeled.
        const bool _isHandshakeMsg = wsm->isHandshake();
        CondCpuProbe _hsProbe(rsuHandshakeCpuSeconds_, _isHandshakeMsg);
        if (_isHandshakeMsg) ++rsuHandshakeMsgsProcessed_;

        // ═══════════════════════════════════════════════════════════
        // Geographic clearance reports — Phase 3 Step 5 authentication.
        //
        // Handled before the blocked-vehicle filter because these
        // are solicited responses to the RSU's VERIFY_CONGESTION
        // request: a vehicle's physical location history is still
        // valid even if it was later blocked for a different
        // offense (e.g. its own fake claim).
        //
        // The pre-Phase-3 code path simply trusted the wire — any
        // `isClearanceReport=true` with a matching road was counted
        // as a witness. Now we run FIVE (Step 5) gates in sequence,
        // with a sixth (replay window) landing in Step 6:
        //
        //   1. Cert cached for this vid?                 no_cert
        //   2. Cert validity window (SimulatedCA check)  cert_expired
        //   3. L2 binding: sender L2 == cert.l2Address   l2_mismatch
        //   4. SSP bitmask grants SSP_WITNESS_REPORT     ssp_denied
        //   5. WitnessReport::verify signature           sig_fail
        //      (sender timestamp from the AES-GCM
        //      payload when there is one)                aead_failed
        //   6. (Phase 3 Step 6) ReplayWindow.tryAccept   replay
        //
        // Each rejection bumps its own counter so the post-run dump
        // can diagnose which gate was tripped — the timing side-
        // channel inherent in short-circuit gating is an acceptable
        // leak for sim-quality work (see WitnessReport.h §117-119).
        // ═══════════════════════════════════════════════════════════
        if (wsm->isClearanceReport()) {
            std::string road = wsm->getVerifyRoad();
            std::string claimant = pendingClaims.count(road) ? pendingClaims[road] : "";

            // ── Gate 0: anti-self-witness (pre-existing policy) ──
            // A vehicle cannot vouch for its own claim. This isn't
            // a crypto failure — it's a policy check — so it runs
            // before the cert gates to preserve the existing log
            // message and to keep bogus witnesses from consuming
            // CPU on ECDSA verification.
            if (vid == claimant) {
                ioav::log::geo().info("{} tried to witness own claim on '{}' — IGNORED", vid, road);
                return;
            }

            // ── Gate 1: cert cached for this vid? ──
            auto certIt = vehicleCerts.find(vid);
            if (certIt == vehicleCerts.end()) {
                witnessNoCertCount++;
                ioav::metrics::Registry::instance().counter(
                    ioav::metrics::names::kWitnessRejectNoCert,
                    "Witness reports rejected because no cert is cached")
                    .increment();
                ioav::log::geo().warn("clearance from '{}' REJECTED — no cert on file (not CA-attested)", vid);
                return;
            }
            const Certificate& cert = certIt->second;

            // ── Gate 2: cert validity window + CA signature ──
            // CORE RSUs verify with their own CA key; EDGE RSUs use
            // the CORE CA pubkey received via CERT_SYNC (the cert was
            // signed by the CORE CA, not the EDGE's local CA).
            bool certOk = isCore_
                ? ca.verifyCertificate(cert, simTime().dbl())
                : (!coreCaPublicDer_.empty()
                    ? ca.verifyCertWithKey(cert, simTime().dbl(), coreCaPublicDer_)
                    : (!cert.revoked
                        && simTime().dbl() >= cert.validFrom
                        && simTime().dbl() <= cert.validUntil));
            if (!certOk) {
                witnessCertExpiredCount++;
                ioav::metrics::Registry::instance().counter(
                    ioav::metrics::names::kWitnessRejectCertExpired,
                    "Witness reports rejected because cert is expired or CA-sig invalid")
                    .increment();
                ioav::log::geo().warn("clearance from '{}' REJECTED — cert expired or CA-sig invalid", vid);
                return;
            }

            // ── Gate 3: L2 binding ──
            if (!HandshakeProtocol::verifyL2Binding(wsm->getSenderAddress(),
                                                     cert.l2Address)) {
                witnessL2MismatchCount++;
                ioav::metrics::Registry::instance().counter(
                    ioav::metrics::names::kWitnessRejectL2Mismatch,
                    "Witness reports rejected because wire L2 != cert L2")
                    .increment();
                ioav::log::geo().warn("clearance from '{}' REJECTED — wire L2={} but cert L2={}",
                                     vid, wsm->getSenderAddress(), cert.l2Address);
                return;
            }

            // ── Gate 4: SSP permission bit ──
            if (!ioav::security::hasPermission(cert.sspBitmask,
                                                ioav::security::SSP_WITNESS_REPORT)) {
                witnessSspDeniedCount++;
                ioav::metrics::Registry::instance().counter(
                    ioav::metrics::names::kWitnessRejectSspDenied,
                    "Witness reports rejected because cert SSP lacks SSP_WITNESS_REPORT")
                    .increment();
                ioav::log::geo().warn("clearance from '{}' REJECTED — cert SSP=0x{:x} lacks SSP_WITNESS_REPORT",
                                     vid, cert.sspBitmask);
                return;
            }

            // ── Gate 5: witness signature verify ──
            //
            // The signature covers the sender timestamp. Since revision
            // R1-4 a vehicle with a session sends that timestamp only
            // inside the AES-GCM payload (0 on the wire, see
            // signEncryptAndSend in IoavApp.cc), so it is recovered from
            // the authenticated payload, as Layer 0 does for BSMs; the
            // wire value is used only for a report without a ciphertext.
            // Verifying against the wire value rejected every report from
            // a vehicle with a session as sig_fail.
            double senderTs = wsm->getTimestamp();
            const std::string encB64 = wsm->getEncryptedPayload();
            if (!encB64.empty()) {
                // find(), not operator[]: this gate must not create a
                // session entry (Layer 0's enrolment check counts them).
                auto sit = vehicleTlsSessions.find(vid);
                const bool sessionUp = sit != vehicleTlsSessions.end() &&
                                       sit->second.state == TLSState::ESTABLISHED;
                std::vector<unsigned char> plaintext;
                if (sessionUp) {
                    EncryptedPayload ep;
                    ep.ciphertext = crypto->base64Decode(encB64);
                    ep.tag = crypto->base64Decode(wsm->getGcmTag());
                    ep.iv = crypto->base64Decode(wsm->getGcmIV());
                    plaintext = crypto->aesGcmDecryptAad(sit->second.clientAppKey, ep, bsmHeaderOf(*wsm),
                                                         wsm->getPacketNumber(), sit->second.clientBaseIV);
                }
                if (plaintext.empty() || !CryptoEngine::deserializeTimestamp(plaintext, senderTs)) {
                    witnessAeadFailCount++;
                    ioav::metrics::Registry::instance().counter(
                        ioav::metrics::names::kWitnessRejectAeadFailed,
                        "Witness reports rejected because the AES-GCM payload could not be opened")
                        .increment();
                    ioav::log::geo().warn("clearance from '{}' REJECTED — {}", vid,
                                          sessionUp ? "AES-256-GCM verification failed"
                                                    : "no established session to open its payload");
                    return;
                }
            }

            ioav::security::WitnessFields wf;
            wf.vid          = vid;
            wf.road         = road;
            wf.passTime     = wsm->getPassTime();
            wf.msgTimestamp = senderTs;
            wf.nonce        = wsm->getWitnessNonce();

            std::string sigB64 = wsm->getWitnessSignature();
            auto sigBytes = crypto->base64Decode(sigB64);
            if (sigBytes.empty() ||
                !ioav::security::verify(crypto, cert.publicKeyDer, wf, sigBytes)) {
                witnessSigFailCount++;
                ioav::metrics::Registry::instance().counter(
                    ioav::metrics::names::kWitnessRejectSigInvalid,
                    "Witness reports rejected because canonical-bytes signature is invalid")
                    .increment();
                ioav::log::geo().warn("clearance from '{}' REJECTED — witness signature invalid", vid);
                return;
            }

            // ── Gate 6: replay-window nonce check (Phase 3 Step 6) ──
            //
            // The signature is valid but the nonce might still be a
            // replay of a captured legit report. Per-vid sliding
            // window rejects any nonce we've already seen within the
            // last `replayWindowSeconds`, and rejects "overflow"
            // (DoS flood) too. An attacker who tries to replay a
            // signed clearance at t+3s sees a "duplicate" rejection;
            // a flood of fresh signed clearances gets "overflow".
            //
            // PF-2 FIX: use RSU's own simTime for replay-window
            // eviction instead of the sender's embedded timestamp.
            // The sender's timestamp is attacker-controlled — a
            // fast-clock attacker could evict the entire window by
            // claiming a far-future timestamp. The V2V replay path
            // in IoavApp.cc already uses simTime(); this aligns the
            // witness path to the same pattern.
            auto& replayWin = witnessWindowFor(vid);
            std::string replayReason;
            if (enableReplayCheck_ && !replayWin.tryAccept(wf.nonce, simTime().dbl(), &replayReason)) {
                witnessReplayCount++;
                // Two distinct Prometheus counters: one for the
                // duplicate-nonce class (legit attacker replay) and
                // one for the overflow class (DoS flood). Splitting
                // them lets the dashboard tell the two attack types
                // apart at scrape time.
                if (replayReason == "overflow") {
                    ioav::metrics::Registry::instance().counter(
                        ioav::metrics::names::kWitnessRejectReplayOverflow,
                        "Witness reports rejected because the replay window overflowed (DoS)")
                        .increment();
                } else {
                    ioav::metrics::Registry::instance().counter(
                        ioav::metrics::names::kWitnessRejectReplayDuplicate,
                        "Witness reports rejected because the nonce is already in the replay window")
                        .increment();
                }
                ioav::log::geo().warn("clearance from '{}' REJECTED — replay ({}) nonce=0x{:x}",
                                     vid, replayReason, wf.nonce);
                return;
            }

            // ── All gates passed: record the witness ──
            // Only a tracked claim (`clearanceCount.count(road)`)
            // is still gated — we don't want a well-attested but
            // unsolicited clearance to create new rows in the
            // congestion oracle.
            if (clearanceCount.count(road)) {
                clearanceCount[road]++;
                witnessAcceptedCount++;
                ioav::metrics::Registry::instance().counter(
                    ioav::metrics::names::kWitnessAccepted,
                    "Witness reports that passed all 6 gates and were recorded")
                    .increment();
                ioav::log::geo().info("{} witnessed road '{}' CLEAR at t={} (witnesses: {}, nonce=0x{:x})",
                                     vid, road, wsm->getPassTime(), clearanceCount[road], wf.nonce);
            }
            return;
        }

        if (blockedVehicles.count(vid)) return;

        // ============================================================
        // TLS CLIENT_HELLO: Real X25519 key exchange + CA cert issuance
        //
        // Real Kyber-768: RSU plays the decapsulator role. We can
        // do X25519 ECDH immediately (vehicle's pub is in this msg)
        // but Kyber decap is deferred to TLS_FINISHED, when the
        // vehicle ships back the encapsulation ciphertext. Until
        // then we can't derive traffic keys — they need both halves
        // of the hybrid shared secret.
        //
        // Phase 2 Step 0A — proof-of-possession + first-cert-wins:
        //   1. Verify the vehicle's POP signature BEFORE any state
        //      mutation. An attacker who claims a vid without owning
        //      the matching ECDSA priv key gets dropped on the floor.
        //   2. If a different pubkey arrives for an already-enrolled
        //      vid, refuse the second one. Legitimate retransmits with
        //      the SAME pubkey are allowed.
        // ============================================================
        if (wsm->isHandshake() && wsm->getTlsStage() == 0) {
            // Only CORE RSU handles TLS enrollment / certificate issuance.
            // EDGE RSUs skip handshake processing to avoid MAC-layer
            // collisions from multiple SERVER_HELLOs and CA split-brain.
            if (!isCore_) return;
            // Decode the vehicle's claimed pubkey first — we need it
            // for both the POP gate and the first-cert-wins check.
            std::string certB64 = wsm->getCertificate();
            if (certB64.empty()) {
                ioav::log::security().warn("CLIENT_HELLO from '{}' has no certificate field — BLOCKED", vid);
                clientHelloPopFails++;
                return;
            }
            std::vector<unsigned char> vehEcdsaDer = crypto->base64Decode(certB64);
            if (vehEcdsaDer.empty()) {
                ioav::log::security().warn("CLIENT_HELLO from '{}' malformed base64 cert — BLOCKED", vid);
                clientHelloPopFails++;
                return;
            }

            // Gate 1: proof-of-possession. Vehicle must prove it owns
            // the ECDSA priv key matching `vehEcdsaDer` by signing the
            // canonical CLIENT_HELLO sig input. The HandshakeProtocol
            // helper builds the same byte string the vehicle signed
            // and verifies under `vehEcdsaDer`.
            std::string popReason;
            bool popOk = HandshakeProtocol::verifyClientHelloPop(
                    crypto, wsm, vid, vehEcdsaDer, &popReason);
            if (!popOk) {
                ioav::log::security().warn("CLIENT_HELLO from '{}' POP signature INVALID ({}) — BLOCKED", vid, popReason);
                clientHelloPopFails++;
                return;
            }

            // Gate 2: first-cert-wins. If we already issued a cert
            // for this vid under a DIFFERENT pubkey, the new request
            // is an impersonation attempt. Same pubkey = legitimate
            // retransmission, fall through.
            if (vehicleCerts.count(vid)
                    && vehicleCerts[vid].publicKeyDer != vehEcdsaDer) {
                ioav::log::security().warn("CLIENT_HELLO from '{}' tried to overwrite existing cert with a DIFFERENT pubkey — REFUSED (first-cert-wins)", vid);
                clientHelloVidConflicts++;
                return;
            }

            tlsSessionCount++;

            TlsSession& ts = vehicleTlsSessions[vid];

            // Decode vehicle's X25519 public key. (Vehicle's Kyber pub
            // is no longer used — RSU is the one with the Kyber priv.)
            std::vector<unsigned char> vehX25519Pub = crypto->base64Decode(wsm->getX448Public());

            ioav::log::tls().info("CLIENT_HELLO from '{}' (X25519: {}B, POP verified)", vid, vehX25519Pub.size());

            // AW-7 FIX: if we already have an active session for this
            // vehicle (state >= SERVER_HELLO, meaning we already sent
            // SERVER_HELLO with our ephemeral keys), do NOT regenerate
            // keys. The vehicle's retry reuses the SAME ephemeral keys,
            // and regenerating here would create a mismatch: the vehicle
            // may still process our FIRST SERVER_HELLO while we've
            // already overwritten the session with new keys.
            bool freshSession = ts.x25519Public.empty();
            if (freshSession) {
                tlsEngine.generateKeyPairs(ts);
                ioav::log::tls().info("Generated REAL X25519 key pair ({} bytes) and Kyber-768 key pair ({}/{} bytes)",
                                     ts.x25519Public.size(), ts.kyberPublic.size(), ts.kyberPrivate.size());
            } else {
                ioav::log::tls().info("Reusing existing ephemeral keys for '{}' (retry CLIENT_HELLO)", vid);
            }

            // Phase 3 Step 4: start a fresh TLS 1.3 transcript for
            // this session. CLIENT_HELLO is always the first message,
            // so clear any leftover bytes from a prior (aborted or
            // completed) handshake attempt before appending. Both
            // peers feed the SAME canonical bytes through the SAME
            // serializer — any drift means a manual bug.
            ts.transcriptBuffer.clear();
            auto chTranscript = HandshakeProtocol::serializeForTranscript(
                    /*tlsStage=*/0, HandshakeProtocol::fromWsm(wsm));
            ts.transcriptBuffer.insert(
                    ts.transcriptBuffer.end(),
                    chTranscript.begin(), chTranscript.end());

            // X25519 ECDH only — Kyber decap waits for TLS_FINISHED.
            // Stash the X25519 ss on the session so we can finish HKDF
            // once the Kyber ct arrives.
            ts.x25519SharedSecret = crypto->performX25519(ts.x25519Private, vehX25519Pub);

            ioav::log::tls().info("X25519 shared secret: {} bytes (REAL ECDH) — Kyber decap deferred to TLS_FINISHED",
                                 ts.x25519SharedSecret.size());

            ts.state = TLSState::SERVER_HELLO;  // intermediate; awaiting Kyber ct

            // Issue CA certificate for this vehicle's ECDSA key.
            // POP has already passed at this point; we know the
            // sender owns the priv key matching `vehEcdsaDer`, and
            // the first-cert-wins gate above ensured no key swap.
            // We attach the CA signature bytes back to the vehicle
            // in SERVER_HELLO so it can prove to V2V peers that its
            // ECDSA pubkey is CA-blessed.
            //
            // Phase 3 Step 2/3/5: the cert is now bound to the
            // vehicle's L2 MAC and carries an SSP bitmask covering
            // telemetry + V2V + witness-report permissions. Both
            // fields are covered by the CA signature (see
            // SimulatedCA::buildCaSigInput).
            const double certValidFrom = simTime().dbl();
            const double certValidity  = par("certDefaultValiditySeconds").doubleValue();
            const double certValidUntil = certValidFrom + certValidity;
            const long   vehicleL2      = wsm->getSenderAddress();
            const uint32_t sspBitmask   = static_cast<uint32_t>(
                par("defaultSspBitmask").intValue());

            // Guard: POP passed but the wire L2 is a broadcast /
            // unset sentinel (-1). Refuse to issue an unbound cert;
            // an unbound cert would defeat the Phase 3 Step 3
            // binding check unconditionally.
            if (vehicleL2 < 0) {
                clientHelloPopFails++;
                ioav::log::identity().info("CLIENT_HELLO from '{}' has unset L2 ({}) — refusing to issue unbound cert", vid, vehicleL2);
                return;
            }

            Certificate cert = ca.issueCertificate(vid, vehEcdsaDer,
                                                    certValidFrom, certValidUntil,
                                                    vehicleL2, sspBitmask);
            vehicleCerts[vid] = cert;
            std::vector<unsigned char> issuedCaSig = cert.caSignature;
            ioav::log::identity().info("Issued CA certificate for '{}' (ECDSA P-256, valid {}s, L2=0x{:x}, ssp=0x{:x}, caSig={}B)",
                                      vid, certValidity, vehicleL2, sspBitmask, issuedCaSig.size());

            // Send SERVER_HELLO with RSU's public keys + CA public
            // key (via connectionId) + the vehicle's CA-signed
            // cert attestation (via certCaSignature). Phase 3 also
            // echoes the validity window, bound L2, and SSP bitmask
            // so the vehicle can re-attach them on every outgoing
            // V2V handshake.
            SecureQuicWSM* reply = new SecureQuicWSM("SERVER_HELLO");
            populateWSM(reply);
            reply->setIsHandshake(true);
            reply->setTlsStage(1);
            reply->setVehicleId(vid.c_str());
            reply->setRecipientAddress(LAddress::L2Type(wsm->getSenderAddress()));
            reply->setSenderAddress(myId);
            reply->setX448Public(ts.x448Public.c_str());
            reply->setKyberPublic(ts.kyberPublicB64.c_str());
            reply->setConnectionId(crypto->base64Encode(ca.getCaPublicDer()).c_str());
            reply->setCertCaSignature(crypto->base64Encode(issuedCaSig).c_str());
            reply->setCertValidFrom(certValidFrom);
            reply->setCertValidUntil(certValidUntil);
            reply->setCertL2Address(vehicleL2);
            reply->setCertSspBitmask(sspBitmask);

            // Phase 3 Step 4: append the SERVER_HELLO bytes to the
            // running transcript BEFORE sendDown so the byte
            // sequence matches exactly what the vehicle will see
            // on the wire and feed into its own transcript buffer.
            // If sendDown were allowed to mutate the reply (it
            // doesn't today, but future OMNeT++ layers might),
            // grabbing the bytes here captures the pre-send state.
            auto shTranscript = HandshakeProtocol::serializeForTranscript(
                    /*tlsStage=*/1, HandshakeProtocol::fromWsm(reply));
            ts.transcriptBuffer.insert(
                    ts.transcriptBuffer.end(),
                    shTranscript.begin(), shTranscript.end());

            sendDown(reply);

            ioav::log::tls().info("SERVER_HELLO sent to '{}' — awaiting TLS_FINISHED with Kyber ct", vid);
            return;
        }

        // ── TLS_FINISHED: Decap Kyber ct, derive keys, verify HMAC ──
        if (wsm->isHandshake() && wsm->getTlsStage() == 2) {
            if (!isCore_) return;  // only CORE RSU handles TLS
            if (vehicleTlsSessions.count(vid)) {
                TlsSession& ts = vehicleTlsSessions[vid];
                // Guard: vehicle sends TLS_FINISHED x3 for reliability
                // on the lossy 802.11p channel. Ignore duplicates once
                // the session is already established.
                if (ts.state == TLSState::ESTABLISHED) return;

                // Decapsulate the Kyber ciphertext from the vehicle.
                // Both halves of the hybrid SS are now known, so HKDF
                // can produce the actual traffic keys.
                std::vector<unsigned char> kyberCt = crypto->base64Decode(wsm->getKyberCiphertext());
                ts.kyberSharedSecret = crypto->kyberDecaps(ts.kyberPrivate, kyberCt);

                if (ts.kyberSharedSecret.empty()) {
                    ioav::log::tls().info("TLS_FINISHED from '{}' — Kyber decap FAILED (ct {}B, sk {}B). Session NOT established",
                                         vid, kyberCt.size(), ts.kyberPrivate.size());
                    return;
                }

                ioav::log::tls().info("Kyber shared secret: {} bytes (REAL liboqs decap)", ts.kyberSharedSecret.size());

                // Now derive HKDF traffic keys from the full hybrid SS.
                if (!tlsEngine.deriveTrafficKeys(ts)) {
                    ioav::log::tls().warn("HKDF key derivation FAILED for '{}' — handshake ABORTED", vid);
                    return;
                }
                ts.state = TLSState::KEY_DERIVED;

                ioav::log::tls().info("HKDF derived 4 keys + 2 IVs for '{}': clientAppKey={}... serverAppKey={}... clientBaseIV={}...",
                                     vid,
                                     crypto->base64Encode(ts.clientAppKey).substr(0, 16),
                                     crypto->base64Encode(ts.serverAppKey).substr(0, 16),
                                     crypto->base64Encode(ts.clientBaseIV).substr(0, 12));

                std::vector<unsigned char> receivedHmac = crypto->base64Decode(wsm->getConnectionId());
                // Phase 3 Step 4: verify Finished against the
                // running transcript. The RSU's transcript was
                // accumulated at CLIENT_HELLO receive + SERVER_HELLO
                // send above. If either side drifted by a single
                // byte, the HMAC comparison will fail deterministically
                // and the session will NOT be marked ESTABLISHED —
                // no silent insecure fallback. verifyFinished uses
                // CRYPTO_memcmp, constant-time.
                bool verified = tlsEngine.verifyFinished(
                        ts.clientHsKey, ts.transcriptBuffer, receivedHmac);

                if (verified) {
                    ts.state = TLSState::ESTABLISHED;
                    ++rsuHandshakesCompleted_;   // real handshake reached ESTABLISHED
                    // Phase 3 Step 4: wipe the transcript — Finished
                    // has been verified and the plaintext handshake
                    // bytes have no further use. Holding them on the
                    // heap for the session lifetime is pure memory
                    // pressure with marginal leak surface.
                    OPENSSL_cleanse(ts.transcriptBuffer.data(),
                                    ts.transcriptBuffer.size());
                    ts.transcriptBuffer.clear();
                    ioav::log::tls().info("TLS_FINISHED from '{}' — HMAC VERIFIED, Session ESTABLISHED (AES-256-GCM + ECDSA active)", vid);

                    // Sync cert + session keys to EDGE RSUs so all
                    // RSUs can verify and decrypt this vehicle's traffic.
                    broadcastCertSync(vid, vehicleCerts[vid], ts);
                } else {
                    ioav::log::tls().info("TLS_FINISHED from '{}' — HMAC MISMATCH! Session NOT established", vid);
                }
            }
            return;
        }

        if (wsm->isHandshake()) return;

        // PF-5: V2V_SECURE packets are pairwise-encrypted between
        // vehicles — the RSU does not hold the V2V session keys and
        // cannot decrypt them. In a production deployment the RSU
        // would monitor V2V traffic volume and metadata; here we
        // skip decryption-dependent IDS checks for V2V.
        if (strcmp(wsm->getName(), "V2V_SECURE") == 0) return;

        // Revision: THREAT_ALERT is the CORE's broadcast to vehicles, not a
        // vehicle BSM. The submitted build fed it into Layer 0, where its CA
        // signature failed the BSM signature check and logged a spurious
        // "signature invalid" block (code 10) for the named vehicle.
        if (strcmp(wsm->getName(), "THREAT_ALERT") == 0) return;

        // ============================================================
        // IDS CHECK 0: ECDSA Signature Verification
        //
        // TK-1 FIX: signature + cert are MANDATORY for all non-
        // handshake messages. Empty fields mean the sender stripped
        // or never attached crypto — reject immediately.
        // ============================================================
        std::string sigB64 = wsm->getEcdsaSignature();
        std::string certB64 = wsm->getCertificate();
        if (sigB64.empty() || certB64.empty()) {
            ecdsaVerifyFails++;
            ioav::log::security().warn("Vehicle '{}' missing ECDSA signature/cert — REJECTED!", vid);
            rejectUnauthenticated(vid, 10, "missing signature or certificate");
            return;
        }
        // PF-3 FIX: cap base64 field lengths before decode to
        // prevent memory-exhaustion DoS from oversized payloads.
        // 8192 chars base64 ≈ 6 KB decoded — generous for ECDSA
        // sigs (~72 B) and DER certs (~91 B).
        constexpr size_t MAX_B64_FIELD = 8192;
        if (sigB64.size() > MAX_B64_FIELD || certB64.size() > MAX_B64_FIELD) {
            ecdsaVerifyFails++;
            ioav::log::security().warn("Vehicle '{}' oversized base64 sig/cert — REJECTED!", vid);
            rejectUnauthenticated(vid, 10, "oversized signature or certificate");
            return;
        }
        {
            // Revision R1-4: signed data = public header || ciphertext ||
            // tag || IV || packetNumber (CryptoEngine::bsmSignatureInput).
            // The header includes the congestion claim that Layer 5 reads.
            uint64_t seq = wsm->getPacketNumber();
            const auto header = bsmHeaderOf(*wsm);
            const auto toVerify = CryptoEngine::bsmSignatureInput(
                    header, wsm->getEncryptedPayload(), wsm->getGcmTag(), wsm->getGcmIV(), seq);

            auto signature = crypto->base64Decode(sigB64);
            auto senderPubDer = crypto->base64Decode(certB64);

            // Phase 5 Step 3: validate base64Decode before crypto ops.
            if (signature.empty() || senderPubDer.empty()) {
                ecdsaVerifyFails++;
                ioav::log::security().warn("Vehicle '{}' malformed base64 sig/cert — packet REJECTED!", vid);
                rejectUnauthenticated(vid, 10, "malformed signature or certificate");
                return;
            }

            // Revision: the message must be signed with the key enrolled
            // for `vid`. The submitted build verified against whatever key
            // the message carried, so a message signed with any self-made
            // key passed Layer 0 under any enrolled identifier.
            if (vehicleCerts.count(vid) && vehicleCerts.at(vid).publicKeyDer != senderPubDer) {
                ecdsaVerifyFails++;
                ioav::log::security().warn("Vehicle '{}' signed with a key other than its enrolled one — packet REJECTED!", vid);
                rejectUnauthenticated(vid, 10, "signing key differs from the enrolled certificate");
                return;
            }

            IoavCrypto::EvpPkeyPtr senderPub{ crypto->loadECDSAPublicKeyDer(senderPubDer) };
            // Revision: an unparseable key is a failure too (the submitted
            // build skipped verification when the key did not load).
            if (!senderPub || !crypto->verifyECDSA(senderPub.get(), toVerify, signature)) {
                ecdsaVerifyFails++;
                ioav::log::security().warn("Vehicle '{}' SIGNATURE INVALID — packet REJECTED!", vid);
                rejectUnauthenticated(vid, 10, "invalid signature");
                return;
            }
        }

        // ============================================================
        // IDS CHECK 0b: CA Certificate Verification
        // CORE RSU: full CA signature + validity + revocation check.
        // EDGE RSUs: validity window + revocation only (certs were
        //   synced via CERT_SYNC, CA sig re-verified at sync time
        //   using the CORE CA pubkey — see PF-4 fix).
        // ============================================================
        if (vehicleCerts.count(vid)) {
            const Certificate& vc = vehicleCerts.at(vid);
            bool certBad = false;
            if (isCore_) {
                certBad = !ca.verifyCertificate(vc, simTime().dbl());
            } else {
                // PF-4 FIX: EDGE RSUs now re-verify the CA signature
                // using the CORE CA pubkey received during CERT_SYNC,
                // in addition to validity + revocation checks. If the
                // CORE CA pubkey hasn't been received yet (no syncs),
                // fall back to validity-only checks.
                if (!coreCaPublicDer_.empty()) {
                    certBad = !ca.verifyCertWithKey(vc, simTime().dbl(), coreCaPublicDer_);
                } else {
                    certBad = vc.revoked
                           || simTime().dbl() < vc.validFrom
                           || simTime().dbl() > vc.validUntil;
                }
            }
            if (certBad) {
                certVerifyFails++;
                ioav::log::security().warn("Vehicle '{}' certificate REVOKED or EXPIRED — BLOCKED!", vid);
                executeDefense(vid, wsm->getSenderAddress(), 11);
                return;
            }
        }

        // Any vehicle ID without a CA-issued certificate is UNKNOWN to the network
        // This catches Sybil attacks — ghost vehicles never enrolled via TLS.
        // Only CORE blocks — EDGE RSUs may not have received CERT_SYNC yet
        // (TLS_FINISHED can be lost on the unreliable 802.11p channel).
        // EDGE silently drops to avoid false-positive revocations.
        //
        // Revision: rejected, not blocked. Such a message cannot be
        // authenticated as `vid`, and blocking `vid` also refused its
        // later CLIENT_HELLO, so one message under the identifier of a
        // vehicle that had not yet enrolled kept that vehicle out.
        if (!vehicleCerts.count(vid) && vehicleTlsSessions.count(vid) == 0) {
            if (!isCore_) return;  // EDGE: silently drop, CERT_SYNC may be pending
            certVerifyFails++;
            ioav::log::security().warn("Vehicle '{}' has NO CA certificate — UNENROLLED vehicle, REJECTED!", vid);
            rejectUnauthenticated(vid, 12, "no CA certificate (unenrolled identifier)");
            return;
        }

        // P0-1 FIX: Declare authenticated telemetry values. Default to
        // cleartext for vehicles without TLS (pre-handshake). Overwritten
        // with decrypted (GCM-authenticated) values after successful
        // AES-256-GCM decryption + full 7-field cross-check below.
        // ALL downstream IDS checks and vehicle-table stores MUST use
        // these — never the raw wsm->get*() accessors.
        double authSpeed   = wsm->getSpeed();
        double authAccel   = wsm->getAcceleration();
        double authHeading = wsm->getHeading();
        double authPx      = wsm->getPosx();
        double authPy      = wsm->getPosy();
        // Timestamp: inside the ciphertext for vehicles with a session;
        // the cleartext field is only used by senders without one.
        double authTimestamp = wsm->getTimestamp();
        // False while a message carries a ciphertext this RSU cannot open
        // yet (no established session, e.g. its TLS_FINISHED was lost):
        // the cleartext timestamp is then 0 by design, not a stale value.
        bool timestampKnown = true;

        // ============================================================
        // IDS CHECK 0c: AES-256-GCM verification (revision R1-4)
        // The public header (vid, seq, speed, accel, heading, posx,
        // posy, cleartext timestamp, congestion claim; bsmHeaderOf) is
        // GCM associated data, so any modification of it or of the
        // ciphertext fails the tag. This replaces the former
        // cleartext/ciphertext cross-check: the header is now the one
        // authoritative copy and the duplicate inside the ciphertext
        // was removed.
        // ============================================================
        std::string encPayloadB64 = wsm->getEncryptedPayload();
        const bool sessionUp = vehicleTlsSessions.count(vid) &&
                               vehicleTlsSessions[vid].state == TLSState::ESTABLISHED;
        // Revision: once a session is established every BSM must carry the
        // AEAD; the submitted build skipped the GCM check for a message
        // whose ciphertext was simply left out.
        if (sessionUp && encPayloadB64.empty()) {
            gcmDecryptFails++;
            ioav::log::security().warn("Vehicle '{}' sent no ciphertext in an established session — packet REJECTED!", vid);
            rejectUnauthenticated(vid, 9, "no ciphertext in an established session");
            return;
        }
        if (!encPayloadB64.empty() && !sessionUp) timestampKnown = false;
        if (!encPayloadB64.empty() && sessionUp) {

            TlsSession& ts = vehicleTlsSessions[vid];
            EncryptedPayload ep;
            ep.ciphertext = crypto->base64Decode(encPayloadB64);
            ep.tag = crypto->base64Decode(wsm->getGcmTag());
            ep.iv = crypto->base64Decode(wsm->getGcmIV());

            uint64_t seq = wsm->getPacketNumber();
            const auto header = bsmHeaderOf(*wsm);
            auto plaintext = crypto->aesGcmDecryptAad(ts.clientAppKey, ep, header, seq, ts.clientBaseIV);

            if (plaintext.empty()) {
                gcmDecryptFails++;
                ioav::log::security().warn("Vehicle '{}' AES-256-GCM verification FAILED (header or payload tampered) seq={} — REJECTED!", vid, seq);
                rejectUnauthenticated(vid, 9, "GCM tag verification failed");
                return;
            }
            double decTs = 0.0;
            if (!CryptoEngine::deserializeTimestamp(plaintext, decTs)) {
                gcmDecryptFails++;
                ioav::log::security().warn("Vehicle '{}' payload deserialization FAILED — REJECTED!", vid);
                rejectUnauthenticated(vid, 9, "payload deserialization failed");
                return;
            }
            authTimestamp = decTs;
        }

        // ============================================================
        // IDS CHECK 1: Duplicate ID Detection
        // ============================================================
        if (dupIdDetector.checkDuplicate(vid, wsm->getSenderAddress(), simTime().dbl())) {
            duplicateIdAlerts++;
            ioav::log::security().warn("Vehicle '{}' seen from {} different L2 addresses — SYBIL ATTACK!", vid, dupIdDetector.getAddressCount(vid));
            // CVE-2 FIX: actually block Sybil attackers instead of just logging.
            // Revision R1-8: own log code 13 (was 10, shared with Layer 0).
            executeDefense(vid, wsm->getSenderAddress(), 13);
            return;
        }

        // ============================================================
        // IDS CHECK 2: Message Frequency
        // ============================================================
        double currentTime = simTime().dbl();
        if (enableFrequencyCheck_ && freqTracker.checkFrequency(vid, currentTime)) {
            frequencyAnomalies++;
            ioav::log::security().warn("Vehicle '{}' sending at {} msg/s — EXCEEDS THRESHOLD!", vid, freqTracker.getRate(vid));
            executeDefense(vid, wsm->getSenderAddress(), 5);
            return;
        }

        // ============================================================
        // IDS CHECK 3: Timestamp Anomalies
        // ============================================================
        double msgTimestamp = authTimestamp;  // authenticated (decrypted) timestamp
        if (enableTimestampCheck_ && timestampKnown &&
            tsChecker.checkTimestamp(vid, msgTimestamp, currentTime)) {
            timestampAnomalies++;
            ioav::log::security().warn("Vehicle '{}' anomalous timestamp={}", vid, msgTimestamp);
            if (tsChecker.getAnomalyCount(vid) >= 3) {
                executeDefense(vid, wsm->getSenderAddress(), 6);
                return;
            }
        }

        // ============================================================
        // IDS CHECK 4: Replay Attack Detection
        //
        // Phase 3 Step 6: now uses the timestamped overload, which
        // layers a sliding ReplayWindow (per-vehicle) over the
        // legacy high-water-mark check. The window catches the
        // "fresh seq, stale payload" replay class that the high-
        // water mark missed (an attacker captures seq=42 today
        // and replays it tomorrow when the high-water mark hasn't
        // moved); the high-water mark catches the strict-reorder
        // class the window cannot once entries have evicted.
        // ============================================================
        uint64_t seq = wsm->getPacketNumber();
        double   nowForReplay = simTime().dbl();  // CVE-1 FIX: use RSU's own clock, not sender-controlled
        if (enableReplayCheck_ && secManager.isReplay(vid, seq, nowForReplay)) {
            replayAttacks++;
            ioav::metrics::Registry::instance().counter(
                ioav::metrics::names::kIdsReplayAttacks,
                "IDS replay-attack rejections (high-water mark + sliding window)")
                .increment();
            ioav::log::security().warn("Vehicle '{}' duplicate seq={} — BLOCKED!", vid, seq);
            executeDefense(vid, wsm->getSenderAddress(), 1);
            return;
        }

        // ============================================================
        // IDS CHECK 5: Geographic Fake Congestion Detection
        //
        // Revision R1-6:
        //  * Reference speed: the measured mean speed of an occupied
        //    segment, or the posted free-flow speed of an empty one
        //    (TraCI returns the limit for an empty edge; an empty
        //    segment cannot be congested). Both cases are logged.
        //  * A claim naming a junction-internal connector (":J_i") is
        //    resolved to the edge the connector leads into.
        //  * An inconclusive verdict no longer ends processing: the
        //    message continues to Layer 6, so a later layer can still
        //    act on it (the submitted build returned here, which is
        //    why Full < Physics-only in the ablation).
        // ============================================================
        if (enableGeoCheck_ && wsm->isFakeCongestion()) {
            fakeCongestionDetected++;
            const std::string claimedRoad = wsm->getCongestionRoad();
            const std::string road = resolveRoadForGeo(claimedRoad);
            const double claimedSpeed = wsm->getClaimedSpeed();
            double refSpeed = -1.0;
            int vehCount = -1;
            std::string geoVerdict = "NO_DATA";
            bool geoBlocked = false;

            auto* mgr = TraCIScenarioManagerAccess().get();
            if (mgr && mgr->getCommandInterface()) {
                try {
                    auto r = mgr->getCommandInterface()->road(road);
                    refSpeed = r.getMeanSpeed();
                    vehCount = r.getLastStepVehicleNumber();
                    if (refSpeed > IdsConfig::GEO_MIN_ROAD_SPEED_MPS &&
                        claimedSpeed < refSpeed * IdsConfig::GEO_FAKE_CONGESTION_RATIO) {
                        geoVerdict = "REFUTED";
                        geoBlocked = true;
                    } else {
                        geoVerdict = "INCONCLUSIVE";
                    }
                } catch (const std::exception& e) {
                    geoVerdict = "TRACI_ERROR";
                    ioav::log::geo().info("TraCI query failed for road '{}': {}", road, e.what());
                }
            }
            dbLogger.logGeoCheck(currentTime, vid, seq, claimedRoad, road, vehCount,
                                 refSpeed, claimedSpeed, geoVerdict);

            if (geoBlocked) {
                ioav::log::geo().warn("FAKE CONGESTION CONFIRMED — '{}' claimed {} m/s on '{}' (resolved '{}', {} vehicles, reference {} m/s) — BLOCKING!",
                                     vid, claimedSpeed, claimedRoad, road, vehCount, refSpeed);
                executeDefense(vid, wsm->getSenderAddress(), 7);
                // Schedule peer witness solicitation after delay (channel clear by then)
                if (!pendingClaims.count(road)) {
                    pendingClaims[road] = vid;
                    clearanceCount[road] = 0;
                    cMessage* sv = new cMessage("SEND_VERIFY");
                    sendVerifyTimers[sv] = road;
                    scheduleAt(simTime() + IdsConfig::GEO_WITNESS_DELAY_S, sv);
                    ioav::log::geo().info("Witness solicitation scheduled for road '{}' ({}ms delay for clear channel)",
                                         road, IdsConfig::GEO_WITNESS_DELAY_S * 1000);
                }
                // Analysis-only Mahalanobis score of the blocked message
                // (read-only; not used for the decision).
                double mahal = aiBrain.scorePeek(vid, authSpeed, currentTime);
                if (!dbLogger.logTelemetry(currentTime, vid, authSpeed, authAccel,
                                           authHeading, authPx, authPy, seq, "BLOCK_FAKE_CONG",
                                           7, /*groundTruth=*/1, mahal)) {
                    if (!dbLogger.isDegraded()) {
                        std::cerr << "[RSU] WARNING: geo telemetry write failed for " << vid << "\n";
                    }
                }
                return;
            }
            ioav::log::geo().info("Cannot confirm fake congestion for '{}' on '{}' (resolved '{}', reference {} m/s, {} vehicles) — passing to Layer 6",
                                 vid, claimedRoad, road, refSpeed, vehCount);
        }

        // ============================================================
        // IDS CHECK 6: Physics + ML + Behavioral Drift
        //
        // Revision R1-8: all three sub-checks are evaluated on every
        // packet (NativeAIDefense::inspectAll); only the enabled ones
        // decide, in the order physics, Mahalanobis, drift.
        // ============================================================
        // P0-1 FIX: use authenticated speed, NOT cleartext wsm->getSpeed().
        double speed = authSpeed;
        // CVE-3 FIX: only allow ML training from TLS-authenticated vehicles.
        bool mlTrainable = vehicleTlsSessions.count(vid)
                        && vehicleTlsSessions[vid].state == TLSState::ESTABLISHED
                        && !blockedVehicles.count(vid);
        const L6Result l6 = aiBrain.inspectAll(vid, speed, currentTime, mlTrainable);
        lastL6Score_ = l6.mahalScore;
        int l6Code = 0;
        const char* l6Verdict = "";
        if (enablePhysicsCheck_ && l6.physicsViolation) {
            l6Code = IdsConfig::LOG_PHYSICS_VETO;  l6Verdict = "BLOCK_PHYS";
        } else if (enableMlCheck_ && l6.mlIsolate) {
            l6Code = IdsConfig::LOG_ML_ANOMALY;    l6Verdict = "BLOCK_ML";
        } else if (enableBehaviorCheck_ && l6.driftIsolate) {
            l6Code = IdsConfig::LOG_BEHAVIOR_DRIFT; l6Verdict = "BLOCK_DRIFT";
        }
        if (l6Code != 0) {
            int gtL6 = isGroundTruthAttack(wsm) ? 1 : 0;
            dbLogger.logTelemetry(currentTime, vid, authSpeed, authAccel,
                                  authHeading, authPx, authPy, seq,
                                  l6Verdict, l6Code, gtL6, l6.mahalScore);
            ioav::log::security().info("Vehicle '{}' flagged by Layer 6 ({}; score={}, streak={}) — BLOCKED!",
                                       vid, l6Verdict, l6.mahalScore, l6.mlStreak);
            executeDefense(vid, wsm->getSenderAddress(), l6Code);
            return;
        }

        // ============================================================
        // PASSED ALL CHECKS: Update vehicle data
        // ============================================================
        VehicleData& vd = vehicleTable[vid];
        // P0-1 FIX: store ONLY authenticated values — never raw cleartext.
        vd.speed = authSpeed;
        vd.acceleration = authAccel;
        vd.heading = authHeading;
        vd.posx = authPx;
        vd.posy = authPy;
        vd.lastSeen = currentTime;

        // Step 7d (P4): ground truth + continuous Mahalanobis score for
        // ROC curve / confusion matrix generation. Attacks that evade all
        // IDS layers land here as false negatives (groundTruth=1, verdict=OK).
        // Blocked messages are already captured in ids_events with attackType.
        int groundTruth = isGroundTruthAttack(wsm) ? 1 : 0;
        if (!dbLogger.logTelemetry(currentTime, vid, vd.speed, vd.acceleration,
                                   vd.heading, vd.posx, vd.posy, seq, "OK", 0,
                                   groundTruth, lastL6Score_)) {
            // Degraded mode — log but don't abort the simulation
            if (!dbLogger.isDegraded()) {
                std::cerr << "[RSU] WARNING: telemetry write failed for " << vid << "\n";
            }
        }

        try {
            auto* mgr = TraCIScenarioManagerAccess().get();
            if (mgr && mgr->isConnected()) {
                vd.roadId = mgr->getCommandInterface()->vehicle(vid).getRoadId();
            }
        } catch (const std::exception&) { /* roadId stays at last known value */ }
    }

    // ============================================================
    // CERT_SYNC: broadcast cert + session keys to EDGE RSUs.
    // Called once after a successful TLS_FINISHED on the CORE RSU.
    // Repurposes SecureQuicWSM fields to carry the data:
    //   certificate     → vehicle ECDSA pubkey (base64 DER)
    //   certCaSignature → CA attestation signature (base64)
    //   certValidFrom/Until/L2Address/SspBitmask → cert metadata
    //   x448Public      → clientAppKey (base64, 32 bytes)
    //   kyberPublic     → clientBaseIV (base64, 12 bytes)
    //   kyberCiphertext → serverAppKey (base64, 32 bytes)
    //   gcmIV           → serverBaseIV (base64, 12 bytes)
    // ============================================================
    // ── Backbone sync: receive cert + session keys from CORE ──
    // Called directly by the CORE RSU via cross-module invocation
    // (simulates wired fiber backbone — no radio range limits).
    //
    // PF-1 NOTE: In a production deployment, CERT_SYNC would be
    // transported over a MACsec (IEEE 802.1AE) or mutual-TLS
    // protected backbone channel with RSU-to-RSU authentication.
    // The direct cross-module call models zero-latency authenticated
    // delivery within a trusted single-process simulation boundary.
    void receiveCertSync(const std::string& vid,
                         const Certificate& cert,
                         const std::vector<unsigned char>& clientAppKey,
                         const std::vector<unsigned char>& clientBaseIV,
                         const std::vector<unsigned char>& serverAppKey,
                         const std::vector<unsigned char>& serverBaseIV,
                         const std::vector<unsigned char>& coreCAPublicDer) {
        // PF-4 FIX: store the CORE CA public key (first sync only)
        // and re-verify the certificate's CA signature before accepting.
        if (coreCaPublicDer_.empty() && !coreCAPublicDer.empty()) {
            coreCaPublicDer_ = coreCAPublicDer;
        }
        // Verify cert against CORE CA pubkey before trusting
        if (!coreCaPublicDer_.empty()) {
            if (!ca.verifyCertWithKey(cert, simTime().dbl(), coreCaPublicDer_)) {
                ioav::log::security().warn("CERT_SYNC for '{}' — CA signature INVALID, REJECTED!", vid);
                return;
            }
        }
        vehicleCerts[vid] = cert;
        auto emp = vehicleTlsSessions.emplace(
                std::piecewise_construct,
                std::forward_as_tuple(vid),
                std::forward_as_tuple());
        TlsSession& ts = emp.first->second;
        // LF-3 FIX: cleanse existing key material before overwrite
        // when CERT_SYNC arrives for a vehicle that already has a session.
        if (!emp.second) {
            auto cleanse = [](std::vector<unsigned char>& v) {
                if (!v.empty()) { OPENSSL_cleanse(v.data(), v.size()); v.clear(); }
            };
            cleanse(ts.clientAppKey); cleanse(ts.clientBaseIV);
            cleanse(ts.serverAppKey); cleanse(ts.serverBaseIV);
        }
        ts.clientAppKey = clientAppKey;
        ts.clientBaseIV = clientBaseIV;
        ts.serverAppKey = serverAppKey;
        ts.serverBaseIV = serverBaseIV;
        ts.state = TLSState::ESTABLISHED;
        tlsSessionCount++;
        ioav::log::rsu().info("CERT_SYNC received — '{}' enrolled (cert + AES keys synced from CORE)", vid);
    }

    // ── Backbone sync: receive revocation from CORE ──
    void receiveRevocation(const std::string& vid) {
        if (!blockedVehicles.count(vid)) {
            blockedVehicles.insert(vid);
            if (vehicleCerts.count(vid)) {
                vehicleCerts[vid].revoked = true;
            }
            ioav::log::security().info("EDGE RSU synced block for '{}' from CORE", vid);
        }
    }

    void broadcastCertSync(const std::string& vid,
                           const Certificate& cert,
                           const TlsSession& ts) {
        // R2-REALISM: fast path when backbone latency is zero — direct
        // cross-module call (original behaviour, no timing race).  When
        // latency > 0, schedule a self-message that delivers the cert
        // sync after the configured delay (simulated fiber / LTE RTT).
        if (backboneLatency_ <= 0.0) {
            int synced = 0;
            for (auto* edge : edgeRsus()) {
                edge->receiveCertSync(vid, cert,
                                      ts.clientAppKey, ts.clientBaseIV,
                                      ts.serverAppKey, ts.serverBaseIV,
                                      ca.getCaPublicDer());
                synced++;
            }
            ioav::log::rsu().info("CERT_SYNC for '{}' delivered to {} EDGE RSU(s) (zero-latency)", vid, synced);
            return;
        }
        int scheduled = 0;
        for (auto* edge : edgeRsus()) {
            cMessage* t = new cMessage("BACKBONE_CERT_SYNC");
            BackboneCertSyncPayload p;
            p.target       = edge;
            p.vid          = vid;
            p.cert         = cert;
            p.clientAppKey = ts.clientAppKey;
            p.clientBaseIV = ts.clientBaseIV;
            p.serverAppKey = ts.serverAppKey;
            p.serverBaseIV = ts.serverBaseIV;
            p.coreCaPublicDer = ca.getCaPublicDer();
            backboneSyncTimers[t] = std::move(p);
            scheduleAt(simTime() + backboneLatency_, t);
            scheduled++;
        }
        ioav::log::rsu().info("CERT_SYNC for '{}' scheduled to {} EDGE RSU(s) (latency={:.3f}s)",
                              vid, scheduled, backboneLatency_);
    }

    // Revocations: same fast-path / delayed-path split as CERT_SYNC.
    void backboneRevoke(const std::string& vid) {
        if (backboneLatency_ <= 0.0) {
            for (auto* edge : edgeRsus()) {
                edge->receiveRevocation(vid);
            }
            return;
        }
        for (auto* edge : edgeRsus()) {
            cMessage* t = new cMessage("BACKBONE_REVOKE");
            BackboneRevokePayload p;
            p.target = edge;
            p.vid    = vid;
            backboneRevokeTimers[t] = std::move(p);
            scheduleAt(simTime() + backboneLatency_, t);
        }
    }

    // ============================================================
    // Phase 3 Step 6: lazy per-peer replay window accessor.
    //
    // Every vehicle gets its own ReplayWindow the first time we
    // see an authenticated witness report from it. The window
    // parameters come from .ned (`replayWindowSeconds` and
    // `replayMaxEntries`) — never hardcoded. Returning a reference
    // means the caller can tryAccept() directly without going
    // through a re-lookup.
    //
    // Using std::map::emplace with piecewise_construct because
    // ReplayWindow has no default ctor and plain operator[] would
    // require one. The map itself owns each ReplayWindow for the
    // module's lifetime — no manual cleanup needed since RSUs
    // never shed a vehicle after first contact in this sim.
    ioav::security::ReplayWindow& witnessWindowFor(const std::string& vid) {
        auto it = witnessReplayWindows.find(vid);
        if (it == witnessReplayWindows.end()) {
            // P1-2 FIX: use cached par() values instead of re-reading.
            auto emp = witnessReplayWindows.emplace(
                    std::piecewise_construct,
                    std::forward_as_tuple(vid),
                    std::forward_as_tuple(cachedReplayWindowSeconds_, cachedReplayMaxEntries_));
            it = emp.first;
        }
        return it->second;
    }

    // ============================================================
    // Execute defense: Block + revoke certificate + notify
    // ============================================================
    void scheduleRemoveVehicle(const std::string& vid, double delaySeconds) {
        cMessage* removeTimer = new cMessage("REMOVE_VEHICLE");
        pendingRemoves[removeTimer] = vid;
        scheduleAt(simTime() + delaySeconds, removeTimer);
    }

    // Revision: a Layer-0 failure (missing or invalid signature, a key
    // other than the enrolled one, no enrolled certificate, a missing or
    // failing GCM tag) means the message is not authenticated as `vid`;
    // anyone can send one under any identifier. It is dropped and logged as REJECT without acting on the
    // identity it names. The submitted build called executeDefense here,
    // so a single forged packet revoked the honest vehicle it named.
    void rejectUnauthenticated(const std::string& vid, int code, const char* reason) {
        if (!dbLogger.logIdsEvent(simTime().dbl(), vid, "REJECT", code, 0.0, reason)) {
            if (!dbLogger.isDegraded()) {
                std::cerr << "[RSU] WARNING: IDS event write failed for " << vid << "\n";
            }
        }
    }

    void executeDefense(const std::string& vid, long targetAddress, int attackType) {
        // Guard: don't re-execute defense for already-blocked vehicles.
        // Prevents duplicate TraCI calls (which crash if the vehicle is
        // already removed from SUMO) and redundant THREAT_ALERTs.
        if (blockedVehicles.count(vid)) {
            ioav::log::rsu().info("{} already blocked — skipping duplicate defense (type {})", vid, attackType);
            return;
        }
        blockedVehicles.insert(vid);
        blockedAttackerLog.record(attackType);
        if (!dbLogger.logIdsEvent(simTime().dbl(), vid, "BLOCK", attackType, 1.0,
                                  "Vehicle blocked by IDS")) {
            if (!dbLogger.isDegraded()) {
                std::cerr << "[RSU] WARNING: IDS event write failed for " << vid << "\n";
            }
        }

        // Revoke CA certificate
        ca.revokeCertificate(vid);

        // Sync revocation to EDGE RSUs via backbone
        if (isCore_) backboneRevoke(vid);

        ioav::log::security().warn("Vehicle '{}' BLOCKED (threat type {}) — certificate REVOKED", vid, attackType);

        // ── Directly stop the vehicle in SUMO via TraCI ──
        // Revision R1-2: off by default. In the submitted build every
        // block stopped the vehicle in its lane and removed it 5 s later;
        // a false positive therefore halted the traffic behind it and the
        // followers' standing starts were flagged in turn (a cascade that
        // removed the whole honest fleet at 20 vehicles). IDS decisions
        // now act on trust state only (message rejection, revocation).
        auto* mgr2 = physicalEnforcement_ ? TraCIScenarioManagerAccess().get() : nullptr;
        if (physicalEnforcement_) ioav::log::rsu().warn("Attempting to stop {} via TraCI...", vid);
        if (mgr2 && mgr2->getCommandInterface()) {
            try {
                mgr2->getCommandInterface()->vehicle(vid).setColor(TraCIColor(180, 0, 0, 255));
                mgr2->getCommandInterface()->vehicle(vid).slowDown(0, SimTime(5, SIMTIME_S));
                mgr2->getCommandInterface()->vehicle(vid).setSpeed(0);
                // Schedule removal from simulation after 5s (vehicle turns red then disappears)
                scheduleRemoveVehicle(vid, 5.0);
                ioav::log::rsu().warn("{} forced to STOP — will be removed from simulation in 5s", vid);
            } catch (const std::exception& e) {
                ioav::log::rsu().warn("{} TraCI error: {}", vid, e.what());
            }
        } else if (physicalEnforcement_) {
            ioav::log::rsu().warn("{} — TraCI manager not available", vid);
        }

        // TK-2 FIX: Sign THREAT_ALERT with the CA's ECDSA key so
        // vehicles can verify the alert originated from a legitimate
        // RSU. Only CORE broadcasts THREAT_ALERTs — vehicles verify
        // against the CORE CA key they enrolled with, and EDGE RSUs
        // have a different CA key pair so their signatures would be
        // rejected as forged.
        //
        // Signature covers: vid || timestamp (big-endian microseconds)
        if (isCore_) {
            std::vector<unsigned char> alertData;
            alertData.insert(alertData.end(), vid.begin(), vid.end());
            uint64_t alertTs = static_cast<uint64_t>(simTime().dbl() * 1e6);
            CryptoSizes::appendBigEndian64(alertData, alertTs);
            auto alertSig = ca.signData(alertData);
            std::string alertSigB64 = crypto->base64Encode(alertSig);
            std::string alertCaPubB64 = crypto->base64Encode(ca.getCaPublicDer());

            // Send signed THREAT_ALERT x5 for reliability
            for (int i = 0; i < 5; i++) {
                SecureQuicWSM* alert = new SecureQuicWSM("THREAT_ALERT");
                populateWSM(alert);
                alert->setVehicleId(vid.c_str());
                alert->setRecipientAddress(LAddress::L2BROADCAST());
                alert->setSenderAddress(myId);
                alert->setTimestamp(simTime().dbl());
                alert->setEcdsaSignature(alertSigB64.c_str());
                alert->setCertificate(alertCaPubB64.c_str());
                if (i == 0) {
                    sendDown(alert);
                } else {
                    sendDelayedDown(alert, SimTime(i, SIMTIME_S));
                }
            }

            ioav::log::security().warn("Broadcast signed THREAT_ALERT x5 — suspicious vehicle '{}' isolated, cert revoked", vid);
        }

        getParentModule()->getDisplayString().setTagArg("i", 1, "yellow");
    }

    // ============================================================
    // Summary
    // ============================================================
    virtual void finish() override {
        for (const auto& kv : wireStats_) {
            recordScalar(("wireBytesMean:" + kv.first).c_str(), kv.second.first / kv.second.second);
            recordScalar(("wireFrames:" + kv.first).c_str(), kv.second.second);
        }
        ioav::log::rsu().info("========== RSU SECURITY SUMMARY ==========");
        ioav::log::rsu().info("Total Packets Inspected:       {}", aiBrain.totalInspected);
        ioav::log::rsu().info("--- Crypto Layer ---");
        ioav::log::rsu().info("  AES-256-GCM Decrypt Failures:{}", gcmDecryptFails);
        ioav::log::rsu().info("  ECDSA Signature Failures:    {}", ecdsaVerifyFails);
        ioav::log::rsu().info("  Certificate Verify Failures: {}", certVerifyFails);
        ioav::log::rsu().info("  CLIENT_HELLO POP Failures:   {}", clientHelloPopFails);
        ioav::log::rsu().info("  CLIENT_HELLO Vid Conflicts:  {}", clientHelloVidConflicts);
        // Phase 3 Step 5/6 — witness-report auth gate outcomes.
        // Surfaced here (not just in a Prometheus textfile) so the
        // scenario summary printouts are self-contained and grep-
        // able for CI regression diffs without needing the metrics
        // file. A zero count on `witnessAcceptedCount` paired with
        // non-zero rejects is the canary for "something in the
        // wire format drifted between sender and receiver" and
        // should light up the HALT MILESTONE review.
        ioav::log::rsu().info("--- Phase 3 Witness Auth Gates ---");
        ioav::log::rsu().info("  Witness Accepted (all gates): {}", witnessAcceptedCount);
        ioav::log::rsu().info("  Witness Reject no_cert:       {}", witnessNoCertCount);
        ioav::log::rsu().info("  Witness Reject cert_expired:  {}", witnessCertExpiredCount);
        ioav::log::rsu().info("  Witness Reject l2_mismatch:   {}", witnessL2MismatchCount);
        ioav::log::rsu().info("  Witness Reject ssp_denied:    {}", witnessSspDeniedCount);
        ioav::log::rsu().info("  Witness Reject sig_fail:      {}", witnessSigFailCount);
        ioav::log::rsu().info("  Witness Reject aead_failed:   {}", witnessAeadFailCount);
        ioav::log::rsu().info("  Witness Reject replay:        {}", witnessReplayCount);
        ioav::log::rsu().info("--- IDS Detection Results ---");
        ioav::log::rsu().info("  Message Frequency Anomalies: {}", frequencyAnomalies);
        ioav::log::rsu().info("  Duplicate ID Alerts:         {}", duplicateIdAlerts);
        ioav::log::rsu().info("  Timestamp Anomalies:         {}", timestampAnomalies);
        ioav::log::rsu().info("  Replay Attacks Blocked:      {}", replayAttacks);
        ioav::log::rsu().info("  Fake Congestion Detected:    {}", fakeCongestionDetected);
        ioav::log::rsu().info("  Physics Vetoes (Layer 1):    {}", aiBrain.physicsVetoes);
        ioav::log::rsu().info("  ML Anomalies (Layer 2):      {}", aiBrain.mlAnomalies);
        ioav::log::rsu().info("  Behavioral Drifts (Layer 3): {}", aiBrain.behaviorDrifts);
        ioav::log::rsu().info("--- Session Info ---");
        ioav::log::rsu().info("  TLS Sessions Established:    {}", tlsSessionCount);
        ioav::log::rsu().info("  Vehicles Tracked:            {}", vehicleTable.size());
        ioav::log::rsu().info("  Total Blocked Vehicles:      {}", blockedVehicles.size());
        {
            std::string ids;
            for (auto& v : blockedVehicles) { ids += v; ids += " "; }
            ioav::log::rsu().info("  Blocked IDs: {}", ids);
        }
        ioav::log::rsu().info("--- PKI ---");
        ioav::log::rsu().info("  Certificates Issued:         {}", ca.issuedCount());
        ioav::log::rsu().info("  Certificates Revoked:        {}", ca.revokedCount());
        ioav::log::rsu().info("--- TLS 1.3 Hybrid Crypto Sessions ---");
        for (auto& kv : vehicleTlsSessions) {
            std::string stateStr;
            switch(kv.second.state) {
                case TLSState::CLIENT_HELLO: stateStr = "CLIENT_HELLO"; break;
                case TLSState::SERVER_HELLO: stateStr = "SERVER_HELLO"; break;
                case TLSState::KEY_DERIVED: stateStr = "KEY_DERIVED"; break;
                case TLSState::ESTABLISHED: stateStr = "ESTABLISHED"; break;
            }
            ioav::log::rsu().info("  {}: state={} appKey={}... IV={}...",
                                  kv.first, stateStr,
                                  crypto->base64Encode(kv.second.clientAppKey).substr(0, 12),
                                  crypto->base64Encode(kv.second.clientBaseIV).substr(0, 8));
        }
        ioav::log::rsu().info("============================================");

        // WP4: cryptographic-processing queue summary
        if (cryptoLatencyEnabled_) {
            const double meanWait = (cryptoPacketsCharged_ > 0)
                ? cryptoQueueTotalWait_ / static_cast<double>(cryptoPacketsCharged_)
                : 0.0;
            // The local Logger only honours plain `{}` placeholders
            // (see app/Logger.h), so format float precision into
            // intermediate strings here.
            auto fmtFloat = [](double v, int prec) {
                std::ostringstream oss;
                oss << std::fixed << std::setprecision(prec) << v;
                return oss.str();
            };
            const std::string thresholdMs = fmtFloat(cryptoQueueDropThreshold_ * 1000.0, 0);
            const std::string meanStr     = fmtFloat(meanWait, 6);
            const std::string maxStr      = fmtFloat(cryptoQueueMaxWait_, 6);
            ioav::log::rsu().info("--- Crypto-Latency Queue Summary ---");
            ioav::log::rsu().info("  Packets charged:             {}", cryptoPacketsCharged_);
            ioav::log::rsu().info("  Queue overflows (>{}ms):     {}",
                                  thresholdMs, cryptoQueueOverflows_);
            ioav::log::rsu().info("  Mean queue wait:             {} s", meanStr);
            ioav::log::rsu().info("  Max queue wait:              {} s", maxStr);

            // OMNeT++ scalars for analysis tools (scavetool / opp_charts)
            recordScalar("cryptoPacketsCharged",  cryptoPacketsCharged_);
            recordScalar("cryptoQueueOverflows",  cryptoQueueOverflows_);
            recordScalar("cryptoQueueMaxWaitS",   cryptoQueueMaxWait_);
            recordScalar("cryptoQueueMeanWaitS",  meanWait);

            // Prometheus textfile counters (cumulative)
            if (cryptoPacketsCharged_ > 0) {
                ioav::metrics::Registry::instance().counter(
                    ioav::metrics::names::kCryptoPacketsChargedTotal,
                    "WSMs that incurred per-packet crypto-pipeline charge")
                    .incrementBy(static_cast<double>(cryptoPacketsCharged_));
            }
            if (cryptoQueueOverflows_ > 0) {
                ioav::metrics::Registry::instance().counter(
                    ioav::metrics::names::kCryptoQueueOverflowTotal,
                    "WSMs whose queue wait exceeded SAE J2945/1 freshness budget")
                    .incrementBy(static_cast<double>(cryptoQueueOverflows_));
            }
        }

        // ── Scalability study: real CPU + memory metrics (recorded for
        //    every RSU regardless of the crypto-latency model toggle) ──
        {
            const double simDur = simTime().dbl();
            recordScalar("rsuCpuSecondsTotal", rsuCpuSeconds_);
            recordScalar("rsuBsmProcessed",    static_cast<double>(rsuBsmProcessed_));
            recordScalar("rsuCpuPerBsmUs",
                rsuBsmProcessed_ > 0 ? rsuCpuSeconds_ / rsuBsmProcessed_ * 1e6 : 0.0);
            recordScalar("rsuCpuUtilization",
                simDur > 0.0 ? rsuCpuSeconds_ / simDur : 0.0);
            recordScalar("rsuIdsStateBytes",
                static_cast<double>(aiBrain.stateBytes()));
            recordScalar("procPeakRssKb",
                static_cast<double>(readPeakRssKb()));

            // Metric #1: REAL TLS-handshake CPU, isolated from steady-state
            // BSM processing. Per completed handshake = per vehicle session.
            const double hsCpu   = rsuHandshakeCpuSeconds_;
            const long   bsmOnly = rsuBsmProcessed_ - rsuHandshakeMsgsProcessed_;
            recordScalar("rsuHandshakeCpuSecondsTotal", hsCpu);
            recordScalar("rsuHandshakeMsgsProcessed",
                static_cast<double>(rsuHandshakeMsgsProcessed_));
            recordScalar("rsuHandshakesCompleted",
                static_cast<double>(rsuHandshakesCompleted_));
            recordScalar("rsuHandshakeCpuPerVehicleUs",
                rsuHandshakesCompleted_ > 0
                    ? hsCpu / rsuHandshakesCompleted_ * 1e6 : 0.0);
            // BSM-only CPU per BSM (handshake CPU + msgs removed).
            recordScalar("rsuBsmOnlyCpuPerBsmUs",
                bsmOnly > 0 ? (rsuCpuSeconds_ - hsCpu) / bsmOnly * 1e6 : 0.0);
        }

        // Phase 4: flush pending SQLite transaction + write metrics
        if (!dbLogger.flush()) {
            std::cerr << "[RSU] WARNING: SQLite flush failed — some data may be lost\n";
        }
        std::string mpath = par("metricsPath").stdstringValue();
        if (!mpath.empty()) {
            if (!ioav::metrics::Registry::instance().writeTextfile(mpath)) {
                std::cerr << "[RSU] WARNING: metrics write failed to '" << mpath << "'\n";
            }
        }

        TraCIDemoRSU11p::finish();
    }
};

Define_Module(IoavRSUApp);
