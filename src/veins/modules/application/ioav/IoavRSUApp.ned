package org.car2x.veins.modules.application.ioav;

// ⚠️ FIX: Extends TraCI-capable RSU app, not generic base
import org.car2x.veins.modules.application.traci.TraCIDemoRSU11p;

simple IoavRSUApp extends TraCIDemoRSU11p
{
    parameters:
        @class(IoavRSUApp);
        @display("i=block/app");

        string dbPath = default("results/secure_rsu.db");
        bool enableReplayCheck = default(true);

        // 🧠 Core/Edge Architecture Flag
        bool isCore = default(false);

        // Phase 3 Step 2: cert lifetime. Vehicles re-handshake
        // periodically; shorter windows reduce the impact of a
        // stolen cert. Default 1h matches the old hardcoded value.
        double certDefaultValiditySeconds = default(300.0);  // 5 min per SCMS/SAE J2945/1 pseudonym rotation

        // Phase 3 Step 5: default IEEE 1609.2 SSP bitmask issued
        // to vehicles at enrollment. Decimal 7 = 0x7 =
        //   SSP_TELEMETRY_SEND | SSP_V2V_HANDSHAKE | SSP_WITNESS_REPORT
        // See security/PsidSsp.h. SSP_CONGESTION_ALERT (0x8) and
        // SSP_EMERGENCY_BRAKE (0x10) are deliberately withheld —
        // only the RSU and emergency vehicles should carry those.
        int defaultSspBitmask = default(7);

        // Phase 4 Step 2: Prometheus metrics output path.
        // Written at simulation finish. Empty string disables output.
        string metricsPath = default("results/ioav_rsu_metrics.prom");

        // Phase 3 Step 6: replay window for witness reports and
        // incoming telemetry packets. `replayWindowSeconds` is
        // how far back we accept a timestamp; `replayMaxEntries`
        // caps in-memory per-peer buffers so an attacker cannot
        // DoS us by flooding distinct sequence numbers.
        double replayWindowSeconds = default(5.0);
        int    replayMaxEntries    = default(1024);

        // R2-M9: Ablation study toggles (all enabled by default).
        // Disabling a layer lets attacks through that layer to measure
        // its marginal contribution to detection. The ML model still
        // trains when its enforcement layer is disabled — we measure
        // detection contribution, not training contribution.
        bool enableFrequencyCheck  = default(true);
        bool enableTimestampCheck  = default(true);
        bool enableGeoCheck        = default(true);
        bool enablePhysicsCheck    = default(true);
        bool enableMlCheck         = default(true);
        bool enableBehaviorCheck   = default(true);

        // Revision parameters
        // physicalEnforcement: stop + remove a blocked vehicle in SUMO
        //   (the submitted behaviour). Off: IDS acts on trust state only.
        // mlIsolateStreak / behaviorIsolateStreak: consecutive anomalous
        //   packets before the Mahalanobis / drift sub-check isolates.
        // internalEdgeMap: CSV mapping junction connectors to the edge
        //   they lead into (scripts/internal_edge_map.py); "" = none.
        bool   physicalEnforcement   = default(false);
        int    mlIsolateStreak       = default(2);
        int    behaviorIsolateStreak = default(2);
        string internalEdgeMap       = default("");

        // R2-REALISM: backbone (CORE↔EDGE fiber) propagation latency in
        // seconds.  Default 5 ms matches dark-fiber RTT for sub-10 km
        // spans (0.02 for LTE backhaul).  Cert syncs and revocations
        // traverse this delay via scheduled self-message; the fast
        // direct-call path is retained as an optimisation when latency
        // is explicitly 0.
        double backboneLatency = default(0.005);

        // R2-REALISM: RSU availability model (power outage / antenna
        // fault). Opt-in stress test — default is ALWAYS ONLINE
        // (outageProbability=0.0). Set outageProbability > 0 to enable
        // per-poll Bernoulli outage events (e.g., 0.001 for 99.9% uptime).
        // While offline, the RSU drops incoming WSMs and any backbone
        // cert-sync messages it was scheduled to receive (realistic:
        // a dead RSU's fiber NIC also goes dark).
        // All time values in seconds (unitless doubles).
        double outageProbability    = default(0.0);
        double outagePollInterval   = default(60.0);
        double outageMeanDuration   = default(10.0);

        // WP4: cryptographic-processing latency model (event-loop).
        // When enabled, the RSU charges per-received-WSM crypto cost
        // (V2X_RX_PIPELINE_S ~ 612 us) against a single-core processing
        // budget; queue waits exceeding cryptoQueueDropThreshold are
        // counted as overflows (effectively dropped per SAE J2945/1
        // freshness bound). cryptoLatencyScale multiplies all per-op
        // costs to allow capacity-planning sweeps without changing
        // the underlying simulation parameters.
        bool   cryptoLatencyEnabled     = default(true);
        double cryptoLatencyScale       = default(1.0);
        double cryptoQueueDropThreshold = default(0.05);  // 50 ms = SAE J2945/1 BSM freshness

        // WP2.4: Mahalanobis decision threshold for the L6 ML layer.
        // Default 200 (per IdsConfig::ML_MAHAL_THRESHOLD); exposed as
        // NED so a sensitivity sweep can scan tau in {10..500}.
        double mahalThreshold = default(200.0);

    gates:
        input backboneIn[];   // 🔌 Fiber Input
        output backboneOut[]; // 🔌 Fiber Output
}
