package org.car2x.veins.modules.application.ioav;

import org.car2x.veins.modules.application.traci.TraCIDemo11p;

simple IoavApp extends TraCIDemo11p
{
    parameters:
        @class(IoavApp);
        @display("i=block/app");

        // Dynamic attacker selection: each vehicle has this probability
        // of going rogue at startup. Set to 0 for no attackers.
        double attackProbability = default(0.0);

        // Trust phase: how long attacker behaves normally before attacking
        // Actual value is randomized: uniform(minTrustPhase, maxTrustPhase)
        double minTrustPhase = default(15.0);   // seconds
        double maxTrustPhase = default(50.0);   // seconds

        // Phase 4 Step 2: Prometheus metrics output path.
        // Written at simulation finish. Empty string disables output.
        string metricsPath = default("results/ioav_vehicle_metrics.prom");

        // Phase 3 Step 6: per-peer replay window for incoming V2V
        // telemetry. Matches the RSU defaults so end-to-end traffic
        // sees the same guarantee from both endpoints.
        double replayWindowSeconds = default(5.0);
        int    replayMaxEntries    = default(1024);

        // Phase 5 Step 6: parameterized attacker selection.
        // "V6" = deterministic (single named attacker, backward compat).
        // "*"  = probabilistic (each vehicle independently uses
        //        attackProbability to decide).
        string attackerVehicleId = default("V6");

        // Claimed-speed range of the fake congestion report (m/s); the
        // claim-speed sweep sets lo = hi.
        double atkClaimSpeedLo = default(3.0);
        double atkClaimSpeedHi = default(3.5);

        // Revision R1-5: kinematically consistent attacker. Before the
        // fabricated BSM it slows down to the claimed speed at atkRampDecel
        // (TraCI slowDown), holds that speed, and reports its actual motion;
        // speed control is released atkRampRelease after the claim.
        bool attackerRamp = default(false);
        double atkRampDecel = default(3.0);    // m/s^2, below the 10 m/s^2 physics veto
        double atkRampRelease = default(2.0);  // s
        // Revision R1-5: timing-matched attacker. The claim is sent in the
        // next telemetry slot in place of that slot's regular BSM, so the
        // sender's message count and spacing stay those of its beacons.
        bool attackerTimingMatched = default(false);

        // Revision: halt in the lane on a THREAT_ALERT naming this vehicle
        // (the submitted behaviour). Off: the vehicle only stops sending.
        bool stopOnThreatAlert = default(false);

        // Phase 5 Step 7: V2V send/retry intervals (ticks).
        // Controls how often V2V telemetry is sent and how often
        // pending handshake retries are attempted.
        int v2vSendInterval  = default(3);
        int v2vRetryInterval = default(15);

        // WP4: cryptographic-processing latency model (event-loop).
        // When enabled, sendDown() is deferred by V2X_TX_PIPELINE_S
        // (~307 us) so crypto cost shows up in BSM transmission
        // timing rather than completing instantaneously. Setting to
        // false reproduces the legacy zero-time behaviour for
        // ablation. cryptoLatencyScale multiplies the budget for
        // sensitivity sweeps.
        bool   cryptoLatencyEnabled = default(true);
        double cryptoLatencyScale   = default(1.0);
}
