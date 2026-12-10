// ============================================================
// TelemetryEngine unit tests — Phase 2 Step 5.
//
// Pure-data tests: sequence numbers, send cycles, and
// per-peer log limiters. No crypto, no OMNeT++, no mobility.
// ============================================================

#include "catch2/catch.hpp"
#include "app/TelemetryEngine.h"

#include <string>

TEST_CASE("TelemetryEngine: pktSeq starts at zero and increments monotonically",
          "[telemetry][seq]") {
    TelemetryEngine t;
    REQUIRE(t.currentPktSeq() == 0);
    REQUIRE(t.nextPktSeq() == 1);
    REQUIRE(t.nextPktSeq() == 2);
    REQUIRE(t.nextPktSeq() == 3);
    REQUIRE(t.currentPktSeq() == 3);
}

TEST_CASE("TelemetryEngine: v2vSeqOut is per-peer and independent",
          "[telemetry][seq][v2v]") {
    TelemetryEngine t;
    REQUIRE(t.nextV2VSeq("V2") == 1);
    REQUIRE(t.nextV2VSeq("V2") == 2);
    REQUIRE(t.nextV2VSeq("V3") == 1);  // independent from V2
    REQUIRE(t.nextV2VSeq("V2") == 3);
    REQUIRE(t.nextV2VSeq("V3") == 2);
}

TEST_CASE("TelemetryEngine: V2V send cycle fires every 3rd tick",
          "[telemetry][cycle]") {
    TelemetryEngine t;
    // First two ticks → false, third → true, repeat.
    REQUIRE_FALSE(t.shouldSendV2VThisTick());
    REQUIRE_FALSE(t.shouldSendV2VThisTick());
    REQUIRE(t.shouldSendV2VThisTick());
    REQUIRE_FALSE(t.shouldSendV2VThisTick());
    REQUIRE_FALSE(t.shouldSendV2VThisTick());
    REQUIRE(t.shouldSendV2VThisTick());
}

TEST_CASE("TelemetryEngine: handshake retry cycle fires every 15th tick",
          "[telemetry][cycle]") {
    TelemetryEngine t;
    int fires = 0;
    for (int i = 0; i < 30; ++i) {
        if (t.shouldRetryHandshakesThisTick()) ++fires;
    }
    REQUIRE(fires == 2);  // 15 and 30
}

TEST_CASE("TelemetryEngine: per-peer decrypt log limit stops after N fires",
          "[telemetry][log-limit]") {
    TelemetryEngine t;
    REQUIRE(t.shouldLogDecrypt("V2", 2));      // first  → log
    REQUIRE(t.shouldLogDecrypt("V2", 2));      // second → log
    REQUIRE_FALSE(t.shouldLogDecrypt("V2", 2));  // third  → silence
    REQUIRE_FALSE(t.shouldLogDecrypt("V2", 2));
    // V3 counter independent.
    REQUIRE(t.shouldLogDecrypt("V3", 2));
}

// Phase 5 Step 7: parameterized intervals

TEST_CASE("TelemetryEngine: v2vSendInterval=5 fires every 5th tick",
          "[telemetry][cycle][param]") {
    TelemetryEngine t(5, 10);
    int fires = 0;
    for (int i = 0; i < 15; ++i) {
        if (t.shouldSendV2VThisTick()) ++fires;
    }
    REQUIRE(fires == 3);  // ticks 5, 10, 15
}

TEST_CASE("TelemetryEngine: v2vRetryInterval=10 fires every 10th tick",
          "[telemetry][cycle][param]") {
    TelemetryEngine t(3, 10);
    int fires = 0;
    for (int i = 0; i < 30; ++i) {
        if (t.shouldRetryHandshakesThisTick()) ++fires;
    }
    REQUIRE(fires == 3);  // ticks 10, 20, 30
}

TEST_CASE("TelemetryEngine: invalid intervals clamped to defaults",
          "[telemetry][cycle][param]") {
    TelemetryEngine t(0, -5);  // invalid → clamped to 3, 15
    // Should behave like default intervals
    int sendFires = 0;
    for (int i = 0; i < 9; ++i) {
        if (t.shouldSendV2VThisTick()) ++sendFires;
    }
    REQUIRE(sendFires == 3);  // every 3rd tick
}

TEST_CASE("TelemetryEngine: packet counters start at zero and increment",
          "[telemetry][counters]") {
    TelemetryEngine t;
    REQUIRE(t.packetsReceived() == 0);
    REQUIRE(t.encryptedSent() == 0);
    REQUIRE(t.encryptedReceived() == 0);
    REQUIRE(t.decryptFailed() == 0);

    for (int i = 0; i < 5; ++i) t.incPacketsReceived();
    for (int i = 0; i < 3; ++i) t.incEncryptedSent();
    for (int i = 0; i < 2; ++i) t.incEncryptedReceived();
    t.incDecryptFailed();

    REQUIRE(t.packetsReceived() == 5);
    REQUIRE(t.encryptedSent() == 3);
    REQUIRE(t.encryptedReceived() == 2);
    REQUIRE(t.decryptFailed() == 1);
}
