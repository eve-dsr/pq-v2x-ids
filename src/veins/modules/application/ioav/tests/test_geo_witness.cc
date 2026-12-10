// ============================================================
// GeoWitnessManager unit tests — Phase 2 Step 3.
//
// Pure-data tests: no OMNeT++, no mobility, no crypto. Drive
// the manager with synthetic timestamps and assert:
//   • Recent-road history is recorded and pruned at the
//     documented 60 s threshold.
//   • Verify requests are honoured only when the vehicle
//     actually passed the road within the window.
//   • Pending clearance timers round-trip their (road, passTime)
//     payload via void* key.
// ============================================================

#include "catch2/catch.hpp"
#include "app/GeoWitnessManager.h"

#include <string>

TEST_CASE("GeoWitness: noteCurrentRoad records and pruneStale removes old",
          "[geo][witness][state]") {
    GeoWitnessManager g;
    g.noteCurrentRoad(0.0, "R1");
    g.noteCurrentRoad(10.0, "R2");
    g.noteCurrentRoad(20.0, "R3");
    REQUIRE(g.recentRoadsSize() == 3);

    // At t=61 the 60s window should have pruned R1.
    g.pruneStale(61.0);
    REQUIRE(g.recentRoadsSize() == 2);
    REQUIRE_FALSE(g.canWitness(61.0, "R1"));
    REQUIRE(g.canWitness(61.0, "R2"));
    REQUIRE(g.canWitness(61.0, "R3"));
}

TEST_CASE("GeoWitness: empty and unknown_road inputs are ignored",
          "[geo][witness][robustness]") {
    GeoWitnessManager g;
    g.noteCurrentRoad(0.0, "");
    g.noteCurrentRoad(1.0, "unknown_road");
    REQUIRE(g.recentRoadsSize() == 0);

    g.noteCurrentRoad(2.0, "R1");
    REQUIRE(g.recentRoadsSize() == 1);
}

TEST_CASE("GeoWitness: canWitness is true within 60s, false after",
          "[geo][witness][window]") {
    GeoWitnessManager g;
    g.noteCurrentRoad(100.0, "ROAD_A");

    REQUIRE(g.canWitness(100.0, "ROAD_A"));
    REQUIRE(g.canWitness(110.0, "ROAD_A"));
    REQUIRE(g.canWitness(159.99, "ROAD_A"));
    REQUIRE_FALSE(g.canWitness(161.0, "ROAD_A"));
    REQUIRE_FALSE(g.canWitness(100.0, "NEVER_SEEN"));
}

TEST_CASE("GeoWitness: handleVerifyRequest returns pending clearance for witness",
          "[geo][witness][verify][happy]") {
    GeoWitnessManager g;
    g.noteCurrentRoad(50.0, "R1");

    auto pc = g.handleVerifyRequest(80.0, "R1", 0.25);
    REQUIRE(pc.has_value());
    REQUIRE(pc->road     == "R1");
    REQUIRE(pc->passTime == 50.0);
    REQUIRE(pc->jitter   == 0.25);
}

TEST_CASE("GeoWitness: handleVerifyRequest returns nullopt for non-witness",
          "[geo][witness][verify][negative]") {
    GeoWitnessManager g;
    g.noteCurrentRoad(0.0, "R1");

    // Ask about R2 that we never saw.
    REQUIRE_FALSE(g.handleVerifyRequest(10.0, "R2", 0.1).has_value());

    // Ask about R1 after the 60s window has lapsed.
    REQUIRE_FALSE(g.handleVerifyRequest(61.0, "R1", 0.1).has_value());
}

TEST_CASE("GeoWitness: pending clearance round-trips via void* key",
          "[geo][witness][timer]") {
    GeoWitnessManager g;
    g.noteCurrentRoad(10.0, "R1");
    auto pc = g.handleVerifyRequest(20.0, "R1", 0.3);
    REQUIRE(pc.has_value());

    // Simulate the caller allocating a cMessage and recording it.
    int fakeTimerMsg = 42;
    const void* timerKey = &fakeTimerMsg;
    g.recordPending(timerKey, pc->road, pc->passTime);

    REQUIRE(g.isClearancePending(timerKey));
    REQUIRE(g.pendingClearancesSize() == 1);

    // Timer fires — caller calls consumePending.
    auto fired = g.consumePending(timerKey);
    REQUIRE(fired.road     == "R1");
    REQUIRE(fired.passTime == 10.0);
    REQUIRE_FALSE(g.isClearancePending(timerKey));
    REQUIRE(g.pendingClearancesSize() == 0);
}

TEST_CASE("GeoWitness: allPendingKeys returns every tracked timer",
          "[geo][witness][cleanup]") {
    GeoWitnessManager g;
    int k1 = 1, k2 = 2, k3 = 3;

    g.recordPending(&k1, "R1", 1.0);
    g.recordPending(&k2, "R2", 2.0);
    g.recordPending(&k3, "R3", 3.0);
    REQUIRE(g.pendingClearancesSize() == 3);

    auto keys = g.allPendingKeys();
    REQUIRE(keys.size() == 3);

    // Simulate BLOCK_CMD cleanup: consume every pending.
    for (auto* k : keys) {
        REQUIRE(g.isClearancePending(k));
        auto p = g.consumePending(k);
        REQUIRE_FALSE(p.road.empty());
    }
    REQUIRE(g.pendingClearancesSize() == 0);
}

TEST_CASE("GeoWitness: noteCurrentRoad overwrites older timestamp for same road",
          "[geo][witness][refresh]") {
    GeoWitnessManager g;
    g.noteCurrentRoad(10.0, "R1");
    REQUIRE(g.canWitness(69.0, "R1"));
    REQUIRE_FALSE(g.canWitness(71.0, "R1"));

    // Touch R1 again at a later time — the window resets.
    g.noteCurrentRoad(100.0, "R1");
    REQUIRE(g.canWitness(159.0, "R1"));
    REQUIRE_FALSE(g.canWitness(161.0, "R1"));
}

TEST_CASE("GeoWitness: recentRoads map is exposed read-only for inspection",
          "[geo][witness][observability]") {
    GeoWitnessManager g;
    g.noteCurrentRoad(5.0,  "R1");
    g.noteCurrentRoad(15.0, "R2");
    g.noteCurrentRoad(25.0, "R3");

    const auto& view = g.recentRoads();
    REQUIRE(view.size() == 3);
    REQUIRE(view.at("R1") == 5.0);
    REQUIRE(view.at("R2") == 15.0);
    REQUIRE(view.at("R3") == 25.0);
}
