// Tests for the smart attacker's target-road scoring.
//
// These tests link directly against AttackScoring::scoreTargets —
// the SAME function called by IoavApp::selectAttackTarget in
// production. No re-implementation, no drift risk: a regression in
// the production scoring rule will fail these tests.

#include "catch2/catch.hpp"
#include "AttackScoring.h"
#include "IdsConfig.h"

#include <map>
#include <string>
#include <utility>

using Obs     = AttackScoring::Observation;
using ObsMap  = std::map<std::string, Obs>;
using RoadMap = std::map<std::string, double>;
using PosMap  = std::map<std::string, std::pair<double, double>>;

TEST_CASE("AttackScoring: roads outside the recon window are skipped", "[attacker][score]") {
    RoadMap recent;
    PosMap pos;
    ObsMap obs;
    double now = 40.0;
    recent["too_recent"] = 35.0;   // 5s ago, below ATK_RECON_LO_S
    recent["too_stale"]  = 15.0;   // 25s ago, above ATK_RECON_HI_S
    pos["too_recent"] = {0, 0};
    pos["too_stale"]  = {0, 0};

    auto r = AttackScoring::scoreTargets(recent, pos, obs, now);
    REQUIRE(r.fellBack);
    REQUIRE(r.bestRoad.empty());
}

TEST_CASE("AttackScoring: single eligible witness-free road wins", "[attacker][score]") {
    RoadMap recent;
    PosMap pos;
    ObsMap obs;
    double now = 40.0;
    recent["road_A"] = 30.0;  // 10s ago, inside window
    pos["road_A"] = {0, 0};

    auto r = AttackScoring::scoreTargets(recent, pos, obs, now);
    REQUIRE_FALSE(r.fellBack);
    REQUIRE(r.bestRoad == "road_A");
    REQUIRE(r.bestWitnesses == 0);
    REQUIRE(r.bestTimeSince == Approx(10.0));
    REQUIRE(r.bestScore == Approx(10.0));
}

TEST_CASE("AttackScoring: a witness within radius and freshness reduces score by WITNESS_PENALTY",
          "[attacker][score]") {
    RoadMap recent; PosMap pos; ObsMap obs;
    double now = 40.0;
    recent["road_A"] = 30.0;
    pos["road_A"] = {0, 0};
    obs["honest1"] = Obs{50, 0, 38.0};  // dist 50m, seen 2s ago

    auto r = AttackScoring::scoreTargets(recent, pos, obs, now);
    REQUIRE(r.bestWitnesses == 1);
    REQUIRE(r.bestScore == Approx(10.0 - IdsConfig::ATK_WITNESS_PENALTY));
}

TEST_CASE("AttackScoring: witness beyond GEO_WITNESS_RADIUS_M does not count", "[attacker][score]") {
    RoadMap recent; PosMap pos; ObsMap obs;
    double now = 40.0;
    recent["road_A"] = 30.0;
    pos["road_A"] = {0, 0};
    obs["far"] = Obs{IdsConfig::GEO_WITNESS_RADIUS_M + 1.0, 0, 38.0};

    auto r = AttackScoring::scoreTargets(recent, pos, obs, now);
    REQUIRE(r.bestWitnesses == 0);
    REQUIRE(r.bestScore == Approx(10.0));
}

TEST_CASE("AttackScoring: witness older than GEO_WITNESS_FRESHNESS_S does not count",
          "[attacker][score]") {
    RoadMap recent; PosMap pos; ObsMap obs;
    double now = 40.0;
    recent["road_A"] = 30.0;
    pos["road_A"] = {0, 0};
    // lastSeen at 30.0 → 10s ago → stale
    obs["stale"] = Obs{50, 0, 30.0};

    auto r = AttackScoring::scoreTargets(recent, pos, obs, now);
    REQUIRE(r.bestWitnesses == 0);
    REQUIRE(r.bestScore == Approx(10.0));
}

TEST_CASE("AttackScoring: among multiple roads the witness-free one wins", "[attacker][score]") {
    RoadMap recent; PosMap pos; ObsMap obs;
    double now = 40.0;

    recent["road_A"] = 31.0;                 // 9s ago — eligible
    pos["road_A"] = {0, 0};
    obs["w1"] = Obs{50, 0, 38.0};            // witnesses road_A

    recent["road_B"] = 30.5;                 // 9.5s ago — eligible
    pos["road_B"] = {1000, 1000};            // far from witnesses

    auto r = AttackScoring::scoreTargets(recent, pos, obs, now);
    REQUIRE(r.bestRoad == "road_B");
    REQUIRE(r.bestWitnesses == 0);
    REQUIRE(r.bestScore == Approx(9.5));
}

TEST_CASE("AttackScoring: all roads contested — picks the least-witnessed one even with negative score",
          "[attacker][score]") {
    RoadMap recent; PosMap pos; ObsMap obs;
    double now = 40.0;

    recent["road_A"] = 30.0;  // 10s
    pos["road_A"] = {0, 0};
    obs["a1"] = Obs{10, 0, 38.0};
    obs["a2"] = Obs{20, 0, 38.0};

    recent["road_B"] = 28.0;  // 12s
    pos["road_B"] = {500, 500};
    obs["b1"] = Obs{510, 500, 39.0};

    auto r = AttackScoring::scoreTargets(recent, pos, obs, now);
    // road_A: 10 - 2*40 = -70
    // road_B: 12 - 1*40 = -28  → B wins
    REQUIRE(r.bestRoad == "road_B");
    REQUIRE(r.bestScore == Approx(-28.0));
}

TEST_CASE("AttackScoring: a road without a roadPositions entry is skipped", "[attacker][score]") {
    RoadMap recent; PosMap pos; ObsMap obs;
    double now = 40.0;
    recent["road_A"] = 30.0;
    // no pos["road_A"]

    auto r = AttackScoring::scoreTargets(recent, pos, obs, now);
    REQUIRE(r.fellBack);
}

TEST_CASE("AttackScoring: recon window boundaries are inclusive",
          "[attacker][score][boundary]") {
    RoadMap recent; PosMap pos; ObsMap obs;
    double now = 40.0;

    // Exactly at ATK_RECON_LO_S
    recent["at_lo"] = now - IdsConfig::ATK_RECON_LO_S;
    pos["at_lo"]    = {0, 0};

    auto r1 = AttackScoring::scoreTargets(recent, pos, obs, now);
    REQUIRE_FALSE(r1.fellBack);
    REQUIRE(r1.bestRoad == "at_lo");

    // Exactly at ATK_RECON_HI_S
    recent.clear();
    recent["at_hi"] = now - IdsConfig::ATK_RECON_HI_S;
    pos["at_hi"]    = {0, 0};
    auto r2 = AttackScoring::scoreTargets(recent, pos, obs, now);
    REQUIRE_FALSE(r2.fellBack);
    REQUIRE(r2.bestRoad == "at_hi");
}
