// ============================================================
// Kinematically consistent attacker (revision R1-5).
//
// The ramp attacker slows down to its claimed speed before it
// sends the fabricated BSM (attacker/KinematicRamp.h). These
// tests pin the plan and show what it does to the physics veto:
// the single step is vetoed, the ramp is not.
// ============================================================

#include "catch2/catch.hpp"
#include "IoavSecurity.h"
#include "IdsConfig.h"
#include "attacker/KinematicRamp.h"

#include <string>

TEST_CASE("Kinematic ramp: plan from cruising speed to the claim", "[revision][ramp]") {
    const auto p = ioav::planRamp(16.6, 3.3, 3.0);
    REQUIRE(p.decel == Approx(3.0));
    REQUIRE(p.duration == Approx((16.6 - 3.3) / 3.0));
    REQUIRE(p.decel < IdsConfig::PHYS_MAX_ACCEL_MPS2);
    // Already at or below the claim: nothing to do.
    REQUIRE(ioav::planRamp(2.0, 3.3, 3.0).duration == 0.0);
    REQUIRE(ioav::planRamp(16.6, 3.3, 0.0).duration == 0.0);
}

TEST_CASE("Kinematic ramp: the physics veto passes the ramp and vetoes the single step", "[revision][ramp]") {
    const double v0 = 16.6, claim = 3.3, dt = 0.1;
    const auto p = ioav::planRamp(v0, claim, 3.0);

    // Ramp: 10 Hz BSMs while slowing at 3 m/s^2, a held second at the claim,
    // then the fabricated BSM 30 ms after the last regular one, at the same speed.
    NativeAIDefense ramp;
    double t = 10.0;
    bool vetoed = false;
    for (int i = 0; i < 20; ++i, t += dt) vetoed |= ramp.inspectAll("V6", v0, t, true).physicsViolation;
    for (double s = 0.0; s <= p.duration; s += dt, t += dt) {
        const double v = v0 - p.decel * s;
        vetoed |= ramp.inspectAll("V6", v > claim ? v : claim, t, true).physicsViolation;
    }
    for (int i = 0; i < 10; ++i, t += dt) vetoed |= ramp.inspectAll("V6", claim, t, true).physicsViolation;
    vetoed |= ramp.inspectAll("V6", claim, t - dt + 0.03, true).physicsViolation;
    REQUIRE_FALSE(vetoed);

    // Single step: the same claim 30 ms after a BSM at cruising speed.
    NativeAIDefense step;
    t = 10.0;
    for (int i = 0; i < 20; ++i, t += dt) step.inspectAll("V6", v0, t, true);
    REQUIRE(step.inspectAll("V6", claim, t - dt + 0.03, true).physicsViolation);
}

TEST_CASE("Kinematic ramp: a claim in a regular beacon slot keeps the Layer-2 rate at the beacon rate", "[revision][ramp]") {
    // An RSU that has heard three 10 Hz beacons of the attacker. An extra
    // message 30 ms after the last one raises the rate estimate above the
    // Layer-2 limit; the same claim sent in the next slot (attackerTimingMatched)
    // leaves it at 10 msg/s.
    FrequencyTracker extra;
    for (double t : {0.0, 0.1, 0.2}) REQUIRE_FALSE(extra.checkFrequency("V6", t));
    REQUIRE(extra.checkFrequency("V6", 0.23));

    FrequencyTracker timed;
    for (double t : {0.0, 0.1, 0.2}) REQUIRE_FALSE(timed.checkFrequency("V6", t));
    REQUIRE_FALSE(timed.checkFrequency("V6", 0.3));
    REQUIRE(timed.getRate("V6") == Approx(10.0));
}
