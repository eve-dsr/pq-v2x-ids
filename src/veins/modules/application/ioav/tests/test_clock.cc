// ============================================================
// Clock unit tests — Phase 3 Step 1.
//
// Pins the contract for the `ioav::time::FakeClock`:
//   • default ctor starts at 0.0
//   • explicit start ctor honours the initial value
//   • advance(dt) and set(t) move time deterministically
//
// SimTimeClock is production-only (pulls in <omnetpp.h>) and
// is NOT tested here — the test binary never links Clock.cc.
// A smoke-check of SimTimeClock lives in the OMNeT++ scenario
// run that CI exercises separately.
// ============================================================

#include "catch2/catch.hpp"
#include "time/Clock.h"

#include <limits>

using ioav::time::Clock;
using ioav::time::FakeClock;

// ──────────────────────────────────────────────────────────────
// Default construction
// ──────────────────────────────────────────────────────────────

TEST_CASE("Clock: FakeClock default start is 0.0",
          "[clock][fake]") {
    FakeClock c;
    REQUIRE(c.now() == 0.0);

    // Treated as a base Clock, same behaviour via virtual dispatch.
    Clock* base = &c;
    REQUIRE(base->now() == 0.0);
}

TEST_CASE("Clock: FakeClock explicit start ctor is honoured",
          "[clock][fake]") {
    FakeClock c(42.5);
    REQUIRE(c.now() == 42.5);

    FakeClock epoch(1'700'000'000.0);  // plausible wall-clock epoch
    REQUIRE(epoch.now() == 1'700'000'000.0);

    // Boundary: smallest positive and largest finite doubles both
    // round-trip. Confirms the ctor isn't accidentally narrowing.
    FakeClock tiny(std::numeric_limits<double>::min());
    REQUIRE(tiny.now() == std::numeric_limits<double>::min());

    FakeClock huge(std::numeric_limits<double>::max() / 2.0);
    REQUIRE(huge.now() == std::numeric_limits<double>::max() / 2.0);
}

// ──────────────────────────────────────────────────────────────
// Mutation: advance() + set()
// ──────────────────────────────────────────────────────────────

TEST_CASE("Clock: FakeClock advance moves time forward deterministically",
          "[clock][fake]") {
    FakeClock c;  // starts at 0.0

    c.advance(5.0);
    REQUIRE(c.now() == 5.0);

    c.advance(2.5);
    REQUIRE(c.now() == 7.5);

    c.advance(0.0);
    REQUIRE(c.now() == 7.5);

    // Rewind: not a real-world scenario but supported by the API
    // so the test asserts the behaviour explicitly. Used by replay-
    // window boundary probes in Step 6.
    c.advance(-3.5);
    REQUIRE(c.now() == 4.0);

    // `set` overwrites without caring about the delta direction.
    c.set(100.0);
    REQUIRE(c.now() == 100.0);

    c.set(0.0);
    REQUIRE(c.now() == 0.0);
}
