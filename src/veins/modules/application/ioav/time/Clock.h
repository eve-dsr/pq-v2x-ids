#pragma once
// ============================================================
// Clock — injectable "current time" abstraction.
//
// Phase 3 Step 1: the Phase 2 extraction left every consumer
// reading `simTime().dbl()` from OMNeT++, which is
// (a) unavailable in the Catch2 test binary — there is no
//     cSimulation linked in, so the call segfaults — and
// (b) non-deterministic to advance in a unit test.
//
// This header introduces a thin virtual Clock interface plus
// two concrete implementations:
//
//   SimTimeClock : reads OMNeT++'s `simTime().dbl()`. Used in
//                  production; body lives in Clock.cc so the
//                  OMNeT++ include stays out of the test build.
//
//   FakeClock    : unit-test stand-in. Constructor takes an
//                  optional start time (default 0.0);
//                  `advance(dt)` and `set(t)` move time
//                  deterministically.
//
// Consumers hold a non-owning `Clock*` (or reference) that
// outlives them. IoavApp embeds a SimTimeClock by value and
// passes its address into VehicleIdentity, SecurityContext,
// TelemetryEngine, and the RSU equivalents. Tests construct a
// FakeClock on the stack and thread it identically.
//
// WHY NOT std::function<double()>?
//   A std::function costs a heap indirection per call on most
//   implementations, and the receive-path reads the clock on
//   every incoming packet. The two virtual calls (one for
//   SimTimeClock, one for FakeClock) devirtualise cleanly in
//   -O2 and have no heap churn.
//
// WHY NOT std::chrono::steady_clock?
//   Because the sim runs on OMNeT++'s virtual clock, not wall
//   clock. A packet "now" is `simTime()`, not `steady_clock::now`,
//   and the two can differ by arbitrary amounts on a loaded
//   machine. Treating `double now()` as seconds-since-simulation-
//   epoch matches every existing field on the wire (`passTime`,
//   `timestamp`, `validFrom/validUntil`) and avoids a lossy
//   double→duration conversion.
// ============================================================

namespace ioav {
namespace time {

// ── Abstract interface ──────────────────────────────────────
class Clock {
public:
    virtual ~Clock() = default;

    // Seconds since simulation epoch. Exact semantics depend on
    // the implementation — production reads OMNeT++'s virtual
    // clock, tests read an injected counter.
    virtual double now() const = 0;
};

// ── Production: wraps OMNeT++'s simTime() ───────────────────
//
// Body in Clock.cc to avoid pulling <omnetpp.h> into the unit
// test build. The test binary links only against the FakeClock
// implementation below.
class SimTimeClock : public Clock {
public:
    double now() const override;
};

// ── Unit-test fake ──────────────────────────────────────────
//
// Header-only because it has zero OMNeT++ dependency. Tests
// construct a FakeClock on the stack, pass its address into
// any class under test, and call advance() / set() to move
// time. Trivially copyable + default-movable.
class FakeClock : public Clock {
public:
    explicit FakeClock(double start = 0.0) : t_(start) {}

    double now() const override { return t_; }

    // Move time to an arbitrary point. Used by tests that want
    // to construct a specific scenario without counting ticks.
    void set(double t) { t_ = t; }

    // Move time forward by `dt` seconds. Used by tests that
    // want to advance through a state machine one step at a
    // time. `dt` may be negative, but there's no real-world
    // scenario for that — it exists only so tests can rewind
    // for replay-window boundary probes.
    void advance(double dt) { t_ += dt; }

private:
    double t_;
};

}  // namespace time
}  // namespace ioav
