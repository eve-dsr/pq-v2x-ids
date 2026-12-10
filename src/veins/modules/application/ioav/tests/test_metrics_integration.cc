// ============================================================
// Metrics integration tests — Phase 3b Step 7.
//
// Verifies that the centralized counter names in MetricsNames.h
// are (a) unique so no two counters collide, and (b) survive a
// serialize round-trip through the Registry so a Prometheus
// scraper sees every expected line.
// ============================================================

#include "catch2/catch.hpp"

#include "metrics/MetricsNames.h"
#include "metrics/MetricsRegistry.h"

#include <set>
#include <string>

// ──────────────────────────────────────────────────────────────
// All constexpr counter names must be distinct strings.
//
// If a copy-paste error gives two constants the same value,
// the set will be smaller than expected and this test fails.
// ──────────────────────────────────────────────────────────────
TEST_CASE("Metrics: counter names are unique",
          "[metrics][names][unique]")
{
    std::set<std::string> names;
    names.insert(ioav::metrics::names::kWitnessRejectNoCert);
    names.insert(ioav::metrics::names::kWitnessRejectCertExpired);
    names.insert(ioav::metrics::names::kWitnessRejectL2Mismatch);
    names.insert(ioav::metrics::names::kWitnessRejectSspDenied);
    names.insert(ioav::metrics::names::kWitnessRejectSigInvalid);
    names.insert(ioav::metrics::names::kWitnessRejectAeadFailed);
    names.insert(ioav::metrics::names::kWitnessRejectReplayOverflow);
    names.insert(ioav::metrics::names::kWitnessRejectReplayDuplicate);
    names.insert(ioav::metrics::names::kWitnessAccepted);
    names.insert(ioav::metrics::names::kIdsReplayAttacks);

    REQUIRE(names.size() == 10);
}

// ──────────────────────────────────────────────────────────────
// Counters registered via MetricsNames appear in the serialized
// Prometheus textfile output, and their values survive the
// round-trip.
// ──────────────────────────────────────────────────────────────
TEST_CASE("Metrics: increment and serialize round-trip",
          "[metrics][names][serialize]")
{
    auto& reg = ioav::metrics::Registry::instance();
    reg.clear();

    // Register two counters and bump them.
    reg.counter(ioav::metrics::names::kWitnessAccepted, "test help A").increment();
    reg.counter(ioav::metrics::names::kWitnessRejectNoCert, "test help B").increment();
    reg.counter(ioav::metrics::names::kWitnessRejectNoCert, "test help B").increment();

    // Verify in-memory values.
    REQUIRE(reg.counter(ioav::metrics::names::kWitnessAccepted).value() == 1.0);
    REQUIRE(reg.counter(ioav::metrics::names::kWitnessRejectNoCert).value() == 2.0);

    // Verify serialized output contains both counter names.
    std::string output = reg.serialize();
    REQUIRE(output.find(ioav::metrics::names::kWitnessAccepted) != std::string::npos);
    REQUIRE(output.find(ioav::metrics::names::kWitnessRejectNoCert) != std::string::npos);

    reg.clear();
}
