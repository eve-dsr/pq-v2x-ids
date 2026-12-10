// ============================================================
// MetricsRegistry unit tests — Phase 2 Step 10.
//
// Covers Counter, Gauge, Histogram, and the textfile-collector
// serialisation path. These pin the prometheus-cpp compatible
// surface so when the real library lands, the swap is a
// header-include change + zero test edits.
// ============================================================

#include "catch2/catch.hpp"
#include "metrics/MetricsRegistry.h"

#include <fstream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

using ioav::metrics::Registry;
using ioav::metrics::Counter;
using ioav::metrics::Gauge;
using ioav::metrics::Histogram;

// ──────────────────────────────────────────────────────────────
// Counter
// ──────────────────────────────────────────────────────────────

TEST_CASE("Counter: starts at 0 and increments monotonically",
          "[metrics][counter]") {
    Counter c("ioav_test_counter_a");
    REQUIRE(c.value() == 0);
    c.increment();
    c.increment();
    c.increment();
    REQUIRE(c.value() == 3);
    c.incrementBy(5.5);
    REQUIRE(c.value() == 8.5);
}

TEST_CASE("Counter: thread-safe concurrent increment",
          "[metrics][counter][concurrency]") {
    Counter c("ioav_test_counter_b");
    constexpr int kIterations = 10000;
    constexpr int kThreads    = 4;

    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&]() {
            for (int i = 0; i < kIterations; ++i) c.increment();
        });
    }
    for (auto& th : threads) th.join();
    REQUIRE(c.value() == kIterations * kThreads);
}

// ──────────────────────────────────────────────────────────────
// Gauge
// ──────────────────────────────────────────────────────────────

TEST_CASE("Gauge: set/increment/decrement",
          "[metrics][gauge]") {
    Gauge g("ioav_test_gauge");
    g.set(10.0);
    REQUIRE(g.value() == 10.0);

    g.increment();
    g.increment();
    REQUIRE(g.value() == 12.0);

    g.decrement();
    REQUIRE(g.value() == 11.0);

    g.incrementBy(-3.5);
    REQUIRE(g.value() == 7.5);
}

// ──────────────────────────────────────────────────────────────
// Histogram
// ──────────────────────────────────────────────────────────────

TEST_CASE("Histogram: observations land in the correct buckets",
          "[metrics][histogram]") {
    Histogram h("ioav_test_hist", "", {1.0, 5.0, 10.0});
    h.observe(0.5);  // bucket 0 (le=1.0)
    h.observe(1.0);  // bucket 0 (le=1.0)
    h.observe(3.0);  // bucket 1 (le=5.0)
    h.observe(7.0);  // bucket 2 (le=10.0)
    h.observe(50.0); // +Inf bucket

    REQUIRE(h.count() == 5);
    REQUIRE(h.sum() == 61.5);
    REQUIRE(h.bucketCount(0) == 2);
    REQUIRE(h.bucketCount(1) == 1);
    REQUIRE(h.bucketCount(2) == 1);
    REQUIRE(h.bucketCount(3) == 1);  // +Inf
}

// ──────────────────────────────────────────────────────────────
// Registry
// ──────────────────────────────────────────────────────────────

TEST_CASE("Registry: counter/gauge/histogram factories reuse instances",
          "[metrics][registry]") {
    Registry::instance().clear();
    auto& c1 = Registry::instance().counter("ioav_test_c1");
    auto& c2 = Registry::instance().counter("ioav_test_c1");
    REQUIRE(&c1 == &c2);
    c1.increment();
    REQUIRE(c2.value() == 1);

    auto& g1 = Registry::instance().gauge("ioav_test_g1");
    auto& g2 = Registry::instance().gauge("ioav_test_g1");
    REQUIRE(&g1 == &g2);

    auto& h1 = Registry::instance().histogram("ioav_test_h1", "", {1.0, 5.0});
    auto& h2 = Registry::instance().histogram("ioav_test_h1", "", {1.0, 5.0});
    REQUIRE(&h1 == &h2);
}

TEST_CASE("Registry: serialize produces Prometheus exposition format",
          "[metrics][registry][serialize]") {
    Registry::instance().clear();
    auto& c = Registry::instance().counter("ioav_test_serialize_counter", "Test counter");
    c.incrementBy(42);

    auto& g = Registry::instance().gauge("ioav_test_serialize_gauge", "Test gauge");
    g.set(7.5);

    std::string text = Registry::instance().serialize();

    // Exposition format requirements: "# TYPE", "# HELP", and
    // the metric name + value on one line each.
    REQUIRE(text.find("# TYPE ioav_test_serialize_counter counter") != std::string::npos);
    REQUIRE(text.find("# HELP ioav_test_serialize_counter Test counter") != std::string::npos);
    REQUIRE(text.find("ioav_test_serialize_counter 42") != std::string::npos);

    REQUIRE(text.find("# TYPE ioav_test_serialize_gauge gauge") != std::string::npos);
    REQUIRE(text.find("ioav_test_serialize_gauge 7.5") != std::string::npos);
}

TEST_CASE("Registry: serialize emits histogram buckets cumulatively",
          "[metrics][registry][serialize][histogram]") {
    Registry::instance().clear();
    auto& h = Registry::instance().histogram(
            "ioav_test_serialize_hist", "Test hist", {1.0, 5.0, 10.0});
    h.observe(0.5);
    h.observe(3.0);
    h.observe(7.0);
    h.observe(50.0);

    std::string text = Registry::instance().serialize();
    // Cumulative counts: le=1 → 1, le=5 → 2, le=10 → 3, +Inf → 4.
    REQUIRE(text.find("ioav_test_serialize_hist_bucket{le=\"1\"} 1") != std::string::npos);
    REQUIRE(text.find("ioav_test_serialize_hist_bucket{le=\"5\"} 2") != std::string::npos);
    REQUIRE(text.find("ioav_test_serialize_hist_bucket{le=\"10\"} 3") != std::string::npos);
    REQUIRE(text.find("ioav_test_serialize_hist_bucket{le=\"+Inf\"} 4") != std::string::npos);
    REQUIRE(text.find("ioav_test_serialize_hist_sum 60.5") != std::string::npos);
    REQUIRE(text.find("ioav_test_serialize_hist_count 4") != std::string::npos);
}

TEST_CASE("Registry: writeTextfile produces a readable .prom file",
          "[metrics][registry][textfile]") {
    Registry::instance().clear();
    Registry::instance().counter("ioav_test_textfile").incrementBy(99);

    const std::string path = "/tmp/ioav_test_textfile.prom";
    REQUIRE(Registry::instance().writeTextfile(path));

    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    REQUIRE(ss.str().find("ioav_test_textfile 99") != std::string::npos);

    // Cleanup.
    std::remove(path.c_str());
}
