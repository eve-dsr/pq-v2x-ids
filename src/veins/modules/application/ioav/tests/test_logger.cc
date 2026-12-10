// ============================================================
// Logger unit tests — Phase 2 Step 9.
//
// Pins the spdlog-compatible facade contract:
//   • Named loggers are returned by category factories
//   • Format-string placeholders substitute in order
//   • Log level gate suppresses below-threshold messages
//
// We can't easily observe std::cout output from within a
// Catch2 test without redirecting streams, so the tests
// focus on observable surface (level gate + factory identity)
// rather than asserting on captured text. The format helper
// IS testable directly because it's a pure function.
// ============================================================

#include "catch2/catch.hpp"
#include "app/Logger.h"

#include <string>

TEST_CASE("Logger: category factories return stable named instances",
          "[log][category]") {
    auto& a = ioav::log::security();
    auto& b = ioav::log::security();
    REQUIRE(a.name() == "ioav.security");
    REQUIRE(&a == &b);  // Meyers singleton identity

    REQUIRE(ioav::log::tls().name()       == "ioav.tls");
    REQUIRE(ioav::log::telemetry().name() == "ioav.telemetry");
    REQUIRE(ioav::log::attacker().name()  == "ioav.attacker");
    REQUIRE(ioav::log::geo().name()       == "ioav.geo");
    REQUIRE(ioav::log::app().name()       == "ioav.app");
    REQUIRE(ioav::log::rsu().name()       == "ioav.rsu");
    REQUIRE(ioav::log::identity().name()  == "ioav.identity");
    REQUIRE(ioav::log::crypto().name()    == "ioav.crypto");
}

TEST_CASE("Logger: placeholder formatter substitutes {} in order",
          "[log][format]") {
    using namespace ioav::log::detail;
    REQUIRE(format("hello {}", "world") == "hello world");
    REQUIRE(format("{} + {} = {}", 2, 3, 5) == "2 + 3 = 5");
    REQUIRE(format("no placeholders") == "no placeholders");
    REQUIRE(format("{}", 42) == "42");
    REQUIRE(format("{} {} {}", "a", "b", "c") == "a b c");
}

TEST_CASE("Logger: format handles std::string, int, double",
          "[log][format][types]") {
    using namespace ioav::log::detail;
    std::string s = "handshake";
    REQUIRE(format("op={} bytes={} rate={}", s, 1088, 3.14) ==
            "op=handshake bytes=1088 rate=3.14");
}

TEST_CASE("Logger: globalLevel gate is shared across loggers",
          "[log][level]") {
    // Save and restore so we don't poison other tests.
    auto saved = ioav::log::globalLevel();

    ioav::log::setLevel(ioav::log::Level::Error);
    REQUIRE(ioav::log::globalLevel() == ioav::log::Level::Error);

    ioav::log::setLevel(ioav::log::Level::Warn);
    REQUIRE(ioav::log::globalLevel() == ioav::log::Level::Warn);

    ioav::log::setLevel(saved);
    REQUIRE(ioav::log::globalLevel() == saved);
}

TEST_CASE("Logger: levelTag returns stable short names",
          "[log][level]") {
    REQUIRE(std::string(ioav::log::levelTag(ioav::log::Level::Debug)) == "DEBUG");
    REQUIRE(std::string(ioav::log::levelTag(ioav::log::Level::Info))  == "INFO");
    REQUIRE(std::string(ioav::log::levelTag(ioav::log::Level::Warn))  == "WARN");
    REQUIRE(std::string(ioav::log::levelTag(ioav::log::Level::Error)) == "ERROR");
}

TEST_CASE("Logger: dynamic make() reuses existing entries",
          "[log][registry]") {
    auto& a = ioav::log::make("custom.category");
    auto& b = ioav::log::make("custom.category");
    REQUIRE(&a == &b);
    REQUIRE(a.name() == "custom.category");
}
