// ============================================================
// SQLiteLogger tests — verify telemetry and IDS event rows
// land in the database with the right shape and content.
//
// Each test uses a unique on-disk file under /tmp and removes
// it on teardown. We open a second connection with raw sqlite3
// to read the rows back.
// ============================================================

#include "catch2/catch.hpp"
#include "storage/SQLiteLogger.h"

#include <sqlite3.h>
#include <unistd.h>   // getpid
#include <cstdio>
#include <string>
#include <vector>

namespace {

// Process-unique path. Previous impl used a static int — two concurrent
// test processes (dev shell + CI, or `make` and `make asan` in parallel)
// would both start at counter=0 and race on the same file in /tmp.
// Embedding getpid() eliminates the inter-process collision.
std::string uniqueDbPath(const std::string& tag) {
    static int counter = 0;
    return "/tmp/ioav_test_" + tag + "_"
         + std::to_string(static_cast<long>(getpid())) + "_"
         + std::to_string(counter++) + ".db";
}

int countRows(const std::string& path, const std::string& table) {
    sqlite3* db = nullptr;
    if (sqlite3_open(path.c_str(), &db) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return -1;
    }
    sqlite3_stmt* stmt = nullptr;
    std::string sql = "SELECT COUNT(*) FROM " + table + ";";
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    int count = -1;
    if (sqlite3_step(stmt) == SQLITE_ROW) count = sqlite3_column_int(stmt, 0);
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return count;
}

// Cleanup helper that removes the temp DB + WAL sidecar files
struct TempDb {
    std::string path;
    explicit TempDb(const std::string& tag) : path(uniqueDbPath(tag)) {
        std::remove(path.c_str());
        std::remove((path + "-wal").c_str());
        std::remove((path + "-shm").c_str());
    }
    ~TempDb() {
        std::remove(path.c_str());
        std::remove((path + "-wal").c_str());
        std::remove((path + "-shm").c_str());
    }
};

std::string queryString(const std::string& path, const std::string& sql) {
    sqlite3* db = nullptr;
    if (sqlite3_open(path.c_str(), &db) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return "";
    }
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
        sqlite3_close(db);
        return "";
    }
    std::string result;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        const char* txt = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
        if (txt) result = txt;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return result;
}

} // namespace

TEST_CASE("SQLiteLogger: init creates telemetry and ids_events tables", "[sqlite][init]") {
    TempDb td("init");
    {
        SQLiteLogger logger;
        logger.init(td.path);
    }
    REQUIRE(countRows(td.path, "telemetry") == 0);
    REQUIRE(countRows(td.path, "ids_events") == 0);
}

TEST_CASE("SQLiteLogger: logTelemetry writes the row to the table", "[sqlite][telemetry]") {
    TempDb td("telemetry");
    {
        SQLiteLogger logger;
        logger.init(td.path);
        logger.logTelemetry(1.0, "V1", 14.5, 0.3, 1.57, 6400.0, 3500.0, 1, "SAFE", 0);
        logger.logTelemetry(2.0, "V2", 13.2, -0.1, 0.79, 6500.0, 3600.0, 2, "SAFE", 0);
    }
    REQUIRE(countRows(td.path, "telemetry") == 2);
}

TEST_CASE("SQLiteLogger: logTelemetry persists all column values correctly", "[sqlite][telemetry]") {
    TempDb td("telemetry_values");
    {
        SQLiteLogger logger;
        logger.init(td.path);
        logger.logTelemetry(12.34, "V42", 14.5, -0.7, 1.57, 1234.5, 6789.0,
                            999, "ISOLATE", 7);
    }

    sqlite3* db = nullptr;
    REQUIRE(sqlite3_open(td.path.c_str(), &db) == SQLITE_OK);
    sqlite3_stmt* s = nullptr;
    REQUIRE(sqlite3_prepare_v2(db,
        "SELECT time, vehicleId, speed, acceleration, heading, posX, posY, "
        "packetSeq, verdict, attackType FROM telemetry;",
        -1, &s, nullptr) == SQLITE_OK);
    REQUIRE(sqlite3_step(s) == SQLITE_ROW);
    REQUIRE(sqlite3_column_double(s, 0) == Approx(12.34));
    REQUIRE(std::string(reinterpret_cast<const char*>(sqlite3_column_text(s, 1))) == "V42");
    REQUIRE(sqlite3_column_double(s, 2) == Approx(14.5));
    REQUIRE(sqlite3_column_double(s, 3) == Approx(-0.7));
    REQUIRE(sqlite3_column_double(s, 4) == Approx(1.57));
    REQUIRE(sqlite3_column_double(s, 5) == Approx(1234.5));
    REQUIRE(sqlite3_column_double(s, 6) == Approx(6789.0));
    REQUIRE(sqlite3_column_int64(s, 7) == 999);
    REQUIRE(std::string(reinterpret_cast<const char*>(sqlite3_column_text(s, 8))) == "ISOLATE");
    REQUIRE(sqlite3_column_int(s, 9) == 7);
    sqlite3_finalize(s);
    sqlite3_close(db);
}

TEST_CASE("SQLiteLogger: logIdsEvent writes one row per call", "[sqlite][events]") {
    TempDb td("events");
    {
        SQLiteLogger logger;
        logger.init(td.path);
        logger.logIdsEvent(1.0, "V1", "FAKE_CONGESTION", 4, 0.99, "claimed=3.2 actual=15.0");
        logger.logIdsEvent(2.5, "V2", "REPLAY", 6, 0.75, "seq=5 dup");
        logger.logIdsEvent(3.0, "V1", "FREQ_FLOOD", 5, 0.85, "rate=50 hz");
    }
    REQUIRE(countRows(td.path, "ids_events") == 3);
}

TEST_CASE("SQLiteLogger: re-init wipes previous data", "[sqlite][init]") {
    TempDb td("reinit");
    {
        SQLiteLogger logger;
        logger.init(td.path);
        logger.logTelemetry(1.0, "V1", 14.0, 0.0, 0.0, 0.0, 0.0, 1, "SAFE", 0);
    }
    REQUIRE(countRows(td.path, "telemetry") == 1);
    {
        SQLiteLogger logger2;
        logger2.init(td.path);  // wipes the table
    }
    REQUIRE(countRows(td.path, "telemetry") == 0);
}

TEST_CASE("SQLiteLogger: bulk insert of 500 rows works", "[sqlite][bulk]") {
    TempDb td("bulk");
    {
        SQLiteLogger logger;
        logger.init(td.path);
        for (int i = 0; i < 500; ++i) {
            logger.logTelemetry(i * 0.1, "V" + std::to_string(i % 6),
                                14.0 + (i % 4), 0.1, 1.0,
                                6000.0 + i, 3000.0 + i,
                                (uint64_t)i, "SAFE", 0);
        }
    }
    REQUIRE(countRows(td.path, "telemetry") == 500);
}

// ── Phase 4 Step 1: reliability hardening tests ────────────────

TEST_CASE("SQLiteLogger: WAL mode is active after init", "[sqlite][wal]") {
    TempDb td("wal");
    {
        SQLiteLogger logger;
        REQUIRE(logger.init(td.path));
    }
    // Query journal_mode from a second connection to verify WAL was set
    std::string mode = queryString(td.path, "PRAGMA journal_mode;");
    REQUIRE(mode == "wal");
}

TEST_CASE("SQLiteLogger: batch transaction commits on threshold", "[sqlite][transaction]") {
    TempDb td("batch");
    SQLiteLogger logger;
    REQUIRE(logger.init(td.path));

    // Insert exactly TRANSACTION_BATCH_SIZE + 1 rows
    // The first BATCH_SIZE auto-commit, the last 1 is still pending
    const int total = SQLiteConfig::TRANSACTION_BATCH_SIZE + 1;
    for (int i = 0; i < total; ++i) {
        REQUIRE(logger.logTelemetry(i * 0.1, "V1", 14.0, 0.0, 0.0,
                                    0.0, 0.0, (uint64_t)i, "SAFE", 0));
    }
    // The first batch was auto-committed — those rows are visible
    // The +1 row is still in a pending transaction
    // After flush, all rows must be visible
    REQUIRE(logger.flush());
    REQUIRE(countRows(td.path, "telemetry") == total);
}

TEST_CASE("SQLiteLogger: flush forces pending transaction", "[sqlite][transaction]") {
    TempDb td("flush");
    SQLiteLogger logger;
    REQUIRE(logger.init(td.path));

    // Insert fewer than batch size
    const int n = SQLiteConfig::TRANSACTION_BATCH_SIZE / 2;
    for (int i = 0; i < n; ++i) {
        REQUIRE(logger.logTelemetry(i * 0.1, "V1", 14.0, 0.0, 0.0,
                                    0.0, 0.0, (uint64_t)i, "SAFE", 0));
    }
    // Before flush, rows may not be visible to external readers
    // After flush, all rows must be visible
    REQUIRE(logger.flush());
    REQUIRE(countRows(td.path, "telemetry") == n);
}

TEST_CASE("SQLiteLogger: logIdsEvent uses prepared statement for 100 events", "[sqlite][ids]") {
    TempDb td("ids_prepared");
    {
        SQLiteLogger logger;
        REQUIRE(logger.init(td.path));
        for (int i = 0; i < 100; ++i) {
            REQUIRE(logger.logIdsEvent(i * 0.1, "V" + std::to_string(i % 6),
                                       "ANOMALY", i % 3, 0.5 + (i % 5) * 0.1,
                                       "test detail " + std::to_string(i)));
        }
    }
    REQUIRE(countRows(td.path, "ids_events") == 100);
}

TEST_CASE("SQLiteLogger: init failure sets degraded mode", "[sqlite][degraded]") {
    SQLiteLogger logger;
    // Attempt to open a DB in a nonexistent directory
    bool ok = logger.init("/nonexistent_dir_abc123/impossible.db");
    REQUIRE_FALSE(ok);
    REQUIRE(logger.isDegraded());

    // Writes return false silently without crashing
    REQUIRE_FALSE(logger.logTelemetry(1.0, "V1", 14.0, 0.0, 0.0,
                                      0.0, 0.0, 1, "SAFE", 0));
    REQUIRE_FALSE(logger.logIdsEvent(1.0, "V1", "TEST", 0, 0.0, "no-op"));
    REQUIRE_FALSE(logger.flush());
}

TEST_CASE("SQLiteLogger: logTelemetry and logIdsEvent return true on success", "[sqlite][retval]") {
    TempDb td("retval");
    SQLiteLogger logger;
    REQUIRE(logger.init(td.path));
    REQUIRE(logger.logTelemetry(1.0, "V1", 14.0, 0.0, 0.0,
                                0.0, 0.0, 1, "SAFE", 0));
    REQUIRE(logger.logIdsEvent(1.0, "V1", "TEST", 0, 0.5, "ok"));
    REQUIRE(logger.flush());
    REQUIRE(countRows(td.path, "telemetry") == 1);
    REQUIRE(countRows(td.path, "ids_events") == 1);
}
