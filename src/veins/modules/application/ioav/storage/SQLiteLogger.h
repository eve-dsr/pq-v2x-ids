#pragma once
#include <sqlite3.h>
#include <string>
#include <iostream>
#include "SQLiteConfig.h"

class SQLiteLogger {
    sqlite3* db = nullptr;
    sqlite3_stmt* insertStmt = nullptr;
    sqlite3_stmt* idsInsertStmt = nullptr;
    sqlite3_stmt* geoInsertStmt = nullptr;  // revision R1-6: Layer-5 decisions
    int pendingWrites_ = 0;
    bool inTransaction_ = false;
    bool dbFailed_ = false;

    // Rule of Five: prevent copies/moves — we own raw sqlite3 resources
    SQLiteLogger(const SQLiteLogger&) = delete;
    SQLiteLogger& operator=(const SQLiteLogger&) = delete;
    SQLiteLogger(SQLiteLogger&&) = delete;
    SQLiteLogger& operator=(SQLiteLogger&&) = delete;

    bool execPragma(const char* sql) {
        char* err = nullptr;
        int rc = sqlite3_exec(db, sql, nullptr, nullptr, &err);
        if (rc != SQLITE_OK) {
            std::cerr << "[SQLiteLogger] PRAGMA failed: " << (err ? err : "unknown") << "\n";
            sqlite3_free(err);
            return false;
        }
        return true;
    }

    bool execSql(const char* sql) {
        char* err = nullptr;
        int rc = sqlite3_exec(db, sql, nullptr, nullptr, &err);
        if (rc != SQLITE_OK) {
            std::cerr << "[SQLiteLogger] SQL failed: " << (err ? err : "unknown") << "\n";
            sqlite3_free(err);
            return false;
        }
        return true;
    }

    // Silent variant for idempotent DDL (e.g. ALTER TABLE ADD COLUMN
    // on an already-migrated DB).  Returns true on success, false on
    // SQLITE_ERROR without logging — callers are expected to know
    // the failure is benign.
    bool execSqlQuiet(const char* sql) {
        char* err = nullptr;
        int rc = sqlite3_exec(db, sql, nullptr, nullptr, &err);
        sqlite3_free(err);
        return rc == SQLITE_OK;
    }

    bool beginTransaction() {
        if (inTransaction_) return true;
        if (!execSql("BEGIN TRANSACTION;")) return false;
        inTransaction_ = true;
        return true;
    }

    bool commitTransaction() {
        if (!inTransaction_) return true;
        if (execSql("COMMIT;")) {
            inTransaction_ = false;
            pendingWrites_ = 0;
            return true;
        }
        // COMMIT failed — SQLite keeps the transaction open.
        // We must explicitly ROLLBACK to close it, then reset state.
        std::cerr << "[SQLiteLogger] COMMIT failed, issuing ROLLBACK\n";
        execSql("ROLLBACK;");
        inTransaction_ = false;
        pendingWrites_ = 0;
        return false;
    }

    // Clean up all resources. Safe to call multiple times.
    void cleanup() {
        if (!dbFailed_ && db) {
            flush();
        }
        if (insertStmt) { sqlite3_finalize(insertStmt); insertStmt = nullptr; }
        if (idsInsertStmt) { sqlite3_finalize(idsInsertStmt); idsInsertStmt = nullptr; }
        if (geoInsertStmt) { sqlite3_finalize(geoInsertStmt); geoInsertStmt = nullptr; }
        if (db) { sqlite3_close(db); db = nullptr; }
        pendingWrites_ = 0;
        inTransaction_ = false;
    }

public:
    SQLiteLogger() = default;

    bool init(const std::string& filename) {
        // Guard against double-init: clean up any prior state first
        if (db) {
            cleanup();
        }
        // Reset failure flag so a second init() on a valid path
        // isn't poisoned by a previous failure.
        dbFailed_ = false;

        int rc = sqlite3_open(filename.c_str(), &db);
        if (rc != SQLITE_OK) {
            std::cerr << "[SQLiteLogger] sqlite3_open failed: "
                      << (db ? sqlite3_errmsg(db) : "allocation failure") << "\n";
            if (db) { sqlite3_close(db); db = nullptr; }
            dbFailed_ = true;
            return false;
        }

        // ── WAL mode for crash resilience and concurrent reads ──
        if (!execPragma(SQLiteConfig::PRAGMA_JOURNAL_WAL)) {
            dbFailed_ = true;
            return false;
        }
        std::string busyPragma = SQLiteConfig::formatBusyTimeoutPragma();
        if (!execPragma(busyPragma.c_str())) {
            dbFailed_ = true;
            return false;
        }

        // Telemetry table: every packet received by the RSU
        if (!execSql(R"(
            CREATE TABLE IF NOT EXISTS telemetry (
                time        REAL,
                vehicleId   TEXT,
                speed       REAL,
                acceleration REAL,
                heading     REAL,
                posX        REAL,
                posY        REAL,
                packetSeq   INTEGER,
                verdict     TEXT,
                attackType  INTEGER,
                isGroundTruthAttack INTEGER DEFAULT 0,
                mahalScore  REAL DEFAULT -1.0
            );
        )")) {
            dbFailed_ = true;
            return false;
        }

        // R2-FIX: schema migration — add new columns if table existed with old schema.
        // ALTER TABLE ADD COLUMN is a no-op if the column already exists (SQLite ≥3.35),
        // and returns SQLITE_ERROR on older versions if it does exist. Both outcomes are safe.
        execSqlQuiet("ALTER TABLE telemetry ADD COLUMN isGroundTruthAttack INTEGER DEFAULT 0");
        execSqlQuiet("ALTER TABLE telemetry ADD COLUMN mahalScore REAL DEFAULT -1.0");

        // IDS events table: only flagged/blocked events
        if (!execSql(R"(
            CREATE TABLE IF NOT EXISTS ids_events (
                time        REAL,
                vehicleId   TEXT,
                eventType   TEXT,
                attackCode  INTEGER,
                risk        REAL,
                details     TEXT
            );
        )")) {
            dbFailed_ = true;
            return false;
        }

        // Revision R1-6: one row per Layer-5 (geographic) decision, so the
        // released data shows which segment was checked, whether it was
        // occupied, and which reference speed the decision used.
        if (!execSql(R"(
            CREATE TABLE IF NOT EXISTS geo_checks (
                time         REAL,
                vehicleId    TEXT,
                packetSeq    INTEGER,
                claimedRoad  TEXT,
                resolvedRoad TEXT,
                vehicleCount INTEGER,
                refSpeed     REAL,
                claimedSpeed REAL,
                verdict      TEXT
            );
        )")) {
            dbFailed_ = true;
            return false;
        }

        // Clear old data from previous runs (tables guaranteed to exist now)
        if (!execSql("DELETE FROM telemetry;")) {
            dbFailed_ = true;
            return false;
        }
        if (!execSql("DELETE FROM ids_events;")) {
            dbFailed_ = true;
            return false;
        }
        if (!execSql("DELETE FROM geo_checks;")) {
            dbFailed_ = true;
            return false;
        }

        // ── Prepare reusable statements ──
        rc = sqlite3_prepare_v2(db,
            "INSERT INTO telemetry VALUES (?,?,?,?,?,?,?,?,?,?,?,?);",
            -1, &insertStmt, nullptr);
        if (rc != SQLITE_OK) {
            std::cerr << "[SQLiteLogger] Failed to prepare telemetry stmt: "
                      << sqlite3_errmsg(db) << "\n";
            dbFailed_ = true;
            return false;
        }

        rc = sqlite3_prepare_v2(db,
            "INSERT INTO ids_events VALUES (?,?,?,?,?,?);",
            -1, &idsInsertStmt, nullptr);
        if (rc != SQLITE_OK) {
            std::cerr << "[SQLiteLogger] Failed to prepare ids_events stmt: "
                      << sqlite3_errmsg(db) << "\n";
            dbFailed_ = true;
            return false;
        }

        rc = sqlite3_prepare_v2(db,
            "INSERT INTO geo_checks VALUES (?,?,?,?,?,?,?,?,?);",
            -1, &geoInsertStmt, nullptr);
        if (rc != SQLITE_OK) {
            std::cerr << "[SQLiteLogger] Failed to prepare geo_checks stmt: "
                      << sqlite3_errmsg(db) << "\n";
            dbFailed_ = true;
            return false;
        }

        return true;
    }

    bool logTelemetry(double t, const std::string& vid, double speed,
                      double accel, double heading, double posX, double posY,
                      uint64_t seq, const std::string& verdict, int attackType,
                      int isGroundTruthAttack = 0, double mahalScore = -1.0) {
        if (dbFailed_ || !insertStmt) return false;

        if (!beginTransaction()) return false;

        sqlite3_reset(insertStmt);
        sqlite3_bind_double(insertStmt, 1, t);
        sqlite3_bind_text(insertStmt, 2, vid.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_double(insertStmt, 3, speed);
        sqlite3_bind_double(insertStmt, 4, accel);
        sqlite3_bind_double(insertStmt, 5, heading);
        sqlite3_bind_double(insertStmt, 6, posX);
        sqlite3_bind_double(insertStmt, 7, posY);
        sqlite3_bind_int64(insertStmt, 8, (sqlite3_int64)seq);
        sqlite3_bind_text(insertStmt, 9, verdict.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(insertStmt, 10, attackType);
        sqlite3_bind_int(insertStmt, 11, isGroundTruthAttack);
        sqlite3_bind_double(insertStmt, 12, mahalScore);

        int rc = sqlite3_step(insertStmt);
        if (rc != SQLITE_DONE) {
            std::cerr << "[SQLiteLogger] telemetry step failed: "
                      << sqlite3_errmsg(db) << "\n";
            return false;
        }

        ++pendingWrites_;
        if (pendingWrites_ >= SQLiteConfig::TRANSACTION_BATCH_SIZE) {
            if (!commitTransaction()) {
                dbFailed_ = true;
                return false;
            }
        }
        return true;
    }

    bool logIdsEvent(double t, const std::string& vid, const std::string& eventType,
                     int attackCode, double risk, const std::string& details) {
        if (dbFailed_ || !idsInsertStmt) return false;

        if (!beginTransaction()) return false;

        sqlite3_reset(idsInsertStmt);
        sqlite3_bind_double(idsInsertStmt, 1, t);
        sqlite3_bind_text(idsInsertStmt, 2, vid.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(idsInsertStmt, 3, eventType.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(idsInsertStmt, 4, attackCode);
        sqlite3_bind_double(idsInsertStmt, 5, risk);
        sqlite3_bind_text(idsInsertStmt, 6, details.c_str(), -1, SQLITE_TRANSIENT);

        int rc = sqlite3_step(idsInsertStmt);
        if (rc != SQLITE_DONE) {
            std::cerr << "[SQLiteLogger] ids_events step failed: "
                      << sqlite3_errmsg(db) << "\n";
            return false;
        }

        ++pendingWrites_;
        if (pendingWrites_ >= SQLiteConfig::TRANSACTION_BATCH_SIZE) {
            if (!commitTransaction()) {
                dbFailed_ = true;
                return false;
            }
        }
        return true;
    }

    bool logGeoCheck(double t, const std::string& vid, uint64_t seq,
                     const std::string& claimedRoad, const std::string& resolvedRoad,
                     int vehicleCount, double refSpeed, double claimedSpeed,
                     const std::string& verdict) {
        if (dbFailed_ || !geoInsertStmt) return false;
        if (!beginTransaction()) return false;
        sqlite3_reset(geoInsertStmt);
        sqlite3_bind_double(geoInsertStmt, 1, t);
        sqlite3_bind_text(geoInsertStmt, 2, vid.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(geoInsertStmt, 3, (sqlite3_int64)seq);
        sqlite3_bind_text(geoInsertStmt, 4, claimedRoad.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(geoInsertStmt, 5, resolvedRoad.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(geoInsertStmt, 6, vehicleCount);
        sqlite3_bind_double(geoInsertStmt, 7, refSpeed);
        sqlite3_bind_double(geoInsertStmt, 8, claimedSpeed);
        sqlite3_bind_text(geoInsertStmt, 9, verdict.c_str(), -1, SQLITE_TRANSIENT);
        int rc = sqlite3_step(geoInsertStmt);
        if (rc != SQLITE_DONE) {
            std::cerr << "[SQLiteLogger] geo_checks step failed: " << sqlite3_errmsg(db) << "\n";
            return false;
        }
        ++pendingWrites_;
        if (pendingWrites_ >= SQLiteConfig::TRANSACTION_BATCH_SIZE) {
            if (!commitTransaction()) {
                dbFailed_ = true;
                return false;
            }
        }
        return true;
    }

    bool flush() {
        if (dbFailed_ || !db) return false;
        return commitTransaction();
    }

    bool isDegraded() const { return dbFailed_; }

    ~SQLiteLogger() {
        cleanup();
    }
};
