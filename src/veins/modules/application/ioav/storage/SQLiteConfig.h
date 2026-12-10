#pragma once
#include <string>

namespace SQLiteConfig {

// ── Transaction batching ───────────────────────────────────────
inline constexpr int TRANSACTION_BATCH_SIZE = 100;  // rows per COMMIT

// ── Connection tuning ──────────────────────────────────────────
inline constexpr int BUSY_TIMEOUT_MS = 5000;  // lock wait before SQLITE_BUSY

// ── PRAGMA templates ───────────────────────────────────────────
inline constexpr const char* PRAGMA_JOURNAL_WAL  = "PRAGMA journal_mode=WAL;";
// Format busy_timeout PRAGMA from the BUSY_TIMEOUT_MS constant.
// Returns a std::string by value (RVO applied). Thread-safe: reads const only.
inline std::string formatBusyTimeoutPragma() {
    return "PRAGMA busy_timeout=" + std::to_string(BUSY_TIMEOUT_MS) + ";";
}

}  // namespace SQLiteConfig
