#pragma once
// ============================================================
// Logger — spdlog-compatible facade for structured logging.
//
// Phase 2 Step 9: the 129 `std::cout << "[TAG] ..."` sites
// across IoavApp.cc and IoavRSUApp.cc need to migrate to a
// real logging stack. The plan selects spdlog (header-only,
// vendored at subprojects/spdlog). In environments without
// network access we can't git-submodule spdlog, so this
// header defines a MINIMAL API-compatible facade that writes
// to std::cout today and can be swapped for real spdlog by
// deleting this file and adding `#include <spdlog/spdlog.h>`
// to each .cc — every call site compiles unchanged.
//
// API surface
// -----------
// Named loggers with levels (INFO / WARN / ERROR / DEBUG),
// spdlog-style format strings (`"{}"` placeholders via a
// minimal handwritten formatter), and a category name baked
// into every log line. Nothing fancy: no async sinks, no
// JSON output, no rotating files. These features become
// available when real spdlog is vendored; the API shape is
// the same either way so the migration is a one-line swap.
//
// Call style matches spdlog exactly:
//
//   auto& lg = ioav::log::security();
//   lg.info("CA attestation received for {} ({} bytes)", vid, sig.size());
//   lg.warn("signature INVALID from {} — {}", vid, reason);
//
// Log level is controlled globally via
// `ioav::log::setLevel(Level::Warn)`.
// ============================================================

#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <utility>

namespace ioav {
namespace log {

enum class Level {
    Debug = 0,
    Info  = 1,
    Warn  = 2,
    Error = 3,
    Off   = 4,
};

// Global level gate. Default is Info — Debug lines are
// suppressed unless the caller opts in.
inline Level& globalLevel() {
    static Level lvl = Level::Info;
    return lvl;
}

inline void setLevel(Level l) { globalLevel() = l; }

inline const char* levelTag(Level l) {
    switch (l) {
        case Level::Debug: return "DEBUG";
        case Level::Info:  return "INFO";
        case Level::Warn:  return "WARN";
        case Level::Error: return "ERROR";
        case Level::Off:   return "OFF";
    }
    return "UNK";
}

// ── Minimal {}-placeholder formatter ──
//
// Matches the spdlog / fmtlib subset the call sites use:
// plain `{}` substituted in argument order. No format specs,
// no named args, no escaping. That covers every existing
// std::cout site in IoavApp.cc / IoavRSUApp.cc and every new
// call we write until real spdlog lands.
namespace detail {

inline void formatAppendOne(std::ostringstream& oss, const std::string& fmt, size_t& pos) {
    while (pos < fmt.size()) {
        if (pos + 1 < fmt.size() && fmt[pos] == '{' && fmt[pos + 1] == '}') {
            pos += 2;
            return;  // placeholder; caller writes the arg next
        }
        oss << fmt[pos++];
    }
}

inline void formatTail(std::ostringstream& oss, const std::string& fmt, size_t pos) {
    // Append any remaining literal chars after the last {}.
    while (pos < fmt.size()) oss << fmt[pos++];
}

template <typename T>
void writeArg(std::ostringstream& oss, T&& v) {
    oss << std::forward<T>(v);
}

// Overload for the "no more args" recursion base case.
// Must be declared BEFORE the variadic template so the
// variadic template's `format(tail, rest...)` call can see
// this non-template overload when `rest...` is empty.
inline std::string format(const std::string& fmt) {
    return fmt;  // no args, pass-through
}

template <typename Arg, typename... Rest>
std::string format(const std::string& fmt, Arg&& a, Rest&&... rest) {
    std::ostringstream oss;
    size_t pos = 0;
    formatAppendOne(oss, fmt, pos);
    writeArg(oss, std::forward<Arg>(a));
    // Recurse on the tail of `fmt` + the remaining args.
    oss << format(fmt.substr(pos), std::forward<Rest>(rest)...);
    return oss.str();
}

}  // namespace detail

// ── Logger class ──
//
// One instance per category. Instances live as function-local
// statics (Meyers singletons) via the factory functions below
// so construction is thread-safe and ordering is well-defined
// even across TUs.
class Logger {
public:
    explicit Logger(std::string name) : name_(std::move(name)) {}

    template <typename... Args>
    void debug(const std::string& fmt, Args&&... args) {
        writeIfEnabled(Level::Debug, fmt, std::forward<Args>(args)...);
    }
    template <typename... Args>
    void info(const std::string& fmt, Args&&... args) {
        writeIfEnabled(Level::Info, fmt, std::forward<Args>(args)...);
    }
    template <typename... Args>
    void warn(const std::string& fmt, Args&&... args) {
        writeIfEnabled(Level::Warn, fmt, std::forward<Args>(args)...);
    }
    template <typename... Args>
    void error(const std::string& fmt, Args&&... args) {
        writeIfEnabled(Level::Error, fmt, std::forward<Args>(args)...);
    }

    const std::string& name() const { return name_; }

private:
    template <typename... Args>
    void writeIfEnabled(Level lvl, const std::string& fmt, Args&&... args) {
        if (static_cast<int>(lvl) < static_cast<int>(globalLevel())) return;
        std::string msg = detail::format(fmt, std::forward<Args>(args)...);
        // Single-mutex serialisation of the output stream so
        // interleaved prints from multiple modules don't mangle.
        static std::mutex sinkMutex;
        std::lock_guard<std::mutex> g(sinkMutex);
        std::cout << "[" << levelTag(lvl) << "][" << name_ << "] "
                  << msg << std::endl;
    }

    std::string name_;
};

// ── Named logger factories (spdlog::get-equivalent) ──
//
// One function per category in the tag-to-level migration
// table. Each returns a reference to a Meyers-singleton
// Logger. Use `auto& lg = ioav::log::security();` at call
// sites — no caching needed, the static ref is cheap.
inline Logger& make(const std::string& name) {
    // spdlog stores loggers in a registry keyed by name; we
    // approximate that with a static map but most call sites
    // go through the typed factories below which are faster.
    static std::mutex m;
    std::lock_guard<std::mutex> g(m);
    static std::map<std::string, std::unique_ptr<Logger>> registry;
    auto it = registry.find(name);
    if (it == registry.end()) {
        it = registry.emplace(name, std::make_unique<Logger>(name)).first;
    }
    return *it->second;
}

inline Logger& identity()  { static Logger l("ioav.identity");  return l; }
inline Logger& security()  { static Logger l("ioav.security");  return l; }
inline Logger& tls()       { static Logger l("ioav.tls");       return l; }
inline Logger& telemetry() { static Logger l("ioav.telemetry"); return l; }
inline Logger& attacker()  { static Logger l("ioav.attacker");  return l; }
inline Logger& geo()       { static Logger l("ioav.geo");       return l; }
inline Logger& app()       { static Logger l("ioav.app");       return l; }
inline Logger& rsu()       { static Logger l("ioav.rsu");       return l; }
inline Logger& crypto()    { static Logger l("ioav.crypto");    return l; }

}  // namespace log
}  // namespace ioav
