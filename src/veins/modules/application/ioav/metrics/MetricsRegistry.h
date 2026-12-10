#pragma once
// ============================================================
// MetricsRegistry — runtime metrics for Phase 2 Step 10.
//
// Provides Prometheus-compatible counters, gauges, and
// histograms backed by std::atomic so the simulation thread
// can update them without locks and a future HTTP exposer
// thread can read them safely. The full Phase 2 plan calls
// for prometheus-cpp (vendored from source, built via CMake
// like liboqs). In environments without network access we
// can't vendor, so this is a MINIMAL in-tree implementation
// with:
//
//   • Counter, Gauge, Histogram types (atomic-backed)
//   • Prometheus textfile-collector output format
//   • No HTTP server (the user can scrape by reading the
//     emitted .prom file after finish() writes it)
//
// When prometheus-cpp eventually lands, swap the header for
// prometheus-cpp's `<prometheus/counter.h>` etc. The Counter /
// Gauge / Histogram API is intentionally source-compatible
// with prometheus-cpp's so call sites migrate without edits.
//
// Thread safety
// -------------
// All mutating operations use std::atomic<double> /
// std::atomic<int64_t>. Reads from the textfile-collector
// writer are also atomic. No mutex is needed on the update
// path — the simulation thread just calls `increment()`.
//
// Writing the textfile snapshot IS NOT atomic across metrics
// — a scraper can observe a torn snapshot where some metrics
// are from before the write and some are from after. That's
// acceptable for batch post-run analysis and matches the
// prometheus-cpp textfile-collector behaviour.
// ============================================================

#include <atomic>
#include <cstdint>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>

namespace ioav {
namespace metrics {

// ── Atomic-backed counter ────────────────────────────────────
//
// Monotonic, append-only. `increment()` adds 1, `incrementBy`
// adds an arbitrary non-negative delta. Matches the
// prometheus-cpp Counter API.
class Counter {
public:
    explicit Counter(std::string name, std::string help = "")
        : name_(std::move(name)), help_(std::move(help)) {}

    void increment()                         { incrementBy(1.0); }
    void incrementBy(double delta)           {
        // atomic<double> has no fetch_add before C++20; use CAS.
        double cur = value_.load(std::memory_order_relaxed);
        while (!value_.compare_exchange_weak(cur, cur + delta,
                                              std::memory_order_relaxed)) {}
    }
    double value() const                     { return value_.load(std::memory_order_relaxed); }

    const std::string& name() const          { return name_; }
    const std::string& help() const          { return help_; }

private:
    std::string         name_;
    std::string         help_;
    std::atomic<double> value_{0};
};

// ── Atomic-backed gauge ──────────────────────────────────────
//
// Bidirectional — can go up or down. Use for "current active
// sessions", "queue depth", etc. Prometheus gauge semantics.
class Gauge {
public:
    explicit Gauge(std::string name, std::string help = "")
        : name_(std::move(name)), help_(std::move(help)) {}

    void set(double v)                       { value_.store(v, std::memory_order_relaxed); }
    void increment()                         { incrementBy(1.0); }
    void decrement()                         { incrementBy(-1.0); }
    void incrementBy(double delta) {
        double cur = value_.load(std::memory_order_relaxed);
        while (!value_.compare_exchange_weak(cur, cur + delta,
                                              std::memory_order_relaxed)) {}
    }
    double value() const                     { return value_.load(std::memory_order_relaxed); }

    const std::string& name() const          { return name_; }
    const std::string& help() const          { return help_; }

private:
    std::string         name_;
    std::string         help_;
    std::atomic<double> value_{0};
};

// ── Histogram (bucketed, Prometheus-style) ───────────────────
//
// Observed values are counted into upper-bound buckets plus
// a `+Inf` overflow bucket. `observe()` is lock-free. The
// bucket bounds are pinned at construction time and never
// change. Matches the prometheus-cpp Histogram API.
class Histogram {
public:
    Histogram(std::string name, std::string help, std::vector<double> bounds)
        : name_(std::move(name)),
          help_(std::move(help)),
          bounds_(std::move(bounds)),
          bucketCounts_(bounds_.size() + 1)  // +1 for +Inf
    {}

    void observe(double v) {
        // Find the smallest upper bound >= v (linear scan —
        // bounds are typically <= 10 values for this app).
        for (size_t i = 0; i < bounds_.size(); ++i) {
            if (v <= bounds_[i]) {
                bucketCounts_[i].fetch_add(1, std::memory_order_relaxed);
                count_.fetch_add(1, std::memory_order_relaxed);
                incrementSum(v);
                return;
            }
        }
        // +Inf bucket
        bucketCounts_[bounds_.size()].fetch_add(1, std::memory_order_relaxed);
        count_.fetch_add(1, std::memory_order_relaxed);
        incrementSum(v);
    }

    const std::string& name() const          { return name_; }
    const std::string& help() const          { return help_; }
    const std::vector<double>& bounds() const { return bounds_; }
    int64_t count() const { return count_.load(std::memory_order_relaxed); }
    double  sum()   const { return sum_.load(std::memory_order_relaxed); }
    int64_t bucketCount(size_t i) const { return bucketCounts_[i].load(std::memory_order_relaxed); }

private:
    void incrementSum(double v) {
        double cur = sum_.load(std::memory_order_relaxed);
        while (!sum_.compare_exchange_weak(cur, cur + v, std::memory_order_relaxed)) {}
    }

    std::string                       name_;
    std::string                       help_;
    std::vector<double>               bounds_;
    std::vector<std::atomic<int64_t>> bucketCounts_;
    std::atomic<int64_t>              count_{0};
    std::atomic<double>               sum_{0};
};

// ── Registry (singleton) ─────────────────────────────────────
//
// Holds every metric and can serialise them all to a
// Prometheus textfile-collector format string.
class Registry {
public:
    static Registry& instance() {
        static Registry r;
        return r;
    }

    Counter& counter(const std::string& name, const std::string& help = "") {
        std::lock_guard<std::mutex> g(mu_);
        auto it = counters_.find(name);
        if (it == counters_.end()) {
            it = counters_.emplace(name, std::make_unique<Counter>(name, help)).first;
        }
        return *it->second;
    }

    Gauge& gauge(const std::string& name, const std::string& help = "") {
        std::lock_guard<std::mutex> g(mu_);
        auto it = gauges_.find(name);
        if (it == gauges_.end()) {
            it = gauges_.emplace(name, std::make_unique<Gauge>(name, help)).first;
        }
        return *it->second;
    }

    Histogram& histogram(const std::string& name,
                          const std::string& help,
                          const std::vector<double>& bounds) {
        std::lock_guard<std::mutex> g(mu_);
        auto it = histograms_.find(name);
        if (it == histograms_.end()) {
            it = histograms_.emplace(
                    name,
                    std::make_unique<Histogram>(name, help, bounds)).first;
        }
        return *it->second;
    }

    // Serialise to a Prometheus textfile-collector string.
    // Format follows the exposition format used by
    // prometheus-cpp's TextSerializer.
    std::string serialize() const {
        std::lock_guard<std::mutex> g(mu_);
        std::ostringstream oss;

        for (const auto& kv : counters_) {
            const auto& c = *kv.second;
            if (!c.help().empty()) oss << "# HELP " << c.name() << " " << c.help() << "\n";
            oss << "# TYPE " << c.name() << " counter\n";
            oss << c.name() << " " << c.value() << "\n";
        }
        for (const auto& kv : gauges_) {
            const auto& g2 = *kv.second;
            if (!g2.help().empty()) oss << "# HELP " << g2.name() << " " << g2.help() << "\n";
            oss << "# TYPE " << g2.name() << " gauge\n";
            oss << g2.name() << " " << g2.value() << "\n";
        }
        for (const auto& kv : histograms_) {
            const auto& h = *kv.second;
            if (!h.help().empty()) oss << "# HELP " << h.name() << " " << h.help() << "\n";
            oss << "# TYPE " << h.name() << " histogram\n";
            double cumulative = 0;
            for (size_t i = 0; i < h.bounds().size(); ++i) {
                cumulative += h.bucketCount(i);
                oss << h.name() << "_bucket{le=\"" << h.bounds()[i] << "\"} "
                    << cumulative << "\n";
            }
            cumulative += h.bucketCount(h.bounds().size());
            oss << h.name() << "_bucket{le=\"+Inf\"} " << cumulative << "\n";
            oss << h.name() << "_sum " << h.sum() << "\n";
            oss << h.name() << "_count " << h.count() << "\n";
        }
        return oss.str();
    }

    // Write the serialised metrics to a textfile collector
    // path. Called from IoavApp::finish() / IoavRSUApp::finish()
    // so batch runs capture their counters after the
    // simulation ends. Returns false if the file couldn't be
    // opened.
    bool writeTextfile(const std::string& path) const {
        std::ofstream f(path);
        if (!f) return false;
        f << serialize();
        return true;
    }

    // Test helper: wipe the registry so unit tests start clean.
    void clear() {
        std::lock_guard<std::mutex> g(mu_);
        counters_.clear();
        gauges_.clear();
        histograms_.clear();
    }

private:
    Registry() = default;

    mutable std::mutex                                        mu_;
    std::map<std::string, std::unique_ptr<Counter>>           counters_;
    std::map<std::string, std::unique_ptr<Gauge>>             gauges_;
    std::map<std::string, std::unique_ptr<Histogram>>         histograms_;
};

}  // namespace metrics
}  // namespace ioav
