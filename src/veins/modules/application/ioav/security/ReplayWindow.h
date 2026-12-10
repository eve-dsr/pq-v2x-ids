#pragma once
// ============================================================
// ReplayWindow — Phase 3 Step 6 — sliding-window replay guard.
//
// Problem this closes:
//   Pre-Phase-3, QuicEngine::validatePacket only tracked the
//   "largest-seq seen so far" (IoavSecurity.h:146). A packet
//   with `seq == largestReceived + 1` was accepted even if it
//   arrived 3600 seconds after the real one; an attacker who
//   captured and delayed a legit beacon could replay it the
//   next day and it would pass the high-water check. The
//   telemetry receive path never cross-referenced the embedded
//   payload timestamp against a sliding window, so "fresh
//   seq, stale payload" was indistinguishable from legitimate
//   traffic. Once any of the new Phase 3 gates (witness report,
//   V2V handshake) started accepting signed messages with
//   embedded nonces, the same hole re-opened at those gates.
//
// The fix:
//   A sliding window of (seq, arrival-time) tuples. On each
//   incoming packet the caller supplies the current wall-clock
//   time. The window:
//     1. Evicts entries whose arrival-time is older than
//        `now - windowSeconds`.
//     2. Rejects `seq` if it is still in the in-window set
//        (duplicate).
//     3. Rejects `seq` if the window is full and the oldest
//        entry is still fresh (DoS signal — overflow).
//     4. Accepts otherwise and records the tuple.
//   Amortized O(1) per call, constant memory (≤ maxEntries).
//
// Design notes:
//   * The window stores ARRIVAL-time, not the packet's embedded
//     timestamp. Clock-skew comparisons against an embedded
//     timestamp are a SEPARATE check that callers must apply
//     BEFORE calling tryAccept (see the comment on tryAccept).
//   * Out-of-order arrival is fine — the window only cares
//     about duplicates, not ordering. A packet with seq=3
//     arriving after seq=5 is still accepted provided seq=3
//     hasn't been seen before.
//   * maxEntries is a hard cap to bound memory against a
//     flood of distinct seqs inside the window. An attacker
//     who can emit `maxEntries + 1` distinct signed-but-never-
//     legit packets per window gets an "overflow" rejection
//     which the caller maps to a DoS counter.
//   * The backing store is a deque<(seq,ts)> in newest-first
//     order plus an unordered_set<seq> for O(1) duplicate
//     checks. The two must stay in lockstep — any bug in
//     evictOld can break that invariant, so debug builds
//     assert it at the top of every tryAccept call.
//
// This module is pure C++17 — no OpenSSL, no OMNeT++. It
// compiles into both the Catch2 test binary and the OMNeT++
// production library unchanged.
// ============================================================

#include <cstddef>
#include <cstdint>
#include <deque>
#include <string>
#include <unordered_set>
#include <utility>

namespace ioav {
namespace security {

class ReplayWindow {
public:
    // windowSeconds : how far back the window remembers. Packets
    //                 whose arrival-time is older than
    //                 `now - windowSeconds` are evicted on every
    //                 call. Must be > 0 — a zero-width window
    //                 accepts everything and is useless.
    // maxEntries    : hard cap on the in-memory buffer. Chosen
    //                 to bound memory under a flood of distinct
    //                 seqs. Must be > 0.
    ReplayWindow(double windowSeconds, std::size_t maxEntries);

    // Attempt to record `seq` at wall-clock time `now`. Returns
    // true iff the seq is accepted — i.e., it is not a duplicate
    // of anything still in the window and the window has room.
    //
    // On rejection, writes one of the following reasons into
    // *reason (if reason != nullptr):
    //     "duplicate" — seq is still in the in-window set
    //     "overflow"  — window is full and the oldest entry
    //                   is still within the window; caller
    //                   should treat as a DoS signal
    //
    // Complexity: O(k) amortized where k is the number of
    // entries evicted on this call; k is bounded by maxEntries.
    // Constant memory.
    bool tryAccept(std::uint64_t seq,
                    double now,
                    std::string* reason = nullptr);

    // Current number of entries remembered. Monotonic under
    // accept, decreasing under eviction, so two successive
    // calls can differ in either direction.
    std::size_t size() const { return entries_.size(); }

    // Configured limits. Exposed so tests can pin them after
    // construction; production code rarely needs them.
    double       windowSeconds() const { return windowSeconds_; }
    std::size_t  maxEntries()    const { return maxEntries_; }

    // Wipe the window. The caller owns the "when to clear"
    // decision — for witness reports the RSU clears on session
    // teardown, for telemetry the session remains open for the
    // whole sim so clear() is never called in production.
    void clear();

private:
    // Evict every entry whose arrival-time < now - windowSeconds.
    // Always called at the top of tryAccept so the duplicate
    // check sees only still-in-window entries.
    void evictOld(double now);

    double       windowSeconds_;
    std::size_t  maxEntries_;

    // Newest-first: front() is the newest, back() is the oldest.
    // Eviction pops the back until the back is fresh again.
    //
    // Storing (seq, arrival-time) as a pair keeps the memory
    // footprint tight (16 bytes per entry on LP64) and lets
    // evictOld run without any lookup into the index.
    std::deque<std::pair<std::uint64_t, double>> entries_;

    // O(1) duplicate detection. Kept in lockstep with `entries_`
    // — every push_front is matched by an insert, every
    // pop_back is matched by an erase. Debug builds assert the
    // invariant at the top of tryAccept; release builds rely on
    // the invariant being maintained by construction.
    std::unordered_set<std::uint64_t> index_;

    double lastCallTime_ = 0.0;
};

}  // namespace security
}  // namespace ioav
