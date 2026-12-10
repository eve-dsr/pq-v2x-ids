// ============================================================
// ReplayWindow.cc — sliding-window replay guard body.
//
// See ReplayWindow.h for the rationale and the invariant
// between entries_ and index_. Every method in this file is
// careful to maintain that invariant on every exit path —
// otherwise a bug in evictOld could let a seq linger in the
// index_ set without a matching entries_ tuple and silently
// cause every subsequent arrival of that seq to be rejected
// as a "duplicate" forever.
// ============================================================

#include "ReplayWindow.h"

#include <cassert>

namespace ioav {
namespace security {

ReplayWindow::ReplayWindow(double windowSeconds, std::size_t maxEntries)
    : windowSeconds_(windowSeconds), maxEntries_(maxEntries)
{
    // Zero-width window would accept everything and is a
    // programmer bug. Zero max-entries would reject everything.
    // Both cases are asserted in debug; release builds happily
    // continue so a release-only CI regression isn't a surprise
    // source of a new "every packet rejected" cascade.
    assert(windowSeconds_ > 0.0);
    assert(maxEntries_ > 0);
}

void ReplayWindow::evictOld(double now)
{
    // Evict from the back (oldest). The deque is kept in
    // newest-first order so the oldest entry is always
    // back(); walking from back() forward until the first
    // still-fresh entry is found is O(k) in the number of
    // actually-evicted entries, amortized to O(1) per insert.
    const double threshold = now - windowSeconds_;
    while (!entries_.empty() && entries_.back().second < threshold) {
        index_.erase(entries_.back().first);
        entries_.pop_back();
    }
}

bool ReplayWindow::tryAccept(std::uint64_t seq,
                               double now,
                               std::string* reason)
{
    // Invariant check — the deque and the index must always
    // have the same number of entries. If they diverge, our
    // duplicate detection is broken and we must not silently
    // continue. Debug-only because an invariant violation in
    // release is already UB territory and an assert would
    // convert a silent bug into a loud crash — acceptable
    // for sim code but not for production.
    assert(entries_.size() == index_.size());

    // Monotonic time guard: backward clock would freeze entries.
    // Clamp rather than assert — a sim clock can jitter during
    // warm-up or when multiple modules initialize in arbitrary
    // order. The clamp prevents entries from becoming immortal
    // without crashing the run.
    if (now < lastCallTime_) now = lastCallTime_;
    lastCallTime_ = now;

    // Evict stale entries first so the duplicate check only
    // sees currently-in-window seqs. Without this, a packet
    // with a seq that was accepted 10× the window ago would
    // be wrongly rejected as a duplicate.
    evictOld(now);

    // Gate 1: duplicate check. O(1) via the index_ hash set.
    if (index_.find(seq) != index_.end()) {
        if (reason) *reason = "duplicate";
        return false;
    }

    // Gate 2: overflow check. If the window is full AND the
    // eviction above didn't free up room, the caller is
    // flooding the window with distinct seqs — treat as DoS.
    //
    // We deliberately do NOT evict the oldest entry to make
    // room: doing so would let an attacker shove real packets
    // out of the window by flooding with fresh seqs. Rejecting
    // the flood preserves the legitimate entries.
    if (entries_.size() >= maxEntries_) {
        if (reason) *reason = "overflow";
        return false;
    }

    // Accept — record the tuple and update the index.
    // push_front keeps the deque in newest-first order so
    // the next evictOld can still walk from the back.
    // Insert into set first — if deque insert throws after,
    // the set has one extra entry (seq rejected as duplicate
    // on retry), which is safe. The reverse order (deque first)
    // would let a replay through on retry.
    index_.insert(seq);
    try {
        entries_.emplace_front(seq, now);
    } catch (...) {
        index_.erase(seq);  // rollback
        throw;
    }
    return true;
}

void ReplayWindow::clear()
{
    entries_.clear();
    index_.clear();
    lastCallTime_ = 0.0;
}

}  // namespace security
}  // namespace ioav
