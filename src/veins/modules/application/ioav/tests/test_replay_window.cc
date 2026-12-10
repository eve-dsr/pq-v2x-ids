// ============================================================
// Phase 3 Step 6 — Sliding-window replay guard tests.
//
// The pre-Phase-3 replay check in QuicEngine::validatePacket
// was just `p > largestReceived`. That's a MONOTONICITY gate,
// not a replay gate: an attacker who captures a legit packet
// with seq=42 and delays it by an hour can still replay it
// the NEXT hour (at which point the high-water mark is still
// 42 because no new traffic has arrived on that session) and
// the receiver treats it as fresh.
//
// Phase 3 Step 6 replaces that with a sliding window: every
// accepted (seq, arrival-time) tuple lives in the window for
// `windowSeconds`, during which time a duplicate seq is
// rejected. Once the window slides past the entry's arrival
// time it's evicted and the seq can be re-used (which does
// happen legitimately on a long session: the production code
// uses 64-bit seqs, so wrap is not a real concern, but some
// protocols recycle smaller fields).
//
// These cases pin every branch of tryAccept and every edge
// of evictOld. They run against the REAL `ReplayWindow` with
// no mocking — the class is tiny and deterministic, so
// failure injection isn't needed. A FakeClock-style pattern
// is unnecessary because tryAccept takes `now` as a parameter.
// ============================================================

#include "catch2/catch.hpp"

#include "security/ReplayWindow.h"

#include <cstdint>
#include <string>

using ioav::security::ReplayWindow;


// ══════════════════════════════════════════════════════════════
// 1. Fresh seq is accepted.
//
// The trivial case: a brand-new ReplayWindow accepts the first
// seq it sees. If this fails, something catastrophic is wrong
// with the ctor or the insertion path.
// ══════════════════════════════════════════════════════════════
TEST_CASE("ReplayWindow: fresh seq is accepted",
          "[replay][window][happy]")
{
    ReplayWindow w(/*window=*/5.0, /*max=*/64);

    std::string reason;
    REQUIRE(w.tryAccept(/*seq=*/1, /*now=*/0.0, &reason));
    REQUIRE(reason.empty());
    REQUIRE(w.size() == 1);
}


// ══════════════════════════════════════════════════════════════
// 2. Duplicate seq is rejected with reason "duplicate".
//
// The core replay-guard property: the second arrival of the
// same seq within the window is rejected. Reason is populated
// so the caller can bump a metric bucket.
// ══════════════════════════════════════════════════════════════
TEST_CASE("ReplayWindow: duplicate seq within window is rejected",
          "[replay][window][duplicate]")
{
    ReplayWindow w(5.0, 64);

    std::string reason;
    REQUIRE(w.tryAccept(/*seq=*/42, /*now=*/0.0));

    // Same seq, 1 second later — still well within the window.
    reason.clear();
    REQUIRE_FALSE(w.tryAccept(/*seq=*/42, /*now=*/1.0, &reason));
    REQUIRE(reason == "duplicate");

    // The failed attempt must not have grown the window.
    REQUIRE(w.size() == 1);
}


// ══════════════════════════════════════════════════════════════
// 3. Seq outside window is accepted after slide.
//
// Eviction is triggered by the NEXT tryAccept call. Once the
// window has moved past the entry's arrival-time, re-submitting
// the same seq must succeed (the old entry is gone).
//
// This is the "hour-later replay should actually replay" case
// — under the pre-Phase-3 high-water mark, this would fail
// because the mark never resets.
// ══════════════════════════════════════════════════════════════
TEST_CASE("ReplayWindow: seq accepted again after window slides past it",
          "[replay][window][slide]")
{
    ReplayWindow w(/*window=*/5.0, /*max=*/64);

    REQUIRE(w.tryAccept(/*seq=*/7, /*now=*/0.0));
    REQUIRE(w.size() == 1);

    // Advance past the window — the next tryAccept will evict
    // the old entry before checking for duplicates, so seq=7
    // is now "unknown" and gets accepted.
    //
    // Note: we submit seq=7 again, not a new seq, so we're
    // specifically testing that the duplicate was cleared and
    // not that the slot was reused.
    REQUIRE(w.tryAccept(/*seq=*/7, /*now=*/10.0));
    REQUIRE(w.size() == 1);  // old gone, new added
}


// ══════════════════════════════════════════════════════════════
// 4. Burst of distinct seqs all accepted within window.
//
// A well-behaved sender emits many packets with monotonically
// increasing seqs inside the window — every one should be
// accepted and all should live in the window.
// ══════════════════════════════════════════════════════════════
TEST_CASE("ReplayWindow: burst of 100 distinct seqs all accepted",
          "[replay][window][burst]")
{
    ReplayWindow w(/*window=*/5.0, /*max=*/512);

    for (std::uint64_t i = 0; i < 100; ++i) {
        REQUIRE(w.tryAccept(i, /*now=*/0.001 * i));
    }
    REQUIRE(w.size() == 100);
}


// ══════════════════════════════════════════════════════════════
// 5. Burst of duplicates — first wins, the rest are rejected.
//
// Pin the "duplicates rejected" branch under heavy load so a
// future optimization that e.g. batches inserts doesn't break
// the invariant.
// ══════════════════════════════════════════════════════════════
TEST_CASE("ReplayWindow: 99 duplicates after first accept all rejected",
          "[replay][window][duplicate][burst]")
{
    ReplayWindow w(/*window=*/5.0, /*max=*/512);

    REQUIRE(w.tryAccept(/*seq=*/1234, /*now=*/0.0));

    std::string reason;
    for (int i = 0; i < 99; ++i) {
        reason.clear();
        // Vary the arrival time slightly so we're not
        // relying on equality of `now` to trigger the
        // duplicate detection — it's seq-based.
        REQUIRE_FALSE(w.tryAccept(/*seq=*/1234,
                                    /*now=*/0.01 * (i + 1),
                                    &reason));
        REQUIRE(reason == "duplicate");
    }
    REQUIRE(w.size() == 1);
}


// ══════════════════════════════════════════════════════════════
// 6. Overflow: window full of distinct seqs rejects newcomers
// with reason "overflow".
//
// This is the DoS signal. An attacker flooding with distinct
// seqs CAN NOT dislodge a legitimate entry — the window rejects
// the attacker's flood wholesale rather than evicting real
// packets to make room.
// ══════════════════════════════════════════════════════════════
TEST_CASE("ReplayWindow: overflow rejected once maxEntries is reached",
          "[replay][window][overflow]")
{
    ReplayWindow w(/*window=*/5.0, /*max=*/4);

    // Fill the window with 4 distinct seqs.
    REQUIRE(w.tryAccept(/*seq=*/1, /*now=*/0.0));
    REQUIRE(w.tryAccept(/*seq=*/2, /*now=*/0.0));
    REQUIRE(w.tryAccept(/*seq=*/3, /*now=*/0.0));
    REQUIRE(w.tryAccept(/*seq=*/4, /*now=*/0.0));
    REQUIRE(w.size() == 4);

    // 5th distinct seq, still well within the window → overflow.
    std::string reason;
    REQUIRE_FALSE(w.tryAccept(/*seq=*/5, /*now=*/0.1, &reason));
    REQUIRE(reason == "overflow");
    REQUIRE(w.size() == 4);

    // And the existing legitimate entries survive unchanged —
    // seq=1 is still a duplicate.
    reason.clear();
    REQUIRE_FALSE(w.tryAccept(/*seq=*/1, /*now=*/0.1, &reason));
    REQUIRE(reason == "duplicate");
}


// ══════════════════════════════════════════════════════════════
// 7. Overflow clears as window advances.
//
// Once the window moves past the flooded entries, the overflow
// condition clears and new seqs are accepted again. This is the
// "recover from DoS" path.
// ══════════════════════════════════════════════════════════════
TEST_CASE("ReplayWindow: overflow recovers after window advances",
          "[replay][window][overflow][recover]")
{
    ReplayWindow w(/*window=*/5.0, /*max=*/4);

    // Fill + overflow at t=0.
    REQUIRE(w.tryAccept(1, 0.0));
    REQUIRE(w.tryAccept(2, 0.0));
    REQUIRE(w.tryAccept(3, 0.0));
    REQUIRE(w.tryAccept(4, 0.0));
    REQUIRE_FALSE(w.tryAccept(5, 0.0));  // overflow

    // Advance past the window — all 4 old entries should
    // evict, making room for 4 new seqs.
    REQUIRE(w.tryAccept(/*seq=*/5, /*now=*/10.0));
    REQUIRE(w.size() == 1);

    REQUIRE(w.tryAccept(/*seq=*/6, /*now=*/10.0));
    REQUIRE(w.tryAccept(/*seq=*/7, /*now=*/10.0));
    REQUIRE(w.tryAccept(/*seq=*/8, /*now=*/10.0));
    REQUIRE(w.size() == 4);
}


// ══════════════════════════════════════════════════════════════
// 8. Out-of-order arrivals: all accepted, none rejected.
//
// Real wireless networks deliver packets out of order. The
// replay window only cares about duplicates, not monotonicity.
// seq=5, seq=3, seq=4 arriving in that order must all be
// accepted because none is a duplicate of any other.
//
// This is the key difference from the pre-Phase-3 high-water
// mark: the old code would reject seq=3 and seq=4 as "already
// seen" because 5 > both. That was wrong.
// ══════════════════════════════════════════════════════════════
TEST_CASE("ReplayWindow: out-of-order arrivals all accepted",
          "[replay][window][reorder]")
{
    ReplayWindow w(5.0, 64);

    REQUIRE(w.tryAccept(/*seq=*/5, /*now=*/0.0));
    REQUIRE(w.tryAccept(/*seq=*/3, /*now=*/0.1));  // arrived late
    REQUIRE(w.tryAccept(/*seq=*/4, /*now=*/0.2));  // also late
    REQUIRE(w.tryAccept(/*seq=*/7, /*now=*/0.3));

    REQUIRE(w.size() == 4);

    // All four are now in the window — any duplicate fails.
    REQUIRE_FALSE(w.tryAccept(/*seq=*/5, /*now=*/0.4));
    REQUIRE_FALSE(w.tryAccept(/*seq=*/3, /*now=*/0.4));
    REQUIRE_FALSE(w.tryAccept(/*seq=*/4, /*now=*/0.4));
    REQUIRE_FALSE(w.tryAccept(/*seq=*/7, /*now=*/0.4));
}


// ══════════════════════════════════════════════════════════════
// 9. clear() wipes both the entries deque and the index set.
//
// The invariant `entries_.size() == index_.size()` is enforced
// by an internal assert in debug builds, but the state after
// clear() must be zero on BOTH data structures so a new seq
// with the same value as a pre-clear seq is not wrongly
// rejected as a duplicate.
// ══════════════════════════════════════════════════════════════
TEST_CASE("ReplayWindow: clear() empties the window and index",
          "[replay][window][clear]")
{
    ReplayWindow w(5.0, 64);

    REQUIRE(w.tryAccept(10, 0.0));
    REQUIRE(w.tryAccept(11, 0.0));
    REQUIRE(w.tryAccept(12, 0.0));
    REQUIRE(w.size() == 3);

    w.clear();
    REQUIRE(w.size() == 0);

    // The same seqs must now be re-acceptable. If clear() left
    // the index populated while emptying the deque, this would
    // wrongly return false.
    REQUIRE(w.tryAccept(10, 0.1));
    REQUIRE(w.tryAccept(11, 0.1));
    REQUIRE(w.tryAccept(12, 0.1));
    REQUIRE(w.size() == 3);
}


// ══════════════════════════════════════════════════════════════
// 10. Memory bound under sustained pressure.
//
// Inject 10000 distinct seqs across many window widths. The
// window must NEVER exceed maxEntries at any point. This is
// the DoS-resilience guarantee.
//
// The injection pattern is: every `windowSeconds` of sim time
// we fill to maxEntries-1, then advance past the window. The
// window should evict everything and accept the next fill.
// ══════════════════════════════════════════════════════════════
TEST_CASE("ReplayWindow: never exceeds maxEntries under sustained pressure",
          "[replay][window][memory-bound]")
{
    constexpr double       kWindow  = 5.0;
    constexpr std::size_t  kMax     = 256;
    ReplayWindow w(kWindow, kMax);

    // 10000 distinct seqs over 100 window-widths. At no point
    // should w.size() exceed kMax; at no point should tryAccept
    // fail except as overflow-protection.
    std::uint64_t seq = 0;
    for (int round = 0; round < 100; ++round) {
        double t = round * (kWindow + 1.0);
        // Within each round, insert up to kMax distinct seqs.
        for (std::size_t i = 0; i < kMax; ++i) {
            bool ok = w.tryAccept(seq++, t + 0.001 * i);
            REQUIRE(ok);
            REQUIRE(w.size() <= kMax);
        }
        // Check we hit the cap exactly (no off-by-one).
        REQUIRE(w.size() == kMax);
    }

    // One more round post-loop: verify the window is still
    // fully functional and bounded.
    REQUIRE(w.tryAccept(seq++, 10000.0));
    REQUIRE(w.size() <= kMax);
}


// ══════════════════════════════════════════════════════════════
// 11. Boundary: entry exactly at `now - windowSeconds` is still
// in the window (strict-less-than eviction).
//
// The eviction rule is `entries_.back().second < threshold`.
// An entry whose arrival-time EQUALS the threshold is kept —
// only strictly-older entries are evicted. This matters at
// millisecond precision because a packet arriving exactly at
// the boundary should be accepted.
// ══════════════════════════════════════════════════════════════
TEST_CASE("ReplayWindow: entry at exact window boundary is retained",
          "[replay][window][boundary]")
{
    ReplayWindow w(/*window=*/5.0, /*max=*/64);

    REQUIRE(w.tryAccept(/*seq=*/100, /*now=*/10.0));

    // At t=15.0, the threshold is t - window = 10.0. The entry
    // sits AT the threshold, not below it, so it survives.
    // A duplicate submission of seq=100 at exactly t=15.0
    // should still be rejected as a duplicate.
    std::string reason;
    REQUIRE_FALSE(w.tryAccept(/*seq=*/100, /*now=*/15.0, &reason));
    REQUIRE(reason == "duplicate");

    // An infinitesimal step forward evicts it.
    REQUIRE(w.tryAccept(/*seq=*/100, /*now=*/15.001));
}


// ══════════════════════════════════════════════════════════════
// 12. Partial eviction in the middle of a mixed-age window.
//
// Insert 4 seqs at 4 different times. Advance `now` so the
// first two are stale and the last two are still fresh. The
// next tryAccept should evict exactly the first two and leave
// the other two intact. This exercises the "walk from back"
// loop in evictOld and guarantees it stops at the first fresh
// entry rather than walking the whole deque.
// ══════════════════════════════════════════════════════════════
TEST_CASE("ReplayWindow: partial eviction keeps fresh entries, drops stale",
          "[replay][window][partial-evict]")
{
    ReplayWindow w(/*window=*/5.0, /*max=*/64);

    // Oldest-first insert order. All four arrival-times are
    // chosen so that NONE evicts a prior entry at insert-time
    // (the threshold at insert N is `t_N - 5.0` and every prior
    // entry's t is >= that), so the post-insert size is exactly
    // 4. The subsequent tryAccept at t=8.0 then has threshold
    // 3.0, which evicts seq=1 (t=1.0) and seq=2 (t=2.0) but
    // keeps seq=3 (t=4.0) and seq=4 (t=5.0).
    REQUIRE(w.tryAccept(/*seq=*/1, /*now=*/1.0));
    REQUIRE(w.tryAccept(/*seq=*/2, /*now=*/2.0));
    REQUIRE(w.tryAccept(/*seq=*/3, /*now=*/4.0));  // still fresh at t=8
    REQUIRE(w.tryAccept(/*seq=*/4, /*now=*/5.0));  // still fresh at t=8
    REQUIRE(w.size() == 4);

    // Submit a fresh seq at t=8. Threshold is 3.0, so seq=1
    // (t=1.0) and seq=2 (t=2.0) should evict; seq=3 (t=4.0)
    // and seq=4 (t=5.0) stay.
    REQUIRE(w.tryAccept(/*seq=*/5, /*now=*/8.0));
    REQUIRE(w.size() == 3);  // 3, 4, 5

    // seq=1 and seq=2 should now be re-acceptable (no longer
    // in the index). seq=3 and seq=4 should still be duplicates.
    std::string reason;
    REQUIRE(w.tryAccept(/*seq=*/1, /*now=*/8.0));
    REQUIRE(w.tryAccept(/*seq=*/2, /*now=*/8.0));

    reason.clear();
    REQUIRE_FALSE(w.tryAccept(/*seq=*/3, /*now=*/8.0, &reason));
    REQUIRE(reason == "duplicate");

    reason.clear();
    REQUIRE_FALSE(w.tryAccept(/*seq=*/4, /*now=*/8.0, &reason));
    REQUIRE(reason == "duplicate");
}


// ══════════════════════════════════════════════════════════════
// 13. Backward clock is clamped by the monotonic guard.
//
// Phase 3b Step 4 added a monotonic guard: if `now` goes
// backward, it is clamped to `lastCallTime_`. This prevents
// a buggy or adversarial clock from freezing entries in the
// window and causing false negatives (replays accepted).
//
// Specifically: after an insert at t=10, a call at t=5 must
// NOT evict the t=10 entry (the threshold would be 5-5=0,
// which is below 10, so nothing evicts). The duplicate from
// t=10 stays visible.
// ══════════════════════════════════════════════════════════════
TEST_CASE("ReplayWindow: backward clock clamped",
          "[replay][window][backward]")
{
    ReplayWindow w(5.0, 64);

    REQUIRE(w.tryAccept(/*seq=*/1, /*now=*/10.0));

    // Time goes backward to 5.0 — monotonic guard clamps to 10.0.
    // seq=1 is still in the window → rejected as duplicate.
    std::string reason;
    REQUIRE_FALSE(w.tryAccept(/*seq=*/1, /*now=*/5.0, &reason));
    REQUIRE(reason == "duplicate");

    // A fresh seq at the backward time is still accepted
    // (the guard clamps `now` but doesn't block fresh inserts).
    REQUIRE(w.tryAccept(/*seq=*/2, /*now=*/5.0));
    REQUIRE(w.size() == 2);
}


// ══════════════════════════════════════════════════════════════
// 14. Degenerate config: window=1.0, maxEntries=1.
//
// The smallest useful window. Only one entry fits; a second
// distinct seq overflows. After the window slides, the single
// slot frees up and accepts a new seq.
// ══════════════════════════════════════════════════════════════
TEST_CASE("ReplayWindow: degenerate window=1 maxEntries=1",
          "[replay][window][degenerate]")
{
    ReplayWindow w(/*window=*/1.0, /*max=*/1);

    REQUIRE(w.tryAccept(/*seq=*/1, /*now=*/0.0));
    REQUIRE(w.size() == 1);

    // Second distinct seq within window → overflow.
    std::string reason;
    REQUIRE_FALSE(w.tryAccept(/*seq=*/2, /*now=*/0.5, &reason));
    REQUIRE(reason == "overflow");

    // Advance past window — old entry evicts, slot opens.
    REQUIRE(w.tryAccept(/*seq=*/2, /*now=*/2.0));
    REQUIRE(w.size() == 1);

    // The old seq=1 is gone — re-submitting it succeeds after
    // advancing past the window again.
    REQUIRE(w.tryAccept(/*seq=*/1, /*now=*/4.0));
    REQUIRE(w.size() == 1);
}
