#pragma once
// ============================================================
// SmartCongestionAttacker — the Phase 1 "smart attacker" logic
// re-homed behind the AttackerBehavior interface.
//
// State machine (unchanged from Phase 1):
//
//   TRUST  (t=0..20s)    : appear legitimate, send real telemetry
//   RECON  (t=20..40s)   : observe nearby vehicles + record own
//                           position whenever we pass a new road
//   SELECT (t=40s exact) : run AttackScoring to pick a target road,
//                           transition to DONE and arm the fire
//   DONE                 : `takeFakeMessage()` returns the spec
//                           exactly once; subsequent calls return
//                           nullopt
//
// The state machine is driven purely by `onTick(TickContext)`;
// no OMNeT++ scheduling, no crypto, no network. All side-
// effects are through the TickContext inputs and the return
// value of `takeFakeMessage()`. This keeps the class unit-
// testable without spinning up a TraCI scenario.
//
// Scoring is delegated to the existing pure-function
// `AttackScoring::scoreTargets()` so any tuning of thresholds
// lives in one place (IdsConfig).
// ============================================================

#include "AttackerBehavior.h"
#include "veins/modules/application/ioav/AttackScoring.h"
#include "veins/modules/application/ioav/IdsConfig.h"

#include <functional>
#include <map>
#include <optional>
#include <random>
#include <string>
#include <utility>
#include <vector>

class SmartCongestionAttacker : public AttackerBehavior {
public:
    // Constructor takes the random-number generator the
    // attacker should use for plausibly-noisy fake speeds.
    // IoavApp passes its own cModule-seeded RNG so multiple
    // attackers in one run produce different sequences.
    //
    // The tests pass a deterministic `std::mt19937_64` so the
    // state machine transitions are reproducible.
    //
    // The RNG is a pointer (not owned) so the attacker can
    // survive copy/move of its RNG parent without dangling.
    using RngFn = std::function<double(double lo, double hi)>;

    // Phase 6 Step 4: trustPhase / reconPhase are now constructor
    // parameters read from IoavApp.ned (minTrustPhase, maxTrustPhase)
    // instead of hardcoded IdsConfig constants. Defaults preserve
    // backward compatibility with existing test call sites.
    // claimLo / claimHi: range of the fake claimed speed (default
    // 3.0-3.5 m/s). Parameterised so the claim-speed sweep runs
    // without patching IdsConfig.h and rebuilding.
    explicit SmartCongestionAttacker(RngFn uniformRng,
                                      double trustPhase = IdsConfig::ATK_TRUST_PHASE_S,
                                      double reconPhase = IdsConfig::ATK_RECON_PHASE_S,
                                      double claimLo = IdsConfig::ATK_FAKE_SPEED_LO_MPS,
                                      double claimHi = IdsConfig::ATK_FAKE_SPEED_HI_MPS)
        : uniform_(std::move(uniformRng)),
          trustPhase_(trustPhase), reconPhase_(reconPhase),
          claimLo_(claimLo), claimHi_(claimHi) {}

    bool isAttacker() const override { return true; }

    void onInit(const std::string& vid) override {
        vid_ = vid;
        phase_ = AttackerPhase::TRUST;
    }

    void onTick(const TickContext& ctx) override {
        if (phase_ == AttackerPhase::DONE) return;

        const double now = ctx.now;

        // Record current-road history exactly like IoavApp's
        // geo-witness hook: recentRoads[road] = now, pruned to
        // 60s by the caller. We only see ticks for NON-empty
        // roads (IoavApp filters "unknown_road" already).
        if (!ctx.currentRoad.empty() && ctx.currentRoad != "unknown_road") {
            recentRoads_[ctx.currentRoad] = now;
        }

        // TRUST → RECON transition at t = trustPhase_.
        if (phase_ == AttackerPhase::TRUST
                && now >= trustPhase_) {
            phase_ = AttackerPhase::RECON;
        }

        // During RECON: stash our own GPS every tick we're on
        // a real road, and prune observations older than 30s.
        if (phase_ == AttackerPhase::RECON
                && !ctx.currentRoad.empty() && ctx.currentRoad != "unknown_road") {
            roadPositions_[ctx.currentRoad] = { ctx.position.x, ctx.position.y };
            for (auto it = observedVehicles_.begin(); it != observedVehicles_.end(); ) {
                if (now - it->second.lastSeen > 30.0) it = observedVehicles_.erase(it);
                else ++it;
            }
        }

        // RECON → SELECT → DONE at t = reconPhase_.
        if (phase_ == AttackerPhase::RECON
                && now >= reconPhase_) {
            selectTarget(now);
            phase_ = AttackerPhase::DONE;
            armed_ = true;
        }
    }

    void onObserveVehicle(const std::string& peerVid, const VehicleObs& obs) override {
        if (phase_ != AttackerPhase::RECON) return;
        observedVehicles_[peerVid] = obs;
    }

    std::optional<FakeMessageSpec> takeFakeMessage() override {
        if (!armed_) return std::nullopt;
        armed_ = false;  // one-shot

        FakeMessageSpec spec;
        spec.roadId       = chosenRoad_;
        // Plausible 3.0–3.5 m/s — above the naive 3.0-fixed
        // IDS threshold but low enough to look like stop-and-go.
        spec.claimedSpeed = uniform_(claimLo_, claimHi_);
        // Plausible decelerating profile.
        spec.claimedAccel = uniform_(-0.4, -0.1);
        return spec;
    }

    AttackerPhase currentPhase() const override { return phase_; }

    // ── Observability helpers for tests + finish() summary ──
    const std::string& chosenRoad() const { return chosenRoad_; }

    // Report of the SELECT decision (for the run log). Filled once, when
    // the attacker leaves RECON; observation only, never fed back.
    struct SelectionReport {
        double time = 0.0;
        size_t observedVehicles = 0;
        size_t roadsPassed = 0;                       // roads passed in the last 60 s
        std::vector<AttackScoring::Candidate> candidates;  // roads inside the 8-20 s window
        AttackScoring::Result best;
        std::string chosenRoad;
    };
    const SelectionReport& selectionReport() const { return report_; }
    size_t observedCount() const { return observedVehicles_.size(); }
    size_t roadPositionCount() const { return roadPositions_.size(); }

private:
    void selectTarget(double now) {
        report_ = SelectionReport{};
        report_.time = now;
        report_.observedVehicles = observedVehicles_.size();
        report_.roadsPassed = recentRoads_.size();
        auto result = AttackScoring::scoreTargets(
                recentRoads_, roadPositions_, observedVehicles_, now, &report_.candidates);
        report_.best = result;
        // Fallback: attacker has no eligible window — use the
        // latest road it passed. IoavApp used to substitute
        // `getCurrentRoad()` here; we now use the last tick's
        // currentRoad, which is effectively the same thing.
        chosenRoad_ = result.fellBack ? lastKnownRoad_() : result.bestRoad;
        report_.chosenRoad = chosenRoad_;
    }

    std::string lastKnownRoad_() const {
        // If recentRoads is non-empty pick the freshest entry;
        // otherwise return empty and let IoavApp substitute
        // "unknown_road" on the wire.
        std::string best;
        double bestT = -1e9;
        for (const auto& kv : recentRoads_) {
            if (kv.second > bestT) { bestT = kv.second; best = kv.first; }
        }
        return best;
    }

    std::string   vid_       = "UNKNOWN";
    AttackerPhase phase_     = AttackerPhase::IDLE;
    bool          armed_     = false;
    std::string   chosenRoad_;

    RngFn  uniform_;
    double trustPhase_ = IdsConfig::ATK_TRUST_PHASE_S;
    double reconPhase_ = IdsConfig::ATK_RECON_PHASE_S;
    double claimLo_    = IdsConfig::ATK_FAKE_SPEED_LO_MPS;
    double claimHi_    = IdsConfig::ATK_FAKE_SPEED_HI_MPS;

    std::map<std::string, double>                          recentRoads_;
    std::map<std::string, std::pair<double, double>>       roadPositions_;
    std::map<std::string, VehicleObs>                      observedVehicles_;
    SelectionReport report_;
};
