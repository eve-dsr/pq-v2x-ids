#pragma once
// Pure scoring function for the smart attacker's target-road
// selection. Header-only so both IoavApp.cc (production) and
// the unit test (tests/test_attack_scoring.cc) can link against
// the same code path — no re-implementation drift.
//
// Inputs are plain STL containers; no OMNeT++ dependency.

#include "IdsConfig.h"

#include <cmath>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace AttackScoring {

struct Observation {
    double posx = 0;
    double posy = 0;
    double lastSeen = 0;
};

// One scored candidate road (revision: logged at SELECT so the run log
// shows the attacker's checks, not only its final choice).
struct Candidate {
    std::string road;
    double      timeSince = 0.0;   // seconds since the attacker passed the road
    int         witnesses = 0;     // observed vehicles within radius and freshness
    double      score     = 0.0;   // timeSince - witnesses * ATK_WITNESS_PENALTY
};
struct Result {
    std::string bestRoad;
    double      bestScore     = -1e9;
    int         bestWitnesses = 0;
    double      bestTimeSince = 0.0;
    bool        fellBack      = true;   // true ⇒ no eligible candidate
};

// Score every road in `recentRoads` against the attack window and the
// current witness map, and return the highest-scoring road. If no road
// is eligible, `fellBack` is true and `bestRoad` is empty (callers
// should substitute their current road in that case).
//
// Scoring rule (pinned by IdsConfig):
//   1. Candidate window: ATK_RECON_LO_S ≤ (now - passedAt) ≤ ATK_RECON_HI_S
//   2. score = timeSincePassed - witnesses * ATK_WITNESS_PENALTY
//   3. witness = any observation within GEO_WITNESS_RADIUS_M of the
//      road point AND fresher than GEO_WITNESS_FRESHNESS_S
//   4. highest score wins; ties resolved by std::map iteration order
template <typename ObservationMap>
inline Result scoreTargets(const std::map<std::string, double>& recentRoads,
                           const std::map<std::string, std::pair<double, double>>& roadPositions,
                           const ObservationMap& observed,
                           double now,
                           std::vector<Candidate>* candidates = nullptr) {
    Result r;
    for (const auto& kv : recentRoads) {
        const std::string& road = kv.first;
        double timeSince = now - kv.second;
        if (timeSince < IdsConfig::ATK_RECON_LO_S || timeSince > IdsConfig::ATK_RECON_HI_S)
            continue;

        auto pit = roadPositions.find(road);
        if (pit == roadPositions.end()) continue;
        double rx = pit->second.first;
        double ry = pit->second.second;

        int witnesses = 0;
        for (const auto& ov : observed) {
            double dx = ov.second.posx - rx;
            double dy = ov.second.posy - ry;
            double dist = std::sqrt(dx * dx + dy * dy);
            if (dist < IdsConfig::GEO_WITNESS_RADIUS_M
                && (now - ov.second.lastSeen) < IdsConfig::GEO_WITNESS_FRESHNESS_S) {
                witnesses++;
            }
        }

        double score = timeSince - witnesses * IdsConfig::ATK_WITNESS_PENALTY;
        if (candidates) candidates->push_back({road, timeSince, witnesses, score});
        if (score > r.bestScore) {
            r.bestScore     = score;
            r.bestRoad      = road;
            r.bestWitnesses = witnesses;
            r.bestTimeSince = timeSince;
            r.fellBack      = false;
        }
    }
    return r;
}

} // namespace AttackScoring
