#pragma once
// ============================================================
// AttackerBehavior — strategy interface for V2X attackers.
//
// Phase 2 Step 2: pulls the attacker state machine (TRUST →
// RECON → SELECT → DONE) out of IoavApp behind a virtual
// interface so future research can plug in additional threat
// models (DoS, eclipse, sybil, replay) without touching the
// vehicle module. The concrete implementation today is
// `SmartCongestionAttacker`, mirroring the Phase 1 logic.
//
// Contract
// --------
// The interface is "state machine + pull-based action":
//
//   1. IoavApp constructs exactly one AttackerBehavior at
//      startup. For non-attackers it's a no-op implementation
//      (isAttacker() == false) so the caller can always call
//      onTick / onObserveVehicle unconditionally.
//
//   2. IoavApp calls `onInit(vid)` once after mobility gives
//      it the vehicle ID.
//
//   3. On every telemetry tick (1 Hz) IoavApp builds a
//      TickContext (sim time, current road, own position) and
//      calls `onTick(ctx)`. The concrete attacker uses the
//      tick to drive phase transitions — TRUST→RECON at t=20,
//      RECON→SELECT→DONE at t=40, etc.
//
//   4. After the tick, IoavApp calls `takeFakeMessage()`. If
//      it returns a non-empty optional, IoavApp builds and
//      ships the fake TELEMETRY. This is "pull-based": the
//      attacker doesn't touch OMNeT++ scheduling directly;
//      the façade does.
//
//   5. Whenever a peer telemetry packet arrives, IoavApp
//      calls `onObserveVehicle(peerVid, obs)` so the attacker
//      can score candidate roads during RECON.
//
// Why pull-based? Because the attacker must NOT have a
// reference to `IoavApp*` or `ICryptoEngine*` — that keeps the
// class crypto-free, network-free, and unit-testable without
// the OMNeT++ runtime.
// ============================================================

#include <optional>
#include <string>

// Plain-data position struct. Deliberately NOT veins::Coord
// because that type pulls in OMNeT++ headers via
// veins/base/utils/Coord.h, which would force the unit-test
// binary to link libomnetpp. IoavApp converts its mobility
// Coord to this struct at the call site.
struct AttackerPosition {
    double x = 0.0;
    double y = 0.0;
};

// Observation snapshot from a peer telemetry packet. Populated
// by IoavApp before calling onObserveVehicle. Kept narrow so
// the interface doesn't leak IoavSecurity types.
struct VehicleObs {
    double posx     = 0.0;
    double posy     = 0.0;
    double speed    = 0.0;
    double lastSeen = 0.0;
};

// Tick context passed on every SEND_TELEMETRY. A struct rather
// than individual parameters so new context fields (weather,
// platoon state, etc.) can be added without touching every
// concrete attacker.
struct TickContext {
    double           now;
    std::string      currentRoad;
    AttackerPosition position;
};

// Spec for the fake message the attacker wants to inject on
// the next tick. Returned by `takeFakeMessage()`; IoavApp
// translates this into a real SecureQuicWSM.
struct FakeMessageSpec {
    std::string roadId;             // targeted road (for `congestionRoad`)
    double      claimedSpeed = 0.0; // what the attacker claims to be doing
    double      claimedAccel = 0.0; // plausible deceleration profile
};

// Attacker phase — exposed for tests and finish() summaries.
// Non-attackers report IDLE (distinct from the DONE terminal
// state of a fired attacker).
enum class AttackerPhase {
    IDLE,    // non-attacker or attacker in pre-start state
    TRUST,   // appearing legitimate
    RECON,   // observing nearby vehicles + own road positions
    SELECT,  // choosing the best target road
    DONE,    // attack has fired (or will fire on next tick)
};

class AttackerBehavior {
public:
    virtual ~AttackerBehavior() = default;

    // True iff this strategy will ever fire. A non-attacker
    // returns false and all other methods become no-ops.
    virtual bool isAttacker() const = 0;

    // Called once after the vehicle ID is known. Must be
    // safe to call on non-attackers (they ignore it).
    virtual void onInit(const std::string& vid) = 0;

    // Drive phase transitions. Called at ~1 Hz by IoavApp on
    // every SEND_TELEMETRY. On non-attackers this is a no-op.
    virtual void onTick(const TickContext& ctx) = 0;

    // Feed a peer observation into the RECON intake. Ignored
    // outside the RECON phase and by non-attackers.
    virtual void onObserveVehicle(const std::string& peerVid,
                                   const VehicleObs& obs) = 0;

    // Pull-based action emission. Returns a non-empty optional
    // exactly once (on the tick where the attack should fire),
    // then returns nullopt forever after. Non-attackers always
    // return nullopt.
    //
    // "Take" in the name: calling this transitions the
    // attacker to DONE. Calling it twice returns nullopt on
    // the second call.
    virtual std::optional<FakeMessageSpec> takeFakeMessage() = 0;

    // Observable state for logging + tests. Never null.
    virtual AttackerPhase currentPhase() const = 0;
};

// Null-object default: drop-in for legitimate vehicles. Every
// method is a no-op. IoavApp owns a unique_ptr<AttackerBehavior>
// that points to either this or a concrete strategy.
class NoOpAttacker : public AttackerBehavior {
public:
    bool isAttacker() const override { return false; }
    void onInit(const std::string&) override {}
    void onTick(const TickContext&) override {}
    void onObserveVehicle(const std::string&, const VehicleObs&) override {}
    std::optional<FakeMessageSpec> takeFakeMessage() override { return std::nullopt; }
    AttackerPhase currentPhase() const override { return AttackerPhase::IDLE; }
};
