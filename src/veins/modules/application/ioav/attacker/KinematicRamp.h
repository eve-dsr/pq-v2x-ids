#pragma once
// ============================================================
// planRamp — the deceleration profile of the kinematically
// consistent attacker (revision R1-5, parameter attackerRamp).
//
// The single-step attacker reports its claimed speed in one
// message, which implies an apparent deceleration far above the
// physics veto. The ramp attacker first slows down to the claimed
// speed at `decel` (TraCI slowDown), holds it, and only then sends
// the fabricated BSM, which reports its actual motion. Every
// speed it reports therefore changes at no more than `decel`.
//
// No OMNeT++ dependency, so the unit tests can exercise it.
// ============================================================

namespace ioav {

struct RampPlan {
    double duration = 0.0;  // s until the claimed speed is reached; 0 = already at or below it
    double decel    = 0.0;  // m/s^2 actually used
};

inline RampPlan planRamp(double currentSpeed, double claimedSpeed, double decel)
{
    if (decel <= 0.0 || currentSpeed <= claimedSpeed) return {};
    return {(currentSpeed - claimedSpeed) / decel, decel};
}

} // namespace ioav
