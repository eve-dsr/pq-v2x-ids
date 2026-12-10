// ============================================================
// Clock.cc — production SimTimeClock body.
//
// Split from Clock.h so the OMNeT++ include stays out of the
// unit-test build. The Catch2 test binary does NOT compile or
// link this file (see tests/Makefile: no `prod_Clock.o` rule)
// and therefore never pulls in <omnetpp.h>, cSimulation, or
// any of the OMNeT++ runtime. Tests use FakeClock exclusively.
//
// The OMNeT++ build picks this file up automatically via
// `opp_makemake --deep` which scans the directory tree.
// ============================================================

#include "Clock.h"

#include <omnetpp.h>

namespace ioav {
namespace time {

double SimTimeClock::now() const
{
    // omnetpp::simTime() returns the current simulation virtual
    // clock as a SimTime. `.dbl()` converts to IEEE-754 double
    // seconds — same representation every other timestamp field
    // on the wire already uses (`passTime`, `certValidFrom`,
    // `timestamp` inside the encrypted payload, etc.).
    return omnetpp::simTime().dbl();
}

}  // namespace time
}  // namespace ioav
