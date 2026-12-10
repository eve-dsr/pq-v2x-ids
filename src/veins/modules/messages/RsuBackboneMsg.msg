cplusplus {{
#include "veins/modules/messages/BaseFrame1609_4_m.h"
}}

import veins.modules.messages.BaseFrame1609_4;

// No package line to avoid Line 1 syntax errors
packet RsuBackboneMsg extends veins::BaseFrame1609_4 {
    string msgType;
    string sourceRsu;
    string targetRsu;
    string vehicleId;
    int currentLoad;
}
