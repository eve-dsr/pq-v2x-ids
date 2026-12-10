package org.car2x.veins.nodes;

import org.car2x.veins.base.modules.*;
import org.car2x.veins.modules.nic.Nic80211p;

module RSU
{
    parameters:
        string applType; 
        string nicType = default("Nic80211p");
    gates:
        input veinsradioIn; 
        input backboneIn[]; 
        output backboneOut[];
    submodules:
        appl: <applType> like org.car2x.veins.base.modules.IBaseApplLayer {
            parameters:
                @display("p=60,50");
        }

        nic: <nicType> like org.car2x.veins.modules.nic.INic80211p {
            parameters:
                @display("p=60,166");
        }

        mobility: BaseMobility {
            parameters:
                @display("p=130,172;i=block/cogwheel");
        }
        
    connections allowunconnected:
        nic.upperLayerOut --> appl.lowerLayerIn;
        nic.upperLayerIn <-- appl.lowerLayerOut;
        nic.upperControlOut --> appl.lowerControlIn;
        nic.upperControlIn <-- appl.lowerControlOut;

        veinsradioIn --> nic.radioIn;

        // Correctly mapping the RSU's external gates to the Application's internal gates
        for i=0..sizeof(backboneIn)-1 {
            backboneIn[i] --> appl.backboneIn++;
            appl.backboneOut++ --> backboneOut[i];
        }
}
