package org.car2x.veins.nodes;

import org.car2x.veins.base.connectionManager.ConnectionManager;
import org.car2x.veins.base.modules.BaseWorldUtility;
import org.car2x.veins.modules.mobility.traci.TraCIScenarioManagerLaunchd;
import org.car2x.veins.modules.obstacle.ObstacleControl;
import org.car2x.veins.modules.world.annotations.AnnotationManager; // ⚠️ ADDED
import org.car2x.veins.nodes.Car;
import org.car2x.veins.nodes.RSU;

network Scenario {
    parameters:
        double playgroundSizeX @unit(m);
        double playgroundSizeY @unit(m);
        double playgroundSizeZ @unit(m);
        int numRsu = default(1);
        
        // Background: Hitec City road map, stretched to fill playground
        @display("bgb=$playgroundSizeX,$playgroundSizeY;bgi=veins/map/hitec,s;bgc=#ffffff");

    submodules:
        obstacles: ObstacleControl { @display("p=240,50"); }
        annotations: AnnotationManager { @display("p=260,50"); } // ⚠️ ADDED
        
        connectionManager: ConnectionManager { @display("p=150,0"); }
        world: BaseWorldUtility { 
            parameters:
                playgroundSizeX = parent.playgroundSizeX;
                playgroundSizeY = parent.playgroundSizeY;
                playgroundSizeZ = parent.playgroundSizeZ;
                @display("p=30,0"); 
        }
        manager: TraCIScenarioManagerLaunchd { @display("p=512,128"); }
        
        node[0]: Car { @display("p=100,100"); }
        rsu[numRsu]: RSU { @display("i=veins/node/rsu"); }

    connections allowunconnected:
}
