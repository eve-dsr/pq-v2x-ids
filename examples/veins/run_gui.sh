#!/bin/bash
# Open one run of the revised build in the OMNeT++ GUI (Qtenv).
#
#   ./run_gui.sh [CONFIG] [RUN] [--sumo]
#
#   ./run_gui.sh                  Scale06, run 0
#   ./run_gui.sh Scale20 1        the run whose attacker names a junction connector
#   ./run_gui.sh Scale50 0 --sumo also open SUMO's own GUI to watch the traffic
#
# Results go to results_gui/, never to results_v2/ (the released runs), so a
# GUI session cannot overwrite them. --sumo opens SUMO's GUI through XQuartz.
set -eu
cd "$(dirname "$0")"
source ../../mac_env.sh

cfg=Scale06 run=0 sumo=sumo shlex=()
args=()
for a in "$@"; do
  case $a in
    --sumo) sumo="$SUMO_HOME/bin/sumo-gui --start --quit-on-end --delay 20 {}" shlex=(-s) ;;
    *) args+=("$a") ;;
  esac
done
[ ${#args[@]} -ge 1 ] && cfg=${args[0]}
[ ${#args[@]} -ge 2 ] && run=${args[1]}

# SUMO's GUI draws through X11; without a running X server it exits at once and
# the simulation stops at t=0 with "Connection to TraCI server lost". Until the
# next login the display socket set up by launchd may not start XQuartz, so
# start it here and use display :0.
if [ "$sumo" != sumo ] && ! /opt/X11/bin/xdpyinfo >/dev/null 2>&1; then
  if [ -d /Applications/Utilities/XQuartz.app ]; then
    open -a XQuartz
    for _ in $(seq 1 15); do
      DISPLAY=:0 /opt/X11/bin/xdpyinfo >/dev/null 2>&1 && break
      sleep 1
    done
    export DISPLAY=:0
  fi
  if ! /opt/X11/bin/xdpyinfo >/dev/null 2>&1; then
    echo "--sumo needs XQuartz (an X11 server), which is not running or not installed." >&2
    echo "Install it with 'brew reinstall --cask xquartz', then retry;" >&2
    echo "or run without --sumo (the Qtenv window still shows the vehicles moving)." >&2
    exit 1
  fi
fi

if lsof -nP -iTCP:9999 -sTCP:LISTEN >/dev/null 2>&1; then
  echo "Port 9999 is already in use (another SUMO launcher or a running campaign); stop it first." >&2
  exit 1
fi
mkdir -p results_gui
python3 -I ../../bin/veins_launchd -v ${shlex[@]+"${shlex[@]}"} -c "$sumo" -p 9999 -L results_gui/launchd.log &
launchd=$!
trap 'kill $launchd 2>/dev/null' EXIT
sleep 2

echo "Opening $cfg run $run in Qtenv (results in examples/veins/results_gui/)"
../../bin/veins_run -u Qtenv -c "$cfg" -r "$run" --result-dir=results_gui
