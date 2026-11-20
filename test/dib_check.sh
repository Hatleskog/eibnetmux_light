#!/bin/bash
# dib_check.sh <binary>: fake gateway <- binary; dib_probe.py checks that SEARCH and DESCRIPTION answer with the
# friendly name "<name> <version>" printed by -V.  Loopback only.  env: GW_PORT, EIB_PORT
MUX=$1; T=$(cd "$(dirname "$0")" && pwd); D=$(mktemp -d)
GW=${GW_PORT:-14291}; EP=${EIB_PORT:-14290}; NAME=$($MUX -V)
python3 $T/fake_knx_gateway.py $GW > $D/gw.log 2>&1 & G=$!; sleep 1
$MUX --eib_server=127.0.0.1:$EP --log_level=warning --log_dest=stderr 127.0.0.1:$GW 2>$D/enmx.log & M=$!; sleep 3
python3 $T/dib_probe.py $EP --expect "$NAME"; RC=$?
kill -TERM $M; for k in 1 2 3 4 5; do kill -0 $M 2>/dev/null || break; sleep 1; done
kill -0 $M 2>/dev/null && { echo "no clean exit"; kill -9 $M; RC=1; } || echo "exited cleanly on SIGTERM"
kill $G 2>/dev/null; rm -rf $D; exit $RC
