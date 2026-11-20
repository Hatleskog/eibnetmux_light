#!/bin/bash
# robust_check.sh <binary>: fake gateway <- binary; robust_probe.py (>= 8 clients, 100-byte frames, short and
# malformed packets, fuzz-lite); then an instance whose server port is in use must exit with status 1
# and the first one must still exit cleanly on SIGTERM.  Loopback only.  env: GW_PORT, EIB_PORT
MUX=$1; T=$(cd "$(dirname "$0")" && pwd); D=$(mktemp -d)
GW=${GW_PORT:-14391}; EP=${EIB_PORT:-14390}
python3 $T/fake_knx_gateway.py $GW > $D/gw.log 2>&1 & G=$!; sleep 1
$MUX --eib_server=127.0.0.1:$EP --log_level=warning --log_dest=stderr 127.0.0.1:$GW 2>$D/enmx.log & M=$!; sleep 3
python3 $T/robust_probe.py $EP; RC=$?
# port held by a socket without SO_REUSEADDR (e.g. another KNXnet/IP server): bind fails -> exit status 1 (1.0.1)
BP=$((EP + 2)); python3 -c "import socket,time; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('127.0.0.1',$BP)); time.sleep(12)" & B=$!; sleep 0.5
timeout 10 $MUX --eib_server=127.0.0.1:$BP --log_level=warning --log_dest=stderr 127.0.0.1:$GW 2>$D/second.log; X=$?
[ $X = 1 ] && echo "ok   KNXnet/IP server port in use: exit status 1" || { echo "FAIL port in use: exit status $X"; RC=1; }
kill $B 2>/dev/null
kill -0 $M 2>/dev/null || { echo "FAIL first instance died"; RC=1; }
kill -TERM $M; for k in 1 2 3 4 5; do kill -0 $M 2>/dev/null || break; sleep 1; done
kill -0 $M 2>/dev/null && { echo "no clean exit"; kill -9 $M; RC=1; } || { wait $M; echo "exited cleanly on SIGTERM (status $?)"; }
echo "--- log (warnings/errors)"; cat $D/enmx.log | tail -15; echo "--- port in use"; cat $D/second.log
echo "RESULT: $([ $RC = 0 ] && echo PASS || echo FAIL)"
kill $G 2>/dev/null; rm -rf $D; exit $RC
