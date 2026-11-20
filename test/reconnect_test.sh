#!/bin/bash
# reconnect_test.sh <binary> [extra mux args]: the KNX IP interface goes away and comes back.
# 1. fake gateway up, eibnetmux_light connects, knx_probe.py passes
# 2. gateway killed: the next heartbeat (60 s interval) gets no answer (3 x 5 s): the tunnel is closed
#    ("closed: no heartbeat response", 1.1.0)
# 3. gateway restarted: the tunnel is re-established (retry every 10 s) and knx_probe.py passes again
# 4. SIGTERM: clean exit with DISCONNECT to the gateway.  Loopback only.  Takes about 2 minutes.
MUX=$1; shift; T=$(cd "$(dirname "$0")" && pwd); D=$(mktemp -d)
GW=${GW_PORT:-13991}; EP=${EIB_PORT:-13990}; FAIL=0
python3 $T/fake_knx_gateway.py $GW > $D/gw1.log 2>&1 & G=$!; sleep 1
${MUX_PREFIX:-} $MUX "$@" --eib_server=127.0.0.1:$EP --log_level=warning --log_dest=stderr 127.0.0.1:$GW 2>$D/enmx.log & M=$!; sleep 3
echo "=== 1. gateway up"; python3 $T/knx_probe.py $EP || FAIL=1
echo "=== 2. gateway killed at $(date +%T)"; kill $G; wait $G 2>/dev/null
for i in $(seq 1 60); do grep -q "closed: no heartbeat response" $D/enmx.log && break; sleep 5; done
grep -q "closed: no heartbeat response" $D/enmx.log && echo "ok: tunnel given up at $(date +%T): $(grep 'closed: no heartbeat response' $D/enmx.log | tail -1 | cut -d' ' -f1,4-)" || { echo "FAIL: heartbeat failure not detected"; FAIL=1; }
python3 $T/knx_probe.py $EP --timeout 2 > $D/probe_down.log; echo "probe while the interface is down: $(grep -E 'CONNECT|RESULT' $D/probe_down.log | head -2 | tr '\n' ' ')"
echo "=== 3. gateway restarted at $(date +%T)"; python3 $T/fake_knx_gateway.py $GW > $D/gw2.log 2>&1 & G=$!
for i in $(seq 1 30); do grep -q CONNECT_REQUEST $D/gw2.log && break; sleep 2; done; sleep 2
echo "gateway saw: $(grep -c CONNECT_REQUEST $D/gw2.log) CONNECT_REQUEST at $(grep CONNECT_REQUEST $D/gw2.log | head -1 | cut -d' ' -f1)"
python3 $T/knx_probe.py $EP || FAIL=1
echo "=== 4. SIGTERM"; kill -TERM $M; for k in 1 2 3 4 5; do kill -0 $M 2>/dev/null || break; sleep 1; done
kill -0 $M 2>/dev/null && { echo "FAIL: no clean exit"; kill -9 $M; FAIL=1; } || echo "ok: exited on SIGTERM"
sleep 0.5; grep -q "DISCONNECT_REQUEST ok" $D/gw2.log && echo "ok: gateway got a valid DISCONNECT_REQUEST" || { echo "FAIL: no valid DISCONNECT_REQUEST at the gateway: $(grep DISCONNECT $D/gw2.log)"; FAIL=1; }
kill $G 2>/dev/null
echo "--- eibnetmux log"; cut -d' ' -f1,2,4- $D/enmx.log | grep -v " DBG " | head -30
echo "RESULT: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"
[ -n "${KEEP:-}" ] && echo "kept $D" || rm -rf $D
exit $FAIL
