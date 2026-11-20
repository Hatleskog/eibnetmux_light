#!/bin/bash
# tunnel_check.sh <binary>: tunnel behaviour of 1.1.0 (tunnel_probe.py: source address check, 1 s ACK timeout,
# fast reconnect, heartbeat failure ~75 s, idle client channels closed after 120 s) and the notice-level log
# lines for tunnel up/down.  Loopback only (also uses 127.0.0.2).  About 2.5 minutes.  env: GW_PORT, EIB_PORT
MUX=$1; T=$(cd "$(dirname "$0")" && pwd); D=$(mktemp -d); RC=0
GW=${GW_PORT:-14591}; EP=${EIB_PORT:-14590}
python3 $T/tunnel_probe.py $GW $EP & P=$!; sleep 0.5
${MUX_PREFIX:-} $MUX --eib_server=127.0.0.1:$EP --log_level=warning --log_dest=stderr 127.0.0.1:$GW 2>$D/enmx.log & M=$!
wait $P || RC=1
kill -TERM $M; for k in 1 2 3 4 5; do kill -0 $M 2>/dev/null || break; sleep 1; done
kill -0 $M 2>/dev/null && { echo "FAIL: no clean exit"; kill -9 $M; RC=1; } || echo "ok   exited cleanly on SIGTERM"
for p in "NTC .*Tunnel to 127.0.0.1 established (channel 9, address 1.1.250)" "NTC .*closed: disconnect request from the interface" \
         "NTC .*closed: no heartbeat response" "NTC .*Channel [0-9]* closed: no heartbeat for 120 s" "NTC .*closed: shutdown"; do
    grep -q "$p" $D/enmx.log && echo "ok   log: $p" || { echo "FAIL log: $p"; RC=1; }
done
echo "--- log"; cut -d' ' -f2,4- $D/enmx.log | head -20
rm -rf $D
echo "RESULT: $([ $RC = 0 ] && echo PASS || echo FAIL)"; exit $RC
