#!/bin/bash
# eibserver_test.sh <eibnetmux binary> [seconds] [--ghost] [--nat] [--idle]
# fake gateway (with simulated device 1.1.10) <- eibnetmux --eib_server <- ETS-like + openHAB-like KNXnet/IP clients
# loopback only. env: GW_PORT, EIB_PORT, MUX_PREFIX (e.g. "sudo chroot DIR"), MUX_ARGS, LOGLEVEL, KEEP
set -u
MUX=$1; SECS=${2:-30}; shift; shift; EXTRA="$*"
T=$(cd "$(dirname "$0")" && pwd); D=$(mktemp -d)
GW_PORT=${GW_PORT:-13691}; EIB_PORT=${EIB_PORT:-13690}
python3 $T/fake_knx_gateway.py $GW_PORT > $D/gw.log 2>&1 & GW=$!
sleep 1
${MUX_PREFIX:-} $MUX ${MUX_ARGS:-} --eib_server=127.0.0.1:$EIB_PORT --log_level=${LOGLEVEL:-31} --log_dest=stderr 127.0.0.1:$GW_PORT 2> $D/enmx.log & M=$!
sleep 3
python3 $T/knx_tunnel_clients.py $EIB_PORT $SECS $EXTRA
kill -0 $M 2>/dev/null && echo "eibnetmux alive" || echo "eibnetmux DIED"
kill -INT $M; for k in 1 2 3 4 5; do kill -0 $M 2>/dev/null || break; sleep 1; done
kill -0 $M 2>/dev/null && { echo "no clean exit"; kill -9 $M; } || echo "eibnetmux exited cleanly on SIGINT"
kill $GW
echo "gateway: $(grep -c 'DEV T_Connect' $D/gw.log) T_Connect, $(grep -c 'DEV T_Data_Connected' $D/gw.log) T_Data_Connected, $(grep -c 'DEV T_ACK seq=.* ok' $D/gw.log) T_ACK ok, $(grep -c 'DEV T_Disconnect' $D/gw.log) T_Disconnect"
echo "gateway anomalies:"; grep -E "UNEXPECTED|duplicate|wrong seq|without connection|T_NAK|unknown" $D/gw.log | head -5
echo "eibnetmux warnings/errors:"; grep -E " - (WRN|ERR|CRT|FAT) - " $D/enmx.log | cut -d' ' -f4- | sort | uniq -c | head
grep -iE "timed out|tunnel.*established" $D/enmx.log | cut -d' ' -f2,4- | head -6
[ -n "${KEEP:-}" ] && echo "kept $D" || rm -rf $D
