#!/bin/bash
# address_check.sh <eibnetmux> [-A ip]: which own address does eibnetmux put into KNXnet/IP HPAIs (tunnel to the gateway, CONNECT_RESPONSE to a client)?
B=$1; shift; T=$(dirname "$0"); D=$(mktemp -d); python3 $T/fake_knx_gateway.py 25991 > $D/gw.log 2>&1 & G=$!; sleep 1
$B --eib_server=127.0.0.1:25990 --log_level=warning --log_dest=stderr "$@" 127.0.0.1:25991 2>$D/e.log & M=$!; sleep 2
echo "gateway saw: $(grep CONNECT_REQUEST $D/gw.log | sed 's/^[0-9:]* //')"
python3 $T/sec_check.py 25990 127.0.0.1 | head -2
kill -INT $M; wait $M; echo "exit status $?"; kill $G; wait $G 2>/dev/null; rm -rf $D
