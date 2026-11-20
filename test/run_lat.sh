#!/bin/bash
# run_lat.sh <binary> <loglevel> <n> [extra mux args]
MUX=$1; LL=$2; N=$3; shift 3
T=$(cd "$(dirname "$0")" && pwd); D=$(mktemp -d)
GW=${GW_PORT:-13791}; EP=${EIB_PORT:-13790}
python3 $T/fake_knx_gateway.py $GW > $D/gw.log 2>&1 & G=$!
sleep 1
$MUX "$@" --eib_server=127.0.0.1:$EP --log_level=$LL --log_dest=stderr 127.0.0.1:$GW 2>$D/enmx.log & M=$!
sleep 3
python3 $T/fwd_latency.py 127.0.0.1 $EP 0/0/1 --n $N
kill -INT $M; sleep 2; kill -0 $M 2>/dev/null && { echo NOCLEAN; kill -9 $M; } ; kill $G
echo "warnings:"; grep -E " - (WRN|ERR|CRT|FAT) - " $D/enmx.log | cut -d' ' -f4- | sort | uniq -c | head
[ -n "${KEEP:-}" ] && echo "kept $D" || rm -rf $D
