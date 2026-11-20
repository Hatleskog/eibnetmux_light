#!/bin/bash
# run_tc.sh <binary> <loglevel> [mux args]: tc_owner_check, owner_check, mgmt_probe (NAT and not), proto_check
MUX=$1; LL=$2; shift 2
T=$(cd "$(dirname "$0")" && pwd); D=$(mktemp -d)
GW=${GW_PORT:-13891}; EP=${EIB_PORT:-13890}
python3 $T/fake_knx_gateway.py $GW > $D/gw.log 2>&1 & G=$!
sleep 1
$MUX "$@" --eib_server=127.0.0.1:$EP --log_level=$LL --log_dest=stderr 127.0.0.1:$GW 2>$D/enmx.log & M=$!
sleep 3
echo "=== tc_owner_check"; timeout 120 python3 $T/tc_owner_check.py 127.0.0.1 $EP 1.1.10 --ga 0/0/1; echo "rc=$?"
echo "=== owner_check"; timeout 120 python3 $T/owner_check.py 127.0.0.1 $EP --ga 0/0/1 --reads 50 | grep -E "ok:|FAIL|RESULT"; echo "rc=$?"
echo "=== mgmt_probe"; timeout 60 python3 $T/mgmt_probe.py 127.0.0.1 $EP | tail -2; echo "=== mgmt_probe --nat"; timeout 60 python3 $T/mgmt_probe.py 127.0.0.1 $EP --nat | tail -2
echo "=== proto_check"; timeout 60 python3 $T/proto_check.py $EP | tail -3
kill -0 $M 2>/dev/null && echo "eibnetmux alive" || echo "eibnetmux DIED"
kill -INT $M; sleep 2; kill -0 $M 2>/dev/null && { echo NOCLEAN; kill -9 $M; } || echo "clean exit"; kill $G
echo "gateway: $(grep -c 'DEV T_Connect' $D/gw.log) DEV T_Connect, P2P to other devices: $(grep -c 'P2P .* -> 1\.14\.' $D/gw.log)"
echo "warnings:"; grep -E " - (WRN|ERR|CRT|FAT) - " $D/enmx.log | cut -d' ' -f3- | cut -c1-200
[ -n "${KEEP:-}" ] && echo "kept $D" || rm -rf $D
