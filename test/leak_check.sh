#!/bin/bash
# leak_check.sh <binary> [count]: fake gateway <- binary <- leak_probe.py (10000 M_PropRead.req on a tunnel channel,
# then 10000 on a device management connection);
# VmRSS must stay flat.  Loopback only.  env: GW_PORT, EIB_PORT
# <binary> may be a wrapper (e.g. sudo chroot): the RSS is read from the newest process with our --eib_server argument
MUX=$1; N=${2:-10000}; T=$(cd "$(dirname "$0")" && pwd); D=$(mktemp -d)
GW=${GW_PORT:-14091}; EP=${EIB_PORT:-14090}
python3 $T/fake_knx_gateway.py $GW > $D/gw.log 2>&1 & G=$!; sleep 1
$MUX --eib_server=127.0.0.1:$EP --log_level=warning --log_dest=stderr 127.0.0.1:$GW 2>$D/enmx.log & M=$!; sleep 3
P=$(pgrep -n -f -- "--eib_server=127.0.0.1:$EP "); P=${P:-$M}
python3 $T/leak_probe.py $EP $P $N; RC=$?
python3 $T/leak_probe.py $EP $P $N --devmgmt || RC=1
kill -TERM $M; for k in 1 2 3 4 5; do kill -0 $M 2>/dev/null || break; sleep 1; done
kill -0 $M 2>/dev/null && { echo "no clean exit"; kill -9 $M; RC=1; } || echo "exited cleanly on SIGTERM"
kill $G 2>/dev/null
echo "warnings/errors:"; grep -E " - (WRN|ERR|CRT|FAT) - " $D/enmx.log | cut -d' ' -f4- | sort | uniq -c | head
rm -rf $D; exit $RC
