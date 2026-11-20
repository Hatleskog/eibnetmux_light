#!/bin/bash
# light_suite.sh <binary> [logfile-prefix]: the loopback KNXnet/IP test set run after every change.
# eibserver_test (ETS-like + openHAB-like + ghost client, 30 s), eibserver_test --nat (20 s), run_tc (transport
# connection ownership, channel owner, device management +- NAT, sequence counters), run_lat (forwarder latency,
# 200 reads), address_check, options_check, leak_check, dib_check, shutdown_check, robust_check and
# tunnel_check (1.1.0, about 2.5 minutes). Prints a summary; full logs in <prefix>-*.log. Exit 0 = all passed.
B=$1; P=${2:-/tmp/light_suite}; T=$(cd "$(dirname "$0")" && pwd); RC=0
run() { n=$1; shift; "$@" > $P-$n.log 2>&1; }
run eibserver   $T/eibserver_test.sh $B 30 --ghost
run eibnat      env GW_PORT=13693 EIB_PORT=13692 $T/eibserver_test.sh $B 20 --nat
run tc          $T/run_tc.sh $B warning
run lat         $T/run_lat.sh $B warning 200
run address     $T/address_check.sh $B
run options     $T/options_check.sh $B
run leak        $T/leak_check.sh $B
run dib         $T/dib_check.sh $B
run shutdown    $T/shutdown_check.sh $B
run robust      $T/robust_check.sh $B
run tunnel      $T/tunnel_check.sh $B
for n in eibserver eibnat; do
  r=$(grep -c "RESULT: PASS" $P-$n.log); c=$(grep -c "exited cleanly" $P-$n.log); w=$(sed -n '/warnings\/errors:/,$p' $P-$n.log | grep -c " - ")
  echo "$n: PASS=$r cleanexit=$c warnings=$w  $(grep -E '^ETS: [0-9]+ device' $P-$n.log | cut -c1-90)"; [ "$r" = 1 ] && [ "$c" = 1 ] || RC=1
done
r=$(grep -c "RESULT: PASS" $P-tc.log); echo "tc: PASS=$r/4 $(grep -E 'alive|DIED|clean exit|NOCLEAN' $P-tc.log | tr '\n' ' ')"; [ "$r" = 4 ] && grep -q "clean exit" $P-tc.log || RC=1
echo "lat: $(grep -E 'RESULT|FAIL|NOCLEAN' $P-lat.log | tr '\n' ' ' | cut -c1-200)"; grep -q "RESULT: PASS" $P-lat.log && ! grep -q NOCLEAN $P-lat.log || RC=1
echo "address: $(tr '\n' ' ' < $P-address.log | cut -c1-220)"; grep -q "exit status 0" $P-address.log || RC=1
[ -f $P-options.log ] && { echo "options: $(grep -c '^ok' $P-options.log) ok, $(grep -c '^FAIL' $P-options.log) FAIL"; grep -q "OPTIONS: PASS" $P-options.log || RC=1; }
[ -f $P-leak.log ] && { echo "leak: $(grep -E '^growth' $P-leak.log | tr '\n' ' ')$(grep -E 'RESULT|exited' $P-leak.log | tr '\n' ' ')"; [ $(grep -c "RESULT: PASS" $P-leak.log) = 2 ] && grep -q "exited cleanly" $P-leak.log || RC=1; }
[ -f $P-dib.log ] && { echo "dib: $(grep -E 'RESULT|exited' $P-dib.log | tr '\n' ' ')$(grep -o 'name "[^"]*"' $P-dib.log | head -1)"; grep -q "RESULT: PASS" $P-dib.log && grep -q "exited cleanly" $P-dib.log || RC=1; }
[ -f $P-shutdown.log ] && { echo "shutdown: $(grep -E 'client got|gateway:|RESULT' $P-shutdown.log | tr '\n' ' ')"; grep -q "RESULT: PASS" $P-shutdown.log || RC=1; }
[ -f $P-robust.log ] && { echo "robust: $(grep -c '^ok' $P-robust.log) ok, $(grep -c '^FAIL' $P-robust.log) FAIL"; grep -q "RESULT: PASS" $P-robust.log || RC=1; }
echo "tunnel: $(grep -c '^ok' $P-tunnel.log) ok, $(grep -c '^FAIL' $P-tunnel.log) FAIL; $(grep -E 'repeated after|reconnected|closed [0-9.]* s|disconnected after' $P-tunnel.log | sed 's/^ok   //' | cut -c1-60 | tr '\n' ';')"; grep -q "^RESULT: PASS" $P-tunnel.log && ! grep -q "^RESULT: FAIL" $P-tunnel.log || RC=1
echo "SUITE: $([ $RC = 0 ] && echo PASS || echo FAIL)"; exit $RC
