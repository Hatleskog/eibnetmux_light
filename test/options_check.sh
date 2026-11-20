#!/bin/bash
# options_check.sh <binary>: command-line parsing of eibnetmux_light: named log levels, -s, -L, -A, -Q, -V, -h,
# and the options removed from eibnetmux 2.0.13 (-t -u -e -c -S -d -p -i -g -r -R) are rejected;
# no network needed (-Q prints the parsed configuration and exits before any server starts)
B=$1; FAIL=0
q() { $B -Q "$@" 2>&1; }
lvl() {   # lvl <expected level|ERR> <args...>
    exp=$1; shift
    out=$(q "$@" 127.0.0.1); rc=$?
    got=$(echo "$out" | awk -F': *' '/log level:/{print $2}')
    if [ "$exp" = ERR ]; then
        if [ $rc -eq 255 ] && echo "$out" | grep -q "^Invalid log level"; then r=ok; else r=FAIL; FAIL=1; fi
        printf '%-4s %-40s rc=%-3s %s\n' $r "$*" $rc "$(echo "$out" | head -1)"
    else
        if [ $rc -eq 0 ] && [ "$got" = "$exp" ]; then r=ok; else r=FAIL; FAIL=1; fi
        printf '%-4s %-40s rc=%-3s level=%s (expected %s)\n' $r "$*" $rc "$got" "$exp"
    fi
}
field() { # field <label> <regex for the -Q line> <args...>
    lab=$1; re=$2; shift 2
    out=$(q "$@"); rc=$?
    if [ $rc -eq 0 ] && echo "$out" | grep -Eq "$re"; then r=ok; else r=FAIL; FAIL=1; fi
    printf '%-4s %-40s rc=%-3s %s\n' $r "$lab" $rc "$(echo "$out" | grep -E "$re" | head -1)"
}
lvl 60                                       # default: warning
lvl 60 --log_level=60
lvl 60 --log_level=warning
lvl 60 --log_level=WARNING
lvl 60 -l Warning
lvl 572 --log_level=warning,trace-server
lvl 32 --log_level=fatal
lvl 48 --log_level=critical
lvl 56 --log_level=error
lvl 61 --log_level=info
lvl 63 --log_level=verbose
lvl 191 --log_level=debug
lvl 959 --log_level=trace
lvl 0 --log_level=none
lvl 0 --log_level=0
lvl 767 --log_level=767
lvl 316 --log_level=warning,256
lvl 316 "--log_level= warning , TRACE-CLIENT "
lvl ERR --log_level=bogus
lvl ERR --log_level=
lvl ERR --log_level=warning,
lvl ERR --log_level=60x
lvl ERR --log_level=-1
lvl ERR --log_level=user
lvl ERR --log_level=trace-eibd
lvl ERR --log_level=trace-socket
field "server always on, default 0.0.0.0:3671" "KNXnet/IP server: +0\.0\.0\.0:3671$" 127.0.0.1
field "-s alone"                     "KNXnet/IP server: +0\.0\.0\.0:3671$" -s 127.0.0.1
field "-s:3700"                      "KNXnet/IP server: +0\.0\.0\.0:3700$" -s:3700 127.0.0.1
field "--eib_server=127.0.0.1:3701"  "KNXnet/IP server: +127\.0\.0\.1:3701$" --eib_server=127.0.0.1:3701 127.0.0.1
field "gateway port"                 "KNX IP interface: +127\.0\.0\.1:3672$" 127.0.0.1:3672
field "default log_dest stderr"      "log destination: +stderr$" 127.0.0.1
field "-L syslog:daemon"             "log destination: +syslog:daemon$" -L syslog:daemon 127.0.0.1
field "-A 127.0.0.2"                 "own address \(-A\): +127\.0\.0\.2$" -A 127.0.0.2 127.0.0.1
chk() {   # chk <expected rc> <label> <args...>
    exp=$1; lab=$2; shift 2
    out=$($B "$@" 2>&1); rc=$?
    if [ $rc -eq $exp ]; then r=ok; else r=FAIL; FAIL=1; fi
    printf '%-4s %-40s rc=%-3s %s\n' $r "$lab" $rc "$(echo "$out" | head -1)"
}
chk 0 "-h" -h
chk 0 "--help" --help
[ -n "$($B -h 2>/dev/null)" ] && [ -z "$($B -h 2>&1 >/dev/null)" ] && echo "ok   -h prints to stdout only" || { echo "FAIL -h output"; FAIL=1; }
chk 0 "-V" -V
V=$($B -V); echo "     -V: $V"
chk 255 "no hostname" -Q
chk 255 "two hostnames" -Q 127.0.0.1 127.0.0.2
chk 255 "-A 999.1.1.1" -A 999.1.1.1 -Q 127.0.0.1
chk 255 "-s 999.1.1.1" -s999.1.1.1 -Q 127.0.0.1
chk 255 "-L file:/tmp/x (removed)" -L file:/tmp/x -l warning 127.0.0.1
chk 255 "-L udp:127.0.0.1:514 (removed)" -L udp:127.0.0.1:514 -l warning 127.0.0.1
chk 255 "-L syslog:bogus" -L syslog:bogus -l warning 127.0.0.1
for o in -t -u -e -c -S -d -p -i -g -r -R -X -T; do
    chk 255 "$o (not an option)" $o x -Q 127.0.0.1
done
for o in --tcp_server --unix_server --eibd_server --eibd_unix --security --daemon --pidfile=/tmp/p --user=nobody --group=nogroup --ring_level=debug --ring_size=32; do
    chk 255 "$o (not an option)" $o -Q 127.0.0.1
done
[ $FAIL -eq 0 ] && echo "OPTIONS: PASS" || echo "OPTIONS: FAIL"
exit $FAIL
