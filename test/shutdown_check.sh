#!/bin/bash
# shutdown_check.sh <binary>: SIGTERM with one KNXnet/IP client connected.  The fake gateway (strict: ignores a
# DISCONNECT_REQUEST that is not 16 bytes) must get a valid DISCONNECT_REQUEST, and so must the client, on its
# control endpoint (1.1.0; before, it was sent to the data endpoint).
# Loopback only.  env: GW_PORT, EIB_PORT
MUX=$1; T=$(cd "$(dirname "$0")" && pwd); D=$(mktemp -d); RC=0
GW=${GW_PORT:-14391}; EP=${EIB_PORT:-14390}
python3 $T/fake_knx_gateway.py $GW > $D/gw.log 2>&1 & G=$!; sleep 1
$MUX --eib_server=127.0.0.1:$EP --log_level=warning --log_dest=stderr 127.0.0.1:$GW 2>$D/enmx.log & M=$!; sleep 3
python3 - $EP > $D/client.log 2>&1 <<'PY' &
import socket, struct, sys, time
PORT = int(sys.argv[1]); DST = ('127.0.0.1', PORT)
def hdr(svc, b): return struct.pack('>BBHH', 6, 0x10, svc, 6 + len(b)) + b
# separate control and data endpoints: the DISCONNECT_REQUEST must arrive on the control endpoint (1.1.0)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1', 0)); s.settimeout(10)
d = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); d.bind(('127.0.0.1', 0))
def hpai(k): return bytes([8, 1]) + socket.inet_aton('127.0.0.1') + struct.pack('>H', k.getsockname()[1])
s.sendto(hdr(0x0205, hpai(s) + hpai(d) + bytes([4, 4, 2, 0])), DST)
p = s.recv(1024); print('CONNECT status %d channel %d' % (p[7], p[6]), flush=True)
end = time.time() + 10
while time.time() < end:
    try: p = s.recv(1024)
    except socket.timeout: break
    if struct.unpack('>H', p[2:4])[0] == 0x0209:
        ok = len(p) == 16 and struct.unpack('>H', p[4:6])[0] == 16
        print('client got DISCONNECT_REQUEST on its control endpoint, %d bytes: %s' % (len(p), 'ok' if ok else 'WRONG LENGTH'), flush=True)
        s.sendto(hdr(0x020A, bytes([p[6], 0])), DST); sys.exit(0 if ok else 1)
print('client got no DISCONNECT_REQUEST on its control endpoint'); sys.exit(1)
PY
C=$!; sleep 1
kill -TERM $M; for k in 1 2 3 4 5; do kill -0 $M 2>/dev/null || break; sleep 1; done
kill -0 $M 2>/dev/null && { echo "FAIL: no clean exit"; kill -9 $M; RC=1; } || echo "ok: exited cleanly on SIGTERM"
wait $C || RC=1; cat $D/client.log
sleep 0.5; G1=$(grep DISCONNECT $D/gw.log | cut -d' ' -f2-)
echo "gateway: $G1"; echo "$G1" | grep -q "DISCONNECT_REQUEST ok" || RC=1
kill $G 2>/dev/null; rm -rf $D
echo "RESULT: $([ $RC = 0 ] && echo PASS || echo FAIL)"; exit $RC
