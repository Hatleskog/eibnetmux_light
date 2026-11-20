#!/usr/bin/env python3
"""knx_probe.py <port> [host] [--ga M/MI/S] [--timeout S]: one KNXnet/IP tunnelling client against eibnetmux_light.
CONNECT, GroupValue_Read to the group address (default 0/0/1), expects L_Data.con and a GroupValueResponse
(the fake gateway answers with value 1), CONNECTIONSTATE, DISCONNECT. Prints one line per step, exit 0 = all ok."""
import socket, struct, sys, time
a = sys.argv[1:]; PORT = int(a[0]); HOST = a[1] if len(a) > 1 and not a[1].startswith('--') else '127.0.0.1'
GA = a[a.index('--ga') + 1] if '--ga' in a else '0/0/1'
TO = float(a[a.index('--timeout') + 1]) if '--timeout' in a else 3.0
m, mi, sub = (int(x) for x in GA.split('/')); GAD = (m << 11) | (mi << 8) | sub
def hdr(svc, b): return struct.pack('>BBHH', 6, 0x10, svc, 6 + len(b)) + b
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1', 0)); s.settimeout(TO)
hpai = bytes([8, 1]) + socket.inet_aton('127.0.0.1') + struct.pack('>H', s.getsockname()[1]); DST = (HOST, PORT)
ok = True
def step(name, good, info=''):
    global ok
    print(('ok:   ' if good else 'FAIL: ') + name, info, flush=True); ok = ok and good
def recv_svc(svcs, until):
    while time.time() < until:
        try: p = s.recv(1024)
        except socket.timeout: return None
        svc = struct.unpack('>H', p[2:4])[0]
        if svc == 0x0420:       # ack every tunnelling request from the server
            s.sendto(hdr(0x0421, bytes([4, p[7], p[8], 0])), DST)
        if svc in svcs: return p
    return None
s.sendto(hdr(0x0205, hpai + hpai + bytes([4, 4, 2, 0])), DST)
p = recv_svc([0x0206], time.time() + TO)
if p is None or p[7] != 0:
    step('CONNECT', False, 'no response' if p is None else 'status 0x%02x' % p[7]); sys.exit(1)
ch = p[6]; step('CONNECT', True, 'channel %d, tunnel address %d.%d.%d' % (ch, p[-2] >> 4, p[-2] & 15, p[-1]))
cemi = bytes([0x11, 0, 0xbc, 0xe0, 0, 0]) + struct.pack('>H', GAD) + bytes([1, 0, 0x00])
s.sendto(hdr(0x0420, bytes([4, ch, 0, 0]) + cemi), DST)
got_ack = got_con = got_rsp = False; end = time.time() + TO
while time.time() < end and not (got_ack and got_con and got_rsp):
    try: p = s.recv(1024)
    except socket.timeout: break
    svc = struct.unpack('>H', p[2:4])[0]
    if svc == 0x0421: got_ack = got_ack or p[9] == 0
    elif svc == 0x0420:
        s.sendto(hdr(0x0421, bytes([4, p[7], p[8], 0])), DST)
        c = p[10:]
        if c[0] == 0x2E: got_con = True
        elif c[0] == 0x29 and struct.unpack('>H', c[6:8])[0] == GAD and len(c) >= 11 and (c[10] & 0xC0) == 0x40: got_rsp = True
step('TUNNELLING_ACK', got_ack); step('L_Data.con', got_con); step('GroupValueResponse %s' % GA, got_rsp)
s.sendto(hdr(0x0207, bytes([ch, 0]) + hpai), DST); p = recv_svc([0x0208], time.time() + TO)
step('CONNECTIONSTATE', p is not None and p[7] == 0, '' if p is None else 'status 0x%02x' % p[7])
s.sendto(hdr(0x0209, bytes([ch, 0]) + hpai), DST); p = recv_svc([0x020A], time.time() + TO)
step('DISCONNECT', p is not None and p[7] == 0)
print('RESULT:', 'PASS' if ok else 'FAIL'); sys.exit(0 if ok else 1)
