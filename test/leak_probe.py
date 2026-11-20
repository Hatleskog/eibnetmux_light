#!/usr/bin/env python3
"""leak_probe.py <port> <pid> [count] [--devmgmt]: memory check for frames that are acknowledged but not forwarded.
Opens one tunnelling connection (link layer) and sends <count> (default 10000) TUNNELLING_REQUESTs carrying
cEMI M_PropRead.req (not forwarded on a tunnel channel), one at a time, waiting for each TUNNELLING_ACK.
With --devmgmt the frames go over a device management connection (answered with M_PropRead.con).
Prints the VmRSS of <pid> after the first 1000 frames and at the end; exit 0 = growth below 64 kB."""
import socket, struct, sys, time
PORT = int(sys.argv[1]); PID = int(sys.argv[2]); A = [x for x in sys.argv[3:] if not x.startswith('--')]; N = int(A[0]) if A else 10000
DM = '--devmgmt' in sys.argv; REQ, ACK = (0x0310, 0x0311) if DM else (0x0420, 0x0421)
DST = ('127.0.0.1', PORT)
def hdr(svc, b): return struct.pack('>BBHH', 6, 0x10, svc, 6 + len(b)) + b
def rss():
    for l in open('/proc/%d/status' % PID):
        if l.startswith('VmRSS:'): return int(l.split()[1])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1', 0)); s.settimeout(3)
hpai = bytes([8, 1]) + socket.inet_aton('127.0.0.1') + struct.pack('>H', s.getsockname()[1])
s.sendto(hdr(0x0205, hpai + hpai + (bytes([2, 3]) if DM else bytes([4, 4, 2, 0]))), DST)
while True:
    p = s.recv(1024)
    if struct.unpack('>H', p[2:4])[0] == 0x0206: break
if p[7] != 0: print('FAIL: CONNECT status 0x%02x' % p[7]); sys.exit(1)
ch = p[6]; print('CONNECT ok (%s), channel %d' % ('device management' if DM else 'tunnel', ch)); cons = 0
cemi = bytes([0xFC, 0x00, 0x00, 0x01, 0x01, 0x10, 0x01])   # M_PropRead.req: IOT 0 (device), OI 1, PID 1, NoE 1, SIX 1
seq = 0; acks = 0; base = None; t0 = time.time(); last_hb = t0
for i in range(N):
    s.sendto(hdr(REQ, bytes([4, ch, seq, 0]) + cemi), DST)
    while True:
        try: p = s.recv(1024)
        except socket.timeout: print('FAIL: no ACK for frame %d' % i); sys.exit(1)
        svc = struct.unpack('>H', p[2:4])[0]
        if svc == REQ:
            s.sendto(hdr(ACK, bytes([4, p[7], p[8], 0])), DST)
            if p[10] == 0xFB: cons += 1
        elif svc == ACK and p[8] == seq:
            if p[9] == 0: acks += 1
            break
    seq = (seq + 1) & 0xff
    if i == 999: base = rss(); print('after 1000 frames: VmRSS %d kB' % base)
    if time.time() - last_hb > 30:
        s.sendto(hdr(0x0207, bytes([ch, 0]) + hpai), DST); last_hb = time.time()
end_t = time.time() + 1
while DM and cons < N and time.time() < end_t:      # collect the outstanding M_PropRead.con
    try: p = s.recv(1024)
    except socket.timeout: break
    if struct.unpack('>H', p[2:4])[0] == REQ:
        s.sendto(hdr(ACK, bytes([4, p[7], p[8], 0])), DST)
        if p[10] == 0xFB: cons += 1
time.sleep(0.5); end = rss()
s.sendto(hdr(0x0209, bytes([ch, 0]) + hpai), DST)
print('after %d frames: VmRSS %d kB (%d ACKs with status 0%s, %.1f s)' % (N, end, acks, ', %d M_PropRead.con' % cons if DM else '', time.time() - t0))
growth = end - base; ok = growth < 64 and acks == N and (not DM or cons >= N - 1)
print('growth over the last %d frames: %d kB' % (N - 1000, growth)); print('RESULT:', 'PASS' if ok else 'FAIL')
sys.exit(0 if ok else 1)
