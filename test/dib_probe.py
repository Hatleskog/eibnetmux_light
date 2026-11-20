#!/usr/bin/env python3
"""dib_probe.py <port> [host] [--expect NAME] [--multicast]: SEARCH_REQUEST and DESCRIPTION_REQUEST against a
KNXnet/IP server; prints the device information DIB (friendly name, KNX address, MAC, multicast address) and
the supported service families.  --multicast sends the SEARCH_REQUEST to 224.0.23.12:<port> instead.
Exit 0 = both answered (and the friendly name equals NAME if given)."""
import socket, struct, sys
a = sys.argv[1:]; PORT = int(a[0]); HOST = a[1] if len(a) > 1 and not a[1].startswith('--') else '127.0.0.1'
EXP = a[a.index('--expect') + 1] if '--expect' in a else None; MC = '--multicast' in a
def hdr(svc, b): return struct.pack('>BBHH', 6, 0x10, svc, 6 + len(b)) + b
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('0.0.0.0' if MC or not HOST.startswith('127.') else '127.0.0.1', 0)); s.settimeout(3)
if MC: s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
myip = HOST if HOST.startswith('127.') else socket.gethostbyname(socket.gethostname())
if not HOST.startswith('127.'):
    t = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); t.connect((HOST, PORT)); myip = t.getsockname()[0]; t.close()
hpai = bytes([8, 1]) + socket.inet_aton(myip) + struct.pack('>H', s.getsockname()[1])
def dib(d):
    name = d[24:54].split(b'\0')[0].decode('latin-1')
    return name, '%d.%d.%d' % (d[4] >> 4, d[4] & 15, d[5]), ':'.join('%02x' % x for x in d[18:24]), socket.inet_ntoa(d[14:18])
def families(d):
    return ' '.join('%02x/v%d' % (d[i], d[i + 1]) for i in range(2, d[0], 2))
ok = True
def get(svc):
    while True:
        p = s.recv(1024)
        if struct.unpack('>H', p[2:4])[0] == svc: return p
for name, req, rsp, off in (('SEARCH', 0x0201, 0x0202, 14), ('DESCRIPTION', 0x0203, 0x0204, 6)):
    dst = ('224.0.23.12', PORT) if MC and name == 'SEARCH' else (HOST, PORT)
    s.sendto(hdr(req, hpai), dst)
    try: p = get(rsp)
    except socket.timeout: print('FAIL: no %s_RESPONSE' % name); ok = False; continue
    d = p[off:off + p[off]]; f = p[off + p[off]:]
    n, addr, mac, mcast = dib(d)
    extra = (' control endpoint %s:%d' % (socket.inet_ntoa(p[8:12]), struct.unpack('>H', p[12:14])[0])) if name == 'SEARCH' else ''
    good = EXP is None or n == EXP
    print('%s %s_RESPONSE: name "%s" (%d bytes), KNX address %s, MAC %s, multicast %s, families %s%s'
          % ('ok:  ' if good else 'FAIL:', name, n, len(n), addr, mac, mcast, families(f), extra))
    ok = ok and good
print('RESULT:', 'PASS' if ok else 'FAIL'); sys.exit(0 if ok else 1)
