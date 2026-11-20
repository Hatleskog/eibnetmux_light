#!/usr/bin/env python3
"""robust_probe.py <port>: malformed-input and size checks against a running eibnetmux_light (loopback, 1.0.1).
 1. 10 tunnel clients: a GroupValueRead from client 1 reaches every channel, also channels >= 8
 2. a 100-byte frame (L_Data.req, 80 data bytes) is acknowledged, confirmed and copied to the other clients
    in full; the fake gateway echoes it back from the bus, and every client gets the echo in full
 3. short TUNNELLING_REQUESTs (11..19 bytes) are discarded without an ack and do not use up the sequence number
 4. CONNECT_REQUEST with bad HPAI/CRI lengths: no answer; unknown connection type: 2-byte E_CONNECTION_TYPE
    response; DISCONNECT_REQUEST for an unused channel: E_CONNECTION_ID
 5. fuzz-lite: 3000 random/mutated packets (seed 1), then a new client still gets a read answered
Exit 0 = all passed."""
import random, socket, struct, sys, time
PORT = int(sys.argv[1]); DST = ('127.0.0.1', PORT); FAIL = []
def hdr(svc, b): return struct.pack('>BBHH', 6, 0x10, svc, 6 + len(b)) + b
def check(ok, what): print(('ok   ' if ok else 'FAIL ') + what, flush=True); ok or FAIL.append(what)
def sock():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1', 0)); s.settimeout(0.3); return s
def hpai(s): return bytes([8, 1]) + socket.inet_aton('127.0.0.1') + struct.pack('>H', s.getsockname()[1])
class Client:
    def __init__(self):
        self.s = sock(); self.seq = 0; self.rx = []
        self.s.sendto(hdr(0x0205, hpai(self.s) + hpai(self.s) + bytes([4, 4, 2, 0])), DST)
        p = self.s.recv(1024); self.ch = p[6]; assert p[7] == 0, 'connect failed'
    def send(self, cemi, seq=None):
        self.s.sendto(hdr(0x0420, bytes([4, self.ch, self.seq if seq is None else seq, 0]) + cemi), DST)
    def poll(self, t=1.0):
        end = time.time() + t; acks = []
        while time.time() < end:
            try: p = self.s.recv(2048)
            except socket.timeout: continue
            svc = struct.unpack('>H', p[2:4])[0]
            if svc == 0x0420:
                self.s.sendto(hdr(0x0421, bytes([4, p[7], p[8], 0])), DST); self.rx.append(p)
            elif svc == 0x0421: acks.append(p[8])
        return acks
    def close(self):
        self.s.sendto(hdr(0x0209, bytes([self.ch, 0]) + hpai(self.s)), DST)
def read_cemi(ga): return bytes([0x11, 0, 0xBC, 0xE0, 0, 0]) + struct.pack('>H', ga) + bytes([1, 0, 0])

# 1. many clients
cl = [Client() for _ in range(10)]
cl[0].send(read_cemi(0x0A03)); cl[0].seq += 1
for _ in range(3):
    for c in cl: c.poll(0.25)
chs = [c.ch for c in cl]
miss = [c.ch for c in cl[1:] if not any(p[10] == 0x29 for p in c.rx)]
check(max(chs) >= 8 and not miss, 'many clients: channels %s, indication on every channel (missing: %s)' % (chs, miss))
for c in cl: c.rx = []

# 2. 100-byte frame
data = bytes(range(80))
cemi = bytes([0x11, 0, 0xBC, 0xE0, 0, 0]) + struct.pack('>H', 0x0A04) + bytes([len(data), 0x00]) + bytes([0x80 | data[0]]) + data[1:]
cl[0].send(cemi); acks = cl[0].poll(0.5); cl[0].seq += 1
for _ in range(3):
    for c in cl: c.poll(0.25)
check(cl[0].seq - 1 in acks, '100-byte frame: acknowledged')
con = [p for p in cl[0].rx if p[10] == 0x2E]
check(len(con) == 1 and len(con[0]) == 100, '100-byte frame: L_Data.con of 100 bytes (%s)' % [len(p) for p in con])
full = all(sum(1 for p in c.rx if p[10] == 0x29 and len(p) == 100 and p[20:] == cemi[10:]) >= (1 if c is cl[0] else 2) for c in cl)
check(full, '100-byte frame: copies and bus echo complete on all channels (%s)' % [[len(p) for p in c.rx] for c in cl[:3]])
for c in cl: c.rx = []

# 3. short tunnelling requests
c = cl[2]
for L in range(11, 20):
    c.s.sendto(hdr(0x0420, (bytes([4, c.ch, c.seq, 0]) + read_cemi(0x0A05))[:L - 6]), DST)
acks = c.poll(0.5)
check(acks == [], 'short tunnelling requests (11..19 bytes): no ack (%s)' % acks)
c.send(read_cemi(0x0A05)); acks = c.poll(0.5); c.seq += 1
check(acks == [c.seq - 1], 'valid request after the short ones: acked with the same sequence number')
c.s.sendto(hdr(0x0420, bytes([5, c.ch, c.seq, 0, 0]) + read_cemi(0x0A05)), DST); acks = c.poll(0.5)
check(acks == [], 'connection header length 5: no ack')

# 4. connect / disconnect errors
s = sock(); h = hpai(s)
for name, body in (('control HPAI length 0', bytes([0]) + h[1:] + h + bytes([4, 4, 2, 0])),
                   ('data HPAI length 200', h + bytes([200]) + h[1:] + bytes([4, 4, 2, 0])),
                   ('CRI length 40', h + h + bytes([40, 4, 2, 0]))):
    s.sendto(hdr(0x0205, body), DST)
    try: p = s.recv(1024); check(False, 'CONNECT_REQUEST %s: no answer (got %s)' % (name, p.hex()))
    except socket.timeout: check(True, 'CONNECT_REQUEST %s: no answer' % name)
s.sendto(hdr(0x0205, h + h + bytes([2, 0x99])), DST)
try: p = s.recv(1024)
except socket.timeout: p = b''
check(len(p) == 8 and p[7] == 0x22, 'CONNECT_REQUEST unknown type: 8-byte E_CONNECTION_TYPE response (%s)' % p.hex())
s.sendto(hdr(0x0209, bytes([30, 0]) + h), DST)
try: p = s.recv(1024)
except socket.timeout: p = b''
check(len(p) == 8 and p[7] == 0x21, 'DISCONNECT_REQUEST unused channel: E_CONNECTION_ID (%s)' % p.hex())
for c in cl: c.close()
time.sleep(0.5)

# 5. fuzz-lite
random.seed(1); f = sock(); f.settimeout(0.002); fh = hpai(f); open_ch = {}
svcs = [0x0201, 0x0203, 0x0205, 0x0206, 0x0207, 0x0208, 0x0209, 0x020A, 0x0310, 0x0311, 0x0420, 0x0421]
for i in range(3000):
    r = random.random()
    if r < 0.1:
        f.sendto(hdr(0x0205, fh + fh + random.choice([bytes([4, 4, 2, 0]), bytes([2, 3]), bytes([2, 0x99])])), DST)
    elif r < 0.6 and open_ch:
        ch = random.choice(list(open_ch)); sq = open_ch[ch]; open_ch[ch] = (sq + 1) & 0xff
        body = bytes([random.choice([4, 4, 4, 0, 255]), ch, sq, 0, random.choice([0x11, 0x29, 0xFC, 0xF6, random.randint(0, 255)])])
        body += bytes(random.getrandbits(8) for _ in range(random.randint(0, 40)))
        if random.random() < 0.3: body = body[:random.randint(0, len(body))]
        f.sendto(hdr(random.choice([0x0420, 0x0310, 0x0421, 0x0311]), body), DST)
    else:
        pkt = hdr(random.choice(svcs), bytes(random.getrandbits(8) for _ in range(random.randint(0, 60))))
        if random.random() < 0.05: pkt = bytes(random.getrandbits(8) for _ in range(random.randint(0, 80)))
        f.sendto(pkt, DST)
    try:
        while True:
            p = f.recv(2048)
            if len(p) >= 8 and struct.unpack('>H', p[2:4])[0] == 0x0206 and p[7] == 0: open_ch[p[6]] = 0
    except socket.timeout: pass
for ch in open_ch: f.sendto(hdr(0x0209, bytes([ch, 0]) + fh), DST)
time.sleep(1)
c = Client(); c.send(read_cemi(0x0A06)); c.poll(1.5)
check(any(p[10] == 0x29 for p in c.rx), 'after fuzz-lite (3000 packets): new client, read answered')
c.close()
print('ROBUST: %s' % ('PASS' if not FAIL else 'FAIL (%d)' % len(FAIL))); sys.exit(1 if FAIL else 0)
