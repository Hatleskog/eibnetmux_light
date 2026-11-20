#!/usr/bin/env python3
"""tunnel_probe.py <gateway port> <eibnetmux server port>: 1.1.0 tunnel behaviour, loopback only.
Plays the KNX IP interface (on 127.0.0.1:<gateway port>) and two KNXnet/IP clients of eibnetmux_light:
  A  packets to the tunnel ports from another address (127.0.0.2) are ignored (DISCONNECT, TUNNELLING_REQUEST)
  B  an unacknowledged TUNNELLING_REQUEST is repeated after ~1 s (ACK timeout 1 s)
  C  after a DISCONNECT_REQUEST from the interface the tunnel is reconnected within ~1 s
  D  heartbeats not answered: the tunnel is closed ~75 s after the last answered one, and reconnected
  E  a client that sends no heartbeat is disconnected (DISCONNECT_REQUEST to its control endpoint) after 120 s
Prints 'ok ...' / 'FAIL ...' lines, exit status 1 if anything failed.  Takes about 2.5 minutes."""
import socket, struct, sys, time, threading
GW, EP = int(sys.argv[1]), int(sys.argv[2]); MUX = ('127.0.0.1', EP)
def hdr(svc, b): return struct.pack('>BBHH', 6, 0x10, svc, 6 + len(b)) + b
def hpai(k): return bytes([8, 1]) + socket.inet_aton('127.0.0.1') + struct.pack('>H', k.getsockname()[1])
def ep(h): return (socket.inet_ntoa(h[2:6]), struct.unpack('>H', h[6:8])[0])
FAIL = 0
def res(ok, text):
    global FAIL
    print(('ok   ' if ok else 'FAIL ') + text, flush=True); FAIL |= (not ok)

# ---- the KNX IP interface
g = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); g.bind(('127.0.0.1', GW))
CH = 9; st = {'ctrl': None, 'data': None, 'connects': [], 'disconnects': [], 'hb_answer': True, 'hb_last_ok': 0,
             'drop_ga': None, 'seen': [], 'seq': 0, 'stop': False}
lock = threading.Lock()
def gw_loop():
    g.settimeout(0.5)
    while not st['stop']:
        try: p, a = g.recvfrom(1024)
        except socket.timeout: continue
        svc = struct.unpack('>H', p[2:4])[0]; b = p[6:]
        with lock:
            if svc == 0x0205:
                st['ctrl'], st['data'] = ep(b[0:8]), ep(b[8:16]); st['connects'].append(time.time()); st['seq'] = 0
                g.sendto(hdr(0x0206, bytes([CH, 0]) + bytes([8, 1]) + socket.inet_aton('127.0.0.1') + struct.pack('>H', GW) + bytes([4, 4, 0x11, 0xFA])), st['ctrl'])
            elif svc == 0x0207:
                if st['hb_answer']:
                    st['hb_last_ok'] = time.time(); g.sendto(hdr(0x0208, bytes([b[0], 0])), ep(b[2:10]))
            elif svc == 0x0209:
                st['disconnects'].append(time.time()); g.sendto(hdr(0x020A, bytes([b[0], 0])), ep(b[2:10]))
            elif svc == 0x0420:
                cemi = b[4:]; al = cemi[1]; f = cemi[2 + al:]; dst = struct.unpack('>H', f[4:6])[0]
                st['seen'].append((time.time(), dst, b[2]))
                if st['drop_ga'] == dst:
                    st['drop_ga'] = None; continue            # first copy: no ack
                g.sendto(hdr(0x0421, bytes([4, CH, b[2], 0])), st['data'])
                ind = bytes([0x2E]) + cemi[1:]                  # L_Data.con
                g.sendto(hdr(0x0420, bytes([4, CH, st['seq'] & 0xff, 0]) + ind), st['data']); st['seq'] += 1
threading.Thread(target=gw_loop, daemon=True).start()
def wait(cond, t):
    end = time.time() + t
    while time.time() < end:
        with lock:
            if cond(): return True
        time.sleep(0.05)
    return False
res(wait(lambda: len(st['connects']) >= 1, 15), 'tunnel connected')
time.sleep(1)

# ---- clients of eibnetmux_light
class Client:
    def __init__(self):
        self.c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); self.c.bind(('127.0.0.1', 0))
        self.d = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); self.d.bind(('127.0.0.1', 0)); self.d.settimeout(0.3)
        self.c.settimeout(5); self.c.sendto(hdr(0x0205, hpai(self.c) + hpai(self.d) + bytes([4, 4, 2, 0])), MUX)
        r = self.c.recv(1024); self.ch, self.status = r[6], r[7]; self.seq = 0
    def heartbeat(self):
        self.c.sendto(hdr(0x0207, bytes([self.ch, 0]) + hpai(self.c)), MUX)
    def write(self, ga):
        cemi = bytes([0x11, 0, 0xBC, 0xE0, 0, 0]) + struct.pack('>H', ga) + bytes([1, 0x00, 0x81])
        self.d.sendto(hdr(0x0420, bytes([4, self.ch, self.seq, 0]) + cemi), MUX); self.seq = (self.seq + 1) & 0xff
idle = Client(); idle_t = time.time()
act = Client(); res(idle.status == 0 and act.status == 0, 'clients connected (channels %d, %d)' % (idle.ch, act.ch))
def drain(cl):                      # ack indications to the active client, return group addresses seen
    gas = []
    while True:
        try: p = cl.d.recv(1024)
        except socket.timeout: return gas
        if struct.unpack('>H', p[2:4])[0] == 0x0420:
            cl.d.sendto(hdr(0x0421, bytes([4, p[7], p[8], 0])), MUX)
            f = p[10:]; gas.append(struct.unpack('>H', f[2 + f[1] + 4:2 + f[1] + 6])[0] if len(f) > 8 else None)

# A: spoofed packets from 127.0.0.2
with lock: ctrl, data, n = st['ctrl'], st['data'], len(st['connects'])
x = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); x.bind(('127.0.0.2', 0))
x.sendto(hdr(0x0420, bytes([4, CH, 0, 0]) + bytes([0x29, 0, 0xBC, 0xE0, 0x11, 0x05, 0x3F, 0x07, 1, 0x00, 0x81])), data)
x.sendto(hdr(0x0209, bytes([CH, 0]) + bytes([8, 1]) + socket.inet_aton('127.0.0.2') + struct.pack('>H', x.getsockname()[1])), ctrl)
time.sleep(2); gas = drain(act); drain(idle)
with lock: n2 = len(st['connects']); nd = len(st['disconnects'])
res(n2 == n and nd == 0, 'spoofed DISCONNECT_REQUEST from 127.0.0.2 ignored (tunnel kept)')
res(0x3F07 not in gas, 'spoofed TUNNELLING_REQUEST from 127.0.0.2 not forwarded to clients')

# B: ACK timeout 1 s
with lock: st['drop_ga'] = 0x0A0B; st['seen'].clear()
act.write(0x0A0B); end = time.time() + 6
while time.time() < end:
    drain(act); drain(idle)
    with lock:
        s = [t for t, d, q in st['seen'] if d == 0x0A0B]
    if len(s) >= 2: break
if len(s) >= 2:
    dt = s[1] - s[0]; res(0.7 <= dt <= 1.6, 'unacknowledged TUNNELLING_REQUEST repeated after %.2f s' % dt)
else:
    res(False, 'TUNNELLING_REQUEST not repeated within 6 s (%d copies)' % len(s))

# C: DISCONNECT_REQUEST from the interface -> reconnect within ~1 s
with lock: n = len(st['connects']); ctrl = st['ctrl']
td = time.time(); g.sendto(hdr(0x0209, bytes([CH, 0]) + bytes([8, 1]) + socket.inet_aton('127.0.0.1') + struct.pack('>H', GW)), ctrl)
ok = wait(lambda: len(st['connects']) > n, 10)
res(ok and st['connects'][-1] - td <= 2.5, 'reconnected %.2f s after a DISCONNECT_REQUEST from the interface' % ((st['connects'][-1] - td) if ok else -1))
tc = st['connects'][-1]

# D: heartbeats no longer answered (E runs meanwhile: the idle client is not heartbeating)
with lock: st['hb_answer'] = False; nd = len(st['disconnects']); nc = len(st['connects']); last_ok = max(st['hb_last_ok'], tc)
idle_dis = None; end = time.time() + 150; d_done = False; hb_next = 0
while time.time() < end and not (d_done and idle_dis):
    if not d_done:
        with lock:
            if len(st['disconnects']) > nd:
                d_done = True; dt = st['disconnects'][-1] - last_ok
                res(60 <= dt <= 82, 'tunnel closed %.1f s after the last answered heartbeat (DISCONNECT_REQUEST to the interface)' % dt)
                st['hb_answer'] = True; tdis = st['disconnects'][-1]
    if time.time() >= hb_next: act.heartbeat(); hb_next = time.time() + 20
    drain(act); drain(idle)          # the idle client acknowledges frames, it only sends no heartbeat
    if idle_dis is None:
        try:
            idle.c.settimeout(0.05); p = idle.c.recv(1024)
            if struct.unpack('>H', p[2:4])[0] == 0x0209: idle_dis = time.time()
        except socket.timeout: pass
if not d_done: res(False, 'tunnel not closed after unanswered heartbeats')
else:
    ok = wait(lambda: len(st['connects']) > nc, 15)
    res(ok, 'reconnected %.2f s after the heartbeat failure' % ((st['connects'][-1] - tdis) if ok else -1))
if idle_dis: res(120 <= idle_dis - idle_t <= 150, 'client without heartbeats disconnected after %.0f s (on its control endpoint)' % (idle_dis - idle_t))
else: res(False, 'client without heartbeats not disconnected')
act.heartbeat(); time.sleep(0.5)
try:
    act.c.settimeout(1); p = act.c.recv(1024); kept = struct.unpack('>H', p[2:4])[0] == 0x0208 and p[7] == 0
except socket.timeout: kept = False
res(kept, 'heartbeating client still connected')
st['stop'] = True
print('RESULT: %s' % ('PASS' if not FAIL else 'FAIL'), flush=True); sys.exit(1 if FAIL else 0)
