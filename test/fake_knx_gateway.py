#!/usr/bin/env python3
"""Minimal fake KNXnet/IP tunnelling server for loopback testing of eibnetmux.
Answers CONNECT, CONNECTIONSTATE, DISCONNECT, acks TUNNELLING_REQUEST, sends L_Data.con,
and answers GroupValueRead with GroupValueResponse value 1 (DPT1 'on'); echoes long (> 64 byte) group writes.
Also simulates a KNX device with individual address 1.1.10 (transport layer style 1):
T_Connect/T_Disconnect, T_Data_Connected with sequence numbers, T_ACK/T_NAK, and
A_DeviceDescriptor_Read, A_Memory_Read/Write, A_PropertyValue_Read/Write.
Writes received group writes to the log. Listens on 127.0.0.1 only."""
import socket, struct, sys, time
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 3671
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1', PORT))
CH = 7; seq_out = 0; data_ep = None
def log(*a): print(time.strftime('%H:%M:%S'), *a, flush=True)
def hdr(svc, body): return struct.pack('>BBHH', 6, 0x10, svc, 6 + len(body)) + body
def ep(hpai, addr):
    ip = socket.inet_ntoa(hpai[2:6]); port = struct.unpack('>H', hpai[6:8])[0]
    return (addr[0] if ip == '0.0.0.0' else ip, addr[1] if port == 0 else port)
def ga(x): return '%d/%d/%d' % (x >> 11, (x >> 8) & 7, x & 0xff)
def tunnel(cemi):
    global seq_out
    s.sendto(hdr(0x0420, bytes([4, CH, seq_out & 0xff, 0]) + cemi), data_ep); seq_out += 1
DEV = 0x110A; TUN = 0x11FA
dev = {'conn': None, 'rseq': 0, 'sseq': 0, 'mem': bytearray(65536), 'props': {}, 'unacked': None}
def ia(x): return '%d.%d.%d' % (x >> 12, (x >> 8) & 15, x & 0xff)
def dev_send(dst, tpdu):        # L_Data.ind from the simulated device, individual destination
    tunnel(bytes([0x29, 0, 0xB0, 0x60]) + struct.pack('>HH', DEV, dst) + bytes([len(tpdu) - 1]) + tpdu)
def device(src, tpdu):
    if src == 0: src = TUN      # the interface fills in its own address
    t = tpdu[0]
    if t == 0x80:
        dev.update(conn=src, rseq=0, sseq=0, unacked=None); log('  DEV T_Connect from %s' % ia(src)); return
    if t == 0x81:
        log('  DEV T_Disconnect from %s' % ia(src)); dev['conn'] = None; return
    if dev['conn'] != src:
        log('  DEV frame %02x from %s without connection -> T_Disconnect' % (t, ia(src))); dev_send(src, bytes([0x81])); return
    seq = (t >> 2) & 15
    if t & 0xC3 == 0xC2:
        ok = seq == dev['sseq']
        log('  DEV T_ACK seq=%d %s' % (seq, 'ok' if ok else 'UNEXPECTED (want %d)' % dev['sseq']))
        if ok: dev['sseq'] = (dev['sseq'] + 1) & 15; dev['unacked'] = None
        return
    if t & 0xC3 == 0xC3:
        log('  DEV T_NAK seq=%d' % seq); return
    if t & 0xC0 != 0x40:
        log('  DEV unexpected TPCI %02x' % t); return
    if seq == (dev['rseq'] - 1) & 15:
        log('  DEV duplicate seq=%d -> re-ACK' % seq); dev_send(src, bytes([0xC2 | (seq << 2)])); return
    if seq != dev['rseq']:
        log('  DEV wrong seq=%d (want %d) -> T_NAK' % (seq, dev['rseq'])); dev_send(src, bytes([0xC3 | (seq << 2)])); return
    dev_send(src, bytes([0xC2 | (seq << 2)])); dev['rseq'] = (seq + 1) & 15        # T_ACK
    apci = ((t & 3) << 8) | tpdu[1]; resp = None
    if apci & 0x3C0 == 0x300:
        resp = (0x340, bytes([0x07, 0xB0])); what = 'DeviceDescriptor_Read'
    elif apci & 0x3C0 == 0x200:
        n = apci & 0x3F; a = struct.unpack('>H', tpdu[2:4])[0]
        resp = (0x240 | n, tpdu[2:4] + bytes(dev['mem'][a:a + n])); what = 'Memory_Read %d@%04x' % (n, a)
    elif apci & 0x3C0 == 0x280:
        n = apci & 0x3F; a = struct.unpack('>H', tpdu[2:4])[0]
        dev['mem'][a:a + n] = tpdu[4:4 + n]; what = 'Memory_Write %d@%04x' % (n, a)
    elif apci == 0x3D5:
        key = (tpdu[2], tpdu[3]); val = dev['props'].get(key, bytes([0x00, 0xC5, 0x01, 0x02, 0x03, 0x04]))
        resp = (0x3D6, tpdu[2:6] + val); what = 'PropertyValue_Read obj=%d pid=%d' % key
    elif apci == 0x3D7:
        key = (tpdu[2], tpdu[3]); dev['props'][key] = bytes(tpdu[6:])
        resp = (0x3D6, tpdu[2:6] + bytes(tpdu[6:])); what = 'PropertyValue_Write obj=%d pid=%d' % key
    else:
        what = 'unknown APCI %03x' % apci
    log('  DEV T_Data_Connected seq=%d %s' % (seq, what))
    if resp:
        ra, data = resp
        dev_send(src, bytes([0x40 | (dev['sseq'] << 2) | (ra >> 8), ra & 0xff]) + data); dev['unacked'] = dev['sseq']
log('fake gateway on 127.0.0.1:%d' % PORT)
while True:
    pkt, addr = s.recvfrom(1024)
    svc = struct.unpack('>H', pkt[2:4])[0]; body = pkt[6:]
    if svc == 0x0205:
        ctrl = ep(body[0:8], addr); data_ep = ep(body[8:16], addr)
        log('CONNECT_REQUEST ctrl=%s data=%s' % (ctrl, data_ep))
        resp = bytes([CH, 0]) + bytes([8, 1]) + socket.inet_aton('127.0.0.1') + struct.pack('>H', PORT) + bytes([4, 4, 0x11, 0xFA])
        s.sendto(hdr(0x0206, resp), ctrl)
    elif svc == 0x0207:
        log('CONNECTIONSTATE_REQUEST ch=%d len=%d' % (body[0], len(pkt)))
        s.sendto(hdr(0x0208, bytes([body[0], 0])), ep(body[2:10], addr))
    elif svc == 0x0209:
        # like a real KNX IP interface: a DISCONNECT_REQUEST of the wrong length (not 16 bytes) is ignored
        if len(pkt) != 16 or struct.unpack('>H', pkt[4:6])[0] != len(pkt):
            log('DISCONNECT_REQUEST ignored: wrong length %d (must be 16)' % len(pkt)); continue
        log('DISCONNECT_REQUEST ok ch=%d' % body[0]); s.sendto(hdr(0x020A, bytes([body[0], 0])), ep(body[2:10], addr))
    elif svc == 0x0420:
        seq = body[2]; cemi = body[4:]
        s.sendto(hdr(0x0421, bytes([4, CH, seq, 0])), data_ep or addr)
        if cemi[0] != 0x11: continue
        al = cemi[1]; f = cemi[2 + al:]
        if not f[1] & 0x80:                                  # individual destination: point-to-point
            src = struct.unpack('>H', f[2:4])[0]; dsti = struct.unpack('>H', f[4:6])[0]
            log('TUNNELLING_REQUEST seq=%d P2P %s -> %s tpdu=%s' % (seq, ia(src), ia(dsti), f[7:].hex()))
            tunnel(bytes([0x2E]) + cemi[1:])                 # L_Data.con
            if dsti == DEV: device(src, bytes(f[7:]))
            continue
        dst = struct.unpack('>H', f[4:6])[0]; apci = ((f[7] & 3) << 8) | f[8]
        kind = {0: 'READ', 0x40: 'RESPONSE'}.get(apci & 0x3c0, 'WRITE')
        log('TUNNELLING_REQUEST seq=%d %s %s data=%s' % (seq, kind, ga(dst), f[8:40].hex()))
        tunnel(bytes([0x2E]) + cemi[1:])                     # L_Data.con
        if kind == 'WRITE' and len(pkt) > 64:                 # long frame: echo it back from the bus (L_Data.ind)
            tunnel(bytes([0x29]) + cemi[1:]); log('  -> long frame echoed, %d bytes' % len(pkt))
        if kind == 'READ':
            ind = bytes([0x29, 0, 0xBC, 0xE0, 0x11, 0x01]) + struct.pack('>H', dst) + bytes([1, 0x00, 0x41])
            tunnel(ind); log('  -> GroupValueResponse %s = 1' % ga(dst))
    elif svc == 0x0421:
        pass
    else:
        log('unhandled service 0x%04x' % svc)
