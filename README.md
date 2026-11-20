# eibnetmux_light

eibnetmux_light is a small KNXnet/IP tunnelling multiplexer for Linux. It holds **one** tunnelling connection
to a KNX IP interface and offers a KNXnet/IP tunnelling server (UDP 3671) to many clients at the same time,
for example ETS and openHAB. This helps with KNX IP interfaces that accept only one or a few tunnelling
connections.

Repository: <https://github.com/Hatleskog/eibnetmux_light> · Version: **1.1.0** · License: GPL-2.0-or-later
([COPYING](COPYING))

It is a trimmed-down version of the eibnetmux 2.0.13 fork, which goes back to **eibnetmux 2.0.3** by
**Urs Zurbuchen** (2006–2009, <https://sourceforge.net/projects/eibnetmux/>). Only the KNXnet/IP parts are
kept: the client to the KNX IP interface and the KNXnet/IP server. See [What was removed](#what-was-removed).

> **No access control.** Anyone who can reach UDP 3671 on the host can read and write group addresses and
> program KNX devices. Run eibnetmux_light on a trusted network only, bind it to a specific address with
> `-s`, or filter UDP 3671 with a firewall.

## Features
- One tunnelling connection to the KNX IP interface (link layer), with a heartbeat every 60 s. If a heartbeat
  gets no answer (3 tries, 5 s each), or the interface closes the tunnel, it is re-established at once (then
  every 10 s, after 6 tries every 60 s): a dead interface is noticed within about 75 s. Packets to the tunnel
  ports from other addresses than the interface's are ignored. Frames to the interface are repeated after 1 s
  without TUNNELLING_ACK.
- KNXnet/IP server for up to 31 clients: SEARCH (also on multicast 224.0.23.12) and DESCRIPTION, tunnelling
  connections and device management connections. The device information DIB carries the friendly name
  `eibnetmux_light 1.1.0`.
- NAT mode ("route back", HPAI 0.0.0.0:0), for ETS in a VM with NAT networking or openHAB with `useNAT=true`.
- Strict KNXnet/IP sequence handling: one unacknowledged frame per connection, repeated frames acknowledged
  but not forwarded twice, resend after 5 s without TUNNELLING_ACK. A client that has not sent a
  CONNECTIONSTATE_REQUEST for 120 s gets a DISCONNECT_REQUEST and its slot is freed.
- Every client gets an L_Data.con for its frames right away; group telegrams from one client are passed on to
  the other clients as L_Data.ind.
- Transport connection ownership: point-to-point sessions (ETS programming a device) are kept away from the
  other clients. A device holds one transport connection at a time; a second client's T_Connect to it gets a
  T_Disconnect. An owner is forgotten after 6 s without traffic, or at once when its connection closes.
- Device management connection to the multiplexer itself (ETS connection test): read-only properties of the
  device, cEMI server and KNXnet/IP parameter objects (including the tunnel's individual address).
- Warnings about rejected or dropped transport connection frames are rate-limited (10 per minute, then one
  summary line), so a misbehaving client cannot flood the log.
- Logging to syslog or stderr (systemd journal). SIGTERM or SIGINT: clean shutdown, the tunnel to the
  interface is disconnected.

Limits (unchanged from eibnetmux): all clients share the individual address of the single upstream tunnel;
only link-layer tunnelling (no bus monitor, raw tunnelling, routing, KNXnet/IP Secure or tunnelling over TCP);
the L_Data.con from the real interface is not passed on.

## Build and install
Requirements: a C compiler, `make` and the C library headers (Debian/Raspberry Pi OS: `build-essential`).
No other libraries.

```sh
make                                   # ./eibnetmux_light
sudo make install                      # /usr/local/bin/eibnetmux_light, /usr/local/share/man/man8/eibnetmux_light.8
sudo make uninstall
make install PREFIX=/usr DESTDIR=/tmp/pkg   # packaging
make dist                              # eibnetmux_light-1.1.0.tar.gz
```

Other targets: `make test` (loopback test suite, needs python3, about 3 minutes), `make tsan`
(ThreadSanitizer build), `make clean`. `CC`, `CFLAGS`, `CPPFLAGS` and `LDFLAGS` are honoured.

## Usage
```
eibnetmux_light [options] hostname[:port]
```
`hostname[:port]` is the KNX IP interface (port 3671 if omitted).

| Option | |
|---|---|
| `-s`, `--eib_server[=[ip][:port]]` | address of the KNXnet/IP server, default `0.0.0.0:3671`. The server always runs; `-s` alone is accepted. Attach the argument: `-s192.168.1.5`, `--eib_server=:3672`. |
| `-l`, `--log_level=level` | `fatal`, `critical`, `error`, `warning` (default), `info`, `verbose`, `debug`, `trace` (that level and everything more severe), `trace-client`, `trace-server`, `none`; combine with `,`; numbers (bitmask) work too: `60` = `warning` |
| `-L`, `--log_dest=dest` | `stderr` (default) or `syslog:facility`, e.g. `syslog:daemon` |
| `-A`, `--address=ip` | own IP address put in the KNXnet/IP HPAIs, default: from the routing table |
| `-Q`, `--dump` | print the configuration and exit |
| `-V`, `--version` | print `eibnetmux_light 1.1.0` and exit |
| `-h`, `--help` | print the usage and exit |

The start-up and shutdown lines and the tunnel going up or down, with the reason (`NTC`), are logged at every
log level except `none`:
```
NTC - 2 - Main - eibnetmux_light 1.1.0 started - KNX IP interface 192.168.1.10:3671, KNXnet/IP server 0.0.0.0:3671
NTC - 14 - EIBnet/IP Client - Tunnel to 192.168.1.10 established (channel 1, address 1.1.250)
NTC - 10 - EIBnet/IP Client - Tunnel to 192.168.1.10 closed: no heartbeat response
```

### systemd
[contrib/eibnetmux_light.service](contrib/eibnetmux_light.service) runs eibnetmux_light with `DynamicUser=yes`,
no capabilities and only AF_INET, AF_NETLINK and AF_UNIX sockets. Edit the address of the KNX IP interface in
`ExecStart`, then:
```sh
sudo install -m 644 contrib/eibnetmux_light.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now eibnetmux_light
journalctl -u eibnetmux_light
```

### openHAB
openHAB on the same host (`things/knx.things`); only the bridge points to eibnetmux_light:
```
Bridge knx:ip:bridge "KNX via eibnetmux_light" [
    type="TUNNEL",
    ipAddress="127.0.0.1",          // or the address given to -s
    portNumber=3671,
    localIp="127.0.0.1",
    useNAT=false,
    readingPause=50,
    responseTimeout=10,
    readRetriesLimit=3,
    autoReconnectPeriod=60
] { }
```

`autoReconnectPeriod` is how long openHAB waits before it reconnects after the connection was closed, for
example when eibnetmux_light is restarted (it sends a DISCONNECT_REQUEST to every client). With 60 s the KNX
things are offline for about a minute after a restart; a lower value such as `autoReconnectPeriod=15`
shortens that. eibnetmux_light itself reconnects to the KNX IP interface within about a second.

### ETS
Discovery finds the interface as **eibnetmux_light 1.1.0**; or add a KNXnet/IP interface by hand with the
host's address, port 3671, tunnelling. NAT mode works. ETS programs bus devices through the tunnel; the
frames are passed through unchanged. ETS cannot change the multiplexer's own properties (such as the tunnel
address). An ETS session and openHAB share the tunnel address: keep openHAB from doing its own device
management (e.g. KNX things with `fetch=true`) while ETS programs, or pause the openHAB bridge for larger
downloads.

## What was removed
Compared with eibnetmux 2.0.13:
- the eibnetmux TCP/Unix socket protocol (`-t`, `-u`, `-c`), its client library `libeibnetmux`, the client samples
  (`eibread`, `eibcommand`, ...), the PHP client, webmon and the pkg-config file;
- the eibd-compatible server (`-e`);
- the security file (`-S`) and its reload signals (SIGHUP, SIGUSR1); eibnetmux_light has **no access control**;
- daemon mode (`-d`), pid file (`-p`), user/group switch (`-i`, `-g`: use systemd's `DynamicUser=` or `User=`);
- logging to `file:` and `udp:`, the debug ring buffer (`-r`, `-R`) and the SIGUSR2 dump;
- autotools (replaced by a plain Makefile), doxygen docs and the old man pages.

Port 4390 (TCP) is no longer used. eibnetmux 2.0.13 and eibnetmux_light can be installed side by side
(different binary, man page and unit names), but only one of them can use UDP 3671 at a time.

## Tests
Loopback only; nothing touches a KNX installation. `test/fake_knx_gateway.py` is a fake KNX IP interface
with a simulated device 1.1.10.
- `test/light_suite.sh <binary>` (`make test`): ETS-like + openHAB-like + vanishing client (`eibserver_test.sh`,
  also in NAT mode), transport connection ownership, channel owner, device management, sequence counters
  (`run_tc.sh`), forwarding latency (`run_lat.sh`), HPAI addresses (`address_check.sh`), command line
  (`options_check.sh`), memory (`leak_check.sh`), the DIB friendly name (`dib_check.sh`), the
  DISCONNECT_REQUEST at shutdown (`shutdown_check.sh`), malformed input, many clients and long frames
  (`robust_check.sh`), and the tunnel to the interface (`tunnel_check.sh`: source address check, 1 s ACK
  timeout, reconnect after a DISCONNECT_REQUEST, heartbeat failure, idle client channels).
- `test/reconnect_test.sh <binary>`: the KNX IP interface goes away and comes back (about 2 minutes).
- `test/ratelimit_check.py <port>`: warning rate limit (61 s).
- `test/knx_probe.py <port> [host]`, `test/dib_probe.py <port> [host]`: one-shot checks against a running
  instance (a group read; SEARCH and DESCRIPTION).

## Changelog
See [CHANGES.md](CHANGES.md).

### 1.1.0 (2026-11-20)
Cuts and improvements (details in CHANGES.md):
- the tunnel to the KNX IP interface: a heartbeat without answer closes it at once (a dead interface is
  noticed within ~75 s, before ~3.4 min); it is re-established within ~1 s after the interface closed it;
  1 s ACK timeout; packets from other addresses are ignored; tunnel up/down logged at notice level with the
  reason;
- server: client channels without heartbeat are closed after 120 s; DISCONNECT_REQUESTs go to the client's
  control endpoint (openHAB now reconnects after a restart); the DIB carries the MAC of the right interface;
- about 770 lines of unused code removed (7110 -> 6340 source lines); build hardening flags and `-Wextra -Wformat=2` by default;
- new test `test/tunnel_check.sh`.

### 1.0.1 (2026-11-20)
Bug fixes from a second code review (details in CHANGES.md):
- server clients on channel 8 and above got no frames from the bus (inherited from eibnetmux 2.0.3);
- short or malformed packets (TUNNELLING_REQUEST, CONNECT_REQUEST) could write or read past heap buffers: they
  are now checked and discarded;
- frames over 64 bytes were dropped (receive buffer now 512 bytes);
- unknown connection types are refused; error responses as specified; DIB no longer claims programming mode;
- fatal errors and a busy server port end the process with exit status 1, so systemd restarts it; a missing
  route at boot is retried instead of being fatal;
- after 3 unacknowledged attempts a DISCONNECT_REQUEST is sent (the interface no longer keeps the tunnel);
- a small leak per reconnect, a use-after-free at shutdown, log message arguments, a netlink socket leak.
- New test `test/robust_check.sh`.

### 1.0.0 (2026-11-20)
First release of eibnetmux_light, based on the eibnetmux 2.0.13 fork.
- Removed the native and eibd protocol servers, client library, samples, PHP, webmon, the security file,
  daemon/pid file/user switching, file/udp logging and the ring buffer (see above).
- The KNXnet/IP server always runs; `-s` only sets its address. Default log level `warning`, default log
  destination `stderr`.
- Fixed: a buffer leaked for every tunnelling request that is acknowledged but not forwarded (for example
  M_PropRead.req from ETS on a tunnel channel).
- Fixed: DISCONNECT_REQUEST had the wrong length, so KNX IP interfaces ignored it and kept the tunnel for up to
  120 s after a restart (inherited from eibnetmux 2.0.3).
- Name and version in `-V`, `-Q`, the start-up/shutdown log lines and the KNXnet/IP friendly name.
- Plain Makefile, new README, man page `eibnetmux_light(8)` and systemd unit.

## Credits
eibnetmux by Urs Zurbuchen (2006–2009). Fork and eibnetmux_light by Espen Hatleskog (2026). The full history,
from the unchanged 2.0.3 release on, is in this repository's git history.
