# Changes

## eibnetmux_light 1.1.0 (2026-11-20)
Improvements and cuts from the second review. No change in options; log message numbers changed.

Tunnel to the KNX IP interface:
- Heartbeat failure detection: the result of the CONNECTIONSTATE_REQUEST is used. Without an answer after 3
  tries (5 s each) the tunnel is closed (DISCONNECT_REQUEST) and re-established at once. A dead interface is
  noticed within about 75 s (before: three 60 s heartbeat intervals, about 3.4 minutes). The heartbeat no longer
  shares its miss counter with the forwarder's resend counter (an ACK reset the heartbeat count, missed
  heartbeats made the forwarder give up early).
- Fast reconnect: the tunnel state is checked every second, so after a DISCONNECT_REQUEST from the interface,
  a heartbeat response with an error status or a forwarder give-up the tunnel is re-established within about
  1 s (before: up to 60 s).
- ACK timeout 1 s (KNXnet/IP spec) for frames to the interface (before: 5 s), so a lost UDP acknowledgement
  delays a frame by 1 s. CONNECT_RESPONSE: 10 s; heartbeat response: 5 s; local clients (openHAB, ETS): 5 s as
  before. The timeouts use sub-second times (before: whole seconds of the wall clock).
- Packets to the two tunnel sockets are only accepted from the interface's address. Before, any host on the
  LAN could inject TUNNELLING_REQUESTs (passed to all clients as bus frames) or close the tunnel with a
  DISCONNECT_REQUEST.
- The tunnel going up and down is logged at notice level, with the reason: `Tunnel to <ip> established
  (channel n, address a.b.c)`, `Tunnel to <ip> closed: no heartbeat response | disconnect request from the
  interface | heartbeat response with error status | no acknowledgement | shutdown`. Before, "established" was
  only logged at info level, and only a heartbeat failure was logged (critical).

KNXnet/IP server:
- DISCONNECT_REQUESTs to clients (shutdown, 3 unacknowledged frames, idle channel) go to the client's control
  endpoint (before: its data endpoint). Calimero/openHAB ignored them there and only noticed the restart when its
  heartbeat failed; with the default `autoReconnectPeriod=60` openHAB was offline for about 1:45 after a
  restart of eibnetmux_light.
- Client channels without a CONNECTIONSTATE_REQUEST for 120 s are closed (DISCONNECT_REQUEST) by a sweep every
  10 s. Before, they were only cleared at the next CONNECT_REQUEST, and frames were still queued and resent to
  them until the forwarder gave up.
- The device information DIB carries the MAC address of the interface that owns the server's source address
  (getifaddrs). Before, the MAC of `eth0`, or 00:00:00:00:00:00 on hosts whose interface has another name.

Build:
- Hardening by default: `-D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE`, `-pie -Wl,-z,relro,-z,now`
  (`make HARDEN= HARDEN_LDFLAGS=` for a plain build). Warnings: `-Wall -Wextra -Wno-unused-parameter
  -Wformat=2`; the build has no warnings.

Removed (no change in behaviour; 7110 -> 6340 source lines):
- 103 unused macros and about 15 unused types in the headers (unused service, error, PID, cEMI and T/A-PDU codes, the
  old frame structures), declarations without a definition, `eibCemiExtract()`, the commented routing code.
- `init_network()` and the host name lookup at start-up: the address was only logged (at verbose level), and a
  host name without a DNS entry was a fatal start-up error. Write-only globals and settings (run mode, start-up
  time, host name, system name, server and connection type selection), unused shutdown callbacks and message
  types, `util.h`.
- The per-thread signal masks (the threads inherit the mask of `main`), unused pthcompat API (`pth_attr_of`,
  priorities, the joinable attribute, `pth_recvfrom_ev`, the try-only and event parameters of
  `pth_mutex_acquire`, message ports).
- One tunnel slot instead of four (only the first was ever used), `EIBnetClientGetConnectionById()` and unused
  connection fields; one receiver function for both tunnel sockets instead of two copies.
- The client branches of the device management, SEARCH and DESCRIPTION handlers (the client only opens
  tunnelling connections). SEARCH/DESCRIPTION responses are built in stack buffers (before: five allocations per
  request).
- Unreachable `EAGAIN` and `len >= 0` branches in the receivers; `reallocMemory()`; commented-out code and old
  "to check" notes. Hex dumps of frames are only built when tracing (before: for every frame).
- `-A` prints a one-line warning (was six lines). `queueGetHead()` and friends take the queue module type they
  are called with (`-Wenum-conversion`).

Tests: new `test/tunnel_check.sh` / `test/tunnel_probe.py` (source address check, 1 s ACK timeout, reconnect
after a DISCONNECT_REQUEST, heartbeat failure ~75 s, idle client channel closed after 120 s, notice lines; part
of `light_suite.sh`); `shutdown_check.sh` uses separate control and data endpoints and expects the
DISCONNECT_REQUEST on the control endpoint; `reconnect_test.sh` for the new log text.

## eibnetmux_light 1.0.1 (2026-11-20)
Bug fixes only, from a second review of the code (fuzzing with AddressSanitizer included). The fixes for the
first four items also apply to eibnetmux 2.0.14 (fixed in 2.0.15).

Fixed:
- Server clients on channel 8 and above never got frames from the bus (L_Data.ind): the queue cleared bits
  8..31 of the 32-bit channel mask (`& 0xfe` instead of clearing bit 0 only). Only visible with more than 7
  simultaneous connections. Inherited from eibnetmux 2.0.3. Channel mask shifts are now done in the mask type.
- Packets that are too short for their service type are discarded (minimum length per service). A
  TUNNELLING_REQUEST of 11..19 bytes on an open channel used to write past the end of a heap buffer (when
  converted to L_Data.con/L_Data.ind); malformed L_Data frames (length field larger than the frame) and
  connection headers of a length other than 4 are discarded without acknowledgement.
- CONNECT_REQUEST: the HPAI and CRI length fields from the network were used as offsets without checks (heap
  over-read). Both HPAIs must now be 8 bytes and the CRI must fit; otherwise the request is discarded.
- Frames longer than 64 bytes were truncated by the receive buffer and dropped without acknowledgement (long
  frames, e.g. from ETS or KNX Data Secure; the KNX IP interface then repeats the frame and drops the tunnel).
  The buffer is now 512 bytes.
- An unknown connection type in CONNECT_REQUEST established a connection; it is now refused with
  E_CONNECTION_TYPE.
- Error responses to CONNECT_REQUEST carry only channel id and status (8 bytes), as specified; before, 2 bytes
  of uninitialised memory were sent along. A DISCONNECT_REQUEST for an unknown channel is answered with
  E_CONNECTION_ID (before: E_NO_ERROR).
- Fatal errors now end the process with exit status 1 (before: 0, so systemd's `Restart=on-failure` did not
  restart it). If the KNXnet/IP server port cannot be bound, the process exits (before, it kept running with
  the tunnel but without a server). A missing route to the KNX IP interface (e.g. at boot) is no longer fatal:
  the connection is retried as after any other connect failure.
- Missing arguments in log messages of error paths (out of memory, socket and thread creation errors) and
  wrong format types in debug messages.
- The tunnel client allocated a new mutex and condition for every (re)connect without freeing the old ones
  (memory grew by about 70 bytes per reconnect), and freed them at shutdown while a thread could still wait on
  them. They are now set up once.
- When a frame was not acknowledged after 3 attempts, the connection was dropped silently: the KNX IP interface
  (or the server client) was not told and kept the tunnel for up to 120 s. A DISCONNECT_REQUEST is now sent
  and a warning is logged.
- The device information DIB reported the device to be in programming mode.
- The netlink socket used to find the source address leaked on errors, and the route attributes were parsed
  past the end of the attribute list.

Tests: `test/robust_check.sh` (in `light_suite.sh`): 10 clients (indications on channels >= 8), 100-byte frames
in both directions, short and malformed packets, a 3000-packet fuzz run, and the exit status when the server port
is in use. `test/fake_knx_gateway.py` echoes long group writes back from the bus.

## eibnetmux_light 1.0.0 (2026-11-20)
First release of eibnetmux_light (<https://github.com/Hatleskog/eibnetmux_light>), cut down from the eibnetmux
2.0.13 fork below to the KNXnet/IP client and server.

Removed:
- the native eibnetmux protocol server (`-t` TCP 4390, `-u` Unix socket, `-c` maximum socket clients), the client library `libeibnetmux`,
  the client samples, the PHP client, webmon, pkg-config file and doxygen documentation;
- the eibd-protocol server (`-e`);
- the security file (`-S`), its parser, `eibnetmux_security(5)` and the reload signals SIGHUP/SIGUSR1 (now
  ignored); there is no access control;
- `-d` (daemon), `-p` (pid file), `-i` / `-g` (user, group), `-r` / `-R` (ring buffer) and the SIGUSR2 dump
  (SIGUSR2 is ignored); `--log_dest=file:` and `udp:`;
- the `trace-socket` and `trace-eibd` log levels; the never-used client suspend logic; unused helpers
  (`WITH_MEMORY`, `WITH_BUSMONITOR`, `WITH_AUTHENTICATION`, `knx_group`, `AppendBytes`, unused Pth wrappers);
- autotools (`configure.in`, `Makefile.am`), `INSTALL`, the old `Changelog`, `docs/TECHNICAL.md` and
  `contrib/eibnetmux.logrotate`.

Changed:
- The KNXnet/IP server always runs; `-s` only sets its address (`-s` alone still works). Defaults:
  `--log_level=warning`, `--log_dest=stderr`.
- Name and version: `-V` prints `eibnetmux_light 1.0.0`; the start-up and shutdown are logged at the new
  notice level (`NTC`, shown unless the level is `none`); the device information DIB in SEARCH and DESCRIPTION
  responses carries the friendly name `eibnetmux_light 1.0.0` (before: `eibnetmux 2.0.13`).
- A bus monitor tunnel request is refused with `E_CONNECTION_TYPE` (as in eibnetmux built without
  `--enable-busmonitor`).
- Plain `Makefile` (`all`, `install`, `uninstall`, `clean`, `test`, `tsan`, `dist`; `PREFIX`, `DESTDIR`);
  sources in `src/`, man page `man/eibnetmux_light.8`, unit `contrib/eibnetmux_light.service` (`DynamicUser=yes`,
  no capabilities, address families restricted).

Fixed:
- A receive buffer leaked for every TUNNELLING_REQUEST on a server tunnel channel whose cEMI message is neither
  L_Data.req nor L_Data.ind (for example M_PropRead.req from ETS): about 80 bytes per frame. The buffer is now
  reused. `test/leak_check.sh` sends 10000 such frames and checks that the RSS stays flat.
- DISCONNECT_REQUEST was 6 bytes too long (22 instead of 16; the header was counted twice), both to the KNX IP
  interface at shutdown and to the clients when the server shuts down. KNX IP interfaces ignore such a request,
  so the tunnel stayed allocated in the interface until its 120 s timeout; with all its tunnels in use a quick
  restart got E_NO_MORE_CONNECTIONS (status 0x24) for up to two minutes. Inherited from eibnetmux 2.0.3; found
  during the first deployment. `test/fake_knx_gateway.py` now ignores a DISCONNECT_REQUEST of the wrong length,
  and `test/shutdown_check.sh` checks both directions.
- The connection id roll-over (after 2^32 connections) no longer uses a broken helper.

Tests: `test/light_suite.sh` (also `make test`), `test/reconnect_test.sh`, `test/leak_check.sh`,
`test/dib_probe.py`, `test/shutdown_check.sh`; `test/options_check.sh` rewritten for the new options.

# eibnetmux fork history (2.0.4 - 2.0.13)

The entries below describe the eibnetmux fork that eibnetmux_light comes from. Many of the features they
mention (client library, samples, security file, eibd server, ...) are not part of eibnetmux_light. Item
numbers such as "(item 13)" refer to `docs/TECHNICAL.md`, which is in the git history (removed in 1.0.0).
The fork starts from eibnetmux 2.0.3 (Urs Zurbuchen; copyright 2006-2009, released on SourceForge in 2012).

## 2.0.13
- `-i` / `--user` and `-g` / `--group` (item 16): an unknown user or group name is an error. eibnetmux prints
  `Unknown user 'name' for -i/--user` (or `Unknown group ...`) and the usage and exits with status 255 while
  parsing the command line, before any server port is opened. Before, the name was silently ignored and
  eibnetmux kept running as root. A value that is neither a known name nor a plain number (for example `12abc`,
  which used to be read as 12) is also an error. Numeric ids work as before. Without `-i` / `-g` nothing
  changes: eibnetmux keeps the user and group it was started with (root under the systemd unit).
- Client samples (item 16): the command-line clients `eibread`, `eibcommand`, `eibmultiread`, `eibtrace`,
  `eibstatus`, `readmemory`, `writememory` and `resetdevice` (eibnetmuxclientsamples 1.7.1 by Urs Zurbuchen,
  with the build fixes of the unofficial 1.7.2) are now in `client_samples/`. They are built with eibnetmux
  against the in-tree `libeibnetmux` and installed to `$(bindir)`; `./configure --disable-samples` leaves
  them out. `pth_search.c` (GNU Pth only, never built) is not included.
- Build (item 16): `--enable-php` installs `eibnetmux.php` to `--with-php-dir=DIR` (default `DATADIR/php`) and
  honours `DESTDIR`; before, the directory was found by grepping PHP's include path for `php5`, which comes out
  empty on any current PHP, so the file was installed as `$(prefix)/eibnetmux.php`. `--enable-php` without PHP in
  `PATH` now warns instead of being ignored. `libeibnetmux.pc` uses the configured `libdir` and `includedir`
  (before, always `$(prefix)/lib`, wrong with `--libdir`, for example on multiarch). Removed: the dead
  PolarSSL block and `--disable-authentication` from configure, `m4_macros/polarssl.m4`, `@LIBPOLARSSL@`, `-O0`
  in the daemon's compiler flags (overridden by `-O2` anyway), and the doxygen run now uses
  `--with-doxygen=FILE` and works in out-of-tree builds.
- `enmx_mgmt_getaccessblock()` and `enmx_mgmt_setaccessblock()` are declared in `<eibnetmux/enmx_lib.h>` (the
  library exported them, but the header did not declare them). The library's interface is unchanged
  (`libeibnetmux.so.2.0.0`, the two fixes below change behaviour only).
- `enmx_errormessage()`: a missing comma in the message table (since 2.0.3 upstream) joined the texts for
  `ENMX_E_RESOURCE` (-19) and `ENMX_E_NO_CONNECTION` (-20), so every code from -19 on got the text of the next
  code and -26 (`ENMX_E_L7_MASK`) read past the end of the table. Fixed; the bound now follows the table size.
  `eibstatus` ends that error message with a newline.
- Client library: when eibnetmux refuses a TCP client (a `[clients]` rule in the security file), the program
  was killed by `SIGPIPE` (exit status 141, no message) in `enmx_open()` / `enmx_close()`. The library now sends
  with `MSG_NOSIGNAL`, so `enmx_open()` returns `ENMX_E_REGISTER_CLIENT` and the samples print
  `Connect to eibnetmux failed: Unable to register client identifier`. `enmx_close()` also no longer loops
  forever when the connection is already gone and `SIGPIPE` is ignored.
- Deleted: the old plain-text `README` (replaced by README.md), the empty `ToDo` and `eibnetmux/BUGS`, the
  stale `eibnetmux/TODO` and `client_lib/TODO`, the authentication helpers `hasher.c` and `dhm_genprime.c`
  and their man pages `eibnetmux_hash(1)` and `eibnetmux_dhm(1)` (never built since 2.0.4). `Changelog` now
  points to this file for 2.0.4 and later.
- Documentation: `INSTALL` rewritten (requirements, tarball and git builds, every configure option, the PHP
  library as legacy). README.md: the security example lets openHAB on the same host in (`[eibnetip]` rule for
  127.0.0.1; before, a local openHAB was dropped once that section had rules), tunnel connect/disconnect listed
  among the `admin` commands, `eibstatus` instead of `eibnetmux_status`, the ring buffer is written at shutdown
  only with `--enable-memory`, the client libraries use TCP only, client samples, PHP library and webmon
  sections. Man pages: `eibnetmux(1)` (`-i`/`-g`, ring buffer, `SIGUSR2` writes `pth_state.dmp`, the EIBD list
  with `EIB_RESET_CONNECTION`, FILES, SEE ALSO), `eibnetmux_security(5)` (EXAMPLE), and the library pages: include
  `<eibnetmux/enmx_lib.h>`, no GNU Pth, `enmx_auth(3)` says it is not supported, the management pages are written
  (`ENMX_E_UNAUTHORISED` without `admin`, access block values 0-3), `ENMX_E_` error names, the broken
  `enmx_getgroup(3)` link fixed, new `enmx_mgmt_close_session(3)`. TECHNICAL.md, the PHP `authenticate()`
  comment ("not supported, do not call") and the doxygen main page corrected.
- webmon (`webmon/`) is marked unmaintained, with a README and a security warning: it can disconnect eibnetmux
  from the KNX bus, so it needs `-S` with an `admin` rule for the web server only. Its code is unchanged.
- `contrib/eibnetmux.logrotate`: the `create` line (ignored together with `copytruncate`) is removed.
- Tests: `test/options_check.sh` checks `-i` / `-g` (names, numbers, unknown names, start-up stops before the
  servers).

## 2.0.12
- Named log levels (item 15): `--log_level` and `--ring_level` accept `fatal`, `critical`, `error`, `warning`,
  `info`, `verbose`, `debug` and `trace` (that level and everything more severe), the single trace categories
  `trace-client`, `trace-server`, `trace-socket` and `trace-eibd`, and `none`. Names are case-insensitive and can
  be combined with `,` (`--log_level=warning,trace-server`). Numbers work as before (`60` = `warning`). An unknown
  name prints an error and the usage and exits with status 255.
- `-h` / `--help` prints the usage and exits 0.
- `-A` / `--address` works: valid addresses were rejected, and on Linux the option had no effect. The address is
  now used in all KNXnet/IP packets; an invalid address is an error.
- Usage text and man pages corrected: `-T` removed (it never existed), `-e` is TCP port 6720, `-c` /
  `--maxsocketclients` (default 20), `-Q` and `-V` documented, how optional arguments are attached, the log level
  names, a SIGNALS section; `eibnetmux_security(5)` rewritten.
- Security file (`-S`, item 15): a rule with a missing or invalid mask (including CIDR such as `/24`), address or
  type, and `maxauth: allow`, crashed eibnetmux. Now a rule without a mask matches the single address, an invalid
  line makes the whole file invalid (start-up fails; a reload keeps the current rules), `maxauth` accepts
  `allow`, and lines in the removed `[users]`, `[authorisations]` and `[dhm]` sections get a clear warning.
- Security file default deny (item 15): once a section has a rule, a client that matches no rule is treated like
  `deny`. In `[eibnetip]` its requests are dropped (no CONNECT_RESPONSE, no tunnel, no bus traffic; before, it
  could connect and receive all bus traffic and only its frames were refused); in `[eibd]` and `[clients]` its
  connection is closed (before, `[clients]` gave it full access and `[eibd]` accepted it). A missing or empty
  section stays open. The "end every section with `deny: 0.0.0.0 / 0.0.0.0`" workaround is no longer needed.
- The Unix socket server (`-u`) is checked against `[clients]` as if the client were 127.0.0.1 (before, it was
  not checked).
- `SIGHUP` reloads the security file, like `SIGUSR1` (which still works); before, `SIGHUP` terminated eibnetmux.
  `contrib/eibnetmux.service` has `ExecReload=/bin/kill -HUP $MAINPID`, so `systemctl reload eibnetmux` works.
- A reload replaces the rules completely: `maxauth` is reset when the line is removed (before, the old value was
  kept), and the default follows the new file (empty section open, section with rules denies unmatched clients).
  Existing connections that the new rules deny are closed (KNXnet/IP: DISCONNECT_REQUEST to the client; eibd,
  TCP, Unix: the connection is closed). A reload without `-S` is logged and ignored (before, it read a NULL path).
- New `[clients]` type `admin` (item 15): the management commands of the TCP/Unix protocol (status, client list,
  get/set log level, get/set `maxauth`, close a connection) need an `admin` rule once `[clients]` has rules;
  `allow` clients get `E_UNAUTHORISED` (`ENMX_E_UNAUTHORISED` in the C library) and stay connected. Before,
  every accepted client could use them. Without `-S` or with an empty `[clients]` nothing changes. Checked per
  command, so a reload applies at once. **Upgrade note:** add `admin: <address>` for hosts that run
  `eibstatus` or change the log level.
- eibd connections get the new rights on reload (for example `write` -> `read`, logged as `rights changed`);
  before, they kept their rights until they reconnected.
- `maxauth: deny` refuses every client of that server like `deny` (KNXnet/IP: no CONNECT_RESPONSE; eibd: the
  connection is closed); before, clients were accepted and only their frames were refused.
- KNXnet/IP device management connections need `allow` (after `maxauth`); `write` / `read` clients get the
  CONNECT_RESPONSE status 0x22 (E_CONNECTION_TYPE), a reload closes connections that lose `allow`, and frames of
  a connection without `allow` are discarded. Before, any accepted client could open one.
- The Unix socket log lines no longer show a `:0` port (`Blocked request from the unix socket (as 127.0.0.1, rule
  2)`).
- `contrib/eibnetmux.service` uses `--log_level=warning`. **Upgrade note:** versions before 2.0.12 read a level
  name as 0 and log nothing, so keep `--log_level=60` until the new binary is installed.
- New tests: `test/options_check.sh`, `test/security_check.sh` (with `sec_check.py`, `tcp_check.py`,
  `sec_live.py` and `sec_extra.py`; prints `RESULT: PASS` or `FAIL`), `test/address_check.sh`, `test/sighup_check.sh`.

## 2.0.11
- Strict KNXnet/IP handling is now the only behaviour. The option `-X` / `--strict_eibnet`, the
  `strict_eibnet` configuration field and the 2.0.3 code paths are removed (item 7):
  - one unacknowledged frame per connection, sent in queue order;
  - a repeated tunnelling request (same sequence number, because the ACK was lost) is acknowledged again but
    not forwarded a second time;
  - out-of-sequence or wrong-channel tunnelling requests are discarded without acknowledgement.
- **Upgrade note:** `-X` is now an unknown option. eibnetmux prints the usage and exits with status 255, so remove
  `-X` from your systemd unit or init script before upgrading.

## 2.0.10
- Forwarder wake-ups (item 14): the EIBnet/IP server, socket server and EIBD forwarders shared one condition
  variable, and a notification sent while a forwarder was busy was lost. The frame then waited for the next timed
  wake-up (up to 5 s; often at debug log level). Every forwarder now has its own condition plus a sticky pending
  flag that is checked under the mutex before waiting (`queueNotify()` / `queueWait()`).
- Transport connections (item 14):
  - a T_Connect to a device that another client holds a transport connection to is rejected at once with a
    T_Disconnect from the device to the tunnel address (plus the positive L_DATA_CON), instead of taking the
    device over;
  - an owner is released after 6 s without traffic (the KNX transport layer connection timeout; was 15 s);
  - the owner table grows as needed (was 32 entries);
  - rejected and dropped connection-oriented frames are logged as warnings (`Transport connection: ...`), at most
    10 per 60 s plus a summary line.
- New test `test/fwd_latency.py`; `test/tc_owner_check.py` and `test/owner_check.py` extended.

## 2.0.9
- Transport connection ownership in the EIBnet/IP and socket servers (item 13). All local clients share the
  tunnel's individual address. A client's T_Connect to device D makes it the owner of D:
  - connection-oriented frames (T_Connect, T_Disconnect, T_Data_Connected, T_ACK, T_NAK) from D to the tunnel
    address go only to the owner;
  - connection-oriented frames from a client are no longer copied to the other clients;
  - frames to an owned device from another client, and to the tunnel address itself, are not forwarded (the
    sender still gets its L_DATA_CON);
  - the owner is forgotten on T_Disconnect, when its connection closes, or after a timeout without traffic.
- Fixes ETS downloads that failed with "device could not be found" or "authentication failed" because another
  client (openHAB/Calimero) answered ETS's session frames with T_Disconnect. Group, broadcast and
  connectionless individual frames are unchanged.
- New test `test/tc_owner_check.py`.

## 2.0.8
- Channel owner check in the EIBnet/IP server (item 12): frames for an existing channel are only accepted from
  the client that owns it (UDP source = one of its control/data endpoints or the source of its CONNECT_REQUEST;
  in NAT mode the routed-back source).
  - CONNECTIONSTATE_REQUEST from anyone else: E_CONNECTION_ID (0x21);
  - DISCONNECT_REQUEST from anyone else: E_CONNECTION_ID, the channel stays open;
  - TUNNELLING and device management frames from anyone else: discarded (debug log line).
- Fixes a client that kept heartbeating a channel id from before an eibnetmux restart being answered E_NO_ERROR
  on another client's channel, so it never reconnected.
- New test `test/owner_check.py`.

## 2.0.7
- cEMI device management for DEVICE_MGMT connections, KNX 03.06.03 / 03.08.03 (item 11):
  - M_PropRead.req is answered with an M_PropRead.con that echoes IOT/OI/PID/NoE/SIX plus the value, or a
    negative con (NoE 0 + cEMI error code); M_PropWrite.req gets an M_PropWrite.con; M_Reset.req is ignored;
  - the con uses the connection's own outbound sequence counter, is sent without blocking the receiver thread,
    and is repeated once after 10 s without an ack; repeated requests are acked again but not processed.
- Fixes ETS connection tests that took about 13 s (the old code sent one hardcoded con with an uninitialised
  sequence counter and waited for its ack inside the receiver thread).
- Device management connections no longer get bus TUNNELLING_REQUESTs (they shared and advanced the
  connection's outbound sequence counter).
- New test `test/mgmt_probe.py`.

## 2.0.6
- NAT mode: a CONNECT_RESPONSE to a request with route-back HPAIs (0.0.0.0 and/or port 0) carries the route-back
  data endpoint 0.0.0.0:0, as KNX IP interfaces do (item 9). ETS 6 with "NAT" ticked stalled when it got the real
  address.

## 2.0.5
- KNXnet/IP NAT mode ("route back") in the EIBnet/IP server (item 9): an HPAI with IP 0.0.0.0 and/or port 0 in
  SEARCH, DESCRIPTION, CONNECT, CONNECTIONSTATE and DISCONNECT requests is replaced by the sender's address and
  port. ETS with "NAT" ticked and Calimero/openHAB with `useNAT=true` can connect.

## 2.0.4
First release of this fork: builds and runs on current Debian-based systems without external libraries.
- GNU Pth replaced by POSIX threads through a compatibility layer (`eibnetmux/pthcompat.c`) that keeps Pth's
  cooperative semantics (item 1); the C client library uses a header-only variant (item 3).
- zLogger replaced by a built-in logger with the same destinations, level masks and ring buffer (item 4).
- PolarSSL dropped; client authentication stays disabled, as in every build without PolarSSL (item 5).
- Autotools updated for autoconf 2.71+ / automake 1.16+, `-Werror` dropped, aarch64 recognised (item 8).
- Bug fixes (item 6): unaligned writes into packed structs, a crash without `/etc/protocols`, the TCP and Unix
  socket servers both starting the bus forwarder, a double close of client slots, channel ids from the network
  range-checked.
- New optional `-X` / `--strict_eibnet` (item 7; default off = 2.0.3 behaviour; made permanent in 2.0.11): on the
  EIBnet/IP server and on the tunnel to the KNX interface, at most one unacknowledged frame per connection, in
  queue order, so an acknowledgement that arrives while the queue is walked can no longer let a newer frame
  overtake an older one; repeated requests acknowledged but not forwarded twice; out-of-sequence requests
  discarded without acknowledgement.
- New `--log_dest=stderr` for systemd.
- Thread names truncated to the kernel limit of 15 characters.
