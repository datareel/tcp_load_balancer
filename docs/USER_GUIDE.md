# DRLB TCP load balancer 2.2.2 user guide

DataReel load balancer (DRLB) 2.2.2, `drlb_server`.
Copyright (c) 2016-2026 DataReel Software Development.
Online docs: https://datareel.com/info_drlb.php

## Contents

1. [Overview](#overview)
2. [Features](#features)
3. [Supported platforms](#supported-platforms)
4. [Conventions](#conventions)
5. [Installing from RPM](#installing-from-rpm)
6. [Building from source](#building-from-source)
7. [Upgrading from 2.2.1, 2.2.0, 2.0.1 and 2.0](#upgrading-from-221-220-201-and-20)
8. [Upgrading from 1.60 and 1.61](#upgrading-from-160-and-161)
9. [Quick start](#quick-start)
10. [TCP mode and SSL mode](#tcp-mode-and-ssl-mode)
11. [Running as a service](#running-as-a-service)
12. [Service security](#service-security)
13. [Firewall settings](#firewall-settings)
14. [Command line options](#command-line-options)
15. [Signals](#signals)
16. [Config file format](#config-file-format)
17. [Settings reference](#settings-reference)
18. [Listening port and nodes](#listening-port-and-nodes)
19. [Load balancing schemes](#load-balancing-schemes)
20. [Dead node retry](#dead-node-retry)
21. [Connection and thread limits](#connection-and-thread-limits)
22. [Buffers and caching](#buffers-and-caching)
23. [Timeouts](#timeouts)
24. [Throttling](#throttling)
25. [HTTP X-Forwarded-For forwarding](#http-x-forwarded-for-forwarding)
26. [Logging](#logging)
27. [Statistics](#statistics)
28. [TLS certificates and settings](#tls-certificates-and-settings)
29. [Port multiplexer](#port-multiplexer)
30. [How DRLB compares](#how-drlb-compares)
31. [Tuning](#tuning)
32. [Testing](#testing)
33. [Support](#support)

## Overview

`drlb_server` is a software TCP load balancer for Linux. It accepts TCP
connections on one port and relays each one to a back end server node.
It works with any TCP service. It protects back end servers from
having more clients than one server can handle, and it moves
connections away from nodes that are down.

With an `[SSLCONFIG]` section in its config file, the same program
terminates SSL/TLS on the front end (the DRLB SSL bridge). It can send
the decrypted traffic to plain HTTP back ends, or encrypt it again to
HTTPS back ends. Because the traffic is decrypted, the client address
can be added to HTTP requests with an `X-Forwarded-For` header.

Version 2.0 combines the 1.60/1.61 **load-balancer** (`drlb_server`) and
**ssl-bridge** (`drlb_ssl_server`) packages in one program. It is
written in C++17 with only the standard library, POSIX and OpenSSL.
[DESIGN.md](../DESIGN.md) describes how the code is organized.

DRLB is open source under the GNU General Public License version 3 or
later. It can be used freely by commercial, government and academic
institutions.

## Features

- **Round robin** (`LB_RR`): connections go to each node in turn.
- **Weighted** (`LB_WEIGHTED`): nodes with a higher weight get more
  connections.
- **Distributed** (`LB_DISTRIB`): each node gets a set percent of the
  connections.
- **Assigned** (`LB_ASSIGNED`): client addresses or host names are
  routed to set nodes by rules, with round robin, weighted or
  distributed fail over for everything else.
- **SSL/TLS**: TLS 1.2 and 1.3 on the front end, optional TLS with
  certificate checks to the back ends.
- **Dead node handling**: a node that refuses a connection is skipped
  for a while, and the connection goes to another node.
- **Throttling**: hold connections for a short time to protect back
  ends during load peaks.
- **Connection limits**: per server and per node.
- **HTTP forwarding**: add the client address in an `X-Forwarded-For`
  header.
- **Logging and statistics**: log and stats files with size based
  rotation.
- **Buffer overflow detection**: close clients that send more data at
  once than the application expects.
- **Port multiplexer** (2.2, `mode = MUX`): many local TCP and UDP
  ports carried over one TLS tunnel to a peer DRLB and delivered to
  their services, in both directions, with load balancing per channel.
- **systemd services** with a dedicated `drlb` user and sandboxing.

## Supported platforms

DRLB is built and tested on 64-bit Red Hat Enterprise Linux and RHEL
rebuilds such as Rocky Linux and AlmaLinux.

| Platform | Support |
|---|---|
| RHEL 10 | Supported |
| RHEL 9 | Supported |
| RHEL 8 | Only with NetworkManager and firewalld. The legacy network-scripts (ifcfg `network` service) and the iptables services are not supported. |
| RHEL 7 and earlier | Not supported |

The RPM is built for each release (`el8`, `el9`, `el10`). On every
release the services run `/usr/libexec/drlb/drlb_platform_check`
before the server starts. On RHEL 8 it checks that NetworkManager and
firewalld are running and that the legacy `network` service is not
enabled. Set `DRLB_SKIP_PLATFORM_CHECK=yes` in the service's
`/etc/sysconfig` file to skip the check.

DRLB uses IPv4 for the listening socket and the back end connections.

## Conventions

- Commands that start with `$` are run from a user account.
- Commands that start with `#` are run as root.
- `...` in a config example means settings left out for brevity.

## Installing from RPM

Build each RPM on the RHEL version it is for, or in a matching UBI
container, so the binary links with the right system libraries. The
build needs these packages:

```
# dnf -y install gcc-c++ make rpm-build openssl-devel
```

Build the RPM from the top of the source tree. The argument is the
target release:

```
$ cd rpm
$ ./make_rpm_package.sh rhel10      # or rhel9, rhel8
```

The RPM is copied to `~/rpmbuild/RPMS/x86_64`. Install it:

| Release | Command |
|---|---|
| RHEL 10 | `sudo dnf -y install ~/rpmbuild/RPMS/x86_64/drlb_server-2.2.2-1.el10.x86_64.rpm` |
| RHEL 9 | `sudo dnf -y install ~/rpmbuild/RPMS/x86_64/drlb_server-2.2.2-1.el9.x86_64.rpm` |
| RHEL 8, FIPS build | `sudo dnf -y install ~/rpmbuild/RPMS/x86_64/drlb_server-2.2.2-1.el8.x86_64.rpm` |
| RHEL 8, post-quantum TLS | `sudo dnf -y install ~/rpmbuild/RPMS/x86_64/drlb_server-openssl35-2.2.2-1.el8.x86_64.rpm` |

OpenSSL 3.5 or later is required on RHEL 9 and RHEL 10, which ship it.
RHEL 8 ships OpenSSL 1.1.1k and has two packages, the same model as
DRCM 1.49. Install one of them:

| RHEL 8 package | OpenSSL | TLS | Use it for |
|---|---|---|---|
| `drlb_server` | RHEL 8 system OpenSSL 1.1.1 (FIPS 140 validated by Red Hat) | classic only; groups, signature algorithms and ciphers from the system crypto policy | FIPS mode hosts; where `dnf upgrade` from 2.0 lands |
| `drlb_server-openssl35` | OpenSSL 3.5.9 LTS built in statically; no OpenSSL package, no EPEL, no rpath | post-quantum (hybrid ML-KEM, ML-DSA) | every host not in FIPS mode |

Build them with:

```
$ cd rpm
$ ./make_rpm_package.sh rhel8                 # drlb_server, FIPS build
$ ./build_openssl35.sh                        # static OpenSSL 3.5.9 in /opt/openssl-3.5
$ ./make_rpm_package.sh rhel8-openssl35       # drlb_server-openssl35
```

`build_openssl35.sh` downloads the OpenSSL 3.5.9 tarball and stops
unless its SHA-256 matches the pinned value (same script and version
as DRCM 1.49). It needs gcc, make, perl, perl-IPC-Cmd,
perl-Time-Piece and curl. `DESTDIR=/path` installs it without root
(then set `OPENSSL35_PREFIX=/path/opt/openssl-3.5`), and
`TARBALL_DIR=/path` uses a downloaded tarball. An OpenSSL security fix
means a new OpenSSL version in that script and a new
`drlb_server-openssl35` build.

`drlb_server-openssl35` provides `drlb_server` and conflicts with it.
Stop DRLB, then move a host between the two with `dnf swap`; the config,
keys and service state stay:

```
# dnf swap drlb_server ./drlb_server-openssl35-2.2.2-1.el8.x86_64.rpm
# dnf swap drlb_server-openssl35 ./drlb_server-2.2.2-1.el8.x86_64.rpm
```

Notes on the RHEL 8 packages:

- The FIPS build (`make FIPS_BUILD=1`) is the only build allowed on
  OpenSSL 1.1.1. It logs at start that post-quantum TLS is not
  available, and `ssl_groups` and `ssl_sigalgs` are ignored with a
  warning there: the system crypto policy decides. On a host with the
  LEGACY crypto policy that includes 3DES for TLS 1.2; use the DEFAULT
  or FIPS policy.
- The static OpenSSL 3.5 does not read `/etc/pki/tls/openssl.cnf`, so
  `drlb_server-openssl35` applies the system crypto policy itself: at
  start it reads `ssl_crypto_policy_file` (default
  `/etc/crypto-policies/back-ends/opensslcnf.config`, the OpenSSL back
  end of the active policy) and applies its `CipherString`,
  `Ciphersuites`, `MinProtocol`/`MaxProtocol` and `SignatureAlgorithms`
  lines, as the system OpenSSL does. Restart DRLB after
  `update-crypto-policies --set`. The policy can only make the protocol
  range stricter than DRLB's TLS 1.2 minimum, the `ssl_*` settings apply
  after it, and DRLB's hybrid ML-KEM groups stay on top. A missing or bad
  policy file stops the server; `ssl_crypto_policy_file = none` runs
  without the policy.
- `drlb_server-openssl35` refuses to run on a host in FIPS mode: its
  OpenSSL is not FIPS validated. Use `drlb_server` there.
- Backend certificate checks with no `ssl_backend_ca_list_file` also
  load `/etc/pki/tls/certs/ca-bundle.crt`, so the static OpenSSL still
  uses the RHEL trust store.

Every other build stops on OpenSSL headers older than 3.5, and
`drlb_server` stops at start on an older library. `make_rpm_package.sh`
checks each package's OpenSSL linkage and requirements, and sets the
RPM build host to `datareel-build` (`DRLB_BUILDHOST`).
`drlb_server --version` prints the OpenSSL it runs with (version,
system or static, FIPS build, FIPS mode). `make openssl-check` prints
the OpenSSL headers the build uses. `make OPENSSL_PKG=name` (pkg-config,
for example the EPEL `openssl3-devel`) is available for local builds;
no package is shipped that way.

`make_rpm_package.sh` takes an optional second argument, the scratch
build directory (default `/tmp/drlb_build_<user>`).

The RPM installs:

| Path | Contents |
|---|---|
| `/usr/sbin/drlb_server` | The server |
| `/usr/sbin/drlb_ssl_server` | Link to `drlb_server` |
| `/usr/lib/systemd/system/drlb_server.service` | All configs in the active configs list |
| `/usr/lib/systemd/system/drlb_server@.service` | One config per service |
| `/usr/lib/systemd/system/drlb_ssl_server.service` | The SSL bridge |
| `/usr/libexec/drlb/` | `drlb_server_ctl` and `drlb_platform_check` |
| `/etc/sysconfig/drlb_server`, `/etc/sysconfig/drlb_ssl_server` | Service settings |
| `/etc/drlb/active_configs.list` | Configs started by `drlb_server.service` |
| `/etc/drlb/http_rr_test.cfg` | Example round robin config |
| `/etc/drlb/ssl_bridge.cfg` | SSL bridge config |
| `/etc/drlb/ssl/private`, `/etc/drlb/ssl/certs` | Key and certificate directories |
| `/var/log/drlb` | Log and stats files, owned by `drlb` |
| `/usr/share/doc/drlb/` | This guide, README, release notes, `example_config.cfg` |
| `/usr/share/man/man8/` | `drlb_server(8)` and `drlb_ssl_server(8)` |

The RPM creates the `drlb` system user and group. On a new install the
services are not enabled.

Useful RPM commands:

```
$ rpm -qf /usr/sbin/drlb_server    # package that owns the file
$ rpm -ql drlb_server              # files
$ rpm -qc drlb_server              # config files
$ rpm -qd drlb_server              # docs
$ sudo dnf -y remove drlb_server   # remove the package
```

## Building from source

The build needs a C++17 compiler, `make` and the OpenSSL headers:

```
# dnf -y install gcc-c++ make openssl-devel
$ make
$ ./drlb_server --version
```

| Target | Result |
|---|---|
| `make` | `drlb_server`, built with `-std=c++17 -O2 -g -Wall -Wextra` |
| `make asan` | `drlb_server_asan`, built with AddressSanitizer and UBSan, for testing |
| `make test` | Runs the regression tests, see [Testing](#testing) |
| `make install` | Installs `drlb_server` and the `drlb_ssl_server` link into `$(DESTDIR)$(PREFIX)/sbin` (default `/usr/sbin`) |
| `make clean` | Removes the build files |

GCC 8 on RHEL 8 keeps `std::filesystem` in a separate library. The
Makefile adds `-lstdc++fs` when it finds GCC 8.

CMake also works, for IDEs and out of tree builds:

```
$ cmake -S . -B build-cmake && cmake --build build-cmake
```

`make install` installs only the program. The systemd units, the
sysconfig files, the `drlb` user and the `/etc/drlb` and
`/var/log/drlb` directories come with the RPM. Use the RPM on servers.

## Upgrading from 2.2.1, 2.2.0, 2.0.1 and 2.0

- **From 2.2.1:** a plain `dnf upgrade` (or `dnf install` of the 2.2.2
  RPM). No config, setting or wire protocol change: a 2.2.2 server
  works with 2.2.1 and 2.2.0 peers, so the two ends of a multiplexer
  tunnel can be upgraded one at a time. The only change is in
  `--check-config`: a key, certificate, dhparams, config or rules file
  in a folder the user cannot search (for example
  `/etc/drlb/ssl/private`, root:drlb 750, checked by a user outside the
  `drlb` group) is now reported as `ERROR - Cannot read FILE REASON`
  with exit status 1, where 2.2.1 aborted with exit status 134. Run the
  check as root or as a user in the `drlb` group.
- **From 2.2.0:** a plain `dnf upgrade` (or `dnf install` of the 2.2.2
  RPM). No config, setting or wire protocol change: a 2.2.2 server
  works with 2.2.0 peers, so the two ends of a multiplexer tunnel can be
  upgraded one at a time. Restarting one end drops the tunnel for a few
  seconds; the connecting side reconnects and holds new clients for
  `mux_hold_secs`. The only change you see is the keepalive close line:
  a tunnel closed by the keepalive timeout now logs "(network or peer
  down)" and the socket's TCP state (see "Stats and logs" in
  [Port multiplexer](#port-multiplexer)).
- **From 2.0.1:** `dnf upgrade`. Load balancer and SSL bridge configs
  are unchanged. New: the port multiplexer (`mode = MUX`), used only by
  configs that set it. On RHEL 8 the same package kind is kept
  (`drlb_server` FIPS build or `drlb_server-openssl35`).
- **From 2.0:** `dnf upgrade`. Configs are unchanged. TLS on OpenSSL 3.5
  builds uses hybrid ML-KEM key exchange first and accepts ML-DSA
  certificates (`ssl_groups`, `ssl_sigalgs`). On RHEL 8, `dnf upgrade`
  from 2.0 lands on the FIPS build `drlb_server`; `dnf swap` moves a
  host not in FIPS mode to `drlb_server-openssl35` (see
  [Installing from RPM](#installing-from-rpm)).

Check every active config with `drlb_server --check-config` after the
upgrade, then restart the services one at a time. The release notes
(`RELEASE_NOTES_2.2.1.txt`, `RELEASE_NOTES_2.2.0.txt`,
`RELEASE_NOTES_2.0.1.txt` in `/usr/share/doc/drlb`) list every change.

## Upgrading from 1.60 and 1.61

The 1.60 and 1.61 releases of **load-balancer** (`drlb_server`) and
**ssl-bridge** (`drlb_ssl_server`) were the last ones built on the
DataReel library. Their sources and history, and the LDM-load-balancer
1.65 (`drlb_ldm_server`), are kept in the `legacy_drlb` repository.
2.0 replaces load-balancer and ssl-bridge. It does not replace
LDM-load-balancer.

To upgrade, install the 2.0 RPM with `dnf install` (or `dnf upgrade`):

- The `drlb_server` 2.0 RPM obsoletes `drlb_ssl_server` < 2.0, so one
  install replaces both old RPMs.
- Config files are unchanged. Your files in `/etc/drlb` and
  `/etc/sysconfig` are kept. 1.60/1.61 `drlb_server` configs run as
  plain TCP load balancers, and `ssl_bridge.cfg` (it has an
  `[SSLCONFIG]` section) runs as the SSL bridge.
- `drlb_ssl_server` is now a link to `drlb_server`.
- The services (`drlb_server`, `drlb_server@<name>`,
  `drlb_ssl_server`), the sysconfig files, the `drlb` user and the
  sandboxing are the same. If `drlb_ssl_server.service` was enabled or
  running, it is still enabled and running after the upgrade.
- The docs moved from `/usr/share/doc/drlb_ssl_bridge` to
  `/usr/share/doc/drlb`.

Behavior changes (details in
[RELEASE_NOTES_2.0.txt](../RELEASE_NOTES_2.0.txt)):

- `drlb_ssl_server` with a config that has no `[SSLCONFIG]` section
  stops with an error. 1.60 added a default section to the file.
- `--check-config` on an SSL config also loads the key, certificate
  and CA files and checks the TLS settings.
- Setting names must match exactly. Unknown settings print a warning.
  Lines longer than 1023 characters are no longer split.
- `listen_ip_addr` must be an IPv4 address. Port numbers must be
  1-65535.
- Shutdown ends as soon as open connections close.
- If a client thread cannot be created, only that connection is
  closed. The server keeps running.
- Log messages are time stamped when they are logged and are not cut
  at 254 characters. When a log queue is full the oldest message is
  dropped and the number dropped is logged.
- `LB_DISTRIB` limits now go down again after a busy period (1.60 bug
  fix).
- `LB_ASSIGNED` rules are compiled once at startup, and the client's
  reverse DNS name is looked up once per connection.
- `ssl_cert_file` may hold the certificate followed by its chain.
- Back end connect errors are logged with the system error text.

## Quick start

Write a default config file. When the file named with `--config-file`
does not exist, the server writes a commented default config and
exits:

```
$ ./drlb_server --check-config --config-file=/tmp/lb_test.cfg
```

The default config listens on port 8080 (so it can run without root)
and has four example `[LBNODE]` sections for Apache servers on port 80.
Edit the node addresses, then check the file:

```
$ ./drlb_server --check-config --config-file=/tmp/lb_test.cfg
```

Run it in the foreground with console messages, debug messages and a
log file:

```
$ ./drlb_server --verbose --debug --config-file=/tmp/lb_test.cfg --log-file=/tmp/lb_test.log
```

Stop it with Ctrl-C. More examples are in the `etc` directory of the
source tree. `etc/example_config.cfg` and `etc/ssl_bridge.cfg` show
every setting.

On a server with the RPM, keep configs in `/etc/drlb`:

```
# drlb_server --check-config --config-file=/etc/drlb/http_lb.cfg
# vi /etc/drlb/http_lb.cfg
# drlb_server --check-config --config-file=/etc/drlb/http_lb.cfg | grep -i -E 'error|warn|fail|info|notice'
```

Always check a config file after editing it, before you start or
restart the server.

## TCP mode and SSL mode

The config file decides the mode:

| Config file | Mode |
|---|---|
| No `[SSLCONFIG]` section | Plain TCP load balancer. Data is relayed unchanged (except for HTTP forwarding, if enabled). |
| `[SSLCONFIG]` section | SSL bridge. TLS is terminated on the front end. Back end connections are plain TCP, or TLS with `ssl_encrypt_backend = 1`. |

Only one `[SSLCONFIG]` section is allowed. Both modes use the same
`[LBSERVER]` and `[LBNODE]` settings and all four schemes.

The program name matters only in one case: when started as
`drlb_ssl_server` (the link), the config must have an `[SSLCONFIG]`
section. Without one the server stops with an error, so an SSL service
never falls back to plain TCP by mistake. `drlb_server` runs either
kind of config.

In SSL mode, a client connection is handled in this order: throttling,
front end TLS handshake, node selection and back end connect (and back
end TLS handshake), then the relay. A client that does not finish the
handshake within `ssl_handshake_timeout_secs` is dropped before a node
is chosen.

## Running as a service

There are three systemd services. All run as the `drlb` user with the
same sandboxing, and all read their settings from a file in
`/etc/sysconfig`.

| Service | Runs | Settings file |
|---|---|---|
| `drlb_server.service` | Every config listed in `/etc/drlb/active_configs.list`, or `SINGLECONFIG` | `/etc/sysconfig/drlb_server` |
| `drlb_server@<name>.service` | `/etc/drlb/<name>.cfg`, restarted on failure | `/etc/sysconfig/drlb_server` |
| `drlb_ssl_server.service` | `drlb_ssl_server --config-file=$CFGFILE $ARGS`, default `/etc/drlb/ssl_bridge.cfg`, restarted on failure | `/etc/sysconfig/drlb_ssl_server` |

### drlb_server.service

DRLB can run several load balancer configs on one server. This service
starts each config listed in the active configs list:

```
# vi /etc/drlb/active_configs.list

# List of active DRLB configurations
/etc/drlb/http_rr_test.cfg
/etc/drlb/smtp_lb.cfg
# All entries must use an absolute path to the .cfg file.
```

`/etc/sysconfig/drlb_server` overrides the defaults:

| Setting | Default | Meaning |
|---|---|---|
| `LBPROC` | `/usr/sbin/drlb_server` | Server binary |
| `ACTIVE_CONFIGS` | `/etc/drlb/active_configs.list` | Active configs list |
| `SINGLECONFIG` | not set | Run only this config and ignore the list |
| `STOP_TIMEOUT` | `15` | Seconds to wait for each server to stop before it is killed |
| `DRLB_SKIP_PLATFORM_CHECK` | `no` | `yes` skips the RHEL 8 NetworkManager and firewalld check |

Start the service and make it persistent:

```
# systemctl start drlb_server
# systemctl status drlb_server
# systemctl enable drlb_server
```

`systemctl reload drlb_server` stops and starts every config. To see
which configs are running:

```
# /usr/libexec/drlb/drlb_server_ctl status
```

The service starts the servers with `drlb_server_ctl`, which sends
their console output to `/dev/null`. Use a log file (see
[Logging](#logging)) for these configs. Do not run `drlb_server_ctl
start` or `restart` by hand: the server would then run as root,
outside the service sandbox.

### drlb_server@.service

Each config can run as its own service. The instance name is the
config file name in `/etc/drlb` without `.cfg`. A config run this way
is restarted on failure, and can be restarted without stopping the
others. Do not also list it in `/etc/drlb/active_configs.list`.

```
# systemctl enable --now drlb_server@http_rr_test     # /etc/drlb/http_rr_test.cfg
# systemctl status drlb_server@http_rr_test
# systemctl restart drlb_server@http_rr_test
```

### drlb_ssl_server.service

The SSL bridge service runs `drlb_ssl_server`, so its config must have
an `[SSLCONFIG]` section. `/etc/sysconfig/drlb_ssl_server` sets:

| Setting | Default | Meaning |
|---|---|---|
| `CFGFILE` | `/etc/drlb/ssl_bridge.cfg` | Config file |
| `ARGS` | empty | Extra command line options, for example `--verbose` |
| `DRLB_SKIP_PLATFORM_CHECK` | `no` | `yes` skips the RHEL 8 check |

Install a key and certificate first (see
[TLS certificates and settings](#tls-certificates-and-settings)), then:

```
# drlb_ssl_server --check-config --config-file=/etc/drlb/ssl_bridge.cfg
# systemctl enable --now drlb_ssl_server
# systemctl status drlb_ssl_server
# tail -f /var/log/drlb/ssl_bridge.log
# tail -n 25 -f /var/log/drlb/ssl_bridge_stats.log
```

`ssl_bridge.cfg` listens on port 443, uses round robin, and enables
logging, stats and HTTP forwarding.

### Messages and config changes

Startup errors go to the systemd journal. For `drlb_server@` and
`drlb_ssl_server`, add `--verbose` to see every console message there.

```
# journalctl -u drlb_server
# journalctl -u drlb_server@http_rr_test
# journalctl -u drlb_ssl_server
```

The config file and the rules file are read only at startup. After a
change, check the config and restart the service that runs it:

```
# systemctl reload drlb_server              # all configs in the active list
# systemctl restart drlb_server@http_rr_test
# systemctl restart drlb_ssl_server
```

## Service security

The services run as the `drlb` system user, created by the RPM.
systemd gives the server only the `CAP_NET_BIND_SERVICE` capability, so
it can listen on ports below 1024. The unit files also set
`ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`,
`NoNewPrivileges`, `MemoryDenyWriteExecute`, address family and
namespace restrictions, and `UMask=0027`.

This has these effects:

- The server can only write in `/var/log/drlb`. Log and stats files
  must be there.
- `/etc/drlb` is read only for the server. A missing config file or
  rules file cannot be created by the service. Create them with
  `--check-config` as root first.
- Config files, rules files and certificates must be readable by the
  `drlb` user.
- `/home` and `/tmp` of the host are not visible.

Keep private keys readable by the `drlb` group only:

```
# chgrp drlb /etc/drlb/ssl/private/server.key
# chmod 640 /etc/drlb/ssl/private/server.key
```

`/etc/drlb/ssl/private` itself is mode 0750, owner root, group drlb.

To change a unit setting, use a drop-in file so RPM updates keep it:

```
# systemctl edit drlb_server@http_rr_test
```

Assigned rules are regular expressions and are not anchored, see
[LB_ASSIGNED](#lb_assigned-assigned).

## Firewall settings

DRLB uses firewalld. iptables service rules are not supported. Open
the front end port set in the `[LBSERVER]` section of each config, for
example port 8080:

```
# firewall-cmd --permanent --add-port=8080/tcp
# firewall-cmd --reload
# firewall-cmd --list-ports
```

For the SSL bridge on port 443:

```
# firewall-cmd --permanent --add-service=https
# firewall-cmd --reload
```

To allow only some client networks, use a rich rule instead of the
open port:

```
# firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="192.168.122.0/24" port port="8080" protocol="tcp" accept'
# firewall-cmd --reload
```

On each back end server, open the back end port to the DRLB server
address only.

## Command line options

```
drlb_server --config-file=FILE [OPTIONS...]
drlb_ssl_server --config-file=FILE [OPTIONS...]
```

`--config-file` is required. Options given on the command line
override the same setting in the config file.

| Option | Meaning |
|---|---|
| `--help`, `-?` | Print the help message and exit |
| `--version` | Print the version and exit |
| `--check-config` | Check the config file and exit. Also loads the TLS key and certificates. Messages go to the console only, never to the log file. |
| `--config-file=FILE` | Config file. If it does not exist, a default one is written and the program exits. |
| `--debug`, `-d` | Enable debug mode, level 1 |
| `--debug-level=N` | Enable debug mode at level N, 1-5 |
| `--verbose`, `-v` | Echo messages to the console |
| `--verbose-level=N` | Set `verbose_level` (see the settings reference) |
| `--log-file=FILE` | Enable logging to FILE. Overrides `enable_logging` and `logfile_name`. |
| `--log-level=N` | Log level, 0-5 |
| `--log-file-clear` | Clear the log file when the program starts |
| `--log-disable` | Disable logging. Overrides `enable_logging`, `logfile_name` and `clear_log`. |
| `--stats-file=FILE` | Enable stats and write them to FILE |
| `--stats-disable` | Disable stats |

Values may be quoted: `--config-file="/etc/drlb/http_lb.cfg"`. An
unknown option is an error.

Exit status:

| Status | Meaning |
|---|---|
| 0 | Normal stop, or `--check-config` found no errors |
| 1 | Config, startup or command line error; also `--help` and `--version` |
| 2 | The config file did not exist and a default one was written (without `--check-config`) |

## Signals

| Signal | Action |
|---|---|
| `SIGTERM`, `SIGINT` | Stop accepting connections, let open connections finish (up to `write_timeout_secs` + 5 seconds), flush the logs and exit 0 |
| `SIGUSR2` | Enable debug mode, or raise the debug level by one (max 5) |
| `SIGUSR1` | Lower the debug level by one. At 0, debug mode is turned off. |
| `SIGHUP`, `SIGQUIT`, `SIGTSTP` | Logged only. `SIGHUP` does not reload the config. |

For example, to turn on debug messages for a running server:

```
# pkill -USR2 -f 'drlb_server --config-file=/etc/drlb/http_rr_test.cfg'
```

## Config file format

A config file has one `[LBSERVER]` section, one or more `[LBNODE]`
sections (one per back end node) and, for SSL mode, one `[SSLCONFIG]`
section. The sections can be in any order.

- Settings are `name = value`, one per line.
- Lines that start with `#` or `;` are comments. Text after `#` on a
  line is a comment, so a value cannot contain `#`.
- Section and setting names are not case sensitive. Setting names must
  match exactly.
- True/false settings take `1`, `TRUE`, `T`, `YES` or `Y` for true and
  `0`, `FALSE`, `F`, `NO` or `N` for false. Any number 1 or more is
  true.
- Number settings use the leading digits of the value, so `5M` is 5.
- An unknown setting prints a warning and is ignored. A line without
  `=` prints a warning and is ignored. Sections other than the three
  above are ignored.
- A bad value for a checked setting (see the tables below) is an error,
  and the server does not start.

## Settings reference

Defaults are the values used when the setting is not in the file. The
default config written by the program sets most of them explicitly.

### [LBSERVER]: server and scheme

| Setting | Default | Meaning |
|---|---|---|
| `port` | `8080` | Front end listening port, 1-65535 |
| `listen_ip_addr` | all addresses | Listen on this IPv4 address only. `0.0.0.0` (or `::0`) means all addresses. Anything else that is not an IPv4 address is an error. |
| `scheme` | `LB_RR` | `LB_RR`, `LB_WEIGHTED`, `LB_DISTRIB` or `LB_ASSIGNED`. Only one `scheme` line is allowed. |
| `rules_config_file` | not set | Rules file, required for `LB_ASSIGNED` |
| `assigned_default` | `LB_RR` | `LB_ASSIGNED` fail over: `LB_RR`, `LB_DISTRIB`, `LB_WEIGHTED` or `LB_NONE` |
| `resolve_assigned_hostnames` | `1` | `LB_ASSIGNED`: also match rules against the client's reverse DNS name |
| `service_name` | `drlb_server` | Name used in log and stats lines |
| `somaxconn` | `128` | Listen backlog, more than 0. The kernel caps it at `net.core.somaxconn`. |

### [LBSERVER]: connections, buffers and retries

| Setting | Default | Meaning |
|---|---|---|
| `max_connections` | `-1` | Front end connection limit. 1 or less means no limit. |
| `max_threads` | `-1` | Thread limit for the process. 1 or less means no limit. |
| `use_buffer_cache` | `1` | Read all data that is ready (up to `max_cache_size`) before writing it to the other side |
| `buffer_size` | `65536` | Bytes per socket read, more than 0. Default for `[LBNODE] buffer_size`. |
| `max_cache_size` | `1048576` | Max bytes read from one side before they are written to the other side, more than 0 |
| `enable_buffer_overflow_detection` | `0` | Close a client that sends `buffer_overflow_size` bytes or more at once |
| `buffer_overflow_size` | `6400000` | Overflow size in bytes, more than 0 |
| `retries` | `3` | Extra passes over the nodes when every node failed, 0 or more |
| `retry_wait` | `1` | Seconds between passes, 0 or more |
| `dead_node_secs` | `1` | Seconds a node that failed to connect is skipped, 0 or more. 0 tries every node every time. |

### [LBSERVER]: timeouts

| Setting | Default | Meaning |
|---|---|---|
| `use_timeout` | `1` | Close idle connections |
| `timeout_secs` | `300` | Idle time in seconds (no data in either direction), 0 or more |
| `timeout_usecs` | `0` | Microseconds added to `timeout_secs`, 0 or more |
| `write_timeout_secs` | `60` | Seconds to wait for a slow peer to accept data, more than 0 |
| `connect_timeout_secs` | `5` | Seconds to wait for a back end connect, more than 0 |

### [LBSERVER]: logging, stats, debug

| Setting | Default | Meaning |
|---|---|---|
| `enable_logging` | `0` | Write a log file. Needs `logfile_name`. |
| `logfile_name` | not set | Log file path |
| `log_level` | `0` | 0 (fewest messages) to 5 (most) |
| `clear_log` | `0` | Empty the log file at startup |
| `max_log_size` | `5000000` | Rotate the log at this size in bytes, 1 to 2000000000 |
| `num_logs_to_keep` | `3` | Rotated log files to keep, more than 0 |
| `log_queue_size` | `2048` | Max queued log and console messages, more than 0 |
| `log_queue_debug_size` | `4096` | Max queued debug messages, more than 0 |
| `log_queue_proc_size` | `255` | Max queued process messages (start, stop, signals), more than 0 |
| `enable_stats` | `0` | Write a stats report every `stats_min`/`stats_secs` |
| `stats_file_name` | `drlb_stats.log` | Stats file. The default is relative to the current directory; set a full path in `/var/log/drlb`. |
| `stats_min` | `5` | Minutes between reports, 0 or more |
| `stats_secs` | `0` | Seconds added to `stats_min`, 0 or more. A total of 0 means 5 minutes. |
| `max_stats_size` | `5000000` | Rotate the stats file at this size in bytes, 1 to 2000000000 |
| `num_stats_to_keep` | `3` | Rotated stats files to keep, more than 0 |
| `debug` | `0` | Debug mode, used for development and testing |
| `debug_level` | `1` | Debug level, 1-5. Level 5 greatly increases the log size. |
| `verbose` | `0` | Echo messages to the console |
| `verbose_level` | `1` | Accepted and shown by `--check-config`, but not used. As in 1.60, `verbose` alone controls console output. |

### [LBSERVER]: throttling and HTTP forwarding

| Setting | Default | Meaning |
|---|---|---|
| `enable_throttling` | `0` | Hold some connections in a wait queue |
| `throttle_every_connections` | `10` | Hold every Nth connection, more than 0. 1 holds every connection. |
| `throttle_wait_secs` | `1` | Seconds to hold a connection, 0 or more |
| `throttle_wait_usecs` | `0` | Microseconds to hold a connection, 0 or more |
| `throttle_apply_by_load` | `0` | Throttle only while the load is at or over `throttle_connections_per_sec` |
| `throttle_connections_per_sec` | `10` | Load that starts throttling, more than 0 |
| `enable_http_forwarding` | `0` | Add an `X-Forwarded-For` header to HTTP requests |
| `http_request_strings` | `DELETE,GET,HEAD,PATCH,POST,PUT` | Request methods to rewrite, comma separated |
| `http_forward_for_str` | `X-Forwarded-For` | Header name to add |
| `http_hdr_str` | `HTTP/` | Accepted and shown by `--check-config`, but not used (also not used by 1.60) |

`debug`, `debug_level`, `verbose`, `verbose_level`, `log_level`,
`enable_logging`, `logfile_name`, `clear_log`, `enable_stats` and
`stats_file_name` can be overridden on the command line.

### [LBNODE]

One section per back end node.

| Setting | Default | Meaning |
|---|---|---|
| `node_name` | `LBnode` | Node name used in logs, stats and assigned rules. Give each node a unique name. |
| `hostname` | `localhost` | Back end host name or IPv4 address |
| `port_number` | `8080` | Back end port, 1-65535 |
| `weight` | `-1` (not set) | `LB_WEIGHTED`: weight. `LB_DISTRIB`: percent of the load (a `%` sign is allowed). Required for those schemes, and for `LB_ASSIGNED` with `assigned_default` `LB_WEIGHTED` or `LB_DISTRIB`. Ignored by `LB_RR`. |
| `max_connections` | `-1` | Connection limit for this node. 1 or less means no limit. |
| `buffer_size` | `[LBSERVER] buffer_size` | Bytes per socket read for this node. 0 or less uses the server value. Set `[LBSERVER] buffer_size` before the `[LBNODE]` sections for it to be the node default. |

### [SSLCONFIG]

The section turns on SSL mode. All settings are optional.

| Setting | Default | Meaning |
|---|---|---|
| `ssl_protocol` | `TLS` | `TLS` (TLS 1.2 and 1.3), `TLSv1_2` (1.2 only) or `TLSv1_3` (1.3 only). Anything else is an error. |
| `ssl_key_file` | `/etc/drlb/ssl/private/ca.key` | Private key, PEM |
| `ssl_cert_file` | `/etc/drlb/ssl/certs/ca.crt` | Certificate, PEM, optionally followed by its chain |
| `ssh_ca_list_file` | not set | CA certificates (PEM) used to build the chain sent to clients. The `ssh_` name is kept from 1.60. |
| `ssl_use_dhparms` | `0` | Load Diffie-Hellman parameters from `ssl_dhparms_file` |
| `ssl_dhparms_file` | `/etc/drlb/ssl/certs/dhparams.pem` | DH parameters, PEM |
| `ssl_cipher_list` | system policy | TLS 1.2 cipher list (OpenSSL format) |
| `ssl_ciphersuites` | system policy | TLS 1.3 cipher suites |
| `ssl_groups` | DRLB default, hybrid ML-KEM first | Key exchange groups, `system` = crypto policy (see Post-quantum key exchange) |
| `ssl_sigalgs` | DRLB default, ML-DSA added | Signature algorithms, `system` = crypto policy |
| `ssl_crypto_policy_file` | `/etc/crypto-policies/back-ends/opensslcnf.config` | RHEL 8 `drlb_server-openssl35` only: the crypto policy back end it applies; `none` = do not. Other builds get the policy from the system OpenSSL. |
| `ssl_handshake_timeout_secs` | `30` | Seconds allowed for a TLS handshake, more than 0 |
| `ssl_encrypt_backend` | `0` | Use TLS to connect to the back end nodes |
| `ssl_verify_backend_cert` | `1` | Verify back end certificates |
| `ssl_backend_hostname` | node `hostname` | Name sent as SNI and checked against back end certificates |
| `ssl_backend_ca_list_file` | `/etc/pki/tls/certs/ca-bundle.crt` | CAs trusted for back end certificates. Empty uses the OpenSSL default paths. |

## Listening port and nodes

The server listens on the `[LBSERVER]` `port` and relays connections to
the `port_number` of each `[LBNODE]`. You can have any number of
`[LBNODE]` sections. For example, with four Apache servers:

```
[LBSERVER]
port = 8080 # All incoming traffic connections here
...

[LBNODE]
node_name = lbnode1
hostname = 192.168.122.111
port_number = 80 # Port the back end host is listening on

[LBNODE]
node_name = lbnode2
hostname = 192.168.122.112
port_number = 80
...
```

Replace the ports and addresses with the ones you use. A port below
1024 needs root when you run the server from a shell. The services
can use any port. You still need to apply your own security settings
on each back end node.

## Load balancing schemes

### LB_RR (round robin)

Connections go to the nodes in turn. Use it when the back end servers
have the same or similar hardware (or the same CPU, memory and disk
for virtual machines).

```
[LBSERVER]
scheme = LB_RR

[LBNODE]
node_name = lbnode1
port_number = 80
hostname = 192.168.122.111

[LBNODE]
node_name = lbnode2
port_number = 80
hostname = 192.168.122.112
...
```

Each new connection starts at the next node. If that node cannot be
reached, the next one is tried, until every node was tried once. Nodes
that recently refused a connection are skipped, see
[Dead node retry](#dead-node-retry).

### LB_WEIGHTED (weighted)

Use it when some back end servers can handle less load than others.
The weight is a number of connections per node. Nodes with a higher
weight get more connections.

```
[LBSERVER]
scheme = LB_WEIGHTED

[LBNODE]
node_name = lbnode1
port_number = 80
hostname = 192.168.122.111
weight = 1

[LBNODE]
node_name = lbnode2
port_number = 80
hostname = 192.168.122.112
weight = 1

[LBNODE]
node_name = lbnode3
port_number = 80
hostname = 192.168.122.113
weight = 2

[LBNODE]
node_name = lbnode4
port_number = 80
hostname = 192.168.122.114
weight = 3
```

Here lbnode4 carries three times as many connections as lbnode1 and
lbnode2, and lbnode3 twice as many.

How it works: the nodes are ordered by weight, highest first. Each node
has a limit of weight x scale open connections, starting with scale 1.
A new connection goes to the first node below its limit. When the open
connections reach the sum of the limits the scale goes up by one, and
when they drop again it goes down. The weights therefore apply to
concurrent connections: at low load the node with the highest weight
takes most connections. If no node is below its limit, or the chosen
node cannot be reached, round robin over the ordered nodes is used.

### LB_DISTRIB (distributed)

Like weighted, but each node gets a percent of the load. The percents
should add up to 100; `--check-config` warns if they do not.

```
[LBSERVER]
scheme = LB_DISTRIB

[LBNODE]
node_name = lbnode1
port_number = 80
hostname = 192.168.122.111
weight = 15%

[LBNODE]
node_name = lbnode2
port_number = 80
hostname = 192.168.122.112
weight = 15%

[LBNODE]
node_name = lbnode3
port_number = 80
hostname = 192.168.122.113
weight = 30%

[LBNODE]
node_name = lbnode4
port_number = 80
hostname = 192.168.122.114
weight = 40%
```

Here lbnode4 carries 40% of the connections, lbnode3 30%, and lbnode1
and lbnode2 15% each.

How it works: each node's limit is its percent of the current number
of open connections (at least 1). The limits are rebuilt when the open
connections reach the sum of the limits or drop below the previous
level. A new connection goes to the first node, highest percent first,
that is below its limit. Otherwise round robin over the nodes is used.

### LB_ASSIGNED (assigned)

Routes clients to set nodes by their IP address or host name.
Connections without a matching rule, and connections whose assigned
node is down or full, use the `assigned_default` scheme.

| `assigned_default` | Unmatched clients and fail over |
|---|---|
| `LB_RR` (default) | Round robin |
| `LB_WEIGHTED` | Weighted. Every `[LBNODE]` needs a `weight`. |
| `LB_DISTRIB` | Distributed. Every `[LBNODE]` needs a percent `weight`. |
| `LB_NONE` | No fail over. The connection is closed, both for clients with no matching rule and when the assigned node cannot be used. |

```
[LBSERVER]
scheme = LB_ASSIGNED
rules_config_file = /etc/drlb/http_lb_rules.cfg
assigned_default = LB_RR

[LBNODE]
node_name = lbnode1
port_number = 80
hostname = 192.168.122.111
...
```

The rules file has one rule per line:

```
route <client> <node_name>
```

`<client>` is an IP address or host name, written as a POSIX extended
regular expression. `<node_name>` must match a `node_name` in the
config exactly. Quotes around `<client>` are removed. Comment lines
start with `#` or `;`. A rule line without exactly three fields, or
with a bad regular expression, is an error.

```
# vi /etc/drlb/http_lb_rules.cfg

route ^192\.168\.122\.1$ lbnode1
route ^10\. lbnode2
route ^172\.31\.1\. lbnode3
route \.example\.com$ lbnode4
```

The first rule sends 192.168.122.1 to lbnode1. The second sends the
10.0.0.0/8 network to lbnode2, the third 172.31.1.0/24 to lbnode3, and
the fourth clients whose host name ends in `.example.com` to lbnode4.
All other clients use round robin over all four nodes.

Rules are checked in file order, and the first match wins. Rules are
not anchored: `192.168.1.1` also matches `192.168.1.10` and
`10.192.168.1`, and `.` matches any character. Use `^`, `$` and `\.`
to match exactly.

With `resolve_assigned_hostnames = 1` (the default), a rule that does
not match the client IP address is also matched, without case, against
the client's reverse DNS name. The name is used only when it resolves
back to the client address, and it is looked up once per connection.
DNS lookups slow down new connections. Set
`resolve_assigned_hostnames = 0` to match IP addresses only.

If the rules file does not exist, `--check-config` writes a commented
template and continues with no rules. The rules file is read once at
startup; changes need a restart.

## Dead node retry

These `[LBSERVER]` settings control what happens when a back end node
is down for maintenance or has failed:

```
[LBSERVER]
...
retries = 3
retry_wait = 1
dead_node_secs = 1
connect_timeout_secs = 5
```

- A connect to a node that takes longer than `connect_timeout_secs` (or
  is refused) fails, and the next node is tried.
- A node that failed is skipped for `dead_node_secs` seconds, and its
  share of new connections goes to the other nodes. If all nodes are
  marked down, all are tried. `dead_node_secs = 0` tries every node on
  every connection.
- When every node failed, the server waits `retry_wait` seconds and
  tries all nodes again, up to `retries` more times. Then the client
  connection is closed and an error is logged.

This applies to round robin, and to the round robin fall back of the
weighted, distributed and assigned schemes. An assigned node is tried
once before the `assigned_default` scheme is used.

## Connection and thread limits

Limits protect servers with few resources. When a limit is reached,
new connections are closed and a message is logged, until the number
of connections drops.

| Setting | Section | Counts |
|---|---|---|
| `max_connections` | `[LBSERVER]` | Open client connections. A new connection is refused when it would make `max_connections` open connections, so at most `max_connections` - 1 are served. |
| `max_connections` | `[LBNODE]` | Open connections to this node. The node is skipped when it has `max_connections` open connections. |
| `max_threads` | `[LBSERVER]` | Threads in the process: one per client connection plus 4 server threads (5 with stats). |

A value of 1 or less means no limit. The server and thread limits are
checked when a connection is accepted. The node limit is checked when
a node is chosen; a full node is skipped like a down node.

```
[LBSERVER]
...
max_connections = 1000

[LBNODE]
node_name = lbnode1
max_connections = 1000
...

[LBNODE]
node_name = lbnode2
max_connections = 200
...
```

Each client connection uses one thread and two file descriptors.
Thread limits help when there are many persistent client connections.
See also [Open file limits](#open-file-limits).

## Buffers and caching

```
[LBSERVER]
...
use_buffer_cache = 1
buffer_size = 65536
max_cache_size = 1048576
```

- `buffer_size` is the number of bytes read from a socket at a time.
  Smaller buffers mean more reads per connection, larger buffers fewer.
  Each connection has one buffer. It can be set per node with
  `[LBNODE] buffer_size`.
- With `use_buffer_cache = 1`, the server reads all the data that is
  ready on one side, up to `max_cache_size` bytes, and then writes it
  to the other side. With `use_buffer_cache = 0` each read is written
  right away.

The relay waits on both sides of each connection with `poll()`, so
idle connections use no CPU time.

### Buffer overflow detection

If you know the largest amount of data your application's clients
send at once, you can close clients that send more:

```
[LBSERVER]
...
enable_buffer_overflow_detection = 1
buffer_overflow_size = 5000
```

A client connection is closed when the data read from the client in
one burst (before it is written to the back end) reaches
`buffer_overflow_size` bytes. With `use_buffer_cache = 1` a burst is
all the data ready at once, up to `max_cache_size`. With
`use_buffer_cache = 0` a burst is one read of at most `buffer_size`
bytes, so the size must be smaller than `buffer_size` to have an
effect. Only data from clients is checked.

## Timeouts

| Setting | Default | Applies to |
|---|---|---|
| `use_timeout`, `timeout_secs`, `timeout_usecs` | on, 300 s | A connection with no data in either direction for this time is closed. Set a longer time for services with long quiet periods, or `use_timeout = 0` to keep idle connections open. |
| `write_timeout_secs` | 60 s | A peer that does not accept data for this time is disconnected. Also sets how long shutdown waits for open connections (plus 5 seconds). |
| `connect_timeout_secs` | 5 s | Back end connect |
| `ssl_handshake_timeout_secs` | 30 s | Front end and back end TLS handshakes |

`timeout_usecs` is used with millisecond precision.

## Throttling

Throttling protects back end servers during load peaks by holding some
new connections in a wait queue before a node is chosen.

Throttle by connection count:

```
[LBSERVER]
...
enable_throttling = 1
throttle_every_connections = 10
throttle_wait_secs = 1
throttle_wait_usecs = 0
```

Every 10th connection is held for 1 second. With
`throttle_every_connections = 1` every connection is held.

Throttle only under load:

```
[LBSERVER]
...
enable_throttling = 1
throttle_apply_by_load = 1
throttle_connections_per_sec = 10
throttle_every_connections = 10
throttle_wait_secs = 1
throttle_wait_usecs = 0
```

Every 10th connection is held while the load is 10 connections per
second or more. The load is measured by the stats thread, as the
average over each stats interval (`stats_min` and `stats_secs`, 5
minutes by default). Set a shorter interval to react faster:

```
stats_min = 0
stats_secs = 30
```

If stats are disabled, `throttle_apply_by_load` turns on stats
collection without a stats file.

## HTTP X-Forwarded-For forwarding

Back end servers see the DRLB server as the client. For HTTP, DRLB
can add the client address to each request:

```
[LBSERVER]
...
enable_http_forwarding = 1
http_request_strings = DELETE,GET,HEAD,PATCH,POST,PUT
http_forward_for_str = X-Forwarded-For
```

- One `X-Forwarded-For: <client IP>` header is added to every request
  on a connection, including keep alive requests. Request bodies with
  `Content-Length` or chunked encoding are followed so the next request
  is found.
- Any `X-Forwarded-For` header (the `http_forward_for_str` name) sent by
  the client is removed first, so back end servers can trust the
  header.
- Only requests that start with a method in `http_request_strings` are
  rewritten. If the first request on a connection does not, the rest of
  the connection is passed through unchanged. WebSocket (`Upgrade`) and
  `CONNECT` tunnels are passed through after their first request.
- Responses are never changed.

In TCP mode this works only for plain HTTP. For HTTPS, use SSL mode, so
the requests are decrypted before they are rewritten.

To log forwarded addresses in Apache, add `%{X-Forwarded-For}i` to the
log format in your httpd config:

```
LogFormat "%h %l %u %t \"%r\" %>s %b %{X-Forwarded-For}i \"%{Referer}i\" \"%{User-Agent}i\"" combined
LogFormat "%h %l %u %t \"%r\" %>s %b %{X-Forwarded-For}i" common
```

## Logging

Logging is off by default. For the best performance under extreme
load, leave it off or use log level 0.

```
[LBSERVER]
...
enable_logging = 1
logfile_name = /var/log/drlb/http_lb.log
log_level = 1
num_logs_to_keep = 3
max_log_size = 5000000
clear_log = 0
service_name = http_lb
```

Log lines look like this (local time, then `service_name`):

```
Oct 31 14:30:00 http_lb: [52144]: Frontend client connect: 192.168.122.1
```

The number in brackets is the client's source port, used to follow one
connection through the log.

| `log_level` | Adds |
|---|---|
| 0 | Startup, shutdown and signal messages; all nodes failed; limits reached |
| 1 | Each client connect; back end connect errors |
| 2 | Each back end connect |
| 3 | TLS handshake errors, socket read and write errors, buffer overflows |
| 4 | Idle timeouts |
| 5 | Same as 4 |

Debug mode (`--debug`, `debug = 1`, or `SIGUSR2` at run time) adds
debug messages to the log and console. Most per connection detail is
at debug level 5, which greatly increases the log size. `--verbose`
echoes log messages to the console.

### Log queues

Client threads queue their log messages, and a log thread writes them,
so a slow disk does not hold up connections. There are three queues:

| Setting | Default | Queue |
|---|---|---|
| `log_queue_size` | 2048 | Log and console messages |
| `log_queue_debug_size` | 4096 | Debug messages |
| `log_queue_proc_size` | 255 | Process messages (start, stop, signals) |

When a queue is full the oldest message is dropped, and a warning with
the number of dropped messages is logged. The queues are written at
least every 200 ms.

### Log rotation

After each write the log file size is checked. When it reaches
`max_log_size` bytes, the file is renamed to `<logfile_name>.1`, `.2`
and so on up to `.<num_logs_to_keep>`, and a new file is started. After
the last number, and after each restart of the server, numbering starts
at `.1` again. Disk space used is at most about:

```
max_log_size * (num_logs_to_keep + 1)
```

The log is also checked for rotation at startup. `clear_log = 1` (or
`--log-file-clear`) empties the log file at startup instead.

To watch the log:

```
# tail -f /var/log/drlb/http_lb.log
```

## Statistics

Stats are off by default:

```
[LBSERVER]
...
enable_stats = 1
stats_file_name = /var/log/drlb/http_lb_stats.log
stats_min = 5
stats_secs = 0
max_stats_size = 5000000
num_stats_to_keep = 3
```

A report is written every `stats_min` minutes plus `stats_secs`
seconds. Each report looks like this:

```
BEGIN http_lb stats
Server start time: Sat, 31 Oct 2026 14:00:00 GMT
Stats report time: Sat, 31 Oct 2026 14:05:00 GMT
Uptime: 0 days. 0 hrs. 5 mins. 0 secs.
Total runtime connections: 1200
Report interval: 0 hrs. 5 mins. 0 secs.
Connections per second: 4
Current connections: 12
Total Runtime Connections to lbnode1: 600
Connections per second to lbnode1: 2
Current Connections to lbnode1: 6
Total Runtime Connections to lbnode2: 600
Connections per second to lbnode2: 2
Current Connections to lbnode2: 6
END http_lb stats
```

| Line | Meaning |
|---|---|
| Total runtime connections | Client connections accepted since start, including refused ones |
| Connections per second | Average over the report interval, whole number. Used by `throttle_apply_by_load`. |
| Current connections | Open back end connections, all nodes |
| Total Runtime Connections to `<node>` | Connections relayed to the node since start |
| Connections per second to `<node>` | Average over the report interval |
| Current Connections to `<node>` | Open connections to the node |

The stats file is rotated like the log file: at `max_stats_size`
bytes, to `.1` up to `.<num_stats_to_keep>`. Disk space used is at most
about `max_stats_size * (num_stats_to_keep + 1)`.

To watch the stats:

```
# tail -n 25 -f /var/log/drlb/http_lb_stats.log
```

## TLS certificates and settings

The `[SSLCONFIG]` section sets up TLS. `etc/ssl_bridge.cfg`
(`/etc/drlb/ssl_bridge.cfg` with the RPM) is a complete example.

```
[SSLCONFIG]
ssl_protocol = TLS
ssl_key_file = /etc/drlb/ssl/private/server.key
ssl_cert_file = /etc/drlb/ssl/certs/server.crt
##ssh_ca_list_file = /etc/drlb/ssl/certs/ca_list.crt
ssl_handshake_timeout_secs = 30
##ssl_cipher_list = ECDHE+AESGCM:ECDHE+CHACHA20
##ssl_ciphersuites = TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256
##ssl_groups = X25519MLKEM768:X25519:secp256r1
##ssl_sigalgs = system
##ssl_use_dhparms = 0
##ssl_dhparms_file = /etc/drlb/ssl/certs/dhparams.pem
##ssl_encrypt_backend = 0
##ssl_backend_hostname = www.example.com
##ssl_verify_backend_cert = 1
##ssl_backend_ca_list_file = /etc/pki/tls/certs/ca-bundle.crt
```

### Certificates

Before starting the SSL bridge, install your private key and
certificate and point `ssl_key_file` and `ssl_cert_file` at them. Both
are PEM files. The key must match the certificate; `--check-config`
loads both and reports a mismatch.

The certificate chain (intermediate CA certificates) can be given in
two ways:

- Put it in `ssl_cert_file` after the server certificate. This is the
  simplest way. The whole file is sent to clients.
- Put the CA certificates in `ssh_ca_list_file`. OpenSSL then builds
  the chain sent to clients from them. The setting name keeps the
  `ssh_` spelling from 1.60.

Clients do not need certificates; the server does not ask for one.

### Self-signed certificates

For test or internal HTTPS services without a certificate from a
trusted CA, create a self-signed certificate:

```
# mkdir -pv /etc/drlb/ssl/private /etc/drlb/ssl/certs
# openssl genrsa -out /etc/drlb/ssl/private/server.key 2048
# chgrp drlb /etc/drlb/ssl/private/server.key
# chmod 640 /etc/drlb/ssl/private/server.key
# openssl req -new -x509 -days 365 -key /etc/drlb/ssl/private/server.key \
    -out /etc/drlb/ssl/certs/server.crt -subj "/CN=www.example.com" \
    -addext "subjectAltName=DNS:www.example.com"
```

Replace `www.example.com` with the name clients use. Clients check the
subjectAltName, not the Common Name. The server runs as the `drlb`
user, so the key must be readable by the `drlb` group and by no other
users.

Then set the files in the config and check it:

```
[SSLCONFIG]
...
ssl_key_file = /etc/drlb/ssl/private/server.key
ssl_cert_file = /etc/drlb/ssl/certs/server.crt
```

```
# drlb_ssl_server --check-config --config-file=/etc/drlb/ssl_bridge.cfg
```

The RPM's `ssl_bridge.cfg` uses `/etc/drlb/ssl/private/ca.key` and
`/etc/drlb/ssl/certs/ca.crt`, the file names used by 1.60. Use those
names, or change the settings.

### Diffie-Hellman parameters

DH parameters are used only by the TLS 1.2 `DHE` ciphers. With OpenSSL
3 (RHEL 9 and 10) the server uses built in RFC 7919 groups when
`ssl_use_dhparms = 0`, so a DH file is not needed. To use your own
parameters:

```
# openssl dhparam -out /etc/drlb/ssl/certs/dhparams.pem 2048
```

```
[SSLCONFIG]
...
ssl_use_dhparms = 1
ssl_dhparms_file = /etc/drlb/ssl/certs/dhparams.pem
```

### Protocols

| `ssl_protocol` | Versions |
|---|---|
| `TLS` (default) | TLS 1.2 and TLS 1.3 |
| `TLSv1_2` | TLS 1.2 only |
| `TLSv1_3` | TLS 1.3 only |

The value is not case sensitive. SSLv2, SSLv3, TLS 1.0 and TLS 1.1 are
not supported, and the `SSLv23` setting from older versions is a config
error. The setting applies to the front end and the back end. On RHEL
the system crypto policy can raise the minimum further.

### Ciphers

Ciphers follow the system crypto policy, set with
`update-crypto-policies`. Use `ssl_cipher_list` (TLS 1.2, OpenSSL
cipher list format) and `ssl_ciphersuites` (TLS 1.3) only to restrict
them further for this server. A bad value is a config error. The same
settings apply to back end TLS.

### Post-quantum key exchange and certificates

DRLB 2.0.1 and later on OpenSSL 3.5 (RHEL 9, RHEL 10, the RHEL 8
`drlb_server-openssl35` package) uses the hybrid post-quantum key
exchange groups by default, on the front end and the back end. (The
RHEL 8 FIPS build `drlb_server` has no post-quantum TLS and ignores
these two settings with a warning; the crypto policy decides there.)

| Setting | Default | Meaning |
|---|---|---|
| `ssl_groups` | DRLB default | Key exchange groups in OpenSSL 3.5 list syntax. `system` uses the crypto policy list. |
| `ssl_sigalgs` | DRLB default | Signature algorithms. `system` uses the crypto policy list. |

The default group list is `X25519MLKEM768`, `SecP256r1MLKEM768` and
`SecP384r1MLKEM1024` (hybrid ML-KEM, FIPS 203), then `X25519`,
`secp256r1`, `X448`, `secp384r1`, `secp521r1`, `ffdhe2048` and
`ffdhe3072`. The server picks a hybrid ML-KEM group whenever the client
supports one, and classical clients still connect with X25519 or P-256.
DRLB sets the list itself because the RHEL 8 and RHEL 9 crypto policies
do not offer ML-KEM (RHEL 10 does).

The default signature algorithm list adds ML-DSA (FIPS 204: `mldsa65`,
`mldsa87`, `mldsa44`) to the ECDSA, EdDSA, RSA-PSS and RSA PKCS#1
algorithms of the RHEL DEFAULT policy, so an ML-DSA certificate works on
the front end and on back ends. RSA and ECDSA certificates work as
before; no key type is required.

A client must also support ML-DSA to verify an ML-DSA certificate.
Clients that follow the RHEL 8 or RHEL 9 DEFAULT crypto policy (and most
browsers today) offer no ML-DSA signature algorithms and fail the
handshake, so keep an RSA or ECDSA certificate on public front ends. The
ML-KEM key exchange works with any certificate type.

In FIPS mode both settings default to `system`, so the FIPS crypto
policy decides. Post-quantum key exchange needs TLS 1.3: with
`ssl_protocol = TLSv1_2` the server logs a warning. At `log_level = 4`
each connection logs the TLS version, cipher and group, for example
`Frontend TLSv1.3 TLS_AES_256_GCM_SHA384 group X25519MLKEM768`.

Check a server with OpenSSL 3.5:

```
openssl s_client -connect lb.example.com:443 -groups X25519MLKEM768 -brief </dev/null
# Negotiated TLS1.3 group: X25519MLKEM768
```

### Back end TLS

By default the back end traffic is not encrypted (for example plain
HTTP on port 80). This lets existing back end web servers work without
TLS, while clients still use HTTPS.

With `ssl_encrypt_backend = 1` the server connects to the back end
nodes with TLS. Both the front end and the back end traffic are then
encrypted, and HTTP forwarding still works because the requests are
decrypted in between. Set `port_number` to the back end HTTPS port.

```
[SSLCONFIG]
...
ssl_encrypt_backend = 1
ssl_verify_backend_cert = 1
##ssl_backend_hostname = www.example.com
##ssl_backend_ca_list_file = /etc/pki/tls/certs/ca-bundle.crt
```

With `ssl_verify_backend_cert = 1` (the default), the back end
certificate must:

- be issued by a CA in `ssl_backend_ca_list_file` (the system trust
  store by default), and
- have a subjectAltName that matches `ssl_backend_hostname`, or the
  node `hostname` when `ssl_backend_hostname` is not set. An IP address
  is matched against IP address entries. Partial wildcards are not
  accepted.

The same name is sent as the TLS server name (SNI), unless it is an IP
address. If the check fails the node is treated as down, and the error
is logged. Set `ssl_verify_backend_cert = 0` only for test back ends
with self-signed certificates.

## Port multiplexer

New in 2.2. With `mode = MUX` in `[LBSERVER]`, `drlb_server` is
a port multiplexer: it listens on many local TCP and UDP ports, carries
every connection and datagram over one TLS tunnel connection to a peer
DRLB, and the peer delivers each one to the matching service. Only the
tunnel port has to be open between the two servers, and one
certificate pair protects every service.

```
 Server A (mode = MUX)                        Server B (mode = MUX, mux_listen = 1)
 app1 -> 127.0.0.1:5432/tcp --+                 +--> pg1:5432, pg2:5432 (load balanced)
 app2 -> 127.0.0.1:6379/tcp --+== one TLS ===>  +--> 127.0.0.1:6379
 app3 -> 127.0.0.1:514/udp ---+   port 9443     +--> 127.0.0.1:514/udp
 web  <- 127.0.0.1:80 <-------+<===============-+--- 127.0.0.1:8080/tcp (B to A)
```

### Why the port multiplexer

DataReel developed the port multiplexer to cut cloud server costs and
to simplify the network around those servers:

- **One server in place of two or more.** Services that would each
  need a cloud server of their own, because they use the same port or
  must be reached separately, share one server. Each service is a
  channel over one tunnel, delivered to its own process or host at the
  far end. Example: `mux_consolidate_a.cfg`, `mux_consolidate_b.cfg`.
- **Smaller firewall rule sets.** Only the tunnel port is open between
  the sites, however many services are carried. Each new service is a
  new channel in the config, not a new firewall rule or cloud security
  group entry. Example: `mux_firewall_a.cfg`, `mux_firewall_b.cfg`.
- **Encrypts services that are not encrypted.** Every channel rides
  the tunnel's TLS (TLS 1.3 with post-quantum key exchange on OpenSSL
  3.5) with certificates checked on both ends, so a service that speaks
  plain TCP or UDP is protected between the sites without changing it.
  Example: `mux_encrypt_a.cfg`, `mux_encrypt_b.cfg`.
- **Standard port numbers for the same service.** Several instances of
  the same service, for example two databases on 5432, each keep their
  standard port number: each one is its own channel, delivered to its
  own host or port at the far end, and on the near end each
  `[MUXPORT]` can listen on its own address (`127.0.0.2:5432`,
  `127.0.0.3:5432`). Example: `mux_stdports_a.cfg`, `mux_stdports_b.cfg`.
- **Virtual hosting for services that have none.** A service that
  cannot host several sites or tenants on one address and port gets
  that from DRLB: the channel a client connects to picks the instance
  that serves it, and DRLB can also load balance each channel over
  several nodes. Example: `mux_vhost_a.cfg`, `mux_vhost_b.cfg`.

The example configs are in `/usr/share/doc/drlb` (and `etc/` in the
source). Each pair is server A, which opens the tunnel, and server B,
which accepts it; see "Example" below for running them.

### Channels, ports and destinations

Each service is a **channel** with a name, for example `postgres`. The
two servers only have to agree on the names:

- A `[MUXPORT]` is a local port whose connections (TCP) or datagrams
  (UDP) go through the tunnel to the peer.
- A `[MUXDEST]` is where a channel that comes from the peer is
  delivered: one `hostname` and `port`, or a list of `[LBNODE]` names
  load balanced with a `scheme`.

Both servers can have both, so channels go in either direction over the
same tunnel. One server connects the tunnel (`[MUXTUNNEL]`), the other
accepts it (`mux_listen = 1`); after that the direction of the tunnel
does not matter.

When the tunnel comes up each side lists the channels it delivers. A
`[MUXPORT]` whose channel the peer does not deliver is logged as a
WARNING. While no tunnel delivers its channel, a new client of a TCP
port is held for `mux_hold_secs` (10 by default) and its stream opens
as soon as a tunnel comes up; what the client sends meanwhile waits in
the kernel. A client still waiting after `mux_hold_secs` is closed and
counted as refused. While clients are held, a down tunnel tries again
every `mux_retry_secs` instead of backing off. Held clients ride out a
DRLB restart or a short tunnel outage; `mux_hold_secs = 0` closes them
at once instead (they fail fast). UDP datagrams are dropped while no
tunnel is up.

### Load balancing and fail over

- On the delivering side, `nodes = pg1, pg2` with `scheme = LB_RR`,
  `LB_WEIGHTED`, `LB_DISTRIB` or `LB_ASSIGNED` load balances a channel
  over `[LBNODE]`s, with the same dead node handling as the load
  balancer (`retries`, `retry_wait`, `dead_node_secs`,
  `connect_timeout_secs`, node `max_connections`). Weighted and
  distributed send each connection to the node furthest below its share
  (`weight`) of the channel's open connections. `LB_ASSIGNED` matches
  the original client address on the other server against the
  `rules_config_file` rules, with `assigned_default` as the fall back.
  Several channels can share nodes.
- On the sending side, more than one `[MUXTUNNEL]`, or
  `tunnel_connections` greater than 1, gives more tunnels. New streams
  are spread round robin over every tunnel that is up and whose peer
  delivers the channel, so a second DRLB peer is also a fail over
  path. `peer = NAME` in a `[MUXPORT]` keeps a channel to one peer.

### TCP and UDP

- **TCP**: each client connection is a stream. Data, half close
  (`shutdown()` of one direction) and resets are carried to the other
  side. Idle streams are closed after `timeout_secs` when `use_timeout =
  1`, as connections are in the load balancer; set `use_timeout = 0` or
  a longer `timeout_secs` for long idle connections such as database
  pools.
- **UDP**: each client address and port is a flow with its own socket
  to the destination, so replies go back to the right client.
  Datagrams keep their boundaries (one datagram per frame, up to 65,507
  bytes). A flow ends after `mux_udp_idle_secs` without datagrams.
  Over a TCP tunnel UDP becomes reliable and ordered, and loss on the
  network between the servers shows up as delay; syslog, SNMP traps,
  DNS and similar traffic work well, latency sensitive voice or video
  is better left off the tunnel.

### Flow control

Each TCP stream has its own window (`mux_stream_window`, 256 KB): a
side sends no more than the window until the other side has delivered
the data to its local socket. A service that stops reading stops only
its own stream; the other streams keep moving. When the tunnel's send
queue is over `mux_tunnel_buffer`, local TCP sockets are not read until
it drains below half; UDP datagrams are dropped (and counted) only when
the queue is over `mux_tunnel_buffer + mux_udp_queue_bytes`. Every
local socket gets one frame (`mux_frame_size`, 16 KB) per turn, so a
bulk transfer cannot starve small interactive streams.

The tunnel is one TCP connection, so a lost packet between the servers
delays all of its streams for a moment (TCP head-of-line blocking).
`tunnel_connections = 2` or more spreads the streams over several
connections.

### Security

- The tunnel uses TLS with the same settings and defaults as the SSL
  bridge (TLS 1.2 minimum, hybrid ML-KEM key exchange first on OpenSSL
  3.5 builds, the FIPS build on RHEL 8 FIPS hosts). `[SSLCONFIG]` is
  required.
- **Mutual TLS**: the accepting server requires a client certificate
  signed by `ssl_client_ca_list_file` (`ssl_verify_client = 1`). The
  connecting server sends its `ssl_cert_file` as the client certificate
  and checks the peer certificate against `ssl_backend_ca_list_file`
  and the `[MUXTUNNEL]` `remote_host` (or `ssl_hostname`).
- `mux_allowed_peers` limits which peers may connect: the peer's
  `mux_peer_name` must be in the list and in the peer's certificate
  (subjectAltName DNS name or common name).
- A server only connects to the destinations in its own config, chosen
  by channel name; nothing the peer sends becomes an address. It is not
  an open proxy.
- **Plain TCP**: without an `[SSLCONFIG]` section the config is an
  error, unless `mux_allow_plain = 1`. Then the tunnel is not encrypted
  or authenticated, and the server prints and logs a WARNING every time
  it starts. Use it for tests on one host or inside an already
  encrypted network only. Both servers must use the same choice.

Make the tunnel certificates with a private CA, one certificate per
server with its `mux_peer_name` as a subjectAltName DNS name, for
example:

```
openssl req -x509 -newkey rsa:3072 -nodes -keyout tunnel_ca.key -out tunnel_ca.crt -days 3650 -subj "/CN=DRLB tunnel CA"
openssl req -newkey rsa:3072 -nodes -keyout drlb-a.key -out drlb-a.csr -subj "/CN=drlb-a.example.com"
echo "subjectAltName=DNS:drlb-a.example.com" > drlb-a.ext
openssl x509 -req -in drlb-a.csr -CA tunnel_ca.crt -CAkey tunnel_ca.key -CAcreateserial -days 825 -extfile drlb-a.ext -out drlb-a.crt
```

### Example

`/usr/share/doc/drlb/mux_example_a.cfg` and `mux_example_b.cfg` are a
complete pair: A carries PostgreSQL, Redis and syslog to B, B load
balances PostgreSQL over two nodes, and B's port 8080 is carried back
to A's web server. Run each as a templated service, for example
`systemctl enable --now drlb_server@app_mux` with the config in
`/etc/drlb/app_mux.cfg`. On B open only the tunnel port:

```
# firewall-cmd --permanent --new-zone=drlb-tunnel
# firewall-cmd --permanent --zone=drlb-tunnel --add-source=<server A address>
# firewall-cmd --permanent --zone=drlb-tunnel --add-port=9443/tcp
# firewall-cmd --reload
```

`mux_replication_a.cfg` and `mux_replication_b.cfg` carry the database
replication of two packages (channels `osa_repl` and `oca_repl`) from
server A to server B over one tunnel port, 2073, so the firewall
between the sites needs only 2073/tcp. Each package's replication
client on A connects to its `[MUXPORT]` on `127.0.0.1`, and B delivers
each channel to that package's database. The packages keep separate
streams: a stopped or slow replica of one does not hold up the other.
Replication connections stay open and may be idle for long periods, so
these configs set `use_timeout = 0`, and server A sets
`mux_hold_secs = 30` so a replication client that reconnects while the
tunnel is down waits for it. This pair is the config that carries the
OSA and OCA replication (DataReel gxObjRepl) in production, with the
names, addresses and paths changed. Server A's `remote_host` is server
B's IP address, so server B's tunnel certificate has that address in
its subjectAltName (or set `ssl_hostname` in `[MUXTUNNEL]` to a name in
the certificate). The replication copies check their own certificates
against the address the primary connects to, `127.0.0.1`, so the copy
certificates need `IP:127.0.0.1` in their subjectAltName; they are
separate from the tunnel certificates.

Example pairs for each use in "Why the port multiplexer", all in
`/usr/share/doc/drlb`:

| Use | Server A (opens the tunnel) | Server B (accepts it) | Tunnel port |
|---|---|---|---|
| One cloud server in place of two or more | `mux_consolidate_a.cfg` | `mux_consolidate_b.cfg` | 9443 |
| One open port in place of many firewall rules | `mux_firewall_a.cfg` | `mux_firewall_b.cfg` | 443 |
| Encryption for services that have none | `mux_encrypt_a.cfg` | `mux_encrypt_b.cfg` | 9443 |
| Standard port numbers for several instances | `mux_stdports_a.cfg` | `mux_stdports_b.cfg` | 9443 |
| Virtual hosting for a service that has none | `mux_vhost_a.cfg` | `mux_vhost_b.cfg` | 9443 |
| Database replication of two packages | `mux_replication_a.cfg` | `mux_replication_b.cfg` | 2073 |
| PostgreSQL, Redis and syslog, both directions | `mux_example_a.cfg` | `mux_example_b.cfg` | 9443 |

Each pair passes `--check-config` as shipped (after the certificate
files exist) and was run end to end in the 2.2 tests, with every
channel delivered.

`[MUXPORT]` ports that only local processes use should listen on
`127.0.0.1` (`listen_ip_addr`) and need no firewall rule.

### Settings

`[LBSERVER]`:

| Setting | Default | Meaning |
|---|---|---|
| `mode` | `LB` | `LB` (load balancer) or `MUX` (port multiplexer) |
| `mux_listen` | `0` | Accept tunnels on `port` and `listen_ip_addr` |
| `mux_peer_name` | host name | This server's name, sent to peers. Letters, digits, `-`, `_` and `.`, up to 64. |
| `mux_allowed_peers` | any | Comma separated peer names allowed to connect; each must also be in its certificate |
| `mux_allow_plain` | `0` | Allow a tunnel without TLS when there is no `[SSLCONFIG]` (WARNING at every start) |
| `mux_frame_size` | `16384` | Largest TCP data frame, 1024-65535 |
| `mux_stream_window` | `262144` | Flow control window per TCP stream, 65536-16777216 |
| `mux_max_streams` | `1024` | Open streams and UDP flows per tunnel, 1-65535 |
| `mux_tunnel_buffer` | `1048576` | Queued tunnel bytes before local TCP sockets pause |
| `mux_udp_queue_bytes` | `1048576` | Extra queue for UDP before datagrams are dropped |
| `mux_udp_idle_secs` | `60` | Idle seconds before a UDP flow ends |
| `mux_udp_max_flows` | `4096` | UDP flows per `[MUXPORT]` |
| `mux_keepalive_secs` | `15` | Keepalive interval; a tunnel with no data for 3 intervals is closed, and the log line has the socket's TCP state |
| `mux_retry_secs` | `5` | First reconnect wait; it doubles after each failure up to 60 seconds |
| `mux_hold_secs` | `10` | Seconds a new TCP client waits for a tunnel before it is closed (0 to 300; 0 closes it at once) |

`timeout_secs`/`use_timeout` (idle TCP streams), `connect_timeout_secs`,
`retries`, `retry_wait`, `dead_node_secs`, `rules_config_file`,
`resolve_assigned_hostnames`, `somaxconn` and the logging and stats
settings work as in the load balancer. `scheme`, throttling, HTTP
forwarding and the buffer settings are not used in MUX mode.

`[MUXTUNNEL]` (a peer to connect to, any number):

| Setting | Default | Meaning |
|---|---|---|
| `name` | `remote_host` | Name for logs and stats |
| `remote_host` | required | Peer host name or address |
| `remote_port` | required | Peer tunnel port |
| `tunnel_connections` | `1` | Parallel tunnel connections to this peer, 1-16 |
| `ssl_hostname` | `remote_host` | Name checked in the peer certificate |

`[MUXPORT]` (a local port carried to a peer):

| Setting | Default | Meaning |
|---|---|---|
| `channel` | required | Channel name, unique among the `[MUXPORT]`s |
| `protocol` | `TCP` | `TCP` or `UDP` |
| `listen_ip_addr` | all addresses | Local IPv4 address to listen on |
| `port` | required | Local port |
| `peer` | any peer | Only use tunnels to the peer with this `mux_peer_name` |

`[MUXDEST]` (where a channel from a peer is delivered):

| Setting | Default | Meaning |
|---|---|---|
| `channel` | required | Channel name, unique among the `[MUXDEST]`s (at most 512) |
| `protocol` | `TCP` | `TCP` or `UDP`; must match the peer's `[MUXPORT]` |
| `hostname`, `port` | | One destination, or |
| `nodes` | | Comma separated `[LBNODE]` names |
| `scheme` | `LB_RR` | `LB_RR`, `LB_WEIGHTED`, `LB_DISTRIB` or `LB_ASSIGNED` for `nodes` |
| `assigned_default` | `LB_RR` | Fall back for `LB_ASSIGNED`, or `LB_NONE` |

`[SSLCONFIG]` adds:

| Setting | Default | Meaning |
|---|---|---|
| `ssl_verify_client` | `1` | Tunnel listener: require a client certificate |
| `ssl_client_ca_list_file` | not set | CAs trusted for client certificates; required with `mux_listen = 1` and `ssl_verify_client = 1` |

### Stats and logs

The stats report adds one line per tunnel (state, peer, open and total
streams, bytes each way, queued bytes, round trip time), per
`[MUXPORT]` (streams, refused clients, bytes, dropped datagrams) and per
`[MUXDEST]` (streams, connect failures, bytes, dropped datagrams). The
log has every tunnel up and down with the TLS protocol, cipher and key
exchange group and the peer's channels, refused peers and the reason,
and with `log_level = 2` every stream open and close.

A tunnel that receives nothing for 3 keepalive intervals is closed,
because the network path or the peer is down: with the default
`mux_keepalive_secs = 15`, an outage of about 45 seconds closes it, and
the log says `closed: no data from the peer for N secs (network or peer
down)`. Each peer sends a keepalive every interval and the other side
answers it, so a busy or idle tunnel never closes this way while the
path works. The connecting side then reconnects after `mux_retry_secs`
(doubling up to 60 seconds while the peer stays unreachable), and new
TCP clients wait up to `mux_hold_secs` for it. A lower
`mux_keepalive_secs` (for example 5) detects an outage sooner, in about
15 seconds; a higher one rides out short network drops without closing
the tunnel. Each peer's own setting decides when that peer closes the
tunnel.

```
closed: no data from the peer for 46 secs (network or peer down), tcp: retransmits 6 (total 9), rto 25600 ms, unacked 3, last recv 46012 ms ago, last ack 45980 ms ago, rtt 43 ms, queued 0 (1 streams reset)
```

The log line also has the socket's TCP state. Retransmits, a backed off
rto and unacked data mean the network path to the peer was lost (both
ends usually log it); no retransmits and no unacked data mean the peer
itself stopped answering.

### Capacity

Defaults follow common stream multiplexing practice: a 256 KB stream
window, a common default in stream multiplexing libraries, and up to
1024 open streams per tunnel (HTTP/2 servers typically allow about 100
to 128 per connection). One
event loop thread carries all tunnels of a config. In the 2.2
tests on one 4 core test host (two DRLB processes, TLS 1.3 with
X25519MLKEM768), one tunnel carried:

- about 2 Gbit/s of TCP echo traffic each way,
- 8,000 concurrent open TCP streams (with `mux_max_streams = 8192`),
- more than 50,000 UDP datagrams per second of 200 bytes (the test
  client's limit).

Each new stream on the delivering side uses a short lived thread for
the connect, so very high connection rates (thousands of new
connections per second) are better spread over several DRLB processes
with their own tunnel ports. Raise the open file limit (see Tuning) for
more than about 500 streams: each stream uses one socket on each side.

### Wire protocol

The tunnel protocol (DRMX version 1) is described at the top of
`src/mux.cpp`: a 12 byte frame header (version, type, channel, stream
id, length, flags) and the frame types HELLO, OPEN, OPEN_OK, OPEN_FAIL,
DATA, WINDOW, FIN, RST, DGRAM, PING, PONG and GOAWAY. A peer that sends
a malformed frame, data past its window or anything before HELLO is
disconnected with the reason in the log. Both servers of a tunnel need
DRLB 2.2 or later.

## How DRLB compares

DRLB is compared here with kinds of tools, not with named products.
"Typical" means what tools of that kind usually offer out of the box;
a given tool may do more with add-ons or extra configuration.

| Feature | DRLB 2.2 | Typical TCP load balancers | Typical TLS wrapper utilities | SSH-style port forwarding | Typical VPNs | Typical tunnel and port multiplexer tools |
|---|---|---|---|---|---|---|
| Load balance TCP over back end nodes | Yes: round robin, weighted, distributed, assigned by client address | Yes | No | No | No | Sometimes |
| Dead node fail over and retries | Yes | Yes | No | No | No | Sometimes |
| TLS termination and TLS to back ends | Yes, with certificate and host name checks | Usually | Yes | Own protocol, not TLS | Own protocol | Usually TLS |
| Post-quantum key exchange (hybrid ML-KEM) and ML-DSA certificates | Yes, by default on OpenSSL 3.5 | Varies | Varies | Varies | Varies | Varies |
| FIPS build on the RHEL 8 validated OpenSSL | Yes (separate package) | Varies | Varies | Through the OS | Varies | Rarely |
| Many local ports carried over one connection | Yes, named channels | No | One port per tunnel | Yes | Yes (whole network) | Yes |
| UDP carried, datagram boundaries kept | Yes, per client flow | Sometimes | No | No | Yes | Sometimes |
| Channels in both directions over one tunnel | Yes | No | No | Yes | Yes | Usually one direction per rule |
| Load balancing at the far end of a tunnel, per channel | Yes, all four schemes | No | No | No | No | Rarely |
| Per stream flow control (a slow service only stops its own stream) | Yes | Not applicable | Not applicable | Yes | Not applicable | Varies |
| Mutual TLS with allowed peer names | Yes | Varies | Varies | Keys per user | Yes | Varies |
| Reaches only the destinations in its own config | Yes | Yes | Yes | No: any host the remote side can reach, unless restricted | No: the whole routed network | Varies |
| Needs a network interface, routes or kernel modules | No | No | No | No | Yes | No |
| Needs user accounts or a shell on the far server | No | No | No | Yes | No | No |
| Plain TCP only on request, with a warning at every start | Yes | Not applicable | Not applicable | Not applicable | Not applicable | Varies |
| Runs as an unprivileged sandboxed systemd service, RPMs for RHEL 8, 9 and 10 | Yes | Varies | Varies | Through the OS | Varies | Varies |
| Dependencies | C++17 standard library, POSIX, OpenSSL | Varies | OpenSSL or similar | The OS | Kernel or driver support | Often a language runtime |
| X-Forwarded-For for HTTP | Yes | Usually | No | No | No | Sometimes |
| Log and stats files with rotation | Yes | Usually | Varies | System log | Varies | Varies |
| License | GPL version 3 or later | Varies | Varies | Varies | Varies | Varies |

When something else fits better:

- For full network access between sites (any host, any port, routing),
  use a VPN; DRLB carries named services only.
- For HTTP routing by path, header or cookie, use an HTTP aware proxy;
  DRLB balances TCP connections.
- For latency sensitive UDP such as voice or video, send the traffic
  directly or over a VPN; over a DRLB tunnel, UDP rides on TCP.

## Tuning

Any change to kernel settings or user limits must be made with care
and tested on development servers first. Wrong limits can make a
server unusable.

### Open file limits

Each client connection uses two file descriptors (client and back end)
and one thread. The default soft limit for open files on RHEL 8, 9 and
10 is 1024, which is too low for a busy load balancer.

`/etc/security/limits.conf` does not apply to systemd services. The
DRLB unit files set:

```
[Service]
LimitNOFILE=65535
```

To change it, use a drop-in file so RPM updates keep your setting:

```
# systemctl edit drlb_server        # or drlb_server@<name>, drlb_ssl_server

[Service]
LimitNOFILE=262144

# systemctl restart drlb_server
```

To change the limit of a running process for testing:

```
# pgrep -a -x 'drlb_server|drlb_ssl_server'
# prlimit --pid <pid> --nofile=32767:65535
```

When you run the server from a shell, set the limits in that shell
first:

```
# ulimit -n 32767
# ulimit -H -n 65535
```

To check the limits and the open files of the DRLB processes:

```
# pids=$(pgrep -x 'drlb_server|drlb_ssl_server')
# for p in $pids; do grep -i 'open files' /proc/$p/limits; done
# for p in $pids; do ls /proc/$p/fd | wc -l; done
```

A server started as `drlb_ssl_server` shows under that name in the
process list, so look for both names.

### Kernel tuning

A load balancer under high load needs kernel tuning. The values below
are for very high volume; you may not need many of them. Test each one
with your application and your number of front end and back end
connections.

Save the current value before you change a setting:

```
# sysctl fs.file-max | tee -a /root/sysctl_org_settings.txt
```

Put the settings in a file in `/etc/sysctl.d` and load it:

```
# vi /etc/sysctl.d/01-lb.conf
# sysctl -p /etc/sysctl.d/01-lb.conf
```

File handles, the maximum number of open files on the system:

```
fs.file-max = 25000000
```

Sockets, for large numbers of concurrent connections. The server uses
one local port per back end connection, so widen the local port range.
`net.ipv4.tcp_tw_recycle` was removed from the kernel and must not be
set.

```
net.ipv4.ip_local_port_range = 1024 65535
net.ipv4.tcp_tw_reuse = 1
net.ipv4.tcp_fin_timeout = 60
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_max_syn_backlog = 4096
net.ipv4.tcp_syncookies = 1
net.core.somaxconn = 4096
```

`net.core.somaxconn` caps the `somaxconn` config setting (the listen
backlog). The kernel default is 4096 on RHEL 9 and 10 and 128 on
RHEL 8. Check it with `cat /proc/sys/net/core/somaxconn`, and set
`somaxconn` in `[LBSERVER]` to match.

DRLB is a user space proxy and does not need IP forwarding. If the
server listens on a floating address (`listen_ip_addr`) that is moved
between servers, allow binding to an address that is not assigned yet:

```
net.ipv4.ip_nonlocal_bind = 1
```

Threads, the number of threads and memory maps a process can have. Do
not set a value lower than the current one (`kernel.pid_max` and
`vm.max_map_count` are already higher on some systems):

```
kernel.threads-max = 5000000
vm.max_map_count = 128000
```

Process scheduler. Increase the time a process runs before the kernel
considers moving it to another core. On RHEL 9 and 10 this setting
moved from sysctl to debugfs and is not kept across reboots:

```
RHEL 8, in /etc/sysctl.d:
kernel.sched_migration_cost_ns = 5000000

RHEL 9 and RHEL 10:
# echo 5000000 > /sys/kernel/debug/sched/migration_cost_ns
```

```
kernel.sched_autogroup_enabled = 0
```

### Process monitoring

Shell commands to watch DRLB CPU, memory, thread and file use under
load:

```
$ watch -n 1 'ps -o %cpu,%mem,pid,etime,nlwp,args -C drlb_server,drlb_ssl_server'
$ pids=$(pgrep -x 'drlb_server|drlb_ssl_server')
$ for p in $pids; do grep -i -E 'vmsize|vmrss|threads' /proc/$p/status; done
$ for p in $pids; do ls /proc/$p/fd | wc -l; done
```

`nlwp` is the number of threads. A script that logs these every
second:

```
#!/bin/bash
# Log open files, memory and threads of each DRLB server process
log=/tmp/watch_drlb_proc.log
pgrep -a -x 'drlb_server|drlb_ssl_server' | tee -a ${log}
while true; do
    date | tee -a ${log}
    for p in $(pgrep -x 'drlb_server|drlb_ssl_server'); do
        echo "pid ${p} open files: $(ls /proc/${p}/fd 2>/dev/null | wc -l)"
        grep -i -E 'vmsize|threads' /proc/${p}/status
    done | tee -a ${log}
    echo "" | tee -a ${log}
    sleep 1
done
```

The stats file shows connections per second and open connections per
node, see [Statistics](#statistics).

## Testing

### Regression tests

From the top of the source tree, after `make`:

```
$ make test
```

This runs five suites against `./drlb_server`:

| Suite | Checks |
|---|---|
| `tests/drlb_tests.py` | The 1.60 TCP regression suite: schemes, fail over, HTTP forwarding, large transfers, timeouts, resource exhaustion, shutdown |
| `tests/ssl_bridge_tests.py` | The 1.60 SSL bridge suite: front end TLS, back end TLS and certificate checks, protocols |
| `tests/compat_tests.py` | 2.0 checks: config compatibility, the `drlb_ssl_server` name, stats and log files, rotation, signals, limits, throttling |
| `tests/pqc_tests.py` | Post-quantum TLS: ML-KEM groups, ML-DSA certificates, crypto policy |
| `tests/mux_tests.py` | 2.2 port multiplexer: TCP and UDP channels both ways, load balancing, 300 concurrent streams, throughput, head-of-line, half close, reconnect, keepalive timeout, mutual TLS and peer checks, malformed frames, config checks |

The tests start their own back end servers on 127.0.0.1 and use ports
18000-18399. They need Python 3.7 or later and the `openssl` command.
Each check prints PASS or FAIL, and a suite exits non-zero if any check
fails.

RHEL 8's default `python3` is 3.6, which is too old. Install Python
3.11 and pass it to make:

```
# dnf -y install python3.11
$ make test PYTHON=python3.11
```

A suite can also be run on its own, for example
`python3 tests/compat_tests.py ./drlb_server`. To test with
AddressSanitizer, build `make asan` and pass `./drlb_server_asan`.

### Load tests

`tests/load/run_load_tests.py` runs load and stress tests (scale out,
fail over, mixed back end capacity, TLS overhead, idle connections)
against simulated back ends and writes CSV files and PNG charts to
`tests/load/results`. It needs `ab` (`dnf install httpd-tools`) and
matplotlib (`dnf install python3-matplotlib`; on RHEL 8 install
matplotlib for Python 3.11 with `python3.11 -m pip install matplotlib`).
See `tests/load/README.txt`.

```
$ python3 tests/load/run_load_tests.py --quick scale_out failover
```

### Testing with Apache

A simple way to test a config is with Apache on a few virtual machines.
`docs/apache_test` has two PHP pages: `index.php` shows the name of the
server that answered, and `loop.php` keeps a connection open and
prints a line every second, to test persistent connections. Copy them
to the web root of each back end:

```
$ cd docs/apache_test
$ chmod 644 *.php
$ for s in 192.168.122.111 192.168.122.112 192.168.122.113 192.168.122.114; do
>   scp -p *.php username@${s}:/var/www/html/
> done
```

Start the server with the example round robin config. It uses those
four addresses on port 80 and listens on port 8080. Its log and stats
files are in `/var/log/drlb`, so override them when you run it as a
user:

```
$ ./drlb_server --config-file=etc/http_rr_test.cfg --log-file=/tmp/http_rr.log \
    --stats-file=/tmp/http_rr_stats.log --verbose
```

Connect, assuming the server runs on 192.168.122.1:

```
$ curl http://192.168.122.1:8080/
$ curl -N http://192.168.122.1:8080/loop.php     # persistent connection
```

Repeat the first command to see each back end answer in turn.

Firefox opens at most 6 persistent connections to one server. To test
more from one browser, open `about:config`, search for
`network.http.max-persistent-connections-per-server` and raise the
value.

## Support

Bugs and questions: https://datareel.com/contact.php

Security design: [SECURITY_DESIGN.md](SECURITY_DESIGN.md)
(https://datareel.com/drlb/security_design.php).

AI-assisted install, upgrade and support:
[AGENTS.md](../AGENTS.md) (https://datareel.com/drlb/ai_assisted_guide.php).
Before any AI assistance, review your organization's AI usage policies
and get formal written management approval; use only approved
enterprise AI models. The agent assists your administrators, who run or
approve every step; it never acts on its own.

Source code and downloads: https://datareel.com/downloads/drlb/
