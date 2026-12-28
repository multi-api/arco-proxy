# Operating arco-proxy

How to install, configure, size, watch, reload and upgrade the proxy, and what each of its errors means. What it does not
do, or does otherwise than PostgreSQL, is in [Limitations](limitations.md).

- [Installing](#installing)
- [Configuration reference](#configuration-reference)
- [Authentication and TLS](#authentication-and-tls)
- [Pools and limits](#pools-and-limits)
- [Memory](#memory) and [sizing](#sizing)
- [Timeouts and what a client sees](#timeouts-and-what-a-client-sees)
- [Errors the proxy sends](#errors-the-proxy-sends)
- [What to watch and alert on](#what-to-watch-and-alert-on)
- [Metrics](#metrics)
- [Reload](#reload)
- [Shutdown](#shutdown)
- [Upgrading](#upgrading)
- [Admin console](#admin-console)
- [HTTP endpoint and status page](#http-endpoint-and-status-page)
- [Logs](#logs)

## Installing

Each version is published as a pre-release on the releases page of the repository, with an archive for `linux-amd64` and
one for `linux-arm64` (the binary, its `.sha256`, `LICENSE`, `NOTICE` and `THIRD-PARTY-LICENSES`), and as the container
image `ghcr.io/multi-api/arco-proxy:<version>` for both architectures. A published version is never replaced.

The same can be built from the repository, with only Docker installed:

```sh
scripts/release-build
```

This writes, for the architecture of the machine (or the one given, `amd64` or `arm64`), the binary
`dist/arco-proxy-<version>-linux-<arch>` with its `.sha256`, `LICENSE`, `NOTICE` and `THIRD-PARTY-LICENSES`, and loads the
image `arco-proxy:<version>`, which holds the same.

### The binary

It is static and needs nothing else on the machine. Its only arguments are `--config <path>`, or `--version` alone,
which prints the version and exits. With any other, or with an `ARCO_LOG` it does not know, it exits with code 2.

### The image

It has no shell, runs as user 65532, and reads `/etc/arco-proxy/arco-proxy.toml` unless it is given other arguments. The
label `org.opencontainers.image.version` is its version, and `org.opencontainers.image.revision` names the commit it was
built from.

```sh
docker run -d --name arco-proxy --stop-timeout 45 --ulimit nofile=16384:16384 \
  -v /etc/arco-proxy:/etc/arco-proxy:ro -e SHOP_DB_PASSWORD -p 5432:5432 arco-proxy:<version>
```

- **This line has not been run as written**: try it first.
- The files must be readable by user 65532.
- Mount the directory, not the file: a file mounted by itself stays the old one when it is [replaced by
  rename](#reload). `docker kill -s HUP arco-proxy` reloads.
- `docker stop` kills a container after 10 seconds, which is less than the default `shutdown_grace`. Give it more, as above.
- The port to publish is the one in `node.listen`.

### A systemd unit

The unit needs a user of its own:

```sh
useradd --system --no-create-home --shell /usr/sbin/nologin arco
```

It has a fixed user and not `DynamicUser=`, because the configuration has to be readable by it and by nobody else, and
because only that user and root can connect to the socket of the [admin console](#admin-console).

```ini
[Unit]
Description=arco-proxy
Wants=network-online.target
After=network-online.target

[Service]
User=arco
ExecStart=/usr/local/bin/arco-proxy --config /etc/arco-proxy/arco-proxy.toml
ExecReload=/bin/kill -HUP $MAINPID
# Longer than node.shutdown_grace.
TimeoutStopSec=45s
Restart=on-failure
LimitNOFILE=16384
# For the socket of the admin console: /run/arco-proxy.
RuntimeDirectory=arco-proxy
RuntimeDirectoryMode=0700
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

**Neither this command nor the unit has been run**: try them on your system first. The configuration and the files it
names should be readable by the user `arco` and nobody else. `systemctl reload` only sends the signal; whether the new
configuration was taken is [in the log](#logs). For passwords that change while the proxy runs use `file`, not `env`: a
process keeps the environment it was started with.

### Open files

Every client, server connection and listener is a file descriptor. The most the proxy opens is about

```
max_clients + max_unauthenticated + the sum of upstream_max
  + 16 (cancel requests)
  + 36 if [http] is set, + 16 if [admin] is set
  + 3 listeners and a few dozen for the runtime and files
```

With the defaults that is a little over 7,000 plus the sum of `upstream_max`, while a process usually starts with a
limit of 1,024. Set it, as in the two examples above. When the limit is reached, `accept_failed` is logged.

## Configuration reference

One TOML file. A pool's password, and `admin.password` and `http.password`, are each written as one of
`{ env = "NAME" }`, `{ file = "/path" }` (trailing line ends are dropped) or `{ value = "..." }`; an empty one is
refused. Durations are a whole number with `ms`, `s`, `m` or `h` (`"500ms"`, `"5m"`), sizes a whole number with `KiB`,
`MiB` or `GiB`. A configuration with an error is refused as a whole.

The last column says what a reload does with a changed value: **yes**, it is in force at once; **restart**, the running
value stays until the process is restarted; **new connections**, only server connections opened from then on have it.

| Setting | Default | Unit, values and limits | Reload |
|---|---|---|---|
| `node.listen` | `0.0.0.0:5432` | address and port for clients | restart |
| `node.max_clients` | `5000` | logged-in clients, at least 1 | yes |
| `node.query_wait_timeout` | `30s` | longest wait for a server connection, at least 100 ms | yes |
| `node.server_idle_timeout` | `60s` | an unused server connection is closed after it, at least 1 s | yes |
| `node.server_lifetime` | `1h` | a server connection older than this is closed when it is not in use, at least 10 s | yes |
| `node.connect_timeout` | `120s` | longest time to open and log in a server connection, at least 1 s | yes |
| `node.prepared_cache_size` | `200` | prepared statements kept per server connection, at least 1 | new connections |
| `node.client_write_timeout` | `30s` | see [Timeouts](#timeouts-and-what-a-client-sees), at least 1 s | yes |
| `node.idle_in_transaction_timeout` | `60s` | at least 1 s; `0` turns it off | yes |
| `node.client_idle_timeout` | `30m` | at least 10 s; `0` turns it off | yes |
| `node.startup_timeout` | `10s` | from accept to the end of authentication, at least 1 s | yes |
| `node.max_unauthenticated` | `2000` | connections that have not finished authentication, at least 1 | yes |
| `node.shutdown_grace` | `30s` | time running transactions get at shutdown; may be 0 | yes |
| `node.memory_limit` | `256MiB` | client data the proxy holds, at least `64MiB`; see [Memory](#memory) | yes |
| `node.max_server_message` | `64MiB` | the longest message taken from a server, such as a row of a result; from `64KiB` to `64MiB`. A guard, not a matter of memory: see [Memory](#memory) | yes, for each server connection from its next transaction on |
| `node.cancel_permits_per_pool` | `4` | cancel requests on their way to servers for one pool, at least 1 | yes |
| `node.tls.cert_file` | none | PEM certificate chain for clients; `[node.tls]` needs it and `key_file` | restart |
| `node.tls.key_file` | none | PEM private key | restart |
| `node.tls.required` | `false` | refuse clients without TLS | yes (restart if the certificate or key changes with it) |
| `upstreams.<name>.host` | required | host name of the PostgreSQL | yes |
| `upstreams.<name>.port` | `5432` | | yes |
| `upstreams.<name>.upstream_max` | required | server connections of all pools of the upstream, at least 1 | yes |
| `upstreams.<name>.tls` | `verify-full` | `verify-full`, `require` or `disable` | yes |
| `upstreams.<name>.ca_file` | none | PEM certificates trusted beside the Amazon RDS ones; only with `verify-full` | yes |
| `pools.upstream` | required | the name of an upstream | yes |
| `pools.database` | required | the database clients ask for | yes (another name is another pool) |
| `pools.upstream_database` | `database` | the database on the server | yes |
| `pools.user` | required | the role, toward clients and server | yes (another name is another pool) |
| `pools.password` | required | the role's password | yes |
| `pools.pool_size` | required | server connections of the pool, from 1 to `upstream_max` | yes |
| `pools.max_clients` | none | clients logged in to the pool, at least 1; without it only `node.max_clients` applies. See [Pools and limits](#pools-and-limits) | yes, for new logins |
| `admin.listen` | required in `[admin]` | `unix:/absolute/path` or a loopback address; without `[admin]` there is no console | restart |
| `admin.password` | none | required when `listen` is an address | yes (restart if `listen` changes with it) |
| `http.listen` | required in `[http]` | address and port; without `[http]` there is no HTTP listener | restart |
| `http.password` | none | required when `listen` is not loopback | yes (restart if `listen` changes with it) |
| `http.status_page` | `true` | serve the page at `/` | yes (restart if `listen` changes with it) |

Adding or removing a whole `[admin]`, `[http]` or `[node.tls]` section needs a restart. `ARCO_LOG` in the environment
sets the level of the log.

## Authentication and TLS

- **Client authentication is SCRAM-SHA-256 only.** No MD5, no `trust`. Toward PostgreSQL the proxy answers
  SCRAM-SHA-256 or MD5 with the password from its configuration, and accepts a server that asks for no password
  (`trust`); it refuses a server that asks for a cleartext password.
- A server may ask for up to 10,000,000 SCRAM iterations. The proxy derives the key anew for every server connection it
  opens, off the threads that serve clients; at high counts that is seconds of CPU per connection.
- **TLS toward PostgreSQL verifies the certificate and the host name by default** (`tls = "verify-full"`), against the
  Amazon RDS CA bundle embedded in the binary plus an optional `ca_file`, **not** against the public CAs of the
  operating system. Other options: `tls = "require"` (encrypted, not verified) and `tls = "disable"`.
- **TLS toward clients** is off unless `[node.tls]` gives a certificate and key; with `required = true` a client whose
  connection is not TLS is refused with `28000` before authentication.

## Pools and limits

- There is one pool per (database, user) pair, and two pools of one pair are refused. A server connection is opened for
  one pool and never serves another.
- `pool_size` limits the server connections of a pool, `upstream_max` those of all pools of one upstream. When the
  upstream's budget is used up, a pool is owed `upstream_max` divided by the number of pools that hold a connection or
  wait for one: a unit is taken only from a pool that holds more than that. An idle connection keeps its pool's claim
  until `server_idle_timeout`, so a busy pool already at its share waits rather than take another pool's idle
  connection.
- **That sharing moves only connections that are idle or being returned.** Nothing is taken from a running transaction.
  So a pool whose `pool_size` equals `upstream_max` can hold every server connection of the upstream in long
  transactions or statements while the other pools' clients wait and get `53300`. Keep `pool_size` well below
  `upstream_max`: with `upstream_max = 20` and ten tenants at `pool_size = 5`, a tenant that misbehaves holds 5 at most
  and 15 stay for the others; it takes four such tenants to hold all 20.
- **`max_clients` of the node counts the clients of all pools together.** Without a limit of its own, one tenant can
  take every client place, and the logins of all others are then refused with `53300`. **`max_clients` of a pool** limits
  the clients logged in to that (database, user). A login beyond it gets `53300`, `too many clients for this pool
  (max_clients)`, only after its password was accepted; nobody waits for a place.
- The sum of the pools' `max_clients` may exceed the node's, and so may a single one: pools are seldom full at the same
  time. **The node's limit is what protects the process**, so size it for the machine, and give each pool what one tenant
  may take of it.
- **A connection the proxy closes keeps its place until PostgreSQL has let go of it**, and so does an opening that it
  gives up, so that PostgreSQL does not have more of them than the limits say. That usually takes a few milliseconds.
  There are two exceptions. PostgreSQL gets 1 second, and then the place is given away although it may still have the
  connection; `arco_proxy_server_close_timeouts_total` counts these. And if the proxy itself breaks off a login at the
  server (which asks for a cleartext password, say, or cannot prove that it knows the password itself), the place is free as
  soon as the socket is closed, and nothing is counted.
- A client that finds no free server connection waits, in order of arrival, for at most `query_wait_timeout`, and then
  gets `53300`. A full pool never closes or bans itself.
- **`query_wait_timeout` bounds the whole wait**, the opening of a new connection included. A client waiting for an
  Aurora cluster to resume from 0 ACU needs a `query_wait_timeout` long enough for that; `connect_timeout` bounds the
  opening itself.
- At most 16 cancel requests are on their way to servers at once, and at most `cancel_permits_per_pool` for one pool;
  further ones are dropped. A cancel request reaches the server connection the client holds at that moment, and nothing
  at any other time.
- **The limits are those of one process.** Several proxies in front of one PostgreSQL know nothing of each other: the sum of
  their `upstream_max` has to fit in its `max_connections`, with some room for connections it is still closing.
- Each client may keep at most 10,000 named statements and 64 MiB of statement text.
- A message of a client larger than 64 MiB is refused. One of a server, for example a row, is refused beyond
  `max_server_message` (64 MiB unless it is set lower), and the report of a parameter or the tag that ends a
  statement, which the proxy reads whole, beyond 1 MiB as well: it is not read, its server connection is closed, and
  the client gets `FATAL 08006`,
  `the server connection was closed: a message of the reply exceeds max_server_message, or 1 MiB if it is the report of a parameter or the end of a statement`.
- **A message of a server longer than 64 KiB is passed on as it arrives.** If the server connection is lost in the middle of
  one, or the client has to be cut there (a shutdown, `client_write_timeout`), the client's connection is closed without an
  error: whatever the proxy wrote would be read as more of the message. Over TLS the end of the
  stream is still announced, unless it was closed because the client did not read.
- **Failed logins are limited** to 10 wrong passwords per minute per (source address, database, user); an IPv6 source
  counts as its /64. A login with the right password never uses up that budget, but while a key is at its limit every
  login for it is refused with `53300`, the right password included. So one stale deployment with an old password behind
  the same source address (the same NAT) can lock out correct logins for that database user until it stops. A login that
  is cut after the server's first SCRAM message, by `startup_timeout` or a lost connection, counts as a failed one.
- **Laravel sends `client_encoding` when it connects**, so each of its logins briefly takes a server connection from the
  pool. When the pool stays saturated for `query_wait_timeout`, the login fails with `53300`.

## Memory

`memory_limit` bounds what clients can make the proxy hold, however many they are. It counts, for all pools together:

- **every message longer than 64 KiB**, a simple query, a `Parse` or a `Bind` with large values, with the length its header
  announces, before its body is read and until it has been written to the server (while it waits for a connection too).
  The proxy holds such a message once
- **the extended-protocol messages of a batch** until the batch has been written: their bytes, again if they are copied for
  the server (messages under 8 KiB, except the text of named statements), and about 440 bytes of the proxy's own records for
  each. A batch of more than 256 messages also counts about 1.3 KB for each statement it uses, or, if it uses more than the
  `prepared_cache_size` statements a server connection keeps, for each message that uses one. What the proxy keeps of a
  batch to put its replies in order stays counted until it is answered, however long its statements run: about 100 bytes for
  each message, 350 for a `Parse` or one that the proxy answers with an error, and the statements it named
- **stored prepared statements**: name, text and parameter types, and 400 bytes each, until they are closed. A `SET` counts
  about twice: the proxy keeps what it read of it, so as not to read it again each time it is bound

A message or batch that does not fit is refused with `53200`: its body is read and thrown away, a transaction is
aborted as by any error, and the session goes on. The data of a `COPY ... FROM STDIN` is passed on in pieces of 64 KiB
as it arrives and needs none of the budget. `arco_proxy_memory_used` shows what is in use, and
`arco_proxy_pool_memory_bytes`, `pool_memory_bytes` in `/status` and `memory_bytes` in `SHOW POOLS` which pool has it.

**One pool can have at most half of `memory_limit`**, messages, batches and stored statements together. Beyond it, its
clients get `53200` as if the node had no more, and the other pools have the other half. The share is not a setting. It
belongs to the pool, that is, to one (database, user): a tenant with two database users has two shares and can fill the
node alone. A message has to fit in it: with a `memory_limit` below 128 MiB, the longest ones (64 MiB) never do. Two
pools that both use their share do fill the node. **When the node's budget is full, every extended-protocol batch of
every pool is refused**, however small, and so is every message longer than 64 KiB; short simple queries, and a `Sync`
alone, still go through. `53200` in the log (`memory_limit`, which names the pool and says whether its half or the whole
was full) or a pool that stays near its half are the sign to raise the limit.

**A message longer than 64 KiB has a time to arrive in**: 30 s, and 1 s more for each 256 KiB of its announced length
(64 MiB: 286 s), because the announced bytes are taken from the others meanwhile. It counts from the header on, also
while a refused message is thrown away. After it the client gets `FATAL 57P05` (`25P03` if it holds a server
connection) and is closed. The two idle timeouts end its silence as well, if they are shorter. `COPY` data has no such
time.

It is still not a ceiling on the memory of the process. Not counted in it, but bounded:

| What | At most |
|---|---|
| each client: messages up to 64 KiB, the buffers to read from it and write to it, its session settings and what its open transaction does to them, TLS | about 1 MiB if it makes the most of all of them; for an idle one see [Sizing](#sizing) |
| each server connection: what the proxy holds of a reply, however long its rows are | 256 KiB |
| each server connection: the buffers of the TLS library while a reply passes, with TLS on both sides | 128 KiB |

So the worst case for a node is

```
memory_limit + max_clients x 1 MiB + the sum of upstream_max x (256 KiB + 128 KiB for TLS)
```

which takes clients that all do their worst at once. With `upstream_max = 20` the part of the replies is 7.5 MiB.

**The formula leaves out** what is small, or takes a special case:

- the process itself, and what stays with it after large replies: see [Sizing](#sizing)
- for each server connection, the proxy's record of the settings it has (at most 256 names, 64 KiB) and its note of
  the unnamed statement there (if that is a `SET`, at most 64 KiB)
- connections that have not logged in, up to `max_unauthenticated` (2,000 by default) besides `max_clients`. The proxy
  takes no startup packet longer than 10,000 bytes and no message of the login longer than 8 KiB, but the TLS library
  takes a handshake message of up to 64 KiB. What they add up to has not been measured
- for a server connection with a batch of up to 256 messages that needs statements prepared again: 1 MiB
- for a server connection whose server reports a parameter with a long value, or ends a statement with a long tag.
  Such a message is read whole, up to 1 MiB, and there are up to five copies of it while it is passed on, counting the
  value before; one stays with the connection. PostgreSQL's own parameters and tags are short, but for `search_path`,
  which it reports from version 18 on
- for a server connection that is asked what a transaction left of the settings: 256 KiB for the answer

**A long row does not take more memory than a short one.** A message longer than 64 KiB is passed on in parts as it
arrives, and the next part is read only when the client has taken the one before. Two things follow:

- **a client that reads a large row slowly holds its server connection** until it has read it, as with any long result.
  `client_write_timeout` bounds the wait for each part, not for the row
- **if the server is lost in the middle of a large row, the client's connection is closed without a message**: it
  already has a part of the row, and would read an error as more of it

**`max_server_message` is a guard on what a server may announce**, not a means to save memory: there is no need to
lower it on a small instance. A longer message ends the client's connection with `08006`, each time it is asked for,
and `server_lost` with the reason `reply_too_large` in the log. If you do lower it, choose it above the longest row,
`COPY` line and value (a `bytea` or `json` column is sent as text, a `bytea` in twice its bytes) that your
applications read. As with any lost connection, an open transaction is rolled back, but a statement or batch outside
one may have been committed before, and the rest of a batch that the server already has can still run and be committed
after the client gets the error.

### Sizing

For a node whose clients do not all do their worst at once, add up

```
memory_limit
  + the process without connections
  + for each idle client                       48 KiB, or 128 KiB with TLS on both sides
  + for each client whose last reply was long  up to 64 KiB
  + for each client that is not idle           up to about 1 MiB
  + the sum of upstream_max x                  256 KiB, or 384 KiB with TLS on both sides
```

The 1 MiB is that of the first row of the table in [Memory](#memory): a client that makes the most of everything. Most
take less.

The figures below are bounds and measurements from tests on an arm64 laptop. **They are not benchmark results**: those are
[not measured yet](../bench/RESULTS.md). Where nothing else is said, they are of the static release binary (musl) that
`scripts/release-build` makes, with 8 threads. Leave room, and compare with the resident memory of your own process.

- **The process without connections**: 3.4 MiB, and 4.6 MiB with TLS on both sides. A release build with glibc takes
  about 1.5 MiB more.
- **An idle client and a free server connection, together**: about 48 KiB, and about 128 KiB with TLS on both sides
  (20 of each, a release build with glibc), measured once with a variant of `tests/limits.rs` that is not in the
  repository. The share of the client alone has not been measured, so the sum above counts a pair for each idle client.
  Only this pairing is on the safe side, and only as long as there are more idle clients than free server connections;
  otherwise count a pair for each free server connection. The figure says nothing about clients that are at work. With
  20 of each the static binary took 4.2 MiB in all, and 6.7 MiB with TLS on both sides.
- **An idle client whose last reply was long** can keep a buffer of up to 64 KiB for as long as it is connected.
  With many clients this can be more than the pairs without TLS.
- **Twenty rows of 64 MiB at once**, on 20 server connections and all stopped halfway, may make the process grow by no
  more than 5,532 KiB, and 8,092 KiB with TLS on both sides: `twenty_large_rows_at_once_stay_small` in
  [`tests/limits.rs`](../crates/arco-proxy/tests/limits.rs) fails beyond that. The most seen was 1.3 and 3.7 MiB, and
  with a glibc build 2 and 7.3 MiB. In the same file, `a_crowd_of_large_replies_stays_within_the_limit` lets the
  process grow by no more than 4 MiB while 8 server connections send rows of 1 MiB.
- **What stays after large replies**: 20 clients that were idle again after a row of 64 MiB each left the process 1.3
  MiB larger than before, and 1.6 MiB with TLS on both sides; with glibc up to 6.7 MiB. It can grow with the number of
  threads, one for each processor.

**The static binary pays for its small memory with CPU**: the allocator of musl is slower than that of glibc. On the
same laptop the proxy used 380 ms of CPU against 300 ms with a glibc build to pass on 10,000 rows of 60 KiB from
PostgreSQL 16, and 760 ms against 450 ms for 1,000 logins at once with 10 processors; the clients did not wait
measurably longer.

## Timeouts and what a client sees

| Setting | What it bounds | When it runs out |
|---|---|---|
| `query_wait_timeout` | the wait for a server connection | `ERROR 53300`; the session goes on. At login, `FATAL 53300` |
| `client_write_timeout` | the time a client that holds a server connection gets to accept each chunk of up to 64 KiB of its result, or of the notices that come while it sends the data of a `COPY` | the connection is closed without a message, and the server connection with it |
| `idle_in_transaction_timeout` | silence of a client while the proxy waits for it and it holds a server connection, a `COPY ... FROM STDIN` included. It does not count while a statement runs | `FATAL 25P03`. With `0`, a silent client keeps its server connection for as long as its socket lasts |
| `client_idle_timeout` | silence of a client that holds no server connection, and its not reading what it is sent | `FATAL 57P05`; closed without a message if it does not read |
| no setting | the arrival of a message longer than 64 KiB: 30 s and 1 s for each 256 KiB ([Memory](#memory)) | `FATAL 57P05`, or `25P03` if the client holds a server connection |
| `startup_timeout` | accept to the end of authentication | the connection is closed |
| `connect_timeout` | opening a server connection | `FATAL 08006`. A client's wait for that connection ends at `query_wait_timeout`, with `53300`, if that comes first: at the defaults (30 s and 120 s) a client never sees `08006` for a slow connect |

**The write timeout and slow readers.** Because of the way Linux wakes a writer whose send buffer is full, a client that
reads a large result more slowly than about 40 KB/s can be cut at the default, although it never stopped. Raise the
setting if you have such clients, over a VPN for example. One case is bounded more tightly: when the server connection has
to be reset after a transaction, the last of the reply must reach the client within 5 s, or `client_write_timeout` if that
is shorter, and raising the setting does not help there.

**Why there is no TCP keep-alive toward clients.** A suspended Lambda sandbox cannot answer probes, so keep-alive would
close exactly the connections the proxy exists to hold. A dead client is removed when the proxy waits for it or writes to
it: `idle_in_transaction_timeout` frees a server connection that a frozen client holds between statements, and
`client_idle_timeout` (30 minutes, longer than a sandbox is usually kept) closes connections of clients that are gone and
hold none.

**Nothing in the proxy bounds a statement that is running.** While the server works on it, the proxy reads only the
server: a client that closes its connection, or is frozen or destroyed (a Lambda), goes unnoticed until the server sends
something that the proxy has to write to it, which for many statements is when they finish. Until then the server
connection stays taken. There is no query timeout in the proxy, and `idle_in_transaction_timeout` does not count
meanwhile, so a few abandoned long queries can hold a whole pool. Set a limit in PostgreSQL, on the role of each pool:

```sql
ALTER ROLE shop SET statement_timeout = '30s';
ALTER ROLE shop SET idle_in_transaction_session_timeout = '2min';
```

`statement_timeout` is what ends an abandoned query (the client of one that still listens gets `57014`); choose it above
your longest legitimate statement, and let a migration that needs more `SET` its own. The second line does nothing for a
running statement: it is a second guard for transactions left open, behind the proxy's own timeout, so keep it longer
than `idle_in_transaction_timeout`. Both apply to server connections opened afterwards.

**A connection to PostgreSQL that died while idle** costs no client an error **if its close or reset has reached the
proxy**: this is looked at when the connection is taken from the pool, not earlier, and another is then taken or opened.
A server that vanished without closing anything (a lost host, a failover, NAT or firewall state dropped) looks healthy
until the kernel gives the connection up. Toward servers the proxy uses keep-alive (30 s idle, 10 s apart, 3 probes) and,
on Linux, a user timeout of 60 s, so a connection that has been unreachable for about a minute is normally found at that
look. One that was lost more recently is handed out: the client that gets it waits until the kernel gives up, about 60 s,
and gets `08006`. What an operator can do is have applications retry. The probes also keep the state of a NAT gateway,
firewall or load balancer on the way alive; only if one there does not count them as traffic, set `server_idle_timeout`
below its idle limit. There is no retry in the proxy when a connection is lost while a client holds it.

**A server that still accepts TCP but no longer speaks the protocol is waited for without a limit.** The host or its
kernel answers while PostgreSQL itself does nothing: a stopped process, or storage that stalls, as can happen in an
incident of the instance. Keep-alive sees nothing wrong, and `statement_timeout` does not run either; the user timeout
ends only a connection that has data waiting to be sent, which is not the usual case (this has not been tried against
such a server). There is no timeout for a client that was handed such a connection, neither while the proxy applies the
client's settings to it nor once a statement has been sent: the client waits, its leaving goes unnoticed, and the place
in the pool stays taken. What you see: `arco_proxy_oldest_transaction_seconds` keeps growing, `SHOW CLIENTS` has
clients that stay `active` or `in_transaction`, nothing about them is in the log, and once the pool is full the others get `53300` (new
server connections are not affected in the same way: `connect_timeout` bounds the opening). What you can do: restart
PostgreSQL or fail it over, so that its connections are closed or become unreachable, and the clients get `08006`; or
restart the proxy, which cuts them at the end of `shutdown_grace`. Give the applications a timeout of their own for a
statement, and alert on that metric.

A connection over `max_unauthenticated` is closed at once, without a message.

## Errors the proxy sends

These are the codes of the proxy's own errors, for clients and in the admin console. Errors that PostgreSQL sends are
passed on as they are, a cancelled statement's `57014` among them, and are not in the table. An `ERROR` leaves the
connection open; after a `FATAL` it is closed. A connection that is closed in the middle of a long message gets no
error ([why](#pools-and-limits)).

| SQLSTATE | When | What the client sees | What to do |
|---|---|---|---|
| `00000` | the admin console: `RELOAD` names a setting that does not change yet | a `NOTICE`, not an error | Restart if it says so; see [Reload](#reload) |
| `08006` | a server connection could not be opened (the server is down, refuses the pool's password or refuses the login for another reason, such as being at its `max_connections`, or its certificate fails), or was lost while the client used it, ended by PostgreSQL included, or sent a message that is too large ([Pools and limits](#pools-and-limits)). An opening that is merely slow ends in `53300` if `query_wait_timeout` comes first | `FATAL` | Look for `server_connect_failed` or `server_lost` in the [log](#logs), which has the reason, and the server's own SQLSTATE if it refused the login: the client does not get that one. Let applications connect again and retry; what ran outside a transaction may have been committed |
| `08P01` | a message that is not valid, not expected (during a `COPY`), or larger than 64 MiB; in the admin console, one that is not valid | `FATAL`. Without an error, only closed: a startup packet that is not valid, also in the admin console, and during a `COPY` a message that is not valid or too large | A driver that breaks the protocol, something else on the port, or a value that is too long: send less at once |
| `0A000` | the function call protocol; `COPY BOTH`; a `replication` parameter at login that asks for replication; an `options` parameter other than `-c name=value` and `--name=value`; more than 256 parameters at login, or 64 KiB of them, or one that cannot be replayed or that no `RESET` undoes (`role`, `seed`, `transaction_isolation`, ...); in the admin console, the extended query protocol | At login `FATAL`. The function call `ERROR`, or `FATAL` in the middle of a batch; `COPY BOTH` `ERROR`, or `FATAL` in a transaction or a batch. In the admin console `ERROR` | Not supported: connect to PostgreSQL directly for it, or leave the parameter out. PostgreSQL has this code for errors of its own as well, such as `cached plan must not change result type` ([Prepared statements](limitations.md#prepared-statements)) |
| `25P02` | a command that the proxy answers itself (`DEALLOCATE`, `Parse`), in a transaction that has failed | `ERROR` | Roll back, as with PostgreSQL |
| `25P03` | `idle_in_transaction_timeout`: the client was silent while it held a server connection; or a message longer than 64 KiB took too long to arrive then | `FATAL`; the transaction is rolled back | Find what the application does between the statements of a transaction; raise the setting if it is right |
| `26000` | a statement the client did not prepare, such as `DEALLOCATE` of an unknown name outside a transaction, or whose record the proxy had to give up ([Prepared statements](limitations.md#prepared-statements)) | `ERROR` | Prepare it again. With SQL `PREPARE`, stay in one transaction |
| `28000` | TLS is required and the client does not use it; the startup packet has no user name; in the admin console, a user other than `arco`, or a password that could not be made ready for the check | `FATAL` | Connect with TLS (`sslmode=require` or stricter), or as `arco` |
| `28P01` | wrong password, or no pool for this database and user (the two look the same); in the admin console, a wrong password | `FATAL` | `login_failed` in the log says which (`admin_refused` for the console). The database and user are those of a `[[pools]]` section |
| `3D000` | the admin console: no pool has this database | `ERROR` | `SHOW POOLS` lists them; the case of the letters counts |
| `42601` | the admin console: not a command | `ERROR` | `SHOW HELP` |
| `42939` | SQL that prepares or deallocates a name of the proxy's form `ARCO_...`, or that has a literal or comment without end and contains `ARCO_`, or a `U&"` with `PREPARE` or `DEALLOCATE` | `ERROR` | Use another name |
| `42P05` | a `Parse` with a name the client already has | `ERROR` | Close the statement first, or use another name |
| `53200` | `memory_limit`, or the pool's half of it, is reached | `ERROR`; an open transaction fails, the session goes on | See [Memory](#memory): `memory_limit` in the log says which of the two. Raise it, or find the client that sends or prepares so much |
| `53300` | `max_clients` of the node or of the pool; too many failed logins; no server connection within `query_wait_timeout`; in the admin console, too many connections or failed logins | At login and in the admin console `FATAL`. For a statement that got no server connection `ERROR`, and the session goes on | The text says which. For server connections: shorter transactions, a larger `pool_size` or `upstream_max`. For failed logins: stop the deployment with the old password |
| `53400` | more than 10,000 named statements, or 64 MiB of their text, for one client | `ERROR` | Let the application close statements, or not name them |
| `54000` | an extended-protocol batch of more than 64 MiB before `Sync` or `Flush`; in the admin console, a message of more than 4 KiB | `FATAL` | Send a `Sync` more often |
| `57014` | the admin console: `PAUSE` was not complete within `query_wait_timeout`, or a pool was resumed or added meanwhile | `ERROR`; the pools stay paused, but for one that was resumed or added | `PAUSE` again to go on waiting, or `RESUME` |
| `57P01` | the proxy is shutting down (in the admin console as well), or the client's pool was removed | `FATAL` | Connect again |
| `57P05` | `client_idle_timeout`: the client was silent and held no server connection; or a message longer than 64 KiB took too long to arrive then; the admin console, after 10 minutes of silence | `FATAL` | Connect again. Raise the setting, or let the application's own pool close its connections earlier |
| `F0000` | the admin console: `RELOAD` was refused | `ERROR`; the running configuration stays | The text is the reason; correct the file |
| `XX000` | the server refused a parameter of the login, or a `SET` of the client's when it was applied again, with something that is no SQLSTATE | `FATAL`, `could not apply session parameters` | Not to be expected of PostgreSQL. Look at the server's log |

One error of the proxy's has a code of the server's: if PostgreSQL refuses a parameter of the login, or a setting of
the client's when it is applied to another server connection, the client gets `FATAL` with PostgreSQL's SQLSTATE and
the text `could not apply session parameters`. **A `FATAL` of PostgreSQL's that ends a server connection in use is not
passed on**: the client gets `08006`, so a `57P01` or `25P03` of the server's own has to be looked for in its log.

## What to watch and alert on

`/healthz` says that the process takes clients. For all else there are the [metrics](#metrics), the
[dashboard](#prometheus-and-grafana) made of them, and the [log](#logs). Counters are per process and start again at 0
with it, so alert on their increase.

| Look at | Alert when | What it means |
|---|---|---|
| `arco_proxy_oldest_wait_seconds` | it stays above a small part of `query_wait_timeout` | **The first sign of a spike**: clients wait for a server connection, because all are taken, one is being opened, or the pool is paused. At `query_wait_timeout` they get `53300`. It is 0 as long as nobody waits |
| `arco_proxy_wait_timeouts_total` | it increases | Statements, or logins that need a server connection, were refused with `53300` |
| `arco_proxy_oldest_transaction_seconds` | it is above your longest legitimate transaction | A transaction left open, or a statement nobody waits for any more: see [Timeouts](#timeouts-and-what-a-client-sees) |
| `arco_proxy_servers` against `arco_proxy_upstream_max` | they stay equal | The upstream's budget is used up: a pool that needs one more connection waits until one is given back or closed |
| `arco_proxy_clients` against `arco_proxy_max_clients`; `arco_proxy_pool_clients` against `arco_proxy_pool_max_clients` | they come close | Logins will be refused |
| `arco_proxy_refused_total`, `arco_proxy_pool_clients_refused_total` | they increase | Connections or logins were refused: for the first the label `reason` says why, and `protocol` also counts sessions that ended over a message that was not valid; the second is the pool's `max_clients` |
| `arco_proxy_server_connect_errors_total` | it increases | Without wait timeouts beside it: the server is down, refuses the password or the connection (`max_connections`), its certificate fails, or it does not answer within `connect_timeout`, if that is shorter than `query_wait_timeout`; `server_connect_failed` in the log says which. With them: the server does not answer, or the pool is saturated; for these attempts, given up at `query_wait_timeout`, `server_connect_failed` is not logged |
| `arco_proxy_server_lost_total` | it increases | Server connections were closed while in use; `reason` in the log says why. For `connection_failed`, `unexpected_reply` and `reply_too_large` the client lost its connection too (`08006`). For `statements_changed` and `settings_unanswered` its session goes on. For `copy_both` it got `0A000`, and lost its connection only in a transaction or a batch |
| `arco_proxy_memory_refusals_total`; `arco_proxy_pool_memory_bytes` against half of `arco_proxy_memory_limit` | the first increases; the second comes close | Statements and batches are refused with `53200` |
| `arco_proxy_login_limited_total`, `arco_proxy_login_limited_unknown_total` | they increase | Somebody guesses passwords, or a deployment has an old one and may lock out the others behind its address |
| `arco_proxy_client_timeouts_total` | it increases for `idle_in_transaction` or `write` | Applications leave transactions open, or read too slowly |
| `arco_proxy_server_close_timeouts_total` | it increases | PostgreSQL may for a while have more connections than `upstream_max` |
| `arco_proxy_config_error` | it is 1 | The last reload was refused; the proxy runs with the configuration from before |
| `arco_proxy_paused` | it is 1 for longer than your maintenance | A `PAUSE` nobody ended |
| `arco_proxy_accept_errors_total`, `arco_proxy_log_dropped_total` | they increase | The operating system refuses connections, as a rule for want of [open files](#open-files); nobody reads the log |
| `arco_proxy_started_at_seconds` | it changes | The process was restarted |

An event `internal` in the log is a defect of the proxy at any time.

## Metrics

Metrics of the node, without labels unless given. Those that end in `_total` are counters from the start of the
process; the others are gauges.

| Metric | Meaning |
|---|---|
| `arco_proxy_build_info{version}` | Always 1 |
| `arco_proxy_started_at_seconds` | When the process started serving, in seconds since 1970 |
| `arco_proxy_clients`, `arco_proxy_max_clients` | Logged-in clients, and the setting |
| `arco_proxy_unauthenticated` | Accepted sockets that have not finished authentication |
| `arco_proxy_memory_used`, `arco_proxy_memory_limit` | Bytes of client data counted (see [Memory](#memory)), and the setting |
| `arco_proxy_config_generation` | The number of the configuration in force: 1 is the one read at the start |
| `arco_proxy_config_error` | 1 if the last reload was refused, else 0. The reason is in `/status` and in the log |
| `arco_proxy_servers{upstream}`, `arco_proxy_upstream_max{upstream}` | Connections open, being opened or being closed to the upstream, all its pools together, and the setting |
| `arco_proxy_refused_total{reason}` | Connections refused: `max_clients`, `max_unauthenticated`, `tls_required`, `protocol` |
| `arco_proxy_login_failures_unknown_total`, `arco_proxy_login_limited_unknown_total` | Failed logins, and logins refused after too many of them, for a database and user that have no pool |
| `arco_proxy_startup_timeouts_total` | Connections that did not finish authentication within `startup_timeout` |
| `arco_proxy_memory_refusals_total` | Messages and batches refused with `53200` because of `memory_limit` |
| `arco_proxy_accept_errors_total` | Failures of the operating system to accept a connection |
| `arco_proxy_log_dropped_total` | Log lines dropped because the log was not read |

Metrics of each pool, with the labels `database`, `user` and `upstream`:

| Metric | Meaning |
|---|---|
| `arco_proxy_pool_size`, `arco_proxy_paused` | The setting, and 1 while the pool is paused |
| `arco_proxy_pool_clients`, `arco_proxy_pool_max_clients` | Clients logged in to the pool, and its `max_clients`; no sample of the latter for a pool without one |
| `arco_proxy_pool_clients_refused_total` | Logins refused because the pool had `max_clients` of them. They are not in `arco_proxy_refused_total` |
| `arco_proxy_clients_active`, `arco_proxy_clients_waiting`, `arco_proxy_clients_idle` | Clients that hold a server connection, wait for one (queued, or having one opened), or neither |
| `arco_proxy_oldest_wait_seconds` | How long the client that has waited longest for a server connection has waited so far; 0 if none waits. The first thing to look at in a spike |
| `arco_proxy_servers_active`, `arco_proxy_servers_idle`, `arco_proxy_servers_closing` | Server connections in use or being opened, free, and closed or given up by the proxy but not yet by PostgreSQL. All of them count against the limits |
| `arco_proxy_oldest_transaction_seconds` | How long the client that has held a server connection longest has had it; 0 if none is held |
| `arco_proxy_pool_memory_bytes` | Bytes the pool's clients have reserved against `memory_limit`; at most half of it (see [Memory](#memory)) |
| `arco_proxy_transactions_total`, `arco_proxy_queries_total` | Transactions ended, and queries forwarded to a server |
| `arco_proxy_bytes_received_total`, `arco_proxy_bytes_sent_total` | Bytes from and to clients after their login, not counting TLS |
| `arco_proxy_wait_seconds` | Histogram (`_bucket{le}`, `_sum`, `_count`) of the whole wait for a server connection: the queue, a pause and the opening of a connection, whether it ended well or not. The buckets end at 0.001, 0.005, 0.025, 0.1, 0.5, 2, 10 and 30 seconds |
| `arco_proxy_wait_timeouts_total` | Waits that ended at `query_wait_timeout` |
| `arco_proxy_server_connects_total` | Server connections opened |
| `arco_proxy_server_connect_errors_total` | Attempts to open one that failed. **Not by itself proof that the upstream is down**: an attempt given up at `query_wait_timeout` counts too, and when a pool is saturated that can be a client that got its turn with almost no time left. The log has no `server_connect_failed` for such an attempt, only the client's `query_wait_timeout` |
| `arco_proxy_server_lost_total` | Server connections closed because they broke, could no longer be trusted, or sent a message larger than `max_server_message`, or than 1 MiB if it is of a kind that is read whole, while a client was using them. The log has the reason |
| `arco_proxy_server_close_timeouts_total` | Server connections that PostgreSQL had not let go of 1 second after the proxy closed them or gave up opening them, as when a long statement goes on running there, or a server does not answer. Their places were given away, so for a while PostgreSQL could have more connections than `upstream_max` |
| `arco_proxy_login_failures_total`, `arco_proxy_login_limited_total` | Wrong passwords, and logins refused after too many of them |
| `arco_proxy_client_timeouts_total{kind}` | Clients closed by a timeout: `write`, `idle_in_transaction`, `idle_session`, `message` (a long message took too long to arrive) |
| `arco_proxy_stale_statements_total`, `arco_proxy_reprepared_total` | Prepared statements a server refused after a schema change, and batches repeated because of it unseen by the client |
| `arco_proxy_cancels_total` | Cancel requests accepted for forwarding |

There is one set of these for each configured pool, and for a removed one as long as it has clients: what clients send never
makes a new one.

## Reload

On `SIGHUP`, or `RELOAD` in the [admin console](#admin-console), the proxy reads its configuration file again, with
the password, certificate and CA files it names, and applies what changed. No transaction is cut, and pools that did
not change are not touched.

- A file that cannot be read or has any error in it changes nothing. The log says why (`config_rejected`), and the proxy
  goes on with the configuration it has.
- **Replace the file by rename** (write a new file beside it, then `mv` it over the old one); do not rewrite it in place.
  A file written in place can be read half-written, and not every half is an error. These still parse, and are applied:
  a file cut between two `[[pools]]` sections (the pools after the cut are removed), inside the last number
  (`pool_size = 20` becomes 2), or before an optional key such as `upstream_database` (which then has its default). The
  same goes for the password, certificate and CA files.
- A configuration without any pool is refused, also at the start: an empty file, one cut after its first comment or after
  `[node]`. So a reload never removes every pool. An empty password, and a `ca_file` that is not PEM or has no usable
  certificate, are refused too.
- A new pool can be logged in to at once. The clients of a removed one get `57P01`: at once if they are outside a
  transaction, otherwise when it ends.
- A lower `max_clients`, of the node or of a pool, cuts nobody: new logins are refused until enough clients have left. The
  clients that a removed pool still has count against the limit if the pool is added again.
- A new password is required of clients at once; there is no period in which the old one still works. Clients that are
  logged in stay so. Their next transactions run on server connections opened with the new password, so change it in
  PostgreSQL first. The same way, transactions that begin after a change of server run on the new one, and those that are
  open finish on the old one.
- `node.listen`, `[node.tls]` (certificate and key), `admin.listen` and `http.listen` need a restart. A reload that
  changes them applies the rest, keeps the running values of these, and names them in `restart_required`, each time
  until the restart. `[admin]` and `[http]` are each kept as a whole: **a password that changes together with the
  address of its section does not change until the restart, and the old one stays in force**. `restart_required`, and
  the notices of `RELOAD`, then name `admin.password`, `http.password` or `http.status_page` as well. Environment
  variables are those the process was started with.
- Signals that arrive during a reload lead to one more after it, so the last content of the file wins. A `SIGHUP` before
  the log says `listening` is ignored.
- **Pausing a pool** (`PAUSE` in the [admin console](#admin-console)) makes its queries wait, for at most
  `query_wait_timeout`, and is complete when no server connection of that (database, user) is open, including those of
  a pool that was removed and added again. One that PostgreSQL has not let go of 1 second after the proxy closed it is
  no longer counted, so `PAUSE` can answer while PostgreSQL still ends it. Clients can still log in, also after a
  change of the password, with two exceptions: a client that sends startup parameters (Laravel does), and any client
  while the pool knows nothing of the server it points at, because it has not connected since the proxy started, since
  the pool was added or since it was pointed there. These logins need a server connection: they wait, and get `53300`
  at `query_wait_timeout`.
- **Pointing a pool at another server** (host, port, TLS mode or database) is safe for clients that log in afterwards:
  they are told the parameters (`server_version`, `client_encoding`, `standard_conforming_strings` and the like) of the
  new server, never those of the previous one. A client that was already logged in is sent the values that differ ahead
  of the first reply from the new server, which is after it wrote its first statement for it; a parameter that only the
  old server reported is not retracted. So if the new server has another `standard_conforming_strings`, encoding or
  version, a statement can be read differently from how the client meant it: making sure the two agree, or that clients
  reconnect, is up to you.
- **`in_hot_standby` follows a promotion**: once a server connection of the pool has reported it, the next logins are
  told. Other defaults changed on a running server (`ALTER SYSTEM`, `ALTER DATABASE`) are told to logins once the pool
  has opened a new server connection. While a pool has no client that runs anything, nothing is learned: if a server is
  replaced behind the same host name, clients that decide at login (`target_session_attrs`) see the old values until
  some client of the pool has run a statement.

## Shutdown

On `SIGTERM` or `SIGINT` the proxy stops listening, except that `/healthz` answers `503` until the end. Clients
outside a transaction, also those waiting for a server connection, get `57P01` at once; the others when their
transaction ends. A login in progress may finish, within `startup_timeout`, and its client is told then. The process
exits with code 0 when no client is left, or when `shutdown_grace` ends: whoever is still in a transaction then is
cut, and PostgreSQL rolls the transaction back (what was running at that moment, a `COMMIT` included, may still
complete there). A second signal ends the wait at once. `SIGHUP` is ignored meanwhile. While the proxy is still
starting, `SIGTERM` or `SIGINT` ends it at once, also with code 0.

A client that was told to go and does not close its connection (a suspended Lambda) is waited for up to 1 second, so that
it does not lose the end of its last reply. PostgreSQL is told that the connections end; the proxy exits without waiting
until it has let go of them.

## Upgrading

A new version is a new process. It takes over neither the listeners nor the clients of the old one, so with a single
instance there is a gap in which connections are refused.

1. **Read the [changelog](../CHANGELOG.md).** Before 1.0, settings and behaviour may change between minor versions. A
   setting the version does not know is an error, and with an error in its configuration the proxy does not start.
   There is no command that only checks a file.
2. **Look at PostgreSQL's `max_connections`.** The old process exits without waiting until PostgreSQL has let go of its
   connections, so for a moment there can be more than `upstream_max`; if the two overlap, twice as many.
3. **Stop the old process with `SIGTERM`** and start the new one: see [Shutdown](#shutdown) for what clients see. Their
   applications have to connect again.
4. **Look at the log** for `listening`, at `/healthz`, and at one login per upstream: the proxy starts without
   connecting to any server.

With several instances behind a load balancer, do this with one at a time: `/healthz` answers `503` from the moment an
instance is told to stop, but it also stops listening at that moment. Take it out of the balancer first if no
connection may be refused.

Nothing is kept on disk. Prepared statements, client settings, counters and a `PAUSE` end with the process. To go
back, start the old version with the configuration it had.

## Admin console

A second listener for `psql`, to look at the proxy and to pause, resume and reload it. It is off unless configured:

```toml
[admin]
listen = "unix:/run/arco-proxy/.s.PGSQL.6432"   # preferred; or a loopback address: "127.0.0.1:6433"
password = { env = "ARCO_ADMIN_PASSWORD" }      # optional on a Unix socket, required on an address
```

```sh
psql -h /run/arco-proxy -p 6432 -U arco arco -c 'SHOW POOLS'
```

- It is reachable from the machine only: any address that is not loopback is refused, and so is a relative socket path.
  The directory of the socket must exist. `psql` finds a socket by the name `.s.PGSQL.<port>` in the directory given with
  `-h`, so name it like that. The file has mode 0600 (only the user the proxy runs as, and root, can connect) and is
  removed at exit. One left behind by a killed process is replaced; one that something listens on is not, and the proxy
  does not start.
- **Only the user the proxy runs as should be able to write in the socket's directory** (`install -d -m 0700 -o arco
  /run/arco-proxy`, or `RuntimeDirectory=` with `RuntimeDirectoryMode=0700` in systemd). Whoever else can write there can
  replace the socket with one of their own and read what is typed. Never use `/tmp`.
- Prefer the socket to a loopback address: every user and program of the machine can connect to an address, take the
  places to log in and guess at the password, and can listen there while the proxy does not run.
- The user is always `arco`; the database can be anything. The password, if there is one, is asked with SCRAM-SHA-256 and
  has the limit of 10 failures per minute that clients have, counted apart from theirs. A reload can change it; who is
  logged in stays so. There is no TLS.
- At most 8 sessions at once, and apart from them 8 connections that have not finished logging in, within
  `startup_timeout` (`53300` beyond either); 4 KiB per message (`54000`, and the connection is closed); and
  `client_write_timeout` for a client that does not read its rows. A session that sends nothing for 10 minutes is closed
  with `57P05`, so that forgotten ones do not keep you from logging in to `RESUME`; one that waits for `PAUSE` or `RELOAD`
  is not idle. When the proxy stops, all get `57P01` at once.
- Nothing typed there is sent to a database. One command per query, in upper or lower case, with or without a `;` at its
  end. Anything else is `42601`; the extended query protocol is `0A000`.

| Command | What it does |
|---|---|
| `SHOW POOLS` | One row per pool: `database`, `user`, `upstream`, `pool_size`, `paused`; clients that hold a server connection, wait for one, or neither (`cl_active`, `cl_waiting`, `cl_idle`); server connections in use or being opened, free, and closed or given up by the proxy but not yet by PostgreSQL (`sv_active`, `sv_idle`, `sv_closing`); `maxwait_us`, how long the client that waits longest has waited, in microseconds; `memory_bytes`, what its clients have of `memory_limit`; `clients`, the clients logged in, and `max_clients`, the limit of the pool, null if it has none |
| `SHOW CLIENTS` | One row per logged-in client: `pid` (the one it was given for cancel requests; no process has it), `database`, `user`, `source`, `state` (`idle`, `active`, `waiting`, `in_transaction`), `connected_seconds`, `state_seconds`, `tls` |
| `SHOW SERVERS` | One row per open server connection: `database`, `user`, `backend_pid`, `state` (`idle`, `active`, `closing`: closed by the proxy but not yet by PostgreSQL), `age_seconds`, `idle_seconds`, `statements` (prepared ones the proxy keeps on it) |
| `SHOW STATS` | Counters since the start, one row per pool and a last one for the node, whose `database` and `user` are empty. See below |
| `SHOW CONFIG` | `key` and `value` of every setting in force, except that passwords, certificates and keys are left out; `node.tls` and `ca_file` say `true` if there is one, and a pool without a `max_clients` has no row for it. A timeout of `0s` is off. Then `config_generation` (1 at the start, one more for each reload) and `config_error`, why the last reload was refused (empty if it was not) |
| `SHOW VERSION`, `SHOW HELP` | The version, and the list of commands |
| `PAUSE [database]` | Stops serving the pools of the database (all its users), or all pools, and answers when no server connection of theirs is open, which takes as long as their running transactions. After `query_wait_timeout` it gives up waiting with `57014`, and **the pools stay paused**: `PAUSE` again to go on waiting, or `RESUME`. They also stay paused if the client disconnects meanwhile, which is the way to stop waiting (Ctrl-C does nothing). If someone resumes one of them meanwhile, or a reload adds one, it ends with `57014` too: `PAUSE` as the answer means that at that moment all of them are paused and none has a server connection |
| `RESUME [database]` | Ends a pause |
| `RELOAD` | Reads the configuration file again, as `SIGHUP` does and in turn with it, and answers when that is done. A file that is refused is the error `F0000` with the reason. A `NOTICE` names each setting that keeps its old value until a restart or that only new server connections have |

A database name is written as in the configuration, with the same upper and lower case; put it in double quotes if it has
anything but letters, digits, `_` and `$`. One that no pool has is `3D000`.

The columns of `SHOW STATS`:

- both kinds of row: `login_failures_total` (wrong passwords) and `login_limited_total` (refused after too many of them);
  for the node, those for a database and user that have no pool.
- pools only: `transactions_total`, `queries_total`, `bytes_received_total`, `bytes_sent_total` (from and to clients),
  `waits_total` and `wait_us_total` (how often a server connection was asked for, and the time that took in all),
  `wait_timeouts_total`, `server_connects_total`, `server_connect_errors_total`, `server_lost_total`,
  `server_close_timeouts_total`,
  `client_timeouts_write_total`, `client_timeouts_idle_in_transaction_total`, `client_timeouts_idle_session_total`,
  `client_timeouts_message_total`,
  `stale_statements_total`, `reprepared_total`, `cancels_total`, `clients_refused_total` (logins refused by the
  `max_clients` of the pool).
- the node only: connections refused by reason (`refused_max_clients_total`, `refused_max_unauthenticated_total`,
  `refused_tls_required_total`, `refused_protocol_total`), `startup_timeouts_total`, `memory_refusals_total`,
  `accept_errors_total`, `log_dropped_total`.

The columns of the other kind are null. The console's own connections are in none of these numbers.

## HTTP endpoint and status page

An HTTP listener that only shows things: nothing that can be requested changes anything. It is off unless configured:

```toml
[http]
listen = "100.64.0.7:9187"                   # for example the address of the machine in a Tailscale network
password = { env = "ARCO_HTTP_PASSWORD" }    # required unless the address is loopback
status_page = true                           # the default; false leaves /status and /metrics
```

| Path | What it is |
|---|---|
| `/healthz` | `200` and `ok`, for load balancers; `503` from the moment the proxy is told to stop until it exits. It needs no password. It says that the process is alive and takes clients, **not that any upstream can be reached** |
| `/metrics` | The metrics below, in the text format of Prometheus (0.0.4) |
| `/status` | The same numbers as JSON, with a row for each client and each server connection: `time`, `node`, `pools`, `clients`, `servers`. At most 5,000 rows of each of the last two; `clients_total` and `servers_total` say how many there are |
| `/` | A page that shows `/status` and refreshes it every 5 seconds. It loads nothing from anywhere else |

**Reaching the page over a private network.** Bind `listen` to the machine's private address, or to its address in a
Tailscale network, set `http.password`, and open the port only to the machines that look at it. Never bind it to a
public address, and never publish the port on the internet. Behind any reverse proxy set a password even if the listener
is on loopback: a reverse proxy that rewrites `Host` to the address it connects to makes every request look like a local
one, which defeats the check on `Host` described below.

- The user is always `arco`, with HTTP Basic authentication. A reload can change the password and `status_page`;
  `listen` needs a restart. **There is no TLS**: the password and what is shown can be read on the way, so listen on
  loopback or on a network that encrypts, such as Tailscale, and never on a public address.
- On loopback the password is optional, but every user and program of the machine can then read the names of databases and
  users and the addresses of clients.
- Pages of other sites, open in a browser that can reach the listener, are kept from reading it in two ways;
  `/healthz` is exempt from both. A request with an `Origin` that is not the listener's own address gets `403`. And as
  long as no password is set, so does one whose `Host` is missing or is anything but an IP address or `localhost`,
  with or without a port: a site can make its own name lead to 127.0.0.1, and then the browser takes the listener for
  a part of that site and sends no `Origin`. With a password `Host` is not looked at, since a browser does not send
  the password to such a name. So a listener reached by a name needs a password.
- 10 wrong passwords in a minute from one address (an IPv6 one counts as its /64) get `429` for whatever comes from
  it, the right password included, until the minute is over. This is apart from the logins of clients and from
  `/healthz`. The address is that of the connection: behind a reverse proxy everyone has the same one, so the wrong
  guesses of one person lock out all users and a Prometheus that comes through it. Let Prometheus connect directly.
- Only `GET` and `HEAD`, one request per connection. At most 32 connections at once, 8 KiB for the request (`431`), 5
  seconds to send it and 10 seconds to read the whole response. When all 32 are taken, 4 more are given 1 second to ask
  for `/healthz`, and anything else gets `503` (each of these 4 places can be held for about 3 seconds: asking, reading
  the answer and closing); beyond those, connections are closed at once, with `503` if that can still be sent.
- A response is made in memory and kept until it is read. As an estimate, `/status` takes 0.7 KB per pool and 0.2 KB
  per client or server connection, and `/metrics` 3 KB per pool, more with long names. Readers that stall can hold 32
  responses for 10 seconds: about 200 MB with 2,000 pools, 20 MB with 200. Only someone who has the password, or is on
  the machine if there is none, can do that.
- No response has a password, a key, the text of a statement or a parameter value. While the proxy drains, every path
  answers `503`.

### Prometheus and Grafana

`scripts/status-page.sh` starts a proxy with a sample configuration and some load, to look at the page.
[`grafana/arco-proxy.json`](../grafana/arco-proxy.json) is a Grafana dashboard for these metrics; import it and choose your
Prometheus data source. For Prometheus:

```yaml
scrape_configs:
  - job_name: arco-proxy
    basic_auth: { username: arco, password_file: /etc/prometheus/arco-proxy-password }
    static_configs: [{ targets: ["100.64.0.7:9187"] }]
```

## Logs

After the configuration is loaded, the proxy writes one JSON object per line to stdout and nothing else there:

```json
{"ts":"2026-01-15T10:15:30.123Z","level":"warn","event":"login_failed","database":"app","user":"app","source":"10.0.0.7","reason":"wrong_password","count":1}
```

Every line starts with `ts` (UTC), `level` and `event`; the event's fields follow. Bad arguments and a configuration
that cannot be loaded at the start are plain text on stderr, and the process exits with a failure. The place of a panic
is written there too (`internal`, below). `ARCO_LOG` sets the level: `error`, `warn`, `info` (default) or `debug`. At
`info` nothing is printed per query or per connection while there are no errors.

`kind` is the standard library's name for an I/O error and can be `Uncategorized`; `errno`, the operating system's number,
is there to tell those apart.

No password, key, statement text or parameter value is logged at any level, or written to standard error. Fields are
configured names, database and user names sent by clients (cut to 63 bytes and escaped), peer addresses, SQLSTATE
codes, counts and words fixed in the code. The one piece of server text is `message` in `server_connect_failed`, when
the server refuses the pool's credentials (class 28). One thing in a configuration is repeated back in the message of a
refused reload (standard error at the start, and `config_error` in the console and `/status`): the name a pool gives in
`upstream` when there is no such upstream. Do not put a secret there.

Events that can repeat quickly are rate limited: one line per window, with `count` saying how many occurrences it
stands for. The window is 1 second, and 10 seconds for failed logins per (database, user, source). Counts held back are
written when the window ends. A line that sums up held occurrences may have fewer fields (no `peer`). At most 256 login
keys are told apart at a time; the rest share a line that only has `count`.

A log that is not read never slows a client: past 4096 waiting lines, lines are dropped and counted (`log_dropped`).

| Event | Level | Fields |
|---|---|---|
| `config_loaded` | info | `generation` (1 at the start, one more for each reload), `pools`, `upstreams`; for a reload, the numbers of pools `added`, `removed` and `changed`, and if there are any, the names of the settings in `restart_required` (they keep their old value until a restart) and `new_connections` (only server connections opened from now on have them) |
| `config_rejected` | error | `reason` (`unreadable`, `no_pools`, `syntax`, `invalid_setting`, `password`, `duplicate_pool`, `unknown_upstream`, `pool_larger_than_upstream`, `zero_limit`, `too_small`, `admin_not_local`, `admin_needs_password`, `http_needs_password`, `internal`: a fault of the proxy, which goes on serving); when there is one, `field` (the setting), `database` and `user` (the pool), `line`, `kind` and `errno`. Never a value |
| `http_refused` | warn | The HTTP listener refused a request or closed a connection: `reason` (`auth`: a missing or wrong password, so the first visit of a browser as well, or too many wrong ones; `too_large`; `timeout`, for a request not sent or a response not read in time; `busy`: too many connections; `origin`: from a page of another site, or without a password under a name), `count`, `peer`. Requests that are answered have no line |
| `internal` | error | A defect of the proxy: `reason` (`panic`), `file`, `line`. What it was doing ended, a client's connection as a rule; everything else goes on. The same place is on standard error, with the calls that led to it if `RUST_BACKTRACE=1` is set. The message of the panic is written nowhere, as it could contain data of a client. Please report it, with the version |
| `listening` | info | `listen` |
| `startup_failed` | error | `reason` (`runtime`, `listen`, `admin_listen`, `http_listen`, `signal`), `kind` and `errno` of the I/O error; `listen` (the address) for `listen` and `http_listen`, and for `admin_listen` if it is not a Unix socket |
| `accept_failed` | error | `kind`, `errno`, `count` |
| `admin_connected` | info | `peer`, if not on a Unix socket |
| `admin_command` | info; debug for `SHOW` | `command` (`SHOW POOLS`, `PAUSE` and so on), `database` if one was named that a pool has. Never what was typed otherwise |
| `admin_refused` | warn | The console refused or closed a connection: `reason` (`too_many_connections`, `unknown_user`, `wrong_password`, `no_password`, `too_many_failures`, `startup_timeout`, `write_timeout`, `idle_timeout`, `message_too_large`, `protocol`), `count`, `peer` |
| `client_connected` | debug | `peer`, `database`, `user` |
| `client_disconnected` | debug | `peer`, `reason` (`closed`, `connection_error`, `protocol`, `timeout`, `tls_handshake`, `auth_failed`, `refused`, `server`, `cut_short`, `pool_removed`, `shutdown`), `cut_short` (true if the client did not get to the end of what it was being sent, and so was not told why), `database` and `user` once logged in |
| `client_refused` | warn | `reason` (`max_clients`, `max_unauthenticated`, `tls_required`, `protocol`), `count`, `peer`; for the limit of a pool, `reason` is `pool_max_clients`, and `database` and `user` name the pool |
| `client_timeout` | warn; debug for `idle_session` | `kind` (`write`, `idle_in_transaction`, `idle_session`, `message`, `startup`); `source`, `database` and `user`; for `startup`, `peer` and `count` instead. A client that stops reading while it holds no server connection counts as `idle_session` |
| `login_failed` | warn | `database`, `user`, `source`, `reason` (`wrong_password`, `unknown_pool`), `count` |
| `login_limited` | warn | `database`, `user`, `source` (an IPv6 source is its /64), `reason` (`too_many_failures`), `count` |
| `server_connect_failed` | error | `database`, `user`, `upstream`, `reason` (`resolve` when the host name cannot be resolved, `io`, `tls`, `tls_unknown_issuer`, `tls_name_mismatch`, `tls_expired`, `tls_not_supported`, `auth`, `auth_rejected`, `protocol`, `server_error`, `timeout`), `count`; `kind` (I/O), `errno` (I/O, and a failed lookup that has one), `sqlstate`, `message` or `detail` when there is one |
| `server_lost` | warn | `database`, `user`, `reason` (`connection_failed`, `unexpected_reply`, `reply_too_large`: a message larger than `max_server_message`, or than 1 MiB if it is of a kind that is read whole, `statements_changed`, `settings_unanswered`: no usable reply when the proxy asked what a transaction had left of the client's settings, `copy_both`), `count` |
| `query_wait_timeout` | warn | `database`, `user`, `count` |
| `memory_limit` | warn | `database`, `user`, `full` (`pool`: its half of the limit is taken; `node`: all of it is), `count` |
| `pool_added` | info | `database`, `user` |
| `pool_changed` | info | `database`, `user`; `size`, `password`, `target`, `clients` (true for what changed; the target is the upstream, its address or TLS mode, or the database there; `clients` is `max_clients`) |
| `pool_removed` | info | `database`, `user` |
| `pool_paused` | info | `database`, `user` |
| `pool_resumed` | info | `database`, `user` |
| `shutdown_started` | info | `clients`, `unauthenticated` |
| `shutdown` | info | `cut` (logged-in clients that were cut because the grace time ran out or a second signal came; not those that had left by themselves). The last line of the log |
| `log_dropped` | warn | `count` |
