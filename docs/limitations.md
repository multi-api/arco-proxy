# Limitations

What arco-proxy does not do, or does otherwise than a connection to PostgreSQL of one's own, and what to do about it.
How to configure and run it is in [Operating arco-proxy](operations.md).

- [Known gaps](#known-gaps)
- [What transaction pooling breaks](#what-transaction-pooling-breaks)
- [Prepared statements](#prepared-statements)
- [Session settings](#session-settings)
- [COPY](#copy)
- [Differences from PgBouncer](#differences-from-pgbouncer)

## Known gaps

Those of the proxy itself, for whoever runs it. What else is missing before production, such as measurements, is in the
[README](../README.md#known-gaps-before-production).

- **A client that vanishes while its statement runs is not noticed until the server sends something**, and the
  statement keeps its server connection until then. Set a `statement_timeout` on the role of each pool: [how, and
  why](operations.md#timeouts-and-what-a-client-sees).
- **A server that still accepts TCP but no longer speaks the protocol is waited for without a limit.** A client that was
  handed a connection to it waits, and its place in the pool stays taken, until the connection closes or the proxy is
  restarted. `statement_timeout` does not help, since the server runs nothing: [what you see, and what you can
  do](operations.md#timeouts-and-what-a-client-sees).
- **The share of a pool in `memory_limit` is fixed at half.** It is not a setting, and two pools that use theirs fill
  the node: then the others get `53200`. Raise `memory_limit` if that happens ([Memory](operations.md#memory)).
- **Shared statements are told apart by 64 bits.** The proxy names a statement by a keyed hash of its text, parameter
  types and path, cut to 64 bits, and does not compare the texts. Two statements of one pool with the same hash would
  be taken for one, and a client could run the other's. The key is random and new in each process, so nobody can look
  for such a pair in advance, and by chance it is not to be expected. There is nothing to set.
- **A slow server can stay unusable while a pool is overloaded.** When the queue is always full, a place goes to the
  client that has waited longest, which has little of its `query_wait_timeout` left. If opening a connection takes
  longer than that, it is given up and the next client starts anew, also when the server has recovered from what made
  it slow. Less load, or a longer `query_wait_timeout`, ends it.
- **Several proxies know nothing of each other.** Limits, pauses and counts of failed logins are those of one process,
  and a cancel request that reaches another process than the client's does nothing. Behind a load balancer a cancel
  can so get lost.

Described in the guide, and easy to miss:

- a pool can hold every server connection of the upstream if its `pool_size` allows it, and every client place of the
  node without a `max_clients` of its own ([Pools and limits](operations.md#pools-and-limits))
- a login that is cut half way counts as a failed one, and failed logins behind one address lock out correct ones
  ([Pools and limits](operations.md#pools-and-limits))
- `memory_limit` is not a ceiling on the memory of the process ([Memory](operations.md#memory))
- a client that reads a large result slowly can be cut, and a server that vanished without a word is found late
  ([Timeouts](operations.md#timeouts-and-what-a-client-sees))

## What transaction pooling breaks

Transaction pooling shares server connections between the clients of a pool, so state that must survive a transaction
does not work. The proxy does not try to detect all of it. Data and session state that are left behind can be seen by
other clients of the same (database, user) pool only, since no other pool gets the connection; what a left-over
advisory lock does goes further, see there. For what needs any of this, connect to PostgreSQL directly.

- `LISTEN` / `NOTIFY`
- **`lastval()` and `currval()`**, which PDO's `lastInsertId()` uses: they are state of the server connection. Outside
  a transaction, the call after an `INSERT` can run on another connection, where it fails or **returns the id that
  another client of the same pool was given**. Use `INSERT ... RETURNING`, or make the insert and the call in one
  transaction. Laravel's `insertGetId()`, and so Eloquent's saving of a new model with an incrementing key, adds
  `returning` on PostgreSQL (read in the source of `laravel/framework` 12.x, not tested here); a `lastInsertId()` of
  your own after a `DB::insert()` is affected
- **session-level advisory locks** (`pg_advisory_lock`). One that is left behind stays with the server connection until
  that is closed (`server_idle_timeout`, `server_lifetime`), or a client that gets the connection releases it, for
  example with `DISCARD ALL`. The reset the proxy does between clients does not release it. PostgreSQL has these locks
  per database, not per user, so for that long it can block clients of **other pools** of the same database too. A pool
  that is always busy keeps its connections up to `server_lifetime` (1 hour by default), and longer while a
  transaction runs. Use transaction-level locks (`pg_advisory_xact_lock`), which end with the transaction. Do not rely on
  a `pg_advisory_unlock`: after the transaction it can run on another server connection, and an error before it leaves
  the lock in place
- `WITH HOLD` cursors, and temporary tables kept across transactions
- `SET SESSION AUTHORIZATION` and `SET ROLE` across transactions
- SQL-level `PREPARE` / `EXECUTE` across transactions, and `DEALLOCATE` outside a transaction of a name made by SQL
  `PREPARE` (the proxy answers it `26000`)
- the unnamed prepared statement across transactions: a `Bind` without a `Parse` in the same transaction finds the
  client's own statement only if the client gets the same server connection again, nobody has used that for a `Parse`
  of an unnamed statement or a simple query since, and the proxy has not reset it or replayed settings on it. That can
  go well on a quiet pool, and then costs nothing extra. Otherwise it gets `26000`, or runs the one that another
  client of the pool left there (drivers send both together). If that sets something, it holds up to the end of the
  transaction. The proxy credits it to nobody, and since it does not know what it does it resets the server connection
  after such a transaction, which drops the statement: the next such `Bind` gets `26000`. If anything failed in the
  batch of the `Parse`, up to its `Sync`, the server may have skipped it, so the proxy takes the statement for an
  unknown one too, and a `Bind` of it costs that reset, also later in the same transaction

Not supported at all, and refused with `0A000`: replication connections, the function call protocol and `COPY BOTH`.

## Prepared statements

- **Prepared statements are shared.** A named statement a client prepares (protocol `Parse`) is kept per client and
  prepared on server connections under a name the proxy chooses (`ARCO_` and 16 hex digits), shared by all clients of
  the same (database, user) pool that prepare the same text with the same `search_path`. That includes the path of a
  `SET LOCAL search_path`, up to the end of its transaction: what is prepared after it is shared only with clients
  that have the same path. After a `DO`, a `CALL`, a call of `set_config()`, a `SET LOCAL ROLE` or
  `SET LOCAL SESSION AUTHORIZATION`, a `SET LOCAL` of the path that the proxy cannot read, or a `CREATE TEMP TABLE`,
  what is prepared in the rest of that transaction is not shared at all: it is closed after the transaction, with the
  next batch on that server connection, and prepared again when the client next uses it. So it is after a
  `ROLLBACK TO` in a transaction that used `SET LOCAL search_path`. A temporary table that is not `ON COMMIT DROP`
  ends the sharing on its server connection until that is closed or gets a `DISCARD ALL`. It does not hide the table:
  another client's `select ... from t` still reads the temporary `t` if it runs on that connection. None of this adds
  a round trip, with two exceptions: a `set_config()` whose last argument is not the literal `true`, and a `DO` whose
  body may change a setting, cost a reset of the server connection after the transaction ([see
  below](#a-set-the-proxy-does-not-see-as-one)); and if more than 256 statements wait to be closed, the connection is
  reset at once. **An application that calls `set_config(..., true)` in every transaction, as for row-level security,
  so has its named statements prepared again in every transaction. Use `SET LOCAL app.tenant = '...'` instead**: a
  `SET LOCAL` of a parameter that has nothing to do with names keeps the sharing. `SET LOCAL` takes no bind parameter,
  so the application must quote the value safely itself. [A function that changes the path on its
  own](#a-set-the-proxy-does-not-see-as-one) is not noticed. A client must not use statement names of the form
  `ARCO_...` in SQL. SQL-level `PREPARE` and `EXECUTE` sent as queries are not tracked: they run on whatever server
  connection the transaction gets.
- **After a schema change, a statement prepared before it is prepared again where that is safe.** When, for example, a
  migration adds a column to a table a prepared statement reads, PostgreSQL refuses the old statement with `0A000`
  (`cached plan must not change result type`). The proxy prepares it again and repeats the batch once, so the client
  sees no error, if the batch started outside a transaction and ends with `Sync`, asks for the statement's description
  by the name it runs it under before it executes anything (as PDO does each time), does not choose a result format
  for each column, and nothing of it has run or reached the client. Otherwise the error is reported: the proxy closes
  that server connection when its transaction ends, but a retry can land on another one that holds the old statement,
  and after another client has had it prepared again a client that does not ask for the description may meet the error
  more than once. Applications should retry the transaction.

  Repeating a batch has two visible effects. Its `Bind` evaluates the parameter input twice, so a domain check or type
  input function with side effects that a rollback does not undo (a sequence, a session advisory lock) runs twice. And
  a cancel request that arrives between the two sends is lost.
- **`DEALLOCATE name` and `DEALLOCATE ALL`** sent as a query are answered by the proxy and only remove the client's
  own statements; so is a protocol `Close`. Within a transaction, `DEALLOCATE ALL`, and a name the client did not
  prepare by the protocol, go to the server, so SQL-level `PREPARE`, `EXECUTE` and `DEALLOCATE` work there.
  `DISCARD ALL` is forwarded and clears the client's statements too.
- **`PREPARE` and `DEALLOCATE` of a name `ARCO_...` in SQL that the server builds itself** (`EXECUTE` in PL/pgSQL) are
  not refused. The names cannot be guessed, only read in `pg_prepared_statements`; the server connection is closed
  once the proxy finds a statement missing.
- **What clears all statements is recognised when it is sent as a query, or prepared and run in the ordinary way.** If
  a `DISCARD ALL` or `DEALLOCATE ALL` is run from the unnamed statement of an earlier transaction, from a portal
  beyond the 64 the proxy remembers in a transaction, or from a portal that stayed open because an error skipped its
  `Close`, or if a portal bound to one was replaced through SQL, then messages behind it in the same batch can fail
  where PostgreSQL would run them: with `26000`, which can show an internal `ARCO_` name, or with `42P05` for a name
  that is free again. Afterwards the client's prepared statements are forgotten, and it gets `26000` until it prepares
  them again. The server connection is closed, unless nothing behind the clearing statement in the batch depends on
  what was prepared: then no message fails for it, and the connection is kept.

  The same can happen though nothing was cleared: an unnamed `Parse` of `deallocate all` that the server skipped
  because of an error, then a `ROLLBACK TO SAVEPOINT`, then a `Bind` and `Execute` of the unnamed statement. And a
  `ROLLBACK` from a portal the proxy does not know, in a failed transaction, can give `25P02` for a `Parse` behind it.
- **More than 64 open portals of statements such as `ROLLBACK`, `DO` or `SET ROLE` in one transaction** cost some
  sharing: what is prepared in the rest of the transaction is then for the transaction only, also after an `Execute`
  of the unnamed portal. So it is up to the end of the batch if a `SET ROLE` and the `COMMIT` are in the same one.
  Statements are prepared again; none is wrong.

## Session settings

- **What is followed.** The proxy tracks, per client, its startup parameters and each session-level `SET` it can read
  (`SET [SESSION] name = value`, `SET name TO value`, `SET TIME ZONE`, `SET NAMES`,
  `SET SESSION CHARACTERISTICS AS TRANSACTION ...`), whether sent as a query or prepared and executed, and applies
  them on every server connection the client gets. A `SET` inside a transaction counts only if the transaction
  commits; `SET LOCAL` ends with its transaction and is not carried over. `RESET name` and `RESET ALL` are tracked.
- **Where the proxy is certain of what a transaction made of the settings, it applies that; where it is in doubt, it
  asks the server.** A transaction whose `SET`s and `RESET`s are simply committed, or rolled back as a whole, is
  certain and costs nothing extra. In doubt are, among others: one with such a statement and, after it, a `ROLLBACK`
  or `ROLLBACK TO` in a block that has a savepoint, or a `CALL` or `DO`; one with a `SET` of a parameter that
  PostgreSQL reports to clients in the same batch as other statements; one with more than 1,024 `SET`s, or 64 KiB of
  them, in the transaction or in one batch of the extended protocol; and one in which a function gave a reported
  parameter that the client had set another value. The proxy then asks the server for the parameters in question
  before it tells the client that the transaction is over, so **that transaction is answered one round trip later**,
  and the server connection is reset after it. Of a reported parameter the client gets the value the server has, also
  one that a function gave it. Of any other the answer only tells which of the client's own values is in force, since
  a function of another client may have left one there; after more than 1,024 `SET`s, or 64 KiB of them, with more
  than 256 different values, that can be the value from before the transaction. **If the server does not answer, for
  example because the client's `statement_timeout` is too small for the question, the client's settings go back to
  those from before the transaction**, and the client is told of those that PostgreSQL reports. So it is if the client
  would have more than 256 parameters set, or 64 KiB of them, if a reported one has a value longer than 32,713 bytes,
  or if a value cannot be converted to UTF-8. Any other value longer than 32,713 bytes is not part of the answer, and
  that setting alone can go back to an earlier value. The bytes are counted both as the database stores the value and
  in UTF-8. Nor is the server asked if the transaction ran the unnamed statement of an earlier one that may be another
  client's ([above](#what-transaction-pooling-breaks)): the settings of such a transaction in doubt go back too.
- **A client that loses a setting** hears of it only with the reply to its next statement. If the setting was
  `client_encoding`, or `standard_conforming_strings`, that one statement was written for a value no longer in force:
  its text may be read wrongly. Set these at login, or in a `SET` of their own.

### Accepted differences

Five things differ from a connection of one's own and stay so:

1. **What a function sets of a parameter PostgreSQL does not report stays on the server connection**, seen by the next
   clients of the pool and not kept for the one that called it: [the details](#a-set-the-proxy-does-not-see-as-one).
2. **What a function sets of a reported parameter that the client has not set itself is not kept for it.** The client
   is told the value and has it up to the end of the transaction, and is then told that it is gone. Set it once with a
   `SET`, or at login.
3. **`RESET` of a parameter the client gave at login** gives the server's default only up to the end of the
   transaction; then the login value is back, and the client is told so with the reply.
4. **A `SET` the proxy cannot read** (a value bound as a parameter, several statements in one query, a comment, a
   dollar quote, a backslash or non-ASCII text in it) runs, but the server connection is reset after that transaction,
   so the client loses the setting after it, unless PostgreSQL reports the parameter and the client had set it before,
   at login or with a `SET`. Send the `SET` as a statement of its own, in plain text.
5. **A custom parameter (`app.tenant`) without a value** can read as the empty string or as not set at all: once any
   client has set it on a server connection, PostgreSQL gives an empty string there after a `RESET` or a `ROLLBACK`,
   and on a connection that never had it an error, or `NULL` from `current_setting('app.tenant', true)`. A client can
   meet both from one transaction to the next, so treat them alike. An empty string the client sets itself is kept
   like any other value

### A `SET` the proxy does not see as one

- **`set_config()` in the text of a statement** is treated as a `SET` the proxy cannot read, whichever parameter it is
  for, unless its last argument is the literal `true`: the server connection is reset after the transaction, and the
  client loses the setting if PostgreSQL does not report it. So is an `UPDATE` of `pg_settings`, and a `DO` whose body
  has the word `set`, `reset`, `set_config` or `discard` (an `UPDATE ... SET` in it is enough), or, if the body is not
  in dollar quotes, a backslash or a continuation on another line. **A `DO` that puts the word together from pieces
  (`execute 'se' || 't ...'`) is not noticed**, and what it sets is treated like that of a function, as follows
- **what a function or procedure sets without a word of it in the statement that calls it is detected only for the
  parameters PostgreSQL reports to clients** (`TimeZone`, `DateStyle`, `client_encoding`, `application_name` and a few
  more; `search_path` from PostgreSQL 18). The server connection is then reset after that transaction, also when the
  client went away in the middle of it, so nobody else gets the setting. In this case, and in the one before, the
  client keeps the value of a reported parameter if it has set that parameter itself, at login or with a `SET`, and
  loses it after the transaction otherwise. In doubt the connection is reset too: a `SET` of such a parameter in one
  batch with other statements costs that round trip, one more for the question, and one to set what the next client
  has set. **A value of any other parameter set that way (`statement_timeout`, `role`, `app.tenant`, ...) stays on the
  server connection and can be seen by the next clients of the same pool** (not by those of another pool). So does
  what a procedure sets and commits before it fails, for the parameters that are not reported. The same goes for a
  `set_config()` in a statement that SQL-level `PREPARE` made and an `EXECUTE` runs in a later transaction
- **a function or procedure that changes `search_path` on its own is not detected on PostgreSQL 14 to 17**, which do
  not report that parameter: one called in a `SELECT`, by a `CALL` or by a trigger, whose body has a
  `SET search_path`, a `SET LOCAL search_path` or a `set_config()`. A statement prepared after it in the same
  transaction is taken for one of the path the client had before. **Another client of the pool that prepares the same
  text can then receive the statement that was resolved under the function's path**, and with it the
  `cached plan must not change result type` error (`0A000`). If the path is set for the session, that goes for
  whatever is prepared on that server connection until it is next reset. The same goes on every version for a function
  that sets the role or creates a temporary table, and from PostgreSQL 18 on for one that changes the path in the same
  batch, or in the same query as a `SET`. Use `SET LOCAL search_path` as a statement of its own instead. A
  `SET search_path` clause in `CREATE FUNCTION` is no problem: it ends with the function. Nor is it noticed that a
  plain `CREATE TABLE` makes a temporary table because `pg_temp` comes first in the path
- **`SET seed` and `setseed()` leave the random generator of the server connection as they set it**: nothing resets
  it, so the pool's next clients on that connection get the numbers of `random()` that follow. It is not carried to
  the client's later transactions. At login, `seed`, `transaction_isolation`, `transaction_read_only`,
  `transaction_deferrable`, `role` and `session_authorization` are refused

### Where the proxy can be wrong about a setting

- **A parameter given at login and then `RESET`** can afterwards have the login value where the default would be
  right, or the default where the login value would be. It is the client's own value in each case, never one of
  another client's, and a `SET` after the `RESET` that stands is kept. It takes one of these:
  - in the transaction of the `RESET`, a function gives the parameter exactly the server's default
  - the server had to be asked, and a `ROLLBACK TO` an outer savepoint, or a procedure that commits or rolls back,
    undid the `RESET` or a `SET` after it
  - a `RESET` the proxy cannot read is followed by a `SET LOCAL` of the parameter, or a `RESET` by a `SET` to the
    default that it cannot read
  - a `ROLLBACK` the proxy did not read leaves a transaction open, in a transaction that has a savepoint:
    `select 1; rollback and chain` in one query, or a `ROLLBACK AND CHAIN` as a simple query behind extended messages
    without a `Sync`. It is then taken for a `ROLLBACK TO`
- **A `SET` that was undone can stay** if a function of another client had left exactly the same value on the server
  connection, for a parameter PostgreSQL does not report. The value is the one the client wrote itself.

## COPY

- **more sent right behind the end of a `COPY ... FROM STDIN` by the extended protocol, without waiting for its
  result**: a statement, or only a `Parse` or `Close`. If the `COPY` fails before the server reads any data, as with a
  `BEFORE ... FOR EACH STATEMENT` trigger that raises, PostgreSQL goes on with what follows. Through the proxy it can
  end in `08006` after the error of the `COPY`, with both connections closed: that is so if the proxy had already
  taken up what follows when it read the error. After any other failure PostgreSQL skips it up to the next `Sync`, and
  so does the proxy, but for one case that can also end in `08006`: a `Flush` at the end of it in place of a `Sync`,
  and in it a `Close` that goes to the server (of a portal or the unnamed statement, or the proxy's own, to make room
  for another prepared statement)
- a `Sync` sent in the middle of the data of such a `COPY` is not passed on. If the `COPY` fails before the server
  reads any data, PostgreSQL answers it and the proxy does not
- after a `COPY ... FROM STDIN` by the extended protocol that failed, the proxy asks the server once where it stands:
  one round trip more. A cancel request that arrives just then ends the client's connection with `08006`
- a client that leaves after the end of its data and before the next `Sync` costs the pool that server connection: it
  is closed, and another is opened when one is needed
- a `COPY` run from the unnamed statement of an earlier transaction: messages that PostgreSQL does not expect during
  it end the connection with `FATAL 08P01`, where PostgreSQL answers `ERROR` and goes on

## Differences from PgBouncer

Against PgBouncer 1.26.2 in transaction mode, with 200 prepared statements per server connection. A test sends the
same scripts through both and fails if they differ in anything that is not here. In everything else it compares, a
client sees the same.

- <a id="names"></a>**A statement name that exists, or does not.** PgBouncer ends the connection. The proxy answers
  with the error PostgreSQL has for it (`42P05`, `26000`), and the client goes on.
- <a id="failed"></a>**A name whose `Parse` failed or was skipped.** PgBouncer keeps it, and ends the connection when
  it is used again. With the proxy the name is free, as in PostgreSQL.
- <a id="good"></a>**A good batch, and an unknown statement name behind it.** PgBouncer ends the connection before the
  client has the result of the good batch, which is carried out all the same. The proxy answers both, as PostgreSQL
  does.
- <a id="deallocate"></a>**`DEALLOCATE` of one name.** PgBouncer sends it to the server, which does not know the name
  the client gave: `26000`, and the statement is not freed. The proxy knows it. PHP 8.3 frees its statements that way.
- <a id="unknown"></a>**`DEALLOCATE` of a name nobody prepared.** The proxy answers itself, without a server
  connection. The SQLSTATE is the same (`26000`), the text is not.
- <a id="sql_prepare"></a>**SQL `PREPARE` outside a transaction.** What it made belongs to a server connection, and
  the client holds none. PgBouncer sends a later `DEALLOCATE` to whichever connection comes, which can be the right
  one. The proxy does not: `26000`. Use both in one transaction.
- <a id="wait"></a>**No server connection within `query_wait_timeout`.** The proxy refuses the statement
  (`ERROR 53300`) and keeps the client. PgBouncer ends the connection.
- <a id="leak"></a>**Settings PostgreSQL does not report**, such as `statement_timeout`, and `search_path` before
  PostgreSQL 18. PgBouncer leaves them on the server connection for whoever comes next, and their own client is
  without them elsewhere. The proxy carries every `SET` it can read with the client.
- <a id="unread"></a>**A reported setting that a function or an unreadable statement made.** PgBouncer takes the
  values from the server's reports, so it keeps them whatever set them. With the proxy, what it cannot read lasts
  until the end of the transaction, and the client is told so.
- <a id="startup"></a>**Startup parameters.** PgBouncer refuses those it does not follow. The proxy sets them on the
  server.
- <a id="startup_bad"></a>**A startup parameter that is wrong.** PostgreSQL judges it through the proxy, and its
  SQLSTATE is passed on at login. PgBouncer refuses an unknown name itself, and finds a bad value out at the first
  query.
- <a id="datestyle"></a>**What a client is told of its `DateStyle` at login.** PgBouncer repeats what was asked for
  (`SQL`). The proxy tells what PostgreSQL made of it (`SQL, MDY`).
- <a id="login"></a>**A refused login.** The proxy has the SQLSTATE of PostgreSQL for a wrong password (`28P01`), and
  the same answer whatever was wrong, so that nobody can find out names. PgBouncer has `08P01` for all.
- <a id="function"></a>**The function call protocol.** The proxy refuses it (`0A000`). PgBouncer forwards it.
- <a id="replication"></a>**Replication connections.** The proxy refuses them itself (`0A000`). PgBouncer makes one.
