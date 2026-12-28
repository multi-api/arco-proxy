# Changelog

Versions below 1.0 may change settings and behaviour between minor versions; what changed is listed here. The release
workflow publishes the entry of the version as the notes of the release, and refuses one without a date: an entry dated
`YYYY-MM-DD` is not released.

## 0.1.0 - YYYY-MM-DD

First public pre-release. Do not run it in production yet: the README lists the known gaps.

A PostgreSQL connection pooler written in Rust, built for many small tenants on shared PostgreSQL instances (Amazon
RDS and Aurora in particular) and for short-lived clients such as AWS Lambda functions running PHP.

- A transaction pooler, with one pool per (database, user) pair: a client can never run a statement on another
  tenant's connection.
- `pool_size` limits each pool and `upstream_max` all pools of one PostgreSQL instance together. A full pool queues
  clients up to `query_wait_timeout` and never closes or bans the pool.
- No server connection is kept while a pool is idle, and no keep-alive query is ever sent, so an Aurora cluster scaled
  to 0 ACU can pause.
- Prepared statements and session settings are kept per client across server connections, with the limits the README
  lists under 'What is not detected or supported'.
- SCRAM-SHA-256 authentication of clients; TLS toward PostgreSQL verifies the certificate and the host name by default.
- Timeouts and limits, a memory budget, reload, an admin console, Prometheus metrics, a status page and JSON logs.
