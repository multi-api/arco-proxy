# Security policy

arco-proxy sits between applications and PostgreSQL, so security reports are taken seriously.

## Reporting a vulnerability

Reports go through GitHub's private vulnerability reporting for this repository.

**Reports are not yet accepted.** That starts when the repository is public and its owner has switched private
vulnerability reporting on. Do not report a security defect in a public issue or pull request.

A report should include the version or commit, a description of the problem and, if possible, steps to reproduce. Never
include real credentials or production data in it.

## What counts as a security defect

- A client sees another client's session state or data.
- Authentication can be bypassed.
- A password, key, statement text or parameter value appears in a log, a metric, the admin console, the status page or an
  error message of the proxy's own.
- A client or a server can crash or stall the proxy.

The cases the README lists under [What is not detected or supported](README.md#what-is-not-detected-or-supported) are
known and documented, and are not security defects by themselves. Anything else that passes from one client to another is
a defect, also between clients of the same database and user. If in doubt, report it privately.

## Supported versions

Only the latest pre-release.
