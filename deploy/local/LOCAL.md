# The Proof archive on one computer

`atp-archive` runs the Proof archive of local Constructs (`ArchiveService`, the archive
of `deploy/aws/HOSTED.md`, "Proof archive for local Constructs") without a cloud: one
process on this computer, Proofs in a directory, records in SQLite. It is for
development and tests, with a local Exchange whose hosting provider is `local`. The
client contract is the cloud archive's: the same uploads (`PUT …/proofs/{task_id}`),
the same Challenges (`POST`), the same DID document, the same refusals.

Code: `src/atp/construct/archive_local.py`. Tests: `tests/construct/test_archive_local.py`.

## Addresses

One process serves every organization of the Exchange, each as a tenant under its own
path. With `--public-url http://localhost:8090`:

| | Value |
|---|---|
| Archive URL | `http://localhost:8090/<tenant>/archive` |
| Archive DID | `did:web:localhost%3A8090:<tenant>:archive` |

- The DID is the URL as a did:web identifier: the port is part of the host,
  percent-encoded (`%3A`), and each path segment is a segment of the DID.
- `<tenant>` is 1 to 63 of `a-z`, `0-9`, and inner hyphens. The Exchange's local
  provider names each tenant by the organization's id.
- The public URL is `scheme://host[:port]` without a path. **Plain http is accepted on
  a loopback address only** (`localhost`, `127.0.0.1`, `::1`, `*.localhost`); anything
  else must be https, with TLS 1.3 and X25519MLKEM768 (spec §7.7): served by the process
  itself with `--ssl-certfile`/`--ssl-keyfile` (ML-KEM only; a client without it is
  refused with the alert `insufficient_security`), or terminated in front of it.
- A request that arrives with another `Host` than the public URL's is answered `404`,
  as the cloud archive answers a request on another hostname.

A tenant accepts an upload from a system whose public record at the Exchange is
`active` with the tenant's archive URL as its `url`, exactly as in the cloud. The
archive cannot tell organizations apart by anything else, so the Exchange must refuse
a registration at `<public url>/<tenant>/…` unless the API key belongs to that
tenant's organization. The Exchange's local provider does.

## Running it

```sh
uv run --extra serve atp-archive serve \
    --data-dir ~/.atp-archive \
    --public-url http://localhost:8090 \
    --exchange-url http://localhost
```

| Argument | Environment | |
|---|---|---|
| `--data-dir` | `ATP_ARCHIVE_DATA_DIR` | Where tenants are kept |
| `--public-url` | `ATP_ARCHIVE_PUBLIC_URL` | Where clients reach the archive |
| `--exchange-url` | `ATP_EXCHANGE_URL` | The Exchange, read without credentials |
| `--system-uri-base` | `ATP_ARCHIVE_SYSTEM_URI_BASE` | The base of the Exchange's System URIs, when it is not `--exchange-url` (for example the Exchange is reached at `http://nginx` inside a container network and names its systems `http://localhost:8080/systems/<id>`) |
| `--recognized-exchange` | `ATP_ARCHIVE_RECOGNIZED_EXCHANGES` (comma-separated) | Further Exchanges whose systems may challenge |
| `--host`, `--port` | | Listen address (default `127.0.0.1`) and port (default: the public URL's) |
| `--immutable` | | Also set the user-immutable file flag on stored Proofs (macOS, BSD) |
| `--sweep-interval` | | Seconds between removals of expired Proofs (default 3600; 0: never) |
| | `ATP_ARCHIVE_ADMIN_TOKEN` | The bearer token of the admin API; unset turns the API off |

`python -m atp.construct.archive_local` is the same command. As a container:
`deploy/local/Dockerfile` (it listens on `0.0.0.0:8090` inside the container; publish the
port as `127.0.0.1:8090:8090`).

Other commands: `atp-archive tenant add <name> [--retention-days n]` and
`atp-archive tenant list` (tenants without the admin API; a running archive serves a new
one at once), `atp-archive sweep` (remove expired Proofs now).

## The admin API

An Exchange's local hosting provider creates a tenant for an organization when the
organization gets its first Construct. Requests carry `Authorization: Bearer <token>`
(`ATP_ARCHIVE_ADMIN_TOKEN`); without a configured token every admin request is answered
`403`.

| Request | Does |
|---|---|
| `GET /_admin/health` | `{"ok": true, "public_url": "…"}` |
| `GET /_admin/tenants` | `{"tenants": [ … ]}` |
| `GET /_admin/tenants/<name>` | The tenant, or `404` |
| `PUT /_admin/tenants/<name>` with `{"retention_days": n, "release": "…"}` | Creates it (`201`). The same retention again is accepted (`200`; `release` is recorded). Another retention is refused (`409`): a tenant keeps the retention it was created with |

A tenant: `{"name", "archive_url", "archive_did", "upstream_host", "retention_days",
"release", "created_at"}`. `GET /healthz` needs no token and answers `{"ok": true}`.

The admin API is not ATP traffic. It is meant for the Exchange on the same computer
(or the same container network); do not publish the port beyond the loopback address.

## Storage, and how it differs from the cloud archive

```
<data-dir>/tenants/<tenant>/tenant.json                              name, retention, release
<data-dir>/tenants/<tenant>/objects/proofs/<system_id>/<task_id>     a Proof, as uploaded
<data-dir>/tenants/<tenant>/objects/proofs/<system_id>/<task_id>.retention
<data-dir>/tenants/<tenant>/archive.db                               records of Proofs, nonces
```

| | Cloud archive (S3 Object Lock, COMPLIANCE) | Directory (`DirectoryObjectStore`) |
|---|---|---|
| Written once | Enforced by the store against everyone | An exclusive hard link of a complete, synced file: a second write of a key fails and no partial object is visible. Holds against the archive and concurrent writers, not against whoever can write to the directory |
| Kept until the Proof's `expires_at` | Nobody can delete or shorten it, the account's root included | A date beside each object that the store's `delete` and `sweep` honor. The computer's user can delete the file. `--immutable` adds the user-immutable flag where the platform has one; the file's owner can clear it |
| A changed object | Cannot happen | Detected: the SHA-256 recorded at the write is checked at every read, and a file that differs is not returned (the Challenge is answered with an internal error). The challenger verifies every Proof against the committed Proof Sketch in any case |
| Removal after the retention | The bucket's lifecycle | `sweep`, hourly while serving, and `atp-archive sweep` |
| Versions | Yes; a Proof is read by the version written | None |
| Encryption at rest | SSE-KMS with the archive's key | None (the disk's, if any) |
| Durability | The store's | One disk |
| Isolation between organizations | An account each | A directory, a database, and an `ArchiveService` each, in one process |
| Transport | TLS 1.3, X25519MLKEM768 | Plain HTTP on the loopback address, or TLS 1.3 with X25519MLKEM768 only (`--ssl-certfile`) |
| Access log | The account's audit trail | The process's log |

The record of each Proof (its expiry and SHA-256) and the nonces of signed requests are
in SQLite, with the conditional writes the cloud archive makes in its table; an expired
Proof is still told from one that never existed for 90 days.

So: the local archive checks the same things about an upload and answers Challenges the
same way, and its storage binds the software, not the person at the computer. Do not
keep Proofs that matter in it.
