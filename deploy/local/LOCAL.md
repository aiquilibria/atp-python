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

A tenant accepts an upload from a system whose record at the Exchange is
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
| `--exchange-url` | `ATP_EXCHANGE_URL` | The Exchange, which each tenant reads with its own organization's API key (below) |
| `--system-uri-base` | `ATP_ARCHIVE_SYSTEM_URI_BASE` | The base of the Exchange's System URIs, when it is not `--exchange-url` (for example the Exchange is reached at `http://nginx` inside a container network and names its systems `http://localhost:8080/systems/<id>`) |
| `--recognized-exchange` | `ATP_ARCHIVE_RECOGNIZED_EXCHANGES` (comma-separated) | Further Exchanges whose DIDs are recognized. The archive holds no credential for them, so their systems' Challenges cannot be verified and are denied (`-32004`), as in the cloud (spec v0.3 §4.6, §16) |
| `--host`, `--port` | | Listen address (default `127.0.0.1`) and port (default: the public URL's) |
| `--immutable` | | Also set the user-immutable file flag on stored Proofs (macOS, BSD) |
| `--sweep-interval` | | Seconds between removals of expired Proofs (default 3600; 0: never) |
| | `ATP_ARCHIVE_ADMIN_TOKEN` | The bearer token of the admin API; unset turns the API off |

`python -m atp.construct.archive_local` is the same command. As a container:
`deploy/local/Dockerfile` (it listens on `0.0.0.0:8090` inside the container; publish the
port as `127.0.0.1:8090:8090`).

Other commands: `atp-archive tenant add <name> [--retention-days n]
[--exchange-api-key-file PATH]` and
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
| `PUT /_admin/tenants/<name>` with `{"retention_days": n, "release": "…", "exchange_api_key": "…"}` | Creates it (`201`). The same retention again is accepted (`200`; `release` is recorded, and `exchange_api_key`, when given, replaces the tenant's key: rotation). Another retention is refused (`409`): a tenant keeps the retention it was created with |

A tenant: `{"name", "archive_url", "archive_did", "upstream_host", "retention_days",
"release", "created_at", "exchange_credential"}`, the last whether the tenant holds an
Exchange API key (never the key). `GET /healthz` needs no token and answers
`{"ok": true}`.

**The tenant's Exchange credential.** The AIquilibria Exchange serves a system's key
history, DID document, and record only with its credential (whether to require one is
an Exchange's choice, spec §4.6), and the archive reads them to
verify every upload and Challenge. **The Exchange passes the organization's API key as
`exchange_api_key`** in the `PUT` that creates the tenant (and again in a `PUT` when it
rotates the key). The archive keeps it in `<data-dir>/tenants/<tenant>/exchange-api-key`
(mode `0600`), never in `tenant.json`, never in an answer, never in its logs, and reads
the Exchange for that tenant with it alone: one organization's key never serves another
organization's archive. Least privilege: the key is used only to read (key histories,
system records, and the tenant's own commit lookups). The AIquilibria Exchange's local
hosting provider passes a key the organization owns, not a member, scoped to exactly
those reads (refused, `403`, on every other route of the Exchange): in the `PUT` of the
run that sets up the tenant, for a tenant that predates it when the Exchange starts, and
again when the tenant reports no key (`exchange_credential` false), when the key is
refused, or when an owner or admin rotates it. The archive reads the key file again on
each request, so a rotated key is used at once. A tenant without a key refuses every
upload and Challenge with `503` and `-32005` (it never stores or answers anything
unverified) until it is given one.

The admin API is not ATP traffic. It is meant for the Exchange on the same computer
(or the same container network); do not publish the port beyond the loopback address.

## Storage, and how it differs from the cloud archive

```
<data-dir>/tenants/<tenant>/tenant.json                              name, retention, release
<data-dir>/tenants/<tenant>/exchange-api-key                         its Exchange API key (0600)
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

# Hosted Constructs on this computer

`atp-construct-host` (`src/atp/construct/host_local.py`; tests
`tests/construct/test_host_local.py`) is the supervisor that stands in for the
per-organization cloud units of `deploy/aws/HOSTED.md` when the Exchange's hosting
provider is `local` with its host (`HOSTED_LOCAL_HOST_URL`). One process serves every
organization; each hosted Construct runs as its own child process on a loopback port
inside the supervisor's container. The aqlbr Exchange runs it from this image
(`deploy/local/Dockerfile`, entry point `atp-construct-host`) as the service
`construct-host` of `docker-compose.local-hosting.yml`; the end-to-end procedure is
aqlbr's `docs/E2E_HOSTED_LOCAL.md`.

```sh
ATP_HOST_ADMIN_TOKEN=… uv run --extra serve atp-construct-host serve \
    --data-dir ~/.atp-construct-host --exchange-url http://localhost:8080 \
    --public-port 8443 --upstream-host hosted-tls.atp.internal --port 8070
```

| Argument | Environment | |
|---|---|---|
| `--data-dir` | `ATP_HOST_DATA_DIR` (`/data`) | Where organizations are kept |
| `--exchange-url` | `ATP_EXCHANGE_URL` | The Exchange as the Constructs reach it |
| `--public-port` | `ATP_HOST_PUBLIC_PORT` (8443) | Port of the hosted addresses, `https://<hostname>:<port>/<construct id>` |
| `--upstream-host` | `ATP_HOST_UPSTREAM_HOST` | The TLS terminator in front, reported as each organization's upstream |
| `--ca-file` | `ATP_HOST_CA_FILE` | A CA the Constructs also trust for https (the local CA of `*.localhost`) |
| `--console-origins` | `ATP_HOST_CONSOLE_ORIGINS` | Console origins whose pages may upload a credential (CORS) |
| | `ATP_HOST_ADMIN_TOKEN` | The admin API's bearer token; unset turns the API off |
| | `ATP_CONSOLE_URL` | The console, passed to each Construct whose unit names none |
| | `ATP_POLL_SECONDS`, `ATP_HOLD_SECONDS`, `ATP_STREAM_LEASE_SECONDS` | Passed to every Construct, as the cloud release's environment |
| | `ATP_AGENT_COMMIT_SECONDS` | How long a request waits for the commit of the Task an agent's answer names before the Construct records the answer and files the finding (§8.2); at most 300, the default. A shorter bound is for tests |

The process serves plain HTTP: TLS 1.3 with X25519MLKEM768 ends in front of it.

## Units, and where their state lives

| Cloud unit | Here | State (under `<data-dir>/orgs/<organization id>/`) |
|---|---|---|
| Organization (`atp-org`) | `PUT /_admin/orgs/<org>`: hostname (fixed once set), lenient hostname, retention (fixed), release | `org.json`; `objects/` holds every Construct's Proofs (`proofs/<construct id>/…`), written once with their retention date, as the bucket |
| User (`atp-user-<id>`, the KMS key) | `PUT /_admin/orgs/<org>/users/<user id>`: an ML-DSA-65 software key, created once, never replaced; `signing_key` `local-key:<user id>:<kid>`, kid `local-` + 12 hex of the public key's SHA-256 | `users/<user id>/key.json` (mode 600); a removed member's key is moved to `removed-users/` and deleted after 7 days |
| Construct (`atp-construct-<id>`, the Lambda) | `PUT /_admin/orgs/<org>/constructs/<id>`: name, routes, proof TTL, member and key, lenient hostname, release (a change of member only with `moving`); the process is (re)started before the answer | `constructs/<id>/construct.json`; `constructs/<id>/state/` (the runtime's SQLite records, its journal of requests and streams, scheduled events, `schedule.json`) |
| Parameter Store | `POST /_admin/orgs/<org>/secrets/{put,describe,delete,upload-grants}` | `secrets/` (one file each, mode 600); `upload-grants.json` (token hashes) |
| Lambda invoke, reserved concurrency 0 | `POST …/constructs/<id>/invoke` (register, change_key, scheduled events), `POST …/serving` (`{"serving": false}` stops the process) | |
| | `POST …/constructs/<id>/restart` (`{"kill": true}`: SIGKILL, as a crash) | |
| | `audit.log`: what was done, by whom (an upload grant's grantee), never a value | |

Outputs: the organization reports `upstream_host` and `lenient_upstream_host` (the
terminator), a member `signing_key`, `runtime_path`, `api_key_secret`
(`/atp/<user id>/exchange-api-key`), a Construct `url`
(`https://<hostname>:<port>/<id>`), `function` (its id), and `runtime`
(`local-runtime:<user id>/<id>`).

## Routing, streaming, restarts

- `https://<hostname>/<construct id>/…` (and the lenient hostname, when the organization
  has one) is routed by the `Host` header and the first path segment to that Construct's
  process; the terminator in front enforces Host = SNI. The response is passed through
  as it comes (SSE is not buffered); a caller that goes away closes the Construct's
  response, which records the stream as interrupted. The process's control path is not
  reachable through the supervisor.
- A Construct's process registers (idempotently) and recovers what a stopped process
  left (`recover_streams(orphaned=True)`) when it starts, as a new
  cloud instance does. A process that exits is started again with a backoff (0.5 s
  doubling to 30 s); `restart` restarts one on purpose; a restarted supervisor starts
  every serving Construct again.
- Each process is told who it is: `ATP_CONSTRUCT_ID`, `ATP_CONSTRUCT_NAME`,
  `ATP_CONSTRUCT_URL` (its public address), `ATP_CONSTRUCT_OWNER_TYPE`,
  `ATP_CONSTRUCT_OWNER_USER_ID`, `ATP_ORGANIZATION_ID`, `ATP_CONSOLE_URL`,
  `ATP_EXCHANGE_PUBLIC_URL`, and `ATP_CONSTRUCT_AGENTS` when the unit carries agents.
  The construct unit (`PUT /_admin/orgs/<org>/constructs/<id>`) may name the last four:
  `organization_id` (which must be the organization), `console_url`,
  `exchange_public_url` (the Exchange as browsers reach it, the conversation grants'
  `iss`), and `agents` (JSON, at most 4 KB), each `""` when absent. The unit's values
  win over the host's `ATP_CONSOLE_URL` and the organization unit's `exchange_url` (how
  the Constructs reach the Exchange, which in a container network is not the grants'
  issuer); a change of any of them restarts the Construct's process.

## Credentials from the browser

`POST /_admin/orgs/<org>/secrets/upload-grants` `{"name", "grantee", "ttl_seconds"}`
(at most an hour) answers `{"protocol": "atp-local-secret-put", "endpoint":
"https://<hostname>:<port>/_atp-host/secrets", "target", "parameters": {"token",
"method": "PUT"}, "expires_at"}`. The browser sends `PUT <endpoint>` with
`Authorization: Bearer <token>` and `{"name": <target>, "value": …}` (at most 4 KB) at the
organization's strict hostname; the value reaches the organization's storage without
passing through the Exchange. A preflight from an origin in `ATP_HOST_CONSOLE_ORIGINS`
is answered. The grant is for that secret only, until it expires.

## How it differs from the cloud

Every Construct of the computer runs in one container as one user: the isolation is a
directory and a process each, not an account and a role. Keys are files a process of the
container can read (a Construct's process may sign with any member key of its
organization, which is what a key change needs). Proofs are kept as by the local archive
(a retention date, not Object Lock). Do not host anything that matters here.
