# Hosted Constructs on AWS: Template contract v5

The Constructs of one aqlbr organization run in that organization's AWS member account
(created by the Exchange in its AWS Organization). They are deployed from three plain
CloudFormation templates, synthesized once per atp-python release and published with
it. The Exchange deploys them through the CloudFormation API alone: no CDK, Node.js,
Python, or Docker at provisioning time, no CDK bootstrap stack, no asset buckets.
Every input is a template parameter; the runtime image is pulled by digest from the
Exchange's ECR repository.

Everything is pay-per-use: API Gateway, Lambda, DynamoDB on demand, S3, KMS (one key
per member who hosts Constructs, and one for the organization's Proof archive),
EventBridge Scheduler; SSM Parameter Store standard
parameters are free. There is no load balancer and no container service.

```
client ──TLS (X25519MLKEM768)──▶ Exchange Caddy ──TLS passthrough, by SNI──▶
  API Gateway REGIONAL custom domain <org>.<parent> (TLS terminates here)
    ├─ base path <construct-id> ──▶ REST API of the Construct ──Lambda proxy──▶ atp-<construct-id>
    └─ base path archive ──▶ REST API of the Proof archive ──Lambda proxy──▶ atp-archive

non-ATP client ──TLS (any group)──▶ Exchange Caddy ──TLS passthrough, by SNI──▶
  API Gateway REGIONAL custom domain <org>.compat.<parent>     (only with LenientAccess)
    └─ base path <construct-id> ──▶ the same REST API and function   (never the archive)
```

Caddy never decrypts: it checks that the ClientHello offers X25519MLKEM768 and
forwards the connection to the organization stack's `RegionalDomainName` on port 443.
API Gateway terminates TLS with `SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09` (hybrid
ML-KEM on TLS 1.3; TLS 1.2 only with forward-secret suites) and endpoint access mode
`STRICT` (SNI and `Host` must both name `<org>.<parent>`; the passthrough keeps both).
Each Construct's REST API has its default `execute-api` endpoint disabled, so the
custom domain is the only way in. Per spec §7.7, a client offering no ML-KEM group is
refused with the TLS alert `insufficient_security` (71) and an unknown hostname with
`unrecognized_name` (112); the SDK reports both as `TransportSecurityError`.

**Where TLS terminates.** The hosted runtime never terminates TLS itself: the platform's
Caddy front (the passthrough module) reads the ClientHello, refuses one without ML-KEM
(alert 71) or for a host it does not serve (112), and forwards the connection unopened;
API Gateway terminates TLS, and the function receives plain events. On one computer
(the Exchange's local hosting provider), a second Caddy with a local CA stands in for
API Gateway behind the same passthrough front: TLS 1.3 with `curves x25519mlkem768` on
the strict host, any TLS 1.3 group on the compat host, plain HTTP to the Constructs'
processes. Where the SDK serves TLS itself (`atp-construct serve --ssl-certfile`,
`atp-archive serve --ssl-certfile`), it does what the front does: TLS 1.3, ML-KEM only,
alert 71 for a client without it (`atp.core.tls_server`). The SDK and its images need
Python 3.15 (`SSLContext.set_groups`).

**Strict and lenient addresses.** `<org>.<parent>` is each Construct's strict address
(the ATP address above). An organization may also turn on a *lenient address*,
`<org>.compat.<parent>` (`LenientAccess`), for agents that are not ATP-compliant and
cannot offer ML-KEM yet: Caddy forwards it unopened without the ML-KEM check, and API
Gateway terminates TLS there with the same security policy (ML-KEM is still negotiated
whenever the client offers it). The runtime tells the two apart by the hostname the
request arrived on (`requestContext.domainName`, matched against
`ATP_CONSTRUCT_LENIENT_HOSTS`): on the lenient address it serves only the MCP endpoints,
and only to bearer tokens issued with `lenient: true`; it refuses every signed request
and every other token (HTTP 403, JSON-RPC `-32007`).

> **Post-quantum caveat.** On the lenient address, a client that does not offer ML-KEM
> sends its token, its requests, and the responses under classical key exchange;
> recorded traffic could be decrypted later by a quantum-capable adversary. The
> principal accepts this per invocation, when it gives an agent a lenient token.
> Records are unaffected: signatures and commits remain ML-DSA, and the strict address
> is unchanged.

## Templates

| File | Stack | One per | Capabilities |
|---|---|---|---|
| `atp-org.template.json` | organization | member account | `CAPABILITY_IAM` (from contract v5: the archive's role) |
| `atp-user.template.json` | user | organization member who hosts Constructs | none |
| `atp-construct.template.json` | Construct | Construct (same account and region) | `CAPABILITY_IAM` |

Suggested stack names: `atp-org`, `atp-user-<user-id>`, and `atp-construct-<construct-id>`.
A Construct stack takes the organization stack's and its member's user stack's outputs
as parameters (no exports, so every stack can be updated independently). Each
template's `Description` names its release and `template contract v5`; each has the
output `TemplateVersion`.

### Path layout

Everything a key owner holds sits under one path segment, `<user-id>` (the member's
id at the Exchange, a lowercase UUID):

| What | Path |
|---|---|
| Runtime roles of the member's Constructs | IAM path `/atp-construct-runtime/<user-id>/` |
| The member's signing key | KMS key of stack `atp-user-<user-id>`, alias `alias/atp/<slug>/<user-id>` |
| The member's Exchange API key | `SecureString` `/atp/<user-id>/exchange-api-key` |
| Credentials of a Construct's proxied services | `SecureString` `/atp/<user-id>/<construct-id>/<credential-name>` |
| A Construct's items in the shared table | `pk` `<construct-id>#…` |
| A Construct's Proofs in the shared bucket | `proofs/<construct-id>/<task-id>` |
| The Proof archive's role | IAM path `/atp-construct-runtime/archive/` |
| The Proof archive's items in the shared table | `pk` `archive#…` |
| An archived Proof (a local Construct's, or its agent's) in the archive bucket | `proofs/<system-id>/<task-id>` |

A *key owner* is a member for now. Shared Constructs (not in this contract) will each
have a dedicated key each, under an owner segment that is never a UUID (for example
`shared-<construct-id>`), with the same key policy, role path, and parameter layout;
`hosted.py` builds the key from the owner segment alone (`_owner_key`).

### Organization template

Resources: the REGIONAL custom domain `<OrganizationSlug>.<ParentDomain>` (PQ policy,
`STRICT`; logical id `Domain`), the DynamoDB table shared by the Constructs (`State`:
partition key `pk`, TTL `expires_at`, on demand, point-in-time recovery, retained on
deletion), and the S3 bucket of Proofs shared by the Constructs (`Proofs`: Object Lock
`COMPLIANCE` with a default retention of `ProofRetentionDays`, versioned, SSE-S3, all
public access blocked, lifecycle expiration of `proofs/` after `ProofRetentionDays`, of
noncurrent versions a day later, and of delete markers and unfinished uploads, retained
on deletion) and its bucket policy (`ProofsPolicy`: TLS only; every `PutObject` must
carry `If-None-Match`; no retention date in `GOVERNANCE` mode). See [Proofs: content in
S3, existence in DynamoDB](#proofs-content-in-s3-existence-in-dynamodb) and [Proof
retention](#proof-retention).
With `LenientAccess` `true`, also the REGIONAL custom domain
`<OrganizationSlug>.compat.<ParentDomain>` (same PQ policy, `STRICT`, its own
certificate; logical id `LenientDomain`, condition `LenientOn`); a rule refuses
`LenientAccess` `true` without `LenientCertificateArn`.

Always, with no parameter to turn it on, the [Proof archive of local
Constructs](#proof-archive-for-local-constructs): its bucket and bucket policy
(`Archive`, `ArchivePolicy`: those of `Proofs` and `ProofsPolicy` in every property but
the encryption, which is SSE-KMS with `ArchiveKey` and a bucket key; `hosted.py` builds
both buckets with one function, `_proof_bucket`),
its KMS key and alias (`ArchiveKey`, symmetric, rotated yearly, retained on deletion;
`ArchiveKeyAlias` `alias/atp/<OrganizationSlug>/archive`), its function `atp-archive`
(`ArchiveFunction`: `ImageUri` with the entry point `python -m atp.construct.archive_aws`,
arm64, 512 MB, 29 s), role and policy (`ArchiveRole`, `ArchiveRolePolicy`) and log group
(`ArchiveLogs`, 90 days), and its REST API (`ArchiveApi`: REGIONAL, default endpoint
disabled, PQ policy, `STRICT`, binary media `*/*`; `ArchiveRootMethod`,
`ArchiveProxyMethod`, `ArchiveProxyResource`, `ArchiveDeployment<hash of the release>`,
`ArchiveStage` with throttling, `ArchiveApiInvokes`) mapped at the base path `archive`
of `Domain` (`ArchiveMapping`), and on no other domain. Because the template creates a
role, the organization stack needs `Capabilities=[CAPABILITY_IAM]`.

| Parameter | Default | Meaning |
|---|---|---|
| `OrganizationSlug` | — | The organization's slug, a DNS label (`a-z`, `0-9`, inner `-`) |
| `ParentDomain` | `aiquilibria.net` | The hostname is `<OrganizationSlug>.<ParentDomain>` |
| `CertificateArn` | — | ACM certificate for the hostname, **in this member account and the stack's region** (API Gateway accepts no certificate from another account). The Exchange requests it there and validates it with the DNS records it adds to its zone. |
| `ExchangeUrl` | — | The Exchange (https); echoed as an output for the Construct stacks |
| `ProofRetentionDays` | `31` | Days Proofs are kept: Object Lock's default retention (`COMPLIANCE`) and the lifecycle expiration of `proofs/`. Integer, 2–3650. The platform's setting (below); never change it on an existing stack. |
| `LenientAccess` | `"false"` | `"true"` or `"false"`: whether the organization's Constructs also have the lenient address `<OrganizationSlug>.compat.<ParentDomain>` (see the caveat above). An org admin's setting. |
| `LenientCertificateArn` | `""` | ACM certificate for the lenient hostname, in this member account and region (requested and validated as `CertificateArn` is). Required when `LenientAccess` is `"true"`. |
| `ImageUri` | the release's image | The runtime image, by digest (as the Construct template's): the archive's function runs it with another entry point. Pass the release's `image_uri` on every change. |
| `ArchiveRateLimit` | `50` | Requests per second API Gateway lets through to the archive (uploads and Challenges together); the rest are answered `429`. 1–10000. |
| `ArchiveBurstLimit` | `100` | The burst it lets through. 1–5000. |

| Output | Value |
|---|---|
| `TemplateVersion` | The atp-python release of the template |
| `OrganizationSlug` | The slug |
| `Hostname` | `<OrganizationSlug>.<ParentDomain>` |
| `RegionalDomainName` | API Gateway regional domain (`d-….execute-api.<region>.amazonaws.com`): the passthrough upstream |
| `RegionalHostedZoneId` | Its hosted zone id (for an alias record, if one is wanted) |
| `StateTableName`, `StateTableArn` | The shared table |
| `ProofBucketName`, `ProofBucketArn` | The shared Proof bucket |
| `ExchangeUrl` | The Exchange |
| `LenientHostname` | `<OrganizationSlug>.compat.<ParentDomain>`, or `""` when `LenientAccess` is `"false"` (pass to Construct stacks as `LenientHostname`) |
| `LenientRegionalDomainName` | The lenient domain's API Gateway regional domain: Caddy's upstream for SNI `<OrganizationSlug>.compat.<ParentDomain>`. Present only when `LenientAccess` is `"true"`. |
| `LenientRegionalHostedZoneId` | Its hosted zone id. Present only when `LenientAccess` is `"true"`. |
| `ArchiveUrl` | `https://<OrganizationSlug>.<ParentDomain>/archive`: where local Constructs and their agents upload Proofs, and the `url` they register (where they are challenged) |
| `ArchiveDid` | `did:web:<OrganizationSlug>.<ParentDomain>:archive`: the `aud` of uploads |
| `ArchiveBucketName`, `ArchiveKeyArn` | The archive's bucket and the KMS key that encrypts it |
| `ArchiveFunctionArn`, `ArchiveRestApiId` | The archive's function and REST API |

### User template

One stack per member who hosts Constructs. Resources: the member's KMS key (`Key`,
`ML_DSA_65` / `SIGN_VERIFY`, no rotation, deletion window 7 days, `DeletionPolicy`
`Delete` and `UpdateReplacePolicy` `Retain`) and its alias (`KeyAlias`). Every personal
Construct of the member registers this key.

Key policy:

- `AccountAdministers`: the account administers the key (describe, enable and
  disable, policy, aliases, tags, deletion) but has neither `kms:Sign`,
  `kms:GetPublicKey`, nor `kms:CreateGrant`.
- `OwnerRuntimesSign`: `kms:Sign` and `kms:GetPublicKey` for the account principal
  with the condition `ArnLike aws:PrincipalArn
  arn:<partition>:iam::<account>:role/atp-construct-runtime/<UserId>/*`. Only runtime
  roles under the member's path qualify (and each also needs an IAM permission of the role,
  which its Construct stack grants on this key alone), so one member's Construct
  cannot sign as another member. The condition names a path, not a role, so the
  policy holds before any Construct exists.
- `ReassignedRuntimesSign`, only while `ReassignedRoleArns` is set: `kms:Sign` and
  `kms:GetPublicKey` for those roles, named as principals, for the key change of a
  reassignment (below).

The template holds no secret and creates no parameter: CloudFormation cannot create a
`SecureString`, and the API key must never appear in a template or its events. The
Exchange (or the member's browser, with credentials the Exchange issues for that
path) writes `/atp/<UserId>/exchange-api-key` with `ssm:PutParameter`
(`Type=SecureString`, `Tier=Standard`, no `KeyId`: the AWS managed key
`alias/aws/ssm`), before the member's first Construct is registered, and again with
`Overwrite=true` when the key is rotated.

| Parameter | Default | Meaning |
|---|---|---|
| `UserId` | — | The member's id at the Exchange, a lowercase UUID. Never change it on an existing stack (it replaces the key). |
| `OrganizationSlug` | — | The organization's slug (the key's alias) |
| `ReassignedRoleArns` | `""` | Comma-separated runtime role ARNs of Constructs being reassigned to this member; empty except during a reassignment |

| Output | Value |
|---|---|
| `TemplateVersion` | The atp-python release of the template |
| `UserId` | The member (pass to Construct stacks) |
| `KeyArn` | The member's key (pass to Construct stacks as `UserKeyArn`) |
| `RuntimeRolePath` | `/atp-construct-runtime/<UserId>/` |
| `ApiKeyParameterName` | `/atp/<UserId>/exchange-api-key`, the parameter the Exchange writes |

Deleting the user stack (after the member's last Construct stack is deleted) schedules
the key's deletion in 7 days; also delete the member's parameters under
`/atp/<UserId>/`.

### Construct template

Resources (logical ids in parentheses): the function `atp-<ConstructId>` (`Runtime`;
`ImageUri`, arm64, 900 s, the SDK's streaming runtime), its runtime role (`RuntimeRole`, IAM path
`/atp-construct-runtime/<UserId>/`, generated name) and inline policy (`RuntimePolicy`),
log group `/aws/lambda/atp-<ConstructId>` (`Logs`, 90 days); the schedule group
`atp-<ConstructId>` (`Schedules`) and the scheduler role (`SchedulerRole`,
`SchedulerPolicy`); the REST API (`Api`: REGIONAL, default endpoint disabled, PQ
policy, `STRICT`, binary media `*/*`) with `ANY` on `/` and `/{proxy+}` (`RootMethod`,
`ProxyMethod`, `ProxyResource`), a deployment (`Deployment<hash of the release>`), the
stage `live` (`Stage`), and the base path mapping `<ConstructId>` on the
organization's domain (`Mapping`), and, when `LenientHostname` is set, the same base
path mapping on the lenient domain (`LenientMapping`, condition `HasLenient`);
permissions for API Gateway (`ApiInvokes`, both mappings) and, when set, the
registrar (`RegistrarInvokes`). No KMS key and no secret: the
Construct signs with its member's key and reads its member's parameters.

The function's environment: `ATP_KMS_KEY_ID` is `UserKeyArn` and `ATP_KID` is unset,
so the registered `kid` is derived from the public key (`kms-` and the first 12 hex
digits of its SHA-256, `atp.construct.aws.kms_kid`); `ATP_API_KEY_PARAMETER` is
`/atp/<UserId>/exchange-api-key`, `ATP_PARAMETER_PREFIX` is
`/atp/<UserId>/<ConstructId>/`, `ATP_PROOF_TTL_SECONDS` is `ProofTtlSeconds`, and
`ATP_CONSTRUCT_LENIENT_HOSTS` is `LenientHostname` (empty: no lenient address). For the
conversation page: `ATP_CONSTRUCT_ID` is `ConstructId`, `ATP_CONSTRUCT_OWNER_TYPE` is
`user`, `ATP_CONSTRUCT_OWNER_USER_ID` is `UserId`, and `ATP_ORGANIZATION_ID`,
`ATP_CONSOLE_URL`, `ATP_EXCHANGE_PUBLIC_URL`, and `ATP_CONSTRUCT_AGENTS` are
`OrganizationId`, `ConsoleUrl`, `ExchangePublicUrl`, and `ConversationAgents`. These four
parameters were added within contract v5 (unreleased), each defaulting to empty, so a
stack deployed from an earlier v5 build updates in place and serves no conversation
page until the Exchange passes them.

| Parameter | Default | Meaning |
|---|---|---|
| `ConstructId` | — | 1–40 of `a-z`, `0-9`, inner `-`: the path `/<id>`, the function `atp-<id>`. Never change it on an existing stack (it replaces every resource). `archive` is refused (rule `ArchiveIsReserved`): that path, function name, and table prefix are the Proof archive's. |
| `UserId` | — | User stack output `UserId`: the member who hosts the Construct |
| `UserKeyArn` | — | User stack output `KeyArn` of the same member |
| `ConstructName` | `""` | The registered system name (empty: the id) |
| `ImageUri` | the release's image | The runtime image, `<account>.dkr.ecr.<region>.amazonaws.com/<repository>@sha256:<digest>` (a digest is required; tags are refused) |
| `Hostname` | — | Organization output `Hostname` |
| `StateTableName` | — | Organization output `StateTableName` |
| `ProofBucketName` | — | Organization output `ProofBucketName` |
| `ExchangeUrl` | — | Organization output `ExchangeUrl` |
| `ChallengeProbability` | `0` | Probability of challenging the agent at each close, `0`–`1` |
| `MemorySize` | `512` | Function memory (MB), 128–10240 |
| `Routes` | `[]` | JSON list of routes, as in `atp.construct.routes_from_config` (a CloudFormation parameter holds at most 4 KB): each route is one attached server at one command, served at the MCP endpoint `https://<Hostname>/<ConstructId>/mcp<cmd>`; a route's `secret` names a parameter under `/atp/<UserId>/<ConstructId>/`; a proxied API's `openapi` document is given by URL; a local server (`stdio`, `local`) is refused when the function starts, since it needs a process on the member's computer |
| `ProofTtlSeconds` | `2592000` | The registered `proof_ttl_seconds` (30 days). Integer, 86400–315273600; at most `(ProofRetentionDays − 1) × 86400` of the organization stack (below) |
| `LenientHostname` | `""` | Organization output `LenientHostname`: serve the Construct on the lenient address too. Empty: strict address only. |
| `RegistrarArn` | `""` | IAM principal (for example a role in the Exchange account) allowed `lambda:InvokeFunction`, for the registration and key change below. Empty: invoke from inside the account (for example through `OrganizationAccountAccessRole`). |
| `OrganizationId` | `""` | The organization's id: the `org` a conversation grant must name ([Conversations](#conversations)). Empty: the Construct serves no conversation page |
| `ConsoleUrl` | `""` | The web console's base URL, for the conversation page's links |
| `ExchangePublicUrl` | `""` | The Exchange's base URL as grants name it (`iss`, the Exchange's `EXCHANGE_BASE_URL`); empty: `ExchangeUrl` |
| `ConversationAgents` | `""` | JSON (at most 2 KB): the agent conversations are held with, or a list of agents, as in [Conversations](#conversations) |

| Output | Value |
|---|---|
| `TemplateVersion` | The atp-python release of the template |
| `ConstructId` | The id |
| `Url` | `https://<Hostname>/<ConstructId>`: the registered `url`; each server's MCP endpoint is `<Url>/mcp<cmd>` |
| `LenientUrl` | `https://<LenientHostname>/<ConstructId>`, or `""` when `LenientHostname` is empty |
| `FunctionName`, `FunctionArn` | The function to invoke for registration and key changes |
| `ParameterPathPrefix` | `/atp/<UserId>/<ConstructId>/`: where the Exchange writes the Construct's credentials |
| `RuntimeRoleArn` | The runtime role (named in `ReassignedRoleArns` during a reassignment) |
| `RestApiId` | The Construct's REST API |
| `ScheduleGroupName` | `atp-<id>` |

### Parameter Store

Credentials and API keys are standard-tier `SecureString` parameters encrypted with
the AWS managed key `alias/aws/ssm`: no charge for storage or standard throughput. The
Exchange writes them (`ssm:PutParameter`); no template creates or reads their values.

- **Decryption.** The AWS managed key's policy lets every principal of the account
  use it through SSM (`kms:ViaService` `ssm.<region>.amazonaws.com`,
  `kms:CallerAccount`), so a runtime role needs no KMS permission to read a
  `SecureString`. What confines reading is therefore `ssm:GetParameter` on the
  parameter's ARN alone. (A customer managed key would restrict decryption further,
  at a monthly cost per key.)
- **Scoping by path.** `ssm:GetParameter` is authorized on the ARN of the parameter
  asked for, so a resource `…:parameter/atp/<UserId>/<ConstructId>/*` scopes a role to
  that path. Each runtime role has exactly `ssm:GetParameter` on
  `…:parameter/atp/<UserId>/exchange-api-key` and `…:parameter/atp/<UserId>/<ConstructId>/*`;
  it has no `ssm:GetParameters`, `ssm:GetParameterHistory`, or
  `ssm:GetParametersByPath` (the last is authorized on the path requested, not on the
  parameters it returns).
- **Throughput.** Standard throughput is shared per account and region, so the
  runtime caches each value for five minutes per instance
  (`ATP_PARAMETER_CACHE_SECONDS`): a rotated credential takes effect within five
  minutes, or at once on a new instance.

### Isolation between the Constructs of an organization

The runtime role of `<id>`, hosted by member `<user>`, may:

- `dynamodb:GetItem`, `PutItem` on the shared table, only for keys `<id>#…`
  (`dynamodb:LeadingKeys`);
- `s3:GetObject`, `GetObjectVersion`, `PutObject`, `PutObjectRetention` on
  `proofs/<id>/*` of the shared bucket — and no `s3:ListBucket` or
  `s3:ListBucketVersions` on it at all, and no delete of an object or a version;
- `kms:Sign`, `kms:GetPublicKey` on its member's key, whose key policy admits only
  roles under `/atp-construct-runtime/<user>/` (the account administers the key but
  has neither `kms:Sign` nor `kms:CreateGrant`);
- `ssm:GetParameter` on `/atp/<user>/exchange-api-key` and `/atp/<user>/<id>/*`;
- create, update, and delete schedules in its group `atp-<id>`, and pass its scheduler
  role, which may invoke only `atp-<id>` and be assumed only for that group.

The Constructs of one member share a key, so they share the authority to sign as that
member's Constructs; each still reads only the credentials and records under its id.

### Proofs: content in S3, existence in DynamoDB

A Proof of task `<task-id>` is the object `proofs/<construct-id>/<task-id>`, written
once (`If-None-Match: *`) with a `COMPLIANCE` retention date equal to its
`expires_at`. Without `s3:ListBucket`, S3 answers a missing key with `AccessDenied`,
not `NoSuchKey`, so the object store cannot tell "not found". The runtime therefore
records each Proof in the table as `<construct-id>#proof:<task-id>` with its
`expires_at` and the `VersionId` S3 gave the object (`version`), kept 90 days past the
expiry as a tombstone; the record alone decides whether a Challenge is answered with
the Proof, `-32001` (never existed), or `-32002` (expired), and S3 is read only for a
recorded, unexpired Proof, by the recorded version. Every Construct registers
`proof_ttl_seconds` `ProofTtlSeconds`; the bucket's lifecycle removes Proofs
`ProofRetentionDays` after they are written (Object Lock keeps each one at least until
its retention date).

**Evidence restarts retention** (spec v0.3 §5.1). A Proof cited as evidence by an
assessment its Task filed (an omission finding, §9.5) is kept at least
`proof_ttl_seconds` from the assessment's `recorded_at`. The runtime moves the lock of
the version written to that date (`PutObjectRetention` with the recorded `VersionId`;
in `COMPLIANCE` mode it can only move a date later) and records the later end beside
the Proof (`retained_until` in its record, whose item, and so its DynamoDB TTL
`expires_at`, then lasts until that end plus the 90 days). The object is not written
again: its bytes, and so the `evidence_hash` of the Proof as stored, are unchanged.
Challenges are answered with the Proof until the later end and `-32002` after. No
permission is added: `s3:PutObjectRetention` and `dynamodb:PutItem` are already the
runtime's. The same move holds the Proof of a Task recorded for a call while the
omission check of its caller's Task is not settled (spec v0.3 §9.5), when the caller
registered a longer `proof_ttl_seconds` than the Construct: in steps, each until the
next run of the check plus `omission_hold_margin_seconds`, never past the end of the
caller's window plus that margin. Since a `COMPLIANCE` date cannot move earlier, a step
is never longer than that.

**How a stored Proof is protected.** What follows holds for `Proofs` and, word for
word, for the [Proof archive's](#storage-encryption-and-permissions) bucket `Archive`:
one function of `hosted.py` (`_proof_bucket`) builds both buckets and both bucket
policies, and the tests of the templates require them equal in everything but the
encryption.

- **The lock.** The bucket is created with S3 Object Lock, and is therefore versioned.
  Each Proof is written with a retention date in `COMPLIANCE` mode, its `expires_at`
  (sent in whole seconds, rounded up); `ProofRetentionDays` is the default retention
  for an object written without a date. Until that date no principal, the account's
  root user and the writing role included, can delete the stored version, overwrite
  it, or shorten or lift its retention; the mode of a retention date cannot be changed,
  and Object Lock cannot be turned off for the bucket.
- **Written once.** The bucket policy denies any `PutObject` without `If-None-Match`,
  whoever makes it, so a second write for a stored key fails (`412`) instead of laying
  a newer version over the stored one; and it denies a `PutObject` or
  `PutObjectRetention` in `GOVERNANCE` mode, which can be bypassed and shortened.
- **Read by version.** A delete without a version id does not remove a locked version:
  it lays a delete marker over it, and a read by key alone then finds no object. No
  role of these templates may delete (none has `s3:DeleteObject` or
  `s3:DeleteObjectVersion`), so only an administrator of the account can do that, and
  it hides nothing from a Challenge: the record of each Proof names the version
  written, and the Proof is read with `GetObject` and that `VersionId`
  (`s3:GetObjectVersion` on the role's own keys), which a delete marker does not
  affect. Nothing lists the bucket or its versions. A record written before versions
  were recorded has no `version` and is read by key alone, as it was then.
- **The lifecycle** removes what the lock has released, never earlier:
  `ProofRetentionDays` after a Proof was written its version becomes noncurrent behind
  a delete marker, a day later that version is removed (its retention date, at most
  `ProofRetentionDays` after it was written, has passed by then; S3 does not remove a
  version still locked), and a delete marker with no version left behind it is removed
  too, as is an upload never completed (1 day). A version made noncurrent early, by an
  administrator's delete marker, stays until its retention date all the same. So does
  a Proof whose lock was moved later because it is cited as evidence (above): its
  version goes behind the lifecycle's delete marker `ProofRetentionDays` after it was
  written, is still read by its `VersionId`, and is removed only once its moved date
  has passed.

What the lock costs: a stored Proof cannot be withdrawn before its date by anyone, the
bucket cannot be emptied or deleted before the last date has passed, and
`ProofRetentionDays` is never changed on a provisioned organization.

### Proof retention

How long Proofs are kept is a deployment-time setting of the platform, not a constant
of the templates: the Exchange chooses one value for every organization it hosts (in
its configuration) and passes it to every stack.

- **Organization**: `ProofRetentionDays` (default `31`, 2–3650 days) sets Object
  Lock's default retention in `COMPLIANCE` mode and the lifecycle expiration of
  `proofs/`, for the bucket of hosted Constructs' Proofs and for the Proof archive's
  alike; the archive also refuses a Proof whose `expires_at` lies beyond it.
- **Construct**: `ProofTtlSeconds` (default `2592000`, at least `86400`) is the
  registered `proof_ttl_seconds`; each Proof is written with that retention date.
- **The rule**: `ProofTtlSeconds ≤ (ProofRetentionDays − 1) × 86400`, so that
  the lifecycle never expires a Proof before its `expires_at` and a day of slack
  remains. A template cannot check a value against another stack, so the Exchange
  enforces the rule before creating or updating a Construct stack. The defaults (31
  days, 30 days) satisfy it.
- **Fixed once provisioned**: an organization's `ProofRetentionDays` never changes
  after its stack is created (every update passes `UsePreviousValue`), and its
  Construct stacks keep the `ProofTtlSeconds` they were created with. A new platform
  setting applies to organizations provisioned after it.

## Release layout

A release `X.Y.Z` (git tag `vX.Y.Z`; `.github/workflows/release-templates.yml`)
publishes:

1. The runtime image (`deploy/aws/Dockerfile`, `linux/arm64`, single-platform
   manifest) to the Exchange's ECR repository, tagged `X.Y.Z`. Its digest is
   recorded; templates refer to the image only by digest.
2. Four objects under `s3://<releases-bucket>/atp-python/X.Y.Z/`:

| Key | Content |
|---|---|
| `atp-python/X.Y.Z/atp-org.template.json` | Organization template; `ImageUri` defaults to the release's image |
| `atp-python/X.Y.Z/atp-user.template.json` | User template |
| `atp-python/X.Y.Z/atp-construct.template.json` | Construct template; `ImageUri` defaults to the release's image |
| `atp-python/X.Y.Z/manifest.json` | Written last; its presence marks a complete release |

```json
{
  "template_contract": "5",
  "version": "X.Y.Z",
  "image_uri": "<account>.dkr.ecr.<region>.amazonaws.com/atp-construct-runtime@sha256:…",
  "image_digest": "sha256:…",
  "templates": {"organization": "atp-org.template.json",
                "user": "atp-user.template.json",
                "construct": "atp-construct.template.json"},
  "sha256": {"atp-org.template.json": "…", "atp-user.template.json": "…",
             "atp-construct.template.json": "…"}
}
```

A release is never overwritten. Pass a template to CloudFormation as
`TemplateURL=https://<releases-bucket>.s3.<region>.amazonaws.com/atp-python/X.Y.Z/<file>`
(verify its SHA-256 against the manifest first if the bucket is not trusted end to
end). CloudFormation reads the URL with the caller's credentials, so the releases
bucket lets the principals of the Exchange's AWS Organization read
`atp-python/*`:

```json
{
  "Sid": "OrganizationReadsReleases",
  "Effect": "Allow",
  "Principal": "*",
  "Action": "s3:GetObject",
  "Resource": "arn:aws:s3:::<releases-bucket>/atp-python/*",
  "Condition": {"StringEquals": {"aws:PrincipalOrgID": "<o-exchange-organization>"}}
}
```

Local synthesis (CDK libraries and Node.js, no AWS account):

```bash
uv run --with-requirements deploy/aws/requirements.txt python scripts/release_templates.py \
  --version 0.3.0 --image-uri <account>.dkr.ecr.<region>.amazonaws.com/atp-construct-runtime@sha256:…
# → dist/templates/0.3.0/{atp-org,atp-user,atp-construct}.template.json, manifest.json
```

Synthesis fails if a template references a CDK asset, the bootstrap stack (its
version parameter, check rule, buckets, or repositories), CDK metadata, or a custom
resource, or if CDK's template validation reports a finding.

### ECR repository policy

Lambda pulls the image when a function is created or its code changes, from an ECR
repository **in the function's region** (replicate the repository to each region
that hosts organizations, and release per region). The repository in the Exchange's
account lets the accounts of its AWS Organization pull, and the Lambda service pull on
behalf of their functions:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "OrganizationPulls",
      "Effect": "Allow",
      "Principal": "*",
      "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
      "Condition": {"StringEquals": {"aws:PrincipalOrgID": "<o-exchange-organization>"}}
    },
    {
      "Sid": "LambdaPullsForOrganizationFunctions",
      "Effect": "Allow",
      "Principal": {"Service": "lambda.amazonaws.com"},
      "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
      "Condition": {
        "StringLike": {"aws:SourceArn": "arn:aws:lambda:<region>:*:function:atp-*"},
        "StringEquals": {"aws:SourceOrgID": "<o-exchange-organization>"}
      }
    }
  ]
}
```

Set the repository's tags to `IMMUTABLE` and keep released digests (a lifecycle rule
must not expire images a deployed release still names).

## Provisioning an organization

1. `CreateStack` `atp-org` from `atp-org.template.json` with
   `Capabilities=[CAPABILITY_IAM]`, `OrganizationSlug`, `ParentDomain`,
   `CertificateArn`, `ExchangeUrl`, and `ProofRetentionDays` (the platform's setting),
   and, for lenient access, `LenientAccess=true` with `LenientCertificateArn`. Leave
   `ImageUri` at its default. Read its outputs. The Proof archive is then ready
   (`ArchiveUrl`, `ArchiveDid`): an organization with only local Constructs needs
   steps 1 and 4 and nothing else.
2. For each member who hosts Constructs (once per member), `CreateStack`
   `atp-user-<user-id>` from `atp-user.template.json` with `UserId` and
   `OrganizationSlug`. Read its outputs; then write the member's Exchange API key to
   `ApiKeyParameterName` (`ssm:PutParameter`, `SecureString`, standard tier, the
   default key).
3. For each Construct, write its credentials to
   `/atp/<user-id>/<construct-id>/<credential-name>` (`SecureString`, as above), then
   `CreateStack` `atp-construct-<id>` from `atp-construct.template.json` with
   `Capabilities=[CAPABILITY_IAM]`, `ConstructId`, `UserId` and `UserKeyArn` from
   step 2, `Hostname`, `StateTableName`, `ProofBucketName`, `ExchangeUrl` from step 1,
   `ProofTtlSeconds` (at most `(ProofRetentionDays − 1) × 86400` of step 1), and
   optionally `ConstructName`, `ChallengeProbability`, `MemorySize`, `Routes`,
   `RegistrarArn`, and `LenientHostname` (step 1's output; empty when lenient access is
   off). Leave `ImageUri` at its default.
4. Route SNI `<Hostname>` in Caddy to `RegionalDomainName:443` (once per organization),
   with the ML-KEM check; with lenient access, also SNI `LenientHostname` to
   `LenientRegionalDomainName:443`, without it.
5. Register each Construct (below).

Adding a Construct is step 3 (and 5) again, and step 2 first for a member's first
Construct; removing one is `DeleteStack` of its stack and deleting its parameters
under `/atp/<user-id>/<construct-id>/` (its Proofs stay in the bucket until their
lifecycle). After a member's last Construct is removed, `DeleteStack` of the member's
user stack schedules the member's key for deletion (7 days); delete
`/atp/<user-id>/exchange-api-key` too.

### Turning lenient access on or off

On: update `atp-org` with `LenientAccess=true` and `LenientCertificateArn` (other
parameters `UsePreviousValue`), add the Caddy route, then update each Construct stack
with `LenientHostname` set to the new `LenientHostname` output. Off: update each
Construct stack with `LenientHostname=""` first (removing `LenientMapping` and the
function's lenient host), then `atp-org` with `LenientAccess=false` (removing
`LenientDomain`; a domain with mappings cannot be deleted), and remove the Caddy route.
Outstanding lenient tokens then fail to connect; they remain valid on the strict
address for clients that offer ML-KEM.

## Reassigning a Construct to another member

When a member leaves, an owner reassigns each of the member's Constructs to another
member: the Construct keeps its `system_id` and history, and its registered key
changes from the departed member's key to the new member's (spec §4.6). The Exchange's
deployer orchestrates the steps; for Construct `<id>` from member `A` to member `B`:

1. **Grant.** Update `atp-user-B` with `ReassignedRoleArns` set to `<id>`'s output
   `RuntimeRoleArn` (comma-separated for several Constructs reassigned together). This
   is the temporary permission: `kms:Sign` and `kms:GetPublicKey` **on B's key** for
   that runtime role, which is still under `/atp-construct-runtime/A/`. On A's key the
   role needs nothing new: it signs with A's key as before.
2. **Invoke.** Invoke `<id>`'s function synchronously with

   ```json
   {"atp_construct": "change_key", "new_key_arn": "<atp-user-B KeyArn>", "retire_old": true}
   ```

   The runtime reads B's public key, derives its `kid`, and sends
   `POST /systems/{id}/keys` (§4.6) with A's key and B's key both signing the
   `key_proof` (A's authorizes the change, B's shows possession), retiring A's `kid` at
   the time of the change plus `retire_after_seconds` (default `3600`; `0` retires it
   at once). The call uses A's API key, the one the instance holds. The answer:
   `{"changed": true, "system_id", "key": {kid, alg, public_key}, "previous_key": {…},
   "retired": {"kid", "valid_until"}}`; `"changed": false` if the Construct already
   uses B's key. The warm instance signs with B's key from then on; any other instance
   keeps signing with A's key, still valid until `valid_until`.
3. **Update.** Copy the Construct's credentials from `/atp/A/<id>/` to `/atp/B/<id>/`,
   then update `atp-construct-<id>` with `UserId=B` and `UserKeyArn=<atp-user-B
   KeyArn>` (every other parameter `UsePreviousValue`), within the retirement delay.
   `RuntimeRole` is replaced (its path moves to `/atp-construct-runtime/B/`, which
   the change set shows as `Replacement: True`, expected here) and the function's
   environment now names B's key and parameters.
4. **Revoke.** Update `atp-user-B` with `ReassignedRoleArns` empty, and delete
   `/atp/A/<id>/`. When A hosts no Construct any more, delete `atp-user-A` (the key
   is scheduled for deletion; the Exchange's key history keeps its public key) and
   `/atp/A/exchange-api-key`.

Until step 3 the Construct still reads A's API key, so the Exchange must keep A's API
key valid for the change (or write B's API key into A's parameter for the duration).

## Upgrading to release N+1

Organization stack first, then the user stacks, then each Construct stack, each by a
change set:

1. `CreateChangeSet` (`ChangeSetType=UPDATE`) with
   `TemplateURL=…/atp-python/<N+1>/<file>` and every parameter
   `UsePreviousValue=true` — **except `ImageUri`**: pass the `image_uri` of the
   release's `manifest.json` (or omit `ImageUri` so the new default applies;
   `UsePreviousValue` would keep release N's image). The organization stack takes
   `ImageUri` too (its archive function). Organization and Construct stacks need
   `Capabilities=[CAPABILITY_IAM]`. A parameter new in N+1 takes its default unless
   given. `ProofRetentionDays` and `ProofTtlSeconds` always keep their previous
   values.
2. `DescribeChangeSet`: refuse to execute if any change has `Replacement` `True` or
   `Conditional` for `Domain`, `State`, `Proofs`, `Archive`, `ArchiveKey`
   (organization), `Key` (user), or `RuntimeRole` (Construct, outside a reassignment):
   a replaced key means a new registered key, a replaced bucket or table loses Proofs,
   and without `ArchiveKey` the archived Proofs cannot be read. Within contract v5
   logical ids are stable; a release only replaces `Deployment<hash>` and
   `ArchiveDeployment<hash>` (so that the stages are redeployed).
3. `ExecuteChangeSet` and wait for `UPDATE_COMPLETE`. On failure CloudFormation rolls
   back to release N. To go back later, run the same steps with release N's template
   and image.

A template contract other than `5` (manifest `template_contract`) is not an in-place
upgrade; its release notes describe the migration.

## Upgrade notes from contract v4

Contract v5 adds the [Proof archive](#proof-archive-for-local-constructs) to the
organization template: resources (every logical id beginning `Archive`), parameters
with defaults (`ImageUri`, `ArchiveRateLimit`, `ArchiveBurstLimit`), and outputs
(`ArchiveUrl`, `ArchiveDid`, `ArchiveBucketName`, `ArchiveKeyArn`, `ArchiveFunctionArn`,
`ArchiveRestApiId`). Every v4 logical id is kept, and the user and Construct templates
change only by the Construct template's rule `ArchiveIsReserved`, so a v4 organization
updates in place as in [Upgrading](#upgrading-to-release-n1), with two differences the
deployer must make:

- the organization stack's change set needs `Capabilities=[CAPABILITY_IAM]` (it creates
  `ArchiveRole`; before v5 the organization template needed none);
- the organization stack takes `ImageUri`: pass the release's `image_uri`, as for a
  Construct stack.

**An organization deployed from a development build of contract v5.** Before its
release, contract v5 created `Archive` without Object Lock (not versioned). S3 turns
Object Lock on only when a bucket is created, and CloudFormation would replace the
bucket to do it, which [Upgrading](#upgrading-to-release-n1) refuses for `Archive`. No
organization was deployed from such a build, so the contract stays `5` and there is no
migration in the templates. Had one been, its `Archive` bucket would be given the same
protection in place, before the stack update: enable versioning on the bucket
(`PutBucketVersioning`), then Object Lock with the default retention
(`PutObjectLockConfiguration`: `COMPLIANCE`, `ProofRetentionDays`; S3 allows this on an
existing versioned bucket), then set a `COMPLIANCE` retention date on each object
already stored (`PutObjectRetention` with the `expires_at` of its record
`archive#proof:<system-id>:<task-id>`: the default retention applies to new objects
only), and then update the stack, only if its change set shows no replacement of
`Archive`. A stack created from the released v5 templates needs none of this.

**The bucket of hosted Constructs' Proofs.** A v5 organization template also brings
`Proofs` to the protection of `Archive`, in place: `ProofsPolicy` gains the statements
`WriteOnce` and `ComplianceOnly`, and the lifecycle of `Proofs` gains the removal of
delete markers and of unfinished uploads. Neither replaces the bucket (the change set
shows `Modify` for `Proofs` and `ProofsPolicy`, replacement `False`), and neither
touches a stored Proof. Every runtime since the first has written Proofs with
`If-None-Match` and in `COMPLIANCE` mode, so a Construct stack not yet updated keeps
writing under the new policy. Update the organization stack before its Construct
stacks, as always.

**Reading by version.** The runtime role of the Construct template and `ArchiveRole`
gain `s3:GetObjectVersion` on the keys they already read. A Proof stored by a v5
runtime is recorded with its version and read by it; a Proof stored earlier has no
recorded version and is read by key alone until it expires, so a delete marker would
still hide such a Proof. An image run under a role that lacks the action (a Construct
stack whose template was not updated with its image) falls back to reading by key and
logs a warning.

A Construct whose id is `archive` cannot be updated to v5 (the Exchange has never
accepted that id). The archive's role is under `/atp-construct-runtime/archive/`, so the
guardrail policy that reserves roles under `/atp-construct-runtime/` to the deploying
roles covers it unchanged.

## Upgrade notes from contract v3

Contract v4 adds parameters only, each defaulting to off (`LenientAccess`,
`LenientCertificateArn`, `LenientHostname`), conditional resources (`LenientDomain`,
`LenientMapping`), and outputs (`LenientHostname`, `LenientRegionalDomainName`,
`LenientRegionalHostedZoneId`, `LenientUrl`); every v3 logical id is kept, so a v3
stack updates in place as in [Upgrading](#upgrading-to-release-n1). The runtime of
the same release changes what `Routes` means to callers: each route is one server with
its own MCP endpoint `<Url>/mcp<cmd>` listing its tools under their exact upstream
names (the `~`/dot mapping of tool names to sub-commands is gone), and a signed MCP
`tools/call` takes the endpoint's command as `cmd` and `{"name", "arguments"}` as
`args`. UCAN delegations narrowed to a sub-command of a server (`/crm/get~contact`)
no longer reach a tool: narrow with a policy on `.name` (`[["==", ".name",
"getContact"]]`) instead.

## Upgrade notes from contract v2

Contract v2 gave each Construct a dedicated KMS key (`kid` `kms-1`), dedicated Secrets
Manager secrets (`atp/exchange/<id>/api-key`, `atp/construct/<id>/*`),
and runtime roles directly under `/atp-construct-runtime/`. Contract v3 moves keys to
members and secrets to Parameter Store; `ProofRetentionDays` and `ProofTtlSeconds`
remain. Contract v2 was never part of a release; a stack deployed from a development build migrates as
follows (per organization):

1. Update `atp-org` to v3, keeping `ProofRetentionDays` (`UsePreviousValue`).
2. Create `atp-user-<user-id>` for each member who hosts Constructs, and write each
   member's API key and each Construct's credentials to Parameter Store (the layout
   above).
3. For each Construct, update its stack to v3 with `UserId` and `UserKeyArn`
   (`ProofTtlSeconds` kept). The v2 key `Key` leaves the
   stack but stays in KMS (`DeletionPolicy: Retain`); the v2 secret is deleted;
   `RuntimeRole` is replaced under `/atp-construct-runtime/<user-id>/`. From here
   until step 5 the Construct signs with a key the Exchange does not have, so its
   signatures do not verify: migrate in a quiet period.
4. Grant the new runtime role (output `RuntimeRoleArn`) `kms:Sign` and
   `kms:GetPublicKey` **on the v2 key**: its key policy admits only the deleted v2 role
   and denies `kms:Sign` to every other principal, so replace it (`kms:PutKeyPolicy`,
   which the account holds) with one whose signing statement names the new role.
5. Invoke the function with

   ```json
   {"atp_construct": "change_key", "new_key_arn": "<UserKeyArn>",
    "current_key_arn": "<v2 KeyArn>", "current_kid": "kms-1",
    "retire_old": true, "retire_after_seconds": 0}
   ```

   (`current_key_arn` names the authorizing key when the stack no longer does).
6. Schedule the v2 key's deletion (`kms:ScheduleKeyDeletion`, 7 days) and delete the
   v2 secrets left behind, if any.

## Registration contract

Unchanged from contract v2 except for the `kid`. Invoke the function synchronously:

```
lambda:Invoke  FunctionName=<FunctionArn>  InvocationType=RequestResponse
Payload: {"atp_construct": "register"}
```

On a new instance the Construct reads its member's API key, builds the registration
(`name`, `type: "construct"`, `url: <Url>`, `proof_ttl_seconds: <ProofTtlSeconds>`, `keys: [{kid:
"kms-<12 hex digits>", alg: "ML-DSA-65", public_key}]`, the `kid` derived from the
member's public key), signs the `key_proof` with the member's KMS key (spec
§4.5: `"atp-key-proof|"` + the RFC 8785 JSON of the request without `key_proof`), and
POSTs it to `<ExchangeUrl>/api/v1/register` with the API key. Registration is
idempotent at the Exchange; a warm instance answers from the registration it already
holds. Any first invocation (an HTTP call or a scheduled event) registers the same way.

The answer:

```json
{
  "registered": true,
  "system_id": "…", "system_uri": "…", "did": "did:web:…",
  "registered_at": "2026-…Z",
  "url": "https://acme.aiquilibria.net/gateway", "url_verified": false,
  "proof_ttl_seconds": 2592000,
  "key": {"kid": "kms-3f0c9a1b2d4e", "alg": "ML-DSA-65", "public_key": "<base64url, raw>"}
}
```

`key.public_key` is the member's public key; the same member's other Constructs
register the same key under the same `kid`. A failure
(no API key yet, the Exchange refusing the request) comes back as a Lambda function
error (`FunctionError: Unhandled`) whose payload names the exception; fix the cause
and invoke again.

## HTTP

The base path mapping `<id>` sends `/<id>` and everything below it to the Construct's
REST API, where `ANY /` and `ANY /{proxy+}` reach `atp-<id>` through a Lambda proxy
integration (payload 1.0, every body base64 so digest-bound bodies keep their exact
bytes). API Gateway keeps the base path in the event's `path`, so the runtime sees the
path as the client sent it, `/<id>/…`, and answers 404 to a path outside `/<id>`
(`ATP_PATH_PREFIX`). `/` and unknown first segments are answered by API Gateway (403).

Below `/<id>`: `/<id>` itself is the base path (JSON-RPC `atp.challenge`, the HTTP
binding with `ATP-Invocation`, A2A `message/send`); `/<id>/mcp<cmd>` is the MCP
endpoint of the attached server `<cmd>` (`tools/list`, `tools/call`, `initialize`,
`ping`); another path below `/mcp` is answered 404. The same paths are served on the
lenient domain, where only the MCP endpoints answer, and only to lenient tokens.

### Streamed responses

The Construct streams a response to a caller that accepts one (spec v0.3 §7.8: an MCP
`tools/call` whose `Accept` includes `text/event-stream`, A2A `message/stream`, an HTTP
call with `Accept: text/event-stream`); every other caller gets one complete response.
The template wires this end to end without a parameter or output:

- **API Gateway.** Both methods' Lambda proxy integration has `ResponseTransferMode:
  STREAM` and the URI of `InvokeWithResponseStream`
  (`…:lambda:path/2021-11-15/functions/<arn>/response-streaming-invocations`). The
  client-facing TLS is still the custom domain's, with the post-quantum security policy
  and `STRICT` access mode: response streaming changes how API Gateway reads the
  function's answer, not the handshake. AWS documents response streaming for REST APIs
  of every endpoint type; its documentation neither confirms nor excludes custom domains
  with an enhanced security policy, so **check it on the first deployment**: a streamed
  `tools/call` through `https://<slug>.<parent>/<id>/mcp/<cmd>` with a client that
  offers only X25519MLKEM768 must receive the events one by one. If it does not, the
  streaming integration must not be used on that domain (callers still get complete
  responses by not accepting a stream); the PQ policy is never relaxed for it.
- **Limits** (API Gateway): a streamed response runs at most 15 minutes, a stream idle
  for 5 minutes is closed (the Construct sends an SSE comment, `: keep-alive`, after
  30 seconds without a message: `Settings.stream_heartbeat_seconds`), and beyond the
  first 10 MB a response is limited to 2 MB/s. A complete (non-streamed) response must
  still start within the 29-second integration timeout. The function's timeout is 900 s
  and the runtime interrupts a stream at `ATP_STREAM_LEASE_SECONDS` (870 s), committing
  the Task for the call as `stream_interrupted`.
- **Lambda.** Lambda streams responses only from Node.js managed runtimes and custom
  runtimes, so the image's entry point is the SDK's Runtime API client,
  `atp.construct.lambda_runtime`: HTTP calls are answered in the HTTP integration format
  (a JSON prelude `{"statusCode", "headers"}`, eight null bytes, then the body as it
  comes); `run_task` with `"stream": true` as NDJSON; every other event whole, as
  before. The Lambda Web Adapter was not used: in its streaming mode it would answer the
  `register` and scheduler events in the HTTP format too.
- **Record before forward** uses the shared table only (`GetItem`/`PutItem` on the
  Construct's own keys, `<id>#stream:…`): no new permission. A Task for a call whose stream an
  instance left open (the instance stopped) is committed as `stream_interrupted` from the
  stored messages when its lease ends, by a one-time schedule in the Construct's group
  (`stream-<task>`) and at each cold start.
- **Disconnects.** Lambda does not tell a function that API Gateway's client went away;
  the call runs to its end (or its lease) and its Task is committed. With `atp-construct serve`
  a disconnect interrupts the stream at once. *To optimize later:* stop the upstream call when
  the caller has gone (for example by detecting failed writes to the response stream),
  committing the Task for the call as `stream_interrupted`, so a hosted Construct does not run work
  nobody will receive.

## Invoking an agent

The Exchange invokes the function synchronously with one of these events (`grants` is a
list of `{"cmd", "pol", "max_depth", "exp"}`: `cmd` names a server (`/crm`) or every
server (`/`), `pol` narrows it, for example `[["==", ".name", "getContact"]]`;
`deadline_seconds` defaults to 300):

| Event | Answer |
|---|---|
| `{"atp_construct": "run_task", "agent", "request", "grants", "deadline_seconds", "continues"}` | opens `R` (continuing the earlier Task `continues`, which it lists first, if given), invokes the agent at its `url`, commits `R` on its answer: `{task_id, agent_task_id, outcome, omitted, commit_pending, calls, continues, dependencies, …}` |
| `{"atp_construct": "open_task", "agent", "request", "grants", "deadline_seconds", "continues"}` | opens `R` without invoking the agent: `{task_id, deadline, delegations, access}` |
| `{"atp_construct": "close_task", "task_id", "response"}` (or `"error": {code, message}`) | closes `R` with the agent's answer: as `run_task` |
| `{"atp_construct": "run_task", "stream": true, …}` | as `run_task`, with the agent's answer streamed (below); invoke with `InvokeWithResponseStream` |

**Streaming the agent's answer** (spec v0.3 §7.8). With `"stream": true` the function
answers `run_task` as `application/x-ndjson`, one JSON object per line, as it happens
(an A2A agent is sent `message/stream`, an HTTP agent `Accept: text/event-stream`):

```text
{"opened": {"task_id": "<R>", "deadline": 1797000000}}
{"message": {<the agent's event, with metadata["atp/stream"] = {"seq": 1, "chain": "<h_1>"}>}}
…
{"atp_metadata": {"responder_system_uri": "…", "responder_task_id": "<R>",
  "stream": {"count": n, "chain": "<h_n>"}}, "outcome": {…, "stream": [{"message", "seq"}, …]},
 "task_id": "<R>", "agent_task_id": "<A>", "omitted": {}, "commit_pending": false,
 "stream_mismatch": null}
```

Each message is stored before it is sent; `atp/stream` is in the event's `metadata` for
an A2A agent and at the top level of the event's JSON for an HTTP agent; `T` is `R`. The
last line comes after `R` is committed: the principal checks the messages with
`ATPClient.verify_stream(messages, last_line, "a2a")` (or `"http"`) and treats them as
uncommitted until then. `stream_mismatch` (a string) means the agent's stream did not
match its committed record: the agent's dependency is marked `compromised` and a signed
assessment was filed. A line `{"error": {"code", "message"}}` replaces the last line if
the function failed. If the caller stops reading, Lambda keeps running the invocation to
its end; `R` is committed.

**Transport of this call.** The invocation goes to Lambda's service endpoint, not to the
Construct's custom domain. On 2026-12-11, `lambda.us-east-1.amazonaws.com` (and
us-east-2, us-west-2, eu-central-1, ap-northeast-1) negotiated only classical X25519
with a client offering X25519MLKEM768, while `lambda.eu-west-1` negotiated
X25519MLKEM768; AWS's post-quantum readiness page does not list Lambda. Where the
Lambda endpoint does not negotiate ML-KEM, this hop is not post-quantum, and a
deployment that requires post-quantum TLS on every hop cannot use it there (nor
`run_task` or `register` without streaming, which use the same endpoint).

`agent` is `{"did", "url", "transport"}` for an ATP agent, which is sent one UCAN
delegation per entry of `grants` (`delegations`, base64url envelopes), or
`{"token": {"label", "lenient"}, "url", "transport"}` for an agent that is not
ATP-compliant, which is issued one bearer token instead. A registered agent (one with a
DID) is never given a token. For a token agent, `access` is

```json
{"token": "atp_…", "label": "Support bot", "lenient": false, "expires_at": 1797000000,
 "endpoints": {"/crm": "https://acme.aiquilibria.net/gateway/mcp/crm"},
 "lenient_endpoints": {}}
```

with `lenient_endpoints` on the lenient domain for a lenient token (which needs the
Construct's `LenientHostname`). The token is returned only here and in the request
`run_task` sends the agent (`mcp_servers`: `{"type": "url", "name", "url",
"authorization_token"}` per server); the Construct stores only its SHA-256 hash, under
`<construct-id>#token:sha256:…` in the shared table. It expires at `R`'s deadline and
is invalid once `R` is committed. Calls with it (`Authorization: Bearer <token>` on the
MCP endpoints) are recorded as Tasks whose input names the agent by its label and the
token's permitted `cmd`/`pol` and whose context names `R`; `R` lists every one of them
among its dependencies and records the agent's answer as received (spec v0.3 §8.5). Refusals: an unknown, expired, or invalidated token is HTTP 401
(`WWW-Authenticate: Bearer error="invalid_token"`), a call outside the permitted
`cmd`/`pol` HTTP 403, both JSON-RPC `-32007`.

## One Task per request

Each request of the principal is one Task `R` of the Construct (spec v0.3 §8.5), opened
on the request and committed when the agent's answer is verified; nothing stays open
between requests, so no event is scheduled for an open Task, and there is no idle
period. The hosted conversation API is built on it; this section says where its state
lives and how the two hosting models run it.

**Where the state lives.** Only in the organization's own storage, never in the
platform's: the shared table (each item under `<construct-id>#`, `GetItem` and `PutItem`
only, every change a conditional write) and the Proof bucket.

| Item (under `<construct-id>#`) | Holds |
|---|---|
| `task:<R>` | `R`: open or closed, its deadline, its delegation CIDs or token hash, the calls served within it (each noted with a conditional write while `R` is open), the Task it continues, the stop flag, the principal |
| `stream:<R>` … | the agent's answer in progress, each message stored before it is forwarded (§7.8) |
| `commit:<R>`, `proof:<R>`, `proofs/<construct-id>/<R>` | `R`'s commit state, its Proof's index and the Proof, as for every Task |

**AWS (per-request Lambda).** No process lives between requests. A request runs inside
the request that streams it (API Gateway response streaming; its deadline is at most
`ATP_STREAM_LEASE_SECONDS`, 870). A stop may arrive in another request, on another
instance: it sets the stop flag in `task:<R>`, which the running request reads every
`ATP_POLL_SECONDS` (0.25; one strongly consistent `GetItem`). The scheduled events are
those of every Task (EventBridge schedules `atp-<name>`): `R`'s deadline (an `R` whose
agent never answered is committed with `deadline_exceeded`), the recovery of a stream
whose process stopped, a held commit's retry, and an omission check's recheck. A call's
delegations or token expire at `R`'s deadline; once `R` is committed no call is served.

**One computer (the Exchange's local hosting provider).** One long-lived process per
Construct, with the same stores on SQLite and files: the same code paths, the same
events (kept by the host's scheduler across restarts). A host whose process alone serves
a Construct's state calls `recover_streams(orphaned=True)` at startup, which commits, as
interrupted, every request a stopped process left under way (`atp-construct serve` does).

## Conversations

A member converses with a hosted Construct on a page the Construct itself serves at its
address, never through the Exchange: the requests and the answers go only between the
member's browser and the Construct, and between the Construct and the organization's own
storage (`atp.construct.conversation`). The page is the desktop app's interface,
vendored (below); its contract with the Construct is `conversation_ui/HOSTED.md`
(version 2), which the Construct implements exactly.

| Address (`<Url>` is `https://<Hostname>/<ConstructId>`) | What |
|---|---|
| `<Url>/conversation` | `308` to `<Url>/conversation/` |
| `<Url>/conversation/` | the page (`hosted.html`) |
| `<Url>/conversation/<file>` | the page's files (`app.js`, `app.css`, `hosted.js`, `transport-http.js`, `markdown.js`, `icons.js`, `theme.js`, `fonts/…`), nothing else |
| `POST <Url>/conversation/api/session` | `{"grant"}`: the platform's grant; `204` with the page-session cookie |
| `DELETE …/api/session` | ends the page session |
| `GET …/api/state` | the Construct, its agent, the member's conversations, the console's addresses |
| `GET …/api/conversations/{id}?known=<version>` | the conversation's view; a long poll of at most 20 s while the version is `known` (`-1`: at once) |
| `POST …/api/turns` | `{"conversation_id", "text"}`: one request, one Task `R`, answered as `text/event-stream` (`view` events, then `end`) |
| `POST …/api/conversations/{id}/stop` | stops the request in progress (`202`) |

Every page response carries `Content-Security-Policy: default-src 'none'; script-src
'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self';
base-uri 'none'; form-action 'none'; frame-ancestors 'none'` (the page connects to the
Construct's own address and nothing else),
`Referrer-Policy: no-referrer`, and `X-Content-Type-Options: nosniff`; every API answer
`Cache-Control: no-store` too. The API's errors are those of the contract
(`no_session`, `grant_*`, `not_allowed`, `csrf`, `not_found`, `busy`, `too_long`,
`invalid`, `not_serving`). Contract 2 has no `close` and no `closing`: each request's
Task is committed when its answer is verified, and nothing is kept running for a
conversation between requests.

**The grant.** The console opens `<Url>/conversation/#grant=<grant>`; the page hands
the grant over once. It is `base64url(claims_json) "." base64url(signature)`,
unpadded, the signature ML-DSA-65 by the Exchange's key (`GET <ExchangeUrl>/api/v1/exchange/keys`,
read with the Construct's API key, since the AIquilibria Exchange serves its keys only
with its credential (an Exchange MAY require one, spec §4.6, §11.4); cached five minutes and read again for a `kid` not listed; a key
the Exchange refuses opens no page session, `503` `not_serving`) over
`"aiquilibria-conversation-grant/v1\n"` and `claims_json`, which must be the claims'
canonical JSON. The Construct refuses (`401`) a grant whose form or signature fails, whose
`typ` is not `aiquilibria-conversation-grant` or `v` not `1`, whose `iss` is not
`ATP_EXCHANGE_PUBLIC_URL` (default `ATP_EXCHANGE_URL`), whose `jti` is not 32 hex digits
(`grant_invalid`); whose `aud` is not `ATP_CONSTRUCT_URL` or `construct_id` not
`ATP_CONSTRUCT_ID` (`grant_audience`); whose lifetime exceeds 300 s (`grant_invalid`) or
that is presented more than 60 s before `iat` or after `exp` (`grant_expired`); whose
`org` is not `ATP_ORGANIZATION_ID`, or whose `sub` is not `ATP_CONSTRUCT_OWNER_USER_ID`
(`ATP_CONSTRUCT_OWNER_TYPE=shared`: any member of `org`) (`not_allowed`); and one whose
`jti` it saw before (`grant_replayed`: a create-only item `conversation-grant:<jti>`,
expiring after `exp`). Then it sets `atp_conversation=<256 random bits>; Path=/<ConstructId>/;
HttpOnly; Secure; SameSite=Strict; Max-Age=28800` and stores only the value's SHA-256
(`conversation-page:<hash>`: the member, 8 hours absolute, 1 hour idle, renewed at most
once a minute). Every API call needs the cookie and `X-Aiquilibria-Conversation: 1`, and,
when it carries an `Origin`, the Construct's own (else `403 csrf`; no CORS preflight is
answered); without a valid page session every call answers `401 no_session` with the
console's addresses. Neither the grant nor the cookie is logged; the API logs no body and
no query string.

**State.** In the organization's table and bucket, like the Tasks':

| Item (under `<construct-id>#`) or object | Holds |
|---|---|
| `conversation:<id>` | a conversation: its member, title, requests `{n, task_id, started_at}` (the text of the request only while it runs), status (`idle`, `working`), the answer being written while it runs (display only), the view's `version` |
| `conversations-of:<member>` | the member's conversations, most recent first |
| `conversation-turn:<id>:<n>` | the transcript's object key, S3 version, and SHA-256 |
| `proofs/<construct-id>/conversations/<id>/<n>.json` | the transcript of request `n` (the text sent and `R`'s outcome), retained as long as a Proof (Object Lock, the same lifecycle) |
| `conversation-page:<hash>`, `conversation-grant:<jti>` | page sessions and used grants (with `expires_at`) |

A conversation is a sequence of requests (above): `R_1`, then `R_2` continuing it (`R_1`
first among its dependencies), and so on; the view shows no divider (contract 2's divider
is an optional mark of a long pause; the Construct supplies none).

**Transcripts and history.** `R` records the agent's answer as received (its outcome);
since a request sent over HTTP is recorded only by its digest, the Construct also stores,
per request, the text sent and `R`'s outcome. Each time it reads a request back for a
view, it verifies it against the Exchange's commits: `R`'s Proof against its commit, the
transcript against `R`'s outcome, the answer against the agent Task's `outcome_hash`, the
Integrity `R` records for the agent's Task, and the Proof of each Task for a call against
its commit; for an agent with token access, the answer `R` records. A record that does not
match turns the request's integrity red and flags the conversation. Commits, which do not
change once made, are kept in the instance's memory; the records are read again at every
read. The page shows the Construct's result: it takes no part in the verification and
reads nothing from the Exchange.

**A request the agent did not commit, and one with nothing to commit.** An ATP agent
commits its Task before it answers (spec §8.1). When the commit of the Task an answer
names cannot be read for 300 seconds (`Settings.agent_commit_seconds`), `R` records the
answer as received, lists the agent's Task with Integrity `compromised`, files a signed
assessment, and is committed (spec §8.2): the view shows that request with
`uncommitted: true`, its answer as `R` records it, and a red integrity icon (the record is
intact, but the agent broke the rule; the conversation is not flagged for it). A request
that ended before the agent answered (stopped, unreachable, interrupted) has nothing of
the agent's to commit: both icons `none`, a final state. Each request carries `turn`, 1
when `R` lists the agent's Task, or `null` (not shown).

**Requests, stop, and a principal who leaves.** A request runs inside the `POST turns`
request (response streaming); its views are rebuilt from storage, so a `GET` from any
instance follows it (reading the table at most once a second). A stop from another
request sets `R`'s stop flag. Closing the stream does not stop the request: it runs on in
its request, and the runtime (`atp.construct.lambda_runtime`) waits for it before taking
the next invocation (`ConstructApp.settle`); if the instance is ended, `R`'s stream is
recovered when its lease passes (the `stream` event), `R` is committed as interrupted,
and the next read of the conversation shows it so.

**Under Lambda.** The paths `/<ConstructId>/conversation/…` reach the function through the
REST API's `{proxy+}` resource (`ANY`) and the streaming integration, the same as every
other path; binary media `*/*` passes request bodies as their bytes, and the streamed
HTTP integration format carries the fonts unchanged (a buffered integration answers them
in base64). The runtime role needs nothing more: `GetItem`/`PutItem` on its keys of the
table, and its prefix of the bucket.

**What the platform passes.** The Exchange passes `OrganizationId` (the organization's
id), `ConsoleUrl` (its console's base URL), `ExchangePublicUrl` (its `EXCHANGE_BASE_URL`
without a trailing slash, the grants' `iss`), and `ConversationAgents` to the Construct
stack, each only when set (the two URLs only when https); the owner is `UserId`.
`ConversationAgents` is the Construct's agents that have a `url`, as the Exchange records
them (`AgentAccess`; at most 2 KB, which the Exchange enforces when the Construct is
created): `{"did", "url",
"transport"}` for an ATP agent, or `{"url", "transport", "token": {"label", "lenient"}}`
for an agent with token access (a token is issued for each request; `lenient` is honored
only when the Construct has a lenient address, else the token is strict), each with an
optional `"name"` (default: the token's label, else "Agent") and `"grants": [{"cmd",
"pol"}]` (default `[{"cmd": "/"}]`, every server). An agent without a `url` (a local
agent) is not offered; the first agent offered is the conversation's. On one
computer, the host passes the same as environment variables (`deploy/local/LOCAL.md`).

**Vendoring.** The page's files are `src/atp/construct/conversation_ui/`, copied
unchanged from aiquilibria-desktop's `app/ui/app` with `SOURCE` (the commit and the
SHA-256 of each file). A change to the page is made there and synced:
`python scripts/sync_conversation_ui.py --repo <checkout>`; `--check` verifies the
vendored files (the tests run it; with `ATP_DESKTOP_REPO`, also against the checkout).

## Attaching a shell

A hosted Construct can attach a shell running on the member's machine: the shell MCP
server of `examples/shell_mcp_server.py` (README, "Shell recipe"), as a restricted user
in a dedicated folder with a minimal environment and a bearer secret, published through
a tunnel whose public edge supports X25519MLKEM768 (Cloudflare Tunnel documents it;
ngrok negotiated it in a test but does not document it). Attach it as a whole-server
route, `{"cmd": "/sh", "mcp": {"url": "https://shell.example.com/mcp", "secret":
"shell"}}`, with the bearer secret as the Construct's credential `shell`
(`/atp/<UserId>/<ConstructId>/shell`). Each `run` streams its output to callers that
accept a stream; a job longer than 870 seconds uses `start`, `read_output`, and `stop`.

Caveats: the public address is protected only by the secret; one shell serves every
Task (state carries over, nothing is cleaned up when a Task closes); the tunnel provider
terminates TLS and sees commands and output; the shell keeps no record of its own (the
Tasks the Construct records for the calls are the record).

## Proof archive for local Constructs

A Construct that runs on a member's computer (`atp-construct serve`, or the desktop
app's runner, with local servers) cannot answer Challenges while the computer sleeps,
and neither can an agent it runs there. Their Proofs are stored in the organization's
hosting account, and the archive there answers `atp.challenge` for them. The archive is
part of every organization stack (contract v5): one function, `atp-archive`
(`atp.construct.archive_service`, bound to AWS in `atp.construct.archive_aws`), at the
base path `archive` of the organization's strict address, and never on the lenient one.
A hosted Construct does not use it, and refuses routes of kind `stdio` and `local`
(`ATP_ROUTES` with one fails at start with a validation error naming the route): local
servers need a process on the member's computer.

| | Value |
|---|---|
| Archive URL (`ArchiveUrl`) | `https://<slug>.<parent>/archive` |
| Archive DID (`ArchiveDid`) | `did:web:<slug>.<parent>:archive` |

The same archive runs on one computer without a cloud, for development with a local
Exchange: `atp-archive serve` (`deploy/local/LOCAL.md`), which keeps Proofs in a
directory and states how that differs from the storage described here.

| Request | Does |
|---|---|
| `PUT {archive_url}/proofs/{task_id}` | Stores a Proof (below) |
| `POST {archive_url}` | JSON-RPC `atp.challenge` for any system whose Proofs are stored here |
| `GET {archive_url}/did.json` | The archive's DID document |

Another method on these paths is answered `405`; another path under `/archive`, `404`;
a request that arrived on another hostname, `404`.

### Who uploads, and where a system is challenged

**The registered `url`.** A local Construct, and each agent it runs, registers
`{archive_url}` as its `url` at the Exchange (spec §4.5: where it is challenged). One
address serves every system: a Challenge names its target in the signed invocation
(`aud` and `sub`, §10), and the archive answers from that system's Proofs. No
per-system path exists, since a system does not know its `system_id` before it
registers.

**Whose uploads are accepted.** The uploader is the `iss` of the signed request. It is
a system of this organization when

1. its DID is a system of the organization's Exchange (`ExchangeUrl`);
2. that system's record (`GET /systems/{id}`, read with the archive's Exchange API
   key, spec §4.6, §12.1) has `status` `active`; and
3. the record's `url` is `{archive_url}`.

The archive needs no list of the organization's systems, and a system uploads from its
first Task, before the Exchange has recorded
which Construct it is. A removed Construct (its system deprecated, its keys retired)
stops uploading within a minute (the record is cached for 60 seconds; a key history for
five minutes).

> **What the Exchange must guarantee.** Rule 3 identifies the organization only if no
> other organization can register a `url` under `<slug>.<parent>`. The record
> carries no organization, so the archive cannot check this itself: the Exchange must
> refuse a registration (and a re-registration) whose `url` is under an organization's
> hosted hostname unless the API key belongs to that organization. Until it does, a
> system of another organization at the same Exchange could name this archive as its
> `url` and store its own Proofs here, under its own system id: it could not read,
> replace, or answer for another system's Proofs, and its volume is bounded by the
> archive's throttling.

A system stores Proofs only as itself: Construct or agent, the body's
`atp_metadata.system_uri` must be the system of `iss`.

### Uploads

**Store, then commit.** For every Task it records — each Task for a call, and `R` — the Construct
writes the Proof to its own store, uploads it, and only then commits the Proof Sketch to
the Exchange. If the upload does not succeed, it commits nothing for that Task and fails
the call; it retries the upload, then commits. A committed Task therefore always has an
archived Proof. The archive answers success only once the Proof is stored durably (S3
has accepted the object).

**Request.**

```
PUT {archive_url}/proofs/{task_id}
Content-Type: application/json
ATP-Invocation: <base64url UCAN invocation envelope>

<the Proof>
```

| Part | Value |
|---|---|
| `archive_url` | The uploader's setting (`archive_url`, or `ATP_CONSTRUCT_ARCHIVE_URL`); a trailing `/` is dropped. Reached with ATP transport security (TLS 1.3, X25519MLKEM768, §7.7). |
| `task_id` | The Task whose Proof this is: a Task the Construct records for a call, `R`, or an agent's Task. A version 4 UUID. |
| Body | The Proof exactly as the uploader stored it: the UTF-8 JSON bytes of the Proof (§5.1), the same bytes its own Challenge handler would return as the `result` of `atp.challenge` (§12.2). At most 4 MiB (4194304 bytes). The archive stores the bytes unchanged and returns them unchanged. |
| `ATP-Invocation` | A signed request in the HTTP binding (§7.5), signed with the uploader's registered ML-DSA-65 key. No `ATP-Proofs` header: there are no delegations. |

The invocation's members:

| Member | Value |
|---|---|
| `iss` | The uploader's DID. |
| `aud`, `sub` | The archive's DID: the uploader's setting `archive_did` (`ATP_CONSTRUCT_ARCHIVE_DID`). |
| `cmd` | `/atp/proofs/put` |
| `args` | `{"digest": "sha256:<64 lowercase hex digits>"}`, the SHA-256 of the body's bytes (the HTTP binding's digest form). |
| `meta.atp.caller_task_id` | The `task_id` of the path. |
| `nonce`, `iat`, `exp` | A fresh nonce; `exp` at most 300 seconds after `iat`. |
| `prf` | Empty. |

**Checks the archive makes** before storing, in this order: the `task_id` of the path is
a version 4 UUID; the body is within the size limit; the receiver checks of §7.5
(signature with a key of `iss` valid at `iat`, from `iss`'s published keys; `aud` is the
archive; the time window; the nonce not seen before, recorded in the organization's
table so that every instance refuses a replay; `args` equal to the digest of the body
received; `cmd` is `/atp/proofs/put`); no delegations, and `sub` is the archive;
`meta.atp.caller_task_id` is the `task_id` of the path; `iss` is a system of this
organization (above); the body is a JSON object whose `atp_metadata.task_id` is the
`task_id` of the path and whose `atp_metadata.system_uri` is the system of `iss`; and
the Proof's `storage.expires_at` is no later than `ProofRetentionDays` from now (a
Proof without one is kept for the whole retention).

**Responses.** The body is JSON: `{"stored": true, "created": <bool>, "system_id",
"task_id", "digest": "sha256:…"}` on success, and `{"error": {"code", "message"}}`
otherwise (`code` is the JSON-RPC code of a failed §7.5 check, or a word).

| Status | `error.code` | Meaning | The uploader then |
|---|---|---|---|
| `201` | — | Stored durably. | commits |
| `200` | — | The same bytes were stored before. | commits |
| `400` | `bad_request` | The path's `task_id` is not a UUID; it differs from `caller_task_id` or from the body's `atp_metadata.task_id`; the body is not a Proof. | does not commit (refused) |
| `401` | `-32006` | Unsigned, or a §7.5 check failed: signature, `aud`, `sub`, time window, replayed nonce, digest, `cmd`, delegations present. | does not commit (refused) |
| `403` | `-32003`, `-32004` | `iss` is not registered, or not at the organization's Exchange. | does not commit (refused) |
| `403` | `not_a_system_of_this_organization` | `iss` is deprecated, or its registered `url` is not this archive. | does not commit (refused) |
| `403` | `not_the_uploader` | The Proof's `system_uri` is not the system of `iss`. | does not commit (refused) |
| `409` | `conflict` | Other bytes are stored for this `task_id` of this system, or its Proof has expired. | does not commit; fails the call at once |
| `413` | `proof_too_large` | The body exceeds 4 MiB. | does not commit (refused) |
| `422` | `beyond_retention` | `storage.expires_at` lies beyond the archive's retention. | does not commit (refused) |
| `429` | — | Throttled by API Gateway (`ArchiveRateLimit`, `ArchiveBurstLimit`). | retries |
| `503` | `-32005`, `unavailable` | The Exchange could not be reached to resolve `iss`, or the store failed. Not stored. | retries |

A client reads only the status: any `2xx` is stored; `408`, `429`, `5xx`, or no response
is retried for `hold_seconds` (default 5), then the call fails and the upload is retried
in the background with backoff; any other `4xx` fails the call at once (and is retried
in the background). A Proof is uploaded once: after a `2xx` the uploader notes it and a
later commit retry does not upload again. Each retry is signed anew (a fresh nonce).
Uploads for different Tasks may arrive concurrently and in any order; for one Task, the
upload always precedes its commit at the Exchange.

### Challenges

`POST {archive_url}` with the JSON-RPC request of spec §12.2, unchanged: the challenger
signs for the target system (`aud` and `sub` its DID, `cmd` `/atp/challenge`, `args`
`{"task_id"}`), exactly as if the target answered itself. The archive

- validates the challenger as a Construct's own handler does: `iss` is a registered
  system of the organization's Exchange, its key valid at `iat` (read with the
  archive's Exchange API key, spec §4.6) verifies the signature, and the nonce was not
  seen before; all before it looks for the Proof. A challenger of another Exchange,
  even one named in `ATP_ARCHIVE_RECOGNIZED_EXCHANGES`, is denied (`-32004`): the
  archive holds no credential for that Exchange, so it cannot read the challenger's
  keys (public reads between Exchanges belong to spec §16);
- applies the challenge policy: by default every such challenger is answered, as for a
  hosted Construct (`ArchiveService(policy=…)` bars challengers in a custom build;
  the templates have no per-Construct policy);
- answers `{"jsonrpc":"2.0","result":<the stored bytes>,"id":<id>}`: the Proof is
  spliced into the answer byte for byte, never parsed and written again. The answer is
  not signed: the challenger verifies it against the committed Proof Sketch.

Errors are the codes of §12.2, with HTTP `200`. `-32002` (expired) is told from `-32001`
(never existed) by the archive's own record of each Proof it stored, which outlives the
Proof by 90 days; after that, and for a Task it holds no record of, by the target's
commit at the Exchange (sketch `timestamp` plus the registered `proof_ttl_seconds`),
for systems registered with this archive as their `url`, read with the archive's
Exchange credential (`GET /systems/{id}/tasks/{task_id}/commit` is in the scope of the
key the Exchange issues it); without a credential, or when the Exchange does not serve
the commit, such a Task is reported as `-32001`. A Challenge addressed to
no system of the organization's Exchange is refused with `-32006` (audience); one
addressed to a system with nothing stored here, `-32001`.

**Rate limiting** (§12.2, §13.2) is API Gateway's: the stage lets through
`ArchiveRateLimit` requests per second with a burst of `ArchiveBurstLimit`, for uploads
and Challenges together, and answers `429` beyond it.

### The DID document

`did:web:<slug>.<parent>:archive` resolves at `{archive_url}/did.json`. Neither the SDK
nor aiquilibria-desktop resolves it: a receiver compares `aud` with its own DID as a string, and a
sender takes the DID from its configuration. It is served for other resolvers, with no
verification method (the archive holds no key and signs nothing) and two services:
`ATPChallenge` (`{archive_url}`) and `ATPProofArchive` (`{archive_url}/proofs`).

### Storage, encryption, and permissions

| What | Where |
|---|---|
| A Proof | `s3://<ArchiveBucketName>/proofs/<system-id>/<task-id>`, the uploaded bytes, written once (`If-None-Match: *`; the bucket policy denies any `PutObject` without it) with a `COMPLIANCE` retention date equal to its `expires_at`, SSE-KMS with `ArchiveKey` |
| Its record | `archive#proof:<system-id>:<task-id>` in the shared table: its `expires_at`, its SHA-256, and the `VersionId` S3 gave the object (`version`); removed 90 days after the Proof expires |
| A nonce | `archive#nonce:<iss>:<nonce>` in the shared table, until the request expires |

**Archived Proofs are protected as hosted Constructs' Proofs are**, by the same
definition: `Archive` and `ArchivePolicy` are `Proofs` and `ProofsPolicy` but for the
encryption, so [How a stored Proof is
protected](#proofs-content-in-s3-existence-in-dynamodb) describes this bucket too: the
`COMPLIANCE` lock until each Proof's `expires_at`, the bucket policy that admits only
writes with `If-None-Match` and no `GOVERNANCE` retention, reads by the recorded
version, the lifecycle, and what the lock costs. `ProofRetentionDays` drives all of it,
as for `Proofs`: the default retention, the lifecycle, and here also the latest
`expires_at` the archive accepts (a later one is answered `422`); a Proof without an
`expires_at` is kept for `ProofRetentionDays`.

For an upload this means:

- A second `PutObject` for a stored key fails its `If-None-Match: *` (`412`), so no
  second version is written: the archive answers `200` for the same bytes and `409` for
  other bytes, and a Challenge returns the bytes first uploaded.
- A delete marker laid over a stored Proof by an administrator of the account changes
  none of that. The archive answers a Challenge from the version its record names, and
  answers a repeated upload from the record (`200` for the same bytes, `409` for
  others) without writing again. An upload interrupted between the object and its
  record is completed by its retry, which records the version whose bytes it compared.
- A Proof whose `expires_at` has already passed is refused (`409`): a retention date
  lies ahead.

**Keeping a Proof longer.** A system that files an assessment citing one of its
archived Proofs as evidence keeps it `proof_ttl_seconds` from the assessment's
`recorded_at` (spec v0.3 §5.1), and asks the archive to:
`PUT {archive_url}/proofs/{task_id}/retention` with `{"retain_until": "<RFC 3339>"}`,
signed as an upload is but with `cmd` `/atp/proofs/retain` (an operation of the
archive, not an ATP method; `atp.construct.archive_service`). The archive moves the
lock of the recorded version to that date (`PutObjectRetention`) and records
`retained_until` in the item, whose TTL moves with it; the object is not written
again. `404` when it holds no such Proof of that system, `409` when its retention ended
and the object is gone, `422` beyond `ProofRetentionDays` from now. The archive's role
needs nothing more than it has.

A local Construct registers a `proof_ttl_seconds` within the retention (the Exchange's
`run-config` gives the value).

**One key for the archive, not one per member.** The design asks that archived Proofs be
encrypted "with the user's key". The member's key in the user stack is an ML-DSA key
(`SIGN_VERIFY`); S3 encrypts with a symmetric key, so a per-member choice would mean a
second key per member, a user stack for members who host nothing (an organization with
only local Constructs deploys none), and a way for the archive to learn which member a
system belongs to, which the system's record does not say. The organization template
therefore has one symmetric key, `ArchiveKey`, used by the archive's role alone and only
through S3 (`kms:ViaService`); the account administers the key but cannot decrypt with
it, so no other principal of the account reads a stored Proof. What is given up: members
of one organization are not separated from each other at rest. They are separated on
the way in and out (a system stores only its own Proofs; every challenger is validated),
and the organization's owners can read every Construct's Proofs by Challenge in any
case.

The archive's role (`ArchiveRole`, under `/atp-construct-runtime/archive/`, a segment
that is no member's id, so the guardrail policy reserves it to the deploying roles and
no member's key admits it) may:

- `s3:GetObject`, `s3:GetObjectVersion`, `s3:PutObject`, `s3:PutObjectRetention` on
  `proofs/*` of the archive bucket, the four actions a hosted Construct's role has on
  its own Proofs (`s3:GetObjectVersion` reads the version a record names, under a
  delete marker or not; S3 asks `s3:PutObjectRetention` of a put that carries a
  retention date, and in `COMPLIANCE` mode, the only one the bucket policy admits, it
  can move a date later and never earlier, which is how a Proof cited as evidence is
  kept longer), and no `s3:ListBucket`,
  `s3:ListBucketVersions`, `s3:DeleteObject`, `s3:DeleteObjectVersion`,
  `s3:BypassGovernanceRetention`, `s3:PutObjectLegalHold`, or any action on the bucket's
  lock, lifecycle, versioning, or policy;
- `kms:Decrypt`, `kms:GenerateDataKey` on `ArchiveKey`, through S3 only;
- `dynamodb:GetItem`, `PutItem` on the shared table, only for keys `archive#…`
  (`dynamodb:LeadingKeys`; no Construct is named `archive`);
- `ssm:GetParameter` on one parameter, `/atp/archive/exchange-api-key`
  (`ATP_API_KEY_PARAMETER`), its Exchange API key (below);
- write its logs.

It has no signing key, and no other parameter.

**The archive's Exchange credential.** The AIquilibria Exchange serves a system's key
history, DID document, and record only with its credential (whether to require one is
an Exchange's choice, spec §4.6), and the archive reads all
three to verify every upload and Challenge. Its credential is an Exchange API key of the
organization, which **the Exchange writes** as the `SecureString` parameter
`/atp/archive/exchange-api-key` (the organization template's output
`ArchiveApiKeyParameterName`; CloudFormation cannot create a `SecureString`, and a
template never holds a secret), in the organization's account, with the AWS managed key
`aws/ssm`, when it provisions the organization unit, and again when it rotates the key.
Least privilege: the key is used for reads only (key histories, records, and the
archive's own commit lookups of `GET /systems/{id}/tasks/{task_id}/commit`). The
AIquilibria Exchange issues a key the organization owns, not a member (a member who
leaves does not take the archive's access along), scoped to exactly those reads (a
system's DID document, key history, and record, the Exchange's countersignature keys,
and a commit by system and Task) and refused (`403`) on every other route, writes it
here when it sets up the organization unit (and for an organization whose archive
predates it, when the Exchange starts), and issues another when the archive's key is
missing or refused, or when an owner or admin rotates it.

**Rotation without redeployment.** The function reads the parameter when an instance
starts, again every `ATP_PARAMETER_CACHE_SECONDS` (default 300), and at once when the
Exchange refuses the key it holds (`401` or `403`). The Exchange rotates by writing the
new key to the parameter first and revoking the previous key after, so a warm instance's
first read with the previous key is refused, the instance reads the parameter again, and
it answers the same invocation with the new key (a refused upload stored nothing and a
refused Challenge recorded no nonce: the archive verifies before it writes). No
redeployment and no wait for the cache. It never logs the key.

Until the parameter exists, or while the Exchange refuses the key, the archive refuses
every upload and every Challenge it cannot verify, with `503` and `-32005`, and logs why;
it never stores or answers anything unverified. A local Construct's uploads are retried
(`503` is retryable).

**Limits.** A Proof of at most 4 MiB: it passes through API Gateway into a Lambda
event (6 MB, base64) and back in a Challenge's answer. The function answers `413` up to
the size its event can carry (about 4.4 MB); a larger body is refused by Lambda or API
Gateway before the function runs, with their own status (`413` above 10 MB). A call whose Task
records more than 4 MiB (a model call with a very large context) cannot be archived and
so is not committed; raising the limit needs uploads that go to S3 directly. The function answers within API Gateway's
29 seconds.

**Check on the first deployment.** That the bucket policies' condition key
`s3:if-none-match` is accepted in the deployment's partition and region (`ProofsPolicy`
and `ArchivePolicy` fail to create otherwise), and that an upload through
`https://<slug>.<parent>/archive` with a client offering only X25519MLKEM768 succeeds.

## Known limits

- The Construct does not perform an MCP `initialize` handshake or keep a session with
  upstream MCP servers; a stateful upstream that requires a session
  (`Mcp-Session-Id`) fails.
- The Construct's listing request to a Toolbox linked over MCP is unsigned; a Toolbox
  that requires signed listings lists nothing, and its server shows no tools (a
  single-tool route is still listed under its configured tool).

## Self-deploy stack

`app.py` (`cdk deploy` from this directory) still deploys a single Construct with
dedicated resources behind a Lambda function URL; it is unrelated to this contract.
