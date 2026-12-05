# Hosted Constructs on AWS: Template contract v2

The Constructs of one aqlbr organization run in that organization's AWS member account
(created by the Exchange in its AWS Organization). They are deployed from two plain
CloudFormation templates, synthesized once per atp-python release and published with
it. The Exchange deploys them through the CloudFormation API alone: no CDK, Node.js,
Python, or Docker at provisioning time, no CDK bootstrap stack, no asset buckets.
Every input is a template parameter; the runtime image is pulled by digest from the
Exchange's ECR repository.

Everything is pay-per-use: API Gateway, Lambda, DynamoDB on demand, S3, KMS, Secrets
Manager, EventBridge Scheduler. There is no load balancer and no container service.

```
client ──TLS (X25519MLKEM768)──▶ Exchange Caddy ──TLS passthrough, by SNI──▶
  API Gateway REGIONAL custom domain <org>.<parent> (TLS terminates here)
    └─ base path <construct-id> ──▶ REST API of the Construct ──Lambda proxy──▶ atp-<construct-id>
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

## Templates

| File | Stack | One per | Capabilities |
|---|---|---|---|
| `atp-org.template.json` | organization | member account | none |
| `atp-construct.template.json` | Construct | Construct (same account and region) | `CAPABILITY_IAM` |

Suggested stack names: `atp-org` and `atp-construct-<construct-id>`. The Construct
stack takes the organization stack's outputs as parameters (no exports, so either
stack can be updated independently). Each template's `Description` names its
release and `template contract v2`; each has the output `TemplateVersion`.

### Organization template

Resources: the REGIONAL custom domain `<OrganizationSlug>.<ParentDomain>` (PQ policy,
`STRICT`; logical id `Domain`), the DynamoDB table shared by the Constructs (`State`:
partition key `pk`, TTL `expires_at`, on demand, point-in-time recovery, retained on
deletion), and the S3 bucket of Proofs shared by the Constructs (`Proofs`: Object Lock
`COMPLIANCE` with a one-day default retention, versioned, SSE-S3, all public access
blocked, TLS-only bucket policy, retained on deletion).

| Parameter | Default | Meaning |
|---|---|---|
| `OrganizationSlug` | — | The organization's slug, a DNS label (`a-z`, `0-9`, inner `-`) |
| `ParentDomain` | `aiquilibria.net` | The hostname is `<OrganizationSlug>.<ParentDomain>` |
| `CertificateArn` | — | ACM certificate for the hostname, **in this member account and the stack's region** (API Gateway accepts no certificate from another account). The Exchange requests it there and validates it with the DNS records it adds to its zone. |
| `ExchangeUrl` | — | The Exchange (https); echoed as an output for the Construct stacks |
| `ProofRetentionDays` | `92` | Lifecycle expiration of `proofs/` in days. Must be at least the longest `ProofTtlSeconds` of the organization's Constructs, in days rounded up, plus one. |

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

### Construct template

Resources (logical ids in parentheses): the function `atp-<ConstructId>` (`Runtime`;
`ImageUri`, arm64, 60 s), its runtime role (`RuntimeRole`, IAM path
`/atp-construct-runtime/`, generated name) and inline policy (`RuntimePolicy`), log
group `/aws/lambda/atp-<ConstructId>` (`Logs`, 90 days); the KMS key (`Key`,
`ML_DSA_65` / `SIGN_VERIFY`, retained on deletion); the secret
`atp/exchange/<ConstructId>/api-key` (`ExchangeApiKey`, a random placeholder until the
Exchange sets it); the schedule group `atp-<ConstructId>` (`Schedules`) and the
scheduler role (`SchedulerRole`, `SchedulerPolicy`); the REST API (`Api`: REGIONAL,
default endpoint disabled, PQ policy, `STRICT`, binary media `*/*`) with `ANY` on `/`
and `/{proxy+}` (`RootMethod`, `ProxyMethod`, `ProxyResource`), a deployment
(`Deployment<hash of the release>`), the stage `live` (`Stage`), and the base path
mapping `<ConstructId>` on the organization's domain (`Mapping`); permissions for API
Gateway (`ApiInvokes`) and, when set, the registrar (`RegistrarInvokes`).

| Parameter | Default | Meaning |
|---|---|---|
| `ConstructId` | — | 1–40 of `a-z`, `0-9`, inner `-`: the path `/<id>`, the function `atp-<id>`. Never change it on an existing stack (it replaces every resource, the key included). |
| `ConstructName` | `""` | The registered system name (empty: the id) |
| `ImageUri` | the release's image | The runtime image, `<account>.dkr.ecr.<region>.amazonaws.com/<repository>@sha256:<digest>` (a digest is required; tags are refused) |
| `Hostname` | — | Organization output `Hostname` |
| `StateTableName` | — | Organization output `StateTableName` |
| `ProofBucketName` | — | Organization output `ProofBucketName` |
| `ExchangeUrl` | — | Organization output `ExchangeUrl` |
| `ProofTtlSeconds` | `7776000` | Proof retention registered and enforced; at most `(ProofRetentionDays − 1) × 86400` |
| `ChallengeProbability` | `0` | Probability of challenging the agent at each close, `0`–`1` |
| `MemorySize` | `512` | Function memory (MB), 128–10240 |
| `Routes` | `[]` | JSON list of routes, as in `atp.construct.routes_from_config` (a CloudFormation parameter holds at most 4 KB) |
| `RegistrarArn` | `""` | IAM principal (for example a role in the Exchange account) allowed `lambda:InvokeFunction`, for the registration below. Empty: invoke from inside the account (for example through `OrganizationAccountAccessRole`). |

| Output | Value |
|---|---|
| `TemplateVersion` | The atp-python release of the template |
| `ConstructId` | The id |
| `Url` | `https://<Hostname>/<ConstructId>`: the registered `url` |
| `FunctionName`, `FunctionArn` | The function to invoke for registration |
| `KeyArn` | The ML-DSA-65 key; read its public key with `kms:GetPublicKey` (never output) |
| `ApiKeySecretName`, `ApiKeySecretArn` | `atp/exchange/<id>/api-key` |
| `RuntimeRoleArn` | The runtime role |
| `RestApiId` | The Construct's REST API |
| `ScheduleGroupName` | `atp-<id>` |

### Isolation between the Constructs of an organization

The runtime role of `<id>` may:

- `dynamodb:GetItem`, `PutItem` on the shared table, only for keys `<id>#…`
  (`dynamodb:LeadingKeys`);
- `s3:GetObject`, `PutObject`, `PutObjectRetention` on `proofs/<id>/*` of the shared
  bucket — and no `s3:ListBucket` on it at all;
- `kms:Sign`, `kms:GetPublicKey` on its key, whose key policy also denies `kms:Sign`
  to every other principal (the account administers the key but has neither
  `kms:Sign` nor `kms:CreateGrant`);
- `secretsmanager:GetSecretValue` on its API key secret and `atp/construct/<id>/*`;
- create, update, and delete schedules in its group `atp-<id>`, and pass its scheduler
  role, which may invoke only `atp-<id>` and be assumed only for that group.

### Proofs: content in S3, existence in DynamoDB

A Proof of task `<task-id>` is the object `proofs/<construct-id>/<task-id>`, written
once (`If-None-Match: *`) with a `COMPLIANCE` retention date equal to its
`expires_at`. Without `s3:ListBucket`, S3 answers a missing key with `AccessDenied`,
not `NoSuchKey`, so the object store cannot tell "not found". The runtime therefore
records each Proof in the table as `<construct-id>#proof:<task-id>` with its
`expires_at`, kept 90 days past it as a tombstone; the record alone decides whether a
Challenge is answered with the Proof, `-32001` (never existed), or `-32002` (expired),
and S3 is read only for a recorded, unexpired Proof. The bucket's lifecycle removes
Proofs `ProofRetentionDays` after they are written (Object Lock keeps each one at
least until its retention date).

## Release layout

A release `X.Y.Z` (git tag `vX.Y.Z`; `.github/workflows/release-templates.yml`)
publishes:

1. The runtime image (`deploy/aws/Dockerfile`, `linux/arm64`, single-platform
   manifest) to the Exchange's ECR repository, tagged `X.Y.Z`. Its digest is
   recorded; templates refer to the image only by digest.
2. Three objects under `s3://<releases-bucket>/atp-python/X.Y.Z/`:

| Key | Content |
|---|---|
| `atp-python/X.Y.Z/atp-org.template.json` | Organization template |
| `atp-python/X.Y.Z/atp-construct.template.json` | Construct template; `ImageUri` defaults to the release's image |
| `atp-python/X.Y.Z/manifest.json` | Written last; its presence marks a complete release |

```json
{
  "template_contract": "2",
  "version": "X.Y.Z",
  "image_uri": "<account>.dkr.ecr.<region>.amazonaws.com/atp-construct-runtime@sha256:…",
  "image_digest": "sha256:…",
  "templates": {"organization": "atp-org.template.json",
                "construct": "atp-construct.template.json"},
  "sha256": {"atp-org.template.json": "…", "atp-construct.template.json": "…"}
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
# → dist/templates/0.3.0/{atp-org.template.json, atp-construct.template.json, manifest.json}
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

1. `CreateStack` `atp-org` from `atp-org.template.json` with `OrganizationSlug`,
   `ParentDomain`, `CertificateArn`, `ExchangeUrl` (and `ProofRetentionDays` if a
   Construct needs a TTL longer than 91 days). Read its outputs.
2. For each Construct, `CreateStack` `atp-construct-<id>` from
   `atp-construct.template.json` with `Capabilities=[CAPABILITY_IAM]`, `ConstructId`,
   `Hostname`, `StateTableName`, `ProofBucketName`, `ExchangeUrl` from step 1, and
   optionally `ConstructName`, `ProofTtlSeconds`, `ChallengeProbability`,
   `MemorySize`, `Routes`, `RegistrarArn`. Leave `ImageUri` at its default.
3. Put the Construct's Exchange API key: `secretsmanager:PutSecretValue` on
   `ApiKeySecretArn`.
4. Route SNI `<Hostname>` in Caddy to `RegionalDomainName:443` (once per organization).
5. Register each Construct (below).

Adding a Construct is step 2 (and 3, 5) again; removing one is `DeleteStack` of its
stack (its key is retained; its Proofs stay in the bucket until their lifecycle).

## Upgrading to release N+1

Organization stack first, then each Construct stack, each by a change set:

1. `CreateChangeSet` (`ChangeSetType=UPDATE`) with
   `TemplateURL=…/atp-python/<N+1>/<file>` and every parameter
   `UsePreviousValue=true` — **except `ImageUri`**: pass the `image_uri` of the
   release's `manifest.json` (or omit `ImageUri` so the new default applies;
   `UsePreviousValue` would keep release N's image). Construct stacks need
   `Capabilities=[CAPABILITY_IAM]`. A parameter new in N+1 takes its default unless
   given.
2. `DescribeChangeSet`: refuse to execute if any change has `Replacement` `True` or
   `Conditional` for `Domain`, `State`, `Proofs` (organization) or `Key`,
   `RuntimeRole` (Construct): a replaced key means a new registered key, a replaced
   bucket or table loses Proofs. Within contract v2 logical ids are stable; a release
   only replaces `Deployment<hash>` (so that the stage is redeployed).
3. `ExecuteChangeSet` and wait for `UPDATE_COMPLETE`. On failure CloudFormation rolls
   back to release N. To go back later, run the same steps with release N's template
   and image.

A template contract other than `2` (manifest `template_contract`) is not an in-place
upgrade; its release notes describe the migration.

## Registration contract

Unchanged from the previous contract. Invoke the function synchronously:

```
lambda:Invoke  FunctionName=<FunctionArn>  InvocationType=RequestResponse
Payload: {"atp_construct": "register"}
```

On a new instance the Construct reads its API key, builds the registration
(`name`, `type: "construct"`, `url: <Url>`, `proof_ttl_seconds`, `keys: [{kid:
"kms-1", alg: "ML-DSA-65", public_key}]`), signs the `key_proof` with its KMS key (spec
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
  "proof_ttl_seconds": 7776000,
  "key": {"kid": "kms-1", "alg": "ML-DSA-65", "public_key": "<base64url, raw>"}
}
```

`key.public_key` must equal the raw key in `kms:GetPublicKey` of `KeyArn`. A failure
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

## Self-deploy stack

`app.py` (`cdk deploy` from this directory) still deploys a single Construct with
dedicated resources behind a Lambda function URL; it is unrelated to this contract.
