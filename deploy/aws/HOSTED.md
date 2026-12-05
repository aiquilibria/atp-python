# Hosted Constructs on AWS

`hosted.py` defines `HostedConstructsStack`: the Constructs of one aqlbr organization,
deployed in that organization's AWS member account (created by the Exchange in its AWS
Organization). One stack per account; N Constructs per stack. Everything is
pay-per-use: API Gateway, Lambda, DynamoDB on demand, S3, KMS, Secrets Manager,
EventBridge Scheduler. There is no load balancer and no container service.

```
client ──TLS (X25519MLKEM768)──▶ Exchange Caddy ──TLS passthrough, by SNI──▶
  API Gateway REGIONAL custom domain <org>.<parent> (TLS terminates here)
    └─ /<construct-id>/…  ──Lambda proxy──▶  function atp-<construct-id>
```

Caddy never decrypts: it checks that the ClientHello offers X25519MLKEM768 and
forwards the connection to the stack's `RegionalDomainName` on port 443. API Gateway
terminates TLS with `SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09` (hybrid ML-KEM on TLS
1.3; TLS 1.2 only with forward-secret suites) and endpoint access mode `STRICT` (SNI
and `Host` must both name `<org>.<parent>`; the passthrough keeps both). The REST API's
default `execute-api` endpoint is disabled, so the custom domain is the only way in.

## Parameters

Pass the context value `atp:hosted` (JSON with `-c`, or an object in `cdk.json`):

```bash
cd deploy/aws
PATH="$PWD/.venv/bin:$PATH" .cdk-cli/node_modules/.bin/cdk synth -c 'atp:hosted={
  "organization": "acme",
  "parentDomain": "aiquilibria.net",
  "certificateArn": "arn:aws:acm:eu-central-1:123456789012:certificate/…",
  "exchangeUrl": "https://exchange.aiquilibria.com",
  "registrarArn": "arn:aws:iam::210987654321:role/exchange-hosting",
  "proofTtlSeconds": 7776000,
  "constructs": [
    {"id": "gateway", "name": "Acme gateway", "routes": [], "challengeProbability": 0.1,
     "memorySize": 512}
  ]}'
```

| Field | Required | Meaning |
|---|---|---|
| `organization` | yes | The organization's slug, a DNS label: the hostname is `<organization>.<parentDomain>` |
| `parentDomain` | no | Default `aiquilibria.net` |
| `certificateArn` | yes | ACM certificate for the hostname, **in this member account and the stack's region** (API Gateway accepts no certificate from another account). The Exchange requests it there and validates it with the DNS records it adds to its zone. |
| `exchangeUrl` | yes | The Exchange (https) |
| `registrarArn` | no | IAM principal (for example a role in the Exchange account) allowed `lambda:InvokeFunction` on every function, for the registration below. Without it, invoke from inside the account (for example through `OrganizationAccountAccessRole`). |
| `proofTtlSeconds` | no | Proof retention registered and enforced (default 90 days) |
| `constructs[].id` | yes | 1–40 of `a-z`, `0-9`, inner `-`; the path prefix `/<id>` and the function `atp-<id>` |
| `constructs[].name` | no | The registered system name (default: the id) |
| `constructs[].routes` | no | Routes as in `atp.construct.routes_from_config` (a list or its JSON) |
| `constructs[].challengeProbability`, `memorySize` | no | Default `0`, `512` |

Without `atp:hosted`, `app.py` synthesizes the self-deploy stack `AtpConstruct` as
before.

## Resources per Construct `<id>`

- KMS key `ML_DSA_65` / `SIGN_VERIFY`. Key policy: the account may administer the key
  (describe, read the public key, enable/disable, schedule deletion, put the policy)
  but has neither `kms:Sign` nor `kms:CreateGrant`; the runtime role may `kms:Sign` and
  `kms:GetPublicKey`; an explicit Deny refuses `kms:Sign` to every principal whose
  `aws:PrincipalArn` is not the runtime role.
- Function `atp-<id>` (this repository's `Dockerfile`, arm64), its runtime role, and
  log group `/aws/lambda/atp-<id>` (three months).
- S3 bucket with Object Lock `COMPLIANCE` for its Proofs (one per Construct, so that
  `s3:ListBucket` is not shared).
- Items in the shared DynamoDB table under `pk` prefix `<id>#`, enforced by
  `dynamodb:LeadingKeys`.
- Secret `atp/exchange/<id>/api-key` (the Exchange API key) and the prefix
  `atp/construct/<id>/` for credentials of proxied services.
- Schedule group `atp-<id>` and a scheduler role that may invoke only `atp-<id>`, and
  only for schedules of that group.

## Outputs

`<Id>` is the construct id in PascalCase (`crm-eu` → `CrmEu`); ids that would collide
are refused at synthesis.

| Output | Value |
|---|---|
| `Hostname` | `<organization>.<parentDomain>` |
| `RegionalDomainName` | API Gateway regional domain (`d-….execute-api.<region>.amazonaws.com`): the passthrough upstream |
| `RegionalHostedZoneId` | Its hosted zone id (for an alias record, if one is wanted) |
| `StateTable` | The shared DynamoDB table |
| `<Id>Url` | `https://<hostname>/<id>`: the registered `url` |
| `<Id>FunctionArn` | The function to invoke for registration |
| `<Id>KeyArn` | The ML-DSA-65 key; read its public key with `kms:GetPublicKey` (never output) |
| `<Id>ApiKeySecret` | `atp/exchange/<id>/api-key` |

## After deploy

1. Put the Construct's Exchange API key: `secretsmanager:PutSecretValue` on
   `<Id>ApiKeySecret` (the stack creates it with a random placeholder).
2. Route SNI `<hostname>` in Caddy to `RegionalDomainName:443`.
3. Register each Construct (below).

## Registration contract

Invoke the function synchronously:

```
lambda:Invoke  FunctionName=<Id>FunctionArn  InvocationType=RequestResponse
Payload: {"atp_construct": "register"}
```

On a new instance the Construct reads its API key, builds the registration
(`name`, `type: "construct"`, `url: <Id>Url`, `proof_ttl_seconds`, `keys: [{kid:
"kms-1", alg: "ML-DSA-65", public_key}]`), signs the `key_proof` with its KMS key (spec
§4.5: `"atp-key-proof|"` + the RFC 8785 JSON of the request without `key_proof`), and
POSTs it to `<exchangeUrl>/api/v1/register` with the API key. Registration is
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

`key.public_key` must equal the raw key in `kms:GetPublicKey` of `<Id>KeyArn`. A
failure (no API key yet, the Exchange refusing the request) comes back as a Lambda
function error (`FunctionError: Unhandled`) whose payload names the exception; fix the
cause and invoke again.

## HTTP

Every method on `/<id>` and `/<id>/{proxy+}` reaches `atp-<id>` through a Lambda proxy
integration (payload 1.0, every body base64 so digest-bound bodies keep their exact
bytes). The runtime sees the path as the client sent it, `/<id>/…`, and answers 404 to a
path outside `/<id>` (`ATP_PATH_PREFIX`). `/` and unknown first segments are answered
by API Gateway (403).
