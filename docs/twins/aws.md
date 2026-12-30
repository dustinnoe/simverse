# AWS Cloud IaaS Control Plane Twin (`aws`)

<div class="sv-banner" markdown="1">
The AWS Cloud IaaS Control Plane twin (`internal/twins/saas/aws`) emulates five core AWS API surfaces—**IAM & STS** (Query XML plus REST `/iam/...` convenience endpoints), **EC2** (instances and security groups), **S3** (buckets and objects), **Secrets Manager** (JSON RPC 1.1 with versioning and rotation), and **EC2 IMDSv1/v2**—backed by Simverse's persistent record store and live `TelemetryBus`.
</div>

<span class="sv-pill">Name: `aws`</span>
<span class="sv-pill">Hostnames: `aws.simverse` &middot; `sts.aws.simverse` &middot; `iam.aws.simverse` &middot; `ec2.aws.simverse` &middot; `s3.aws.simverse` &middot; `secretsmanager.aws.simverse` &middot; `imds.aws.simverse`</span>
<span class="sv-pill">Telemetry Categories: `security`, `audit`</span>

All state mutations—IAM users, access key activations/revocations, temporary STS sessions, EC2 instance lifecycles, security group ingress rules, S3 objects, and Secrets Manager versions—share the same persistent repository (`aws` in Simverse's SQLite or PostgreSQL store). Temporary `ASIA...` credentials minted via STS `AssumeRole` or fetched from IMDS immediately authenticate against IAM, STS, EC2, S3, and Secrets Manager.

## Authentication

### Control Plane & Data Plane (IAM, STS, EC2, S3, Secrets Manager)

All API endpoints except `/health` and IMDS `/latest/*` enforce authentication using any of three supported mechanisms:

1. **AWS Signature Version 4 (SigV4):**
   ```text
   Authorization: AWS4-HMAC-SHA256 Credential=<access_key_id>/<date>/<region>/<service>/aws4_request, SignedHeaders=..., Signature=...
   ```
   When authenticating with temporary STS or IMDS credentials (`ASIA...`), callers may also pass `X-Amz-Security-Token: <session_token>`. Deactivating an IAM access key (`UpdateAccessKey` with `Status=Inactive`) or deleting it (`DeleteAccessKey`) revokes access immediately.
2. **Bearer Token:**
   ```text
   Authorization: Bearer <token>
   ```
3. **API Key Header:**
   ```text
   X-API-Key: <token_or_access_key_id>
   ```

Requests with missing, unknown, expired, or revoked credentials return vendor-accurate HTTP `403` (or `401` on unauthenticated REST `/iam/...` requests) error envelopes in the format expected by each AWS surface:

- **IAM / STS:** XML `<ErrorResponse><Error><Code>InvalidClientTokenId</Code>...</Error></ErrorResponse>`
- **EC2:** XML `<Response><Errors><Error><Code>AuthFailure</Code>...</Error></Errors></Response>`
- **S3:** XML `<Error><Code>InvalidAccessKeyId</Code>...</Error>` or `AccessDenied`
- **Secrets Manager & REST `/iam/...`:** JSON `{"__type":"UnrecognizedClientException","message":"..."}`

### EC2 Instance Metadata Service (IMDSv1 / IMDSv2)

The `imds.aws.simverse` hostname (or `/latest/*` on `aws.simverse`) does not use SigV4. Instead, it mirrors EC2 IMDS authentication:

- **IMDSv2 (session-oriented):** Call `PUT /latest/api/token` with `X-aws-ec2-metadata-token-ttl-seconds` (`1`–`21600`), then pass the returned token in `X-aws-ec2-metadata-token` on subsequent `GET /latest/meta-data/...` calls. Invalid or expired tokens return `401 Unauthorized`.
- **IMDSv1 (unauthenticated fallback):** Enabled by default (`imds.imdsv1_enabled: true`). Set `imds.imdsv1_enabled: false` (or `imds.require_imdsv2: true`) in scenario seed data to require IMDSv2 tokens and reject unauthenticated requests with `401 Unauthorized`.

### Built-in Default Credentials & Baseline Resources

| Resource / Credential | Default Value | Usage |
| :--- | :--- | :--- |
| AWS Account ID / Region | `123456789012` / `us-east-1` | Returned in ARNs, STS `GetCallerIdentity`, and S3 owner metadata |
| Default IAM Admin User | `simverse-admin` (`AIDASIMVERSE00000001`) | Attached `AdministratorAccess` managed policy |
| Default Access Key ID | `AKIASIMVERSE00000001` | `Authorization: AWS4-HMAC-SHA256 Credential=AKIASIMVERSE00000001/...` or `X-API-Key` |
| Default Secret Access Key | `simverse-aws-secret-access-key-0000000001` | Paired secret key for `AKIASIMVERSE00000001` |
| Default Bearer / API Token | `simverse-aws-token` | `Authorization: Bearer simverse-aws-token` or `X-API-Key: simverse-aws-token` |
| Default IAM Roles | `simverse-ec2-role`, `simverse-admin-role` | Assumable via STS `AssumeRole`; `simverse-ec2-role` attached to IMDS |
| Default EC2 Instance / SG | `i-0simverse00000001` (`10.0.1.10`) / `sg-0simverse00000001` | Running `t3.medium` with internal HTTPS (`443/tcp`) ingress rule |
| Default S3 Bucket | `simverse-artifacts` | Ready for object uploads on `s3.aws.simverse` |
| Default Secret | `prod/db/credentials` | JSON database credentials with `AWSCURRENT` staging label |

## Supported Surfaces & Endpoints

### 1. IAM & STS

Query and form-encoded requests (`GET /?Action=...` or `POST /` with `application/x-www-form-urlencoded`) are accepted on `iam.aws.simverse`, `sts.aws.simverse`, and `aws.simverse`.

| Surface | Action / Path | Behavior |
| :--- | :--- | :--- |
| **STS Query** | `GetCallerIdentity` | Returns `Account`, `Arn`, and `UserId` for the authenticated IAM user, bearer token, or assumed role session |
| **STS Query** | `AssumeRole` | Mints persisted temporary `ASIA...` credentials (`AccessKeyId`, `SecretAccessKey`, `SessionToken`, `Expiration`) |
| **IAM Query** | `ListUsers`, `CreateUser`, `DeleteUser` | Enumerate, create (with optional `Path`), or delete IAM users |
| **IAM Query** | `ListAccessKeys`, `CreateAccessKey`, `UpdateAccessKey`, `DeleteAccessKey` | Manage IAM access keys; `UpdateAccessKey` toggles `Status` between `Active` and `Inactive` |
| **IAM Query** | `ListAttachedUserPolicies`, `AttachUserPolicy`, `DetachUserPolicy` | Manage managed IAM policy attachments on a user |
| **IAM REST** | `GET /iam/caller-identity` | JSON convenience wrapper for `GetCallerIdentity` |
| **IAM REST** | `GET`, `POST /iam/users`, `GET`, `DELETE /iam/users/{user}` | JSON user listing, creation (`201`), inspection, and deletion (`204`) |
| **IAM REST** | `GET`, `POST /iam/users/{user}/access-keys`, `PATCH`, `DELETE .../access-keys/{id}` | JSON access key lifecycle (also `GET /iam/access-keys`, `PATCH`/`DELETE /iam/access-keys/{id}`) |
| **IAM REST** | `GET`, `POST`, `DELETE /iam/users/{user}/policies` | JSON policy listing, attachment, and detachment (`?policy_arn=...`) |
| **IAM REST** | `POST /iam/assume-role` | JSON convenience wrapper for STS `AssumeRole` |

### 2. EC2 (`ec2.aws.simverse`, `aws.simverse`)

| Action | Parameters | Behavior |
| :--- | :--- | :--- |
| `DescribeInstances` | `InstanceId.N`, `Filter.N.Name` / `Value.M` | Returns reservations XML; filters by `instance-state-name`, `instance-id`, `instance-type`, `vpc-id`, `private-ip-address`, `group-id`, and `tag:<Key>` |
| `RunInstances` | `ImageId`, `InstanceType`, `MinCount`/`MaxCount`, `SecurityGroupId.N`, `TagSpecification.1.Tag.N.*` | Launches 1–20 `running` instances with allocated private IPs (`10.0.1.x`) |
| `StopInstances` | `InstanceId.N` | Transitions instances to `stopped` (state code `80`) |
| `StartInstances` | `InstanceId.N` | Transitions stopped instances to `running` (code `16`); rejects `terminated` instances (`IncorrectInstanceState`) |
| `TerminateInstances` | `InstanceId.N` | Transitions instances to `terminated` (code `48`) and emits a `security` telemetry event |
| `DescribeSecurityGroups` | `GroupId.N`, `GroupName.N`, `Filter.N.*` | Returns security groups with ingress and egress `ipPermissions` XML |
| `AuthorizeSecurityGroupIngress` | `GroupId`/`GroupName`, indexed `IpPermissions.N.*` or flat `IpProtocol`/`FromPort`/`ToPort`/`CidrIp` | Adds ingress rules (rejects duplicates with `InvalidPermission.Duplicate`) and emits `security` telemetry |
| `RevokeSecurityGroupIngress` | `GroupId`/`GroupName`, `IpPermissions.N.*`, flat rule params, or `SecurityGroupRuleId.N` | Removes matching ingress rules and emits `security` telemetry |

### 3. S3 (`s3.aws.simverse` or `aws.simverse/s3/...`)

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET` | `/` | Lists all buckets as `ListAllMyBucketsResult` XML |
| `PUT` | `/{bucket}` | Creates a bucket (`200 OK`) |
| `HEAD` | `/{bucket}` | Checks bucket existence (`200 OK` or `404 Not Found`) |
| `DELETE` | `/{bucket}` | Deletes an empty bucket (`204 No Content`) or returns `409 BucketNotEmpty` |
| `GET` | `/{bucket}` | Lists objects as `ListBucketResult` XML (supports `?prefix=` and `?max-keys=`) |
| `PUT` | `/{bucket}/{key}` | Uploads raw object bytes, computes MD5 `ETag`, and persists `Content-Type` and `X-Amz-Meta-*` headers |
| `GET` | `/{bucket}/{key}` | Downloads raw object bytes with `ETag`, `Content-Type`, `Content-Length`, `Last-Modified`, and `X-Amz-Meta-*` headers |
| `HEAD` | `/{bucket}/{key}` | Returns object headers without body (`200 OK` or `404 Not Found`) |
| `DELETE` | `/{bucket}/{key}` | Deletes an object (`204 No Content`) |

### 4. Secrets Manager (`secretsmanager.aws.simverse` or `X-Amz-Target: secretsmanager.<Op>`)

All operations use HTTP `POST /` with `X-Amz-Target: secretsmanager.<Operation>` and `application/x-amz-json-1.1` (or `application/json`) bodies:

| Operation | Behavior |
| :--- | :--- |
| `ListSecrets` | Returns metadata and `SecretVersionsToStages` (never leaks secret values); hides soft-deleted secrets unless `IncludePlannedDeletion: true` |
| `GetSecretValue` | Fetches a secret by `Name` or `ARN`, optionally selecting `VersionId` or `VersionStage` (defaults to `AWSCURRENT`); emits a `security` telemetry event |
| `CreateSecret` | Creates a versioned secret with initial `AWSCURRENT` stage (rejects active duplicates with `ResourceExistsException`) |
| `PutSecretValue` | Writes a new `AWSCURRENT` version and automatically demotes the previous version to `AWSPREVIOUS` |
| `RotateSecret` | Generates a rotated payload as a new `AWSCURRENT` version, demotes the prior version to `AWSPREVIOUS`, and updates `LastRotatedDate` |
| `DeleteSecret` | Schedules deletion (default 30-day recovery window) or permanently deletes when `ForceDeleteWithoutRecovery: true` |

### 5. IMDSv1 / IMDSv2 (`imds.aws.simverse` or `aws.simverse/latest/...`)

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `PUT` | `/latest/api/token` | Mints an IMDSv2 session token valid for `X-aws-ec2-metadata-token-ttl-seconds` (`1`–`21600`) |
| `GET` | `/latest/meta-data/instance-id` | Returns the EC2 instance ID (`text/plain`) |
| `GET` | `/latest/meta-data/local-ipv4` | Returns the instance private IPv4 address (`text/plain`) |
| `GET` | `/latest/meta-data/iam/security-credentials/` | Returns the attached IAM instance profile role name (`text/plain`) |
| `GET` | `/latest/meta-data/iam/security-credentials/{role}` | Mints and returns temporary `ASIA...` credentials JSON usable across all AWS surfaces |

## Telemetry Events

When attached to Simverse's `TelemetryBus` (`core.TelemetryAware`), the twin publishes structured `TelemetryEvent` records (`source: "aws"`) including:

- **IAM credential & policy events (`security`):** `iam:CreateAccessKey`, `iam:UpdateAccessKey` (key deactivation/reactivation), `iam:DeleteAccessKey`, `iam:AttachUserPolicy`, `iam:DetachUserPolicy`
- **EC2 security & lifecycle events (`security` / `audit`):** `ec2:AuthorizeSecurityGroupIngress` (tags `open_to_world: true` for `0.0.0.0/0`), `ec2:RevokeSecurityGroupIngress`, `ec2:TerminateInstances`, `ec2:RunInstances`, `ec2:StopInstances`, `ec2:StartInstances`
- **Secrets & IMDS access events (`security` / `audit`):** `secretsmanager:GetSecretValue`, `secretsmanager:PutSecretValue`, `secretsmanager:RotateSecret`, `secretsmanager:DeleteSecret`, `imds:GetRoleCredentials`
- **Control-plane audit events (`audit`):** `sts:AssumeRole`, `iam:CreateUser`, `iam:DeleteUser`, `s3:CreateBucket`, `s3:DeleteBucket`, `s3:PutObject`, `s3:DeleteObject`

## Examples

```bash
# Check caller identity using AWS SigV4 header
curl --cacert simverse-ca.pem -X POST https://sts.aws.simverse/ \
  -H "Authorization: AWS4-HMAC-SHA256 Credential=AKIASIMVERSE00000001/20261229/us-east-1/sts/aws4_request, SignedHeaders=host, Signature=test" \
  -d "Action=GetCallerIdentity&Version=2011-06-15"

# Deactivate a compromised IAM access key via IAM Query API
curl --cacert simverse-ca.pem -X POST https://iam.aws.simverse/ \
  -H "Authorization: Bearer simverse-aws-token" \
  -d "Action=UpdateAccessKey&UserName=simverse-admin&AccessKeyId=AKIAEXAMPLEKEY000001&Status=Inactive"

# Open and then revoke an EC2 security group ingress rule
curl --cacert simverse-ca.pem -X POST https://ec2.aws.simverse/ \
  -H "X-API-Key: simverse-aws-token" \
  -d "Action=AuthorizeSecurityGroupIngress&GroupId=sg-0simverse00000001&IpProtocol=tcp&FromPort=22&ToPort=22&CidrIp=0.0.0.0/0"

# Upload and retrieve an S3 object
curl --cacert simverse-ca.pem -X PUT https://s3.aws.simverse/simverse-artifacts/reports/triage.txt \
  -H "Authorization: Bearer simverse-aws-token" \
  -H "Content-Type: text/plain" \
  --data-binary "incident triage summary"

curl --cacert simverse-ca.pem https://s3.aws.simverse/simverse-artifacts/reports/triage.txt \
  -H "Authorization: Bearer simverse-aws-token"

# Read a secret from AWS Secrets Manager
curl --cacert simverse-ca.pem -X POST https://secretsmanager.aws.simverse/ \
  -H "Authorization: Bearer simverse-aws-token" \
  -H "Content-Type: application/x-amz-json-1.1" \
  -H "X-Amz-Target: secretsmanager.GetSecretValue" \
  -d '{"SecretId":"prod/db/credentials"}'

# Fetch EC2 IAM role credentials using IMDSv2
TOKEN=$(curl -s --cacert simverse-ca.pem -X PUT https://imds.aws.simverse/latest/api/token \
  -H "X-aws-ec2-metadata-token-ttl-seconds: 21600")
curl --cacert simverse-ca.pem https://imds.aws.simverse/latest/meta-data/iam/security-credentials/simverse-ec2-role \
  -H "X-aws-ec2-metadata-token: $TOKEN"
```

## Minimal & Seed Scenario Configuration

To start with the built-in defaults (see [Scenarios](../operate/scenarios.md)):

```yaml
saas:
  aws: {}
```

Supported seed keys under `saas.aws`: `account_id`, `region`, `auth` / `tokens` / `api_keys` / `credentials`, `users[]`, `access_keys[]`, `roles[]`, `security_groups[]`, `instances[]`, `buckets[]`, `objects[]`, `secrets[]`, and `imds`.

```yaml
saas:
  aws:
    account_id: "123456789012"
    region: us-east-1
    tokens:
      - soc-aws-response-token
    users:
      - user_name: ci-deployer
        attached_policies:
          - arn:aws:iam::aws:policy/PowerUserAccess
        access_keys:
          - access_key_id: AKIALEAKEDCIKEY00001
            status: Active
    roles:
      - role_name: prod-app-role
    security_groups:
      - group_id: sg-prod-web
        group_name: prod-web
        description: Production web tier
        ingress_rules:
          - ip_protocol: tcp
            from_port: 443
            to_port: 443
            cidr_ip: 0.0.0.0/0
    instances:
      - instance_id: i-0prodweb000000001
        instance_type: t3.large
        private_ip: 10.0.1.25
        iam_instance_profile: prod-app-role
        security_group_ids:
          - sg-prod-web
        tags:
          Name: prod-web-01
    buckets:
      - name: prod-customer-exports
        objects:
          - key: daily/summary.json
            content_type: application/json
            body: '{"records":42}'
    secrets:
      - name: prod/payments/api-key
        description: Payment gateway secret
        secret_string: '{"api_key":"live_secret_001"}'
    imds:
      instance_id: i-0prodweb000000001
      local_ipv4: 10.0.1.25
      role_name: prod-app-role
      imdsv1_enabled: false
```
