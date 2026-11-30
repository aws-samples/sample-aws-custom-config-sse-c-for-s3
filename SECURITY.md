# Security Policy

## Reporting a vulnerability

If you discover a potential security issue in this project, notify the project
maintainers through your organization's standard security reporting channel. Please
do **not** create a public issue, pull request, or any other public disclosure for
security-sensitive findings.

When reporting, include:

- A description of the issue and its potential impact.
- Steps to reproduce, including the affected file and line numbers.
- Any relevant logs, scan output, or proof-of-concept (with secrets redacted).

## Intended use

This repository contains sample infrastructure-as-code for detecting Amazon S3
buckets that allow SSE-C writes. It is provided for educational and reference
purposes and is **not intended for production use without independent review and
testing** in a non-production account.

## AWS services used

| Service | Purpose | Notable permissions granted |
| --- | --- | --- |
| AWS CloudFormation | Deploys the stack | N/A (deploy-time only) |
| AWS Config | Hosts the custom rule; records `AWS::S3::Bucket` | `config:PutEvaluations`, `config:ListDiscoveredResources` |
| AWS Lambda (Python 3.12) | Runs the rule evaluation logic | Execution role scoped to read-only S3/IAM/Config actions |
| AWS IAM | Lambda execution role + managed policy | `s3:GetEncryptionConfiguration`, `iam:ListUsers` (read-only) |
| Amazon SNS | Delivers NON_COMPLIANT findings | KMS-encrypted topic; EventBridge publish only |
| Amazon EventBridge | Routes Config compliance-change events to SNS | N/A |
| Amazon SQS | Dead-letter queue for the Lambda | KMS-encrypted |
| AWS KMS | Customer-managed key encrypting SNS, Logs, SQS | Key admin = account root; data-plane = service principals only |
| Amazon CloudWatch Logs | Lambda operational logging | KMS-encrypted log group |
| Amazon S3 (optional) | Config delivery + access-log buckets (only if `SetupConfigRecorder=yes`) | Service-principal write only; public access fully blocked |

## Known security considerations

- **Read-only by design.** The Lambda execution role grants only read actions
  (`s3:GetEncryptionConfiguration`, `iam:ListUsers`) plus `config:PutEvaluations`.
  It holds no write or delete permissions on S3, IAM, or any customer resource.
- **boto3 layer dependency.** The Lambda requires a boto3 layer (>= 1.35.0) to parse
  the `BlockedEncryptionTypes` field. An older SDK silently returns incorrect
  evaluations (false NON_COMPLIANT). Validate the layer version before relying on
  results.
- **`iam:ListUsers` scope.** The rule calls `iam:ListUsers` once per evaluation cycle
  to determine HIGH vs LOW severity. This is account-wide read access to IAM user
  names; review whether this is acceptable in your environment.
- **KMS key administration.** The customer-managed key grants administrative actions
  to the account root principal. Restrict this further to a dedicated key-admin role
  if your key-management policy requires it.
- **SNS subscription confirmation.** Email subscriptions require manual confirmation.
  Until confirmed, NON_COMPLIANT findings are published but not delivered.
- **Optional S3 buckets.** When `SetupConfigRecorder=yes`, the template creates a
  Config delivery bucket and a separate access-logs bucket. Both block public access
  and enforce TLS-only access; review their lifecycle/retention settings (90 days by
  default) against your retention requirements.

## Production hardening recommendations

Before any production deployment:

- Scope the Lambda execution role to specific bucket ARNs instead of `arn:aws:s3:::*`
  if you monitor a known set of buckets.
- Replace the account-root key administrator in the KMS key policy with a dedicated
  key-administrator role.
- Set `ReservedConcurrency` to a value appropriate for your account's Lambda quota
  (default 5).
- Pin the `Boto3LayerArn` to a specific, internally vetted layer version.
- Subscribe a monitored distribution list (not an individual mailbox) to the SNS topic,
  and consider adding an SQS or ticketing-system subscriber for durability.
- Enable AWS Config conformance-pack or aggregator integration if deploying across an
  organization.
- Run the template through your own `cfn-lint` / `cfn-guard` / Checkov pipeline and
  triage any environment-specific findings.

## Cleanup

To remove all resources created by this stack:

```bash
aws cloudformation delete-stack --stack-name sse-c-detection
aws cloudformation wait stack-delete-complete --stack-name sse-c-detection
```

If you deployed with `SetupConfigRecorder=yes`, the Config delivery and access-log
buckets have versioning enabled and must be emptied (all object versions and delete
markers) before CloudFormation can delete them:

```bash
for B in config-delivery-<ACCOUNT_ID>-<REGION> config-delivery-<ACCOUNT_ID>-<REGION>-logs; do
  aws s3api delete-objects --bucket "$B" \
    --delete "$(aws s3api list-object-versions --bucket "$B" \
      --query '{Objects: Versions[].{Key:Key,VersionId:VersionId}}' --output json)"
  aws s3api delete-objects --bucket "$B" \
    --delete "$(aws s3api list-object-versions --bucket "$B" \
      --query '{Objects: DeleteMarkers[].{Key:Key,VersionId:VersionId}}' --output json)"
done
```

The customer-managed KMS key is scheduled for deletion (not deleted immediately) per
its `DeletionPolicy`; confirm the pending deletion window in the KMS console.

## Supported configuration

- AWS CloudFormation
- AWS Config custom Lambda rules
- AWS Lambda (Python 3.12 runtime) with a boto3 layer (>= 1.35.0)

Older boto3 versions do not support the `BlockedEncryptionTypes` response field and
will produce incorrect evaluation results.
