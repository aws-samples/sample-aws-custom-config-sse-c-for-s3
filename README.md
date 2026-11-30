<<<<<<< HEAD
# Custom AWS Config Rule for SSE-C Detection on Amazon S3

This repository contains a CloudFormation reference implementation that deploys a custom AWS Config rule to detect Amazon S3 buckets where SSE-C (Server-Side Encryption with Customer-Provided Keys) is not blocked. Buckets that allow SSE-C writes are at risk of SSE-C ransomware abuse if credentials with `s3:PutObject` permission are compromised.

## Disclaimer

This is sample code provided for educational and reference purposes. It is **not intended for production use without review**. Test it thoroughly in a non-production environment and adapt it to your organization's security, compliance, and operational requirements before any production deployment. You are responsible for the costs incurred by the AWS resources this template creates.

## What it does

The custom Config rule evaluates each S3 bucket and assigns a severity based on the account's IAM posture:

| SSE-C blocked? | IAM users exist in account? | Result | Annotation |
| --- | --- | --- | --- |
| Yes | (any) | COMPLIANT | SSE-C is blocked on this bucket |
| No | Yes | NON_COMPLIANT | HIGH - SSE-C is not blocked and IAM users exist in this account |
| No | No | NON_COMPLIANT | LOW - SSE-C is not blocked on this bucket |

When a bucket is found NON_COMPLIANT, an EventBridge rule routes the finding to an SNS topic for alerting.

## Contents

```
.
├── template.yaml      # CloudFormation template (Config rule, Lambda, EventBridge, SNS, KMS, DLQ)
├── lambda/
│   └── index.py       # Lambda evaluation logic (also inlined in the template)
├── LICENSE            # MIT-0 license
├── SECURITY.md        # Security policy and reporting
├── CONTRIBUTING.md    # Contribution guidelines
├── CODE_OF_CONDUCT.md # Code of conduct
└── .gitignore
```

## Prerequisites

- AWS Config recorder enabled in the target Region, recording `AWS::S3::Bucket` resources. If not enabled, set `SetupConfigRecorder=yes` when deploying and the template will create it.
- A Lambda layer containing boto3 >= 1.35.0 (required to parse the `BlockedEncryptionTypes` field introduced in November 2025). Build it with:

  ```bash
  mkdir -p python
  pip install boto3 -t python/
  zip -r boto3-layer.zip python/
  aws lambda publish-layer-version \
    --layer-name boto3-latest \
    --zip-file fileb://boto3-layer.zip \
    --compatible-runtimes python3.12 \
    --query LayerVersionArn --output text
  ```

  Pass the returned ARN as the `Boto3LayerArn` parameter.

## Deployment

```bash
aws cloudformation deploy \
  --template-file template.yaml \
  --stack-name sse-c-detection \
  --parameter-overrides \
      NotificationEmail=your-team@example.com \
      Boto3LayerArn=arn:aws:lambda:REGION:ACCOUNT_ID:layer:boto3-latest:1 \
  --capabilities CAPABILITY_NAMED_IAM
```

If AWS Config is not yet enabled in the account, add `SetupConfigRecorder=yes`.

After deployment, confirm the SNS email subscription (check your inbox for the confirmation link), then trigger an evaluation:

```bash
aws configservice start-config-rules-evaluation --config-rule-names s3-sse-c-blocked-check
```

## Parameters

| Parameter | Default | Description |
| --- | --- | --- |
| `NotificationEmail` | `""` | Email for NON_COMPLIANT alerts. Leave empty to add subscribers manually. |
| `Boto3LayerArn` | `""` | ARN of the boto3 Lambda layer (see Prerequisites). |
| `ConfigRuleName` | `s3-sse-c-blocked-check` | Name for the custom Config rule. |
| `LogRetentionDays` | `30` | CloudWatch Logs retention period. |
| `ReservedConcurrency` | `5` | Reserved concurrent executions for the Lambda. Caps blast radius. Set to `0` in accounts with a very low Lambda concurrency quota where reserving would drop the unreserved pool below the account minimum. |
| `SetupConfigRecorder` | `no` | Set to `yes` to create the Config recorder if not already enabled. |

## Cleanup

```bash
aws cloudformation delete-stack --stack-name sse-c-detection
```

If you deployed with `SetupConfigRecorder=yes`, empty the Config delivery buckets before deleting the stack.
=======
## My Project

TODO: Fill this README out!

Be sure to:

* Change the title in this README
* Edit your repository description on GitHub

## Security

See [CONTRIBUTING](CONTRIBUTING.md#security-issue-notifications) for more information.

## License

This library is licensed under the MIT-0 License. See the LICENSE file.

>>>>>>> 99a83947e6a4b4197df73f4ca31e4c82ef63b0e4
