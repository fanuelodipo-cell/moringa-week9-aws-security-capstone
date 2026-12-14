# Moringa Week 9 – Secure AWS DevOps Capstone

## Incident Response

GuardDuty → EventBridge → Step Functions → Lambda → SNS + S3

- GuardDuty detects high-severity findings.
- EventBridge starts the response workflow.
- Step Functions orchestrates Lambda execution.
- Lambda processes findings, records evidence in S3, sends SNS notifications, and supports EC2 isolation.
- SNS delivers email alerts.

## Identity and Access Management

- GitHub Actions uses AWS OIDC federation and temporary credentials.
- The DevOpsEngineer role trusts only the specified GitHub repository and main branch.
- No static AWS credentials are stored in GitHub.
- The S3 permission boundary denies destructive S3 actions.
- The OIDC deployment policy permits updates only to the GuardDuty response Lambda.

## CI/CD

Workflow: `.github/workflows/oidc-deploy.yml`

The workflow packages and deploys the Lambda function using GitHub Actions and OIDC.

## Source Files

- `src/lambda/` – Lambda implementation.
- `state-machine/` – Step Functions definition.
- `iam/` – IAM trust policies, permissions, and boundary.
- `.github/workflows/` – GitHub Actions deployment workflow.
- `evidence/` – Supporting screenshots.

## Validation

The Step Functions test execution succeeded. Lambda wrote incident evidence to S3 and an SNS email notification was received.

The workflow deploys Lambda code; supporting AWS infrastructure is configured separately.
