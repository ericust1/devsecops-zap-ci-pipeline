# Setup Guide

## Prerequisites

| Tool | Version | Notes |
|------|---------|-------|
| Python | 3.9+ | 3.11 recommended |
| Docker | 20.10+ | For running ZAP and target containers |
| Docker Compose | v2+ | Included with Docker Desktop |
| Terraform | 1.5+ | Optional, for infra provisioning |
| curl | Any | Used in CI health checks |

## Quick Start

1. Clone the repository:
```
git clone <repo-url>
cd devsecops-zap-ci-pipeline
```

2. Run the setup script:
```
bash scripts/setup.sh
```

3. Activate the virtual environment:
```
source venv/bin/activate
```

4. Run a full scan:
```
python -m src.core.zap_scanner --target http://localhost:3000
```

5. Parse the report:
```
python -m src.core.zap_parser reports/zap_report.xml --output reports/findings.json
```

6. Check against threshold:
```
python -m src.core.threshold_checker reports/findings.json --max-cvss 6.5
```

## Manual Scan Instructions

If you want more control over the scanning process:

```
export ZAP_HOST=http://localhost:8080
export ZAP_API_KEY=changeme
export TARGET=http://localhost:3000

python -m src.core.zap_scanner \
  --target "$TARGET" \
  --zap-host "$ZAP_HOST" \
  --api-key "$ZAP_API_KEY" \
  --report reports/zap_report.xml
```

## Generating an HTML Report

```
python -m src.modules.report_generator reports/findings.json --output reports/zap_report.html
```

## Slack Notifications

Set the webhook URL as an environment variable or pass it via CLI:

```
export SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
python -m src.modules.slack_notifier reports/findings.json
```

## Terraform Setup

The Terraform configuration in `lab/terraform/` provisions:
- AWS VPC with public subnet and internet gateway
- Security groups for ZAP (8080) and target (3000)
- Local Docker containers via the Docker provider

### Initialize

```
cd lab/terraform
terraform init
```

### Plan

```
terraform plan
```

### Apply

```
terraform apply
```

### Teardown

```
terraform destroy
```

## Environment Variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| ZAP_HOST | No | http://localhost:8080 | ZAP API endpoint |
| ZAP_API_KEY | No | (empty) | ZAP API key |
| TARGET_URL | No | http://localhost:3000 | Target application URL |
| CVSS_THRESHOLD | No | 6.5 | Max allowed CVSS before pipeline fails |
| SLACK_WEBHOOK_URL | No | (empty) | Slack webhook for notifications |
