# ZAP CI Pipeline - Automated DAST in CI/CD

An automated Dynamic Application Security Testing pipeline that integrates OWASP ZAP into CI/CD workflows. Scans run against containerized targets, findings are parsed and filtered by CVSS score, and the pipeline fails if critical vulnerabilities exceed the configured threshold.

## Architecture

```
                    +------------------+
                    |   CI/CD Runner   |
                    |  (GitHub Actions |
                    |  / GitLab / Jenkins)
                    +--------+---------+
                             |
              +--------------+--------------+
              |                             |
     +--------v---------+         +--------v---------+
     |  OWASP ZAP 2.14  |         |  OWASP Juice Shop|
     |  (DAST Scanner)  |-------->|  (Target App)     |
     +--------+---------+         +------------------+
              |
              v
     +--------+---------+
     |  XML Report      |
     +--------+---------+
              |
     +--------v---------+
     |  zap_parser.py   |   Parse XML, dedup, extract CVSS
     +--------+---------+
              |
     +--------v---------+
     |  threshold_      |   CVSS gate - fail if exceeded
     |  checker.py      |
     +--------+---------+
              |
       +------+------+-------+
       |      |              |
       v      v              v
   +---+--+ +--+---+  +-----+-----+
   | HTML | | JSON |  |   Slack   |
   |Report| |Report|  |  Notify   |
   +------+ +------+  +-----------+
```

## Features

- Automated spider + active scan via ZAP JSON API
- XML report parsing with deduplication
- CVSS-based threshold gating for pipeline control
- HTML report generation with severity-colored findings table
- Slack notifications on scan failure
- Docker Compose lab environment
- Terraform infrastructure for AWS VPC + local Docker
- GitHub Actions CI workflow with service containers
- Unit and integration test suite

## Quick Start

```bash
bash scripts/setup.sh
source venv/bin/activate
python -m src.core.zap_scanner --target http://localhost:3000
python -m src.core.zap_parser reports/zap_report.xml --output reports/findings.json
python -m src.core.threshold_checker reports/findings.json --max-cvss 6.5
```

## Running Tests

```bash
python -m pytest tests/ -v --tb=short
```

With coverage:

```bash
python -m pytest tests/ -v --cov=src --cov-report=term-missing
```

## Configuration

| Parameter | Env Variable | Default | Description |
|-----------|-------------|---------|-------------|
| ZAP Host | ZAP_HOST | http://localhost:8080 | ZAP API endpoint |
| ZAP API Key | ZAP_API_KEY | (none) | API key for authenticated access |
| Target URL | TARGET_URL | http://localhost:3000 | Application to scan |
| CVSS Threshold | CVSS_THRESHOLD | 6.5 | Fail pipeline above this score |
| Slack Webhook | SLACK_WEBHOOK_URL | (none) | Webhook URL for notifications |

## Project Structure

```
devsecops-zap-ci-pipeline/
├── .github/workflows/
│   └── ci.yml
├── docs/
│   └── setup-guide.md
├── lab/
│   ├── docker-compose.yml
│   └── terraform/
│       └── main.tf
├── reports/
├── scripts/
│   ├── setup.sh
│   └── package_project.py
├── src/
│   ├── core/
│   │   ├── zap_scanner.py
│   │   ├── zap_parser.py
│   │   └── threshold_checker.py
│   └── modules/
│       ├── slack_notifier.py
│       └── report_generator.py
├── tests/
│   ├── unit/
│   │   ├── test_zap_parser.py
│   │   └── test_threshold_checker.py
│   └── integration/
│       └── test_pipeline_flow.py
├── .gitignore
├── LICENSE
├── README.md
└── requirements.txt
```

## Tech Stack

| Component | Technology |
|-----------|-----------|
| DAST Scanner | OWASP ZAP 2.14.0 |
| Target App | OWASP Juice Shop |
| CI/CD | GitHub Actions (adaptable to GitLab CI / Jenkins) |
| Language | Python 3.9+ |
| Containers | Docker, Docker Compose |
| IaC | Terraform (AWS + Docker provider) |
| Testing | pytest, pytest-cov |
| Notifications | Slack Incoming Webhooks |
