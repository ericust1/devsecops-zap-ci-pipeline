import argparse
import json
import os
import sys

import requests


class SlackNotifier:
    def __init__(self, webhook_url=None):
        self.webhook_url = webhook_url or os.environ.get("SLACK_WEBHOOK_URL")
        if not self.webhook_url:
            raise ValueError("Slack webhook URL is required")

    def _build_message(self, findings_data):
        by_severity = findings_data.get("by_severity", {})
        total = findings_data.get("total", 0)
        findings = findings_data.get("findings", [])

        high = by_severity.get("High", 0)
        medium = by_severity.get("Medium", 0)
        low = by_severity.get("Low", 0)
        info = by_severity.get("Informational", 0)

        color = "danger" if high > 0 else ("warning" if medium > 0 else "good")

        title = ":shield: DAST Scan Complete - {} findings".format(total)
        fields = [
            {"title": "High", "value": str(high), "short": True},
            {"title": "Medium", "value": str(medium), "short": True},
            {"title": "Low", "value": str(low), "short": True},
            {"title": "Info", "value": str(info), "short": True},
        ]

        top_findings = sorted(findings, key=lambda x: x.get("cvss") or 0, reverse=True)[:5]
        text_lines = []
        for f in top_findings:
            cvss_str = "{:.1f}".format(f["cvss"]) if f.get("cvss") else "N/A"
            text_lines.append(
                "  • *{name}* [{cvss}] - {url}".format(
                    name=f.get("name", "Unknown"), cvss=cvss_str, url=f.get("url", "")[:80]
                )
            )

        fallback = "DAST scan found {} findings ({} high)".format(total, high)

        return {
            "attachments": [
                {
                    "color": color,
                    "title": title,
                    "fields": fields,
                    "fallback": fallback,
                    "text": "\n".join(text_lines) if text_lines else None,
                    "mrkdwn_in": ["text", "fields"],
                }
            ]
        }

    def send(self, findings_data):
        payload = self._build_message(findings_data)
        resp = requests.post(self.webhook_url, json=payload, timeout=10)
        resp.raise_for_status()
        return resp.status_code


def main():
    parser = argparse.ArgumentParser(description="Send ZAP findings to Slack")
    parser.add_argument("findings_path", help="Path to findings JSON")
    parser.add_argument("--webhook", default=None, help="Slack webhook URL")
    args = parser.parse_args()

    with open(args.findings_path, "r") as f:
        data = json.load(f)

    webhook_url = args.webhook or os.environ.get("SLACK_WEBHOOK_URL")
    if not webhook_url:
        print("No Slack webhook URL configured, skipping notification")
        return

    notifier = SlackNotifier(webhook_url=webhook_url)
    try:
        status = notifier.send(data)
        print("Notification sent, HTTP {}".format(status))
    except Exception as e:
        print("Failed to send notification: {}".format(e), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
