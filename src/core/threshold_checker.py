import argparse
import json
import logging
import sys

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
logger = logging.getLogger(__name__)


def load_findings(path):
    with open(path, "r") as f:
        return json.load(f)


def check_threshold(findings, max_cvss):
    violations = []
    for finding in findings:
        cvss = finding.get("cvss")
        if cvss is not None and cvss > max_cvss:
            violations.append(finding)
    violations.sort(key=lambda x: x.get("cvss", 0), reverse=True)
    return violations


def main():
    parser = argparse.ArgumentParser(description="Check findings against CVSS threshold")
    parser.add_argument("findings_path", help="Path to findings JSON")
    parser.add_argument("--max-cvss", type=float, required=True, help="Maximum allowed CVSS score")
    args = parser.parse_args()

    data = load_findings(args.findings_path)
    findings_list = data if isinstance(data, list) else data.get("findings", [])

    violations = check_threshold(findings_list, args.max_cvss)

    if violations:
        logger.error("Found %d findings exceeding CVSS threshold %.1f", len(violations), args.max_cvss)
        for v in violations:
            logger.error(
                "  [CVSS %.1f] %s - %s",
                v.get("cvss"),
                v.get("name", "Unknown"),
                v.get("url", ""),
            )
        sys.exit(1)
    else:
        logger.info("No findings exceed CVSS threshold %.1f. Pass.", args.max_cvss)
        sys.exit(0)


if __name__ == "__main__":
    main()
