import argparse
import json
import sys
import xml.etree.ElementTree as ET

RISK_MAP = {
    "3": "High",
    "2": "Medium",
    "1": "Low",
    "0": "Informational",
}


def parse_zap_xml(xml_path):
    tree = ET.parse(xml_path)
    root = tree.getroot()
    findings = []
    seen = set()

    for alert_elem in root.iter("alertitem"):
        name_el = alert_elem.find("alert")
        name = name_el.text if name_el is not None else "Unknown"

        url_el = alert_elem.find("url")
        url = url_el.text if url_el is not None else ""

        riskcode_el = alert_elem.find("riskcode")
        riskcode = riskcode_el.text if riskcode_el is not None else "0"

        risklevel_el = alert_elem.find("riskdesc")
        risklevel_raw = risklevel_el.text if risklevel_el is not None else ""
        risk_level = RISK_MAP.get(riskcode, "Unknown")

        desc_el = alert_elem.find("desc")
        description = desc_el.text if desc_el is not None else ""

        cvss_score = None
        cweid = None
        instances_el = alert_elem.find("instances")
        if instances_el is not None:
            for inst in instances_el.findall("instance"):
                cvss_el = inst.find("cvssbase") or inst.find("cvssScore")
                if cvss_el is not None and cvss_el.text:
                    try:
                        cvss_score = float(cvss_el.text)
                    except ValueError:
                        pass
                cwe_el = inst.find("cweid")
                if cwe_el is not None and cwe_el.text:
                    cweid = cwe_el.text
                break

        if cvss_score is None:
            for tag in alert_elem.iter():
                if tag.tag in ("cvssbase", "cvssScore") and tag.text:
                    try:
                        cvss_score = float(tag.text)
                        break
                    except ValueError:
                        continue

        cwe_el = alert_elem.find("cweid")
        if cwe_el is not None and cwe_el.text:
            cweid = cwe_el.text

        dedup_key = (name, url, riskcode)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)

        finding = {
            "name": name,
            "url": url,
            "riskcode": riskcode,
            "risk_level": risk_level,
            "cvss": cvss_score,
            "cweid": cweid,
            "description": description.strip(),
        }
        findings.append(finding)

    return findings


def filter_by_threshold(findings, max_cvss):
    return [f for f in findings if f["cvss"] is not None and f["cvss"] > max_cvss]


def main():
    parser = argparse.ArgumentParser(description="Parse ZAP XML report")
    parser.add_argument("xml_path", help="Path to ZAP XML report")
    parser.add_argument("--threshold", type=float, default=None, help="CVSS threshold to filter")
    parser.add_argument("--output", default=None, help="Output JSON path")
    args = parser.parse_args()

    findings = parse_zap_xml(args.xml_path)

    if args.threshold is not None:
        filtered = filter_by_threshold(findings, args.threshold)
    else:
        filtered = findings

    by_severity = {"High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    for f in filtered:
        level = f["risk_level"]
        if level in by_severity:
            by_severity[level] += 1

    summary = {
        "total": len(filtered),
        "by_severity": by_severity,
        "findings": filtered,
    }

    output = json.dumps(summary, indent=2)
    print(output)

    if args.output:
        with open(args.output, "w") as fh:
            fh.write(output)


if __name__ == "__main__":
    main()
