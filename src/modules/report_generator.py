import argparse
import json
import sys


def generate_html_report(findings_path, output_path):
    with open(findings_path, "r") as f:
        data = json.load(f)

    findings = data.get("findings", [])
    by_severity = data.get("by_severity", {
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Informational": 0,
    })
    total = data.get("total", len(findings))

    high = by_severity.get("High", 0)
    medium = by_severity.get("Medium", 0)
    low = by_severity.get("Low", 0)
    info = by_severity.get("Informational", 0)

    html = "<!DOCTYPE html>\n"
    html += "<html lang=\"en\">\n<head>\n"
    html += "<meta charset=\"UTF-8\">\n"
    html += "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n"
    html += "<title>ZAP DAST Report</title>\n"
    html += "<style>\n"
    html += "  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0d1117; color: #c9d1d9; margin: 0; padding: 24px; }\n"
    html += "  .container { max-width: 1100px; margin: 0 auto; }\n"
    html += "  h1 { color: #58a6ff; border-bottom: 1px solid #30363d; padding-bottom: 12px; }\n"
    html += "  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin: 24px 0; }\n"
    html += "  .card { padding: 20px; border-radius: 8px; text-align: center; }\n"
    html += "  .card .count { font-size: 36px; font-weight: 700; }\n"
    html += "  .card .label { font-size: 14px; text-transform: uppercase; letter-spacing: 1px; }\n"
    html += "  .card.high { background: #da3633; color: #fff; }\n"
    html += "  .card.medium { background: #d29922; color: #fff; }\n"
    html += "  .card.low { background: #1f6feb; color: #fff; }\n"
    html += "  .card.info { background: #388bfd33; color: #8b949e; border: 1px solid #30363d; }\n"
    html += "  table { width: 100%; border-collapse: collapse; margin-top: 16px; }\n"
    html += "  th { text-align: left; padding: 10px 12px; border-bottom: 2px solid #30363d; color: #8b949e; font-size: 13px; text-transform: uppercase; }\n"
    html += "  td { padding: 10px 12px; border-bottom: 1px solid #21262d; font-size: 14px; }\n"
    html += "  tr:hover { background: #161b22; }\n"
    html += "  .risk-high { color: #f85149; font-weight: 600; }\n"
    html += "  .risk-medium { color: #d29922; font-weight: 600; }\n"
    html += "  .risk-low { color: #58a6ff; font-weight: 600; }\n"
    html += "  .risk-info { color: #8b949e; }\n"
    html += "  .url { max-width: 400px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: #79c0ff; }\n"
    html += "</style>\n</head>\n<body>\n"
    html += "<div class=\"container\">\n"
    html += "<h1>ZAP DAST Scan Report</h1>\n"
    html += "<div class=\"cards\">\n"
    html += "  <div class=\"card high\"><div class=\"count\">{}</div><div class=\"label\">High</div></div>\n".format(high)
    html += "  <div class=\"card medium\"><div class=\"count\">{}</div><div class=\"label\">Medium</div></div>\n".format(medium)
    html += "  <div class=\"card low\"><div class=\"count\">{}</div><div class=\"label\">Low</div></div>\n".format(low)
    html += "  <div class=\"card info\"><div class=\"count\">{}</div><div class=\"label\">Info</div></div>\n".format(info)
    html += "</div>\n"
    html += "<p>Total findings: <strong>{}</strong></p>\n".format(total)
    html += "<table>\n"
    html += "<thead><tr><th>Name</th><th>URL</th><th>Severity</th><th>CVSS</th><th>CWE</th></tr></thead>\n"
    html += "<tbody>\n"

    for f in findings:
        risk = f.get("risk_level", "Unknown")
        risk_class = "risk-info"
        if risk == "High":
            risk_class = "risk-high"
        elif risk == "Medium":
            risk_class = "risk-medium"
        elif risk == "Low":
            risk_class = "risk-low"

        cvss_val = f.get("cvss")
        cvss_str = "{:.1f}".format(cvss_val) if cvss_val is not None else "N/A"
        cwe = f.get("cweid", "N/A")
        url = f.get("url", "")
        name = f.get("name", "Unknown")

        html += "<tr>\n"
        html += "  <td>{}</td>\n".format(name)
        html += '  <td class="url" title="{}">{}</td>\n'.format(url, url[:100])
        html += "  <td class=\"{}\">{}</td>\n".format(risk_class, risk)
        html += "  <td>{}</td>\n".format(cvss_str)
        html += "  <td>{}</td>\n".format(cwe)
        html += "</tr>\n"

    html += "</tbody>\n</table>\n"
    html += "</div>\n</body>\n</html>\n"

    with open(output_path, "w") as fh:
        fh.write(html)

    print("HTML report written to {}".format(output_path))


def main():
    parser = argparse.ArgumentParser(description="Generate HTML report from ZAP findings")
    parser.add_argument("findings_path", help="Path to findings JSON")
    parser.add_argument("--output", default="reports/zap_report.html", help="Output HTML path")
    args = parser.parse_args()

    generate_html_report(args.findings_path, args.output)


if __name__ == "__main__":
    main()
