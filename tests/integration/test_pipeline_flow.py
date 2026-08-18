import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', '..'))

from src.core.zap_parser import parse_zap_xml, filter_by_threshold
from src.core.threshold_checker import check_threshold


PIPELINE_XML = '''<?xml version="1.0"?>
<OWASPZAPReport version="2.14.0">
  <site name="http://target:3000" host="target" port="3000" ssl="false">
    <alerts>
      <alertitem>
        <pluginid>40018</pluginid>
        <alert>SQL Injection</alert>
        <name>SQL Injection</name>
        <riskcode>3</riskcode>
        <confidence>3</confidence>
        <riskdesc>High (High)</riskdesc>
        <desc>SQL injection vulnerability found.</desc>
        <url>http://target:3000/api/users?id=1</url>
        <instances>
          <instance>
            <cvssScore>9.8</cvssScore>
            <cweid>89</cweid>
          </instance>
        </instances>
      </alertitem>
      <alertitem>
        <pluginid>10055</pluginid>
        <alert>Content Security Policy (CSP) Header Not Set</alert>
        <name>Content Security Policy (CSP) Header Not Set</name>
        <riskcode>2</riskcode>
        <confidence>2</confidence>
        <riskdesc>Medium (Medium)</riskdesc>
        <desc>No CSP header found.</desc>
        <url>http://target:3000/</url>
        <instances>
          <instance>
            <cvssScore>5.0</cvssScore>
            <cweid>693</cweid>
          </instance>
        </instances>
      </alertitem>
    </alerts>
  </site>
</OWASPZAPReport>
'''


def _write_xml(content):
    fd, path = tempfile.mkstemp(suffix='.xml')
    os.write(fd, content.encode())
    os.close(fd)
    return path


def _write_json(data):
    fd, path = tempfile.mkstemp(suffix='.json')
    os.write(fd, json.dumps(data).encode())
    os.close(fd)
    return path


def test_pipeline_one_violation_at_6_5():
    xml_path = _write_xml(PIPELINE_XML)
    try:
        findings = parse_zap_xml(xml_path)
        assert len(findings) == 2

        filtered = filter_by_threshold(findings, 4.9)
        assert len(filtered) == 2

        violations = check_threshold(filtered, 6.5)
        assert len(violations) == 1
        assert violations[0]['name'] == 'SQL Injection'
        assert violations[0]['cvss'] == 9.8
    finally:
        os.unlink(xml_path)


def test_pipeline_pass_at_10_0():
    xml_path = _write_xml(PIPELINE_XML)
    try:
        findings = parse_zap_xml(xml_path)
        violations = check_threshold(findings, 10.0)
        assert len(violations) == 0
    finally:
        os.unlink(xml_path)


def test_pipeline_full_flow_with_json():
    xml_path = _write_xml(PIPELINE_XML)
    try:
        findings = parse_zap_xml(xml_path)
        data = {
            'total': len(findings),
            'by_severity': {'High': 0, 'Medium': 0, 'Low': 0, 'Informational': 0},
            'findings': findings,
        }
        for f in findings:
            level = f['risk_level']
            if level in data['by_severity']:
                data['by_severity'][level] += 1

        json_path = _write_json(data)
        try:
            from src.core.threshold_checker import load_findings
            loaded = load_findings(json_path)
            violations = check_threshold(loaded['findings'], 6.5)
            assert len(violations) == 1
        finally:
            os.unlink(json_path)
    finally:
        os.unlink(xml_path)
