import os
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', '..'))

from src.core.zap_parser import parse_zap_xml, filter_by_threshold, RISK_MAP


SAMPLE_XML = '''<?xml version="1.0"?>
<OWASPZAPReport version="2.14.0">
  <site name="http://juiceshop:3000" host="juiceshop" port="3000" ssl="false">
    <alerts>
      <alertitem>
        <pluginid>10012</pluginid>
        <alert>Cross Site Scripting (Reflected)</alert>
        <name>Cross Site Scripting (Reflected)</name>
        <riskcode>3</riskcode>
        <confidence>2</confidence>
        <riskdesc>High (Medium)</riskdesc>
        <desc>Reflects user input without escaping.</desc>
        <url>http://juiceshop:3000/search?q=\u003cscript\u003ealert(1)\u003c/script\u003e</url>
        <instances>
          <instance>
            <cvssScore>8.1</cvssScore>
            <cweid>79</cweid>
          </instance>
        </instances>
      </alertitem>
      <alertitem>
        <pluginid>10015</pluginid>
        <alert>Missing Content-Type Header</alert>
        <name>Missing Content-Type Header</name>
        <riskcode>1</riskcode>
        <confidence>2</confidence>
        <riskdesc>Low (Medium)</riskdesc>
        <desc>Response is missing Content-Type header.</desc>
        <url>http://juiceshop:3000/api/Products</url>
        <instances>
          <instance>
            <cvssScore>3.5</cvssScore>
            <cweid>16</cweid>
          </instance>
        </instances>
      </alertitem>
      <alertitem>
        <pluginid>10012</pluginid>
        <alert>Cross Site Scripting (Reflected)</alert>
        <name>Cross Site Scripting (Reflected)</name>
        <riskcode>3</riskcode>
        <confidence>2</confidence>
        <riskdesc>High (Medium)</riskdesc>
        <desc>Reflects user input without escaping.</desc>
        <url>http://juiceshop:3000/search?q=\u003cscript\u003ealert(1)\u003c/script\u003e</url>
        <instances>
          <instance>
            <cvssScore>8.1</cvssScore>
            <cweid>79</cweid>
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


def test_parse_returns_two_findings():
    path = _write_xml(SAMPLE_XML)
    try:
        findings = parse_zap_xml(path)
        assert len(findings) == 2
    finally:
        os.unlink(path)


def test_risk_levels_correct():
    path = _write_xml(SAMPLE_XML)
    try:
        findings = parse_zap_xml(path)
        names = {f['name']: f['risk_level'] for f in findings}
        assert names['Cross Site Scripting (Reflected)'] == 'High'
        assert names['Missing Content-Type Header'] == 'Low'
    finally:
        os.unlink(path)


def test_dedup_works():
    path = _write_xml(SAMPLE_XML)
    try:
        findings = parse_zap_xml(path)
        xss = [f for f in findings if f['name'] == 'Cross Site Scripting (Reflected)']
        assert len(xss) == 1
    finally:
        os.unlink(path)


def test_cvss_extraction():
    path = _write_xml(SAMPLE_XML)
    try:
        findings = parse_zap_xml(path)
        by_name = {f['name']: f for f in findings}
        assert by_name['Cross Site Scripting (Reflected)']['cvss'] == 8.1
        assert by_name['Missing Content-Type Header']['cvss'] == 3.5
    finally:
        os.unlink(path)


def test_threshold_filtering():
    path = _write_xml(SAMPLE_XML)
    try:
        findings = parse_zap_xml(path)
        filtered = filter_by_threshold(findings, 5.0)
        assert len(filtered) == 1
        assert filtered[0]['name'] == 'Cross Site Scripting (Reflected)'
        assert filtered[0]['cvss'] == 8.1
    finally:
        os.unlink(path)


def test_risk_map_complete():
    assert RISK_MAP['3'] == 'High'
    assert RISK_MAP['2'] == 'Medium'
    assert RISK_MAP['1'] == 'Low'
    assert RISK_MAP['0'] == 'Informational'
