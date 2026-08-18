import json
import os
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', '..'))

from src.core.threshold_checker import load_findings, check_threshold


SAMPLE_FINDINGS = {
    "total": 3,
    "by_severity": {"High": 2, "Medium": 0, "Low": 1, "Informational": 0},
    "findings": [
        {
            "name": "Cross Site Scripting (Reflected)",
            "url": "http://target/search",
            "riskcode": "3",
            "risk_level": "High",
            "cvss": 8.1,
            "cweid": "79",
            "description": "Reflected XSS"
        },
        {
            "name": "SQL Injection",
            "url": "http://target/api/user",
            "riskcode": "3",
            "risk_level": "High",
            "cvss": 9.8,
            "cweid": "89",
            "description": "SQLi in user endpoint"
        },
        {
            "name": "Missing Content-Type Header",
            "url": "http://target/api/products",
            "riskcode": "1",
            "risk_level": "Low",
            "cvss": 3.5,
            "cweid": "16",
            "description": "No content-type header"
        }
    ]
}


def _write_json(data):
    fd, path = tempfile.mkstemp(suffix='.json')
    os.write(fd, json.dumps(data).encode())
    os.close(fd)
    return path


def test_load_findings():
    path = _write_json(SAMPLE_FINDINGS)
    try:
        result = load_findings(path)
        assert result["total"] == 3
        assert len(result["findings"]) == 3
    finally:
        os.unlink(path)


def test_violations_found_at_6_5():
    path = _write_json(SAMPLE_FINDINGS)
    try:
        data = load_findings(path)
        violations = check_threshold(data["findings"], 6.5)
        assert len(violations) == 2
    finally:
        os.unlink(path)


def test_no_violations_at_10_0():
    path = _write_json(SAMPLE_FINDINGS)
    try:
        data = load_findings(path)
        violations = check_threshold(data["findings"], 10.0)
        assert len(violations) == 0
    finally:
        os.unlink(path)


def test_sorted_by_cvss():
    path = _write_json(SAMPLE_FINDINGS)
    try:
        data = load_findings(path)
        violations = check_threshold(data["findings"], 0.0)
        scores = [v["cvss"] for v in violations]
        assert scores == sorted(scores, reverse=True)
        assert violations[0]["name"] == "SQL Injection"
    finally:
        os.unlink(path)
