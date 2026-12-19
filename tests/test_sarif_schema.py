"""Validate rendered SARIF against the pinned schema supplied by the schema job."""

import hashlib
import io
import json
import os
from pathlib import Path

import pytest

from modelwarden.core.engine import ScanResult
from modelwarden.core.findings import Finding, Location, Rule, Severity
from modelwarden.reporters import sarif

SCHEMA_SHA256 = "c96eb2d311c37b0a38cbd18c52d79a68f778bbd2d831abed7412d9850740f785"


@pytest.fixture(scope="module")
def validator():
    path = os.environ.get("SARIF_SCHEMA_PATH")
    if path is None:
        pytest.skip("SARIF_SCHEMA_PATH is set by the schema job")

    from jsonschema import Draft7Validator
    from referencing import Registry

    data = Path(path).read_bytes()
    assert hashlib.sha256(data).hexdigest() == SCHEMA_SHA256, "SARIF schema SHA-256 mismatch"
    schema = json.loads(data)
    Draft7Validator.check_schema(schema)
    return Draft7Validator(
        schema, registry=Registry(), format_checker=Draft7Validator.FORMAT_CHECKER
    )


def render(findings, rules):
    output = io.StringIO()
    sarif.render(ScanResult(findings=findings, scanned=1), rules, output)
    return json.loads(output.getvalue())


def test_clean_sarif(validator):
    report = render([], [])
    validator.validate(report)
    assert report["runs"][0]["results"] == []


def test_populated_sarif(validator):
    text = Rule("TEST001", "Text", "Synthetic text rule", Severity.MEDIUM)
    binary = Rule("TEST002", "Binary", "Synthetic binary rule", Severity.HIGH)
    findings = [
        Finding(text, Severity.MEDIUM, "Line", Location("docs/a #1.txt", line=7)),
        Finding(binary, Severity.HIGH, "Offset", Location("model.bin", offset=32), "sample"),
        Finding(binary, Severity.LOW, "Member", Location("model.zip", member="a.bin", offset=0)),
    ]
    report = render(findings, [text, binary])
    validator.validate(report)
    run = report["runs"][0]
    assert len(run["tool"]["driver"]["rules"]) == 2
    assert len(run["results"]) == len(findings)
    run["results"][0]["level"] = "invalid"
    assert not validator.is_valid(report)
