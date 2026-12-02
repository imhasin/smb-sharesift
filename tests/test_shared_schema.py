"""--json / --report: the shared cross-tool finding schema and the SysReptor/Obsidian
style Markdown write-up. Exercised through the real engine (corpus_dir) so masking/
redaction behaviour is the same code path as the other output formats, not a reimplementation."""

import json
import re

from sharesift.cli import main
from sharesift.report import SCHEMA_VERSION, shared_finding, shared_schema_doc

ISO_UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def test_json_flag_writes_schema_document(corpus_dir, tmp_path):
    out = tmp_path / "out"
    rc = main(["--local", corpus_dir, "-o", str(out), "-q", "--json"])
    assert rc == 0
    doc = json.loads((out / "findings.schema.json").read_text())
    assert doc["schema_version"] == "1.0" == SCHEMA_VERSION
    assert doc["tool"] == "sharesift"
    assert isinstance(doc["tool_version"], str) and doc["tool_version"]
    assert isinstance(doc["target"], str) and doc["target"]
    assert ISO_UTC.match(doc["generated_at"])
    assert isinstance(doc["findings"], list) and doc["findings"]
    for f in doc["findings"]:
        assert set(f) == {"target", "finding_type", "severity", "evidence", "timestamp", "description", "recommendation", "metadata"}
        assert f["severity"] in ("critical", "high", "medium", "low", "info")
        assert f["target"].startswith("\\\\")
        assert isinstance(f["finding_type"], str) and f["finding_type"]
        assert ISO_UTC.match(f["timestamp"])
        assert isinstance(f["metadata"], dict)


def test_json_flag_is_additive_existing_formats_still_written(corpus_dir, tmp_path):
    out = tmp_path / "out"
    rc = main(["--local", corpus_dir, "-o", str(out), "-q", "--json"])
    assert rc == 0
    for name in ("report.json", "findings.csv", "report.md", "shares.csv", "findings.jsonl", "findings.schema.json"):
        assert (out / name).exists(), name


def test_json_schema_respects_masking_like_every_other_output(corpus_dir, tmp_path):
    out_masked = tmp_path / "masked"
    main(["--local", corpus_dir, "-o", str(out_masked), "-q", "--json"])
    blob = (out_masked / "findings.schema.json").read_text()
    for secret in ("Sup3rS3cret-2019!", "Join-Domain-2024!", "Backup-Pa55-2023", "Spring-Rain-4421"):
        assert secret not in blob

    out_revealed = tmp_path / "revealed"
    main(["--local", corpus_dir, "-o", str(out_revealed), "-q", "--json", "--reveal"])
    doc = json.loads((out_revealed / "findings.schema.json").read_text())
    evidences = [f["evidence"] for f in doc["findings"]]
    assert any(s in evidences for s in ("Sup3rS3cret-2019!", "Join-Domain-2024!", "Backup-Pa55-2023", "Spring-Rain-4421"))


def test_report_flag_writes_markdown_grouped_by_severity(corpus_dir, tmp_path):
    out = tmp_path / "out"
    rc = main(["--local", corpus_dir, "-o", str(out), "-q", "--report"])
    assert rc == 0
    md = (out / "findings-report.md").read_text()
    assert md.startswith("---\ntool: sharesift")
    assert "# sharesift findings" in md
    for heading in ("## Critical", "## High"):
        if heading in md:
            break
    else:
        raise AssertionError("expected at least one severity heading in the report")
    assert "| Target | Evidence |" in md


def test_report_flag_masks_secrets_by_default(corpus_dir, tmp_path):
    out = tmp_path / "out"
    main(["--local", corpus_dir, "-o", str(out), "-q", "--report"])
    md = (out / "findings-report.md").read_text()
    for secret in ("Sup3rS3cret-2019!", "Join-Domain-2024!", "Backup-Pa55-2023", "Spring-Rain-4421"):
        assert secret not in md


def test_json_and_report_together_with_no_findings(tmp_path):
    empty = tmp_path / "empty-share"
    empty.mkdir()
    out = tmp_path / "out"
    rc = main(["--local", str(empty), "-o", str(out), "-q", "--json", "--report"])
    assert rc == 0
    doc = json.loads((out / "findings.schema.json").read_text())
    assert doc["findings"] == []
    md = (out / "findings-report.md").read_text()
    assert "No findings" in md


def test_shared_finding_falls_back_to_snippet_when_no_discrete_secret():
    from scansecret_core.detectors.engine import Finding

    f = Finding(
        host="fs01", share="Data", path="notes\\readme.txt", unc="\\\\fs01\\Data\\notes\\readme.txt",
        rule_id="pii.ssn", rule_name="US Social Security Number", category="pii", severity="high",
        score=70, confidence=0.8, source="content", snippet="SSN: 123-45-6789 on file", hint="Remove or restrict access.",
    )
    doc = shared_schema_doc([f], target="fs01.corp.local", generated_at="2024-01-01T00:00:00Z")
    assert doc["findings"][0]["evidence"] == "SSN: 123-45-6789 on file"
    assert doc["findings"][0]["recommendation"] == "Remove or restrict access."
    assert doc["findings"][0]["finding_type"] == "pii.ssn"
    one = shared_finding(f, "2024-01-01T00:00:00Z")
    assert one["target"] == "\\\\fs01\\Data\\notes\\readme.txt"
