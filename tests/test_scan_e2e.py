import json
import os

from sharesift.cli import main


def run(args):
    return main(args)


EXPECT = {
    "ad.gpp-cpassword", "ad.unattend-password", "ad.mdt-bootstrap-password", "ad.machine-key", "key.private-key",
    "cmd.net-use-credentials", "ps.securestring-plaintext", "cloud.aws-secret-access-key", "gl.aws-access-token",
    "cred.connection-string-password", "cred.url-embedded", "hash.ntlm-dump", "net.cisco-type7", "net.snmp-community-rw",
    "file.keepass-db", "file.pkcs12", "pii.credit-card", "cred.password-in-prose", "cred.password-assignment-bare",
    "cmd.runas-style-flags",
}
MUST_NOT_PATHS = ("README.md", "node_modules", "login.js", "Form.cs", "photo.jpg", "notes.txt", "notakdbx")


def test_local_scan_finds_planted_secrets_and_no_noise(corpus_dir, tmp_path):
    out = tmp_path / "out"
    rc = run(["--local", corpus_dir, "-o", str(out), "-q", "--reveal"])
    assert rc == 0
    rep = json.loads((out / "report.json").read_text())
    got = {f["rule_id"] for f in rep["findings"]}
    assert not (EXPECT - got), f"missing: {EXPECT - got}"
    for f in rep["findings"]:
        assert not any(bad in f["path"] for bad in MUST_NOT_PATHS if f["severity"] in ("high", "critical")), f
    # affected shares + files are reported with full path
    assert rep["affected_shares"] and all(f["unc"].startswith("\\\\") for f in rep["findings"])
    # findings inside archive and spreadsheet
    assert any(f.get("member") == "export/config.ini" for f in rep["findings"])
    assert any(f["path"].endswith("accounts.xlsx") and f["rule_id"].startswith("cred.") for f in rep["findings"])
    # outputs exist
    for name in ("findings.jsonl", "findings.csv", "report.md", "shares.csv"):
        assert (out / name).exists()


def test_secrets_masked_unless_reveal(corpus_dir, tmp_path):
    out = tmp_path / "masked"
    run(["--local", corpus_dir, "-o", str(out), "-q"])
    blob = (out / "report.json").read_text() + (out / "findings.csv").read_text() + (out / "report.md").read_text()
    for secret in ("Sup3rS3cret-2019!", "Join-Domain-2024!", "Backup-Pa55-2023", "Spring-Rain-4421"):
        assert secret not in blob


def test_min_severity_filters(corpus_dir, tmp_path):
    out = tmp_path / "crit"
    run(["--local", corpus_dir, "-o", str(out), "-q", "--min-severity", "critical"])
    rep = json.loads((out / "report.json").read_text())
    assert rep["findings"] and all(f["severity"] == "critical" for f in rep["findings"])


def test_quick_mode_is_subset(corpus_dir, tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    run(["--local", corpus_dir, "-o", str(a), "-q"])
    run(["--local", corpus_dir, "-o", str(b), "-q", "--mode", "quick"])
    na = len(json.loads((a / "report.json").read_text())["findings"])
    nb = len(json.loads((b / "report.json").read_text())["findings"])
    assert 0 < nb <= na
