from scansecret_core.detectors.rules import load_ruleset
from sharesift.selftest import run_selftests


def test_all_rule_selftests_pass():
    rs = load_ruleset()
    n, failures = run_selftests(rs)
    assert n > 100
    assert not failures, "\n".join(failures)


def test_rule_counts_and_unique_ids():
    rs = load_ruleset()
    ids = [r.id for r in rs.content]
    assert len(ids) == len(set(ids))
    assert len(rs.content) > 250
    assert len(rs.paths) > 60


def test_user_rule_overrides_and_extends(tmp_path):
    f = tmp_path / "mine.yml"
    f.write_text(
        """
content_rules:
  - id: corp.internal-token
    name: Internal token
    severity: high
    confidence: high
    keywords: [corptok_]
    regex: 'corptok_[A-Za-z0-9]{24}'
  - id: cred.password-in-prose
    disabled: true
"""
    )
    rs = load_ruleset(extra=[str(f)])
    ids = {r.id for r in rs.content}
    assert "corp.internal-token" in ids and "cred.password-in-prose" not in ids


def test_disable_glob():
    rs = load_ruleset(disable=["gl.*", "pii.*"])
    assert not any(r.id.startswith(("gl.", "pii.")) for r in rs.content)
