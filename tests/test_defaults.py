"""Pin the CLI defaults: full analysis by default, flags only narrow; heavy/intrusive stays opt-in."""
import json

from sharesift.cli import build_parser, main


def _args(*a):
    return build_parser().parse_args(["--local", "x", *a])


def test_analysis_defaults_are_deepest():
    a = _args()
    assert a.mode == "deep"
    assert a.min_severity == "info"
    assert a.no_deep_entropy is False
    assert a.min_confidence == 0.0
    assert a.no_pii is False and a.no_vendor_rules is False


def test_load_and_intrusive_options_stay_opt_in():
    a = _args()
    assert a.scan_binaries is False
    assert a.include_admin_shares is False
    assert a.max_auth_fail == 2


def test_narrowing_flags_parse():
    a = _args("--mode", "quick", "--min-severity", "high", "--no-deep-entropy", "--no-pii")
    assert (a.mode, a.min_severity, a.no_deep_entropy, a.no_pii) == ("quick", "high", True, True)


def _rules(corpus_dir, tmp_path, *extra):
    out = tmp_path / "o"
    assert main(["--local", corpus_dir, "-o", str(out), "-q", *extra]) == 0
    rep = json.loads((out / "report.json").read_text())
    return {f["rule_id"] for f in rep["findings"]}, rep


def test_no_deep_entropy_disables_free_floating(corpus_dir, tmp_path):
    with_e, _ = _rules(corpus_dir, tmp_path)
    without, _ = _rules(corpus_dir, tmp_path / "b", "--no-deep-entropy")
    assert "entropy.free-floating" not in without
    assert without <= with_e


def test_min_severity_narrows(corpus_dir, tmp_path):
    _, rep = _rules(corpus_dir, tmp_path, "--min-severity", "high")
    assert rep["findings"] and all(f["severity"] in ("high", "critical") for f in rep["findings"])
