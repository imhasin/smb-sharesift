"""Regression guard on the benchmark corpora (bench/): detection quality must not silently drop.

Builds both labeled corpora into a temp dir, scans them with the in-process CLI, and checks
per-file precision/recall against the ground-truth manifests. Thresholds sit a little under the
current scores so a rule change that costs real recall or adds noise fails the build.
"""
import json
import os
import sys

import pytest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "bench"))
sys.path.insert(0, ROOT)

import make_corpus  # noqa: E402
import make_holdout  # noqa: E402
import run_bench  # noqa: E402
from sharesift.cli import main  # noqa: E402


def _scan(root, out):
    assert main(["--local", root, "-o", out, "-q", "--no-color"]) == 0
    hits = {}
    with open(os.path.join(out, "findings.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            d = json.loads(line)
            hits.setdefault(run_bench.norm(d["path"], root), []).append(d["rule_id"])
    return hits


# max_fp_files is 3 (was 2): the default mode is now deep, which enables entropy.free-floating, and that
# rule flags 1 extra clean file per corpus (public certs, known_hosts, session-id lists). Recall is unchanged.
@pytest.mark.parametrize("name,mod,min_recall,max_fp_files", [("dev", make_corpus, 0.97, 3), ("holdout", make_holdout, 0.90, 3)])
def test_corpus_scores(tmp_path, name, mod, min_recall, max_fp_files):
    root = str(tmp_path / name)
    manifest = str(tmp_path / f"{name}.manifest.json")
    os.makedirs(root)
    c = make_corpus.Corpus(root, make_corpus.Gen(1337 if name == "dev" else 4242))
    mod.positives(c)
    mod.negatives(c)
    json.dump(c.m, open(manifest, "w"))
    r = run_bench.score(_scan(root, str(tmp_path / "out")), c.m)
    assert r["recall"] >= min_recall, f"missed: {r['missed']}"
    assert r["fp"] <= max_fp_files, f"false positives: {r['false_positives']}"
