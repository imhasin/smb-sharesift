#!/usr/bin/env python3
"""Score secret scanners against the labeled corpus from make_corpus.py.

    python bench/make_corpus.py /tmp/corpus
    python bench/run_bench.py /tmp/corpus --label after \\
        --tools sharesift gitleaks betterleaks trufflehog detect-secrets snaffler \\
        --snaffler-rules Snaffler/Snaffler/SnaffRules/DefaultRules

Scoring is per file, because the tools disagree on what a "finding" is: a file is
*flagged* when the tool reports at least one hit in it. Against the manifest:

  recall     flagged secret files / secret files        (all, plus content-detectable only)
  precision  flagged secret files / flagged files
  FP files   clean files that got flagged               (the analyst-noise number)
  findings   raw hit count, and hits landing in clean files

Results go to RESULTS_DIR/<label>.json so two runs (e.g. before/after a rule change)
can be put side by side with `--compare before.json after.json`.

Tool binaries are looked up on PATH; override with --bin NAME=PATH.
Snaffler is replayed from its own rule TOMLs (see snaffler_replay.py).
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))

GROUPS = {
    "financial": {"card", "iban", "ssn", "payroll", "bank-account", "crypto-seed", "crypto-key", "tax-id", "mnpi"},
    "api-key": {"aws-key", "github-token", "slack-token", "stripe-key", "google-key", "sendgrid-key", "twilio", "openai-key",
                "npm-token", "jwt", "azure-storage", "kube-token", "docker-auth", "pypi-token", "oauth-secret",
                "private-key", "terraform", "ci-secret", "framework-secret", "yaml-secret"},
}


def group_of(entry):
    if entry["path_only"]:
        return "path-only"
    for g, cs in GROUPS.items():
        if entry["cls"] in cs:
            return g
    if entry["cls"].endswith(("-token", "-key", "-secret")):
        return "api-key"
    return "password"


def norm(p, root):
    p = p.replace("\\", "/")
    root = root.rstrip("/") + "/"
    if p.startswith(root):
        p = p[len(root):]
    return p.lstrip("./") if p.startswith("./") else p.lstrip("/")


# --- adapters: each returns (set(flagged relpaths), total_findings, per_file_hits dict) ----------------------
def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def a_gitleaks(root, bin_, extra=()):
    with tempfile.TemporaryDirectory() as td:
        rep = os.path.join(td, "r.json")
        run([bin_, "dir", root, "--no-banner", "-f", "json", "-r", rep, "--exit-code", "0", *extra])
        data = json.load(open(rep)) if os.path.exists(rep) else []
    hits = {}
    for d in data or []:
        hits.setdefault(norm(d["File"], root), []).append(d["RuleID"])
    return hits


def a_trufflehog(root, bin_):
    r = run([bin_, "filesystem", root, "--json", "--no-verification", "--no-update"])
    hits = {}
    for line in r.stdout.splitlines():
        try:
            d = json.loads(line)
            f = d["SourceMetadata"]["Data"]["Filesystem"]["file"]
        except (ValueError, KeyError):
            continue
        hits.setdefault(norm(f, root), []).append(d.get("DetectorName", "?"))
    return hits


def a_detect_secrets(root, bin_):
    r = run([bin_, "scan", "--all-files", "."], cwd=root)
    res = json.loads(r.stdout).get("results", {})
    return {norm(k, root): [x["type"] for x in v] for k, v in res.items()}


def a_snaffler(root, rules):
    sys.path.insert(0, HERE)
    import snaffler_replay
    hits = {}
    for d in snaffler_replay.scan(root, rules):
        hits.setdefault(d["path"], []).append(d["rule"])
    return hits


def a_sharesift(root, bin_, extra=()):
    with tempfile.TemporaryDirectory() as td:
        run([bin_, "--local", root, "-o", td, "-q", "--no-color", *extra])
        hits = {}
        fp = os.path.join(td, "findings.jsonl")
        if os.path.exists(fp):
            for line in open(fp):
                d = json.loads(line)
                hits.setdefault(norm(d["path"], root), []).append(d["rule_id"])
    return hits


def run_tool(name, root, a):
    b = lambda n, d=None: a.bin.get(n) or shutil.which(d or n) or d or n  # noqa: E731
    if name == "sharesift":
        return a_sharesift(root, a.bin.get("sharesift", "sharesift"))
    if name == "sharesift-high":
        return a_sharesift(root, a.bin.get("sharesift", "sharesift"), ("--min-severity", "high"))
    if name == "gitleaks":
        return a_gitleaks(root, b("gitleaks"))
    if name == "betterleaks":
        return a_gitleaks(root, b("betterleaks"))
    if name == "trufflehog":
        return a_trufflehog(root, b("trufflehog"))
    if name == "detect-secrets":
        return a_detect_secrets(root, b("detect-secrets"))
    if name == "snaffler":
        if not a.snaffler_rules:
            raise SystemExit("--snaffler-rules is required for the snaffler replay")
        return a_snaffler(root, a.snaffler_rules)
    raise SystemExit(f"unknown tool {name}")


# --- scoring ---------------------------------------------------------------------------------------------------
def score(hits, manifest):
    flagged = {p for p in hits if p in manifest}
    sec = {p for p, m in manifest.items() if m["label"] == "secret"}
    cln = set(manifest) - sec
    cont = {p for p in sec if not manifest[p]["path_only"]}
    tp, fp = flagged & sec, flagged & cln
    prec = len(tp) / len(flagged) if flagged else 0.0
    rec = len(tp) / len(sec)
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    groups = {}
    for g in ("password", "api-key", "financial", "path-only"):
        members = {p for p in sec if group_of(manifest[p]) == g}
        groups[g] = [len(members & flagged), len(members)]
    return {
        "tp": len(tp), "fn": len(sec - flagged), "fp": len(fp), "tn": len(cln - fp),
        "precision": round(prec, 3), "recall": round(rec, 3), "f1": round(f1, 3),
        "recall_content": round(len(tp & cont) / len(cont), 3),
        "findings": sum(len(v) for v in hits.values()),
        "findings_in_clean": sum(len(v) for p, v in hits.items() if p in cln),
        "groups": groups,
        "missed": sorted(sec - flagged),
        "false_positives": sorted(fp),
    }


def table(results, manifest_counts):
    rows = ["| Tool | Precision | Recall | F1 | Recall (content only) | Clean files flagged | Findings | Seconds |",
            "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for n, r in results.items():
        rows.append(f"| {n} | {r['precision']:.2f} | {r['recall']:.2f} | {r['f1']:.2f} | {r['recall_content']:.2f} | "
                    f"{r['fp']} / {manifest_counts[1]} | {r['findings']} | {r['seconds']:.1f} |")
    rows += ["", "Recall by class (files caught / files planted):", "",
             "| Tool | Passwords | API keys & tokens | Financial | Name/format only |", "|---|---:|---:|---:|---:|"]
    for n, r in results.items():
        g = r["groups"]
        rows.append(f"| {n} | " + " | ".join(f"{g[k][0]}/{g[k][1]}" for k in ("password", "api-key", "financial", "path-only")) + " |")
    return "\n".join(rows)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("corpus", nargs="?")
    ap.add_argument("--manifest", help="default: CORPUS.manifest.json")
    ap.add_argument("--tools", nargs="+", default=["sharesift", "gitleaks", "betterleaks", "trufflehog", "detect-secrets", "snaffler"])
    ap.add_argument("--label", default="run")
    ap.add_argument("--results-dir", default=os.path.join(HERE, "results"))
    ap.add_argument("--bin", action="append", default=[], metavar="NAME=PATH", help="override a binary location")
    ap.add_argument("--snaffler-rules")
    ap.add_argument("--compare", nargs=2, metavar=("BEFORE.json", "AFTER.json"))
    ap.add_argument("--noise", action="store_true",
                    help="CORPUS is real, unlabeled code: report flagged files / findings only (all hits are candidates for review)")
    a = ap.parse_args()
    a.bin = dict(x.split("=", 1) for x in a.bin)

    if a.compare:
        b, c = (json.load(open(f)) for f in a.compare)
        print(f"\n### {b['label']}\n\n{table(b['tools'], b['counts'])}\n\n### {c['label']}\n\n{table(c['tools'], c['counts'])}")
        return

    root = os.path.abspath(a.corpus)
    if a.noise:
        nfiles = sum(len(f) for _, _, f in os.walk(root))
        rows = ["| Tool | Files scanned | Files flagged | Findings | Flagged per 1,000 files | Seconds |", "|---|---:|---:|---:|---:|---:|"]
        res = {}
        for t in a.tools:
            t0 = time.time()
            try:
                hits = run_tool(t, root, a)
            except FileNotFoundError as e:
                print(f"skip {t}: {e}", file=sys.stderr)
                continue
            secs = time.time() - t0
            n = sum(len(v) for v in hits.values())
            res[t] = {"flagged": sorted(hits), "findings": n, "rules": sorted({r for v in hits.values() for r in v}), "seconds": round(secs, 2)}
            rows.append(f"| {t} | {nfiles} | {len(hits)} | {n} | {1000 * len(hits) / nfiles:.1f} | {secs:.1f} |")
        os.makedirs(a.results_dir, exist_ok=True)
        json.dump({"label": a.label, "files": nfiles, "tools": res}, open(os.path.join(a.results_dir, f"{a.label}.json"), "w"), indent=1)
        print("\n".join(rows))
        return
    manifest = json.load(open(a.manifest or root.rstrip("/") + ".manifest.json"))
    counts = (sum(m["label"] == "secret" for m in manifest.values()), sum(m["label"] == "clean" for m in manifest.values()))
    results = {}
    for t in a.tools:
        t0 = time.time()
        try:
            hits = run_tool(t, root, a)
        except FileNotFoundError as e:
            print(f"skip {t}: {e}", file=sys.stderr)
            continue
        secs = time.time() - t0
        results[t] = score(hits, manifest) | {"seconds": round(secs, 2)}
        r = results[t]
        print(f"{t:16s} P={r['precision']:.2f} R={r['recall']:.2f} F1={r['f1']:.2f} FPfiles={r['fp']} findings={r['findings']} {secs:.1f}s", file=sys.stderr)
    os.makedirs(a.results_dir, exist_ok=True)
    out = os.path.join(a.results_dir, f"{a.label}.json")
    json.dump({"label": a.label, "counts": counts, "tools": results}, open(out, "w"), indent=1)
    print(f"\n{counts[0]} files with secrets, {counts[1]} clean files\n\n{table(results, counts)}\n\nsaved {out}")


if __name__ == "__main__":
    main()
