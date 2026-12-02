"""Rule self-tests: every rule may carry ``tests: {ext, match, nomatch}``.

``sharesift --check-rules`` runs them through the real engine so a rule edit
that silently stops matching (or starts matching placeholders) is caught.
"""

from __future__ import annotations

from typing import List, Tuple

from scansecret_core.detectors.engine import Engine, EngineOptions, FileCtx
from scansecret_core.detectors.rules import RuleSet


def run_selftests(rules: RuleSet, verbose: bool = False) -> Tuple[int, List[str]]:
    eng = Engine(rules, EngineOptions(reveal=True))
    failures: List[str] = []
    n = 0
    for r in rules.content:
        t = r.tests or {}
        ext = t.get("ext", ".txt")
        ctx = FileCtx("selftest", "share", f"dir\\sample{ext}" if ext.startswith(".") else f"dir\\{ext}", 100)
        for s in t.get("match", []) or []:
            n += 1
            hit = {f.rule_id for f in eng.scan_text(ctx, s)} | {a for f in eng.scan_text(ctx, s) for a in f.also}
            if r.id not in hit:
                failures.append(f"{r.id}: expected MATCH on {s!r} (got {sorted(hit)})")
        for s in t.get("nomatch", []) or []:
            n += 1
            hit = {f.rule_id for f in eng.scan_text(ctx, s)}
            if r.id in hit:
                failures.append(f"{r.id}: expected NO match on {s!r}")
    return n, failures
