"""Output writers: streaming JSONL, final JSON, CSV, Markdown, shares inventory,
plus the opt-in shared cross-tool JSON schema (``--json``) and a SysReptor/Obsidian
style findings write-up (``--report``)."""

from __future__ import annotations

import csv
import json
import os
import threading
import time
from collections import Counter, defaultdict
from typing import Dict, List, Optional

from . import __version__
from .engine import Finding
from .progress import SEV_ORDER, fmt_bytes
from .textutil import term_safe

CSV_FIELDS = [
    "severity", "score", "confidence", "rule_id", "rule_name", "category", "host", "share", "path", "unc", "member",
    "line", "secret", "secret_len", "paired_user", "snippet", "source", "count", "also", "notes", "hint", "size", "mtime", "id",
]


def _fmt_time(t: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(t)) if t else ""


def private_dir(path: str) -> None:
    """Create the output directory owner-only (0700): reports hold harvested secrets."""
    os.makedirs(path, mode=0o700, exist_ok=True)


def open_private(path: str, mode: str = "w", **kw):
    """open() that creates the file 0600 (and tightens an existing one)."""
    flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if "a" in mode else os.O_TRUNC)
    fd = os.open(path, flags, 0o600)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        return os.fdopen(fd, mode, **kw)
    except Exception:
        os.close(fd)
        raise


class Sink:
    """Thread-safe collector; appends every finding to ``findings.jsonl`` as it arrives."""

    def __init__(self, outdir: str):
        self.outdir = outdir
        private_dir(outdir)
        self.findings: List[Finding] = []
        self._lock = threading.Lock()
        self._fh = open_private(os.path.join(outdir, "findings.jsonl"), "a", encoding="utf-8")

    def add(self, f: Finding) -> None:
        with self._lock:
            self.findings.append(f)
            self._fh.write(json.dumps(f.to_dict(), ensure_ascii=False) + "\n")
            self._fh.flush()

    def close(self) -> None:
        with self._lock:
            self._fh.close()


def sort_findings(fs: List[Finding]) -> List[Finding]:
    return sorted(fs, key=lambda f: (-f.score, f.host, f.share, f.path, f.line))


# --------------------------------------------------------------------------
# Shared cross-tool finding schema (schema_version "1.0")
#
# The same shape is emitted, verbatim, by several of imhasin's pentest tools
# so findings from an SMB scan, an SNMP sweep etc. can be merged/diffed/fed
# into one pipeline without a tool-specific adapter. Do not rename these keys
# without updating the other tools that share the schema.
# --------------------------------------------------------------------------

SCHEMA_VERSION = "1.0"


def shared_finding(f: Finding, generated_at: str) -> dict:
    """One finding in the shared schema. Reuses the engine's own redaction:
    ``f.secret`` is already masked unless ``--reveal`` was passed, and the
    snippet fallback is run through ``term_safe`` and truncated, exactly like
    the existing console/Markdown output - this does not loosen or change
    what sharesift already considers safe to print."""
    evidence = f.secret or term_safe(f.snippet[:200], keep="\t")
    target = f.unc + (f"!{f.member}" if f.member else "")
    return {
        "target": target,
        "finding_type": f.rule_id,
        "severity": f.severity,
        "evidence": evidence,
        "timestamp": generated_at,
        "description": f.rule_name,
        "recommendation": f.hint,
        "metadata": {
            "category": f.category,
            "score": f.score,
            "confidence": round(f.confidence, 2),
            "source": f.source,
            "host": f.host,
            "share": f.share,
            "path": f.path,
            "line": f.line,
            "count": f.count,
            "size": f.size,
            "mtime": _fmt_time(f.mtime),
            "paired_user": f.paired_user,
            "tags": list(f.tags),
            "also": list(f.also),
            "notes": list(f.notes),
        },
    }


def shared_schema_doc(fs: List[Finding], target: str, generated_at: str) -> dict:
    """The whole-run document for ``--json``: one JSON object matching the shared
    schema, not a stream - see ``Sink``/``findings.jsonl`` for the live stream."""
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": "sharesift",
        "tool_version": __version__,
        "target": target,
        "generated_at": generated_at,
        "findings": [shared_finding(f, generated_at) for f in fs],
    }


def write_shared_json(outdir: str, doc: dict) -> str:
    p = os.path.join(outdir, "findings.schema.json")
    with open_private(p, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, ensure_ascii=False)
    return p


def write_findings_report(outdir: str, fs: List[Finding], target: str, generated_at: str) -> str:
    """``--report``: a Markdown write-up grouped by severity then by rule (one block
    per distinct issue, every affected UNC path listed under it) rather than one
    bullet per occurrence - closer to how a SysReptor finding or an Obsidian note
    is structured than ``report.md`` (``--format md``), which stays the flat,
    per-occurrence operational report."""
    p = os.path.join(outdir, "findings-report.md")
    with open_private(p, "w", encoding="utf-8") as fh:
        fh.write(_findings_report_markdown(fs, target, generated_at))
    return p


def _findings_report_markdown(fs: List[Finding], target: str, generated_at: str) -> str:
    groups: Dict[tuple, List[Finding]] = defaultdict(list)
    for f in fs:
        groups[(f.severity, f.rule_id)].append(f)
    o = [
        "---",
        "tool: sharesift",
        f"target: {target}",
        f"generated_at: {generated_at}",
        "tags: [pentest, sharesift, smb]",
        "---",
        "",
        "# sharesift findings",
        "",
        f"- Target: `{_md_cell(target)}`",
        f"- Generated: {generated_at}",
        f"- Findings: **{len(fs)}**",
        "",
    ]
    for sev in SEV_ORDER:
        keys = sorted((k for k in groups if k[0] == sev), key=lambda k: k[1])
        if not keys:
            continue
        o.append(f"## {sev.capitalize()}")
        o.append("")
        for key in keys:
            items = groups[key]
            rep = items[0]
            o.append(f"### {_md_cell(rep.rule_name)} (`{rep.rule_id}`)")
            o.append("")
            o.append(f"- Severity: **{sev}**  ·  Category: `{rep.category}`  ·  Affected locations: {len(items)}")
            if rep.hint:
                o.append(f"- Recommendation: {term_safe(rep.hint)}")
            o.append("")
            o.append("| Target | Evidence |")
            o.append("|---|---|")
            for it in items[:200]:
                evid = it.secret or term_safe(it.snippet[:120], keep="\t")
                loc = it.unc + (f"!{it.member}" if it.member else "")
                o.append(f"| `{_md_cell(loc)}` | `{_md_cell(evid)}` |")
            if len(items) > 200:
                o.append(f"| … | _{len(items) - 200} more - see findings.jsonl_ |")
            o.append("")
    if not fs:
        o.append("_No findings._")
        o.append("")
    return "\n".join(o)


def reuse_groups(fs: List[Finding]) -> List[dict]:
    """Same secret value in more than one file => credential reuse / sprawl."""
    by: Dict[str, List[Finding]] = defaultdict(list)
    for f in fs:
        if f.secret_fp and f.category in ("credential", "token", "cloud", "key") and f.count == 1:
            by[f.secret_fp].append(f)
    out = []
    for fp, items in by.items():
        locs = {(i.unc, i.member) for i in items}
        if len(locs) >= 2:
            out.append({"secret_fp": fp, "secret": items[0].secret, "locations": sorted(f"{u}{('!' + m) if m else ''}" for u, m in locs), "rules": sorted({i.rule_id for i in items}), "paired_users": sorted({i.paired_user for i in items if i.paired_user})})
    return sorted(out, key=lambda g: -len(g["locations"]))


def write_reports(outdir: str, fs: List[Finding], shares: List[dict], meta: dict, formats=("json", "csv", "md")) -> Dict[str, str]:
    fs = sort_findings(fs)
    paths: Dict[str, str] = {}
    reuse = reuse_groups(fs)
    by_share: Dict[str, dict] = {}
    for f in fs:
        key = f"\\\\{f.host}\\{f.share}"
        d = by_share.setdefault(key, {"share": key, "findings": 0, **{s: 0 for s in SEV_ORDER}, "top_score": 0})
        d["findings"] += 1
        d[f.severity] += 1
        d["top_score"] = max(d["top_score"], f.score)
    share_summary = sorted(by_share.values(), key=lambda d: (-d["top_score"], -d["findings"]))

    if "json" in formats:
        p = os.path.join(outdir, "report.json")
        with open_private(p, "w", encoding="utf-8") as fh:
            json.dump(
                {"tool": "sharesift", "version": __version__, "meta": meta, "summary": {"total": len(fs), "by_severity": dict(Counter(f.severity for f in fs)), "by_category": dict(Counter(f.category for f in fs))},
                 "affected_shares": share_summary, "credential_reuse": reuse, "shares": shares, "findings": [f.to_dict() for f in fs]},
                fh, indent=2, ensure_ascii=False,
            )
        paths["json"] = p
    if "csv" in formats:
        p = os.path.join(outdir, "findings.csv")
        with open_private(p, "w", newline="", encoding="utf-8-sig") as fh:
            w = csv.DictWriter(fh, fieldnames=CSV_FIELDS, extrasaction="ignore")
            w.writeheader()
            for f in fs:
                d = f.to_dict()
                d["also"] = ";".join(d.get("also", []))
                d["notes"] = " | ".join(d.get("notes", []))
                d["mtime"] = _fmt_time(f.mtime)
                w.writerow({k: _csv_safe(d.get(k, "")) for k in CSV_FIELDS})
        paths["csv"] = p
        p2 = os.path.join(outdir, "shares.csv")
        with open_private(p2, "w", newline="", encoding="utf-8-sig") as fh:
            w = csv.DictWriter(fh, fieldnames=["host", "share", "type", "remark", "readable", "error", "files_scanned", "findings"], extrasaction="ignore")
            w.writeheader()
            for s in shares:
                w.writerow({k: _csv_safe(v) for k, v in s.items()})
        paths["shares"] = p2
    if "md" in formats:
        p = os.path.join(outdir, "report.md")
        with open_private(p, "w", encoding="utf-8") as fh:
            fh.write(_markdown(fs, share_summary, reuse, shares, meta))
        paths["md"] = p
    return paths


def _csv_safe(v):
    """Neutralise spreadsheet formula injection in attacker-controlled cells."""
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + v
    return v


def _md_cell(s: str) -> str:
    # report.md is often read with cat/less: escape control chars (ANSI injection)
    return term_safe(str(s).replace("|", "\\|").replace("\n", " "))


def _markdown(fs, share_summary, reuse, shares, meta) -> str:
    c = Counter(f.severity for f in fs)
    o = [f"# sharesift report", ""]
    o.append(f"- Run: {meta.get('started','')} -> {meta.get('finished','')}  ({meta.get('duration','')})")
    o.append(f"- Account: `{meta.get('account','')}`   Targets: {meta.get('targets','')}   Mode: {meta.get('mode','')}")
    o.append(f"- Scanned: {meta.get('files_scanned',0):,} files, {fmt_bytes(meta.get('bytes_read',0))}, {meta.get('dirs',0):,} directories, {meta.get('shares_readable',0)} readable shares")
    o.append(f"- Findings: **{len(fs)}**  (" + ", ".join(f"{s}: {c.get(s, 0)}" for s in SEV_ORDER) + ")")
    if not meta.get("revealed"):
        o.append("- Secrets are masked in this report. Re-run with `--reveal` to write them in clear (treat the output as sensitive).")
    o.append("")
    o.append("## Affected shares")
    o.append("")
    o.append("| Share | Findings | Critical | High | Medium | Low | Top score |")
    o.append("|---|---:|---:|---:|---:|---:|---:|")
    for d in share_summary:
        o.append(f"| `{_md_cell(d['share'])}` | {d['findings']} | {d['critical']} | {d['high']} | {d['medium']} | {d['low']} | {d['top_score']} |")
    if not share_summary:
        o.append("| _none_ | | | | | | |")
    o.append("")
    if reuse:
        o.append("## Reused secrets (same value in several places)")
        o.append("")
        for g in reuse[:30]:
            o.append(f"- `{_md_cell(g['secret'])}` x{len(g['locations'])}" + (f" (users: {_md_cell(', '.join(g['paired_users']))})" if g["paired_users"] else ""))
            for loc in g["locations"][:8]:
                o.append(f"  - `{_md_cell(loc)}`")
        o.append("")
    o.append("## Findings")
    o.append("")
    for sev in SEV_ORDER:
        items = [f for f in fs if f.severity == sev]
        if not items:
            continue
        o.append(f"### {sev.capitalize()} ({len(items)})")
        o.append("")
        for f in items:
            loc = _md_cell(f.unc + (f"!{f.member}" if f.member else ""))
            o.append(f"**{f.rule_name}** (`{f.rule_id}`, score {f.score}, confidence {int(f.confidence * 100)}%)  ")
            o.append(f"Share: `{_md_cell(chr(92) * 2 + f.host + chr(92) + f.share)}`  ")
            o.append(f"File: `{loc}`" + (f" line {f.line}" if f.line else "") + "  ")
            bits = []
            if f.secret:
                bits.append(f"secret `{_md_cell(f.secret)}` (len {f.secret_len})")
            if f.paired_user:
                bits.append(f"user `{_md_cell(f.paired_user)}`")
            if f.count > 1:
                bits.append(f"{f.count} matches in file")
            if bits:
                o.append(" · ".join(bits) + "  ")
            if f.snippet:
                o.append("```")
                o.append(term_safe(f.snippet, keep="\t").replace("```", "`\u200b``"))
                o.append("```")
            for n in f.notes:
                o.append(f"- {term_safe(n)}")
            if f.hint:
                o.append(f"- Fix: {f.hint}")
            o.append("")
    o.append("## Share inventory")
    o.append("")
    o.append("| Host | Share | Remark | Readable | Files scanned | Findings |")
    o.append("|---|---|---|---|---:|---:|")
    for s in shares:
        o.append(f"| {_md_cell(s.get('host'))} | {_md_cell(s.get('share'))} | {_md_cell(s.get('remark',''))} | {'yes' if s.get('readable') else 'no' + (' (' + _md_cell(s.get('error','')) + ')' if s.get('error') else '')} | {s.get('files_scanned',0)} | {s.get('findings',0)} |")
    o.append("")
    return "\n".join(o)
