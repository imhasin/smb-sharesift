"""The shared cross-tool finding schema (schema_version "1.0").

The same shape is emitted, verbatim, by every one of imhasin's pentest tools
(sharesift for SMB, fs-sharesift for the local filesystem, snmp-pentest-tool
for SNMP) so findings from an SMB scan, a filesystem audit and an SNMP sweep
can be merged/diffed/fed into one pipeline without a tool-specific adapter.

This module is intentionally the *only* place this shape is defined. Before
this module existed, two tools (sharesift and snmp-pentest-tool) had each
hand-written their own copy of the same dict literal and the same
``SCHEMA_VERSION = "1.0"`` constant - a classic "divergent copy" that would
silently drift the moment one tool's schema changed and the other's didn't.
Do not rename these keys without updating every consumer.
"""

from __future__ import annotations

import json
import os
import time
from collections import defaultdict
from typing import Dict, List, Optional

SCHEMA_VERSION = "1.0"
SEVERITIES = ("critical", "high", "medium", "low", "info")


def build_finding(
    target: str,
    finding_type: str,
    severity: str,
    evidence: str,
    timestamp: str,
    description: str = "",
    recommendation: str = "",
    metadata: Optional[dict] = None,
) -> dict:
    """One finding in the shared schema.

    ``evidence`` must already be whatever the caller considers safe to show
    (masked unless the operator explicitly asked to reveal secrets, and run
    through a terminal-escape-safe formatter) - this function does not
    re-derive or loosen redaction, it just assembles the envelope.
    """
    if severity not in SEVERITIES:
        raise ValueError(f"severity must be one of {SEVERITIES}, got {severity!r}")
    return {
        "target": target,
        "finding_type": finding_type,
        "severity": severity,
        "evidence": evidence,
        "timestamp": timestamp,
        "description": description,
        "recommendation": recommendation,
        "metadata": dict(metadata or {}),
    }


def schema_doc(findings: List[dict], tool: str, tool_version: str, target: str, generated_at: str) -> dict:
    """The whole-run document for ``--json``: one JSON object matching the shared
    schema. ``findings`` is a list already built with :func:`build_finding`."""
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": tool,
        "tool_version": tool_version,
        "target": target,
        "generated_at": generated_at,
        "findings": list(findings),
    }


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _open_private(path: str, mode: str = "w"):
    """open() that creates the file 0600 (owner-only): these documents hold
    harvested secrets by design, and should never land world/group-readable."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(path, flags, 0o600)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        return os.fdopen(fd, mode, encoding="utf-8")
    except Exception:
        os.close(fd)
        raise


def write_shared_json(outdir: str, doc: dict, filename: str = "findings.schema.json") -> str:
    p = os.path.join(outdir, filename)
    with _open_private(p) as fh:
        json.dump(doc, fh, indent=2, ensure_ascii=False)
    return p


def _md_cell(s) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def findings_report_markdown(
    findings: List[dict],
    tool: str,
    target: str,
    generated_at: str,
    tags: Optional[List[str]] = None,
    group_by: str = "finding_type",
) -> str:
    """A SysReptor/Obsidian-style Markdown write-up grouped by severity, then by
    either ``rule_id``-ish ``finding_type`` (flat scanners: SNMP, filesystem) - one
    block per distinct issue with every affected target listed under it, rather
    than one bullet per occurrence."""
    groups: Dict[tuple, List[dict]] = defaultdict(list)
    for f in findings:
        groups[(f["severity"], f["finding_type"])].append(f)
    tag_list = tags if tags is not None else ["pentest", tool]
    o = [
        "---",
        f"tool: {tool}",
        f"target: {target}",
        f"generated_at: {generated_at}",
        f"tags: [{', '.join(tag_list)}]",
        "---",
        "",
        f"# {tool} findings",
        "",
        f"- Target: `{_md_cell(target)}`",
        f"- Generated: {generated_at}",
        f"- Findings: **{len(findings)}**",
        "",
    ]
    for sev in SEVERITIES:
        keys = sorted((k for k in groups if k[0] == sev), key=lambda k: k[1])
        if not keys:
            continue
        o.append(f"## {sev.capitalize()}")
        o.append("")
        for key in keys:
            items = groups[key]
            rep = items[0]
            o.append(f"### {_md_cell(rep['description'] or rep['finding_type'])} (`{rep['finding_type']}`)")
            o.append("")
            cat = rep.get("metadata", {}).get("category", "")
            o.append(f"- Severity: **{sev}**" + (f"  ·  Category: `{cat}`" if cat else "") + f"  ·  Affected locations: {len(items)}")
            if rep["recommendation"]:
                o.append(f"- Recommendation: {rep['recommendation']}")
            o.append("")
            o.append("| Target | Evidence |")
            o.append("|---|---|")
            for it in items[:200]:
                o.append(f"| `{_md_cell(it['target'])}` | `{_md_cell(it['evidence'])}` |")
            if len(items) > 200:
                o.append(f"| … | _{len(items) - 200} more - see the JSON/JSONL output_ |")
            o.append("")
    if not findings:
        o.append("_No findings._")
        o.append("")
    return "\n".join(o)


def write_findings_report(outdir: str, findings: List[dict], tool: str, target: str, generated_at: str, filename: str = "findings-report.md", **kw) -> str:
    p = os.path.join(outdir, filename)
    with _open_private(p) as fh:
        fh.write(findings_report_markdown(findings, tool, target, generated_at, **kw))
    return p
