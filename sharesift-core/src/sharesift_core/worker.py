"""Process-pool side of detection.

Reading files is I/O bound (threads are perfect); regex/entropy/extraction work is
CPU bound and would serialise on the GIL. The scanner therefore ships the bytes
it has read to a small pool of worker *processes*, each holding its own compiled
copy of the rule set, and gets the findings back.
"""

from __future__ import annotations

from typing import List, Optional

from .engine import Engine, EngineOptions, FileCtx, Finding
from .rules import load_ruleset

_ENGINE: Optional[Engine] = None


def init(load_kwargs: dict, opts: EngineOptions) -> None:
    global _ENGINE
    _ENGINE = Engine(load_ruleset(**load_kwargs), opts)


def detect(ctx: FileCtx, data: bytes, head: Optional[bytes], full_ok: bool) -> List[Finding]:
    return run(_ENGINE, ctx, data, head, full_ok)  # type: ignore[arg-type]


def run(eng: Engine, ctx: FileCtx, data: bytes, head: Optional[bytes], full_ok: bool) -> List[Finding]:
    d = eng.classify_path(ctx)
    out: List[Finding] = []
    if d.flags:
        out += eng.path_findings(ctx, d, head=head, full=data if (d.needs_full and full_ok) else None)
    if d.scan and data:
        out += eng.scan_bytes(ctx, data, d)
    return out
