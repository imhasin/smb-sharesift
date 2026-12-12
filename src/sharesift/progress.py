"""Live console output: streamed findings plus a one-line progress/ETA bar.

Findings go to stdout (so they can be piped/tee'd); the progress bar goes to
stderr and is only animated on a TTY. On a non-TTY a plain status line is
printed every ``plain_interval`` seconds instead.

ETA model
---------
The total amount of work is unknown while walking (directories reveal more
directories), so it is *estimated* from what has been seen so far:

* work units = directory listings + files that need reading
* from the listings completed so far we measure ``f`` (files needing a read per
  directory) and ``r`` (sub-directories per directory)
* one still-unlisted directory is expected to yield ``(1 + f) / (1 - r)``
  units in total (geometric series; ``r`` is capped at 0.95)
* remaining = queued files + pending dirs * that expectation
* ETA = remaining / throughput, throughput = units finished in the last 30 s

Early ETAs are pessimistic (shallow directories fan out the most) and
converge as the tree is explored; the bar says so by prefixing ``~``.
"""

from __future__ import annotations

import shutil
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Deque, Dict, Optional, Tuple

from scansecret_core.detectors.textutil import term_safe

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
_COL = {
    "critical": "\033[1;97;41m",
    "high": "\033[1;31m",
    "medium": "\033[33m",
    "low": "\033[36m",
    "info": "\033[2m",
}
_RESET = "\033[0m"
_DIM = "\033[2m"
_BOLD = "\033[1m"


@dataclass
class Stats:
    lock: threading.Lock = field(default_factory=threading.Lock)
    started: float = field(default_factory=time.time)
    hosts_total: int = 0
    hosts_done: int = 0
    hosts_up: int = 0
    hosts_logon_failed: int = 0
    shares_found: int = 0
    shares_readable: int = 0
    dirs_listed: int = 0
    dirs_pending: int = 0
    subdirs_found: int = 0
    files_seen: int = 0
    files_queued: int = 0  # needing a read
    files_done: int = 0
    files_flagged_by_name: int = 0
    bytes_read: int = 0
    denied: int = 0
    errors: int = 0
    findings: Dict[str, int] = field(default_factory=lambda: {s: 0 for s in SEV_ORDER})
    enum_done: bool = False
    current: str = ""
    _hist: Deque[Tuple[float, int]] = field(default_factory=lambda: deque(maxlen=400))

    def units_done(self) -> int:
        return self.dirs_listed + self.files_done

    def tick(self) -> None:
        now = time.time()
        with self.lock:
            self._hist.append((now, self.units_done()))

    def throughput(self) -> float:
        now = time.time()
        with self.lock:
            h = [(t, u) for t, u in self._hist if now - t <= 30]
            if len(h) >= 2 and h[-1][0] > h[0][0]:
                return (h[-1][1] - h[0][1]) / (h[-1][0] - h[0][0])
            el = max(now - self.started, 1e-6)
            return self.units_done() / el

    def remaining_units(self) -> float:
        with self.lock:
            listed = max(self.dirs_listed, 1)
            f = self.files_queued / listed
            r = min(self.subdirs_found / listed, 0.95)
            expect = (1 + f) / (1 - r)
            pending_files = max(self.files_queued - self.files_done, 0)
            return pending_files + self.dirs_pending * expect

    def percent(self) -> float:
        done = self.units_done()
        rem = self.remaining_units()
        if self.hosts_total and self.hosts_done < self.hosts_total and rem == 0:
            return 0.0
        tot = done + rem
        return 100.0 * done / tot if tot else 0.0

    def eta_seconds(self) -> Optional[float]:
        tp = self.throughput()
        rem = self.remaining_units()
        if tp <= 0:
            return None
        return rem / tp


def fmt_dur(s: Optional[float]) -> str:
    if s is None or s != s or s > 10 * 86400:
        return "--:--"
    s = int(s)
    h, rem = divmod(s, 3600)
    m, sec = divmod(rem, 60)
    return f"{h:d}:{m:02d}:{sec:02d}" if h else f"{m:02d}:{sec:02d}"


def fmt_bytes(n: float) -> str:
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or u == "TB":
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024
    return f"{n:.1f} TB"


class UI:
    def __init__(self, stats: Stats, quiet: bool = False, color: Optional[bool] = None, verbose: int = 0, plain_interval: float = 15.0):
        self.stats = stats
        self.quiet = quiet
        self.verbose = verbose
        self.tty = sys.stderr.isatty()
        self.color = (sys.stdout.isatty() and self.tty) if color is None else color
        self.plain_interval = plain_interval
        self._lock = threading.Lock()
        self._last_plain = 0.0
        self._bar_len = 0

    # ---- helpers
    def _c(self, sev: str, text: str) -> str:
        return f"{_COL[sev]}{text}{_RESET}" if self.color else text

    def _clear(self) -> None:
        if self.tty and self._bar_len:
            sys.stderr.write("\r\033[K")
            sys.stderr.flush()
            self._bar_len = 0

    # ---- public
    def info(self, msg: str) -> None:
        with self._lock:
            self._clear()
            print(term_safe(msg, keep="\n\t"), file=sys.stderr, flush=True)

    def warn(self, msg: str) -> None:
        self.info(f"[!] {msg}")

    def debug(self, msg: str) -> None:
        if self.verbose:
            self.info(f"[d] {msg}")

    def finding(self, f) -> None:
        if self.quiet:
            return
        with self._lock:
            self._clear()
            tag = f"{f.severity.upper():<8}"
            head = f"[{tag}{f.score:>3}]"
            loc = term_safe(f.unc + (f"!{f.member}" if f.member else "")) + (f":{f.line}" if f.line else "")
            extras = []
            if f.secret:
                extras.append(f"secret: {term_safe(f.secret)} (len {f.secret_len})")
            if f.paired_user:
                extras.append(f"user: {term_safe(f.paired_user)}")
            if f.count > 1:
                extras.append(f"{f.count} matches")
            extras.append(f"conf {int(f.confidence * 100)}%")
            print(f"{self._c(f.severity, head)} {_BOLD if self.color else ''}{f.rule_id}{_RESET if self.color else ''}  {loc}", flush=True)
            print(f"           {f.rule_name} | " + " | ".join(extras), flush=True)
            if f.snippet:
                print(f"           {_DIM if self.color else ''}> {term_safe(f.snippet[:200], keep=chr(9))}{_RESET if self.color else ''}", flush=True)
            for n in f.notes[:2]:
                print(f"           {_DIM if self.color else ''}note: {term_safe(n)}{_RESET if self.color else ''}", flush=True)

    def render(self, final: bool = False) -> None:
        if self.quiet and not final:
            return
        s = self.stats
        sev = s.findings
        pct = s.percent()
        if s.enum_done and s.dirs_pending == 0 and s.files_queued <= s.files_done:
            pct = 100.0
        elif not final:
            pct = min(pct, 99.0)
        eta = s.eta_seconds()
        el = time.time() - s.started
        bar_w = 18
        filled = int(bar_w * pct / 100)
        bar = "#" * filled + "-" * (bar_w - filled)
        findings = f"C{sev['critical']} H{sev['high']} M{sev['medium']} L{sev['low']}"
        line = (
            f"[{bar}] {pct:5.1f}%  files {s.files_done:,}/{s.files_queued:,}  dirs {s.dirs_listed:,}/{s.dirs_listed + s.dirs_pending:,}"
            f"  {fmt_bytes(s.bytes_read)}  {s.throughput():.0f}/s  hosts {s.hosts_done}/{s.hosts_total}  shares {s.shares_readable}"
            f"  findings {findings}  elapsed {fmt_dur(el)}  ETA {'~' + fmt_dur(eta) if eta is not None and not final else '--:--'}"
        )
        with self._lock:
            if self.tty:
                w = shutil.get_terminal_size((140, 20)).columns
                out = line if len(line) < w else line[: w - 1]
                sys.stderr.write("\r\033[K" + out)
                sys.stderr.flush()
                self._bar_len = len(out)
            else:
                now = time.time()
                if final or now - self._last_plain >= self.plain_interval:
                    self._last_plain = now
                    print(line, file=sys.stderr, flush=True)

    def finish(self) -> None:
        with self._lock:
            self._clear()
