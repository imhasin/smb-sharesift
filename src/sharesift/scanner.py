"""Orchestration: enumerate hosts and shares, walk them, read files, run the engine.

Concurrency model
-----------------
* A small pool enumerates hosts (port check -> authenticate -> list shares ->
  probe each share for read access) and seeds the work queue with share roots.
* ``--threads`` workers pull from one priority queue. Tasks are either
  "list this directory" or "read this file". The queue is ordered by how
  promising the thing is (``priority`` in paths.yml), so credential stores,
  SYSVOL scripts and config files are read first and the first findings show
  up within seconds instead of after a full crawl.
* Each worker keeps its own SMB connection per host (impacket connections are
  not thread-safe); a per-host semaphore (``--per-host``) caps concurrent
  sessions against any single file server.
* The very first authentication is done once, serially, before the rest of
  the hosts are touched: a wrong password therefore costs one failed logon,
  not one per host (account-lockout safety). Further logon failures abort the
  run after ``--max-auth-fail``.
* ``--rate-limit`` (``_RateLimiter`` below) caps file-opens/dir-listings per
  second across *all* threads combined, independent of ``--max-auth-fail``
  (which only counts rejected logons) and of ``--delay`` (a per-thread sleep
  that multiplies with ``--threads`` instead of bounding the aggregate rate).
"""

from __future__ import annotations

import fnmatch
import itertools
import queue
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence

from scansecret_core.adapters.smb import AccessDenied, AuthError, Backend, BackendError, Credentials, Entry, ShareInfo, SMBBackend
from scansecret_core.detectors.engine import Engine, FileCtx, Finding
from .progress import SEV_ORDER, UI, Stats
from .report import Sink
from scansecret_core import worker
from .targets import port_open

_ADMIN_SHARE = re.compile(r"^(?:[A-Za-z]\$|ADMIN\$)$", re.I)
_SKIP_SHARES = {"ipc$", "print$"}
_SEV_RANK = {s: i for i, s in enumerate(reversed(SEV_ORDER))}  # info=0 .. critical=4


class _Stopped(BackendError):
    """The scan is aborting; no new logons."""


class _RateLimiter:
    """Token bucket shared by every worker thread: caps SMB file-opens / directory
    listings per second so one account doesn't overwhelm a file server.

    This is deliberately one shared object, not a per-thread sleep: a per-worker
    delay (``--delay``) multiplies with ``--threads`` (16 threads each sleeping
    0.1s between ops is ~160 ops/s, not 10), while every thread drawing from this
    single bucket keeps the aggregate rate at ``per_second`` regardless of
    ``--threads``. It is independent of ``--max-auth-fail``: that guard counts
    *rejected logons* to avoid account lockout; this one paces *successful* I/O
    to avoid saturating the target.
    """

    def __init__(self, per_second: float):
        self.rate = max(per_second, 0.0)
        self._tokens = 0.0  # start empty: the rate is enforced from the very first call, no initial burst
        self._last = time.monotonic()
        self._lock = threading.Lock()

    def acquire(self, stop: Optional[threading.Event] = None) -> None:
        if self.rate <= 0:
            return
        while True:
            with self._lock:
                now = time.monotonic()
                self._tokens = min(self.rate, self._tokens + (now - self._last) * self.rate)
                self._last = now
                if self._tokens >= 1:
                    self._tokens -= 1
                    return
                wait = (1 - self._tokens) / self.rate
            # wait outside the lock so other threads can refill/take tokens meanwhile
            if stop is not None and stop.wait(min(wait, 0.5)):
                return  # scan is aborting; don't block shutdown on the limiter
            elif stop is None:
                time.sleep(min(wait, 0.5))


@dataclass
class ScanOptions:
    threads: int = 16
    procs: int = 0  # detection worker processes (0 = in-process)
    per_host: int = 8
    max_depth: int = 30
    include_admin_shares: bool = False
    shares: Sequence[str] = ()
    exclude_shares: Sequence[str] = ()
    exclude_dirs: Sequence[str] = ()
    min_severity: str = "low"
    min_confidence: float = 0.0
    max_time: int = 0
    delay: float = 0.0
    rate_limit: float = 0.0  # max file-opens/dir-listings per second, shared across all threads; 0 = unlimited
    max_auth_fail: int = 2
    timeout: int = 15
    port_check: bool = True
    port: int = 445
    port_timeout: float = 2.0


class Scanner:
    def __init__(
        self,
        hosts: List[str],
        engine: Engine,
        sink: Sink,
        ui: UI,
        stats: Stats,
        opts: ScanOptions,
        backend_factory: Callable[[str], Backend],
        engine_spec: Optional[dict] = None,
    ):
        self.hosts = hosts
        self.engine = engine
        self.sink = sink
        self.ui = ui
        self.stats = stats
        self.opts = opts
        self.factory = backend_factory
        self.q: "queue.PriorityQueue" = queue.PriorityQueue()
        self.seq = itertools.count()
        self.stop = threading.Event()
        self.abort_reason = ""
        self._out = 0
        self._out_lock = threading.Lock()
        self._tl = threading.local()
        self._sems: Dict[str, threading.Semaphore] = {}
        self._sems_lock = threading.Lock()
        self._auth_lock = threading.Lock()
        self._auth_verified = False
        self._auth_fail = 0
        self.shares: List[dict] = []
        self._share_idx: Dict[tuple, dict] = {}
        self._sh_lock = threading.Lock()
        self._min_rank = _SEV_RANK[opts.min_severity]
        self._excl_dirs = [re.compile(p, re.I) for p in opts.exclude_dirs]
        self.files_scanned_by_share: Dict[tuple, int] = {}
        self.engine_spec = engine_spec
        self._pool = None
        self._limiter = _RateLimiter(opts.rate_limit) if opts.rate_limit > 0 else None

    # ------------------------------------------------------------------ queue
    def _push(self, prio: int, kind: str, payload) -> None:
        with self._out_lock:
            self._out += 1
        self.q.put((prio, next(self.seq), kind, payload))

    def _outstanding(self) -> int:
        with self._out_lock:
            return self._out

    def _done_one(self) -> None:
        with self._out_lock:
            self._out -= 1

    # ------------------------------------------------------------------ backends
    def _sem(self, host: str) -> threading.Semaphore:
        with self._sems_lock:
            return self._sems.setdefault(host, threading.Semaphore(self.opts.per_host))

    def _backend(self, host: str) -> Backend:
        cache = self._tl.__dict__.setdefault("b", {})
        be = cache.get(host)
        if be is not None:
            return be
        try:
            be = self._login(host)
        except AuthError as e:
            if not getattr(e, "counted", False):
                self._auth_failed(e)
            raise
        cache[host] = be
        return be

    def _login(self, host: str) -> Backend:
        """Open a backend. Until one logon has succeeded, logons are serialised and a thread that
        was waiting behind a rejected logon does not try again: otherwise every queued host spends
        one bad-password attempt before the abort is noticed (two hosts = two failures even with
        --max-auth-fail 1)."""
        if self._auth_verified:
            return self.factory(host)
        with self._auth_lock:
            if self.stop.is_set():
                raise _Stopped()
            if self._auth_verified:
                return self.factory(host)
            try:
                be = self.factory(host)
            except AuthError as e:
                # record the failure (and set stop) before the next waiter gets the lock
                self._auth_failed(e)
                e.counted = True  # type: ignore[attr-defined]
                raise
            self._auth_verified = True
            return be

    def _drop_backend(self, host: str) -> None:
        cache = self._tl.__dict__.setdefault("b", {})
        be = cache.pop(host, None)
        if be:
            try:
                be.close()
            except Exception:
                pass

    def _auth_failed(self, e: AuthError) -> None:
        with self._out_lock:
            self._auth_fail += 1
            n = self._auth_fail
        self.ui.warn(f"authentication failed: {e}")
        if e.fatal or n >= self.opts.max_auth_fail or not self._auth_verified:
            self.abort_reason = (
                f"stopping: {e}. "
                + ("This account is locked/disabled; " if e.fatal else "")
                + "Not retrying against other hosts to avoid locking the account (see --max-auth-fail)."
            )
            self.stop.set()

    def _call(self, host: str, method: str, *args):
        last: Optional[Exception] = None
        for attempt in (0, 1):
            if self._limiter is not None:
                self._limiter.acquire(self.stop)
                if self.stop.is_set():
                    raise _Stopped()
            be = self._backend(host)
            try:
                r = getattr(be, method)(*args)
                if self.opts.delay:
                    time.sleep(self.opts.delay)
                return r
            except BackendError as e:
                last = e
                self._drop_backend(host)
                time.sleep(0.3)
        raise last  # type: ignore[misc]

    # ------------------------------------------------------------------ emit
    def _emit(self, f: Finding) -> None:
        if _SEV_RANK[f.severity] < self._min_rank or f.confidence < self.opts.min_confidence:
            return
        with self.stats.lock:
            self.stats.findings[f.severity] += 1
        with self._sh_lock:
            ent = self._share_idx.get((f.host, f.share))
            if ent is not None:
                ent["findings"] += 1
        self.sink.add(f)
        self.ui.finding(f)

    # ------------------------------------------------------------------ enumeration
    def _share_wanted(self, name: str) -> bool:
        low = name.lower()
        if self.opts.shares and not any(fnmatch.fnmatch(low, p.lower()) for p in self.opts.shares):
            return False
        if any(fnmatch.fnmatch(low, p.lower()) for p in self.opts.exclude_shares):
            return False
        return True

    def _enum_host(self, host: str) -> None:
        st = self.stats
        try:
            if self.stop.is_set():
                return
            if self.opts.port_check and host != "local" and not port_open(host, self.opts.port, self.opts.port_timeout):
                self.ui.debug(f"{host}: 445 closed")
                return
            with st.lock:
                st.hosts_up += 1
            be = self.factory_for_enum(host)
            if be is None:
                return
            try:
                shares = be.list_shares()
                for s in shares:
                    self._consider_share(host, be, s)
            finally:
                try:
                    be.close()
                except Exception:
                    pass
        except Exception as e:  # never let one host kill the run
            with st.lock:
                st.errors += 1
            self.ui.debug(f"{host}: {type(e).__name__}: {e}")
        finally:
            with st.lock:
                st.hosts_done += 1

    def factory_for_enum(self, host: str) -> Optional[Backend]:
        try:
            return self._login(host)
        except _Stopped:
            return None
        except AuthError as e:
            if not getattr(e, "counted", False):
                self._auth_failed(e)
            return None
        except BackendError as e:
            # 445 answered but the session could not be set up (Kerberos error, SPN/ticket problem,
            # SMB dialect refused ...). Say so without -v, or a one-host scan ends with only "1 errors".
            with self.stats.lock:
                self.stats.errors += 1
                self.stats.hosts_logon_failed += 1
                n = self.stats.hosts_logon_failed
            if n <= 5:
                self.ui.warn(f"cannot open an SMB session: {e}" + (" (further host failures only with -v)" if n == 5 else ""))
            else:
                self.ui.debug(f"{host}: {e}")
            return None

    def _consider_share(self, host: str, be: Backend, s: ShareInfo) -> None:
        st = self.stats
        rec = {"host": host, "share": s.name, "type": s.kind, "remark": s.remark, "readable": False, "error": "", "files_scanned": 0, "findings": 0}
        low = s.name.lower()
        if s.kind in ("ipc", "printer") or low in _SKIP_SHARES:
            return
        with st.lock:
            st.shares_found += 1
        admin = bool(_ADMIN_SHARE.match(s.name))
        if not admin and not self._share_wanted(s.name):
            rec["error"] = "excluded"
            with self._sh_lock:
                self.shares.append(rec)
            return
        info = be.probe(s.name)
        rec["readable"], rec["error"] = info.readable, info.error
        with self._sh_lock:
            self.shares.append(rec)
            self._share_idx[(host, s.name)] = rec
        if not info.readable:
            return
        with st.lock:
            st.shares_readable += 1
        ctx = FileCtx(host, s.name, "")
        if admin:
            f = self.engine._make_finding(
                ctx, "share.admin-share-readable", f"Administrative share {s.name} is readable", "access", "high", 0.95, "share",
                notes=["The account can read an administrative share, i.e. it is (or is equivalent to) a local administrator on this host."],
                hint="Remove the account from local Administrators; review who needs file-level access to this host.",
            )
            self._emit(f)
            if not self.opts.include_admin_shares:
                rec["error"] = "admin share (not walked; use --include-admin-shares)"
                return
        with st.lock:
            st.dirs_pending += 1
        self._push(5 if low in ("sysvol", "netlogon") else 15, "dir", (host, s.name, "", 0))

    # ------------------------------------------------------------------ workers
    def _worker(self) -> None:
        while not self.stop.is_set():
            try:
                prio, seq, kind, payload = self.q.get(timeout=0.2)
            except queue.Empty:
                if self._enum_finished and self._outstanding() == 0:
                    return
                continue
            host = payload[0] if kind == "dir" else payload[0].host
            sem = self._sem(host)
            if not sem.acquire(timeout=0.3):
                self.q.put((prio, seq, kind, payload))
                continue
            try:
                if self.stop.is_set():
                    pass
                elif kind == "dir":
                    self._do_dir(*payload)
                else:
                    self._do_file(*payload)
            except Exception as e:
                with self.stats.lock:
                    self.stats.errors += 1
                self.ui.debug(f"worker error on {payload!r}: {type(e).__name__}: {e}")
            finally:
                sem.release()
                self._done_one()

    def _do_dir(self, host: str, share: str, path: str, depth: int) -> None:
        st = self.stats
        try:
            try:
                entries = self._call(host, "list_dir", share, path)
            except AccessDenied:
                with st.lock:
                    st.denied += 1
                return
            except FileNotFoundError:
                return
            except (BackendError, AuthError):
                with st.lock:
                    st.errors += 1
                return
        finally:
            with st.lock:
                st.dirs_pending -= 1
                st.dirs_listed += 1
                st.current = f"\\\\{host}\\{share}\\{path}"
        engine = self.engine
        subdirs = 0
        for e in entries:
            if self.stop.is_set():
                return
            rel = f"{path}\\{e.name}" if path else e.name
            if e.is_dir:
                if e.reparse or depth + 1 > self.opts.max_depth:
                    continue
                if engine.dir_discarded(rel) or any(x.search(rel) for x in self._excl_dirs):
                    continue
                if _looks_like_loop(rel):
                    continue
                hi = bool(engine.rules.allow.high_signal_paths.search("\\" + rel))
                with st.lock:
                    st.dirs_pending += 1
                    st.subdirs_found += 1
                self._push(8 if hi else 15, "dir", (host, share, rel, depth + 1))
                subdirs += 1
                continue
            ctx = FileCtx(host, share, rel, e.size, e.mtime)
            d = engine.classify_path(ctx)
            if d.discard:
                continue
            with st.lock:
                st.files_seen += 1
            wants_read = (d.scan and e.size > 0) or d.needs_head or d.needs_full
            if d.flags and not wants_read:
                for f in engine.path_findings(ctx, d):
                    self._emit(f)
                with st.lock:
                    st.files_flagged_by_name += 1
                continue
            if wants_read:
                with st.lock:
                    st.files_queued += 1
                self._push(d.priority * 10 + 5, "file", (ctx, d))
            elif d.flags:
                for f in engine.path_findings(ctx, d):
                    self._emit(f)

    def _do_file(self, ctx: FileCtx, d) -> None:
        st = self.stats
        engine = self.engine
        try:
            if d.scan and ctx.size > 0:
                limit = min(ctx.size, d.max_size) if ctx.size else d.max_size
            elif d.needs_full:
                limit = min(ctx.size, 2_000_000)
            elif d.needs_head:
                limit = 64
            else:
                limit = 0
            data = b""
            denied = False
            if limit:
                try:
                    data = self._call(ctx.host, "read", ctx.share, ctx.path, limit)
                except AccessDenied:
                    denied = True
                    with st.lock:
                        st.denied += 1
                except FileNotFoundError:
                    return
                except (BackendError, AuthError):
                    with st.lock:
                        st.errors += 1
                    return
            with st.lock:
                st.bytes_read += len(data)
            head = data[:64] if data else None
            full_ok = d.needs_full and len(data) == ctx.size
            findings = self._detect(ctx, data, head, full_ok)
            for f in findings:
                self._emit(f)
        finally:
            with st.lock:
                st.files_done += 1
            with self._sh_lock:
                ent = self._share_idx.get((ctx.host, ctx.share))
                if ent is not None:
                    ent["files_scanned"] += 1

    def _detect(self, ctx: FileCtx, data: bytes, head, full_ok: bool) -> List[Finding]:
        """CPU-bound part: runs in the process pool when there is one."""
        if self._pool is not None:
            try:
                return self._pool.submit(worker.detect, ctx, data, head, full_ok).result()
            except Exception as e:  # BrokenProcessPool etc.: degrade to in-process
                self.ui.debug(f"process pool failed ({type(e).__name__}); scanning in-process")
                self._pool = None
        return worker.run(self.engine, ctx, data, head, full_ok)

    # ------------------------------------------------------------------ run
    _enum_finished = False

    def run(self) -> None:
        st = self.stats
        st.hosts_total = len(self.hosts)
        deadline = time.time() + self.opts.max_time if self.opts.max_time else None
        if self.engine_spec and self.opts.procs > 0:
            import multiprocessing as mp
            from concurrent.futures import ProcessPoolExecutor

            self._pool = ProcessPoolExecutor(
                max_workers=self.opts.procs, mp_context=mp.get_context("spawn"),
                initializer=worker.init, initargs=(self.engine_spec["load"], self.engine_spec["opts"]),
            )
        workers = [threading.Thread(target=self._worker, daemon=True, name=f"w{i}") for i in range(self.opts.threads)]
        for w in workers:
            w.start()
        n_enum = max(1, min(len(self.hosts), 32, self.opts.threads * 2))
        pool = ThreadPoolExecutor(max_workers=n_enum, thread_name_prefix="enum")
        futs = [pool.submit(self._enum_host, h) for h in self.hosts]

        def enum_waiter():
            for f in futs:
                try:
                    f.result()
                except Exception:
                    pass
            st.enum_done = True
            self._enum_finished = True

        threading.Thread(target=enum_waiter, daemon=True).start()
        try:
            while True:
                st.tick()
                self.ui.render()
                if self._enum_finished and self._outstanding() == 0:
                    break
                if self.stop.is_set():
                    break
                if deadline and time.time() > deadline:
                    self.abort_reason = f"stopped: --max-time of {self.opts.max_time}s reached; reports contain partial results."
                    self.stop.set()
                    break
                time.sleep(0.25)
        except KeyboardInterrupt:
            self.abort_reason = "interrupted (Ctrl-C); reports contain partial results."
            self.stop.set()
        finally:
            self.stop.set()
            pool.shutdown(wait=False, cancel_futures=True)
            if self._pool is not None:
                self._pool.shutdown(wait=False, cancel_futures=True)
            for w in workers:
                w.join(timeout=3)
            for be in list(self._tl.__dict__.get("b", {}).values()):
                try:
                    be.close()
                except Exception:
                    pass


def _looks_like_loop(rel: str) -> bool:
    """Catch junction loops that slip past the reparse-point check."""
    parts = [p.lower() for p in rel.split("\\")]
    if len(parts) > 12:
        from collections import Counter

        if Counter(parts).most_common(1)[0][1] >= 4:
            return True
    return False
