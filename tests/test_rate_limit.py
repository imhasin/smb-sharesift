"""--rate-limit: a token bucket shared by every worker thread, independent of the
--max-auth-fail lockout guard (a different mechanism entirely - rejected-logon
counting vs file-I/O pacing). Keep these fast: small N, short timeouts."""

import threading
import time

import pytest

from scansecret_core.adapters.smb import Backend, Entry, ShareInfo
from scansecret_core.detectors.engine import Engine, EngineOptions
from sharesift.progress import UI, Stats
from sharesift.report import Sink
from scansecret_core.detectors.rules import load_ruleset
from sharesift.scanner import ScanOptions, Scanner, _RateLimiter


def test_unlimited_is_effectively_free():
    rl = _RateLimiter(0.0)
    stop = threading.Event()
    t0 = time.monotonic()
    for _ in range(5000):
        rl.acquire(stop)
    assert time.monotonic() - t0 < 0.5


def test_rate_limiter_paces_sequential_calls():
    rl = _RateLimiter(10.0)  # 10/s, starts empty: no initial burst
    stop = threading.Event()
    t0 = time.monotonic()
    for _ in range(11):  # ~1.0s of throttled pacing
        rl.acquire(stop)
    elapsed = time.monotonic() - t0
    assert 0.8 <= elapsed <= 1.6, elapsed


def test_rate_limiter_shared_across_threads_not_multiplied():
    """The limiter is one shared object: N threads hammering it must not yield N times
    the configured rate (a per-worker sleep would do exactly that)."""
    rl = _RateLimiter(20.0)
    stop = threading.Event()
    calls = []
    lock = threading.Lock()

    def worker():
        for _ in range(10):
            rl.acquire(stop)
            with lock:
                calls.append(time.monotonic())

    threads = [threading.Thread(target=worker) for _ in range(4)]
    t0 = time.monotonic()
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)
    elapsed = time.monotonic() - t0
    # 40 calls at a shared 20/s should take ~2s, not ~0.5s (4x threads / rate)
    assert len(calls) == 40
    assert elapsed >= 1.5, elapsed


def test_rate_limiter_stop_event_cuts_the_wait_short():
    rl = _RateLimiter(1.0)  # 1/s: without the stop event this would block ~1s
    stop = threading.Event()
    stop.set()
    t0 = time.monotonic()
    rl.acquire(stop)  # first call always waits for a token; stop must not be ignored
    assert time.monotonic() - t0 < 0.2


class _ThrottleBackend(Backend):
    """A few in-memory files; records the wall-clock time of every list_dir/read call
    so the test can measure the aggregate rate actually applied by the scanner."""

    def __init__(self, host: str, calls: list, lock: threading.Lock, n_files: int = 5):
        self.host = host
        self._calls = calls
        self._lock = lock
        self._n = n_files

    def list_shares(self):
        return [ShareInfo("share", kind="disk")]

    def probe(self, share):
        return ShareInfo(share, readable=True)

    def list_dir(self, share, path):
        with self._lock:
            self._calls.append(time.monotonic())
        if path:
            return []
        return [Entry(f"f{i}.txt", False, 20, 0.0) for i in range(self._n)]

    def read(self, share, path, limit, offset=0):
        with self._lock:
            self._calls.append(time.monotonic())
        return b"hello world, nothing secret here\n"

    def close(self):
        pass


def _run_scan(tmp_path, rate_limit, n_files=5, threads=4):
    calls: list = []
    lock = threading.Lock()
    stats = Stats()
    ui = UI(stats, quiet=True, color=False)
    opts = ScanOptions(threads=threads, port_check=False, rate_limit=rate_limit)
    sink = Sink(str(tmp_path))
    sc = Scanner(
        ["10.0.0.1"], Engine(load_ruleset(), EngineOptions()), sink, ui, stats, opts,
        lambda host: _ThrottleBackend(host, calls, lock, n_files),
    )
    t0 = time.monotonic()
    sc.run()
    elapsed = time.monotonic() - t0
    sink.close()
    return elapsed, calls


def test_scanner_wires_rate_limit_into_the_file_walk(tmp_path):
    """1 list_dir + 5 reads = 6 throttled operations; at 10/s that is >= ~0.5s,
    where an unthrottled run of the same fake backend finishes near-instantly."""
    elapsed_limited, calls = _run_scan(tmp_path, rate_limit=10.0, n_files=5)
    assert len(calls) == 6
    assert elapsed_limited >= 0.4, elapsed_limited

    elapsed_unlimited, calls2 = _run_scan(tmp_path, rate_limit=0.0, n_files=5)
    assert len(calls2) == 6
    assert elapsed_unlimited < elapsed_limited
    assert elapsed_unlimited < 0.3, elapsed_unlimited


def test_rate_limit_does_not_disable_the_auth_lockout_guard(tmp_path):
    """--rate-limit and --max-auth-fail are independent mechanisms: throttling reads
    must not weaken or bypass the existing rejected-logon guard."""
    from scansecret_core.adapters.smb import AuthError

    def factory(host):
        raise AuthError(f"{host}: STATUS_LOGON_FAILURE")

    stats = Stats()
    ui = UI(stats, quiet=True, color=False)
    opts = ScanOptions(threads=4, port_check=False, rate_limit=1000.0, max_auth_fail=1)
    sc = Scanner([f"10.0.0.{i}" for i in range(1, 6)], Engine(load_ruleset(), EngineOptions()), Sink(str(tmp_path)), ui, stats, opts, factory)
    sc.run()
    assert sc.abort_reason.startswith("stopping")
