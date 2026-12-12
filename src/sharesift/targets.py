"""Target parsing: host, hostname, CIDR, ``a.b.c.d-e`` ranges, or a file of them."""

from __future__ import annotations

import ipaddress
import os
import re
import socket
from concurrent.futures import ThreadPoolExecutor
from typing import Iterable, Iterator, List, Optional

_RANGE = re.compile(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})-(\d{1,3})$")


def expand(spec: str) -> List[str]:
    spec = spec.strip()
    if not spec or spec.startswith("#"):
        return []
    m = _RANGE.match(spec)
    if m:
        lo, hi = int(m.group(2)), int(m.group(3))
        return [f"{m.group(1)}{i}" for i in range(lo, min(hi, 255) + 1)]
    if "/" in spec:
        try:
            net = ipaddress.ip_network(spec, strict=False)
        except ValueError:
            return [spec]
        hosts = list(net.hosts()) if net.num_addresses > 2 else list(net)
        return [str(h) for h in hosts]
    return [spec]


def load_targets(specs: Iterable[str], target_files: Iterable[str] = ()) -> List[str]:
    out: List[str] = []
    seen = set()

    def add(items: Iterable[str]) -> None:
        for t in items:
            if t not in seen:
                seen.add(t)
                out.append(t)

    for s in specs:
        for part in re.split(r"[,\s]+", s):
            if os.path.isfile(part):
                with open(part, encoding="utf-8", errors="replace") as fh:
                    for ln in fh:
                        add(expand(ln.split("#", 1)[0]))
            else:
                add(expand(part))
    for f in target_files:
        with open(f, encoding="utf-8", errors="replace") as fh:
            for ln in fh:
                add(expand(ln.split("#", 1)[0]))
    return out


def port_open(host: str, port: int = 445, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False
