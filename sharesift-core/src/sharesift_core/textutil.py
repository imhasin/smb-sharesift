"""Small string helpers shared by the engine: entropy, masking, charset checks."""

from __future__ import annotations

import math
import re
from collections import Counter

HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
B64_RE = re.compile(r"^[A-Za-z0-9+/_\-]+={0,2}$")
UUID_RE = re.compile(
    r"^\{?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}?$"
)


def shannon(s: str) -> float:
    """Shannon entropy in bits per character."""
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())


def char_classes(s: str) -> int:
    """Number of distinct character classes (lower, upper, digit, symbol)."""
    return (
        any(c.islower() for c in s)
        + any(c.isupper() for c in s)
        + any(c.isdigit() for c in s)
        + any(not c.isalnum() for c in s)
    )


def is_hex(s: str) -> bool:
    return bool(HEX_RE.match(s))


def is_base64ish(s: str) -> bool:
    return bool(B64_RE.match(s))


def is_uuid(s: str) -> bool:
    return bool(UUID_RE.match(s))


def mostly_repeating(s: str) -> bool:
    """True for 'aaaaaaaa', 'abababab', '12121212', 'xxxx-xxxx-xxxx'."""
    t = re.sub(r"[-_\s.*#x]", "", s.lower())
    if len(t) < 4:
        return True
    if len(set(t)) <= 2 and len(t) >= 6:
        return True
    return False


def is_sequential(s: str) -> bool:
    """'12345678', 'abcdefgh', '87654321'."""
    t = s.lower()
    if len(t) < 6 or not t.isalnum():
        return False
    diffs = {ord(b) - ord(a) for a, b in zip(t, t[1:])}
    return diffs <= {1} or diffs <= {-1}


def mask(secret: str, reveal: bool = False) -> str:
    """Partially hide a secret for reports: 'Su***********!! (len 14)'."""
    if reveal:
        return secret
    n = len(secret)
    if n <= 4:
        return "*" * n
    if n <= 8:
        return secret[:1] + "*" * (n - 2) + secret[-1:]
    return secret[:2] + "*" * min(n - 4, 12) + secret[-2:]


_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def term_safe(s, keep: str = "") -> str:
    """Make attacker-controlled text (file names, snippets, secrets) safe to print.

    Every C0/C1 control character (ESC, BEL, CR, 8-bit CSI ...) is shown as a
    visible ``\\xNN`` escape instead of being sent to the terminal, so a planted
    file can't inject ANSI/OSC sequences into the operator's terminal or hide
    part of a line. Ordinary text is returned unchanged.
    """
    s = "" if s is None else str(s)
    if not _CTRL_RE.search(s):
        return s
    return _CTRL_RE.sub(lambda m: m.group(0) if m.group(0) in keep else "\\x%02x" % ord(m.group(0)), s)


_HOST_RE = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,252})$|^\[?[0-9A-Fa-f:.]+\]?$")


def valid_hostname(h: str) -> bool:
    """DNS name / IPv4 / IPv6 literal with nothing else in it."""
    return bool(h) and len(h) <= 253 and bool(_HOST_RE.match(h))
