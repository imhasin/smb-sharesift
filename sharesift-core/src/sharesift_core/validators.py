"""Value validators.

A rule can name validators in its ``validators:`` list. A validator receives
the captured secret (and the whole match) and answers with a ``Verdict``:

* ``keep``       - False drops the finding outright (e.g. a card number that
                   fails Luhn, a JWT whose header isn't JSON).
* ``conf``       - added to the finding's confidence (positive = more sure).
* ``note``       - short human-readable explanation added to the finding.
* ``severity``   - optionally override the rule's severity (an *encrypted*
                   private key is far less severe than an unencrypted one).
* ``secret``     - optionally replace the displayed secret (GPP cpassword is
                   shown as the decrypted password, not the base64 blob).

Checksum validators (GitHub/npm tokens, Luhn, IBAN mod-97) are what turn a
"looks like a token" regex hit into "is structurally a real token" - the
same trick gitleaks/trufflehog use, applied here to cut false positives.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import zlib
from dataclasses import dataclass
from typing import Callable, Dict, Optional

from .textutil import is_uuid, mostly_repeating


@dataclass
class Verdict:
    keep: bool = True
    conf: float = 0.0
    note: Optional[str] = None
    severity: Optional[str] = None
    secret: Optional[str] = None


OK = Verdict()
DROP = Verdict(keep=False)

Validator = Callable[[str, str], Verdict]
REGISTRY: Dict[str, Validator] = {}


def validator(name: str):
    def deco(fn: Validator) -> Validator:
        REGISTRY[name] = fn
        return fn

    return deco


# --------------------------------------------------------------------------
# Generic helpers
# --------------------------------------------------------------------------

_B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def _b62(n: int, width: int) -> str:
    out = ""
    while n:
        n, r = divmod(n, 62)
        out = _B62[r] + out
    return out.rjust(width, "0")


def _b64d(s: str) -> Optional[bytes]:
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None


# --------------------------------------------------------------------------
# Token-format validators
# --------------------------------------------------------------------------


@validator("github_token")
def github_token(secret: str, match: str) -> Verdict:
    """ghp_/gho_/ghu_/ghs_/ghr_: 30 random chars + 6-char base62 CRC32."""
    m = re.match(r"^gh[pousr]_([A-Za-z0-9]{36})$", secret)
    if not m:
        return OK
    body = m.group(1)
    if _b62(zlib.crc32(body[:30].encode()) & 0xFFFFFFFF, 6) == body[30:]:
        return Verdict(conf=0.12, note="GitHub token checksum is valid")
    return Verdict(conf=-0.1, note="GitHub token checksum does not match (likely fake/test)")


@validator("npm_token")
def npm_token(secret: str, match: str) -> Verdict:
    m = re.match(r"^npm_([A-Za-z0-9]{36})$", secret)
    if not m:
        return OK
    body = m.group(1)
    if _b62(zlib.crc32(body[:30].encode()) & 0xFFFFFFFF, 6) == body[30:]:
        return Verdict(conf=0.12, note="npm token checksum is valid")
    return Verdict(conf=-0.1)


@validator("jwt")
def jwt(secret: str, match: str) -> Verdict:
    parts = secret.split(".")
    if len(parts) != 3:
        return DROP
    head = _b64d(parts[0])
    body = _b64d(parts[1])
    try:
        h = json.loads(head or b"")
        p = json.loads(body or b"")
    except ValueError:
        return DROP
    if not isinstance(h, dict) or "alg" not in h:
        return DROP
    note = f"JWT alg={h.get('alg')}"
    if isinstance(p, dict):
        for k in ("sub", "email", "upn", "preferred_username", "unique_name"):
            if k in p:
                note += f" {k}={p[k]}"
                break
        if str(h.get("alg", "")).lower() == "none":
            note += " (unsigned)"
    sev = None
    if isinstance(p, dict) and "exp" in p:
        import time

        try:
            if float(p["exp"]) < time.time():
                note += " [expired]"
                return Verdict(conf=-0.1, note=note, severity="low")
        except (TypeError, ValueError):
            pass
    return Verdict(conf=0.1, note=note, severity=sev)


@validator("aws_key_id")
def aws_key_id(secret: str, match: str) -> Verdict:
    if len(secret) != 20 or not re.match(r"^(AKIA|ASIA|AGPA|AIDA|AIPA|ANPA|ANVA|AROA|A3T[A-Z0-9])", secret):
        return OK
    if secret.endswith("EXAMPLE"):
        return DROP  # AWS documentation sample key
    if secret.startswith("ASIA"):
        return Verdict(note="temporary (STS) key id - needs session token to use", severity="medium")
    return OK


@validator("azure_storage_key")
def azure_storage_key(secret: str, match: str) -> Verdict:
    raw = _b64d(secret)
    if raw is not None and len(raw) == 64:
        return Verdict(conf=0.1)
    return DROP


@validator("not_uuid")
def not_uuid(secret: str, match: str) -> Verdict:
    return DROP if is_uuid(secret.strip("{}")) else OK


@validator("not_repeating")
def not_repeating(secret: str, match: str) -> Verdict:
    return DROP if mostly_repeating(secret) else OK


# --------------------------------------------------------------------------
# Private keys
# --------------------------------------------------------------------------


def _openssh_key_is_encrypted(pem: str) -> Optional[bool]:
    body = "".join(
        ln for ln in pem.splitlines() if ln and not ln.startswith("-----")
    )
    raw = _b64d(body)
    if not raw or not raw.startswith(b"openssh-key-v1\x00"):
        return None
    off = len(b"openssh-key-v1\x00")
    try:
        ln = int.from_bytes(raw[off : off + 4], "big")
        cipher = raw[off + 4 : off + 4 + ln]
    except Exception:
        return None
    return cipher != b"none"


@validator("private_key")
def private_key(secret: str, match: str) -> Verdict:
    """Classify a PEM/OpenSSH/PuTTY private key as encrypted or not.

    An unencrypted key is directly usable (critical); a passphrase-protected
    one still deserves a finding (it is offline-crackable) but ranks lower.
    """
    text = match.replace("\\n", "\n").replace("\\r", "")
    if "BEGIN ENCRYPTED PRIVATE KEY" in text or "Proc-Type: 4,ENCRYPTED" in text:
        return Verdict(conf=0.05, severity="medium", note="private key is passphrase-protected (crackable offline)")
    if "BEGIN OPENSSH PRIVATE KEY" in text:
        enc = _openssh_key_is_encrypted(text)
        if enc is True:
            return Verdict(conf=0.05, severity="medium", note="OpenSSH private key is passphrase-protected")
        if enc is False:
            return Verdict(conf=0.1, note="UNENCRYPTED OpenSSH private key - usable as-is")
    if "BEGIN PGP PRIVATE KEY" in text:
        return Verdict(conf=0.0, note="PGP private key block (may be passphrase-protected)", severity="high")
    body = "".join(ln for ln in text.splitlines() if ln and not ln.startswith("-----") and ":" not in ln)
    if len(body) < 60:
        # BEGIN/END header with no real body: docs, regex rules, scanner configs.
        return Verdict(keep=False)
    return Verdict(conf=0.1, note="unencrypted private key - usable as-is")


# --------------------------------------------------------------------------
# AD-specific: Group Policy Preferences cpassword
# --------------------------------------------------------------------------

# Microsoft published this AES-256 key in MS-GPPREF; every GPP cpassword in
# SYSVOL is decryptable by any authenticated domain user (MS14-025).
_GPP_KEY = bytes.fromhex("4e9906e8fcb66cc9faf49310620ffee8f496e806cc057990209b09a433b66c1b")


def gpp_decrypt(cpassword: str) -> Optional[str]:
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError:  # pragma: no cover
        return None
    raw = _b64d(cpassword)
    if not raw or len(raw) % 16:
        return None
    try:
        dec = Cipher(algorithms.AES(_GPP_KEY), modes.CBC(b"\x00" * 16)).decryptor()
        pt = dec.update(raw) + dec.finalize()
        pt = pt[: -pt[-1]] if 0 < pt[-1] <= 16 else pt
        return pt.decode("utf-16-le")
    except Exception:
        return None


@validator("gpp_cpassword")
def gpp_cpassword(secret: str, match: str) -> Verdict:
    pw = gpp_decrypt(secret)
    if pw is None:
        return Verdict(conf=-0.2, note="cpassword present but did not decrypt cleanly")
    return Verdict(
        conf=0.2,
        secret=pw,
        note="GPP cpassword decrypted with Microsoft's published AES key (MS14-025)",
    )


@validator("putty_key")
def putty_key(secret: str, match: str) -> Verdict:
    if re.search(r"Encryption:\s*none", match):
        return Verdict(conf=0.03, note="UNENCRYPTED PuTTY private key - usable as-is")
    return Verdict(severity="medium", note="PuTTY key is passphrase-protected (crackable offline)")


@validator("unattend_password")
def unattend_password(secret: str, match: str) -> Verdict:
    """Unattend.xml stores passwords as plaintext or base64(UTF-16LE(pw + 'Password'))."""
    if re.search(r"<PlainText>\s*false", match, re.I):
        raw = _b64d(secret)
        if raw:
            try:
                txt = raw.decode("utf-16-le")
            except UnicodeDecodeError:
                return Verdict(conf=-0.2, note="password is base64-encoded in the answer file")
            for suffix in ("AdministratorPassword", "Password"):
                if txt.endswith(suffix):
                    txt = txt[: -len(suffix)]
                    break
            if txt:
                return Verdict(conf=0.05, secret=txt, note="answer-file password was base64-obfuscated, not encrypted")
        return Verdict(conf=-0.2)
    return OK


# --------------------------------------------------------------------------
# Credentials embedded in encodings
# --------------------------------------------------------------------------


@validator("basic_auth_b64")
def basic_auth_b64(secret: str, match: str) -> Verdict:
    raw = _b64d(secret)
    if not raw:
        return DROP
    try:
        txt = raw.decode("utf-8")
    except UnicodeDecodeError:
        return DROP
    if ":" not in txt or not txt.isprintable():
        return DROP
    user, _, pw = txt.partition(":")
    if not user or len(pw) < 3 or user.lower() in {"user", "username"}:
        return DROP
    return Verdict(conf=0.1, secret=pw, note=f"Basic auth header decodes to user '{user}'")


@validator("url_creds")
def url_creds(secret: str, match: str) -> Verdict:
    """scheme://user:password@host - drop obvious placeholders."""
    low = secret.lower()
    if low in {"password", "pass", "pwd", "secret", "xxx", "xxxx", "****", "changeme", "yourpassword"}:
        return DROP
    if re.match(r"^[\$%{<\[]", secret) or "{" in secret or "}" in secret:
        return DROP
    if mostly_repeating(secret):
        return DROP
    return OK


# --------------------------------------------------------------------------
# Hashes / dumps
# --------------------------------------------------------------------------

_EMPTY_NT = "31d6cfe0d16ae931b73c59d7e0c089c0"
_EMPTY_LM = "aad3b435b51404eeaad3b435b51404ee"


@validator("ntlm_pair")
def ntlm_pair(secret: str, match: str) -> Verdict:
    m = re.search(r"([0-9a-fA-F]{32}):([0-9a-fA-F]{32})", match)
    if not m:
        return OK
    lm, nt = m.group(1).lower(), m.group(2).lower()
    if nt == _EMPTY_NT:
        return Verdict(conf=-0.1, note="NT hash of the empty password", severity="low")
    if lm == nt and lm == "0" * 32:
        return DROP
    return OK


# --------------------------------------------------------------------------
# Sensitive-data (PII) validators
# --------------------------------------------------------------------------


def luhn(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


_CC_PREFIX = re.compile(
    r"^(4\d{12}(\d{3}(\d{3})?)?"  # Visa
    r"|5[1-5]\d{14}|2(2[2-9]\d|[3-6]\d\d|7[01]\d|720)\d{12}"  # Mastercard
    r"|3[47]\d{13}"  # Amex
    r"|6(011|5\d\d|4[4-9]\d)\d{12}"  # Discover
    r"|35(2[89]|[3-8]\d)\d{12}"  # JCB
    r"|3(0[0-5]|[68]\d)\d{11}"  # Diners
    r"|62\d{14,17})$"  # UnionPay
)


@validator("credit_card")
def credit_card(secret: str, match: str) -> Verdict:
    digits = re.sub(r"\D", "", secret)
    if not 13 <= len(digits) <= 19 or not luhn(digits) or not _CC_PREFIX.match(digits):
        return DROP
    if len(set(digits)) <= 2:
        return DROP
    return Verdict(conf=0.1)


@validator("ssn")
def ssn(secret: str, match: str) -> Verdict:
    d = re.sub(r"\D", "", secret)
    if len(d) != 9:
        return DROP
    area, grp, ser = int(d[:3]), int(d[3:5]), int(d[5:])
    if area in (0, 666) or area >= 900 or grp == 0 or ser == 0:
        return DROP
    if d in {"078051120", "219099999", "123456789"}:
        return DROP
    return OK


_IBAN_LEN = {
    "AL": 28, "AD": 24, "AT": 20, "AZ": 28, "BH": 22, "BE": 16, "BA": 20, "BR": 29, "BG": 22,
    "CR": 22, "HR": 21, "CY": 28, "CZ": 24, "DK": 18, "DO": 28, "EE": 20, "FO": 18, "FI": 18,
    "FR": 27, "GE": 22, "DE": 22, "GI": 23, "GR": 27, "GL": 18, "GT": 28, "HU": 28, "IS": 26,
    "IE": 22, "IL": 23, "IT": 27, "JO": 30, "KZ": 20, "XK": 20, "KW": 30, "LV": 21, "LB": 28,
    "LI": 21, "LT": 20, "LU": 20, "MK": 19, "MT": 31, "MR": 27, "MU": 30, "MD": 24, "MC": 27,
    "ME": 22, "NL": 18, "NO": 15, "PK": 24, "PS": 29, "PL": 28, "PT": 25, "QA": 29, "RO": 24,
    "SM": 27, "SA": 24, "RS": 22, "SK": 24, "SI": 19, "ES": 24, "SE": 24, "CH": 21, "TN": 24,
    "TR": 26, "AE": 23, "GB": 22, "VG": 24,
}


@validator("iban")
def iban(secret: str, match: str) -> Verdict:
    s = re.sub(r"\s", "", secret).upper()
    if _IBAN_LEN.get(s[:2]) != len(s):
        return DROP
    rearranged = s[4:] + s[:4]
    num = "".join(str(int(c, 36)) for c in rearranged)
    return OK if int(num) % 97 == 1 else DROP


@validator("aba_routing")
def aba_routing(secret: str, match: str) -> Verdict:
    """US ABA routing transit number: 3-7-1 weighted checksum and a real Federal Reserve prefix."""
    d = re.sub(r"\D", "", secret)
    if len(d) != 9:
        return DROP
    n = [int(c) for c in d]
    if (3 * (n[0] + n[3] + n[6]) + 7 * (n[1] + n[4] + n[7]) + (n[2] + n[5] + n[8])) % 10 != 0:
        return DROP
    p = int(d[:2])
    if not (p <= 12 or 21 <= p <= 32 or 61 <= p <= 72 or p == 80):
        return DROP
    if len(set(d)) <= 2:
        return DROP
    return OK


_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58check(s: str) -> Optional[bytes]:
    n = 0
    for c in s:
        i = _B58.find(c)
        if i < 0:
            return None
        n = n * 58 + i
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    raw = b"\x00" * (len(s) - len(s.lstrip("1"))) + raw
    if len(raw) < 5:
        return None
    import hashlib

    if hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()[:4] != raw[-4:]:
        return None
    return raw[:-4]


@validator("btc_wif")
def btc_wif(secret: str, match: str) -> Verdict:
    """Bitcoin wallet-import-format private key: base58check, version 0x80, 32 or 33 payload bytes."""
    raw = _b58check(secret)
    if raw is None or raw[0] != 0x80 or len(raw) not in (33, 34):
        return DROP
    return OK


_BIP39: Optional[set] = None


def _bip39_words() -> set:
    global _BIP39
    if _BIP39 is None:
        import importlib.resources as ir

        try:
            _BIP39 = set(ir.files("sharesift_core").joinpath("data/bip39_english.txt").read_text().split())
        except Exception:
            _BIP39 = set()
    return _BIP39


@validator("bip39_phrase")
def bip39_phrase(secret: str, match: str) -> Verdict:
    """12/15/18/21/24 consecutive BIP-39 words that are not one word repeated."""
    words = secret.lower().split()
    wl = _bip39_words()
    if len(words) not in (12, 15, 18, 21, 24) or not wl or any(w not in wl for w in words):
        return DROP
    if len(set(words)) < len(words) // 2:
        return DROP
    return OK


@validator("credit_card_track")
def credit_card_track(secret: str, match: str) -> Verdict:
    d = re.sub(r"\D", "", secret)
    return Verdict(conf=0.1) if 13 <= len(d) <= 19 and luhn(d) else DROP


@validator("xprv")
def xprv(secret: str, match: str) -> Verdict:
    raw = _b58check(secret)
    return OK if raw is not None and len(raw) == 78 else DROP


@validator("us_ein")
def us_ein(secret: str, match: str) -> Verdict:
    """EIN: two-digit prefix must be an IRS-assigned campus prefix."""
    d = re.sub(r"\D", "", secret)
    if len(d) != 9 or len(set(d)) <= 2:
        return DROP
    bad = {7, 8, 9, 17, 18, 19, 28, 29, 49, 69, 70, 78, 79, 89, 96, 97}
    return DROP if int(d[:2]) in bad or int(d[:2]) == 0 else OK


@validator("uk_nino")
def uk_nino(secret: str, match: str) -> Verdict:
    s = re.sub(r"\s", "", secret).upper()
    if s[:2] in {"BG", "GB", "NK", "KN", "TN", "NT", "ZZ"}:
        return DROP
    return OK


def run_validators(names, secret: str, match: str) -> Verdict:
    """Fold several validators into one verdict (first drop wins)."""
    agg = Verdict()
    for n in names:
        fn = REGISTRY.get(n)
        if fn is None:
            raise ValueError(f"unknown validator '{n}'")
        v = fn(secret, match)
        if not v.keep:
            return v
        agg.conf += v.conf
        if v.note:
            agg.note = f"{agg.note}; {v.note}" if agg.note else v.note
        agg.severity = v.severity or agg.severity
        agg.secret = v.secret or agg.secret
    return agg
