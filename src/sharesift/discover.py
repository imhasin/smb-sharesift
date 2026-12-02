"""Find every machine in the domain to audit: LDAP query for computer accounts.

``sharesift -u jdoe -d corp.local --discover`` binds to a domain controller with the
same credentials as the SMB scan, pages through all enabled ``computer`` objects and
hands their DNS names to the scanner, which then lists and walks every share on each.

    LDAP (paged, 1000/page)     -> computer objects
      -> drop disabled accounts (userAccountControl bit 2)
      -> drop machines that have not logged on for --stale-days (decommissioned;
         lastLogonTimestamp is replicated, so it is accurate to ~14 days)
      -> optional OS regex (--os-filter 'Server')
      -> dNSHostName (fallback: name + domain suffix)

Transport is isolated behind :class:`LdapSource` so the filtering logic is unit-tested
with canned entries; the impacket implementation is :class:`ImpacketLdap`. It tries
LDAPS first and falls back to LDAP with signing, because DCs that enforce LDAP signing
or channel binding refuse a plain simple/NTLM bind.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Optional, Protocol

from scansecret_core.detectors.textutil import valid_hostname

# Microsoft FILETIME: 100 ns ticks since 1601-01-01
_EPOCH_DIFF = 11644473600
UF_ACCOUNTDISABLE = 0x2
UF_SERVER_TRUST = 0x2000  # domain controller

COMPUTER_ATTRS = ["name", "dNSHostName", "operatingSystem", "lastLogonTimestamp", "userAccountControl", "distinguishedName"]
# enabled computer accounts only: objectCategory is indexed, the bit test is the standard disabled-account filter
ENABLED_COMPUTERS = "(&(objectCategory=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"


class DiscoveryError(Exception):
    pass


@dataclass
class Computer:
    name: str
    host: str  # what the scanner connects to
    os: str = ""
    last_logon: float = 0.0  # unix time, 0 = never / unknown
    is_dc: bool = False
    dn: str = ""

    def age_days(self, now: Optional[float] = None) -> Optional[float]:
        if not self.last_logon:
            return None
        return ((now or time.time()) - self.last_logon) / 86400.0


class LdapSource(Protocol):
    def computers(self) -> Iterable[Dict[str, str]]:
        """Yield one dict per computer object with the attributes in COMPUTER_ATTRS."""


def base_dn(domain: str) -> str:
    """corp.local -> DC=corp,DC=local"""
    parts = [p for p in domain.strip(".").split(".") if p]
    if not parts:
        raise DiscoveryError("a domain (-d corp.local) or --base-dn is needed to find the computer objects")
    return ",".join(f"DC={p}" for p in parts)


def filetime_to_unix(v: str) -> float:
    try:
        n = int(v)
    except (TypeError, ValueError):
        return 0.0
    if n <= 0 or n >= 0x7FFFFFFFFFFFFFFF:
        return 0.0
    return n / 10_000_000 - _EPOCH_DIFF


def parse_entry(e: Dict[str, str], domain: str) -> Optional[Computer]:
    """One LDAP entry -> Computer (None when it has no usable name)."""
    name = (e.get("name") or "").strip()
    dns = (e.get("dNSHostName") or "").strip().rstrip(".")
    if not name and not dns:
        return None
    # dNSHostName/name are writable by whoever owns the computer object: refuse
    # anything that isn't a plain hostname (control chars, spaces, UNC/URL bits)
    if dns and not valid_hostname(dns):
        dns = ""
    if name and not valid_hostname(name):
        name = ""
    if not name and not dns:
        return None
    host = dns or (f"{name}.{domain}" if domain and name else name)
    try:
        uac = int(e.get("userAccountControl") or 0)
    except ValueError:
        uac = 0
    if uac & UF_ACCOUNTDISABLE:
        return None  # belt and braces: the LDAP filter already excludes these
    return Computer(
        name=name or dns.split(".")[0],
        host=host.lower(),
        os=(e.get("operatingSystem") or "").strip(),
        last_logon=filetime_to_unix(e.get("lastLogonTimestamp", "")),
        is_dc=bool(uac & UF_SERVER_TRUST),
        dn=e.get("distinguishedName", ""),
    )


def in_domain(host: str, domain: str) -> bool:
    """True when `host` is a DNS name inside `domain` (corp.local covers fs01.corp.local and a.b.corp.local).

    This is the scope guard for discovery: dNSHostName is an attribute that a computer-account
    owner can set, so a planted value like ``attacker.example.net`` must never become a scan target.
    """
    d = domain.strip(".").lower()
    h = host.strip(".").lower()
    return bool(d) and h.endswith("." + d) and len(h) > len(d) + 1


def filter_computers(
    comps: Iterable[Computer],
    stale_days: int = 90,
    os_filter: Optional[str] = None,
    exclude: Optional[str] = None,
    now: Optional[float] = None,
) -> List[Computer]:
    """Drop stale / non-matching machines, de-duplicate by host, keep a stable order."""
    os_rx = re.compile(os_filter, re.I) if os_filter else None
    ex_rx = re.compile(exclude, re.I) if exclude else None
    seen, out = set(), []
    for c in comps:
        if c.host in seen:
            continue
        age = c.age_days(now)
        if stale_days and age is not None and age > stale_days:
            continue
        if os_rx and not os_rx.search(c.os or ""):
            continue
        if ex_rx and ex_rx.search(c.host):
            continue
        seen.add(c.host)
        out.append(c)
    out.sort(key=lambda c: (not c.is_dc, c.host))  # domain controllers first: SYSVOL/NETLOGON are the richest shares
    return out


def discover(source: LdapSource, domain: str, allow_foreign: bool = False, rejected: Optional[List[str]] = None, **filters) -> List[Computer]:
    """Computers of `domain` only. Out-of-domain hostnames are dropped (and appended to `rejected`)
    unless `allow_foreign` is set."""
    comps = []
    for e in source.computers():
        c = parse_entry(e, domain)
        if not c:
            continue
        if not allow_foreign and not in_domain(c.host, domain):
            if rejected is not None:
                rejected.append(c.host)
            continue
        comps.append(c)
    if not comps:
        extra = f"; {len(rejected)} computer(s) were skipped because their hostname is outside {domain}" if rejected else ""
        raise DiscoveryError("LDAP answered but returned no usable computer objects (wrong --base-dn, or the account cannot read them)" + extra)
    return filter_computers(comps, **filters)


# ---------------------------------------------------------------------------------------------
class ImpacketLdap:
    """LDAP transport on impacket. ``scheme`` is auto | ldaps | ldap."""

    def __init__(self, dc: str, domain: str, username: str, password: str = "", lmhash: str = "", nthash: str = "",
                 kerberos: bool = False, aes_key: str = "", base: str = "", scheme: str = "auto", timeout: float = 15.0,
                 log: Callable[[str], None] = lambda s: None):
        self.dc, self.domain, self.username = dc, domain, username
        self.password, self.lm, self.nt = password, lmhash, nthash
        self.kerberos, self.aes_key = kerberos, aes_key
        self.base = base or base_dn(domain)
        self.scheme, self.timeout, self.log = scheme, timeout, log

    def _connect(self, scheme: str):
        from impacket.ldap import ldap as il

        conn = il.LDAPConnection(f"{scheme}://{self.dc}", self.base, self.dc if not _is_ip(self.dc) else None)
        if self.kerberos:
            conn.kerberosLogin(self.username, self.password, self.domain, self.lm, self.nt, self.aes_key, kdcHost=self.dc)
        else:
            conn.login(self.username, self.password, self.domain, self.lm, self.nt)
        return conn

    def computers(self) -> Iterable[Dict[str, str]]:
        from impacket.ldap import ldapasn1 as asn1

        errors: List[str] = []
        schemes = ["ldaps", "ldap"] if self.scheme == "auto" else [self.scheme]
        for scheme in schemes:
            try:
                conn = self._connect(scheme)
            except Exception as e:  # noqa: BLE001 - impacket raises many types
                errors.append(f"{scheme}: {type(e).__name__}: {e}")
                if _bad_credentials(e):
                    # the password/hash/ticket itself was rejected: another transport would only
                    # spend one more bad-password attempt against the lockout threshold
                    raise DiscoveryError(f"LDAP bind rejected the credentials ({scheme}): {e}") from e
                self.log(f"LDAP bind over {scheme} failed ({type(e).__name__}); trying next transport")
                continue
            out: List[Dict[str, str]] = []

            def on_entry(item) -> None:
                if not isinstance(item, asn1.SearchResultEntry):
                    return  # referral
                rec: Dict[str, str] = {"distinguishedName": str(item["objectName"])}
                for att in item["attributes"]:
                    vals = att["vals"]
                    if len(vals):
                        rec[str(att["type"])] = str(vals[0])
                out.append(rec)

            try:
                paged = asn1.SimplePagedResultsControl(size=1000)
                conn.search(searchFilter=ENABLED_COMPUTERS, attributes=COMPUTER_ATTRS, searchControls=[paged], perRecordCallback=on_entry)
            except Exception as e:  # noqa: BLE001
                # a size/time limit still hands back what was read so far
                if not out:
                    errors.append(f"{scheme} search: {type(e).__name__}: {e}")
                    continue
            return out
        raise DiscoveryError("LDAP discovery failed - " + "; ".join(errors))


# AD bind error sub-codes (the "data XXX" field) and Kerberos errors that mean the secret or the
# account is bad, as opposed to a transport/signing problem worth retrying on the other scheme
_BAD_CRED_MARKERS = (
    "invalidCredentials", "data 52e", "data 775", "data 533", "data 701", "data 532", "data 773",
    "KDC_ERR_PREAUTH_FAILED", "KDC_ERR_CLIENT_REVOKED", "KDC_ERR_C_PRINCIPAL_UNKNOWN", "KDC_ERR_KEY_EXPIRED",
    "STATUS_LOGON_FAILURE", "STATUS_ACCOUNT_LOCKED_OUT", "STATUS_ACCOUNT_DISABLED",
)


def _bad_credentials(e: BaseException) -> bool:
    msg = str(e)
    return any(m in msg for m in _BAD_CRED_MARKERS)


def _is_ip(s: str) -> bool:
    return bool(re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", s)) or ":" in s
