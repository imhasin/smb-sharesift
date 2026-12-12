"""LDAP computer discovery: filtering logic and the impacket transport against canned LDAP entries.

No domain controller is involved. What is NOT covered here is a real bind/search against
Active Directory; see the README for that caveat.
"""
import time

import pytest

from sharesift import discover as d

NOW = 1_800_000_000.0


def ft(days_ago):
    """FILETIME for `days_ago` before NOW."""
    return str(int((NOW - days_ago * 86400 + d._EPOCH_DIFF) * 10_000_000))


def entry(name, dns=None, os="Windows Server 2019 Standard", days=1, uac=4096 + 0x20000):
    e = {"name": name, "operatingSystem": os, "userAccountControl": str(uac), "distinguishedName": f"CN={name},OU=X,DC=corp,DC=local"}
    if dns is not False:
        e["dNSHostName"] = dns or f"{name.lower()}.corp.local"
    if days is not None:
        e["lastLogonTimestamp"] = ft(days)
    return e


class Fake:
    def __init__(self, entries):
        self.entries = entries

    def computers(self):
        return self.entries


def test_base_dn():
    assert d.base_dn("corp.local") == "DC=corp,DC=local"
    assert d.base_dn("a.b.example.com.") == "DC=a,DC=b,DC=example,DC=com"
    with pytest.raises(d.DiscoveryError):
        d.base_dn("")


def test_filetime():
    assert d.filetime_to_unix(ft(0)) == pytest.approx(NOW, abs=1)
    assert d.filetime_to_unix("0") == 0.0
    assert d.filetime_to_unix("9223372036854775807") == 0.0  # "never"
    assert d.filetime_to_unix("garbage") == 0.0


def test_parse_entry_fallbacks():
    c = d.parse_entry(entry("FS01", dns=False), "corp.local")
    assert c.host == "fs01.corp.local"  # no dNSHostName -> name + domain
    assert d.parse_entry({}, "corp.local") is None
    assert d.parse_entry(entry("OLD", uac=4098), "corp.local") is None  # disabled bit


def test_discover_filters_and_orders():
    src = Fake([
        entry("FS01"),
        entry("DC01", uac=0x2000 + 0x20000),                 # domain controller
        entry("STALE", days=400),                            # not seen for >90 days
        entry("WS-001", os="Windows 11 Enterprise"),
        entry("FS01", dns="FS01.corp.local."),               # duplicate (case + trailing dot)
        entry("NEVER", days=None),                           # pre-staged, never logged on: kept, port check decides
    ])
    got = d.discover(src, "corp.local", stale_days=90, now=NOW)
    assert [c.host for c in got] == ["dc01.corp.local", "fs01.corp.local", "never.corp.local", "ws-001.corp.local"]
    assert got[0].is_dc
    assert [c.host for c in d.discover(src, "corp.local", stale_days=90, os_filter="Server", now=NOW)] == [
        "dc01.corp.local", "fs01.corp.local", "never.corp.local"]
    assert "stale.corp.local" in [c.host for c in d.discover(src, "corp.local", stale_days=0, now=NOW)]
    assert "ws-001.corp.local" not in [c.host for c in d.discover(src, "corp.local", exclude=r"^ws-", now=NOW)]


def test_discover_empty_is_an_error():
    with pytest.raises(d.DiscoveryError):
        d.discover(Fake([]), "corp.local")


def test_ldap_filter_is_enabled_computers_only():
    assert "objectCategory=computer" in d.ENABLED_COMPUTERS
    assert "1.2.840.113556.1.4.803:=2" in d.ENABLED_COMPUTERS  # ACCOUNTDISABLE bit
    assert "lastLogonTimestamp" in d.COMPUTER_ATTRS


def _entry(asn1, dn, attrs):
    e = asn1.SearchResultEntry()
    e["objectName"] = dn
    for k, v in attrs.items():
        pa = asn1.PartialAttribute()
        pa["type"] = k
        pa["vals"].append(v)
        e["attributes"].append(pa)
    return e


def test_impacket_transport_falls_back_to_ldap_and_parses(monkeypatch):
    from impacket.ldap import ldapasn1 as asn1

    calls = []

    class FakeConn:
        def search(self, searchFilter=None, attributes=None, searchControls=None, perRecordCallback=None, **kw):
            assert searchFilter == d.ENABLED_COMPUTERS
            assert searchControls and str(searchControls[0]["controlType"]) == "1.2.840.113556.1.4.319"  # paged results
            perRecordCallback(_entry(asn1, "CN=FS02,OU=S,DC=corp,DC=local", {"name": "FS02", "dNSHostName": "fs02.corp.local", "userAccountControl": "4096"}))
            perRecordCallback(asn1.SearchResultReference())  # referrals are skipped, not fatal

    src = d.ImpacketLdap("10.0.0.5", "corp.local", "jdoe", "pw")

    def connect(scheme):
        calls.append(scheme)
        if scheme == "ldaps":
            raise OSError("connection refused")
        return FakeConn()

    monkeypatch.setattr(src, "_connect", connect)
    got = d.discover(src, "corp.local", stale_days=0)
    assert calls == ["ldaps", "ldap"]
    assert [c.host for c in got] == ["fs02.corp.local"]


def test_impacket_transport_reports_both_failures(monkeypatch):
    src = d.ImpacketLdap("dc", "corp.local", "jdoe", "pw")
    monkeypatch.setattr(src, "_connect", lambda s: (_ for _ in ()).throw(RuntimeError(f"{s} down")))
    with pytest.raises(d.DiscoveryError) as ei:
        list(src.computers())
    assert "ldaps" in str(ei.value) and "ldap:" in str(ei.value)


def test_in_domain():
    assert d.in_domain("fs01.corp.local", "corp.local")
    assert d.in_domain("A.B.CORP.LOCAL.", "corp.local")
    assert not d.in_domain("corp.local", "corp.local")
    assert not d.in_domain("fs01.evil.example", "corp.local")
    assert not d.in_domain("fs01.corp.local.evil.example", "corp.local")
    assert not d.in_domain("notcorp.local", "corp.local")
    assert not d.in_domain("fs01.corp.local", "")


def test_foreign_dnshostname_is_dropped_by_default():
    src = Fake([entry("FS01"), entry("EVIL", dns="evil.attacker.example"), entry("IP", dns="10.9.9.9")])
    rejected = []
    got = d.discover(src, "corp.local", stale_days=0, rejected=rejected)
    assert [c.host for c in got] == ["fs01.corp.local"]
    assert rejected == ["evil.attacker.example", "10.9.9.9"]
    wide = d.discover(src, "corp.local", stale_days=0, allow_foreign=True)
    assert {c.host for c in wide} == {"fs01.corp.local", "evil.attacker.example", "10.9.9.9"}


def test_only_foreign_entries_is_a_clear_error():
    with pytest.raises(d.DiscoveryError) as ei:
        d.discover(Fake([entry("EVIL", dns="evil.attacker.example")]), "corp.local", rejected=[])
    assert "outside corp.local" in str(ei.value)
