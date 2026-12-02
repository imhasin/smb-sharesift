"""Lockout guard: a wrong password must cost exactly one bad-password attempt per run,
however many hosts/threads are queued, and LDAP discovery must not retry a rejected
secret over the second transport.

Found against a live Samba AD lab (lockout threshold 3): with 30 targets and
--max-auth-fail 1, two logons went out before the abort was seen, and discovery
spent one attempt on LDAPS and another on LDAP."""

import threading
import time

import pytest

from sharesift import discover as d
from scansecret_core.adapters.smb import AuthError, Backend, BackendError, ShareInfo
from scansecret_core.detectors.engine import Engine, EngineOptions
from sharesift.progress import UI, Stats
from sharesift.report import Sink
from scansecret_core.detectors.rules import load_ruleset
from sharesift.scanner import Scanner, ScanOptions


class _Counter:
    def __init__(self):
        self.n = 0
        self.lock = threading.Lock()

    def bump(self):
        with self.lock:
            self.n += 1


def _scanner(tmp_path, hosts, factory, **kw):
    stats = Stats()
    ui = UI(stats, quiet=True, color=False)
    opts = ScanOptions(threads=16, port_check=False, **kw)
    return Scanner(hosts, Engine(load_ruleset(), EngineOptions()), Sink(str(tmp_path)), ui, stats, opts, factory)


@pytest.mark.parametrize("maf", [1, 2, 5])
def test_wrong_password_costs_one_attempt_across_many_hosts(tmp_path, maf):
    calls = _Counter()

    def factory(host):
        calls.bump()
        time.sleep(0.05)  # widen the race window: other threads are queued on the logon lock
        raise AuthError(f"{host}: STATUS_LOGON_FAILURE")

    sc = _scanner(tmp_path, [f"10.0.0.{i}" for i in range(1, 31)], factory, max_auth_fail=maf)
    sc.run()
    assert calls.n == 1
    assert sc.abort_reason.startswith("stopping")


def test_locked_account_is_fatal_after_verification(tmp_path):
    """Once one host accepted the logon, a later lockout still stops the run."""
    calls = _Counter()

    class Ok(Backend):
        def __init__(self, host):
            self.host = host

        def list_shares(self):
            return []

    def factory(host):
        calls.bump()
        if host == "10.0.0.1":
            return Ok(host)
        raise AuthError(f"{host}: STATUS_ACCOUNT_LOCKED_OUT", fatal=True)

    sc = _scanner(tmp_path, [f"10.0.0.{i}" for i in range(1, 11)], factory, max_auth_fail=5)
    sc.run()
    assert "locked" in sc.abort_reason


def test_session_setup_failure_is_reported_without_verbose(tmp_path, capsys):
    def factory(host):
        raise BackendError(f"{host}: login error KRB_AP_ERR_INAPP_CKSUM")

    stats = Stats()
    ui = UI(stats, quiet=False, color=False)
    sc = Scanner(["fs01.corp.local"], Engine(load_ruleset(), EngineOptions()), Sink(str(tmp_path)), ui, stats,
                 ScanOptions(threads=2, port_check=False), factory)
    sc.run()
    err = capsys.readouterr().err
    assert "KRB_AP_ERR_INAPP_CKSUM" in err
    assert stats.hosts_logon_failed == 1


@pytest.mark.parametrize("msg", [
    "Error in bindRequest -> invalidCredentials: 8009030C: LdapErr: DSID-0C0904DC, comment: AcceptSecurityContext error, data 52e, v1db1",
    "Error in bindRequest -> invalidCredentials: 8009030C: LdapErr: DSID-0C0904DC, comment: AcceptSecurityContext error, data 775, v1db1",
    "Kerberos SessionError: KDC_ERR_PREAUTH_FAILED(Pre-authentication information was invalid)",
    "Kerberos SessionError: KDC_ERR_CLIENT_REVOKED(Clients credentials have been revoked)",
])
def test_ldap_discovery_does_not_retry_rejected_credentials(monkeypatch, msg):
    src = d.ImpacketLdap("dc", "corp.local", "jdoe", "wrong")
    tried = []

    def connect(scheme):
        tried.append(scheme)
        raise RuntimeError(msg)

    monkeypatch.setattr(src, "_connect", connect)
    with pytest.raises(d.DiscoveryError) as ei:
        list(src.computers())
    assert tried == ["ldaps"]
    assert "rejected the credentials" in str(ei.value)


def test_ldap_discovery_still_falls_back_on_signing_errors(monkeypatch):
    """Samba (and hardened DCs) refuse an unsigned NTLM bind over LDAPS; LDAP+signing must still be tried."""
    src = d.ImpacketLdap("dc", "corp.local", "jdoe", "pw")
    tried = []

    def connect(scheme):
        tried.append(scheme)
        raise RuntimeError("Error in bindRequest -> strongerAuthRequired: SASL:[GSS-SPNEGO]: Sign or Seal are required.")

    monkeypatch.setattr(src, "_connect", connect)
    with pytest.raises(d.DiscoveryError):
        list(src.computers())
    assert tried == ["ldaps", "ldap"]
