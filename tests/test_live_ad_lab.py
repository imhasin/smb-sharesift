"""End-to-end tests against the Samba AD lab in lab/ad (real LDAP, SMB2/3, NTLM, DC + joined member).

Skipped unless SHARESIFT_LAB_DC is set (the DC IP, 172.30.0.10 with the compose file).
dc01.corp.local / fs01.corp.local must resolve (see lab/ad/README.md)."""

import csv
import json
import os
import shutil
import subprocess

import pytest

from sharesift.cli import main

DC = os.environ.get("SHARESIFT_LAB_DC")
pytestmark = pytest.mark.skipif(not DC, reason="set SHARESIFT_LAB_DC to run against lab/ad")

USER, DOM, PW = "jdoe", "corp.local", "Summer2024!"


def _nt(pw):
    from impacket.ntlm import compute_nthash

    return compute_nthash(pw).hex()


def _run(args, out):
    rc = main(args + ["-o", str(out), "-q", "--reveal"])
    rep = json.loads((out / "report.json").read_text()) if (out / "report.json").exists() else None
    return rc, rep


def _by_rule(rep):
    got = {}
    for f in rep["findings"]:
        got.setdefault(f["rule_id"], []).append(f)
    return got


# ------------------------------------------------------------------ discovery
@pytest.mark.parametrize("auth", ["password", "nthash"])
def test_discovery_pages_filters_and_guards(tmp_path, auth):
    cred = ["-p", PW] if auth == "password" else ["-H", _nt(PW)]
    rc = main(["--discover-only", "--dc-ip", DC, "-u", USER, "-d", DOM, *cred, "-o", str(tmp_path)])
    assert rc == 0
    hosts = (tmp_path / "hosts.txt").read_text().split()
    assert len(hosts) >= 1205, "LDAP paging must return all 1,200 bulk computers + the named ones"
    assert hosts[0] == "dc01.corp.local", "domain controllers are scanned first"
    for h in ("fs01.corp.local", "ws01.corp.local", "nodns01.corp.local"):
        assert h in hosts
    for bad in ("attacker.example.net", "fs01.corp.local.evil.example", "10.9.9.9", "stale01.corp.local", "off01.corp.local"):
        assert bad not in hosts
    assert len(hosts) == len(set(hosts))


def test_discovery_filters_os_and_exclude(tmp_path):
    rc = main(["--discover-only", "--dc-ip", DC, "-u", USER, "-d", DOM, "-p", PW, "--os-filter", "Server",
               "--exclude-host", "^print-", "-o", str(tmp_path)])
    assert rc == 0
    hosts = (tmp_path / "hosts.txt").read_text().split()
    assert "fs01.corp.local" in hosts and "ws01.corp.local" not in hosts and "print-01.corp.local" not in hosts
    assert not any(h.startswith("bulk") for h in hosts)


def test_discovery_allow_foreign(tmp_path):
    main(["--discover-only", "--dc-ip", DC, "-u", USER, "-d", DOM, "-p", PW, "--allow-foreign-hosts",
          "--exclude-host", "^bulk", "-o", str(tmp_path)])
    hosts = (tmp_path / "hosts.txt").read_text().split()
    assert "attacker.example.net" in hosts


def test_discovery_wrong_password_fails_cleanly(tmp_path):
    rc = main(["--discover-only", "--dc-ip", DC, "-u", "nobody1", "-d", DOM, "-p", "definitely-wrong", "-o", str(tmp_path)])
    assert rc != 0


# ------------------------------------------------------------------ full scan
EXPECT = {
    ("dc01.corp.local", "sysvol", "ad.gpp-cpassword"),
    ("dc01.corp.local", "netlogon", "cmd.net-use-credentials"),
    ("dc01.corp.local", "Finance", "key.private-key"),
    ("dc01.corp.local", "Finance", "cloud.aws-secret-access-key"),
    ("dc01.corp.local", "Finance", "ad.unattend-password"),
    ("dc01.corp.local", "Finance", "cred.connection-string-password"),
    ("dc01.corp.local", "Finance", "ps.securestring-plaintext"),
    ("dc01.corp.local", "Finance", "gl.github-pat"),
    ("fs01.corp.local", "IT$", "gl.slack-bot-token"),
    ("fs01.corp.local", "Public", "cred.password-in-prose"),
}


def test_discover_and_scan_whole_domain(tmp_path):
    rc, rep = _run(["--discover", "--dc-ip", DC, "-u", USER, "-d", DOM, "-p", PW, "--exclude-host", "^bulk"], tmp_path)
    assert rc == 0
    got = {(f["host"], f["share"], f["rule_id"]) for f in rep["findings"]}
    assert not (EXPECT - got), f"missing {EXPECT - got}"
    by = _by_rule(rep)
    gpp = by["ad.gpp-cpassword"][0]
    assert gpp["secret"] == "Local*P4ssword!" and gpp["paired_user"] == "localadmin"
    assert by["ad.unattend-password"][0]["secret"] == "Password123!"
    assert any("creds.ini" in (f.get("member") or "") for f in rep["findings"]), "zip member on fs01 not scanned"
    assert any("fïlé ünïcode.txt" in f["path"] for f in rep["findings"])
    # nothing from shares this account cannot read
    assert not any(f["share"] in ("Restricted", "Backups") for f in rep["findings"])
    shares = {(r["host"], r["share"]): r for r in csv.DictReader((tmp_path / "shares.csv").open(encoding="utf-8-sig"))}
    assert shares[("dc01.corp.local", "Restricted")]["readable"] == "False"
    assert shares[("fs01.corp.local", "Backups")]["error"] == "access denied"
    assert shares[("fs01.corp.local", "IT$")]["readable"] == "True"
    # stream file has the same findings as the final report
    lines = (tmp_path / "findings.jsonl").read_text().splitlines()
    assert len(lines) == len(rep["findings"])


@pytest.mark.parametrize("cred", [
    ["-u", USER, "-d", DOM, "-H", "NT"],
    ["-u", USER, "-d", DOM, "-H", "aad3b435b51404eeaad3b435b51404ee:NT"],
    ["-u", "CORP\\jdoe", "-p", PW],
    ["-u", "jdoe@corp.local", "-p", PW],
])
def test_auth_variants_reach_the_same_findings(tmp_path, cred):
    cred = [c.replace("NT", _nt(PW)) if c.endswith("NT") else c for c in cred]
    rc, rep = _run(["-t", "fs01.corp.local", *cred], tmp_path)
    assert rc == 0
    assert {f["rule_id"] for f in rep["findings"]} >= {"gl.slack-bot-token", "cred.password-in-prose"}


@pytest.mark.parametrize("target", ["172.30.0.0/27", "172.30.0.9-21", "172.30.0.20,dc01.corp.local"])
def test_target_forms(tmp_path, target):
    rc, rep = _run(["-t", target, "-u", USER, "-d", DOM, "-p", PW], tmp_path)
    assert rc == 0
    assert {f["host"] for f in rep["findings"]} >= {"172.30.0.20"} or {f["host"] for f in rep["findings"]} >= {"fs01.corp.local"}


def test_share_filters_and_min_severity(tmp_path):
    rc, rep = _run(["-t", "dc01.corp.local", "-u", USER, "-d", DOM, "-p", PW, "--share", "SYSVOL", "--share", "NETLOGON",
                    "--min-severity", "high"], tmp_path)
    assert rc == 0
    assert {f["share"].lower() for f in rep["findings"]} <= {"sysvol", "netlogon"}
    assert all(f["severity"] in ("high", "critical") for f in rep["findings"])


def test_masked_by_default(tmp_path):
    rc = main(["-t", "dc01.corp.local", "-u", USER, "-d", DOM, "-p", PW, "--share", "SYSVOL", "-o", str(tmp_path), "-q"])
    assert rc == 0
    blob = "".join(p.read_text(encoding="utf-8-sig") for p in tmp_path.iterdir() if p.suffix in (".json", ".jsonl", ".csv", ".md"))
    assert "Local*P4ssword!" not in blob


def test_max_depth_and_symlink_loop_terminate(tmp_path):
    rc, rep = _run(["-t", "dc01.corp.local", "-u", USER, "-d", DOM, "-p", PW, "--share", "Deep", "--max-time", "60"], tmp_path)
    assert rc == 0
    assert not rep["findings"], "deep.txt sits at depth 41 > --max-depth 30"
    rc, rep = _run(["-t", "dc01.corp.local", "-u", USER, "-d", DOM, "-p", PW, "--share", "Deep", "--max-depth", "50",
                    "--max-time", "60"], tmp_path / "d50")
    assert any(f["path"].endswith("deep.txt") for f in rep["findings"])


# ------------------------------------------------------------------ lockout guard
def _badpwd(user):
    if not shutil.which("docker"):
        return None
    for name in ("ad-dc01-1", "dc01"):
        r = subprocess.run(["docker", "exec", name, "ldbsearch", "-H", "/var/lib/samba/private/sam.ldb", f"cn={user}", "badPwdCount"],
                           capture_output=True, text=True)
        if r.returncode == 0:
            for line in r.stdout.splitlines():
                if line.startswith("badPwdCount:"):
                    return int(line.split()[1])
            return 0
    return None


def _reset(user):
    for name in ("ad-dc01-1", "dc01"):
        r = subprocess.run(["docker", "exec", name, "bash", "-c",
                            f"samba-tool user unlock {user} -H /var/lib/samba/private/sam.ldb >/dev/null 2>&1; "
                            f"printf 'dn: CN={user},CN=Users,DC=corp,DC=local\\nchangetype: modify\\nreplace: badPwdCount\\nbadPwdCount: 0\\n' "
                            f"| ldbmodify -H /var/lib/samba/private/sam.ldb --controls=relax:0"], capture_output=True)
        if r.returncode == 0:
            return True
    return False


@pytest.mark.parametrize("args", [
    ["-t", "172.30.0.0/27", "--max-auth-fail", "1"],
    ["-t", "172.30.0.0/27"],
    ["--discover-only", "--dc-ip", "DC"],
])
def test_wrong_password_spends_one_attempt(tmp_path, args):
    if _badpwd("lockme") is None or not _reset("lockme"):
        pytest.skip("needs docker access to the lab DC to read badPwdCount")
    args = [DC if a == "DC" else a for a in args]
    main(args + ["-u", "lockme", "-d", DOM, "-p", "wrong-password", "-o", str(tmp_path), "-q"])
    try:
        assert _badpwd("lockme") == 1
    finally:
        _reset("lockme")


def test_locked_and_disabled_accounts_stop_the_run(tmp_path):
    rc = main(["-t", "fs01.corp.local,dc01.corp.local", "-u", "disabled1", "-d", DOM, "-p", "Dis#2024", "-o", str(tmp_path), "-q"])
    assert rc == 2


@pytest.mark.xfail(reason="impacket's TGS-REQ is rejected by Samba's Heimdal KDC (KRB_AP_ERR_INAPP_CKSUM); "
                          "Kerberos works against Windows KDCs but cannot be proven in this lab", strict=False)
def test_kerberos_password(tmp_path):
    rc, rep = _run(["-t", "fs01.corp.local", "-u", USER, "-d", DOM, "-p", PW, "-k", "--dc-ip", DC], tmp_path)
    assert rc == 0 and rep["findings"]
