"""Command line interface."""

from __future__ import annotations

import argparse
import getpass
import os
import sys
import time
from collections import Counter
from typing import List, Optional

from . import __version__
from scansecret_core.adapters.smb import Credentials, LocalBackend, SMBBackend
from .credsfile import CredsFileError, load_creds_file, merge as merge_creds_file
from scansecret_core.detectors.engine import Engine, EngineOptions
from .progress import SEV_ORDER, UI, Stats, fmt_bytes, fmt_dur
from .report import Sink, open_private, private_dir, shared_schema_doc, sort_findings, write_findings_report, write_reports, write_shared_json
from scansecret_core.detectors.rules import RuleError, load_ruleset
from .scanner import ScanOptions, Scanner
from .selftest import run_selftests
from .discover import DiscoveryError, ImpacketLdap, discover as ldap_discover
from .targets import load_targets

EPILOG = """\
examples:
  sharesift -t fs01.corp.local -u jdoe -d corp.local          # one computer, all its readable shares
  sharesift -t 10.10.0.0/24 -u jdoe -d corp.local -p 'Summer2024!' --mode deep -o audit-q4
  sharesift -T hosts.txt -u svc_audit -d corp.local -H 8846f7eaee8fb117ad06bdd830b7586c
  sharesift --discover --dc-ip 10.0.0.5 -u jdoe -d corp.local    # DC IP in, every computer of that domain scanned
  sharesift --discover -u jdoe -d corp.local --os-filter Server # domain servers only
  sharesift --local ./mounted-share --reveal          # rescan loot / a mounted share
  sharesift --creds-file creds.yml -t fs01.corp.local --json --report      # creds file + machine-readable + report-tool output
  sharesift -t 10.10.0.0/24 -u jdoe -d corp.local --rate-limit 5 --per-host 2   # pace a fragile/monitored estate
  sharesift --check-rules                             # run every rule's built-in tests
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sharesift",
        description="Audit the SMB shares an AD account can reach for exposed secrets and sensitive data.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    g = p.add_argument_group("targets")
    g.add_argument("-t", "--target", action="append", default=[], metavar="HOST|CIDR|RANGE|FILE", help="host, hostname, CIDR (10.0.0.0/24), range (10.0.0.1-50) or a file of those; repeatable / comma-separated")
    g.add_argument("--discover", action="store_true", help="find every enabled computer account in the domain over LDAP (same credentials) and scan all their shares; combines with -t [noise: quiet - one LDAP bind + paged search, no SMB yet]")
    g.add_argument("--discover-only", action="store_true", help="LDAP discovery only: write the host list to <output>/hosts.txt and exit without scanning")
    g.add_argument("--dc", "--dc-ip", dest="dc_ip", default="", metavar="IP|HOST", help="domain controller for --discover (an IP is fine); also the KDC for Kerberos (default: the domain name)")
    g.add_argument("--allow-foreign-hosts", action="store_true", help="discovery: also scan computers whose dNSHostName is outside the domain (default: they are dropped)")
    g.add_argument("--base-dn", metavar="DN", help="search base for discovery (default: derived from -d, e.g. DC=corp,DC=local)")
    g.add_argument("--stale-days", type=int, default=90, metavar="N", help="discovery: skip computers that have not logged on for N days, 0 keeps all (default 90)")
    g.add_argument("--os-filter", metavar="REGEX", help="discovery: only computers whose operatingSystem matches, e.g. 'Server' or 'Windows 1[01]'")
    g.add_argument("--exclude-host", metavar="REGEX", help="discovery: drop hosts whose name matches, e.g. '^(print|ap)-'")
    g.add_argument("--ldap-scheme", choices=["auto", "ldaps", "ldap"], default="auto", help="discovery transport: auto tries LDAPS then LDAP (default)")
    g.add_argument("-T", "--targets-file", action="append", default=[], metavar="FILE", help="file with one target per line (# comments allowed)")
    g.add_argument("--local", metavar="DIR", help="scan a local directory instead of SMB (mounted share, collected loot)")

    a = p.add_argument_group("authentication")
    a.add_argument("-u", "--username", help="account name (also accepts DOMAIN\\user or user@domain)")
    a.add_argument("-d", "--domain", default="", help="AD domain name (omit or '.' for a local account)")
    a.add_argument("-p", "--password", help="password (prompted if omitted; or set SHARESIFT_PASSWORD)")
    a.add_argument("-H", "--hash", metavar="[LM:]NT", help="authenticate with an NT hash instead of a password")
    a.add_argument("-k", "--kerberos", action="store_true", help="Kerberos auth (uses KRB5CCNAME ccache, or the password/hash/--aes-key)")
    a.add_argument("--aes-key", default="", help="Kerberos AES key (hex)")
    a.add_argument("--creds-file", metavar="FILE", help="read SMB/AD credentials from the 'smb:' section of a shared YAML creds file (see docs/manual.md); -u/-p/-H/-k/--aes-key still work and take precedence over the file")
    a.add_argument("--max-auth-fail", type=int, default=2, help="abort after this many rejected logons (account-lockout guard) [2]")

    s = p.add_argument_group("scope")
    s.add_argument("--mode", choices=["quick", "normal", "deep"], default="deep", help="deep (default): normal plus sniffing of unknown-extension files and free-floating entropy; normal: all text/config/script/Office/PDF/zip, drops the unknown-extension sniffing and entropy rule; quick: names + high-value files only, drops content analysis of everything else [deep]")
    s.add_argument("--share", action="append", default=[], metavar="GLOB", help="only walk shares matching this glob (repeatable)")
    s.add_argument("--exclude-share", action="append", default=[], metavar="GLOB", help="skip shares matching this glob")
    s.add_argument("--include-admin-shares", action="store_true", help="also walk C$/ADMIN$-style shares (always reported when readable)")
    s.add_argument("--exclude-dir", action="append", default=[], metavar="REGEX", help="skip directories whose share-relative path matches")
    s.add_argument("--max-depth", type=int, default=30, help="maximum directory depth [30]")
    s.add_argument("--max-size", metavar="SIZE", default="", help="max bytes read per file, e.g. 2M, 500K (default: 4M text, 20M documents)")
    s.add_argument("--max-time", type=int, default=0, metavar="SEC", help="stop after this many seconds and write partial results")

    r = p.add_argument_group("detection")
    r.add_argument("--rules", action="append", default=[], metavar="FILE|DIR", help="extra/override rule file(s) (YAML); same id replaces a built-in rule")
    r.add_argument("--disable-rule", action="append", default=[], metavar="ID_GLOB", help="turn rules off, e.g. 'gl.*' or 'pii.*'")
    r.add_argument("--enable-rule", action="append", default=[], metavar="ID", help="turn on an optional rule (e.g. entropy.free-floating)")
    r.add_argument("--categories", metavar="LIST", help="only these rule categories (credential,token,cloud,key,hash,vault,pii,...)")
    r.add_argument("--no-pii", action="store_true", help="skip PII / payment-card rules")
    r.add_argument("--no-vendor-rules", action="store_true", help="skip the imported gitleaks provider-token rules")
    r.add_argument("--deep-entropy", action="store_true", help="also flag high-entropy strings with no keyword context (already on in --mode deep; this enables it in other modes)")
    r.add_argument("--no-deep-entropy", action="store_true", help="turn off the free-floating entropy rule that --mode deep enables")
    r.add_argument("--scan-binaries", action="store_true", help="extract and scan printable strings from exe/dll/dmp/db files; off by default because it reads whole binaries over the wire (heavy transfer)")
    r.add_argument("--min-severity", choices=SEV_ORDER[::-1], default="info", help="lowest severity to report; the default reports everything [info]")
    r.add_argument("--min-confidence", type=float, default=0.0, metavar="0-1", help="drop findings below this confidence [0]")

    o = p.add_argument_group("output")
    o.add_argument("-o", "--output", metavar="DIR", help="output directory [./sharesift-<timestamp>]")
    o.add_argument("--format", default="json,csv,md", help="report formats: json,csv,md [all]")
    o.add_argument("--json", action="store_true", help="also write <output>/findings.schema.json: one JSON document in the shared cross-tool finding schema (schema_version 1.0)")
    o.add_argument("--report", action="store_true", help="also write <output>/findings-report.md: Markdown findings grouped by severity then by rule, for a SysReptor/Obsidian-style reporting workflow")
    o.add_argument("--reveal", action="store_true", help="write secrets in clear text (default: partially masked)")
    o.add_argument("-q", "--quiet", action="store_true", help="no live findings/progress (reports are still written)")
    o.add_argument("--no-color", action="store_true")
    o.add_argument("-v", "--verbose", action="count", default=0)

    t = p.add_argument_group("performance & safety")
    t.add_argument("--threads", type=int, default=16, help="worker threads [16]")
    t.add_argument("--procs", type=int, default=-1, help="detection worker processes; -1 = auto (CPU count, max 8), 0 = in-process [-1]")
    t.add_argument("--per-host", type=int, default=8, help="max concurrent sessions per file server [8]")
    t.add_argument("--delay", type=float, default=0.0, metavar="SEC", help="sleep between SMB operations per thread (multiplies with --threads)")
    t.add_argument("--rate-limit", type=float, default=0.0, metavar="N", help="max file-opens/dir-listings per second, shared across all --threads (0 = unlimited) [0]; separate from --max-auth-fail, which only guards logon attempts")
    t.add_argument("--timeout", type=int, default=15, help="SMB connect timeout seconds [15]")
    t.add_argument("--port", type=int, default=445, help="SMB port [445]")
    t.add_argument("--no-port-check", action="store_true", help="skip the TCP/445 pre-check")

    m = p.add_argument_group("maintenance")
    m.add_argument("--list-rules", action="store_true", help="print the loaded rules and exit")
    m.add_argument("--check-rules", action="store_true", help="run every rule's built-in self-tests and exit")
    m.add_argument("--version", action="version", version=f"sharesift {__version__}")
    return p


def _parse_size(s: str) -> int:
    if not s:
        return 0
    mult = {"k": 1024, "m": 1024**2, "g": 1024**3}
    s = s.strip().lower().rstrip("b")
    return int(float(s[:-1]) * mult[s[-1]]) if s and s[-1] in mult else int(s)


def _split_user(u: str, domain: str):
    if "\\" in u:
        domain, u = u.split("\\", 1)
    elif "@" in u and not domain:
        u, domain = u.split("@", 1)
    return u, ("" if domain == "." else domain)


def _run_discovery(args, creds: Credentials):
    """LDAP computer discovery; prints a one-line summary, returns the host list or None on failure."""
    if not (creds.domain or args.base_dn):
        print("--discover needs the domain: -d corp.local (or --base-dn)", file=sys.stderr)
        return None
    dc = args.dc_ip or creds.domain
    note = lambda m: print(f"[discover] {m}", file=sys.stderr)  # noqa: E731
    src = ImpacketLdap(dc, creds.domain, creds.username, creds.password, creds.lmhash, creds.nthash, creds.kerberos,
                       creds.aes_key, args.base_dn or "", args.ldap_scheme, args.timeout, note)
    note(f"querying {dc} for enabled computer accounts ...")
    try:
        foreign: list = []
        comps = ldap_discover(src, creds.domain, allow_foreign=args.allow_foreign_hosts, rejected=foreign,
                              stale_days=args.stale_days, os_filter=args.os_filter, exclude=args.exclude_host)
    except DiscoveryError as e:
        print(f"discovery failed: {e}", file=sys.stderr)
        return None
    if foreign:
        note(f"{len(foreign)} computer object(s) ignored: dNSHostName is outside {creds.domain} "
             f"(e.g. {', '.join(foreign[:3])}); --allow-foreign-hosts overrides")
    dcs = sum(c.is_dc for c in comps)
    note(f"{len(comps)} computers to scan ({dcs} domain controllers; stale > {args.stale_days or 'never'} days dropped)")
    return [c.host for c in comps]


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    load_kwargs = dict(
        extra=list(args.rules),
        disable=list(args.disable_rule),
        only_categories=[c.strip() for c in args.categories.split(",")] if args.categories else None,
        builtin_vendor=not args.no_vendor_rules,
        builtin_pii=not args.no_pii,
        enable=list(args.enable_rule) + (["entropy.free-floating"] if ((args.deep_entropy or args.mode == "deep") and not args.no_deep_entropy) else []),
    )
    try:
        rules = load_ruleset(**load_kwargs)
    except RuleError as e:
        print(f"rule error: {e}", file=sys.stderr)
        return 2

    if args.list_rules:
        print(f"{'ID':<46} {'SEV':<9} {'CAT':<12} {'CONF':<5} NAME")
        for r in sorted(rules.content, key=lambda r: (r.category, r.id)):
            print(f"{r.id:<46} {r.severity:<9} {r.category:<12} {int(r.confidence * 100):<5} {r.name}")
        for r in sorted(rules.paths, key=lambda r: r.id):
            print(f"{r.id:<46} {r.severity:<9} {r.category:<12} {int(r.confidence * 100):<5} {r.name} [{r.action}]")
        print(f"\n{len(rules.content)} content rules, {len(rules.paths)} filename/path rules", file=sys.stderr)
        return 0
    if args.check_rules:
        n, fails = run_selftests(rules)
        for f in fails:
            print("FAIL", f)
        print(f"{n} rule checks, {len(fails)} failed")
        return 1 if fails else 0

    # ---- credentials file (merged with -u/-p/-H/-k/--aes-key below; CLI flags win)
    file_creds = None
    if args.creds_file:
        try:
            file_creds = load_creds_file(args.creds_file, warn=lambda m: print(f"[!] {m}", file=sys.stderr))
        except CredsFileError as e:
            print(f"--creds-file: {e}", file=sys.stderr)
            return 2

    # ---- targets & credentials
    creds: Optional[Credentials] = None
    if args.local:
        if not os.path.isdir(args.local):
            print(f"--local: {args.local} is not a directory", file=sys.stderr)
            return 2
        hosts = ["local"]
    else:
        hosts = load_targets(args.target, args.targets_file)
        want_discovery = args.discover or args.discover_only
        if not hosts and not want_discovery:
            print("no targets: give -t/--target, -T/--targets-file, --discover or --local DIR (see --help)", file=sys.stderr)
            return 2
        merged = merge_creds_file(
            file_creds, username=args.username or "", domain=args.domain or "",
            hash_=args.hash or "", kerberos=args.kerberos, aes_key=args.aes_key or "",
        )
        if not merged["username"]:
            print("-u/--username is required for SMB scans (or set it in --creds-file)", file=sys.stderr)
            return 2
        user, domain = _split_user(merged["username"], merged["domain"])
        pw = args.password if args.password is not None else os.environ.get("SHARESIFT_PASSWORD")
        if pw is None and file_creds is not None and file_creds.password is not None:
            pw = file_creds.password
        lm, nt = "", ""
        if merged["hash"]:
            lm, _, nt = merged["hash"].rpartition(":")
            lm = lm or "aad3b435b51404eeaad3b435b51404ee"
        elif pw is None and not merged["kerberos"]:
            if not sys.stdin.isatty():
                print("no password supplied (-p, -H, -k, SHARESIFT_PASSWORD or --creds-file)", file=sys.stderr)
                return 2
            pw = getpass.getpass(f"Password for {domain + chr(92) if domain else ''}{user}: ")
        creds = Credentials(user, domain, pw or "", lm, nt, merged["kerberos"], merged["aes_key"], args.dc_ip)
        if want_discovery:
            found = _run_discovery(args, creds)
            if found is None:
                return 2
            known = set(hosts)
            hosts += [h for h in found if h not in known]
            if args.discover_only:
                outdir = args.output or time.strftime("sharesift-%Y%m%d-%H%M%S")
                private_dir(outdir)
                with open_private(os.path.join(outdir, "hosts.txt"), "w", encoding="utf-8") as fh:
                    fh.write("\n".join(found) + "\n")
                print(f"{len(found)} computers -> {os.path.join(outdir, 'hosts.txt')} (scan them later with -T)", file=sys.stderr)
                return 0

    fmts = tuple(x.strip() for x in args.format.split(",") if x.strip())
    outdir = args.output or time.strftime("sharesift-%Y%m%d-%H%M%S")
    sink = Sink(outdir)
    if not args.local and hosts:
        with open_private(os.path.join(outdir, "hosts.txt"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(hosts) + "\n")
    stats = Stats()
    ui = UI(stats, quiet=args.quiet, color=False if args.no_color else None, verbose=args.verbose)
    eopts = EngineOptions(mode=args.mode, reveal=args.reveal, max_size=_parse_size(args.max_size), scan_binaries=args.scan_binaries, pii=not args.no_pii)
    engine = Engine(rules, eopts)
    procs = args.procs if args.procs >= 0 else min(os.cpu_count() or 2, 8)
    if procs == 1:
        procs = 0  # one worker process is just overhead

    opts = ScanOptions(
        threads=args.threads, per_host=args.per_host, max_depth=args.max_depth, include_admin_shares=args.include_admin_shares,
        shares=args.share, exclude_shares=args.exclude_share, exclude_dirs=args.exclude_dir, min_severity=args.min_severity,
        min_confidence=args.min_confidence, max_time=args.max_time, delay=args.delay, rate_limit=args.rate_limit,
        max_auth_fail=args.max_auth_fail, timeout=args.timeout, port_check=not args.no_port_check, port=args.port, procs=procs,
    )
    if args.local:
        factory = lambda host: LocalBackend(args.local)  # noqa: E731
    else:
        factory = lambda host: SMBBackend(host, creds, timeout=args.timeout, port=args.port)  # noqa: E731

    account = "local directory" if args.local else (f"{creds.domain}\\{creds.username}" if creds.domain else creds.username)
    ui.info(
        f"sharesift {__version__} | {len(hosts)} target(s) | account {account} | mode {args.mode} | "
        f"{len(rules.content)} content + {len(rules.paths)} path rules | output {outdir}/"
    )
    started = time.time()
    scanner = Scanner(hosts, engine, sink, ui, stats, opts, factory, engine_spec={"load": load_kwargs, "opts": eopts})
    scanner.run()
    ui.render(final=True)
    ui.finish()
    sink.close()
    finished = time.time()

    meta = {
        "started": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(started)),
        "finished": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(finished)),
        "duration": fmt_dur(finished - started),
        "account": account,
        "targets": args.local or (", ".join(hosts[:5]) + (f" (+{len(hosts) - 5} more)" if len(hosts) > 5 else "")),
        "mode": args.mode,
        "files_scanned": stats.files_done,
        "bytes_read": stats.bytes_read,
        "dirs": stats.dirs_listed,
        "shares_readable": stats.shares_readable,
        "revealed": args.reveal,
        "aborted": scanner.abort_reason,
    }
    paths = write_reports(outdir, sink.findings, scanner.shares, meta, fmts)
    if args.json or args.report:
        generated_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(finished))
        schema_target = args.local or (creds.domain if (creds and creds.domain) else (hosts[0] if hosts else (args.dc_ip or "unknown")))
        fs_sorted = sort_findings(sink.findings)
        if args.json:
            paths["schema-json"] = write_shared_json(outdir, shared_schema_doc(fs_sorted, schema_target, generated_at))
        if args.report:
            paths["findings-report"] = write_findings_report(outdir, fs_sorted, schema_target, generated_at)
    cnt = Counter(f.severity for f in sink.findings)
    print(file=sys.stderr)
    if scanner.abort_reason:
        ui.warn(scanner.abort_reason)
    ui.info(
        f"done in {fmt_dur(finished - started)}: {stats.files_done:,} files read ({fmt_bytes(stats.bytes_read)}), "
        f"{stats.dirs_listed:,} dirs, {stats.shares_readable} readable shares, {stats.denied} access-denied, {stats.errors} errors"
    )
    denied_shares = sum(1 for r in scanner.shares if not r.get("readable") and r.get("error") == "access denied")
    down = stats.hosts_total - stats.hosts_up if stats.hosts_total else 0
    if denied_shares or down or stats.hosts_logon_failed:
        ui.info(
            f"hosts: {stats.hosts_up}/{stats.hosts_total} answered on SMB"
            + (f", {stats.hosts_logon_failed} refused the logon or SMB session" if stats.hosts_logon_failed else "")
            + (f"; {denied_shares} share(s) listed but not readable by this account (see shares.csv)" if denied_shares else "")
        )
    ui.info("findings: " + ", ".join(f"{s} {cnt.get(s, 0)}" for s in SEV_ORDER) + f"  (total {len(sink.findings)})")
    for k, v in paths.items():
        ui.info(f"  {k:<7} {v}")
    ui.info(f"  stream  {os.path.join(outdir, 'findings.jsonl')}")
    if scanner.abort_reason and "locked" in scanner.abort_reason or (scanner.abort_reason.startswith("stopping")):
        return 2
    return 130 if scanner.abort_reason.startswith("interrupted") else 0


if __name__ == "__main__":
    raise SystemExit(main())
