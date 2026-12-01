# Manual

The complete flag reference. `sharesift --help` prints the same thing inline. Flags are grouped exactly as they appear in `--help`.

## Invocation

```
sharesift [targets] [auth] [scope] [detection] [output] [performance] [maintenance]
```

Two ways to choose what gets scanned:

- **One target (or many).** A host, CIDR, range, file or comma list — sharesift lists that computer's shares, keeps the readable ones, and walks them.
- **A whole domain.** `--discover` binds to a DC over LDAP with the same credentials, pulls the domain's computer accounts, and scans them all.

Both stream findings live and write JSON + CSV + Markdown reports at the end.

## Targets

```bash
sharesift -t fs01.corp.local -u jdoe -d corp.local            # one host
sharesift -t 10.10.0.0/24    -u jdoe -d corp.local            # a CIDR
sharesift -t 10.0.0.1-50     -u jdoe -d corp.local            # a range
sharesift -T servers.txt     -u jdoe -d corp.local            # a file of targets
sharesift --discover         -u jdoe -d corp.local --dc-ip 10.0.0.5
sharesift --local /mnt/share                                   # a local dir, no SMB
```

| Flag | Default | Effect |
|---|---|---|
| `-t, --target HOST\|CIDR\|RANGE\|FILE` | — | Host, hostname, CIDR (`10.0.0.0/24`), range (`10.0.0.1-50`) or a file of those; repeatable / comma-separated. |
| `--discover` | off | Find every enabled computer account in the domain over LDAP (same credentials) and scan all their shares; combines with `-t`. |
| `--discover-only` | off | LDAP discovery only: write the host list to `<output>/hosts.txt` and exit without scanning. |
| `--dc, --dc-ip IP\|HOST` | the domain name | DC for `--discover` (an IP is fine); also the KDC for Kerberos. |
| `--allow-foreign-hosts` | off | Discovery: also scan computers whose `dNSHostName` is outside the domain (default: dropped). |
| `--base-dn DN` | from `-d` | Search base for discovery, e.g. `DC=corp,DC=local`. |
| `--stale-days N` | 90 | Discovery: skip computers not logged on for N days; `0` keeps all. |
| `--os-filter REGEX` | — | Discovery: only computers whose `operatingSystem` matches, e.g. `Server` or `Windows 1[01]`. |
| `--exclude-host REGEX` | — | Discovery: drop hosts whose name matches, e.g. `^(print\|ap)-`. |
| `--ldap-scheme {auto,ldaps,ldap}` | auto | Discovery transport; `auto` tries LDAPS then LDAP. |
| `-T, --targets-file FILE` | — | File with one target per line (`#` comments allowed); repeatable. |
| `--local DIR` | — | Scan a local directory instead of SMB (mounted share, collected loot). |

!!! note "Domain scoping"
    Discovery only returns computers whose `dNSHostName` ends in `.<domain>` — `-d corp.local` accepts `fs01.corp.local` and rejects `fs01.evil.example` or `fs01.corp.local.evil.example`. `dNSHostName` is attacker-editable, so without the check a planted value would make the scanner open SMB sessions, *with your credentials*, to a host outside the domain. Skipped entries are counted and the first few named on stderr. `--allow-foreign-hosts` turns the guard off; `-t`/`-T` hosts are always scanned as given.

## Authentication

```bash
sharesift -t fs01 -u jdoe -d corp.local -p 'Summer2024!'       # password
sharesift -t fs01 -u jdoe -d corp.local                        # prompt / SHARESIFT_PASSWORD
sharesift -t fs01 -u svc -d corp.local -H 8846f7eaee8fb117ad06bdd830b7586c   # pass-the-hash
sharesift -t fs01 -u jdoe -d corp.local -k                     # Kerberos (KRB5CCNAME)
```

| Flag | Default | Effect |
|---|---|---|
| `-u, --username` | — | Account; also accepts `DOMAIN\user` or `user@domain`. |
| `-d, --domain` | — | AD domain (omit or `.` for a local account). |
| `-p, --password` | prompt | Password; or set `SHARESIFT_PASSWORD`. |
| `-H, --hash [LM:]NT` | — | Authenticate with an NT hash instead of a password. |
| `-k, --kerberos` | off | Kerberos auth (uses `KRB5CCNAME` ccache, or the password/hash/`--aes-key`). |
| `--aes-key HEX` | — | Kerberos AES key. |
| `--max-auth-fail N` | 2 | Abort after this many rejected logons (account-lockout guard). |

## Scope

```bash
sharesift -t fs01 -u jdoe -d corp.local --mode deep
sharesift -t dc01 -u jdoe -d corp.local --share SYSVOL --share NETLOGON
sharesift -t fs01 -u jdoe -d corp.local --max-size 1M --max-depth 12 --exclude-dir 'backup|archive|old'
```

| Flag | Default | Effect |
|---|---|---|
| `--mode {quick,normal,deep}` | normal | `quick`: names + high-value files only. `normal`: all text/config/script/Office/PDF/zip. `deep`: also unknown file types, binary strings, free-floating entropy. |
| `--share GLOB` | all | Only walk shares matching this glob (repeatable). |
| `--exclude-share GLOB` | — | Skip shares matching this glob. |
| `--include-admin-shares` | off | Also walk `C$`/`ADMIN$`-style shares (a readable admin share is always reported). |
| `--exclude-dir REGEX` | — | Skip directories whose share-relative path matches. |
| `--max-depth N` | 30 | Maximum directory depth. |
| `--max-size SIZE` | 4M text / 20M docs | Max bytes read per file, e.g. `2M`, `500K`. |
| `--max-time SEC` | none | Stop after this many seconds and write partial results. |

## Detection

```bash
sharesift -t fs01 -u jdoe -d corp.local --min-severity high
sharesift -t fs01 -u jdoe -d corp.local --no-pii --disable-rule 'gl.*'
sharesift -t fs01 -u jdoe -d corp.local --rules corp.yml --categories credential,token
```

| Flag | Default | Effect |
|---|---|---|
| `--rules FILE\|DIR` | — | Extra/override rule file(s) (YAML); same `id` replaces a built-in rule. |
| `--disable-rule ID_GLOB` | — | Turn rules off, e.g. `'gl.*'`, `'pii.*'`, `cred.password-in-prose`. |
| `--enable-rule ID` | — | Turn on an optional rule (e.g. `entropy.free-floating`). |
| `--categories LIST` | all | Only these categories: `credential,token,cloud,key,hash,vault,pii,…`. |
| `--no-pii` | off | Skip PII / payment-card rules. |
| `--no-vendor-rules` | off | Skip the imported gitleaks provider-token rules. |
| `--deep-entropy` | off | Flag high-entropy strings with no keyword context (noisy). |
| `--scan-binaries` | off | Extract and scan printable strings from exe/dll/dmp/db files. |
| `--min-severity {info,low,medium,high,critical}` | low | Lowest severity to report. |
| `--min-confidence 0-1` | 0 | Drop findings below this confidence. |

See **[Detection](detection.md)** for how the pipeline decides what counts as a secret.

## Output

```bash
sharesift -t fs01 -u jdoe -d corp.local -o audit-q4 --format md,csv
sharesift -t fs01 -u jdoe -d corp.local --reveal          # unmasked secrets in the reports
```

| Flag | Default | Effect |
|---|---|---|
| `-o, --output DIR` | `./sharesift-<timestamp>` | Output directory. |
| `--format` | `json,csv,md` | Report formats to write. |
| `--reveal` | off | Write secrets in clear text (default: partially masked). |
| `-q, --quiet` | off | No live findings/progress (reports still written). |
| `--no-color` | off | Disable coloured console output. |
| `-v, --verbose` | — | More console detail (repeatable). |

Everything lands in one folder:

| File | Contents |
|---|---|
| `findings.jsonl` | One JSON object per finding, appended live (survives a crash / Ctrl-C). |
| `report.json` | Full result: summary, affected shares ranked by severity, reused secrets, share inventory, every finding. |
| `findings.csv` | One row per finding: severity, score, rule, host, share, path, UNC, line, masked secret, paired user, snippet, notes. |
| `report.md` | Human-readable report grouped by severity, with an affected-share table, reused-secret list and fix hints. |
| `shares.csv` | Every share seen: readable?, why not, files scanned, findings. |
| `hosts.txt` | The targets scanned (or, with `--discover-only`, the discovered host list). |

Secrets are masked (`Su************!!`) everywhere unless you pass `--reveal`; a finding is about *where* the secret lives, and masked reports are safer to pass around. Treat `--reveal` output as sensitive.

## Performance & safety

| Flag | Default | Effect |
|---|---|---|
| `--threads N` | 16 | I/O worker threads. |
| `--procs N` | auto | Detection worker processes; `-1` = auto (CPU count, max 8), `0` = in-process. |
| `--per-host N` | 8 | Max concurrent sessions per file server. |
| `--delay SEC` | 0 | Sleep between SMB operations per thread. |
| `--timeout SEC` | 15 | SMB connect timeout. |
| `--port N` | 445 | SMB port. |
| `--no-port-check` | off | Skip the TCP/445 pre-check. |

!!! tip "Fragile or monitored servers"
    `--per-host 2 --threads 4 --delay 0.05 --max-time 1800 --mode quick` bounds the load and the runtime. The first logon is always made alone before anything else touches the network, so a wrong credential stops the run instead of spraying a CIDR.

## Maintenance

| Flag | Effect |
|---|---|
| `--list-rules` | Print every loaded rule (id, severity, category, confidence, name) and exit. |
| `--check-rules` | Run every rule's built-in self-tests and exit (`0` all pass, `1` on any failure). |
| `--version` | Print the version and exit. |

```bash
sharesift --list-rules                 # what's loaded right now
sharesift --rules corp.yml --check-rules   # validate a custom rule file through the real engine
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Completed (findings may or may not exist). |
| 2 | Usage error, auth/lockout abort, or `--max-time`/locked-account stop. |
| 130 | Interrupted (Ctrl-C) — partial reports are still written. |
