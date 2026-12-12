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

!!! note "Defaults"
    The defaults favour coverage: `--mode deep` and `--min-severity info`, with free-floating entropy on. `--scan-binaries`, `--include-admin-shares` and `--discover` stay opt-in because they add load on the targets. The rate, thread and timeout defaults (`--threads 16`, `--per-host 8`, `--timeout 15`, no rate limit) are unchanged. Use `--mode normal` or `--mode quick`, `--min-severity`, and `--no-deep-entropy` to narrow a run.

## Targets

Targets accept a hostname/IP, a CIDR (`10.0.0.0/24`), a range (`10.0.0.1-50`), a file of those, or a comma list. Credentials accept `-u jdoe -d corp.local`, `-u 'CORP\jdoe'` or `-u jdoe@corp.local`; the password can be prompted or come from `SHARESIFT_PASSWORD`.

```bash
sharesift -t fs01.corp.local -u jdoe -d corp.local            # one host
sharesift -t 10.0.0.0/24    -u jdoe -d corp.local            # a CIDR
sharesift -t 10.0.0.1-50     -u jdoe -d corp.local            # a range
sharesift -T servers.txt     -u jdoe -d corp.local            # a file of targets
sharesift --discover         -u jdoe -d corp.local --dc-ip 10.0.0.5
sharesift --local /mnt/share                                   # a local dir, no SMB
```

| Flag | Default | Effect |
|---|---|---|
| `-t, --target HOST\|CIDR\|RANGE\|FILE` | — | Host, hostname, CIDR (`10.0.0.0/24`), range (`10.0.0.1-50`) or a file of those; repeatable / comma-separated. |
| `--discover` | off | Find every enabled computer account in the domain over LDAP (same credentials) and scan all their shares; combines with `-t`. Opt-in because it widens the scan to every host it finds. |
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
sharesift -t fs01 -u jdoe -d corp.local -p 'Passw0rd!'       # password
sharesift -t fs01 -u jdoe -d corp.local                        # prompt / SHARESIFT_PASSWORD
sharesift -t fs01 -u svc -d corp.local -H 0123456789abcdef0123456789abcdef   # pass-the-hash
sharesift -t fs01 -u jdoe -d corp.local -k                     # Kerberos (KRB5CCNAME)
sharesift -t fs01 --creds-file creds.yml                       # account from a shared creds file
```

| Flag | Default | Effect |
|---|---|---|
| `-u, --username` | — | Account; also accepts `DOMAIN\user` or `user@domain`. |
| `-d, --domain` | — | AD domain (omit or `.` for a local account). |
| `-p, --password` | prompt | Password; or set `SHARESIFT_PASSWORD`. |
| `-H, --hash [LM:]NT` | — | Authenticate with an NT hash instead of a password. |
| `-k, --kerberos` | off | Kerberos auth (uses `KRB5CCNAME` ccache, or the password/hash/`--aes-key`). |
| `--aes-key HEX` | — | Kerberos AES key. |
| `--creds-file FILE` | — | Read the account from the `smb:` section of a shared YAML creds file (below). `-u`/`-p`/`-H`/`-k`/`--aes-key` still work and win over the file wherever both supply the same field. |
| `--max-auth-fail N` | 2 | Abort after this many rejected logons (account-lockout guard). |

### `--creds-file`: shared credentials file

A minimal YAML format shared across imhasin's pentest tools: each tool reads its own top-level key, so one file can carry credentials for several tools without conflict.

```yaml
# creds.yml - shared credential file format (imhasin pentest tools)
smb:
  username: alice
  domain: corp.local
  password: Passw0rd!     # or:
  hash: 0123456789abcdef0123456789abcdef   # NT, or LM:NT
  kerberos: true
  aes_key: ""
# other tools (e.g. snmp-pentest) may add their own top-level key, e.g. "snmp:",
# read from the same file without conflict.
```

sharesift reads only the `smb:` mapping; unknown keys under it are a hard error (catches typos rather than silently ignoring a misspelled field), and an unrelated top-level section (another tool's) is ignored. Precedence when both a CLI flag and the file supply the same field: **the CLI flag wins** (`-u`/`-H`/`-k`/`--aes-key` over the file; `-p`/`SHARESIFT_PASSWORD`/the file's `password`, checked in that order).

!!! warning "Treat the creds file as a secret"
    It typically holds a plaintext password or an NT hash. `chmod 600 creds.yml` it; sharesift **warns on stderr** (but still runs) if the file is group- or world-readable. Never commit it, and keep it out of the output directory you hand to anyone else.

```bash
chmod 600 creds.yml
sharesift -t fs01.corp.local --creds-file creds.yml
sharesift -t fs01.corp.local --creds-file creds.yml -u otheruser   # -u overrides the file's username
```

## Scope

```bash
sharesift -t fs01 -u jdoe -d corp.local --mode normal           # skip unknown-type sniffing and entropy
sharesift -t dc01 -u jdoe -d corp.local --share SYSVOL --share NETLOGON
sharesift -t fs01 -u jdoe -d corp.local --max-size 1M --max-depth 12 --exclude-dir 'backup|archive|old'
```

| Flag | Default | Effect |
|---|---|---|
| `--mode {quick,normal,deep}` | deep | `deep`: `normal` plus sniffing of unknown-extension files and the free-floating entropy rule **[noise: heaviest of the three]**. `normal`: all text/config/script/Office/PDF/zip, without the unknown-extension sniffing and entropy rule **[noise: moderate]**. `quick`: names + high-value files only, no content analysis of anything else **[noise: light]**. |
| `--share GLOB` | all | Only walk shares matching this glob (repeatable). |
| `--exclude-share GLOB` | — | Skip shares matching this glob. |
| `--include-admin-shares` | off | Also walk `C$`/`ADMIN$`-style shares (a readable admin share is always reported). Opt-in because it adds target load. |
| `--exclude-dir REGEX` | — | Skip directories whose share-relative path matches. |
| `--max-depth N` | 30 | Maximum directory depth. |
| `--max-size SIZE` | 4M text / 20M docs | Max bytes read per file, e.g. `2M`, `500K`. |
| `--max-time SEC` | none | Stop after this many seconds and write partial results. |

!!! info "Noise, by action"
    `--discover` (LDAP) is quiet — one authenticated bind plus a paged search against the DC, no SMB traffic yet. The share walk itself is light in `quick`, moderate in `normal`, and heaviest in `deep` (the default) and with `--scan-binaries` (many more file opens, which is the dominant source of SMB object-access audit events — see **[Detection → Safety and noise](detection.md#safety-and-noise)** for the full breakdown and what shows up in server-side logging).

## Detection

```bash
sharesift -t fs01 -u jdoe -d corp.local --min-severity high
sharesift -t fs01 -u jdoe -d corp.local --no-deep-entropy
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
| `--deep-entropy` | on in `--mode deep` | Flag high-entropy strings with no keyword context. Already on in `deep`; this enables it in the other modes. Noisy as in false positives, but it runs on bytes already read, so it does not by itself add SMB traffic. |
| `--no-deep-entropy` | off | Turn off the free-floating entropy rule that `--mode deep` enables. |
| `--scan-binaries` | off | Extract and scan printable strings from exe/dll/dmp/db files. Opt-in because it reads whole binaries over the wire **[noise: heavy — many extra file reads/extractions]**. |
| `--min-severity {info,low,medium,high,critical}` | info | Lowest severity to report; the default reports everything. |
| `--min-confidence 0-1` | 0 | Drop findings below this confidence. |

See **[Detection](detection.md)** for how the pipeline decides what counts as a secret.

## Output

```bash
sharesift -t fs01 -u jdoe -d corp.local -o audit-q4 --format md,csv
sharesift -t fs01 -u jdoe -d corp.local --reveal          # unmasked secrets in the reports
sharesift -t fs01 -u jdoe -d corp.local --json --report   # + the shared schema doc and a SysReptor/Obsidian write-up
```

| Flag | Default | Effect |
|---|---|---|
| `-o, --output DIR` | `./sharesift-<timestamp>` | Output directory. |
| `--format` | `json,csv,md` | Report formats to write. |
| `--json` | off | Also write `findings.schema.json`: one JSON document in the shared cross-tool finding schema (`schema_version` 1.0 — the same shape emitted by several of imhasin's pentest tools). |
| `--report` | off | Also write `findings-report.md`: Markdown grouped by severity then by rule (one write-up per issue, every affected UNC path listed under it) for a SysReptor/Obsidian-style reporting workflow. |
| `--reveal` | off | Write secrets in clear text (default: partially masked). |
| `-q, --quiet` | off | No live findings/progress (reports still written). |
| `--no-color` | off | Disable coloured console output. |
| `-v, --verbose` | — | More console detail (repeatable). |

Everything lands in one folder:

| File | Contents |
|---|---|
| `findings.jsonl` | One JSON object per finding, appended live (survives a crash / Ctrl-C). |
| `report.json` | Full result: summary, affected shares ranked by severity, reused secrets, share inventory, every finding. |
| `findings.csv` | One row per finding. Columns: `severity`, `score`, `confidence`, `rule_id`, `rule_name`, `category`, `host`, `share`, `path`, `unc`, `member` (file inside an archive), `line`, `secret`, `secret_len`, `paired_user`, `snippet`, `source`, `count`, `also` (other rules that matched, `;`-joined), `notes`, `hint`, `size`, `mtime` (UTC), `id`. |
| `report.md` | Human-readable report grouped by severity, with an affected-share table, reused-secret list and fix hints. |
| `findings.schema.json` | *(`--json`)* One JSON document in the shared schema: `schema_version`, `tool`, `tool_version`, `target`, `generated_at`, and `findings[]` with `target`/`finding_type`/`severity`/`evidence`/`timestamp`/`description`/`recommendation`/`metadata`. |
| `findings-report.md` | *(`--report`)* Findings grouped by severity then by rule, with a target/evidence table per issue and the fix recommendation, meant for pasting into SysReptor or an Obsidian vault. |
| `shares.csv` | Every share seen. Columns: `host`, `share`, `type`, `remark`, `readable`, `error` (why not readable, e.g. `access denied`), `files_scanned`, `findings`. Written together with `findings.csv`. |
| `hosts.txt` | The targets scanned (or, with `--discover-only`, the discovered host list). Not written with `--local`. |

`findings.jsonl` and `report.json` carry the full per-finding record: `host`, `share`, `path`, `unc`, `rule_id`, `rule_name`, `category`, `severity`, `score`, `confidence`, `source`, `line`, `snippet`, `context`, `secret`, `secret_len`, `secret_fp`, `paired_user`, `entropy`, `count`, `size`, `mtime`, `notes`, `hint`, `also`, `tags`, `id`. `report.json` adds `meta` (start/finish, duration, account, targets, mode, files scanned, bytes read, whether secrets were revealed, abort reason), `summary` (totals by severity and category), `affected_shares`, `credential_reuse` and the share inventory.

Output files are created owner-only (directory `0700`, files `0600`) because they hold harvested secrets. `--format` selects only `json`, `csv` and `md`; `findings.jsonl` is always written. `--format csv` writes both `findings.csv` and `shares.csv`.

Secrets are masked (`Su************!!`) everywhere unless you pass `--reveal`, **including** `findings.schema.json` and `findings-report.md` — they reuse the same masking as every other output, not a separate code path. A finding is about *where* the secret lives, and masked reports are safer to pass around. Treat `--reveal` output as sensitive.

## Performance & safety

| Flag | Default | Effect |
|---|---|---|
| `--threads N` | 16 | I/O worker threads. |
| `--procs N` | auto | Detection worker processes; `-1` = auto (CPU count, max 8), `0` = in-process. |
| `--per-host N` | 8 | Max concurrent sessions per file server. |
| `--delay SEC` | 0 | Sleep between SMB operations, *per thread* — the effective rate still scales with `--threads` (16 threads each sleeping 0.1s is ~160 ops/s, not 10). |
| `--rate-limit N` | 0 (unlimited) | Max file-opens/directory-listings **per second, shared across every thread** — one token bucket, so raising `--threads` does not raise the aggregate rate. Independent of `--max-auth-fail`: that guard counts rejected logons to avoid lockout; this one paces successful reads to avoid saturating the target. |
| `--timeout SEC` | 15 | SMB connect timeout. |
| `--port N` | 445 | SMB port. |
| `--no-port-check` | off | Skip the TCP/445 pre-check. |

!!! tip "Fragile or monitored servers"
    `--per-host 2 --threads 4 --rate-limit 5 --max-time 1800 --mode quick` bounds the load and the runtime — prefer `--rate-limit` over `--delay` when you want a true ceiling on requests/second regardless of `--threads`. The first logon is always made alone before anything else touches the network, so a wrong credential stops the run instead of spraying a CIDR.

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

## Environment variables

| Variable | Effect |
|---|---|
| `SHARESIFT_PASSWORD` | Password, used when `-p` is not given. Order of precedence: `-p`, `SHARESIFT_PASSWORD`, the creds file's `password`, then an interactive prompt. |
| `KRB5CCNAME` | Kerberos ticket cache read by `-k`. |

If no password, hash or Kerberos option is supplied and stdin is not a terminal, the run exits with code 2 instead of prompting. An NT hash given without an LM half (`-H NT`) is paired with the empty-LM placeholder automatically.

## Notable behaviours

- **First logon is made alone.** A wrong credential stops the run before any other host is touched. After `--max-auth-fail` rejected logons (or an immediately fatal result such as a locked or disabled account) the scan stops, writes what it has and exits with code 2.
- **Required inputs.** Without `--local`, at least one of `-t`, `-T`, `--discover` or `--discover-only` is needed, and a username must come from `-u` or the creds file. `--discover` needs `-d` or `--base-dn`.
- **`--discover-only`** writes `<output>/hosts.txt` and exits without scanning; scan the list later with `-T`.
- **`--local DIR`** uses the same rules and reports with no SMB; the share name in findings is the directory name and the host is `local`.
- **Ctrl-C** stops cleanly and writes partial reports.
- **`--max-time`** stops the walk, writes partial results and records the reason in `meta.aborted`; the exit code stays 0.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Completed (findings may or may not exist), including a `--max-time` stop. |
| 1 | `--check-rules` found a failing rule self-test. |
| 2 | Usage error (missing target, username or password; bad `--rules`/`--creds-file`; discovery failure), or the scan was stopped by the logon/lockout guard. |
| 130 | Interrupted (Ctrl-C) — partial reports are still written. |
