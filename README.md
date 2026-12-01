# sharesift

Audit the SMB shares an AD account can reach for exposed secrets and sensitive
data. Give it a username, a domain and a password (or an NT hash); it lists
every share that account can read, walks them, reads the files, and flags
credentials, keys, tokens, hashes and PII - with the share, the full path, the
rule that fired, a masked snippet and a score. Findings stream to the console
as they are found, with a progress bar and ETA, and land in JSON, CSV and
Markdown reports at the end.

It exists because the usual tools each cover part of the problem: Snaffler is
fast but name/regex only and skips Office/PDF/archives by default, MANSPIDER
parses documents but is regex-only with no scoring, `spider_plus` is a file
lister, SMBeagle is a permissions inventory, and gitleaks/trufflehog/detect-secrets
have the best secret rules but no idea what an SMB share is. sharesift puts a
git-grade secret engine behind an SMB walker and adds the AD-specific and
document-aware pieces. See [How detection works](#how-detection-works).

> Use it only against environments you are authorised to assess. It is
> read-only (it never writes, deletes or modifies anything on a share), but
> reading every file on a file server is loud and shows up in server-side
> auditing.

## Install

```bash
pipx install git+https://github.com/imhasin/smb-sharesift.git
```

Upgrade to whatever is on `main` right now:

```bash
pipx upgrade sharesift
# or, equivalently, reinstall from scratch:
pipx install --force git+https://github.com/imhasin/smb-sharesift.git
```

`pipx upgrade` works for this tool because the version is derived from git
(`setuptools-scm`: tag + commits since tag, e.g. `0.1.1.dev7+g3fa2c1d`). Every
commit on `main` therefore has a different version, and pip/pipx reinstall
instead of deciding "already at latest". Tools that hard-code
`version = "0.1.0"` in `pyproject.toml` are the ones where `pipx upgrade`
appears to do nothing. The install -> commit -> upgrade -> upgrade-again cycle
was verified with pipx (see [Packaging notes](#packaging-notes)).

From a local clone:

```bash
git clone https://github.com/imhasin/smb-sharesift.git && cd smb-sharesift
pipx install .          # or: pip install -e '.[dev]' for development
```

Optional: `pipx inject sharesift pypdf` for better PDF text extraction (without
it a built-in extractor and a strings fallback are used).

Needs Python 3.9+. Dependencies: impacket, PyYAML, regex, cryptography.

## Usage

Two ways to pick what gets scanned. Both stream findings live and show the progress bar and ETA.

**Mode 1 - one computer.** Point it at a host; it lists that computer's shares, keeps the ones the
account can read, and walks them.

```bash
sharesift -t fs01.corp.local -u jdoe -d corp.local -p 'Summer2024!'
```

**Mode 2 - a whole domain from a DC.** Give it the domain controller's IP. It binds over LDAP with the same
credentials, pulls the computer names of that domain only, then scans every share on every one of them.

```bash
sharesift --discover --dc-ip 10.0.0.5 -u jdoe -d corp.local -p 'Summer2024!'

# look at the host list first, scan it later
sharesift --discover-only --dc-ip 10.0.0.5 -u jdoe -d corp.local -o corp-hosts
sharesift -T corp-hosts/hosts.txt -u jdoe -d corp.local

# servers only, skip printers/APs by name
sharesift --discover --dc-ip 10.0.0.5 -u jdoe -d corp.local --os-filter Server --exclude-host '^(print|ap)-'
```

*Scope is the domain you name.* Discovery only returns computers whose `dNSHostName` ends in `.<domain>`
(`-d corp.local` accepts `fs01.corp.local`, rejects `fs01.evil.example`, `10.9.9.9`, or
`fs01.corp.local.evil.example`). That matters because `dNSHostName` is an attribute a computer-account owner
can edit; without the check, a planted value would make the scanner open SMB sessions, with your credentials,
to a host outside the domain. Skipped entries are counted and the first few are named on stderr.
`--allow-foreign-hosts` turns the guard off. Hosts you pass with `-t`/`-T` are always scanned as given.

More examples:

```bash
# the basic path: account + domain + password, one host
sharesift -t fs01.corp.local -u jdoe -d corp.local -p 'Summer2024!'

# password prompt instead of putting it on the command line
sharesift -t fs01.corp.local -u jdoe -d corp.local

# a whole subnet, deeper content coverage, named output folder
sharesift -t 10.10.0.0/24 -u jdoe -d corp.local --mode deep -o audit-q4

# list of servers, pass-the-hash
sharesift -T servers.txt -u svc_audit -d corp.local -H 8846f7eaee8fb117ad06bdd830b7586c

# just SYSVOL/NETLOGON, high+ only, write secrets in clear into the reports
sharesift -t dc01.corp.local -u jdoe -d corp.local --share SYSVOL --share NETLOGON --min-severity high --reveal

# re-scan a mounted share or a folder of already-collected files (no SMB)
sharesift --local /mnt/fileserver --mode deep
```

Targets can be a hostname/IP, a CIDR (`10.0.0.0/24`), a range
(`10.0.0.1-50`), a file of any of those, or a comma list. Credentials accept
`-u jdoe -d corp.local`, `-u 'CORP\jdoe'` or `-u jdoe@corp.local`.

### What you see while it runs

Findings print as they are discovered (most promising files are read first, so
the first hits appear within seconds); the bottom line is a live progress bar:

```
[CRITICAL100] ad.gpp-cpassword  \\dc01\SYSVOL\corp.local\Policies\{31B2F340-...}\Machine\Preferences\Groups\Groups.xml:1
           Group Policy Preferences cpassword (MS14-025) | secret: Su************!! (len 17) | user: localadmin | conf 100%
           > <Properties action="U" userName="localadmin" cpassword="Su************!!" />
           note: GPP cpassword decrypted with Microsoft's published AES key (MS14-025)
[HIGH      80] cmd.net-use-credentials  \\fs01\NETLOGON\map_drives.bat:2
           net use with inline credentials | secret: Zx*******7 (len 11) | user: CORP\svc_map | conf 100%
           > net use Z: \\fs01\finance /user:CORP\svc_map Zx*******7
[##########--------]  57.2%  files 1,412/2,470  dirs 311/540  86.4 MB  64/s  hosts 3/3  shares 9  findings C2 H14 M9 L4  elapsed 00:22  ETA ~00:17
```

The bar shows work done / estimated total, throughput, hosts and readable
shares, findings by severity, elapsed time and an ETA. The total is not known
up front (directories reveal more directories), so it is estimated from the
branching seen so far; early ETAs run pessimistic and converge. Details in
`progress.py`. On a non-TTY (piped/CI) a plain status line is printed every 15 s
instead.

### Output

Everything goes in one folder (`-o`, default `./sharesift-<timestamp>/`):

| File | Contents |
|---|---|
| `findings.jsonl` | one JSON object per finding, appended live (survives a crash / Ctrl-C) |
| `report.json` | full result: summary, **affected shares ranked by severity**, reused secrets, share inventory, every finding |
| `findings.csv` | one row per finding: severity, score, rule, host, share, path, UNC, line, masked secret, paired user, snippet, notes |
| `report.md` | human-readable report grouped by severity, affected-share table, reused-secret list, fix hints |
| `shares.csv` | every share seen: readable?, why not, files scanned, findings |

Each finding carries: `host`, `share`, `path` (inside the share), `unc` (full
path), `member` (file inside an archive), `rule_id`, `rule_name`, `category`,
`severity`, `score`, `confidence`, `line`, `snippet` (+ surrounding lines),
`secret` (masked), `secret_len`, `secret_fp` (hash for spotting reuse),
`paired_user`, `entropy`, `notes`, `hint`, `also` (other rules that hit the
same span).

Secrets are partially masked (`Su************!!`) in the console and every
report unless you pass `--reveal`; a finding is about where the secret lives,
and masked reports are safer to pass around. Treat `--reveal` output as
sensitive.

## Options

| Option | Default | Purpose |
|---|---|---|
| `-t, --target` | | host, hostname, CIDR, `a.b.c.1-50` range, file, or comma list; repeatable |
| `--discover` | off | find **every enabled computer in the domain** over LDAP (same credentials) and scan all their shares; combines with `-t` |
| `--discover-only` | off | LDAP discovery only: write `<output>/hosts.txt` and exit |
| `--dc-ip IP` (alias `--dc`) | the domain name | domain controller for `--discover` (an IP is fine); also the KDC for Kerberos |
| `--allow-foreign-hosts` | off | discovery: also scan computers whose `dNSHostName` is outside the domain |
| `--base-dn DN` | from `-d` | search base, e.g. `DC=corp,DC=local` |
| `--stale-days N` | 90 | discovery: skip computers that have not logged on for N days (0 keeps all) |
| `--os-filter REGEX` | | discovery: only matching `operatingSystem`, e.g. `Server` |
| `--exclude-host REGEX` | | discovery: drop matching hosts |
| `--ldap-scheme` | auto | `auto` (LDAPS, then LDAP+signing) / `ldaps` / `ldap` |
| `-T, --targets-file` | | file of targets, one per line, `#` comments |
| `--local DIR` | | scan a local directory with the same engine (mounted share, loot) |
| `-u, --username` | | account; also `DOMAIN\user` or `user@domain` |
| `-d, --domain` | | AD domain (omit or `.` for a local account) |
| `-p, --password` | prompt | password; also `SHARESIFT_PASSWORD` env var |
| `-H, --hash` | | NT hash (`NT` or `LM:NT`) instead of a password |
| `-k, --kerberos`, `--aes-key` | | Kerberos auth (ccache via `KRB5CCNAME`, password, hash or AES key) |
| `--max-auth-fail` | 2 | abort after N rejected logons (lockout guard) |
| `--mode` | normal | `quick` / `normal` / `deep` - see below |
| `--share GLOB` | all | only walk matching shares (repeatable) |
| `--exclude-share GLOB` | | skip matching shares |
| `--include-admin-shares` | off | also walk `C$`/`ADMIN$` (a readable admin share is always reported) |
| `--exclude-dir REGEX` | | skip directories whose share-relative path matches |
| `--max-depth` | 30 | directory depth limit |
| `--max-size` | 4M text / 20M docs | per-file read cap, e.g. `2M` |
| `--max-time SEC` | none | stop and write partial results |
| `--rules FILE\|DIR` | | extra / overriding rule files (YAML) |
| `--disable-rule GLOB` | | e.g. `'gl.*'`, `'pii.*'`, `cred.password-in-prose` |
| `--enable-rule ID` | | switch on an optional rule |
| `--categories LIST` | all | restrict to categories: `credential,token,cloud,key,hash,vault,pii,...` |
| `--no-pii` | off | skip card/SSN/IBAN/NINO rules |
| `--no-vendor-rules` | off | skip the 219 imported gitleaks provider-token rules |
| `--deep-entropy` | off | flag high-entropy strings with no keyword context (noisy) |
| `--scan-binaries` | off | scan printable strings in exe/dll/dmp/db files |
| `--min-severity` | low | lowest severity reported |
| `--min-confidence` | 0 | drop findings under this confidence (0-1) |
| `-o, --output` | `sharesift-<ts>` | output folder |
| `--format` | json,csv,md | report formats |
| `--reveal` | off | write secrets unmasked |
| `-q, --quiet` / `--no-color` / `-v` | | console behaviour |
| `--threads` | 16 | I/O worker threads |
| `--procs` | auto | detection processes (CPU count, max 8; 0 = in-process) |
| `--per-host` | 8 | max concurrent sessions to any one server |
| `--delay SEC` | 0 | sleep between SMB operations per thread |
| `--timeout` | 15 | SMB connect timeout |
| `--port` | 445 | SMB port |
| `--no-port-check` | off | skip the TCP/445 pre-check |
| `--list-rules` | | print every loaded rule and exit |
| `--check-rules` | | run each rule's built-in self-tests and exit |

### Which options when

| Situation | Use |
|---|---|
| First pass over an unknown estate, want results fast | defaults, or `--mode quick` (names + high-value files only: SYSVOL scripts, configs, key/vault files) |
| Thorough audit of a few important servers | `--mode deep` (also unknown file types, binary strings, free-floating entropy); add `--scan-binaries` if installers/dumps live there |
| Fragile or monitored file server | lower `--per-host 2 --threads 4`, add `--delay 0.05`, set `--max-time`, and keep `--mode quick` |
| Audit everything the account can reach in the domain | `--discover -u jdoe -d corp.local`; add `--os-filter Server` to skip workstations, `--discover-only` to review the host list first |
| Only care about AD plumbing | `--share SYSVOL --share NETLOGON` |
| Too noisy | raise `--min-severity medium` or `--min-confidence 0.6`; `--disable-rule 'pii.*'` / `--no-pii` if you don't care about cards/SSNs |
| Want to see every weak-looking hit | `--min-severity info --min-confidence 0` |
| Handing the report to the file-server owners | default masking; `--format md,csv` |
| Triage on your own box | `--reveal`, then `jq`/`grep` the JSONL |
| You already copied data out (backup, mounted snapshot, DFIR image) | `--local DIR` - same rules, no network |
| Credentials only known as an NTLM hash | `-H` |
| Account might be wrong / stale | leave `--max-auth-fail` at the default; the first logon is done alone, a failure stops the run after one attempt |
| Huge share, only want it to finish | `--max-size 1M --max-depth 12 --exclude-dir 'backup|archive|old'` |
| Your org has its own token formats | write a `--rules corp.yml` (see below) |

## How detection works

Per file, three stages, cheapest first:

**1. Name / extension / path classifiers** (`data/paths.yml`, 75 rules, no I/O).
KeePass and other vault files, NTDS.dit and registry hives (confirmed by magic
bytes, so a text file called `system` isn't a hive), PKCS#12 bundles (it tries
the *empty password* and upgrades a hit to critical), SSH/PuTTY keys, Kerberos
caches, cloud CLI credential dirs, `unattend.xml`/`CustomSettings.ini`/SCCM
task-sequence variables, GPP XML under SYSVOL, mRemoteNG/RDCMan/WinSCP/FileZilla
session stores, `.env`, shell history, `terraform.tfstate`, Jenkins credential
stores, network-device configs, backups, VM disks, memory dumps, `.git`
directories, payroll / direct-deposit / bank-statement / W-2 / wallet-backup
names, and `passwords.xlsx`-style names. A rule can **flag** a file by
name alone, **scan** its content, or both, and sets a **priority** so the queue
reads credential stores before ordinary documents.

**2. Content rules** (`data/content.yml` + `data/pii.yml` = 87 curated +
`data/vendor_gitleaks.yml` 219 imported = 306). Each rule is data:

```yaml
- id: cred.connection-string-password
  severity: high            # impact if real
  confidence: 0.8           # precision of the regex on its own
  keywords: [password=, pwd=]   # prefilter: regex only runs if one is in the file
  group: [v1, v2]           # which capture group is the secret
  judge: password           # context-aware value judge (below)
  validators: []            # checksum / structure / decryption checks
  boost: [server=, uid=]    # corroborating words nearby raise confidence
  regex: '...'
  tests: {ext: .config, match: ['Server=a;User Id=u;Password=Zx9!kLm2pQ;'], nomatch: ['Password={DB_PASS};']}
```

Coverage: keyed passwords in code/config/scripts/XML/INI/YAML/JSON/connection
strings/URLs; PowerShell (`ConvertTo-SecureString`, `-Password`, `Export-Clixml`
credentials, `-EncodedCommand` payloads are decoded and re-scanned); cmd/shell
(`net use`, `net user`, `psexec`, `schtasks /rp`, `cmdkey`, `sqlcmd`, `mysql
-p`, `sshpass`, `smbclient -U u%p`, `plink -pw`, `wget --password` ...); AD
specifics (GPP `cpassword` **decrypted** with Microsoft's published key,
unattend passwords incl. the base64-"encrypted" form, MDT deployment variables,
AutoLogon `DefaultPassword`, ASP.NET `machineKey`, VNC/RDP/WinSCP saved
blobs); network gear (Cisco type 7 / type 5 / cleartext, SNMP RW communities,
Wi-Fi PSKs); private keys classified **encrypted vs unencrypted** (PEM, PKCS#8,
OpenSSH-format cipher field, PuTTY); cloud (AWS secret keys paired with access
key IDs, Azure storage/SAS/Service Bus, Docker `auth`, `.npmrc`, kubeconfig,
Bearer/Basic headers, JWTs parsed for `alg`/expiry); hashes and dumps (NTLM
`secretsdump` format, NetNTLMv1/v2 captures, Kerberoast/AS-REP/DCC2, Unix
crypt/bcrypt, htpasswd, MSSQL/MySQL/LDAP hashes - reported once with a match
count); credential lists (`email:password` files); passwords written in prose
("temp password is ...", "Login: x / Pw: y", "password for the helpdesk: ..."),
`curl -u`, `ldapsearch -w`, `echo pw | docker login --password-stdin`, driver
DSNs; **financial and PII data with validation** - cards (Luhn + issuer prefix,
track data, CVV next to a PAN), IBAN mod-97, SWIFT/BIC and MT103 messages, US
routing numbers (ABA checksum + Fed prefix, labelled or in a table whose header
says so), bank account numbers in a banking context, NACHA/ACH batch files,
SSN issuance rules, EINs (IRS prefix check), UK NINO, passport MRZ, salary
figures next to employee data, MNPI/insider-information markers, and crypto
material (checksum-valid BIP-39 recovery phrases, Bitcoin WIF keys, `xprv`
keys, Ethereum private keys). Bare 9-digit numbers are never reported on their
own: the context-gated rules (`require:`) need a banking/tax word nearby or in
the file header. The 219
imported provider rules (AWS, GCP, GitHub, GitLab, Slack, Stripe, OpenAI,
Anthropic, Hugging Face, Twilio, SendGrid, ...) come from the gitleaks default
config with their regexes, entropy floors, keywords and per-rule allowlists
intact, plus GitHub/npm token **checksum** validation on top.

**3. False-positive control and scoring.**

* *Keyword prefilter* - a rule's regex doesn't run unless one of its literals
  is in the file (gitleaks' trick), keeping 306 rules cheap.
* *Value judge* - for password/token rules the captured value is judged, not
  just matched: placeholders (`${X}`, `{{ x }}`, `%X%`, `<password>`,
  `xxxx`, `changeme_here`), code references (`getenv(...)`, `$env:X`,
  `settings.password`, identifiers, `kadmin/changepw`, OIDs, file names,
  paths), UI/prose words ("required", "incorrect"), repeated/sequential
  strings and UUIDs are dropped; real-looking values are scored on length,
  character classes and entropy. **Weak defaults** (`Password1`, `P@ssw0rd`,
  `Summer2024`) are *kept* at lower confidence - in AD estates these are real
  passwords. In prose (docx/txt/pdf) a bare word is not a password; it needs a
  digit or symbol.
* *Key-name rejection* - `bypass`, `compass`, `PasswordNeverExpires`,
  `passwordLabel`, `token_endpoint` etc. never count as secret keys.
* *Validators* - Luhn, IBAN, SSN rules, GitHub/npm CRC32, JWT structure, Azure key
  length, PEM body present and encrypted-or-not, GPP decrypts, answer-file
  base64, Basic-auth header decodes to `user:pass`.
* *Context* - nearby `example`/`dummy`/`your_key` wording, docs/tests/vendor/
  `.sample` paths and minified code lower confidence; ops directories
  (`scripts`, `deploy`, `backup`, `netlogon`, `secrets`...), a paired username
  within a couple of lines, corroborating words, and many matches in one file
  (`density`) raise it.
* *Inline allow tags* - `sharesift:allow`, `gitleaks:allow`, `pragma: allowlist
  secret`, `trufflehog:ignore` on a line suppress it.
* *Overlap de-duplication* - two rules hitting the same span become one finding
  (best score wins, the others are listed under `also`).

```
score = impact(severity) * (0.4 + 0.6 * confidence)      # 0..100
critical >= 85   high >= 65   medium >= 45   low >= 25   else info
```

**Beyond plain text.** `docx/xlsx/pptx/odt` are unzipped and read as text
(headers, footers, comments, notes included); **spreadsheets with a
"Password" column become `Username:`/`Password:` pairs row by row** (same for
CSV/TSV), because credential tables rarely say `password = x`; legacy
`doc/xls/ppt/msg` and PDFs go through string/text extraction; `zip` archives
are opened (members are classified and scanned, encrypted zips are flagged,
depth 2); UTF-16/BOM files (`.reg`, PowerShell output) are decoded. Credential
**reuse** across files is surfaced in the report (same secret fingerprint in
multiple locations).

### Compared with the tools it learns from

| Tool | Discovery | File selection | Secret detection | What it doesn't do |
|---|---|---|---|---|
| Snaffler | LDAP computer list, SMB shares | TOML classifier chain (share/dir/file/content), Black/Red/Yellow/Green | name/extension lists + content regex | no Office/PDF/archive parsing in default build, no entropy, no scoring beyond rule colour, no validators |
| MANSPIDER | targets / CIDR / loot | filename, extension, dir and date filters | regex over parsed text (Office/PDF/OCR) | downloads whole files to disk, 10 MB default cap, no entropy/validation/ranking, no AD-aware rules |
| NetExec `spider_plus` | one host list | exclude filters, size cap (50 KB default for downloads) | none - it builds a file manifest | no detection at all |
| SMBeagle | local nets or targets | permissions only | none by default (names grabbed with `-g`) | audits ACL exposure, not content |
| gitleaks / betterleaks / detect-secrets | git/files | path allowlists | regex + keywords + entropy + allowlists | no SMB, no document/archive extraction, no AD knowledge |
| trufflehog | git/files/cloud | - | 800+ detectors with **live verification** | no SMB walker; verification means outbound calls |
| **sharesift** | LDAP computer list (`--discover`) or hosts/CIDR/list, share + read-access probe | classifiers with priority, magic-byte confirmation, size/mode policy | name + content + entropy + validators + context scoring, documents/spreadsheets/archives | see limitations |

sharesift deliberately never calls out to verify a secret (no traffic leaves
the network you are auditing) - ranking relies on structure, checksums and
context instead.

## Extending the rules

Pass YAML files with `--rules corp.yml` (or a directory). A rule with an
existing `id` replaces the built-in; `disabled: true` removes one; `macros:`
share regex fragments (`@{PASS}`); everything in `data/` is the reference.

```yaml
content_rules:
  - id: corp.erp-token
    name: ERP service token
    severity: high
    confidence: high
    keywords: [erptok_]
    regex: 'erptok_[A-Za-z0-9]{32}'
    entropy: 3.5
    tests: {ext: .config, match: ['x=erptok_Zx9kLm2pQ7wRt3Vb8Nc5Yd1HjF6sAeUo'], nomatch: ['x=erptok_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa']}

path_rules:
  - id: corp.finance-exports
    name: Finance export
    severity: medium
    confidence: medium
    path: '\\finance\\exports\\'
    exts: [".csv", ".xlsx"]
    action: flag+scan
```

`sharesift --rules corp.yml --check-rules` runs every rule's `tests:` block
through the real engine (87 built-in rules carry them; the pytest suite runs
them too) so an edit that stops a rule matching, or makes it match a
placeholder, is caught. `sharesift --list-rules` prints what is loaded.
`tools/import_gitleaks.py` regenerates `vendor_gitleaks.yml` from a newer
gitleaks config.

## Safety and noise

* Read-only: no writes, no deletes, no ACL changes. Files are opened with read
  access and shared read/write/delete so busy files don't block others.
* The first logon is made alone before anything else touches the network; a
  rejected password stops the run (`--max-auth-fail`, default 2), and a locked
  or disabled account stops it immediately. It will not spray a bad password
  across a CIDR.
* Junctions/reparse points aren't followed (user-profile `Application Data`
  loops) and repeated-segment paths are cut off.
* `--per-host`, `--threads`, `--delay` and `--max-time` bound the load on a
  server. Expect SMB read auditing events (4663 / 5145) for every file.
* `print$` and `IPC$` are skipped. Readable `C$`/`ADMIN$` is reported as a
  finding (the account is effectively local admin there) and not walked unless
  `--include-admin-shares`.

## Repository hygiene

Nothing in this repo is a live credential. Rule self-tests and fixtures use made-up
values; where a realistic token format would be indistinguishable from a real one to
GitHub secret scanning (Docker PATs, Stripe live keys, Slack webhooks, Google API keys),
the rule has no positive example and its positive case is generated at run time by
`bench/make_holdout.py` instead. The vendored gitleaks rules are imported without their
sample-key allow-lists (`tools/import_gitleaks.py` skips literals the rule regex would match).

## Limitations

* `--discover` (LDAP computer enumeration) is covered by unit tests with canned
  LDAP entries and an impacket-typed fake connection, but it has **not** been run
  against a real domain controller (no AD in the build environment). If a DC
  rejects the bind, `--discover-only --ldap-scheme ldaps` shows the transport
  error, and `-T hosts.txt` always works with a list from `nxc ldap <dc> --computers`
  or `Get-ADComputer`. DFS namespaces are not resolved (the target servers
  behind them are scanned directly when they are domain computers).
* Kerberos (`-k`, `--aes-key`) is wired to impacket's `kerberosLogin` but was
  **not** exercised in testing (no KDC available); password and NT-hash NTLM
  auth were tested against a live SMB2 server.
* `7z`, `rar`, `tar`, `gz` and password-protected zips are flagged by name but
  not opened; no OCR for images; encrypted Office files aren't decrypted.
* No live verification of tokens, by design.
* Detection quality is measured on synthetic corpora I built (planted secrets
  plus look-alike noise) and on real Python code for noise; see
  [BENCHMARK.md](BENCHMARK.md) for the numbers *and* the caveats (sharesift's
  dev-corpus score is an upper bound; the blind hold-out run is the honest
  one). Expect to tune `--min-severity` / `--disable-rule` per estate.
* Python regex is slower than Go/Rust engines; detection runs in a process pool
  to compensate (`--procs`). Very large single-line files are capped by
  `--max-size`.

## Testing it yourself - no AD lab needed

```bash
pip install -e '.[dev]'
pytest                                   # rule self-tests, engine, local e2e, SMB e2e (impacket SMB2 server),
                                         # LDAP discovery, and a regression gate on the benchmark corpora
python tests/corpus.py /tmp/corpus       # a fake file server full of planted secrets and look-alikes
sharesift --local /tmp/corpus --reveal
sharesift --check-rules
```

### Benchmark

```bash
python bench/make_corpus.py /tmp/corpus && python bench/make_holdout.py /tmp/holdout
git clone --depth 1 https://github.com/SnaffCon/Snaffler.git      # for the rule replay
python bench/run_bench.py /tmp/corpus --label mine --snaffler-rules Snaffler/Snaffler/SnaffRules/DefaultRules
python bench/make_report.py > BENCHMARK.md
```

Per-file precision/recall against gitleaks, betterleaks, trufflehog,
detect-secrets and Snaffler's rules, plus a noise count on real code. Headline
(details and caveats in [BENCHMARK.md](BENCHMARK.md)): on files the rules were
not tuned against, sharesift's first blind run scored F1 0.85 against 0.25-0.55
for the others, and it was F1 0.79 on the same set before the rule work.

`tests/test_smb_e2e.py` starts impacket's SMB server on a random port and runs
the real scanner against it with password auth, NT-hash auth, and a wrong
password (which must stop after one logon).

## Packaging notes

* Build backend: `setuptools` + `setuptools-scm` (plain, widely supported;
  works the same under pipx, pip and uv). Not `uv_build`.
* Version: dynamic from git. `v0.1.0` tag + N commits => `0.1.1.devN+g<sha>`.
  Tag releases as `vX.Y.Z` to cut clean versions: `git tag v0.1.0 && git push origin v0.1.0`
  (one-time; without any tag the version falls back to `0.0.1.devN+g<sha>`,
  which still changes on every commit, so `pipx upgrade` keeps working).
* Entry point: `[project.scripts] sharesift = "sharesift.cli:main"`; rule data
  (`data/*.yml` and the BIP-39 word list) ships as package data.
* If an install ever looks stale: `pipx install --force git+https://github.com/imhasin/smb-sharesift.git`.

## Credits and license

MIT - see [LICENSE](LICENSE). Imported rule data and the tools whose design
informed this one are credited in [NOTICE](NOTICE): gitleaks (MIT) for the
provider-token rules and placeholder allowlist, Snaffler and detect-secrets for
the ideas behind the classifier and keyword approaches (no code copied).
