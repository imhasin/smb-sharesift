# Detection

Per file, three stages run cheapest-first: name/path classifiers (no I/O), then content rules behind a keyword prefilter, then false-positive control and scoring.

## 1. Name / extension / path classifiers

`data/paths.yml` (75 rules, no I/O). These flag a file, scan its content, or both, and set a priority so the queue reads credential stores before ordinary documents:

- KeePass and other vault files; NTDS.dit and registry hives (confirmed by magic bytes, so a text file called `system` isn't treated as a hive); PKCS#12 bundles (tries the *empty password* and upgrades a hit to critical); SSH/PuTTY keys; Kerberos caches.
- Cloud CLI credential dirs; `unattend.xml` / `CustomSettings.ini` / SCCM task-sequence variables; GPP XML under SYSVOL; mRemoteNG/RDCMan/WinSCP/FileZilla session stores; `.env`; shell history; `terraform.tfstate`; Jenkins credential stores; network-device configs; backups; VM disks; memory dumps; `.git` directories.
- Payroll / direct-deposit / bank-statement / W-2 / wallet-backup names and `passwords.xlsx`-style names.

## 2. Content rules

`data/content.yml` + `data/pii.yml` (87 curated) + `data/vendor_gitleaks.yml` (219 imported) = **306 rules**. Each rule is data:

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

Coverage spans keyed passwords in code/config/scripts/XML/INI/YAML/JSON/connection-strings/URLs; PowerShell (`ConvertTo-SecureString`, `-Password`, `Export-Clixml` creds, decoded `-EncodedCommand`); cmd/shell (`net use`, `psexec`, `schtasks /rp`, `cmdkey`, `sqlcmd`, `mysql -p`, `sshpass`, `smbclient -U u%p`, `plink -pw`, `wget --password`, `curl -u`, `ldapsearch -w`, `echo pw | docker login --password-stdin`); AD specifics (GPP `cpassword` **decrypted** with Microsoft's published key, unattend passwords incl. the base64 form, MDT variables, AutoLogon `DefaultPassword`, ASP.NET `machineKey`, VNC/RDP/WinSCP blobs); network gear (Cisco type 7/5/cleartext, SNMP RW communities, Wi-Fi PSKs); private keys classified **encrypted vs unencrypted** (PEM, PKCS#8, OpenSSH, PuTTY); cloud (AWS secret+access-key pairs, Azure storage/SAS, Docker `auth`, `.npmrc`, kubeconfig, Bearer/Basic headers, JWTs parsed for `alg`/expiry); hashes and dumps (NTLM secretsdump, NetNTLMv1/v2, Kerberoast/AS-REP/DCC2, Unix crypt/bcrypt, htpasswd, DB hashes); credential lists (`email:password`); passwords written in prose; and **financial/PII with validation** — cards (Luhn + issuer prefix, track data, CVV-near-PAN), IBAN mod-97, SWIFT/BIC, ABA routing (checksum + Fed prefix), NACHA/ACH, SSN issuance rules, EINs (IRS prefix), UK NINO, passport MRZ, salary figures near employee data, and crypto material (checksum-valid BIP-39 phrases, Bitcoin WIF, `xprv`, Ethereum keys). Bare 9-digit numbers are never reported alone — the context-gated rules need a banking/tax word nearby.

The 219 imported provider rules (AWS, GCP, GitHub, GitLab, Slack, Stripe, OpenAI, Anthropic, Hugging Face, Twilio, SendGrid, …) come from the gitleaks default config with their regexes, entropy floors, keywords and allowlists intact, plus GitHub/npm token **checksum** validation.

## 3. False-positive control and scoring

- **Keyword prefilter** — a rule's regex doesn't run unless one of its literals is in the file, keeping 306 rules cheap.
- **Value judge** — for password/token rules the captured value is judged, not just matched: placeholders (`${X}`, `{{ x }}`, `%X%`, `<password>`, `changeme`), code references (`getenv(...)`, `$env:X`, identifiers, paths), UI/prose words, repeated/sequential strings and UUIDs are dropped; real-looking values are scored on length, character classes and entropy. **Weak defaults** (`Password1`, `P@ssw0rd`, `Summer2024`) are *kept* at lower confidence — in AD estates these are real.
- **Key-name rejection** — `bypass`, `compass`, `PasswordNeverExpires`, `token_endpoint` etc. never count as secret keys.
- **Validators** — Luhn, IBAN, SSN, GitHub/npm CRC32, JWT structure, Azure key length, PEM body present and encrypted-or-not, GPP decryption, Basic-auth decode to `user:pass`.
- **Context** — nearby `example`/`dummy`/`your_key` wording and docs/tests/vendor/`.sample` paths lower confidence; ops directories, a paired username within a couple of lines, corroborating words and many matches in one file raise it.
- **Inline allow tags** — `sharesift:allow`, `gitleaks:allow`, `pragma: allowlist secret`, `trufflehog:ignore` suppress a line.
- **Overlap de-duplication** — two rules hitting the same span become one finding (best score wins; the others listed under `also`).

```
score = impact(severity) * (0.4 + 0.6 * confidence)      # 0..100
critical >= 85   high >= 65   medium >= 45   low >= 25   else info
```

## Beyond plain text

`docx/xlsx/pptx/odt` are unzipped and read as text (headers, footers, comments, notes included); **spreadsheets with a "Password" column become `Username:`/`Password:` pairs row by row** (same for CSV/TSV), because credential tables rarely say `password = x`. Legacy `doc/xls/ppt/msg` and PDFs go through string/text extraction. **VBA macros** are decompressed and scanned as source: the `vbaProject.bin` inside `xlsm/docm/pptm` and the macro storage inside legacy `xls/doc/ppt`, so a connection string in `ThisWorkbook` or a password in `AutoOpen` is found and tagged `found in vba:<module>` (bounded stdlib OLE2 + MS-OVBA reader, safe on hostile files); `zip` archives are opened (members classified and scanned, encrypted zips flagged, depth 2); UTF-16/BOM files (`.reg`, PowerShell output) are decoded. Credential **reuse** across files (same secret fingerprint in several locations) is surfaced in the report.

## Compared with the tools it learns from

| Tool | Discovery | File selection | Secret detection | What it doesn't do |
|---|---|---|---|---|
| Snaffler | LDAP + SMB shares | TOML classifier chain | name/ext lists + content regex | no Office/PDF/archive parsing in default build, no entropy, no scoring beyond rule colour, no validators |
| MANSPIDER | targets / CIDR / loot | filename/ext/dir/date filters | regex over parsed text | downloads whole files, 10 MB cap, no entropy/validation/ranking, no AD-aware rules |
| NetExec `spider_plus` | one host list | exclude filters, size cap | none — builds a file manifest | no detection at all |
| SMBeagle | local nets/targets | permissions only | none by default | audits ACL exposure, not content |
| gitleaks / betterleaks / detect-secrets | git/files | path allowlists | regex + keywords + entropy + allowlists | no SMB, no document/archive extraction, no AD knowledge |
| trufflehog | git/files/cloud | — | 800+ detectors with live verification | no SMB walker; verification means outbound calls |
| **sharesift** | LDAP (`--discover`) or hosts/CIDR/list + read-access probe | classifiers with priority, magic-byte confirmation | name + content + entropy + validators + context scoring, documents/spreadsheets/archives | no live verification, by design |

sharesift deliberately never calls out to verify a secret — no traffic leaves the network you are auditing — so ranking relies on structure, checksums and context.

## Extending the rules

Pass YAML with `--rules corp.yml` (or a directory). A rule with an existing `id` replaces the built-in; `disabled: true` removes one; `macros:` share regex fragments (`@{PASS}`); everything in `data/` is the reference.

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

`sharesift --rules corp.yml --check-rules` runs every rule's `tests:` block through the real engine, so an edit that stops a rule matching (or makes it match a placeholder) is caught. `sharesift --list-rules` prints what is loaded. `tools/import_gitleaks.py` regenerates `vendor_gitleaks.yml` from a newer gitleaks config.

## Safety and noise

- Read-only: no writes, deletes or ACL changes. Files are opened with read access + shared read/write/delete so busy files don't block others.
- The first logon is made alone before anything else touches the network; a rejected password stops the run (`--max-auth-fail`, default 2), and a locked/disabled account stops it immediately.
- Junctions/reparse points aren't followed; repeated-segment paths are cut off.
- `--per-host`, `--threads`, `--delay`, `--rate-limit` and `--max-time` bound server load. Expect SMB read-audit events (4663 / 5145) for every file.
- `print$` and `IPC$` are skipped. A readable `C$`/`ADMIN$` is reported as a finding (the account is effectively local admin there) and not walked unless `--include-admin-shares`.

### Noise / detectability, by action

sharesift's actions sit on a spectrum from "one LDAP operation" to "reads every byte it's allowed to" — pick the stage that matches how loud you're willing to be:

| Action | What it generates | Noise |
|---|---|---|
| `--discover` (LDAP computer enumeration) | One authenticated bind (LDAPS, falling back to LDAP+signing) and one paged search against the DC. No SMB session to any target yet. | **Quiet** — a single LDAP client operation, same footprint as `nxc ldap <dc> --computers`. |
| Share walk, `--mode quick` | SMB tree connects, directory listings, and reads of filenames/high-value files only (vault files, keys, GPP, unattend, …). | **Light** — far fewer file opens than a full crawl. |
| Share walk, `--mode normal` | + content reads of all text/config/script/Office/PDF/zip files. | **Moderate** — one SMB object-access event (4663/5145) per file read; this is the bulk of a normal run's footprint. |
| Share walk, `--mode deep` (default) | + sniffing of unknown-extension files and the free-floating entropy rule. | **Heavy** — more file opens/reads than `normal`, and the mode most likely to be noticed by EDR/SIEM content that watches read volume per account. |
| `--scan-binaries` (opt-in) | + string extraction from exe/dll/dmp/db files, which reads whole binaries over the wire. | **Heaviest** — the clearest signature in SMB/file-access auditing; off unless asked for. |

The free-floating entropy rule (on in `--mode deep`, `--deep-entropy` elsewhere, `--no-deep-entropy` to disable) is a detection-signal knob, not a traffic one: it runs on bytes the walk already read, so toggling it changes the false-positive rate, not what shows up in server-side logs.

`--rate-limit N` paces file-opens/directory-listings to at most `N` per second **across every `--threads` worker combined** (one shared token bucket, not a per-thread sleep — `--delay` is a per-thread sleep and its effective rate scales with `--threads`). It is a separate mechanism from `--max-auth-fail`: the lockout guard counts *rejected logons* and aborts the run to protect the account; `--rate-limit` paces *successful* reads to avoid saturating the target or standing out in volume-based detection. Use both together on a fragile or monitored estate.
