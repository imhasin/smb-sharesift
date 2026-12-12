# Changelog

All notable changes to sharesift. Format follows [Keep a Changelog](https://keepachangelog.com/)
and the project uses [Semantic Versioning](https://semver.org/). Releases are annotated `vX.Y.Z`
git tags; `setuptools-scm` derives the package version from them.

> The published repo history is squashed/shallow, so entries below group the major
> capabilities rather than mirror every historical commit. The benchmark **before → after**
> progression (detection quality) is documented in [BENCHMARK.md](BENCHMARK.md).

## [Unreleased]

## [0.3.1] - 2026-12-12

### Security
- scansecret-core pinned to its v0.5.1 commit: fixes quadratic-time regexes in PDF, OOXML and XMP
  extraction, so a crafted document can no longer stall a scan worker for hours.

## 0.3.0 - 2026-12-04

### Added
- VBA macro extraction (scansecret-core): macro-enabled Office files on a share
  (`.xlsm`/`.docm`/`.pptm`, legacy `.xls`/`.doc`/`.ppt`) now have their VBA module source
  decompressed and scanned, so a credential in `ThisWorkbook` or `AutoOpen` is flagged, with
  `found in vba:<module>` in the finding's notes. Bounded against hostile documents; no new
  dependency.

### Changed
- scansecret-core pinned to the 0.5.0 release, the same code as the VBA merge plus docs.
- scansecret-core 0.4.1: fewer false positives (unattend.xml pass names, Office document
  properties) and new hits (UltraVNC `passwd`/`passwd2`, passwords in image EXIF/XMP text, real
  documents under `Docs\` folders no longer demoted). No detection lost versus 0.4.0.

## [0.2.1] - 2026-12-02

### Changed
- scansecret-core pinned to 0.4.0. Against a local SMB share holding 115 credential
  artifacts taken from public penetration-test write-ups, value-level hits went from
  66 to 113. Includes walking `AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine`
  (PowerShell history) and `AppData\Local\Microsoft\{Credentials,Protect,Vault}`, which were
  pruned before, and masking recovered plaintext in finding notes unless `--reveal`.

## [0.2.0] - 2026-12-02

### Changed
- **Deeper analysis by default.** A plain run now uses `--mode deep` and `--min-severity info`,
  with deep-mode entropy checks on. This reads more of each file than the old `normal` default,
  so a default scan does more I/O against the target and reports more low-severity findings.
  The old behaviour is one flag away: `--mode normal --min-severity low --no-deep-entropy`.
  `--scan-binaries`, `--include-admin-shares` and `--discover` stay opt-in.
- **`scansecret-core` pinned to the `v0.3.0` release tag** instead of a commit SHA. v0.3.0 adds a
  4 MB cap on text extracted per file and fixes a token-judge false negative.
- **README restructured** around install, usage overview and a docs link. Limitations and the
  NFS roadmap moved to the docs site, and the docs pages now describe the new defaults.

- **Detection engine moved to its own repo**, [`imhasin/scansecret-core`](https://github.com/imhasin/scansecret-core)
  (previously a `scansecret-core/` subdirectory of this repo). sharesift now depends on it via
  `scansecret-core[smb,pdf,image]` rather than a git-subdirectory install. The package is further
  split into two layers there: **detectors** (source-agnostic rule loading, scoring, validators)
  and **source adapters** (the SMB share-walking algorithm itself, plus filesystem and SNMP
  walkers for `scansecret` and `snmp-pentest-tool`, and the PDF/EXIF/Office/binary-strings
  decoders). This repo's own `backend.py` (the `Backend`/`SMBBackend`/`LocalBackend` protocol) and
  `scanner.py`'s per-directory walk algorithm moved there too, as `scansecret_core.adapters.smb`;
  what stays here is credential/host-discovery handling (`discover.py`, `credsfile.py`), the
  priority-queue/rate-limiting/per-host-concurrency orchestration, and CLI/report-formatting glue -
  genuinely tool-specific policy with no equivalent in a generic "walk one share" adapter. No
  behaviour change; full test suite green (88 passed, 21 skipped, same as before this move).
- **README first restructured** into a front-door shape — what it is and why vs Snaffler / gitleaks /
  betterleaks / trufflehog / detect-secrets; the benchmark headline with caveats; a compact manual;
  and the engagement methodology. The exhaustive per-flag reference and detection internals moved to
  the docs site; the README links out to keep it skimmable.

### Added
- `--no-deep-entropy` to turn off the deep-mode entropy checks.
- CI on Python 3.9 to 3.13 with an 80% coverage gate, and a `make benchmark` target.
- **Detection engine factored out into `scansecret-core`**, consumed independently by `scansecret`
  (filesystem secret scanner) and `snmp-pentest-tool` (shared string/entropy helpers and the
  finding schema), so all three tools run the same detection code instead of divergent hand-copies.
  See [imhasin/scansecret-core](https://github.com/imhasin/scansecret-core)'s README for install/dev
  instructions.
- **Image EXIF/XMP metadata extraction** (`.jpg/.jpeg/.png/.tif/.tiff/.heic/.heif/.avif/.webp`):
  camera/author/GPS EXIF tags (via Pillow, if installed) and any embedded XMP packet are pulled and
  scanned like any other document text. These extensions were previously in the hard discard list;
  they are now classified and size-capped like other document types (`image_max_size`, default 15 MB).
- **PDF document metadata**: the Info dictionary (Author/Producer/Creator/Keywords/Subject/dates)
  and embedded XMP packet are now extracted in addition to page text (`pdf_metadata_text`), with a
  dependency-free regex fallback when `pypdf` can't parse a file.
- **Office document properties** (`docProps/core.xml`, `app.xml`, `custom.xml`, ODF `meta.xml`):
  author, "last modified by", company, manager and custom properties are now extracted as labelled
  fields, not just the document body.
- **First-class email/identity findings** (`pii.email-address`, `pii.metadata-identity`): a bare
  email address, or a username/author name surfaced by the metadata extraction above, is now its
  own (low-severity, `--no-pii`-gated) finding — previously a username was only ever captured as
  *context* next to a password, never reported on its own.
- **`--json`**: writes `findings.schema.json`, one JSON document in a shared cross-tool finding
  schema (`schema_version` "1.0" — the same shape emitted by several of imhasin's pentest tools:
  `tool`, `tool_version`, `target`, `generated_at`, `findings[]` with `target`/`finding_type`/
  `severity`/`evidence`/`timestamp`/`description`/`recommendation`/`metadata`). Reuses the existing
  masking/redaction (`--reveal` affects it exactly like every other output) rather than a parallel
  code path.
- **`--report`**: writes `findings-report.md`, a Markdown write-up grouped by severity then by rule
  (one block per distinct issue with every affected UNC path listed under it, plus the fix
  recommendation) — meant for a SysReptor import or an Obsidian vault page, as a condensed
  complement to the existing per-occurrence `report.md`.
- **`--rate-limit N`**: a token bucket *shared across every `--threads` worker* capping file-opens/
  directory-listings to `N`/second (0 = unlimited, unchanged default). Independent of
  `--max-auth-fail` — that guard counts rejected logons to avoid account lockout; `--rate-limit`
  paces successful I/O to avoid saturating the target, and the two compose. Unlike `--delay` (a
  per-thread sleep whose effective rate scales with `--threads`), raising `--threads` with
  `--rate-limit` set does not raise the real throughput.
- **`--creds-file FILE`**: read the SMB/AD account from the `smb:` section of a minimal shared YAML
  credentials file (the same format other imhasin pentest tools read their own top-level section
  from). `-u`/`-p`/`-H`/`-k`/`--aes-key`/`SHARESIFT_PASSWORD` still work and take precedence over the
  file field-by-field. The file is treated as a secret: sharesift warns (without refusing to run) if
  it is group/world-readable, and never echoes its contents.
- **Noise/visibility labelling**: `--help`, the manual and `docs/detection.md` now call out which
  actions are quiet (`--discover`, one LDAP bind+search), light/moderate/heavy (`--mode
  quick`/`normal`/`deep`), and heavy (`--scan-binaries`), so the detectability trade-off is explicit
  rather than implied.
- **Roadmap**: a documented design sketch for NFS share enumeration as the next protocol (README,
  `docs/methodology.md`) — not implemented in this release; see there for why.
- **Documentation site** (MkDocs + Material) auto-deployed to GitHub Pages via GitHub Actions
  (`.github/workflows/deploy.yml`): Manual (full flag reference with worked examples), Recipes
  (task-grouped one-liners), Detection (the three-stage pipeline), Methodology (engagement flow)
  and Benchmark (the comparison with its caveats).
- **`CHANGELOG.md`** (this file).

### Security
- Inherits the scansecret-core v0.3.0 per-file extraction cap, which bounds memory on hostile
  or oversized documents.

## [0.1.0]

First public release. Its capabilities are summarised under
[Capabilities](#capabilities) below.

## Detection quality (benchmarked)

See [BENCHMARK.md](BENCHMARK.md) for the full tables and caveats.

- **before** (first push): dev-corpus F1 0.87, blind hold-out F1 0.79.
- **after**: dev-corpus F1 1.00 (rules tuned on that set — an upper bound), blind hold-out
  first-run F1 0.85 (the honest estimate), reached by fixing the misses the blind run exposed
  (Telegram/Docker/Vault tokens, `ldapsearch -w`, `echo pw | docker login`, Go DSNs, "Pw:"-style
  prose, and a few false positives).

## Capabilities

- **Targeting** — single host, CIDR, range, target file, or whole-domain LDAP discovery
  (`--discover`, scoped to the named domain via a `dNSHostName` suffix check), plus `--local` for
  offline folders / collected loot.
- **Auth** — NTLM password, pass-the-hash (`-H`), and Kerberos (`-k`/`--aes-key`); a single gated
  first logon with an `--max-auth-fail` lockout guard.
- **Detection** — a three-stage pipeline (name/path classifiers → 306 content rules behind a keyword
  prefilter → validators + context scoring), with Office/spreadsheet/PDF/zip extraction, GPP
  `cpassword` decryption, encrypted-vs-unencrypted key classification, 219 imported gitleaks
  provider-token rules, and validated financial/PII detection.
- **Output** — streaming `findings.jsonl` plus JSON/CSV/Markdown reports, affected shares ranked by
  severity, credential-reuse detection, and masked-by-default secrets (`--reveal` to unmask).
- **Reproducible benchmark** — `bench/` corpus builders, runner and report; a pytest suite including
  rule self-tests and an impacket SMB2 end-to-end test.
[0.3.1]: https://github.com/imhasin/smb-sharesift/releases/tag/v0.3.1
