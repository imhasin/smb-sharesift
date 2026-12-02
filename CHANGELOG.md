# Changelog

All notable changes to sharesift. Format follows [Keep a Changelog](https://keepachangelog.com/);
versions are git-derived (`setuptools-scm`), so every commit on `main` is its own version.

> The published repo history is squashed/shallow, so entries below group the major
> capabilities rather than mirror every historical commit. The benchmark **before → after**
> progression (detection quality) is documented in [BENCHMARK.md](BENCHMARK.md).

## [Unreleased]

### Added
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

### Changed
- **README restructured** into a front-door shape — what it is and why vs Snaffler / gitleaks /
  betterleaks / trufflehog / detect-secrets; the benchmark headline with caveats; a compact manual;
  and the engagement methodology. The exhaustive per-flag reference and detection internals moved to
  the docs site; the README links out to keep it skimmable.

### Notes
- All of the above is additive: every existing flag, output file and default behaviour (including
  the `--max-auth-fail` lockout guard) is unchanged.

## Detection quality (benchmarked)

See [BENCHMARK.md](BENCHMARK.md) for the full tables and caveats.

- **before** (first push, commit `f6427c0`): dev-corpus F1 0.87, blind hold-out F1 0.79.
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
