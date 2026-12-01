# Changelog

All notable changes to sharesift. Format follows [Keep a Changelog](https://keepachangelog.com/);
versions are git-derived (`setuptools-scm`), so every commit on `main` is its own version.

> The published repo history is squashed/shallow, so entries below group the major
> capabilities rather than mirror every historical commit. The benchmark **before → after**
> progression (detection quality) is documented in [BENCHMARK.md](BENCHMARK.md).

## [Unreleased]

### Added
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
- No tool behaviour changed in this release; code edits are limited to documentation and comments.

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
