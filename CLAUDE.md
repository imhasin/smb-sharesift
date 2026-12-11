# CLAUDE.md — smb-sharesift (sharesift)

Share-centric SMB secret scanner: enumerates readable shares for an AD account (password or NT hash) across hosts/CIDRs/domains, walks them, extracts Office (incl. VBA)/PDF/zip content and flags secrets and PII with UNC path, rule, masked snippet and score. Package and CLI `sharesift`, Python >=3.9.

## Commands

```bash
python -m pip install -e '.[dev]'        # dev install (pytest, pytest-cov)
make test               # pytest -q
make coverage           # CI gate: --cov=sharesift --cov-fail-under=80
make benchmark          # builds dev + holdout corpora under bench, runs bench/run_bench.py (CI)
pip install -r requirements.txt && mkdocs build --strict   # docs (CI)
```

Makefile uses `PY ?= python`. No linter is configured in CI.

## Layout

- `src/sharesift/` — `cli.py`, `discover.py` (share enumeration), `scanner.py`, `targets.py`, `credsfile.py`, `report.py`, `progress.py`, `selftest.py`
- `tests/` — pytest; `smbserver_helper.py` runs a local SMB server, `corpus.py` builds test data
- `lab/ad/` — AD lab material; `bench/` + `BENCHMARK.md`; `tools/import_gitleaks.py`
- `docs/` + `mkdocs.yml`; CI: `.github/workflows/ci.yml`, `deploy.yml`

## Conventions

- `main` is protected by a ruleset (PR required, `Analyze (python)` check, signed commits, restricted updates). Work on a branch and open a PR; imhasin merges. Never push to `main` directly.
- Detection engine comes from `scansecret-core`, pinned to a commit in `pyproject.toml`. Rule and scoring changes belong in scansecret-core; bump the pin here after a core release, then re-run tests and benchmark.
- Credential input: `-p` / `-H` on argv, `SHARESIFT_PASSWORD`, an interactive prompt, or `--creds-file` (YAML). Keep the non-argv paths working and output snippets masked; examples use dummy values only.
- Version comes from git tags (setuptools_scm). Record user-visible changes in `CHANGELOG.md`.

## Standing rules

- **Sync first.** `git fetch origin && git status` before any edit, test or push. Remote `main` wins: drop stale local commits and reapply on top of `origin/main`. Never push from a stale clone.
- **Single source of truth.** This repo is the canonical copy. No authoritative copies in threads, chat or local files; supersede and remove stale duplicates.
- **Secure-code review on every code change**, before reporting done or pushing. Patch findings first. Threat model:
  - command/code injection; unsafe subprocess/shell use (argv lists only, no `shell=True`, no string-built commands)
  - path traversal and zip-slip on any archive or path taken from input
  - unsafe deserialization (pickle, `yaml.load`, XML entities)
  - TLS and LDAP certificate verification (never silently disabled)
  - secrets in argv, logs or world-readable files (temp files `0600`, masked output)
  - ReDoS in regexes run over untrusted text
  - resource exhaustion (size/depth/count caps on input, archives, decompression)
  - crash-safety on hostile input (malformed files, hostile servers, terminal escapes in output)
  - Preserve the tool's intended offensive-security functionality; harden it, don't remove it.
- **No secrets committed.** No credentials, tokens, keys, client/lab identifiers or personal data in code, tests, fixtures, docs or CI. Test data is synthetic.
- **Least privilege.** Read-only by default; write/push only when the task needs it. Keep GitHub Actions `permissions:` minimal; review CI secrets and file modes. Never weaken branch protection or a ruleset to get work through; surface it instead.
- **Commits.** Keep the `Co-Authored-By: Claude ...` trailer for AI-use disclosure. Never add a `Claude-Session:` trailer.
- **No public trace without explicit per-action approval** on any repo, project or tracker not owned by imhasin: no PRs (incl. drafts), issues, comments, reviews, reactions, stars, forks. Applies indirectly too: no external issue/PR numbers, `owner/repo#N` refs or issue/PR URLs in commit messages, branch names, PR text or docs here (GitHub auto-posts backlinks). Write external refs as plain text or omit them. Approval for one step does not carry to the next.

## Workflow (Superpowers loop)

1. `brainstorming` then `writing-plans`: commit the plan to the repo (e.g. `docs/plans/`) so work resumes from it instead of being re-derived.
2. `executing-plans` / `subagent-driven-development` to implement; `test-driven-development` for every feature and fix.
3. `systematic-debugging` for any bug or failing test before proposing a fix.
4. `requesting-code-review` plus the secure-code review above before any push; patch findings first.

Token discipline: targeted `grep` / `gh api` / partial reads over whole-file reads; delegate sweeps to lighter subagents and keep only conclusions; re-run only failing tests while fixing.
