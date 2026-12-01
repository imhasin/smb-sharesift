# sharesift

A **share-centric SMB secret scanner**. Give it an AD account and a target; it lists every share that account can read, walks them, extracts and reads the files (Office, PDF and zip included), and flags credentials, keys, tokens, hashes and financial/PII data — each with the share, the full UNC path, the rule that fired, a masked snippet and a score.

It puts a git-grade secret engine behind an SMB walker and adds the AD-specific, document-aware and validator pieces that pure token scanners lack: a password in a Word doc, a payroll spreadsheet, a GPP `cpassword` under SYSVOL, an unattend file. The output is ranked and low-noise rather than a wall of regex hits.

!!! warning "Authorised use only"
    sharesift is **read-only** — it never writes, deletes or changes anything on a share — but reading every file on a file server is loud and generates server-side read-audit events (4663 / 5145). Point it only at environments you are authorised to assess.

## Install

```bash
pipx install git+https://github.com/imhasin/smb-sharesift.git   # installs the `sharesift` command
pipx inject sharesift pypdf                                     # optional: better PDF text extraction
```

- **Python 3.9+.** Dependencies: impacket, PyYAML, regex, cryptography.
- From a clone: `git clone https://github.com/imhasin/smb-sharesift.git && cd smb-sharesift && pipx install .` (or `pip install -e '.[dev]'` for development).
- `pipx upgrade sharesift` always moves to the latest `main`, because the version is git-derived (`setuptools-scm`: `v0.1.0` tag + N commits → `0.1.1.devN+g<sha>`). If an install ever looks stale: `pipx install --force git+https://github.com/imhasin/smb-sharesift.git`.

## Quick start

```bash
# one computer, every share the account can read
sharesift -t fs01.corp.local -u jdoe -d corp.local -p 'Summer2024!'

# a whole domain from the DC's IP (servers only), reviewed first
sharesift --discover-only --dc-ip 10.0.0.5 -u jdoe -d corp.local --os-filter Server -o corp-hosts
sharesift -T corp-hosts/hosts.txt -u jdoe -d corp.local

# re-scan already-collected loot or a mounted share, no network
sharesift --local /mnt/fileserver --mode deep --reveal
```

## Where to go next

<div class="grid cards" markdown>

- :material-book-open-variant: **[Manual](manual.md)** — every flag, grouped, with defaults and worked examples.
- :material-flash: **[Recipes](recipes.md)** — copy-paste one-liners by engagement task.
- :material-magnify-scan: **[Detection](detection.md)** — how the name/content/validator pipeline decides what is a secret.
- :material-map-marker-path: **[Methodology](methodology.md)** — scope, stealth and triage front to back.
- :material-chart-box: **[Benchmark](benchmark.md)** — the honest numbers vs Snaffler/gitleaks/trufflehog/detect-secrets, and the caveats.

</div>
