# sharesift

A share-centric SMB secret scanner. Give it an AD account (password or NT hash) and a host, a CIDR, a target list or a whole domain; it lists every share that account can read, walks them, reads the files (Office, PDF and zip included) and flags credentials, keys, tokens, hashes and financial/PII data with the share, the full UNC path, the rule that fired, a masked snippet and a score.

**Docs: https://imhasin.github.io/smb-sharesift/** · [Changelog](CHANGELOG.md)

## Install

```bash
pipx install git+https://github.com/imhasin/smb-sharesift.git
pipx inject sharesift pypdf          # optional: better PDF text extraction
```

Python 3.9+. `pipx upgrade sharesift` moves to the latest `main`, because the version is git-derived (`setuptools-scm`).

## How it works

sharesift authenticates once, then lists the readable shares on each target and walks them. Name and path classifiers choose files, content rules read them (Office, spreadsheets, PDF and archives are extracted, GPP `cpassword` is decrypted), and validators plus context scoring rank each hit. A plain run is a deep run that reports everything; `--scan-binaries`, `--include-admin-shares` and `--discover` are opt-in because they add load on the targets. It is read-only, but reading every file on a file server is loud and shows up in server-side auditing, so point it only at estates you are authorised to assess.

## Why it exists

The usual tools each own one slice of this. Snaffler is a fast name/regex classifier that skips Office/PDF/archives in its default build and has no scoring or validators. `spider_plus` and SMBeagle only inventory files or permissions. gitleaks, trufflehog and detect-secrets have the best secret rules but no idea what an SMB share is, and no concept of a password in a Word doc, a payroll sheet, a GPP `cpassword` or an unattend file. sharesift puts a git-grade secret engine behind an SMB walker and adds the AD-specific, document-aware and validator pieces, so the output is ranked and low-noise rather than a wall of regex hits. On a blind hold-out corpus I wrote after tuning, it scores F1 0.85 against 0.25 to 0.55 for the other tools; the corpora are synthetic and mine, so read the [benchmark write-up](https://imhasin.github.io/smb-sharesift/benchmark/) for the caveats before quoting that.

## Documentation

The [docs site](https://imhasin.github.io/smb-sharesift/) has the [manual](https://imhasin.github.io/smb-sharesift/manual/) (every flag, defaults, output files), [recipes](https://imhasin.github.io/smb-sharesift/recipes/), [detection](https://imhasin.github.io/smb-sharesift/detection/), [methodology](https://imhasin.github.io/smb-sharesift/methodology/), the [benchmark](https://imhasin.github.io/smb-sharesift/benchmark/) and [limitations and roadmap](https://imhasin.github.io/smb-sharesift/limitations/). Sources are in [`docs/`](docs/).

## License

MIT, see [LICENSE](LICENSE). Imported rule data and design credits are in [NOTICE](NOTICE).
