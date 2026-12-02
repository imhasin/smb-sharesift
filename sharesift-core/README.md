# sharesift-core

The storage-agnostic secret/sensitive-data detection engine shared by
[sharesift](https://github.com/imhasin/smb-sharesift) (SMB share auditing),
[fs-sharesift](https://github.com/imhasin/fs-sharesift) (local filesystem
auditing) and, for its plain string-level primitives, `snmp-pentest-tool`.

It lives in this repository (rather than its own) because sharesift is its
original home and its only in-tree consumer; it is still a separate,
independently installable Python package so that out-of-tree tools can
depend on it without pulling in sharesift's SMB/impacket machinery.

## What's here

- `rules.py` - YAML rule loading/compilation (`content_rules`, `path_rules`,
  `allowlist`, `discard`, `scan_policy`)
- `engine.py` - the scoring engine: path classification, byte-format
  dispatch, text scanning, confidence/severity scoring, finding assembly
- `extract.py` - format sniffing and text extraction (plain text, Office/ODF,
  legacy OLE, PDF text + metadata, image EXIF/XMP metadata, zip archives,
  CSV/XLSX tables, embedded base64)
- `validators.py` - value validators (Luhn, IBAN mod-97, JWT structure,
  GitHub/npm token checksums, GPP cpassword decryption, ...)
- `textutil.py` - entropy/charset helpers, secret masking, terminal-escape
  sanitisation
- `worker.py` - the process-pool side of detection (one file in, findings out)
- `schema.py` - the shared cross-tool finding schema (`schema_version "1.0"`)
  used by every consumer's `--json`/`--report` output
- `data/*.yml`, `data/bip39_english.txt` - the rule data itself

None of these modules know what a host, a share, or a directory tree is -
callers hand them bytes plus a `FileCtx` (host/share/path - a caller that
isn't SMB just sets host/share to something sensible, e.g. `"local"` /
the scan root's basename) and get back `Finding` objects.

## Installing it

As a dependency of another package (this is how `fs-sharesift` and
`snmp-pentest-tool` consume it):

```
pip install "sharesift-core @ git+https://github.com/imhasin/smb-sharesift.git#subdirectory=sharesift-core"
```

For local development inside this repo:

```
pip install -e ./sharesift-core -e '.[dev]'
```

(install the core in editable mode *before* sharesift itself, so pip doesn't
try to resolve the `sharesift-core` dependency by re-cloning this repo).

## Versioning

Same scheme as sharesift: dynamic, derived from git tags on this repo
(`setuptools-scm`). sharesift-core and sharesift are versioned and tagged
independently even though they live in one repository - do not assume they
move in lockstep.
