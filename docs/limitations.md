# Limitations and roadmap

## Limitations

- `--discover` (LDAP) and Kerberos (`-k`, `--aes-key`) are unit-tested with canned LDAP entries and impacket typing but have **not** been run against a real DC/KDC in the build environment. Password and NT-hash NTLM auth were tested against a live SMB2 server. `-T hosts.txt` from `nxc ldap <dc> --computers` always works.
- `7z`/`rar`/`tar`/`gz` and password-protected zips are flagged by name, not opened. There is no OCR, and encrypted Office files are not decrypted.
- No live verification of tokens, by design. No traffic leaves the network you are auditing, so ranking relies on structure, checksums and context, not callbacks.
- Detection quality is measured on **synthetic corpora the author built**. The dev-corpus score is an upper bound; the blind hold-out is the honest one. Expect to tune `--min-severity` and `--disable-rule` per estate. See the [benchmark](benchmark.md) and [BENCHMARK.md](https://github.com/imhasin/smb-sharesift/blob/main/BENCHMARK.md).

## Roadmap

### NFS share enumeration

The walker is built around a small `Backend` interface (`backend.py`: `list_shares`/`list_dir`/`read`), with `SMBBackend` and `LocalBackend` as its only two implementations today. `Credentials`, `ScanOptions` and the detection engine are otherwise protocol-agnostic. Adding NFS cleanly would need:

1. A read-only `NFSBackend` that enumerates exports (mount protocol / `showmount -e`, called with list-form `subprocess` arguments, never `shell=True` with an interpolated target) and lists them the way SMB shares are listed, before anything is mounted or read.
2. A `--protocol {smb,nfs}` flag selecting the backend factory in `cli.py`, the same way `--local` selects `LocalBackend` today.
3. Its own noise and safety note, since NFS has effectively no per-request auth and the usual UID-based access control is easy to get wrong from an audit tool.

That is a deliberate scope decision, not an oversight: shipping a half-working mount-and-read path was judged riskier than documenting the design and doing it properly in a follow-up.
