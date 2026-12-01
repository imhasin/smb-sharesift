# Methodology

How a real engagement runs front to back. The point of sharesift is to turn "every file on the file servers" into a ranked, low-noise list you can act on without spraying credentials or getting lost in regex hits.

## 1. Scope first

| You have | Use |
|---|---|
| One server you already care about | `-t host` |
| A subnet or a known list | `-t 10.10.0.0/24` or `-T servers.txt` |
| The reachable estate from a DC | `--discover --dc-ip <ip> --os-filter Server` (workstations dropped) |
| Want to review before scanning | `--discover-only -o run` → inspect `run/hosts.txt` → `-T run/hosts.txt` |
| Loot you already pulled | `--local DIR` (a mounted snapshot, a DFIR image — same engine, no network) |

Discovery is scoped to the domain you name (`-d corp.local`), and a planted `dNSHostName` can't redirect your credentials off-domain. Keep it that way unless you have a specific reason for `--allow-foreign-hosts`.

## 2. Pick a depth that matches the target

- `--mode quick` — names + high-value files (SYSVOL scripts, configs, vault/key files). The right first pass over an unknown estate, and the right mode for fragile servers.
- `--mode normal` (default) — all text/config/script/Office/PDF/zip content.
- `--mode deep` — also unknown file types, binary strings and free-floating entropy; add `--scan-binaries` where installers/dumps live. Reserve it for a handful of important servers.

## 3. Stay quiet where it matters

On a fragile or monitored file server, bound the load and runtime:

```bash
sharesift -t fs01 -u jdoe -d corp.local --mode quick --per-host 2 --threads 4 --delay 0.05 --max-time 1800
```

Expect SMB read-audit events (4663 / 5145) for every file read — this is loud by nature. The first logon is always made alone, so a wrong credential stops the run after `--max-auth-fail` (default 2) instead of locking accounts across a CIDR.

## 4. Triage by severity, then by reuse

Start high, widen as time allows:

```bash
sharesift -t fs01 -u jdoe -d corp.local --min-severity high      # cleartext/decrypted passwords, keys, GPP cpassword, NTDS/hives
# then drop to medium / low for the long tail
```

The report ranks **affected shares by severity** and surfaces **credential reuse** — the same secret fingerprint appearing in several files. A reused service-account password is usually the single highest-value finding on a box, so read the reuse list before the per-finding list.

## 5. Tune per estate

| Problem | Fix |
|---|---|
| Too noisy | `--min-confidence 0.6`, or `--min-severity medium` |
| Don't care about cards/SSNs | `--no-pii` or `--disable-rule 'pii.*'` |
| Vendor-token rules too chatty | `--disable-rule 'gl.*'` / `--no-vendor-rules` |
| Your org has its own token formats | a `--rules corp.yml` file (validate with `--check-rules`) |
| Huge share, just needs to finish | `--max-size 1M --max-depth 12 --exclude-dir 'backup\|archive\|old'` |

## 6. Hand it off safely

Default output masks every secret (`Su************!!`) and is safe to pass to the file-server owners:

```bash
sharesift -t fs01 -u jdoe -d corp.local --format md,csv            # masked, shareable
```

Keep `--reveal` for your own triage box, then `jq`/`grep` over `findings.jsonl`:

```bash
jq -r 'select(.severity=="critical") | [.host,.share,.unc,.rule_id] | @tsv' run/findings.jsonl
```
