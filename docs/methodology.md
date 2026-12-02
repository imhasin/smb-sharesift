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

- `--mode deep` (default) — all text/config/script/Office/PDF/zip content, plus sniffing of unknown-extension files and the free-floating entropy rule (`--no-deep-entropy` turns that rule off). Add `--scan-binaries` where installers/dumps live; it is opt-in because it reads whole binaries over the wire.
- `--mode normal` — the same content reads without the unknown-type sniffing and entropy rule. A moderate-load choice when deep is more than the target should carry.
- `--mode quick` — names + high-value files (SYSVOL scripts, configs, vault/key files). The right first pass over an unknown estate, and the right mode for fragile servers.

## 3. Stay quiet where it matters

On a fragile or monitored file server, bound the load and runtime:

```bash
sharesift -t fs01 -u jdoe -d corp.local --mode quick --per-host 2 --threads 4 --rate-limit 5 --max-time 1800
```

Expect SMB read-audit events (4663 / 5145) for every file read — this is loud by nature. `--rate-limit N` caps file-opens/dir-listings at `N`/second *across all `--threads` combined* (a shared limiter, so turning `--threads` up doesn't turn the real rate up too — `--delay`, the older per-thread sleep, does scale with `--threads`). `--discover` (LDAP) stays quiet regardless — see **[Detection → Noise, by action](detection.md#noise-detectability-by-action)** for the full breakdown of what each mode/flag generates.

The first logon is always made alone, so a wrong credential stops the run after `--max-auth-fail` (default 2) instead of locking accounts across a CIDR. This is a *different* guard from `--rate-limit`: one counts rejected logons to protect the account, the other paces successful reads to protect the server — use both on a sensitive target.

## 4. Triage by severity, then by reuse

The default reports everything (`--min-severity info`), so start high and widen as time allows:

```bash
sharesift -t fs01 -u jdoe -d corp.local --min-severity high      # cleartext/decrypted passwords, keys, GPP cpassword, NTDS/hives
# then drop to medium / low / info for the long tail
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

Feeding the result into something else:

```bash
sharesift -t fs01 -u jdoe -d corp.local --json      # findings.schema.json: one JSON doc, shared schema, cross-tool
sharesift -t fs01 -u jdoe -d corp.local --report    # findings-report.md: grouped write-up for SysReptor/Obsidian
```

`--json` matches the same `schema_version`/finding shape used by other imhasin pentest tools (so results from an SMB scan and, say, an SNMP sweep can be merged without a custom adapter); `--report` is the condensed, per-issue version of `report.md` meant for pasting straight into a reporting tool or a vault page rather than read top to bottom. Both honour masking exactly like every other output — `--reveal` affects them the same way it affects `report.md`.

## 7. Beyond SMB

The share walk, credential model and reporting are built around a small `Backend` interface (`SMBBackend` today, `LocalBackend` for already-collected loot). NFS export enumeration is the natural next protocol and is sketched, not shipped, in this release — see [Limitations and roadmap](limitations.md) for the design and why it is deferred rather than half-built.
