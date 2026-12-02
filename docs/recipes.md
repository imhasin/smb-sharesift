# Recipes

Copy-paste one-liners grouped by engagement task. Replace `corp.local`, hosts and creds. All of these are read-only.

## Scan a share / a host

```bash
# every readable share on one computer
sharesift -t fs01.corp.local -u jdoe -d corp.local -p 'Summer2024!'

# only specific shares (glob)
sharesift -t fs01.corp.local -u jdoe -d corp.local --share 'Finance*' --share HR

# a readable admin share too (C$/ADMIN$ — effectively local admin there)
sharesift -t fs01.corp.local -u jdoe -d corp.local --include-admin-shares
```

## Scan a subnet / a list / a whole domain

```bash
# a CIDR or range
sharesift -t 10.10.0.0/24 -u jdoe -d corp.local
sharesift -t 10.10.0.1-50 -u jdoe -d corp.local

# a file of targets (from nxc ldap <dc> --computers, Get-ADComputer, etc.)
sharesift -T servers.txt -u jdoe -d corp.local

# discover every domain computer from the DC's IP, servers only
sharesift --discover --dc-ip 10.0.0.5 -u jdoe -d corp.local --os-filter Server

# review the discovered host list first, scan it later
sharesift --discover-only --dc-ip 10.0.0.5 -u jdoe -d corp.local -o corp-hosts
sharesift -T corp-hosts/hosts.txt -u jdoe -d corp.local
```

## Authenticate without a cleartext password

```bash
sharesift -t fs01 -u svc_audit -d corp.local -H 8846f7eaee8fb117ad06bdd830b7586c   # pass-the-hash
SHARESIFT_PASSWORD='Summer2024!' sharesift -t fs01 -u jdoe -d corp.local            # env, not argv
sharesift -t fs01 -u jdoe -d corp.local -k                                          # Kerberos ccache
```

## Reuse one credentials file across tools / runs

```bash
cat > creds.yml <<'EOF'
smb:
  username: jdoe
  domain: corp.local
  password: Summer2024!
EOF
chmod 600 creds.yml                              # it's a secret; sharesift warns if it isn't owner-only

sharesift -t fs01.corp.local --creds-file creds.yml
sharesift -t 10.10.0.0/24   --creds-file creds.yml --mode quick
sharesift -t fs01.corp.local --creds-file creds.yml -u otheruser   # -u still overrides the file
```

## Only the high-value findings

```bash
# high + critical only (fast wins: cleartext/decrypted passwords, keys, GPP cpassword, NTDS/hives)
sharesift -t fs01 -u jdoe -d corp.local --min-severity high

# just AD plumbing
sharesift -t dc01 -u jdoe -d corp.local --share SYSVOL --share NETLOGON --min-severity high
```

## Offline: a folder you already copied

```bash
# a mounted share, a DFIR image, collected loot — same engine, no network
sharesift --local /mnt/fileserver
sharesift --local ./loot --reveal          # unmasked, for your own triage box
```

## Include binaries on a few important servers

Deep mode is the default. `--scan-binaries` is opt-in because it reads whole executables, DLLs, dumps and databases over the wire.

```bash
sharesift -t fs01,fs02,dc01 -u jdoe -d corp.local --scan-binaries -o deepdive
```

## A lighter pass than the default

```bash
sharesift -t fs01 -u jdoe -d corp.local --mode normal --min-severity low   # no unknown-type sniffing, no info-level hits
sharesift -t fs01 -u jdoe -d corp.local --no-deep-entropy                  # deep mode without the free-floating entropy rule
```

## Keep it quiet on a fragile target

```bash
sharesift -t fs01 -u jdoe -d corp.local --mode quick --per-host 2 --threads 4 --rate-limit 5 --max-time 1800

# --rate-limit paces file-opens/sec across ALL threads combined (a real ceiling);
# --delay is an older per-thread sleep whose effective rate scales with --threads
sharesift -t fs01 -u jdoe -d corp.local --mode quick --per-host 2 --threads 4 --delay 0.05 --max-time 1800
```

## Cut the noise

```bash
sharesift -t fs01 -u jdoe -d corp.local --min-confidence 0.6            # drop weak hits
sharesift -t fs01 -u jdoe -d corp.local --no-pii                       # no cards/SSN/IBAN
sharesift -t fs01 -u jdoe -d corp.local --disable-rule 'gl.*'          # drop imported vendor rules
```

## Machine-readable output / post-processing

```bash
sharesift -t fs01 -u jdoe -d corp.local --format json -o run1
jq -r 'select(.severity=="critical") | [.host,.share,.path,.rule_id] | @tsv' run1/findings.jsonl

# the shared cross-tool schema (schema_version 1.0) - one JSON document for the whole run
sharesift -t fs01 -u jdoe -d corp.local --json -o run1
jq '.findings[] | select(.severity=="critical")' run1/findings.schema.json
```

## Hand findings to a reporting tool / notes vault

```bash
sharesift -t fs01 -u jdoe -d corp.local --report -o run1
# run1/findings-report.md: grouped by severity then by rule, one target/evidence
# table per issue - paste into SysReptor or drop straight into an Obsidian vault
```

## Custom rules for your org's token formats

```bash
sharesift --rules corp.yml --check-rules          # validate the rule file first
sharesift -t fs01 -u jdoe -d corp.local --rules corp.yml
```

## Maintenance

```bash
sharesift --list-rules       # every loaded rule (id, severity, category, name)
sharesift --check-rules      # run each rule's built-in self-tests
sharesift --version
```
