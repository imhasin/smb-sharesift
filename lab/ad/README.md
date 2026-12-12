# Live AD lab (Samba 4)

A disposable `corp.local` domain for testing discovery and share scanning against a real
LDAP/SMB/Kerberos stack instead of impacket's `smbserver`.

| Host | IP | What it is |
|---|---|---|
| dc01.corp.local | 172.30.0.10 | Samba 4.19 AD DC (LDAP, LDAPS, Kerberos, DNS, SYSVOL/NETLOGON) |
| fs01.corp.local | 172.30.0.20 | Samba domain member (`net ads join`, winbind) |

Seeded by `seed.sh` / `member.sh`:

- users `jdoe / Summer2024!`, `svc_audit`, `lockme` (lockout threshold 3), `disabled1` (disabled)
- 1,209 enabled computer objects (1,200 bulk ones to force LDAP paging past 1,000), plus:
  disabled `OFF01`, stale `STALE01` (lastLogonTimestamp 2 years ago), `NODNS01` (no dNSHostName),
  and three hostile `dNSHostName` values (`attacker.example.net`, `fs01.corp.local.evil.example`, `10.9.9.9`)
- planted secrets: GPP `cpassword` in SYSVOL, `net use` creds in NETLOGON, `.env` with AWS keys,
  `web.config` connection string, base64 `unattend.xml`, OpenSSH key, PowerShell SecureString,
  a GitHub PAT in a file whose name has `;` and `$`, a Unicode path, a Slack token on a hidden `IT$`
  share, a password inside a zip, a 30 MB binary, a 5 MB log with the secret past `--max-size`
- shares the account cannot read (`Restricted`, `Backups`) and a 40-level tree with a symlink loop (`Deep`)

```bash
cd lab/ad
docker compose up -d --build            # ~1 min for provisioning + join
echo "172.30.0.10 dc01.corp.local corp.local
172.30.0.20 fs01.corp.local" | sudo tee -a /etc/hosts

SHARESIFT_LAB_DC=172.30.0.10 pytest -q tests/test_live_ad_lab.py
docker compose down -v
```

Known lab limitation: impacket's Kerberos TGS-REQ is rejected by Samba's Heimdal KDC with
`KRB_AP_ERR_INAPP_CKSUM` (a Samba-vs-impacket interop issue; the same code works against
Windows KDCs), so `-k` cannot be exercised end-to-end here. LDAPS binds also fail on Samba
because it requires sign/seal inside TLS; discovery falls back to LDAP with signing, which
is what Samba's default `ldap server require strong auth = yes` expects.
