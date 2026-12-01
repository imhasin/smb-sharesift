#!/bin/bash
set -x
echo "nameserver 172.30.0.10" > /etc/resolv.conf
cat > /etc/samba/smb.conf <<C
[global]
  workgroup = CORP
  realm = CORP.LOCAL
  security = ads
  netbios name = FS01
  idmap config * : backend = tdb
  idmap config * : range = 3000-7999
  idmap config CORP : backend = rid
  idmap config CORP : range = 10000-999999
  winbind use default domain = no
  winbind enum users = yes
  vfs objects = acl_xattr
  map acl inherit = yes
  allow insecure wide links = yes
  unix extensions = no
[Public]
  path = /srv/public
  read only = yes
  guest ok = no
[IT$]
  path = /srv/it
  read only = yes
  valid users = "CORP\\jdoe"
[Backups]
  path = /srv/backups
  valid users = "CORP\\Administrator"
C
cat > /etc/krb5.conf <<K
[libdefaults]
  default_realm = CORP.LOCAL
  dns_lookup_kdc = true
K
sed -i 's/^\(passwd\|group\):.*/\1: files winbind/' /etc/nsswitch.conf
mkdir -p /srv/public/policies /srv/it/keys /srv/backups
cat > /srv/public/policies/vpn.txt <<'T'
VPN user: CORP\vpnuser
password: VpnP@ss-2024!
T
printf 'Host: 10.0.0.5\nUser: root\nPassword: RootSSHPass!2024\n' > /srv/public/servers.txt
# Slack-format bot token generated per lab build (random, never valid) instead of being stored in the repo
python3 -c "import secrets,string as s; a=s.ascii_letters+s.digits; d=s.digits; r=lambda c,n:''.join(secrets.choice(c) for _ in range(n)); print('xoxb-'+r(d,12)+'-'+r(d,13)+'-'+r(a,24))" > /srv/it/slack.txt
python3 - <<'P'
import zipfile
with zipfile.ZipFile('/srv/it/keys/archive.zip','w') as z:
    z.writestr('inner/creds.ini','[db]\nuser=sa\npassword=ZipInnerPass#9\n')
P
echo "backup admin pass: BackupOnly1!" > /srv/backups/b.txt
chmod -R a+rX /srv/public /srv/it; chmod 700 /srv/backups
until net ads join -U 'Administrator%LabAdm1n!Pass' 2>&1 | tee /tmp/join.log | grep -q Joined; do sleep 3; cat /tmp/join.log; done
winbindd -D; smbd -F --debug-stdout -d 1 &
nmbd -D 2>/dev/null
wait
