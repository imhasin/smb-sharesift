#!/bin/bash
# Lab seed: users, computers (incl. hostile dNSHostName values), shares with planted secrets.
set -x
H="-H /var/lib/samba/private/sam.ldb"
BASE="DC=corp,DC=local"
samba-tool domain passwordsettings set --complexity=off --min-pwd-length=1 --max-pwd-age=0 $H
samba-tool user create jdoe 'Summer2024!' $H
samba-tool user create svc_audit 'Aud1t-Svc#2024' $H
samba-tool user create nobody1 'Nobody#2024' $H
samba-tool user create lockme 'Lock#2024' $H
samba-tool user create disabled1 'Dis#2024' $H && samba-tool user disable disabled1 $H
samba-tool domain passwordsettings set --account-lockout-threshold=3 $H
# computers
add_comp() { # name dns os [uac]
  samba-tool computer create "$1" $H >/dev/null
  cat > /tmp/m.ldif <<L
dn: CN=$1,CN=Computers,$BASE
changetype: modify
replace: dNSHostName
dNSHostName: $2
-
replace: operatingSystem
operatingSystem: $3
L
  ldbmodify $H /tmp/m.ldif >/dev/null || echo "mod fail $1"
  printf "dn: CN=$1,CN=Computers,$BASE\nchangetype: modify\nreplace: userAccountControl\nuserAccountControl: 4096\n" | ldbmodify $H >/dev/null
}
add_comp FS01 fs01.corp.local "Windows Server 2019 Standard"
add_comp WS01 ws01.corp.local "Windows 10 Enterprise"
add_comp PRINT-01 print-01.corp.local "Windows Server 2016"
add_comp EVIL01 attacker.example.net "Windows Server 2019"
add_comp EVIL02 fs01.corp.local.evil.example "Windows Server 2019"
add_comp EVIL03 '10.9.9.9' "Windows Server 2019"
add_comp OFF01 off01.corp.local "Windows 7" && samba-tool computer disable OFF01 $H 2>/dev/null || \
  ldbmodify $H <<L
dn: CN=OFF01,CN=Computers,$BASE
changetype: modify
replace: userAccountControl
userAccountControl: 4098
L
# stale machine: lastLogonTimestamp 2 years ago (needs relax control, system attr)
ts=$(python3 -c "import time;print(int((time.time()-730*86400+11644473600)*1e7))")
add_comp STALE01 stale01.corp.local "Windows Server 2008 R2"
ldbmodify $H --controls=relax:0 <<L || echo "stale fail"
dn: CN=STALE01,CN=Computers,$BASE
changetype: modify
replace: lastLogonTimestamp
lastLogonTimestamp: $ts
L
# no dNSHostName at all
samba-tool computer create NODNS01 $H
printf "dn: CN=NODNS01,CN=Computers,$BASE\nchangetype: modify\nreplace: userAccountControl\nuserAccountControl: 4096\n" | ldbmodify $H
# >1000 computers to exercise LDAP paging
python3 - <<P > /tmp/bulk.ldif
for i in range(1200):
    n=f"BULK{i:04d}"
    print(f"dn: CN={n},CN=Computers,$BASE\nobjectClass: computer\nsAMAccountName: {n}\$\nuserAccountControl: 4096\ndNSHostName: {n.lower()}.corp.local\noperatingSystem: Windows 10 Pro\n")
P
ldbadd $H /tmp/bulk.ldif >/dev/null && echo bulk ok

# --- shares on the DC
mkdir -p /srv/finance/IT/scripts /srv/finance/HR /srv/restricted /srv/deep
POL=/var/lib/samba/sysvol/corp.local/Policies/{31B2F340-016D-11D2-945F-00C04FB984F9}/Machine/Preferences/Groups
mkdir -p "$POL"
cat > "$POL/Groups.xml" <<X
<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}"><User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}" name="localadmin" image="2" changed="2024-01-01 10:00:00" uid="{0}"><Properties action="U" newName="" fullName="" description="" cpassword="j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw" changeLogon="0" noChange="1" neverExpires="1" acctDisabled="0" userName="localadmin"/></User></Groups>
X
printf '@echo off\r\nnet use Z: \\\\fs01\\finance /user:CORP\\svc_map Zx9!mapPass7\r\n' > /var/lib/samba/sysvol/corp.local/scripts/map_drives.bat
cat > /srv/finance/IT/scripts/deploy.ps1 <<'X'
$pass = ConvertTo-SecureString "P@ssw0rd-Deploy-2024" -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential("CORP\svc_deploy", $pass)
X
# cloud keys are generated fresh per lab build (random, never valid) instead of being stored in the repo
python3 - > /srv/finance/IT/.env <<'X'
import secrets, string
up = string.ascii_uppercase + "234567"
b64 = string.ascii_letters + string.digits + "/+"
print("DB_HOST=sql01.corp.local")
print("DB_PASSWORD=Sup3rS3cretDbPass!")
print("AWS_ACCESS_KEY_ID=AKIA" + "".join(secrets.choice(up) for _ in range(16)))
print("AWS_SECRET_ACCESS_KEY=" + "".join(secrets.choice(b64) for _ in range(40)))
X
cat > /srv/finance/IT/web.config <<'X'
<configuration><connectionStrings><add name="main" connectionString="Server=sql01;Database=fin;User Id=sa;Password=SqlSaPass2024!;" /></connectionStrings></configuration>
X
cat > /srv/finance/IT/unattend.xml <<'X'
<unattend><settings><component><UserAccounts><AdministratorPassword><Value>UABhAHMAcwB3AG8AcgBkADEAMgAzACEAQQBkAG0AaQBuAGkAcwB0AHIAYQB0AG8AcgBQAGEAcwBzAHcAbwByAGQA</Value><PlainText>false</PlainText></AdministratorPassword></UserAccounts></component></settings></unattend>
X
ssh_key=$(python3 -c "print('-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\nQyNTUxOQAAACDx7mXyqKQ3kq2p8Yl0yZr3xYvA8H9Jz2nS6tqLwqQ3dQAAAJh3c2Rmd3Nk\nZgAAAAtzc2gtZWQyNTUxOQAAACDx7mXyqKQ3kq2p8Yl0yZr3xYvA8H9Jz2nS6tqLwqQ3dQ\nAAAEBv8m5qK1Y2Zk9Wk3cXJ0bXp4b2Z1d3JyZWtqZHNma2pzZGZr8e5l8qikN5KtqfGJdM\nma98WLwPB/Sc9p0urai8KkN3UAAAAQcm9vdEBidWlsZGhvc3QxAQIDBA==\n-----END OPENSSH PRIVATE KEY-----')")
echo "$ssh_key" > /srv/finance/IT/id_ed25519
echo "Employee: John Smith SSN 123-45-6789 card 4111 1111 1111 1111" > /srv/finance/HR/payroll.txt
for i in $(seq 1 400); do echo "nothing to see $i" > /srv/finance/HR/filler_$i.txt; done
echo "restricted secret password=TopSecretRestricted1" > /srv/restricted/secret.txt
# deep tree + symlink loop
d=/srv/deep; for i in $(seq 1 40); do d=$d/l$i; done; mkdir -p $d; echo "password=DeepDownPass99" > $d/deep.txt
ln -s /srv/deep /srv/deep/loop
# odd names
mkdir -p "/srv/finance/odd dir"; printf 'pwd=Unicode\xc3\xa9Pass!\n' > "/srv/finance/odd dir/fïlé ünïcode.txt"
echo "api_key = 'ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789'" > "/srv/finance/odd dir/x;y\$z.txt"
dd if=/dev/urandom of=/srv/finance/big.bin bs=1M count=30 2>/dev/null
( head -c 5000000 /dev/zero | tr '\0' 'a'; echo; echo "password=AfterBigPadding1" ) > /srv/finance/IT/big.log
chmod -R a+rX /srv/finance /srv/deep; chmod 700 /srv/restricted
cat >> /etc/samba/smb.conf <<C
[Finance]
  path = /srv/finance
  read only = yes
  valid users = CORP\\jdoe CORP\\svc_audit CORP\\Administrator
[Restricted]
  path = /srv/restricted
  valid users = CORP\\Administrator
[Deep]
  path = /srv/deep
  read only = yes
  follow symlinks = yes
  wide links = yes
[Print\$Fake]
  path = /srv/deep
  browseable = no
C
sed -i '/\[global\]/a\        allow insecure wide links = yes\n        unix extensions = no' /etc/samba/smb.conf
