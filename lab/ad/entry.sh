#!/bin/bash
set -e
if [ ! -f /var/lib/samba/private/sam.ldb ]; then
  rm -f /etc/samba/smb.conf
  samba-tool domain provision --use-rfc2307 --realm=CORP.LOCAL --domain=CORP --server-role=dc \
     --dns-backend=SAMBA_INTERNAL --adminpass='LabAdm1n!Pass' --host-name=dc01 --host-ip="${DC_IP:-172.30.0.10}"
  printf '[libdefaults]\n  default_realm = CORP.LOCAL\n  dns_lookup_kdc = false\n  rdns = false\n[realms]\n  CORP.LOCAL = {\n    kdc = %s\n  }\n' "${DC_IP:-172.30.0.10}" > /etc/krb5.conf
  /seed.sh > /var/log/seed.log 2>&1 || true
  touch /var/lib/samba/seeded
fi
exec samba -i --debug-stdout -d 1
