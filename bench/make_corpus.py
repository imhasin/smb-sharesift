#!/usr/bin/env python3
"""Build the labeled benchmark corpus.

    python bench/make_corpus.py OUTDIR [--seed N]

Every value is generated at run time from a seeded RNG using each vendor's real
token *format* (prefixes, lengths, checksums, Luhn, IBAN mod-97, ...). Nothing
here is a live credential, and nothing is committed to the repo: the corpus is
rebuilt on demand, so the same seed always yields the same files.

OUTDIR gets the files; OUTDIR.manifest.json (beside it) describes ground truth:

    { "<relpath>": {"label": "secret"|"clean", "cls": "<class>", "path_only": bool} }

  label      whether the file holds something an auditor must be told about
  cls        what kind (aws-key, gpp, card, payroll, ... / for clean: look-alike type)
  path_only  the file is only identifiable by name or format (kdbx, id_rsa, pfx),
             so content-grep tools are not expected to see it
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import random
import string
import sys
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from tests.corpus import _docx, _w, _xlsx, gpp_encrypt  # noqa: E402

B62 = string.digits + string.ascii_uppercase + string.ascii_lowercase
ALNUM = string.ascii_letters + string.digits


class Gen:
    """Format-faithful random credential generators."""

    def __init__(self, seed: int):
        self.r = random.Random(seed)

    def s(self, n, alphabet=ALNUM):
        return "".join(self.r.choice(alphabet) for _ in range(n))

    def hexs(self, n):
        return self.s(n, "0123456789abcdef")

    def b62crc(self, body):
        crc, out = zlib.crc32(body.encode()), ""
        for _ in range(6):
            crc, rem = divmod(crc, 62)
            out = B62[rem] + out
        return out

    # --- API keys / tokens -------------------------------------------------
    def aws_id(self):
        return "AKIA" + self.s(16, string.ascii_uppercase + "234567")

    def aws_secret(self):
        return self.s(40, ALNUM + "+/")

    def github_pat(self):
        body = self.s(30)
        return "ghp_" + body + self.b62crc(body)

    def slack_bot(self):
        return f"xoxb-{self.s(12, string.digits)}-{self.s(12, string.digits)}-{self.s(24)}"

    def stripe_live(self):
        return "sk_live_" + self.s(24)

    def google_key(self):
        return "AIza" + self.s(35, ALNUM + "_-")

    def sendgrid(self):
        return f"SG.{self.s(22, ALNUM + '_-')}.{self.s(43, ALNUM + '_-')}"

    def twilio_sid(self):
        return "AC" + self.hexs(32)

    def openai(self):
        return "sk-proj-" + self.s(48, ALNUM + "_-")

    def npm(self):
        body = self.s(30)
        return "npm_" + body + self.b62crc(body)

    def jwt(self):
        def b64(d):
            return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")

        return (b64({"alg": "HS256", "typ": "JWT"}) + "." +
                b64({"sub": "svc-reporting", "role": "admin", "iat": 1700000000}) + "." +
                self.s(43, ALNUM + "_-"))

    def azure_storage_key(self):
        return base64.b64encode(bytes(self.r.randrange(256) for _ in range(64))).decode()

    def pem_rsa(self):
        raw = base64.b64encode(bytes(self.r.randrange(256) for _ in range(1190))).decode()
        lines = "\n".join(raw[i:i + 64] for i in range(0, len(raw), 64))
        return f"-----BEGIN RSA PRIVATE KEY-----\n{lines}\n-----END RSA PRIVATE KEY-----\n"

    # --- passwords -----------------------------------------------------------
    def password(self):
        words = ["Spring", "Winter", "Summer", "Autumn", "Falcon", "Orion", "Delta", "Maple", "Cobalt", "Tiger"]
        return f"{self.r.choice(words)}-{self.r.choice(words)}{self.r.randrange(10, 99)}{self.r.choice('!@#$%')}"

    def strongpw(self):
        return self.s(14, ALNUM + "!@#$%^&*")

    # --- financial -----------------------------------------------------------
    def card(self, prefix="4", length=16):
        digits = [int(c) for c in prefix] + [self.r.randrange(10) for _ in range(length - len(prefix) - 1)]
        total = 0
        for i, d in enumerate(reversed(digits)):
            d = d * 2 if i % 2 == 0 else d
            total += d - 9 if d > 9 else d
        digits.append((10 - total % 10) % 10)
        return "".join(map(str, digits))

    def card_invalid(self):
        while True:
            n = "4" + self.s(15, string.digits)
            if not self.luhn(n):
                return n

    @staticmethod
    def luhn(n):
        t = 0
        for i, c in enumerate(reversed(n)):
            d = int(c) * (2 if i % 2 else 1)
            t += d - 9 if d > 9 else d
        return t % 10 == 0

    def iban(self, cc="DE", bban_len=18):
        bban = self.s(bban_len, string.digits)
        rearr = bban + "".join(str(ord(c) - 55) for c in cc) + "00"
        chk = 98 - int(rearr) % 97
        return f"{cc}{chk:02d}{bban}"

    def ssn(self):
        return f"{self.r.randrange(100, 665)}-{self.r.randrange(10, 99)}-{self.r.randrange(1000, 9999)}"

    FED_PREFIXES = set(range(0, 13)) | set(range(21, 33)) | set(range(61, 73)) | {80}

    def routing(self):
        while True:
            d = [self.r.randrange(10) for _ in range(8)]
            c = (3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5])) % 10
            c = (10 - c) % 10
            if int("".join(map(str, d[:2]))) in self.FED_PREFIXES:
                return "".join(map(str, d)) + str(c)

    def acct(self):
        return self.s(10, string.digits)

    def bip39(self, n=12):
        """A checksum-valid BIP-39 mnemonic (words from the real 2048-word list)."""
        import hashlib
        from importlib import resources

        # scansecret-core is now its own separate repo/package (not a subdirectory of
        # this one), so its data file is reached through the installed package,
        # not a relative sibling-directory path.
        words = resources.files("scansecret_core").joinpath("data", "bip39_english.txt").read_text().split()
        ent_bits = n * 11 * 32 // 33
        ent = bytes(self.r.randrange(256) for _ in range(ent_bits // 8))
        bits = bin(int.from_bytes(ent, "big"))[2:].zfill(ent_bits)
        bits += bin(hashlib.sha256(ent).digest()[0])[2:].zfill(8)[: ent_bits // 32]
        return " ".join(words[int(bits[i:i + 11], 2)] for i in range(0, len(bits), 11))

    def wif(self):
        """A valid compressed-or-not Bitcoin WIF private key (base58check, version 0x80)."""
        import hashlib

        payload = b"\x80" + bytes(self.r.randrange(256) for _ in range(32))
        raw = payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
        n, out = int.from_bytes(raw, "big"), ""
        alpha = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
        while n:
            n, r = divmod(n, 58)
            out = alpha[r] + out
        return out

    def nacha(self, n=3):
        """A well-formed NACHA file: file header, batch header, n entry-detail records, trailers."""
        def pad(x, w):
            return x.ljust(w)[:w]

        lines = ["101 " + "091000019" + " " + "123456789" + "240301" + "1200A094101" + pad("FIRST BANK", 23) + pad("ACME CORP", 23) + pad("", 8)]
        lines.append("5200" + pad("ACME CORP", 16) + pad("", 20) + "1123456789" + "PPD" + pad("PAYROLL", 10) + "240301240301   1" + "09100001" + "0000001")
        for i in range(n):
            rt = self.routing()
            lines.append("622" + rt + pad(self.acct(), 17) + str(self.r.randrange(100000, 900000)).zfill(10) + pad(f"EMP{i:04d}", 15) + pad(f"EMPLOYEE {i}", 22) + "  0" + "09100001" + str(i + 1).zfill(7))
        lines.append("8200" + str(n).zfill(6) + "0" * 10 + "0" * 12 + "0" * 12 + "1123456789" + pad("", 25) + "09100001" + "0000001")
        lines.append("9000001000001" + str(n).zfill(8) + "0" * 10 + "0" * 12 + "0" * 12 + pad("", 39))
        return "\n".join(lines) + "\n"

    def pfx(self, password):
        """A real PKCS#12 bundle (self-signed cert + RSA key) protected by `password`."""
        import datetime

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives.serialization import pkcs12
        from cryptography.x509.oid import NameOID

        key = rsa.generate_private_key(65537, 2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "*.corp.local")])
        now = datetime.datetime(2024, 1, 1)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=3650)).sign(key, hashes.SHA256()))
        enc = serialization.BestAvailableEncryption(password.encode()) if password else serialization.NoEncryption()
        return pkcs12.serialize_key_and_certificates(b"wildcard", key, cert, None, enc)


class Corpus:
    def __init__(self, root, g: Gen):
        self.root, self.g, self.m = root, g, {}

    def pos(self, rel, data, cls, path_only=False):
        _w(self.root, rel, data)
        self.m[rel] = {"label": "secret", "cls": cls, "path_only": path_only}

    def neg(self, rel, data, cls):
        _w(self.root, rel, data)
        self.m[rel] = {"label": "clean", "cls": cls, "path_only": False}


# ============================================================================
def positives(c: Corpus):
    g = c.g
    P = c.pos

    # ---- passwords: config files ------------------------------------------------
    P("Web/intranet/web.config",
      f'<configuration><connectionStrings><add name="Main" connectionString="Server=sql01;Database=Intranet;'
      f'User Id=intranet_app;Password={g.password()};" /></connectionStrings></configuration>', "conn-string")
    P("Web/api/appsettings.Production.json",
      json.dumps({"ConnectionStrings": {"Default": f"Server=sql02.corp.local;Database=Orders;User ID=svc_orders;"
                                                  f"Password={g.password()};Encrypt=True"}}, indent=2), "conn-string")
    P("Apps/crm/.env", f"APP_ENV=production\nDB_HOST=db03\nDB_USER=crm\nDB_PASSWORD={g.password()}\nCACHE_TTL=300\n", "env-password")
    P("Apps/hr/config.ini", f"[database]\nhost=hr-sql\nuser=hrapp\npassword={g.password()}\n\n[ui]\ntheme=dark\n", "ini-password")
    P("Apps/legacy/settings.php", f"<?php\n$db_host='localhost';\n$db_user='wp';\n$db_pass = '{g.password()}';\n", "php-password")
    P("Apps/java/application.properties",
      f"spring.datasource.url=jdbc:mysql://db04/app\nspring.datasource.username=app\nspring.datasource.password={g.password()}\n", "properties-password")
    P("Apps/tomcat/conf/tomcat-users.xml",
      f'<tomcat-users><user username="deployer" password="{g.password()}" roles="manager-script"/></tomcat-users>', "xml-password")
    P("Apps/etl/jobs/etl.py", f"import psycopg2\nconn = psycopg2.connect(host='dwh', user='etl', password='{g.password()}')\n", "code-password")
    P("Apps/etl/jobs/load.cs", f'var cs = "Server=dwh;User Id=etl;Password={g.password()};";\n', "code-password")
    P("Apps/ldap/ldap.conf", f"uri ldap://dc01.corp.local\nbinddn CN=svc_ldap,OU=Service,DC=corp,DC=local\nbindpw {g.password()}\n", "bind-password")
    P("Apps/ftp/filezilla/sitemanager.xml",
      f'<FileZilla3><Servers><Server><Host>ftp.partner.example</Host><User>exports</User><Pass>{g.password()}</Pass></Server></Servers></FileZilla3>', "xml-password")
    P("Apps/wp/wp-config.php", f"<?php\ndefine('DB_NAME','wp');\ndefine('DB_USER','wp');\ndefine('DB_PASSWORD','{g.password()}');\n", "php-password")
    P("Apps/nginx/htpasswd.bak", f"admin:$apr1${g.s(8)}${g.s(22, ALNUM + './')}\n", "hash")

    # ---- passwords: scripts -------------------------------------------------------
    P("Scripts/deploy.ps1",
      f'$p = ConvertTo-SecureString "{g.password()}" -AsPlainText -Force\n$c = New-Object PSCredential("CORP\\svc_deploy",$p)\n', "ps-cred")
    P("Scripts/mount.bat", f"net use Z: \\\\fs01\\data /user:CORP\\backup {g.password()} /persistent:yes\n", "bat-netuse")
    P("Scripts/backup.sh", f"#!/bin/bash\nmysqldump -u root -p{g.password()} -h db01 app > /backup/app.sql\n", "shell-password")
    P("Scripts/rsync.sh", f"sshpass -p '{g.password()}' rsync -a /data backup@10.0.0.9:/srv\n", "shell-password")
    P("Scripts/runas.cmd", f"runas /user:CORP\\Administrator /savecred \"cmd\"\nPsExec.exe \\\\srv01 -u CORP\\adm -p {g.password()} cmd\n", "cmd-password")
    P("Scripts/curl_api.sh", f"curl -u svc_report:{g.password()} https://reports.corp.local/api/export\n", "basic-auth")
    P("Scripts/sqlcmd.bat", f"sqlcmd -S sql01 -U sa -P {g.password()} -Q \"BACKUP DATABASE x TO DISK='x.bak'\"\n", "cmd-password")
    P("Scripts/add_user.sql", f"CREATE LOGIN reporting WITH PASSWORD = '{g.password()}';\nALTER LOGIN sa WITH PASSWORD = '{g.password()}';\n", "sql-password")
    pw = g.password()
    P("Scripts/Invoke-Join.ps1",
      "$u='CORP\\joiner'\n$pw = '" + pw + "'\nAdd-Computer -DomainName corp.local -Credential (New-Object PSCredential($u,(ConvertTo-SecureString $pw -AsPlainText -Force)))\n", "ps-cred")
    enc = base64.b64encode(f"Invoke-WebRequest https://x.corp -Headers @{{Authorization='Bearer {g.s(32)}'}}".encode("utf-16-le")).decode()
    P("Scripts/task.cmd", f"powershell.exe -NoP -EncodedCommand {enc}\n", "ps-encoded")

    # ---- Windows deployment leftovers ----------------------------------------------
    unattend_pw = base64.b64encode((g.password() + "Password").encode("utf-16-le")).decode()
    P("Deploy/unattend.xml",
      f'<unattend><settings pass="oobeSystem"><component><AutoLogon><Password><Value>{unattend_pw}</Value>'
      f'<PlainText>false</PlainText></Password><Username>Administrator</Username></AutoLogon></component></settings></unattend>', "unattend")
    P("Deploy/sysprep/Panther/unattend.xml",
      f"<unattend><UserAccounts><AdministratorPassword><Value>{g.password()}</Value><PlainText>true</PlainText></AdministratorPassword></UserAccounts></unattend>", "unattend")
    P("SYSVOL/corp.local/Policies/{31B2F340-016D-11D2-945F-00C04FB984F9}/Machine/Preferences/Groups/Groups.xml",
      f'<?xml version="1.0"?><Groups><User name="localadmin" cpassword="{gpp_encrypt(g.password())}" userName="localadmin"/></Groups>', "gpp")
    P("SYSVOL/corp.local/Policies/{6AC1786C-016F-11D2-945F-00C04fB984F9}/Machine/Preferences/Services/Services.xml",
      f'<NTServices><NTService name="Backup" accountName="CORP\\svc" cpassword="{gpp_encrypt(g.password())}"/></NTServices>', "gpp")
    P("Deploy/MDT/Bootstrap.ini", f"[Settings]\nPriority=Default\n[Default]\nDeployRoot=\\\\mdt01\\DeploymentShare$\nUserID=mdt_join\nUserPassword={g.password()}\nUserDomain=CORP\n", "mdt")
    P("Deploy/MDT/CustomSettings.ini", f"[Default]\nJoinDomain=corp.local\nDomainAdmin=svc_join\nDomainAdminPassword={g.password()}\n", "mdt")
    P("Deploy/sccm/TSVariables.xml", f'<variable name="_SMSTSReserved1"><value>NetworkAccessPassword={g.password()}</value></variable>', "sccm")

    # ---- credentials in documents -----------------------------------------------------
    P("IT/passwords.txt", f"firewall admin / {g.password()}\nvpn portal: ops_admin  {g.password()}\nesx01 root {g.password()}\n", "notes-file")
    P("IT/Server Credentials.docx", _docx(["Server inventory", f"SQL01 sa password: {g.password()}",
                                           f"Backup account: svc_backup / {g.password()}"]), "docx-password")
    P("IT/network_accounts.xlsx", _xlsx([["Host", "Username", "Password"], ["fw01", "admin", g.password()],
                                         ["sw02", "netops", g.password()]]), "xlsx-password")
    P("IT/onboarding.docx", _docx(["New starter pack", "Default initial password for the helpdesk: " + g.password(),
                                   "Wi-Fi key (staff): " + g.strongpw()]), "docx-password")
    P("Helpdesk/reset_log.txt", f"2024-03-02 reset for jsmith -> new temp password {g.password()}\n2024-03-04 reset for akhan -> temp pw: {g.password()}\n", "notes-file")
    P("IT/wifi.xml", f'<WLANProfile><MSM><security><sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>{g.strongpw()}</keyMaterial></sharedKey></security></MSM></WLANProfile>', "wifi")
    P("Users/kim/Desktop/vpn.rdp", f"full address:s:10.1.1.5\nusername:s:CORP\\kim\npassword 51:b:{g.hexs(120).upper()}\n", "rdp")
    P("Users/kim/Documents/client.ovpn", f"client\nremote vpn.corp.example 1194\n<auth-user-pass>\nkim\n{g.password()}\n</auth-user-pass>\n", "ovpn")

    # ---- API keys and tokens -------------------------------------------------------------
    P("Dev/scripts/aws_deploy.sh", f"export AWS_ACCESS_KEY_ID={g.aws_id()}\nexport AWS_SECRET_ACCESS_KEY={g.aws_secret()}\naws s3 sync . s3://prod-assets\n", "aws-key")
    P("Users/dev/.aws/credentials", f"[default]\naws_access_key_id = {g.aws_id()}\naws_secret_access_key = {g.aws_secret()}\n", "aws-key")
    P("Dev/ci/github_release.sh", f"GITHUB_TOKEN={g.github_pat()}\ngh release create v1\n", "github-token")
    P("Dev/bots/slack.py", f"SLACK_BOT_TOKEN = '{g.slack_bot()}'\n", "slack-token")
    P("Dev/billing/payments.js", f"const stripe = require('stripe')('{g.stripe_live()}');\n", "stripe-key")
    P("Dev/maps/index.html", f'<script src="https://maps.googleapis.com/maps/api/js?key={g.google_key()}"></script>\n', "google-key")
    P("Dev/mail/send.py", f"sg = SendGridAPIClient('{g.sendgrid()}')\n", "sendgrid-key")
    P("Dev/sms/twilio.cfg", f"account_sid={g.twilio_sid()}\nauth_token={g.hexs(32)}\n", "twilio")
    P("Dev/ai/client.py", f"client = OpenAI(api_key='{g.openai()}')\n", "openai-key")
    P("Dev/web/.npmrc", f"//registry.npmjs.org/:_authToken={g.npm()}\n", "npm-token")
    P("Dev/api/requests.http", f"GET https://api.corp.local/v1/users\nAuthorization: Bearer {g.jwt()}\n", "jwt")
    P("Dev/storage/backup.cfg", f"DefaultEndpointsProtocol=https;AccountName=corpbackup;AccountKey={g.azure_storage_key()};EndpointSuffix=core.windows.net\n", "azure-storage")
    P("Dev/infra/terraform.tfvars", f'db_password = "{g.password()}"\naws_secret = "{g.aws_secret()}"\n', "terraform")
    P("Dev/k8s/kubeconfig", f"apiVersion: v1\nkind: Config\nusers:\n- name: admin\n  user:\n    token: {g.s(40)}\n", "kube-token")
    P("Dev/docker/config.json", json.dumps({"auths": {"registry.corp.local": {"auth": base64.b64encode(f"ci:{g.password()}".encode()).decode()}}}), "docker-auth")
    P("Dev/python/.pypirc", f"[pypi]\nusername = __token__\npassword = pypi-{g.s(70, ALNUM + '_-')}\n", "pypi-token")
    P("Dev/ansible/vars.yml", f"ansible_user: deploy\nansible_password: {g.password()}\napi_key: {g.hexs(40)}\n", "yaml-secret")
    P("Dev/app/settings.py", f"SECRET_KEY = '{g.s(50, ALNUM + '!@#$%^&*(-_=+)')}'\nAPI_TOKEN = '{g.hexs(40)}'\n", "framework-secret")
    P("Dev/ci/Jenkinsfile", f"pipeline {{ environment {{ DEPLOY_KEY = '{g.s(36)}' }} }}\n", "ci-secret")
    P("Keys/service_key.txt", g.pem_rsa(), "private-key")
    P("Keys/id_rsa", g.pem_rsa(), "private-key")
    P("Dev/config/client_secret.json", json.dumps({"web": {"client_id": g.s(12, string.digits) + ".apps.googleusercontent.com",
                                                          "client_secret": "GOCSPX-" + g.s(28, ALNUM + "_-")}}), "oauth-secret")

    # ---- path/format-only ---------------------------------------------------------------
    P("IT/Vault/company.kdbx", b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5" + os.urandom(2048), "keepass", True)
    P("Backups/dc01/ntds.dit", b"\xef\xcd\xab\x89" + os.urandom(4096), "ntds", True)
    P("Backups/dc01/SYSTEM", b"regf" + os.urandom(2048), "hive", True)
    P("Backups/dc01/SAM", b"regf" + os.urandom(2048), "hive", True)
    P("Certs/wildcard_corp.pfx", g.pfx(g.password()), "pfx", True)
    P("Certs/legacy_vpn.pfx", g.pfx(""), "pfx-empty-password", True)
    P("Users/admin/.ssh/id_ed25519", b"-----BEGIN OPENSSH PRIVATE KEY-----\n" + base64.b64encode(os.urandom(300)) + b"\n-----END OPENSSH PRIVATE KEY-----\n", "private-key")
    P("Users/admin/AppData/Roaming/Mozilla/Firefox/Profiles/x.default/logins.json", json.dumps({"logins": [{"hostname": "https://x", "encryptedPassword": base64.b64encode(os.urandom(40)).decode()}]}), "browser-creds", True)
    P("Dev/vpn/pre-shared.psk", g.s(32), "psk", True)

    # ---- financial ---------------------------------------------------------------------------
    P("Finance/cards/customer_cards.csv",
      "name,card,exp,cvv\n" + "\n".join(f"Cust {i},{g.card(p, l)},0{g.r.randrange(1, 9)}/2{g.r.randrange(6, 9)},{g.r.randrange(100, 999)}"
                                         for i, (p, l) in enumerate([("4", 16), ("51", 16), ("37", 15), ("6011", 16), ("4", 16)])) + "\n", "card")
    P("Finance/payments/failed_charges.txt", f"Retry list:\n{g.card('4')}  exp 09/27 cvv {g.r.randrange(100, 999)}\n{g.card('5')} 11/26\n", "card")
    P("Finance/treasury/vendors_iban.csv", "vendor,iban,bic\n" + "\n".join(f"V{i},{g.iban(cc, n)},DEUTDEFF" for i, (cc, n) in enumerate([("DE", 18), ("GB", 18), ("NL", 10), ("FR", 23)])) + "\n", "iban")
    P("Finance/AP/wire_instructions.docx", _docx(["Wire instructions for Northwind Ltd", f"IBAN: {g.iban('GB', 18)}", "SWIFT/BIC: BARCGB22", f"Account: {g.acct()}"]), "iban")
    P("HR/employees_ssn.csv", "id,name,ssn,dob\n" + "\n".join(f"{i},Emp {i},{g.ssn()},19{g.r.randrange(60, 99)}-0{g.r.randrange(1, 9)}-1{g.r.randrange(0, 9)}" for i in range(6)) + "\n", "ssn")
    P("HR/W-2_2023_summary.txt", "W-2 batch 2023\n" + "\n".join(f"Employee SSN {g.ssn()}  wages {g.r.randrange(40000, 190000)}.00" for _ in range(4)) + "\n", "ssn")
    P("HR/payroll_2024.xlsx", _xlsx([["Employee", "Salary", "Bank Account", "Routing", "SSN"]] +
                                    [[f"Emp {i}", str(g.r.randrange(50000, 210000)), g.acct(), g.routing(), g.ssn()] for i in range(5)]), "payroll")
    P("HR/direct_deposit_forms.csv", "employee,routing_number,account_number,account_type\n" +
      "\n".join(f"Emp {i},{g.routing()},{g.acct()},checking" for i in range(5)) + "\n", "bank-account")
    P("Finance/bank/statement_oct.txt", f"ACME CORP  Business Checking\nRouting {g.routing()}  Account {g.acct()}\nBalance 482,113.20\n", "bank-account")
    P("Finance/AP/ach_batch.nacha", g.nacha(), "bank-account")
    P("Finance/treasury/mt103.txt", f":20:PAY{g.s(8, string.digits)}\n:32A:240301EUR125000,\n:50K:/{g.iban('DE', 18)}\nACME GMBH\n:57A:DEUTDEFF\n:59:/{g.iban('FR', 23)}\nSUPPLIER SA\n", "iban")
    P("Finance/crypto/wallet_backup.txt", f"Treasury wallet seed:\n{g.bip39(12)}\n", "crypto-seed")
    P("Finance/crypto/btc_key.txt", f"private key (WIF): {g.wif()}\n", "crypto-key")
    P("Finance/tax/tax_ids.csv", "entity,ein,note\n" + "\n".join(f"Sub {i},{g.r.randrange(10, 99)}-{g.r.randrange(1000000, 9999999)},EIN" for i in range(4)) + "\n", "tax-id")
    P("Finance/Q4_board_confidential.docx", _docx(["CONFIDENTIAL - board only", "Unreleased Q4 revenue: $48.2M, guidance cut",
                                                     "MNPI - do not distribute before earnings call"]), "mnpi")


# ============================================================================
def negatives(c: Corpus):
    g = c.g
    N = c.neg

    # ---- docs and templates that merely mention secrets -------------------------------------
    N("Docs/README.md", "# Setup\nSet the database password in `config.ini` before first run.\nNever commit passwords or API keys.\n", "prose")
    N("Docs/password_policy.docx", _docx(["Password policy", "Passwords must be at least 14 characters and changed every 90 days.",
                                           "Do not share your password. Use the password manager."]), "policy-doc")
    N("Docs/onboarding_faq.txt", "Q: I forgot my password. A: Use the self-service reset portal.\nQ: Where do I get an API key? A: Ask your team lead.\n", "prose")
    N("Docs/howto_vpn.md", "1. Open the client\n2. Enter your username and password\n3. Approve the MFA prompt\n", "prose")
    N("Templates/config.ini.template", "[database]\nhost=%DB_HOST%\nuser=%DB_USER%\npassword=%DB_PASSWORD%\n", "template")
    N("Templates/.env.example", "DB_USER=your_user\nDB_PASSWORD=your_password_here\nAPI_KEY=<your-api-key>\nSECRET_KEY=changeme\n", "template")
    N("Templates/settings.sample.json", json.dumps({"password": "REPLACE_ME", "token": "xxxxxxxx", "apiKey": "YOUR_API_KEY"}), "template")
    N("Templates/web.config.dist", '<add name="Main" connectionString="Server=${DB_SERVER};Database=${DB_NAME};User Id=${DB_USER};Password=${DB_PASS};" />', "template")
    N("Templates/docker-compose.yml", "services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}\n", "template")
    N("Templates/ansible_vault_ref.yml", "ansible_password: \"{{ vault_ansible_password }}\"\napi_key: \"{{ lookup('env','API_KEY') }}\"\n", "template")
    N("Dev/docs/aws_example.md", "Example: AKIAIOSFODNN7EXAMPLE / wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n", "doc-example")
    N("Dev/docs/stripe_test.md", "Use your own sandbox key (it starts with sk_test_) in staging.\n", "doc-example")
    N("Dev/docs/jwt_io.md", "Paste a token into jwt.io to decode its header and claims (do not paste production tokens).\n", "doc-example")

    # ---- code that handles credentials without containing them --------------------------------
    N("Dev/app/auth.py", "def login(request):\n    username = request.form['username']\n    password = request.form['password']\n    return check_password(username, password)\n", "code-var")
    N("Dev/app/Login.java", "String password = getPasswordFromVault();\nString token = System.getenv(\"API_TOKEN\");\nconn = DriverManager.getConnection(url, user, password);\n", "code-var")
    N("Dev/app/db.cs", 'var cs = Configuration["ConnectionStrings:Default"];\nstring password = Console.ReadLine();\nvar pw = reader["Password"].ToString();\n', "code-var")
    N("Dev/app/login.html", '<form><input type="text" name="user"><input type="password" name="password" placeholder="Password"></form>', "ui")
    N("Dev/app/strings.json", json.dumps({"password": "Password", "confirm_password": "Confirm password", "forgot_password": "Forgot your password?", "api_key": "API key"}), "ui")
    N("Dev/db/schema.sql", "CREATE TABLE users (\n  id INT PRIMARY KEY,\n  username VARCHAR(64),\n  password VARCHAR(255),\n  password_hash CHAR(60)\n);\n", "schema")
    N("Dev/db/xsd/credentials.xsd", '<xs:element name="Password" type="xs:string"/><xs:element name="ApiKey" type="xs:string"/>', "schema")
    N("Dev/app/config.js", "module.exports = { password: process.env.DB_PASSWORD, apiKey: process.env.API_KEY };\n", "code-var")
    N("Dev/app/test_auth.py", "def test_login():\n    assert login('alice', 'password') is None\n    password = 'test'\n", "test-fixture")
    N("Dev/app/hash_util.py", "import hashlib\ndef h(p): return hashlib.sha256(p.encode()).hexdigest()\n", "code")
    N("Dev/scripts/prompt.ps1", "$pw = Read-Host -AsSecureString 'Password'\n$cred = New-Object PSCredential($user, $pw)\n", "code-var")
    N("Dev/scripts/getpass.sh", "read -s -p 'Password: ' PASS\nmysql -u root -p\"$PASS\" -e 'select 1'\n", "code-var")
    N("Dev/scripts/env_use.sh", "mysqldump -u root -p\"${MYSQL_PWD}\" app > out.sql\ncurl -H \"Authorization: Bearer $TOKEN\" https://x\n", "code-var")

    # ---- high-entropy non-secrets -------------------------------------------------------------
    N("Dev/build/commits.txt", "\n".join(g.hexs(40) for _ in range(30)) + "\n", "git-sha")
    N("Dev/build/package-lock.json", json.dumps({"packages": {f"node_modules/p{i}": {"version": "1.0.0", "integrity": "sha512-" + base64.b64encode(os.urandom(64)).decode()} for i in range(12)}}), "integrity-hash")
    N("Dev/build/uuids.csv", "id\n" + "\n".join(f"{g.hexs(8)}-{g.hexs(4)}-4{g.hexs(3)}-a{g.hexs(3)}-{g.hexs(12)}" for _ in range(40)) + "\n", "uuid")
    N("Dev/web/logo.svg.b64", base64.b64encode(os.urandom(3000)).decode(), "base64-blob")
    N("Dev/web/vendor/jquery.min.js", "!function(e,t){var n=" + ",".join(f"a{i}=function(e){{return e+{i}}}" for i in range(300)) + ";}(window);\n", "minified-js")
    N("Dev/web/app.min.js", "".join(f"var {g.s(2)}{i}='{g.s(24)}';" for i in range(120)), "minified-js")
    N("Dev/web/fonts.css", "@font-face{src:url(data:font/woff2;base64," + base64.b64encode(os.urandom(2400)).decode() + ")}", "base64-blob")
    N("Logs/app.log", "\n".join(f"2024-05-0{i % 9 + 1} 10:2{i % 10}:11 INFO request id={g.hexs(32)} user=jdoe status=200" for i in range(60)) + "\n", "log-hash")
    N("Logs/auth.log", "\n".join(f"May  3 10:0{i % 10}:11 srv sshd[1{i}]: Accepted publickey for deploy from 10.0.0.{i + 3} port 22" for i in range(30)) + "\n", "log")
    N("Certs/server.crt", "-----BEGIN CERTIFICATE-----\n" + "\n".join(base64.b64encode(os.urandom(48)).decode() for _ in range(18)) + "\n-----END CERTIFICATE-----\n", "public-cert")
    N("Certs/public.pem", "-----BEGIN PUBLIC KEY-----\n" + "\n".join(base64.b64encode(os.urandom(48)).decode() for _ in range(6)) + "\n-----END PUBLIC KEY-----\n", "public-key")
    N("Dev/ssh/known_hosts", "\n".join(f"host{i} ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{g.s(43)}" for i in range(10)) + "\n", "known-hosts")
    N("Dev/ssh/id_rsa.pub", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAB" + g.s(360) + " dev@corp\n", "public-key")
    N("Dev/build/checksums.txt", "\n".join(f"{g.hexs(64)}  release-{i}.zip" for i in range(20)) + "\n", "checksums")
    N("Dev/build/yarn.lock", "\n".join(f'"pkg{i}@^1.0":\n  resolved "https://registry/p{i}.tgz#{g.hexs(40)}"\n  integrity sha1-{g.s(27)}=' for i in range(25)) + "\n", "lockfile")

    # ---- numbers that look financial but are not ------------------------------------------------
    N("Finance/inventory/skus.csv", "sku,qty\n" + "\n".join(f"{g.card_invalid()},{g.r.randrange(1, 90)}" for _ in range(30)) + "\n", "luhn-fail")
    N("Finance/orders/order_ids.txt", "\n".join(f"ORD-{g.s(16, string.digits)}" for _ in range(25)) + "\n", "order-id")
    N("Finance/shipping/tracking.csv", "tracking\n" + "\n".join("1Z" + g.s(16, string.ascii_uppercase + string.digits) for _ in range(20)) + "\n", "tracking")
    N("Finance/reports/Q3_summary.xlsx", _xlsx([["Region", "Revenue", "Cost"], ["EMEA", "1204000", "880300"], ["APAC", "902000", "611200"]]), "report")
    N("Finance/reports/budget_template.csv", "dept,budget,notes\nIT,120000,hardware\nHR,60000,training\n", "report")
    N("Finance/reports/invoice_template.docx", _docx(["INVOICE", "Bill to: ____", "Amount due: ____", "Please pay within 30 days"]), "template")
    N("HR/org_chart.csv", "name,title,manager\nA. Lee,CFO,CEO\nB. Ray,Controller,CFO\n", "hr-public")
    N("HR/phone_list.txt", "\n".join(f"Ext {i}: 555-01{i:02d}" for i in range(30)) + "\n", "phones")
    N("Finance/policies/expense_policy.docx", _docx(["Expense policy", "Corporate cards must be reconciled monthly.", "Report lost cards immediately."]), "policy-doc")
    N("Dev/data/zip_codes.csv", "zip,city\n" + "\n".join(f"{g.s(5, string.digits)},Town{i}" for i in range(40)) + "\n", "zip")
    N("Dev/data/timestamps.csv", "ts\n" + "\n".join(str(1700000000 + i * 977) for i in range(50)) + "\n", "epoch")
    N("Dev/data/ipv6.txt", "\n".join(f"2001:db8:{g.hexs(4)}:{g.hexs(4)}::{i}" for i in range(20)) + "\n", "ip")
    N("Dev/data/translations.json", json.dumps({"login": {"title": "Sign in", "password_label": "Password", "api_key_hint": "Paste your API key here"}}), "ui")
    N("Public/wiki/Troubleshooting.md", "If you see 'invalid password' check caps lock. Tokens expire after 1h; request a new token via the portal.\n", "prose")
    N("Public/news/lorem.txt", ("Lorem ipsum dolor sit amet, consectetur adipiscing elit. " * 40) + "\n", "prose")
    N("Dev/app/Makefile", "build:\n\tgo build ./...\ntest:\n\tgo test ./...\n", "code")
    N("Dev/app/main.go", 'package main\nimport "fmt"\nfunc main() { fmt.Println("hello") }\n', "code")
    N("Dev/app/readme_creds.txt", "Credentials are stored in the vault. Request access from the platform team.\n", "prose")
    # bulk benign source files that mention auth words
    for i in range(60):
        N(f"Dev/src/mod{i}.py",
          f"import os\n\ndef connect_{i}(host, user):\n    password = os.environ['DB_PASSWORD']\n    token = fetch_token(user)\n    return Client(host, user, password, token, retries={i % 5})\n", "code-bulk")
    for i in range(30):
        N(f"Dev/src/Config{i}.cs",
          f'public class Config{i} {{\n  public string Password {{ get; set; }}\n  public string ApiKey {{ get; set; }}\n  static string Cs = Configuration["Db:{i}"];\n}}\n', "code-bulk")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("outdir")
    ap.add_argument("--seed", type=int, default=1337)
    ap.add_argument("--manifest", help="ground-truth file (default: OUTDIR.manifest.json, kept out of the scanned tree)")
    a = ap.parse_args()
    os.makedirs(a.outdir, exist_ok=True)
    c = Corpus(a.outdir, Gen(a.seed))
    positives(c)
    negatives(c)
    with open(a.manifest or a.outdir.rstrip("/") + ".manifest.json", "w") as fh:
        json.dump(c.m, fh, indent=1, sort_keys=True)
    npos = sum(v["label"] == "secret" for v in c.m.values())
    print(f"{a.outdir}: {npos} secret files, {len(c.m) - npos} clean files")


if __name__ == "__main__":
    main()
