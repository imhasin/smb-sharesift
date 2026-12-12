"""Builds a realistic fake file-server tree full of (fake) secrets and look-alike noise.

Used by the pytest suite and for manual end-to-end runs:

    python tests/corpus.py /tmp/corpus && sharesift --local /tmp/corpus
"""
from __future__ import annotations

import base64
import io
import os
import sys
import zipfile

AES_KEY = bytes.fromhex("4e9906e8fcb66cc9faf49310620ffee8f496e806cc057990209b09a433b66c1b")


def gpp_encrypt(pw: str) -> str:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    raw = pw.encode("utf-16-le")
    pad = 16 - len(raw) % 16
    raw += bytes([pad]) * pad
    enc = Cipher(algorithms.AES(AES_KEY), modes.CBC(b"\x00" * 16)).encryptor()
    return base64.b64encode(enc.update(raw) + enc.finalize()).decode().rstrip("=")


def _w(root, rel, data):
    p = os.path.join(root, *rel.split("/"))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    mode = "wb" if isinstance(data, bytes) else "w"
    with open(p, mode, **({} if mode == "wb" else {"encoding": "utf-8", "newline": ""})) as fh:
        fh.write(data)


def _docx(paragraphs):
    body = "".join(f"<w:p><w:r><w:t>{t}</w:t></w:r></w:p>" for t in paragraphs)
    xml = f'<?xml version="1.0"?><w:document xmlns:w="x"><w:body>{body}</w:body></w:document>'
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", xml)
    return buf.getvalue()


def _xlsx(rows):
    ss, cells = [], []
    for r, row in enumerate(rows, 1):
        cs = []
        for c, v in enumerate(row):
            ss.append(v)
            cs.append(f'<c r="{chr(65 + c)}{r}" t="s"><v>{len(ss) - 1}</v></c>')
        cells.append(f'<row r="{r}">{"".join(cs)}</row>')
    sst = "<sst>" + "".join(f"<si><t>{s}</t></si>" for s in ss) + "</sst>"
    sheet = f"<worksheet><sheetData>{''.join(cells)}</sheetData></worksheet>"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("xl/workbook.xml", '<workbook><sheets><sheet name="Servers" sheetId="1"/></sheets></workbook>')
        z.writestr("xl/sharedStrings.xml", sst)
        z.writestr("xl/worksheets/sheet1.xml", sheet)
    return buf.getvalue()


def build(root: str) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    # ---- AD plumbing
    _w(root, "SYSVOL/corp.local/Policies/{31B2F340-016D-11D2-945F-00C04FB984F9}/Machine/Preferences/Groups/Groups.xml",
       f'<?xml version="1.0"?><Groups><User name="localadmin"><Properties action="U" userName="localadmin" cpassword="{gpp_encrypt("Sup3rS3cret-2019!")}" /></User></Groups>')
    _w(root, "NETLOGON/map_drives.bat", "@echo off\nnet use Z: \\\\fs01\\finance /user:CORP\\svc_map Zx9!kLm2pQ7\nnet use Y: \\\\fs01\\hr\n")
    _w(root, "NETLOGON/install.ps1", '$cred = New-Object PSCredential("CORP\\svc_install", (ConvertTo-SecureString "Install-Time-2024!" -AsPlainText -Force))\nInvoke-Command -Credential $cred -ScriptBlock { 1 }\n')
    _w(root, "IT/Deploy/unattend.xml", '<unattend><settings><component><AutoLogon><Password><Value>UABhAHMAcwB3ADAAcgBkADEAMgAzACEAUABhAHMAcwB3AG8AcgBkAA==</Value><PlainText>false</PlainText></Password><Username>Administrator</Username></AutoLogon><UserAccounts><AdministratorPassword><Value>Zx9!kLm2pQ7wRt</Value><PlainText>true</PlainText></AdministratorPassword></UserAccounts></component></settings></unattend>')
    _w(root, "IT/Deploy/Control/CustomSettings.ini", "[Default]\nSkipWizard=YES\nDomainAdmin=svc_join\nDomainAdminPassword=Join-Domain-2024!\nJoinDomain=corp.local\n")

    # ---- apps & configs
    _w(root, "Web/intranet/web.config", '<configuration><connectionStrings><add name="Main" connectionString="Server=sql01;Database=Intranet;User Id=intranet_app;Password=Spring-Rain-4421;" /></connectionStrings><appSettings><add key="SmtpPassword" value="Mail-Relay-77x!" /></appSettings><system.web><machineKey validationKey="B1E16AD5E4E8DBF9B8A4E0E4F4F0AD3A2B2D5C0D1E2F3A4B5C6D7E8F9A0B1C2D" decryptionKey="AB12CD34EF56AB12CD34EF56AB12CD34EF56AB12CD34EF56" /></system.web></configuration>')
    _w(root, "Dev/backup-job/.env", "DB_HOST=db01\nDB_USER=backup\nDB_PASSWORD=Backup-Pa55-2023\n")
    _w(root, "Dev/scripts/deploy.sh", '#!/bin/bash\nmysql -u root -pHunter2Hunter-prod -h db01 app < dump.sql\nexport AWS_ACCESS_KEY_ID=AKIAIOSFODNN7XQWERTY\nexport AWS_SECRET_ACCESS_KEY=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\n')
    _w(root, "Dev/repo/.git/config", '[remote "origin"]\n\turl = https://svc_build:Zx9kLm2pQ7wRt3@git.corp.local/team/app.git\n')
    _w(root, "Dev/k8s/values.yaml", "db:\n  password: ChangeMe-Prod-9981\n")
    _w(root, "Net/sw01-running-config.txt", "hostname sw01\nenable secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0\nusername admin password 7 094F471A1A0A\nsnmp-server community Zx9kLm2pQ7 RW\n")
    _w(root, "Backups/ntds-dump.txt", "Administrator:500:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:::\nsvc_sql:1105:aad3b435b51404eeaad3b435b51404ee:2b576acbe6bcfda7294d6bd18041b8fe:::\n")

    # ---- keys and vaults
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())
    _w(root, "Admins/jdoe/.ssh/id_rsa", pem)
    enc = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(b"x"))
    _w(root, "Admins/old/backup_key.pem", enc)
    _w(root, "Admins/Vault/passwords.kdbx", bytes.fromhex("03d9a29a67fb4bb5") + os.urandom(200))
    _w(root, "Admins/Vault/notakdbx.kdbx", b"this is not a keepass file")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID
    import datetime

    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "corp-test")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
            .not_valid_before(datetime.datetime(2024, 1, 1)).not_valid_after(datetime.datetime(2030, 1, 1)).sign(key, hashes.SHA256()))
    from cryptography.hazmat.primitives.serialization import pkcs12

    _w(root, "Certs/wildcard.pfx", pkcs12.serialize_key_and_certificates(b"w", key, cert, None, serialization.NoEncryption()))
    _w(root, "Certs/protected.pfx", pkcs12.serialize_key_and_certificates(b"w", key, cert, None, serialization.BestAvailableEncryption(b"hunter2")))

    # ---- documents
    _w(root, "Helpdesk/runbook.docx", _docx(["Server runbook", "The local admin password is Zx9!kLm2pQ7 on all kiosk machines.", "Call the service desk if locked out."]))
    _w(root, "Helpdesk/accounts.xlsx", _xlsx([["Server", "Username", "Password"], ["web01", "administrator", "Welcome-Back-2024#"], ["db01", "sa", "Gr33n-Apple-5521"]]))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("export/config.ini", "[db]\npassword=Archived-Secret-88x\n")
    _w(root, "Backups/old-config.zip", buf.getvalue())
    _w(root, "Finance/customers.csv", "name,card,exp\nAnn,4539 1488 0343 6467,12/29\nBob,5425233430109903,01/28\n")

    # ---- noise that must NOT be flagged
    _w(root, "Docs/README.md", "# Setup\nSet `password = <your password>` and `api_key = ${API_KEY}`.\nExample: password: changeme_placeholder_xxxx\n")
    _w(root, "Docs/sample.config.dist", 'password = "ExamplePassw0rd!"\n')
    _w(root, "Dev/app/node_modules/lib/config.js", 'var password = "Zx9kLm2pQ7wRtVb";\n')
    _w(root, "Dev/app/src/login.js", 'var password = $("#password").val();\nconst token = getToken();\nif (user.password == settings.password) {}\nPasswordNeverExpires = "true"\n')
    _w(root, "Dev/app/src/Form.cs", 'public string Password { get; set; }\nthis.passwordLabel.Text = "Enter your password:";\nstring pwd = Console.ReadLine();\n')
    _w(root, "Public/photo.jpg", os.urandom(300))
    _w(root, "Public/notes.txt", "Lunch is at noon. The wifi guest password is posted in the kitchen.\nUUID 123e4567-e89b-12d3-a456-426614174000 build 8f14e45fceea167a5a36dedd4bea2543\n")


if __name__ == "__main__":
    build(sys.argv[1] if len(sys.argv) > 1 else "corpus")
