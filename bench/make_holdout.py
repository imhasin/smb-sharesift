#!/usr/bin/env python3
"""Hold-out corpus: file shapes that were written blind, after the rules were tuned.

    python bench/make_holdout.py OUTDIR [--seed N]

make_corpus.py is the corpus the sharesift rules were developed against, so its
scores flatter sharesift. This set uses different formats, key names and layouts and
was written once, run once, and not tuned against - the gap between the two sets is
the honest estimate of generalisation. Same manifest format as make_corpus.py.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import string
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, ".."))
from make_corpus import ALNUM, Corpus, Gen  # noqa: E402
from tests.corpus import _docx, _xlsx  # noqa: E402


def positives(c: Corpus):
    g, P = c.g, c.pos
    # ---- passwords in code/config, shapes not used in the dev corpus --------------------------------
    P("src/client/upload.py", f"resp = requests.post(URL, auth=('svc_upload', '{g.password()}'), files=files)\n", "code-password")
    P("src/web/db.js", f"const pool = new Pool({{ host: 'db', user: 'app', password: '{g.password()}', database: 'crm' }});\n", "code-password")
    P("deploy/k8s/db-secret.yaml", f"apiVersion: v1\nkind: Secret\nmetadata:\n  name: db\nstringData:\n  DB_PASSWORD: {g.password()}\n  DB_USER: app\n", "yaml-secret")
    P("deploy/docker-compose.override.yml", f"services:\n  db:\n    image: mysql:8\n    environment:\n      MYSQL_ROOT_PASSWORD: {g.password()}\n", "yaml-secret")
    P("src/svc/application.yml", f"spring:\n  datasource:\n    url: jdbc:postgresql://pg/app\n    username: app\n    password: {g.password()}\n", "yaml-secret")
    P("src/ruby/mailer.rb", f"config.smtp_settings = {{ user_name: 'mailer', password: '{g.password()}', address: 'smtp.corp.local' }}\n", "code-password")
    P("src/go/db.go", f'dsn := "app:{g.password()}@tcp(db01:3306)/orders"\n', "dsn")
    P("ops/map_drives.cmd", f"cmdkey /add:fs02 /user:CORP\\svc_files /pass:{g.password()}\nnet use Y: \\\\fs02\\ops\n", "cmd-password")
    P("ops/schedule.bat", f"schtasks /create /tn Nightly /tr C:\\jobs\\run.cmd /sc daily /ru CORP\\svc_batch /rp {g.password()}\n", "cmd-password")
    P("ops/remote_install.ps1", f"Invoke-Command -ComputerName srv07 -Credential (New-Object PSCredential('CORP\\admin', (ConvertTo-SecureString '{g.password()}' -AsPlainText -Force))) -ScriptBlock {{ hostname }}\n", "ps-cred")
    P("ops/ldapsearch.sh", f"ldapsearch -x -H ldap://dc01 -D 'CN=svc_ldap,OU=Svc,DC=corp,DC=local' -w '{g.password()}' -b DC=corp,DC=local\n", "shell-password")
    P("ops/smb_copy.sh", f"smbclient //fs01/share -U 'CORP\\\\backup%{g.password()}' -c 'ls'\n", "shell-password")
    P("ops/vpn_connect.sh", f"openconnect --user=jdoe --passwd-on-stdin vpn.corp.example <<< '{g.password()}'\n", "shell-password")
    P("ops/redis.conf", f"port 6379\nrequirepass {g.password()}\n", "conf-password")
    P("ops/smb_creds.txt", f"username=svc_backup\npassword={g.password()}\ndomain=CORP\n", "creds-file")
    P("ops/snmpd.conf", f"rocommunity {g.s(12)}\nrwcommunity {g.s(12)} 10.0.0.0/8\n", "snmp")
    P("it/accounts_export.xlsx", _xlsx([["Account", "Pwd", "Notes"], ["svc_app01", g.password(), "app tier"], ["svc_db02", g.password(), "db tier"]]), "xlsx-password")
    P("it/handover_notes.docx", _docx(["Handover - server room", f"Login: breakglass / Pw: {g.password()}", "Escalate to the platform team"]), "docx-password")
    P("mail/welcome.eml", f"From: it@corp.local\nTo: new@corp.local\nSubject: Your account\n\nYour login is jnew and your temporary password is {g.password()}\n", "email-password")
    P("it/ticket_4411.txt", f"Customer called back. Re-issued VPN token. Account svc_ro now has pass {g.password()}\n", "notes-file")
    # ---- API keys / tokens - providers not in the dev corpus -------------------------------------------------
    P("ci/gitlab-deploy.sh", f"export GITLAB_TOKEN=glpat-{g.s(20, ALNUM + '_-')}\n", "gitlab-token")
    P("ci/do_deploy.sh", f"doctl auth init -t dop_v1_{g.hexs(64)}\n", "digitalocean-token")
    P("shop/config.json", json.dumps({"shop": "corp", "token": "shpat_" + g.hexs(32)}), "shopify-token")
    P("bots/telegram.py", f"BOT = '{g.s(9, string.digits)}:AA{g.s(33, ALNUM + '_-')}'\n", "telegram-token")
    P("infra/azure_sp.env", f"AZURE_CLIENT_ID={g.hexs(8)}-{g.hexs(4)}-{g.hexs(4)}-{g.hexs(4)}-{g.hexs(12)}\nAZURE_CLIENT_SECRET={g.s(3)}8Q~{g.s(34, ALNUM + '_.-')}\nAZURE_TENANT_ID={g.hexs(8)}-{g.hexs(4)}-{g.hexs(4)}-{g.hexs(4)}-{g.hexs(12)}\n", "azure-secret")
    P("infra/gcp-sa.json", json.dumps({"type": "service_account", "project_id": "corp-prod", "private_key_id": g.hexs(40), "private_key": g.pem_rsa(), "client_email": "ci@corp-prod.iam.gserviceaccount.com"}), "gcp-sa-key")
    P("ci/docker_login.sh", f"echo dckr_pat_{g.s(27, ALNUM + '_-')} | docker login -u corpci --password-stdin\n", "docker-token")
    P("ci/vault.sh", f"export VAULT_TOKEN=hvs.{g.s(24, ALNUM + '_-')}\n", "vault-token")
    P("app/.env.production", f"STRIPE_SECRET={g.stripe_live()}\nSENDGRID_API_KEY={g.sendgrid()}\n", "stripe-key")
    P("app/mailgun.rb", f"Mailgun.api_key = 'key-{g.hexs(32)}'\n", "mailgun-key")
    # ---- financial - formats not in the dev corpus -------------------------------------------------------------
    P("finance/customers.json", json.dumps([{"name": "A. Roe", "pan": g.card("4"), "exp": "08/27", "cvv": "913"}, {"name": "B. Poe", "pan": g.card("5"), "exp": "01/28", "cvv": "204"}]), "card")
    P("finance/vendors.xml", f"<vendors><vendor><name>Acme</name><iban>{g.iban('DE', 18)}</iban><bic>COBADEFF</bic></vendor></vendors>", "iban")
    P("hr/benefits_enrol.xml", f"<employees><employee><name>A. Roe</name><ssn>{g.ssn()}</ssn></employee><employee><name>B. Poe</name><ssn>{g.ssn()}</ssn></employee></employees>", "ssn")
    P("finance/ap/remittance.html", f"<table><tr><th>Payee</th><th>Bank routing</th><th>Account number</th></tr><tr><td>Acme</td><td>{g.routing()}</td><td>{g.acct()}</td></tr></table>", "bank-account")
    P("finance/ap/wire_request_0412.eml", f"Subject: Wire\n\nPlease wire $82,500 to beneficiary Northwind LLC, bank account number: {g.acct()}, ABA routing {g.routing()}, SWIFT: CHASUS33.\n", "bank-account")
    P("finance/uk_suppliers.txt", f"Supplier BACS details\nSort code 20-45-45  Account number {g.s(8, string.digits)}\nIBAN {g.iban('GB', 18)}\n", "iban")
    P("finance/tax/vendor_w9_log.csv", "vendor,tax id,form\n" + "\n".join(f"V{i},{g.r.randrange(10, 99)}-{g.r.randrange(1000000, 9999999)},W-9" for i in range(4)) + "\n", "tax-id")
    P("crypto/hot_wallet.env", f"ETH_PRIVATE_KEY=0x{g.hexs(64)}\nRPC=https://rpc.corp.local\n", "crypto-key")
    P("crypto/ledger_recovery.docx", _docx(["Ledger recovery sheet", g.bip39(24)]), "crypto-seed")
    P("finance/hr/comp_review.csv", "employee,base salary,bonus,ssn\n" + "\n".join(f"E{i},{g.r.randrange(70, 190)},{g.r.randrange(5, 30)},{g.ssn()}" for i in range(4)) + "\n", "payroll")
    P("finance/board/MNPI_merger_brief.txt", "STRICTLY CONFIDENTIAL - contains material non-public information about the pending acquisition. Do not forward.\n", "mnpi")


def negatives(c: Corpus):
    g, N = c.g, c.neg
    N("src/auth/session.py", "def verify(user, supplied):\n    stored = db.fetch_hash(user)\n    return bcrypt.checkpw(supplied.encode(), stored)\n", "code")
    N("src/web/form.jsx", "<input type=\"password\" value={password} onChange={e => setPassword(e.target.value)} />\n", "ui")
    N("deploy/k8s/deployment.yaml", "env:\n  - name: DB_PASSWORD\n    valueFrom:\n      secretKeyRef:\n        name: db\n        key: password\n", "ref")
    N(".github/workflows/ci.yml", "env:\n  API_TOKEN: ${{ secrets.API_TOKEN }}\n  DB_PASSWORD: ${{ secrets.DB_PASSWORD }}\n", "ref")
    N("deploy/helm/values.yaml", "database:\n  user: app\n  password: \"\"\n  existingSecret: db-credentials\n", "empty")
    N("deploy/docker-compose.yml", "services:\n  db:\n    environment:\n      MYSQL_ROOT_PASSWORD: ${MYSQL_ROOT_PASSWORD:?required}\n", "ref")
    N("src/test/mock_users.json", json.dumps({"users": [{"name": "alice", "password": "password"}, {"name": "bob", "password": "test1234"}]}), "test-fixture")
    N("README.md", "## Config\n\n```\nexport API_KEY=your-api-key\nexport DB_PASSWORD=<password>\n```\n", "doc-placeholder")
    N("docs/rotation.md", "Rotate the service passwords every 90 days. Store them in the vault; never in tickets or chat.\n", "prose")
    N("src/schema/user.json", json.dumps({"type": "object", "properties": {"password": {"type": "string", "minLength": 12}, "token": {"type": "string"}}}), "schema")
    N("notebooks/analysis.ipynb", json.dumps({"cells": [{"cell_type": "code", "outputs": [{"data": {"image/png": base64.b64encode(os.urandom(1500)).decode()}}]}]}), "base64-blob")
    N("logs/access.log", "\n".join(f'10.0.0.{i} - - [01/May/2024:10:0{i % 10}:00] "GET /api/v1/items?id={g.hexs(24)} HTTP/1.1" 200 {i * 31}' for i in range(40)) + "\n", "log-hash")
    N("logs/session_ids.txt", "\n".join(g.s(32) for _ in range(30)) + "\n", "session-id")
    N("data/part_numbers.csv", "part,desc\n" + "\n".join(f"{g.s(9, string.digits)},Widget {i}" for i in range(40)) + "\n", "9-digit-ids")
    N("hr/employee_ids.csv", "employee_id,name\n" + "\n".join(f"{g.s(9, string.digits)},Emp {i}" for i in range(30)) + "\n", "9-digit-ids")
    N("finance/invoices_open.csv", "invoice,amount\n" + "\n".join(f"INV-{g.s(8, string.digits)},{g.r.randrange(100, 9000)}.00" for i in range(25)) + "\n", "invoice-ids")
    N("support/customer_accounts.csv", "customer account number,plan\n" + "\n".join(f"{g.s(10, string.digits)},basic" for _ in range(20)) + "\n", "customer-ids")
    N("data/phone_numbers.txt", "\n".join(f"+1-415-555-{g.s(4, string.digits)}" for _ in range(30)) + "\n", "phones")
    N("data/lat_long.csv", "lat,lon\n" + "\n".join(f"{g.r.uniform(-80, 80):.6f},{g.r.uniform(-170, 170):.6f}" for _ in range(40)) + "\n", "numbers")
    N("src/lib/regexes.py", "SSN = r'\\d{3}-\\d{2}-\\d{4}'\nIBAN = r'[A-Z]{2}\\d{2}[A-Z0-9]{11,30}'\nCARD = r'4[0-9]{15}'\n", "regex-source")
    N("src/lib/constants.js", "export const PASSWORD_MIN_LENGTH = 12;\nexport const TOKEN_HEADER = 'X-Auth-Token';\nexport const API_KEY_PARAM = 'key';\n", "constants")
    N("src/lib/Credentials.cs", "public record Credentials(string UserName, string Password);\npublic static Credentials FromVault(IVault v) => v.Read(\"svc\");\n", "code")
    N("src/lib/crypto.go", 'func HashPassword(password string) (string, error) { return bcrypt.GenerateFromPassword([]byte(password), 12) }\n', "code")
    N("src/web/i18n/en.json", json.dumps({"reset": "Reset your password", "weak": "Password is too weak", "token_expired": "Your token has expired"}), "ui")
    N("changes/CHANGELOG.md", "- fix: do not log password on failed login\n- feat: rotate API keys automatically\n", "prose")
    N("deploy/terraform/main.tf", 'variable "db_password" {\n  type      = string\n  sensitive = true\n}\nresource "aws_db_instance" "x" {\n  password = var.db_password\n}\n', "ref")
    N("deploy/ansible/site.yml", "- hosts: all\n  vars:\n    ansible_password: \"{{ lookup('env', 'ANSIBLE_PASSWORD') }}\"\n", "ref")
    N("ops/prompt_creds.ps1", "$cred = Get-Credential -Message 'Enter your domain password'\n", "prompt")
    N("ops/ldap_template.conf", "binddn CN=svc,DC=corp,DC=local\nbindpw @@LDAP_BIND_PW@@\n", "template")
    N("pkg/sbom.json", json.dumps({"components": [{"name": f"lib{i}", "hashes": [{"alg": "SHA-256", "content": g.hexs(64)}]} for i in range(15)]}), "hashes")
    N("pkg/Cargo.lock", "\n".join(f'[[package]]\nname = "crate{i}"\nversion = "1.0.{i}"\nchecksum = "{g.hexs(64)}"\n' for i in range(15)), "lockfile")
    N("web/bundle.js.map", json.dumps({"version": 3, "mappings": g.s(1500, ALNUM + ";,"), "sources": ["a.js"]}), "sourcemap")
    N("certs/ca-chain.pem", "-----BEGIN CERTIFICATE-----\n" + "\n".join(base64.b64encode(os.urandom(48)).decode() for _ in range(20)) + "\n-----END CERTIFICATE-----\n", "public-cert")
    N("finance/budget_2025.xlsx", _xlsx([["Dept", "Budget", "Notes"], ["IT", "1200000", "capex"], ["HR", "400000", "headcount"]]), "report")
    N("finance/vendor_list.csv", "vendor,category\nAcme,Hardware\nNorthwind,Services\nContoso,Software\n", "vendors")
    N("hr/handbook.docx", _docx(["Employee handbook", "Salary is paid monthly. Bonuses are discretionary.", "Report suspected fraud to compliance."]), "policy-doc")
    N("legal/nda_template.docx", _docx(["Mutual NDA", "Confidential Information means any non-public information disclosed by either party."]), "template")
    N("it/security_awareness.pptx", _docx(["Never share your password", "Use MFA", "Report phishing"]), "training")
    N("src/crypto/bip39_tests.py", "# the word list is documented at bips/bip-0039\nWORDLIST_SIZE = 2048\n", "code")
    N("docs/wallet_faq.md", "A seed phrase is a list of words that backs up a wallet. Keep it offline. Never type it into a website.\n", "prose")
    for i in range(30):
        N(f"src/svc{i}/handler.py", f"def handle_{i}(req):\n    token = req.headers.get('Authorization')\n    password = req.json['password']\n    return authenticate(token, password)\n", "code-bulk")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("outdir")
    ap.add_argument("--seed", type=int, default=4242)
    ap.add_argument("--manifest")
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
