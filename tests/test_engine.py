import pytest

from scansecret_core.detectors.engine import Engine, EngineOptions, FileCtx
from scansecret_core.detectors.rules import load_ruleset


@pytest.fixture(scope="module")
def eng():
    return Engine(load_ruleset(), EngineOptions(reveal=True))


def scan(eng, text, name="x.config"):
    return eng.scan_text(FileCtx("h", "s", f"dir\\{name}", len(text)), text)


def ids(fs):
    return {f.rule_id for f in fs}


def test_placeholders_are_not_findings(eng):
    for t in [
        'password = "${DB_PASSWORD}"', "password: <your password>", 'password = "changeme_placeholder_xxxx"',
        'password = "{{ vault_pw }}"', "password = %PASSWORD%", "$password = $env:DB_PW", 'password = "********"',
        "password=os.environ['PW']", "password: getPassword()",
    ]:
        assert not scan(eng, t), t


def test_weak_defaults_are_reported_but_low_confidence(eng):
    fs = scan(eng, 'password = "Password1"')
    assert fs and fs[0].confidence < 0.7


def test_real_looking_password_is_high(eng):
    fs = scan(eng, 'db_password = "Zx9!kLm2pQ-prod"')
    assert fs[0].severity in ("high", "critical")
    assert fs[0].secret == "Zx9!kLm2pQ-prod"


def test_masking_by_default():
    e = Engine(load_ruleset(), EngineOptions(reveal=False))
    f = scan(e, 'db_password = "Zx9!kLm2pQ-prod"')[0]
    assert "Zx9!kLm2pQ-prod" not in f.secret and "Zx9!kLm2pQ-prod" not in f.snippet


def test_inline_allow_tag_suppresses(eng):
    assert not scan(eng, 'password = "Zx9!kLm2pQ-prod"  # sharesift:allow')


def test_gpp_cpassword_decrypts(eng):
    from corpus import gpp_encrypt

    fs = scan(eng, f'<Properties userName="a" cpassword="{gpp_encrypt("Hunter-2-Winter!")}"/>', "Groups.xml")
    assert fs[0].rule_id == "ad.gpp-cpassword" and fs[0].secret == "Hunter-2-Winter!"
    assert fs[0].severity == "critical"


def test_github_token_checksum_valid_vs_fake(eng):
    import zlib
    from scansecret_core.detectors.validators import _b62

    body = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5"
    good = "ghp_" + body + _b62(zlib.crc32(body.encode()) & 0xFFFFFFFF, 6)
    fake = "ghp_" + body + "000000"
    g = scan(eng, f"token={good}", "a.txt")
    f = scan(eng, f"token={fake}", "a.txt")
    assert g and f and g[0].confidence > f[0].confidence


def test_unencrypted_vs_encrypted_key_severity(eng):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    k = rsa.generate_private_key(65537, 2048)
    plain = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()).decode()
    enc = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(b"pw")).decode()
    assert scan(eng, plain, "k.pem")[0].severity == "critical"
    assert scan(eng, enc, "k.pem")[0].severity in ("medium", "low")


def test_overlap_dedup_keeps_best(eng):
    fs = scan(eng, "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7XQWERTY", "a.env")
    assert len([f for f in fs if f.line == 1]) == 1


def test_docs_path_lowers_confidence(eng):
    a = eng.scan_text(FileCtx("h", "s", "app\\a.config", 10), 'password = "Zx9!kLm2pQ-prod"')[0]
    b = eng.scan_text(FileCtx("h", "s", "docs\\samples\\a.config", 10), 'password = "Zx9!kLm2pQ-prod"')[0]
    assert b.confidence < a.confidence


def test_encoded_powershell_is_decoded(eng):
    import base64

    cmd = '$p = ConvertTo-SecureString "Zx9!kLm2pQ-prod" -AsPlainText -Force'
    b64 = base64.b64encode(cmd.encode("utf-16-le")).decode()
    fs = eng.scan_text(FileCtx("h", "s", "x.bat", 10), f"powershell.exe -NoP -enc {b64}")
    assert any(f.source == "decoded" and f.secret == "Zx9!kLm2pQ-prod" for f in fs)


def test_card_and_ssn_validation(eng):
    assert "pii.credit-card" in ids(scan(eng, "card 4539 1488 0343 6467", "a.csv"))
    assert "pii.credit-card" not in ids(scan(eng, "card 4539 1488 0343 6468", "a.csv"))
    assert "pii.ssn" not in ids(scan(eng, "id 000-12-3456 and 987-65-4321", "a.csv"))


def test_collapse_reports_count(eng):
    txt = "\n".join(f"user{i}:{1000 + i}:aad3b435b51404eeaad3b435b51404ee:{i:032x}:::" for i in range(1, 40))
    fs = scan(eng, txt, "dump.txt")
    h = [f for f in fs if f.rule_id == "hash.ntlm-dump"]
    assert len(h) == 1 and h[0].count >= 30
