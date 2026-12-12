import io
import os
import stat
import zipfile
import zlib

from scansecret_core.adapters import formats as extract
from sharesift.discover import parse_entry
from sharesift.report import open_private, private_dir
from scansecret_core.detectors.textutil import term_safe, valid_hostname


def test_term_safe_escapes_ansi_and_osc():
    assert term_safe("a\x1b]0;pwn\x07b\x9bc") == "a\\x1b]0;pwn\\x07b\\x9bc"
    assert term_safe("line1\nline2", keep="\n") == "line1\nline2"
    assert term_safe("plain") == "plain"


def test_private_outputs_are_owner_only(tmp_path):
    d = tmp_path / "out"
    private_dir(str(d))
    assert stat.S_IMODE(os.stat(d).st_mode) == 0o700
    with open_private(str(d / "r.json"), "w", encoding="utf-8") as fh:
        fh.write("{}")
    assert stat.S_IMODE(os.stat(d / "r.json").st_mode) == 0o600


def _xlsx(sheet_xml: str, extra=None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/workbook.xml", '<workbook><sheets><sheet name="S1"/></sheets></workbook>')
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)
        for n, d in (extra or {}).items():
            zf.writestr(n, d)
    return buf.getvalue()


def test_forged_xlsx_column_ref_does_not_allocate_huge_row():
    xml = '<sheetData><row r="1"><c r="ZZZZZZZZZZ1"><v>1</v></c><c r="A1" t="inlineStr"><is><t>ok</t></is></c></row></sheetData>'
    segs = extract.office_segments(_xlsx(xml))
    assert any("ok" in t for _, t in segs)


def test_office_zip_bomb_member_is_skipped(monkeypatch):
    monkeypatch.setattr(extract, "OFFICE_MEMBER_MAX", 1024)
    big = "<sst>" + "<si><t>AAAA</t></si>" * 5000 + "</sst>"
    data = _xlsx('<sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row></sheetData>', {"xl/sharedStrings.xml": big})
    extract.office_segments(data)  # no crash, oversized member ignored


def test_pdf_flate_stream_is_bounded(monkeypatch):
    monkeypatch.setattr(extract, "PDF_STREAM_MAX", 4096)
    bomb = zlib.compress(b"(A) Tj " * 200000)
    pdf = b"%PDF-1.4\n1 0 obj\nstream\n" + bomb + b"\nendstream\n"
    txt = extract.pdf_text(pdf)
    assert len(txt) < 10000


def test_ldap_hostnames_are_validated():
    assert valid_hostname("fs01.corp.local") and valid_hostname("10.0.0.5")
    assert not valid_hostname("evil\x1b[2J.corp.local") and not valid_hostname("\\\\attacker\\share")
    c = parse_entry({"name": "FS01", "dNSHostName": "x y\x07.corp.local", "userAccountControl": "4096"}, "corp.local")
    assert c.host == "fs01.corp.local"
    assert parse_entry({"name": "bad name", "dNSHostName": "", "userAccountControl": "4096"}, "corp.local") is None
