"""Format sniffing and text extraction.

The goal is to hand the rule engine *text that a human would read* from every
format that commonly holds credentials on file shares: plain text in any of
three encodings, Office documents (docx/xlsx/pptx/odt), legacy Office files,
PDFs, zip archives and CSV/XLSX tables. Everything is stdlib except the two
optional upgrades (``pypdf``, ``cryptography`` for PKCS#12 checks).
"""

from __future__ import annotations

import base64
import io
import re
import zipfile
import zlib
from typing import List, Optional, Tuple
from xml.sax.saxutils import unescape

# ---------------------------------------------------------------- sniffing

_ZIP = (b"PK\x03\x04", b"PK\x05\x06")
_OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_OFFICE_ZIP_EXTS = {".docx", ".docm", ".dotx", ".xlsx", ".xlsm", ".xltx", ".pptx", ".pptm", ".odt", ".ods", ".odp", ".vsdx"}


def sniff(head: bytes, ext: str) -> str:
    """Return text | office | ole | pdf | zip | binary."""
    if head.startswith(_ZIP):
        return "office" if ext in _OFFICE_ZIP_EXTS else "zip"
    if head.startswith(_OLE):
        return "ole"
    if head.startswith(b"%PDF"):
        return "pdf"
    if head.startswith((b"\xff\xfe", b"\xfe\xff", b"\xef\xbb\xbf")):
        return "text"
    if not head:
        return "text"
    # UTF-16 without BOM: every other byte is NUL
    if len(head) >= 8 and head[1::2].count(0) > len(head) * 0.4 and head[0::2].count(0) < len(head) * 0.1:
        return "text"
    if head.count(0) > 0:
        return "binary"
    # high ratio of control chars => binary
    ctrl = sum(1 for b in head if b < 9 or 13 < b < 32)
    return "binary" if ctrl > len(head) * 0.1 else "text"


def decode_text(data: bytes) -> str:
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", "replace")
    if data.startswith(b"\xff\xfe"):
        return data[2:].decode("utf-16-le", "replace")
    if data.startswith(b"\xfe\xff"):
        return data[2:].decode("utf-16-be", "replace")
    if len(data) >= 8 and data[1:400:2].count(0) > min(len(data), 400) * 0.2:
        return data.decode("utf-16-le", "replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", "replace")


# ---------------------------------------------------------------- strings

_ASCII_RUN = re.compile(rb"[\x20-\x7e\t]{6,}")
_UTF16_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")


def printable_strings(data: bytes, limit: int = 1_000_000) -> str:
    out: List[str] = []
    size = 0
    for m in _ASCII_RUN.finditer(data):
        s = m.group(0).decode("ascii", "replace")
        out.append(s)
        size += len(s)
        if size > limit:
            break
    for m in _UTF16_RUN.finditer(data):
        s = m.group(0).decode("utf-16-le", "replace")
        out.append(s)
        size += len(s)
        if size > limit:
            break
    return "\n".join(out)


# ---------------------------------------------------------------- office / pdf

_TAG = re.compile(r"<[^>]+>")


def _xml_text(xml: str, para_tags=("</w:p>", "</a:p>", "</text:p>", "</text:h>", "<w:br/>", "<w:br ", "</w:tr>", "</row>")) -> str:
    for t in para_tags:
        xml = xml.replace(t, t + "\n")
    xml = xml.replace("</w:tc>", "</w:tc>\t").replace("<w:tab/>", "\t")
    return unescape(_TAG.sub("", xml), {"&quot;": '"', "&apos;": "'"})


# Office/ODF containers are zips: cap what we inflate so a planted zip bomb
# (tiny .xlsx, multi-GB sharedStrings.xml) can't exhaust the scanner's memory.
OFFICE_MEMBER_MAX = 64 * 1024 * 1024
OFFICE_TOTAL_MAX = 256 * 1024 * 1024
MAX_XLSX_COLUMN = 16384  # Excel's limit (XFD); a forged r="ZZZZZZZZ1" would otherwise allocate a giant row
PDF_STREAM_MAX = 16 * 1024 * 1024
PDF_TOTAL_MAX = 128 * 1024 * 1024


def office_segments(data: bytes) -> List[Tuple[str, str]]:
    """Text from docx/xlsx/pptx/odt containers (+ credential tables from sheets)."""
    segs: List[Tuple[str, str]] = []
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        return segs
    names = zf.namelist()
    budget = [OFFICE_TOTAL_MAX]

    def rd(n: str) -> str:
        try:
            info = zf.getinfo(n)
            if info.file_size > OFFICE_MEMBER_MAX or info.file_size > budget[0]:
                return ""
            budget[0] -= info.file_size
            with zf.open(info) as fh:  # zipfile never inflates past the declared file_size
                return fh.read(OFFICE_MEMBER_MAX).decode("utf-8", "replace")
        except Exception:
            return ""

    if "xl/workbook.xml" in names:
        shared: List[str] = []
        ss = rd("xl/sharedStrings.xml")
        if ss:
            for si in re.findall(r"<si>(.*?)</si>", ss, re.S):
                shared.append(unescape("".join(re.findall(r"<t[^>]*>(.*?)</t>", si, re.S))))
        sheet_names = re.findall(r'<sheet [^>]*name="([^"]+)"', rd("xl/workbook.xml"))
        for i, n in enumerate(sorted(x for x in names if re.match(r"xl/worksheets/sheet\d+\.xml$", x))):
            xml = rd(n)
            rows = _sheet_rows(xml, shared)
            label = f"sheet {sheet_names[i]}" if i < len(sheet_names) else f"sheet{i + 1}"
            segs.append((label, "\n".join("\t".join(r) for r in rows)))
            tbl = table_credentials(rows, label)
            if tbl:
                segs.append((f"{label} (table)", tbl))
        # comments / notes
        for n in names:
            if n.startswith("xl/comments"):
                segs.append(("comments", _xml_text(rd(n))))
    elif "word/document.xml" in names:
        for n in names:
            if re.match(r"word/(document|header\d*|footer\d*|footnotes|endnotes|comments)\.xml$", n):
                segs.append((n.split("/")[-1], _xml_text(rd(n))))
    elif any(n.startswith("ppt/slides/") for n in names):
        for n in sorted(x for x in names if re.match(r"ppt/(slides/slide|notesSlides/notesSlide)\d+\.xml$", x)):
            segs.append((n.split("/")[-1], _xml_text(rd(n))))
    elif "content.xml" in names:  # OpenDocument
        segs.append(("content.xml", _xml_text(rd("content.xml"))))
    else:
        for n in names:
            if n.endswith(".xml") and not n.startswith("_rels"):
                segs.append((n, _xml_text(rd(n))))
    return segs


def _sheet_rows(xml: str, shared: List[str]) -> List[List[str]]:
    rows: List[List[str]] = []
    for rm in re.finditer(r"<row[^>]*>(.*?)</row>", xml, re.S):
        cells: List[Tuple[int, str]] = []
        for cm in re.finditer(r'<c\s+([^>]*?)(?:/>|>(.*?)</c>)', rm.group(1), re.S):
            attrs, body = cm.group(1), cm.group(2) or ""
            ref = re.search(r'r="([A-Z]+)\d+"', attrs)
            col = _col_index(ref.group(1)) if ref and len(ref.group(1)) <= 3 else len(cells)
            if col >= MAX_XLSX_COLUMN:
                continue
            t = re.search(r't="(\w+)"', attrs)
            v = re.search(r"<v>(.*?)</v>", body, re.S)
            val = ""
            if t and t.group(1) == "s" and v:
                try:
                    val = shared[int(v.group(1))]
                except (ValueError, IndexError):
                    val = ""
            elif t and t.group(1) == "inlineStr":
                val = unescape("".join(re.findall(r"<t[^>]*>(.*?)</t>", body, re.S)))
            elif v:
                val = unescape(v.group(1))
            cells.append((col, val))
        if cells:
            width = max(c for c, _ in cells) + 1
            row = [""] * width
            for c, v in cells:
                row[c] = v
            rows.append(row)
    return rows


def _col_index(letters: str) -> int:
    n = 0
    for ch in letters:
        n = n * 26 + ord(ch) - 64
    return n - 1


def pdf_text(data: bytes) -> str:
    try:  # best quality when available
        from pypdf import PdfReader  # type: ignore

        r = PdfReader(io.BytesIO(data))
        return "\n".join((p.extract_text() or "") for p in r.pages[:200])
    except Exception:
        pass
    out: List[str] = []
    budget = PDF_TOTAL_MAX
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", data, re.S):
        blob = m.group(1)
        try:  # bounded inflate: a flate bomb stream can't blow up memory
            blob = zlib.decompressobj().decompress(blob, min(PDF_STREAM_MAX, max(budget, 0)) or 1)
            budget -= len(blob)
        except Exception:
            pass
        if budget <= 0:
            break
        if b"Tj" in blob or b"TJ" in blob:
            for t in re.finditer(rb"\((.*?)(?<!\\)\)\s*Tj|\[(.*?)\]\s*TJ", blob, re.S):
                piece = t.group(1) or b"".join(re.findall(rb"\((.*?)(?<!\\)\)", t.group(2) or b"", re.S))
                out.append(piece.decode("latin-1", "replace").replace("\\(", "(").replace("\\)", ")"))
            out.append("\n")
    txt = "".join(out)
    return txt if len(txt) > 20 else printable_strings(data, limit=300_000)


# ---------------------------------------------------------------- tables

_PASS_HDR = re.compile(r"(?i)^\W*(?:pass(?:word|wd|phrase|code)?|pwd|pw|secret|kennwort|contrase[nñ]a|credential|creds?|key|token|api[_ ]?key)\W*$")
_USER_HDR = re.compile(r"(?i)^\W*(?:user(?:name|id|[_ ]?name)?|login|account|uid|admin|svc|service[_ ]?account|email|id)\W*$")
_HOST_HDR = re.compile(r"(?i)^\W*(?:host(?:name)?|server|system|device|ip|ip[_ ]?address|machine|computer|url|site|application|app|service|database|db)\W*$")


def table_credentials(rows: List[List[str]], label: str = "") -> str:
    """Turn a credentials *table* into ``Password: x`` lines the rules understand.

    Spreadsheets rarely say ``password = x``; they put "Password" in a header
    cell and the secrets in the column below it. Header cells that look like a
    credential column (found in the first 6 rows) make each cell below a
    synthetic ``user / host / Password:`` block, keeping the row number.
    """
    if len(rows) < 2:
        return ""
    hdr_i, hdr = None, None
    for i, r in enumerate(rows[:6]):
        if any(_PASS_HDR.match(c or "") for c in r):
            hdr_i, hdr = i, r
            break
    if hdr is None:
        return ""
    pcols = [j for j, c in enumerate(hdr) if _PASS_HDR.match(c or "")]
    ucols = [j for j, c in enumerate(hdr) if _USER_HDR.match(c or "")]
    hcols = [j for j, c in enumerate(hdr) if _HOST_HDR.match(c or "")]
    out: List[str] = []
    for ri, r in enumerate(rows[hdr_i + 1 :], start=hdr_i + 2):
        for pj in pcols:
            if pj >= len(r) or not r[pj].strip():
                continue
            u = next((r[j] for j in ucols if j < len(r) and r[j].strip()), "")
            h = next((r[j] for j in hcols if j < len(r) and r[j].strip()), "")
            out.append(f"# row {ri}{(' | host: ' + h) if h else ''}")
            if u:
                out.append(f"Username: {u}")
            out.append(f"Password: {r[pj].strip()}")
    return "\n".join(out)


def table_from_text(text: str) -> str:
    """Delimited text (csv/tsv/;): same header-aware credential extraction."""
    lines = [ln for ln in text.splitlines()[:50000] if ln.strip()]
    if len(lines) < 2:
        return ""
    head = lines[:6]
    delim = max(",;\t|", key=lambda d: sum(h.count(d) for h in head))
    if sum(h.count(delim) for h in head) == 0:
        return ""
    import csv

    try:
        rows = [r for r in csv.reader(lines, delimiter=delim)]
    except csv.Error:
        return ""
    return table_credentials(rows)


# ---------------------------------------------------------------- embedded encodings

_ENC_CMD = re.compile(r"(?i)(?:^|\s)-e(?:nc(?:odedcommand)?)?\s+(?P<b>[A-Za-z0-9+/]{40,}={0,2})")
_FROM_B64 = re.compile(r"(?i)FromBase64String\(\s*['\"](?P<b>[A-Za-z0-9+/]{40,}={0,2})['\"]\s*\)")


def decode_embedded(text: str) -> List[str]:
    """Decode PowerShell -EncodedCommand / FromBase64String payloads for re-scanning."""
    out: List[str] = []
    for rx, enc in ((_ENC_CMD, "utf-16-le"), (_FROM_B64, None)):
        for m in rx.finditer(text):
            try:
                raw = base64.b64decode(m.group("b") + "=" * (-len(m.group("b")) % 4))
            except Exception:
                continue
            for e in ([enc] if enc else ["utf-16-le", "utf-8"]):
                try:
                    t = raw.decode(e)
                except UnicodeDecodeError:
                    continue
                if t and sum(c.isprintable() or c in "\r\n\t" for c in t) / len(t) > 0.95:
                    out.append(t)
                    break
    return out[:10]


# ---------------------------------------------------------------- PKCS#12

def check_pfx(data: bytes) -> str:
    """'empty' (opens with a blank password), 'protected', or 'invalid'."""
    try:
        from cryptography.hazmat.primitives.serialization import pkcs12
    except ImportError:  # pragma: no cover
        return "protected"
    for pw in (b"", None):
        try:
            pkcs12.load_key_and_certificates(data, pw)
            return "empty"
        except ValueError as e:
            msg = str(e).lower()
            if "mac" in msg or "password" in msg or "decrypt" in msg or "invalid" in msg:
                continue
            return "invalid"
        except Exception:
            continue
    return "protected" if data[:2] == b"\x30\x82" or data[:1] == b"\x30" else "invalid"
