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

# Images that commonly carry EXIF/XMP/IPTC metadata (camera owner, GPS, software,
# sometimes a stray comment field with a username or path). Magic bytes only -
# no library needed just to recognise the format.
_HEIF_BRANDS = (b"heic", b"heix", b"heim", b"heis", b"hevc", b"hevx", b"mif1", b"msf1", b"avif", b"avis")


def _is_heif(head: bytes) -> bool:
    return len(head) >= 12 and head[4:8] == b"ftyp" and head[8:12] in _HEIF_BRANDS


def sniff(head: bytes, ext: str) -> str:
    """Return text | office | ole | pdf | zip | image | binary."""
    if head.startswith(_ZIP):
        return "office" if ext in _OFFICE_ZIP_EXTS else "zip"
    if head.startswith(_OLE):
        return "ole"
    if head.startswith(b"%PDF"):
        return "pdf"
    is_webp = len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP"
    if head.startswith(b"\xff\xd8\xff") or head.startswith(b"\x89PNG\r\n\x1a\n") or head.startswith((b"II*\x00", b"MM\x00*")) or _is_heif(head) or is_webp:
        return "image"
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
    # document properties: Author / Company / "last modified by" / custom fields.
    # People paste stray credentials into these almost as often as into comments,
    # and nobody thinks to check them - same OPC layout for docx/xlsx/pptx. Labelled
    # (not just _xml_text-stripped) so rules can anchor on "creator:"/"lastModifiedBy:".
    for n in names:
        if re.match(r"^docProps/(core|app|custom\d*)\.xml$", n) or n == "meta.xml":
            text = _docprops_text(rd(n))
            if text.strip():
                segs.append((n, text))
    return segs


_DOCPROPS_TAGS = (
    "dc:creator", "dc:title", "dc:subject", "dc:description", "cp:lastModifiedBy", "cp:keywords",
    "cp:category", "cp:contentStatus", "Company", "Manager", "meta:initial-creator", "meta:creator",
)
_DOCPROPS_RE = re.compile(
    r"<(" + "|".join(re.escape(t) for t in _DOCPROPS_TAGS) + r")[^>]*>(.{0,4000}?)</\1>", re.S
)
_VT_RE = re.compile(r"<vt:\w+[^>]*>(.{0,2000}?)</vt:\w+>", re.S)


def _docprops_text(xml: str) -> str:
    """``docProps/core.xml`` & co: known identity/property fields as ``tag: value`` lines."""
    out: List[str] = []
    for m in _DOCPROPS_RE.finditer(xml):
        val = unescape(_TAG.sub("", m.group(2)))
        if val.strip():
            out.append(f"{m.group(1).rsplit(':', 1)[-1]}: {val.strip()}")
    # docProps/custom.xml: <property name="..."><vt:lpwstr>value</vt:lpwstr></property>
    for pm in re.finditer(r'<property[^>]*name="([^"]*)"[^>]*>(.{0,2000}?)</property>', xml, re.S):
        vm = _VT_RE.search(pm.group(2))
        if vm and vm.group(1).strip():
            out.append(f"{pm.group(1)}: {unescape(vm.group(1).strip())}")
    return "\n".join(out[:200])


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


_PDF_META_FIELDS = (b"Author", b"Producer", b"Creator", b"Keywords", b"Subject", b"Title", b"ModDate", b"CreationDate")
# Bounded body ({0,2000}) so a hostile file full of "(((((..." can't make this
# quadratic - the longest possible match is still O(1) per start position.
_PDF_LIT_RE = re.compile(rb"/(" + b"|".join(_PDF_META_FIELDS) + rb")\s*\(((?:\\.|[^()\\]){0,2000})\)")
_XMP_RE = re.compile(rb"<x:xmpmeta[\s\S]{0,200000}?</x:xmpmeta>")


def pdf_metadata_text(data: bytes) -> str:
    """Document Info dictionary + embedded XMP packet, as ``PDF:<Key>: <Value>`` lines.

    ``pdf_text`` only pulls page *content*; the Info dict (Author, Producer,
    custom fields) and the XMP packet are metadata nobody thinks to scrub
    before sharing a PDF, and both have carried stray credentials/usernames
    in real audits.
    """
    lines: List[str] = []
    info = None
    try:
        from pypdf import PdfReader  # type: ignore

        r = PdfReader(io.BytesIO(data))
        info = r.metadata
    except Exception:
        info = None
    if info:
        for k, v in dict(info).items():
            k = str(k).lstrip("/")
            v = str(v).strip()
            if v:
                lines.append(f"PDF:{k}: {v[:2000]}")
    else:  # no pypdf, or it couldn't parse this file: pull the Info dict literals by hand
        for m in _PDF_LIT_RE.finditer(data[:5_000_000]):
            key = m.group(1).decode("ascii")
            val = m.group(2).decode("latin-1", "replace").replace("\\(", "(").replace("\\)", ")")
            if val.strip():
                lines.append(f"PDF:{key}: {val[:2000]}")
    xm = _XMP_RE.search(data[:5_000_000])
    if xm:
        lines.append("PDF:XMP: " + _xml_text(xm.group(0).decode("utf-8", "replace"))[:4000])
    return "\n".join(lines[:200])


# ---------------------------------------------------------------- image metadata (EXIF/XMP)

_EXIF_SKIP_TAGS = {"ExifVersion", "ComponentsConfiguration", "FlashPixVersion", "MakerNote", "PrintImageMatching"}


def image_metadata_text(data: bytes) -> str:
    """EXIF tags (incl. GPS) + embedded XMP packet, as ``EXIF:<Tag>: <Value>`` lines.

    Uses Pillow for structured EXIF if it's installed; always tries the raw-bytes
    XMP regex too (XMP is a plain XML packet, no library needed to find it).
    Never raises: a corrupt/hostile image just yields no metadata.
    """
    lines: List[str] = []
    try:
        from PIL import ExifTags, Image

        with Image.open(io.BytesIO(data)) as img:
            img.verify()
        with Image.open(io.BytesIO(data)) as img:
            exif = img.getexif()
            tagmap = ExifTags.TAGS
            for tag_id, val in list(exif.items())[:300]:
                name = tagmap.get(tag_id, str(tag_id))
                if name in _EXIF_SKIP_TAGS:
                    continue
                if isinstance(val, bytes):
                    val = val.decode("utf-8", "replace")
                sval = str(val).strip()
                if sval and len(sval) < 4000:
                    lines.append(f"EXIF:{name}: {sval}")
            try:
                gps_ifd = exif.get_ifd(ExifTags.IFD.GPSInfo)
            except Exception:
                gps_ifd = {}
            for tag_id, val in list(gps_ifd.items())[:50]:
                name = ExifTags.GPSTAGS.get(tag_id, str(tag_id))
                lines.append(f"EXIF:GPS{name}: {val}")
    except Exception:
        pass
    xm = _XMP_RE.search(data[:2_000_000])
    if xm:
        lines.append("EXIF:XMP: " + _xml_text(xm.group(0).decode("utf-8", "replace"))[:4000])
    return "\n".join(lines[:300])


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
