"""Detection engine.

Pipeline for one file
---------------------
1. ``classify_path``  - name / extension / path rules (no I/O). Decides: report
   by name, scan content, how urgent, and which size limit applies.
2. ``scan_bytes``     - sniff the format, extract text (plain text, UTF-16,
   Office zip containers, legacy Office strings, PDF, zip archives, tables),
   then run ``scan_text`` on each extracted segment.
3. ``scan_text``      - keyword prefilter -> regex -> secret extraction ->
   allowlists -> validators -> value judge -> context scoring -> overlap
   de-duplication -> masked snippet.

Scoring
-------
Every candidate has an *impact* (the rule's severity) and a *confidence*
(0..1, starts at the rule's own precision and is moved by evidence):

    score = impact * (0.4 + 0.6 * confidence)          # 0..100
    severity = critical>=85, high>=65, medium>=45, low>=25, else info

Evidence that raises confidence: checksum/structure validators, high entropy,
mixed character classes, a paired username nearby, corroborating words
(``boost``), living in an ops directory, many matches in one file (``density``).
Evidence that lowers it: placeholder/example context, docs/test/vendor paths,
weak identifier-shaped values, low entropy, failed checksums.
"""

from __future__ import annotations

import bisect
import hashlib
import io
import re
import struct
import time
import zipfile
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple

import regex

from . import extract
from .rules import IMPACT, ContentRule, PathRule, RuleSet, severity_for
from .textutil import (
    char_classes,
    is_base64ish,
    is_hex,
    is_uuid,
    mask,
    mostly_repeating,
    is_sequential,
    shannon,
)
from .validators import Verdict, run_validators

REGEX_TIMEOUT = 3.0


# --------------------------------------------------------------------------
# data model
# --------------------------------------------------------------------------


@dataclass
class FileCtx:
    host: str
    share: str
    path: str  # path inside the share, backslash separated, no leading slash
    size: int = 0
    mtime: float = 0.0
    member: Optional[str] = None  # file inside an archive

    @property
    def name(self) -> str:
        return (self.member or self.path).replace("/", "\\").rsplit("\\", 1)[-1]

    @property
    def ext(self) -> str:
        return ext_of(self.name)

    @property
    def unc(self) -> str:
        base = f"\\\\{self.host}\\{self.share}\\{self.path}" if self.path else f"\\\\{self.host}\\{self.share}"
        return base


def ext_of(name: str) -> str:
    n = name.lower()
    if n.startswith(".") and n.count(".") == 1:
        return n  # '.env', '.npmrc'
    i = n.rfind(".")
    return n[i:] if i > 0 else ""


@dataclass
class Finding:
    host: str
    share: str
    path: str
    unc: str
    rule_id: str
    rule_name: str
    category: str
    severity: str
    score: int
    confidence: float
    source: str  # filename | content | document | archive | decoded
    line: int = 0
    snippet: str = ""
    context: List[str] = field(default_factory=list)
    secret: str = ""  # masked unless --reveal
    secret_len: int = 0
    secret_fp: str = ""  # sha256 prefix: same value across files => reuse
    paired_user: str = ""
    entropy: float = 0.0
    count: int = 1
    size: int = 0
    mtime: float = 0.0
    member: str = ""
    notes: List[str] = field(default_factory=list)
    hint: str = ""
    also: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    id: str = ""

    def to_dict(self) -> dict:
        d = dict(self.__dict__)
        d["confidence"] = round(self.confidence, 2)
        d["entropy"] = round(self.entropy, 2)
        if not self.member:
            d.pop("member")
        return d


@dataclass
class PathDecision:
    flags: List[PathRule] = field(default_factory=list)
    scan: bool = False
    priority: int = 4
    max_size: int = 0
    discard: bool = False
    needs_head: bool = False  # a flag rule needs magic-byte confirmation
    needs_full: bool = False  # a flag rule needs a file-level validator


@dataclass
class EngineOptions:
    mode: str = "normal"  # quick | normal | deep
    reveal: bool = False
    max_size: int = 0  # 0 = use scan_policy defaults
    scan_binaries: bool = False
    pii: bool = True
    context_lines: int = 1
    max_archive_members: int = 400
    max_archive_depth: int = 2


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

_TESTISH = re.compile(
    r"\b(?:example|sample|dummy|fake|lorem|placeholder|not\s+real|for\s+demo|demo\s+only|test\s+only|todo|fixme|replace\s+(?:me|this|with)|your[_\- ](?:key|token|password|secret)|redacted|xxxx+)\b",
    re.I,
)
_USER_RE = re.compile(
    r"""(?ix)
    (?:\b(?:user(?:name|\s?id|_?name)?|uid|login(?:name)?|usr|account(?:name)?|principal|upn|bind_?dn|admin_?user)\b["']?\s*[:=]\s*["']?(?P<u1>[^\s"';,<>]{2,64})
      |<(?:user\w*|login\w*|account\w*)>\s*(?P<u2>[^<\s]{2,64})\s*</
      |\b(?:user\s?id|uid)\s*=\s*(?P<u3>[^;"'\s]{2,64})
      |/user:(?P<u4>\S{2,64})
      |\s-u\s+(?P<u5>[^\s"']{2,64}))
    """
)
_PROSE_STOP = re.compile(r"^(?:[A-Za-z]+|[A-Za-z]+\.|[A-Za-z]+,)$")
_ID_SHAPE = re.compile(r"^(?:[a-z]+(?:[A-Z][a-z0-9]+)+|(?:[A-Z][a-z0-9]+){2,}|[a-z]+(?:_[a-z]+)+|[A-Z]+(?:_[A-Z]+)+)$")
_FILENAME_SHAPE = re.compile(r"^[\w\-. ]+\.(?:exe|dll|txt|xml|json|cfg|ini|config|pem|key|crt|cer|pfx|ps1|bat|png|jpg|html?|js|css|log|dat|sh|py|zip|csv)$", re.I)
_EMAIL_SHAPE = re.compile(r"^[\w.+\-]+@[\w\-]+(?:\.[\w\-]+)+$")
_CALLISH = re.compile(r"^[\w.:]+\(.*\)$|^(?:Get|Read|Set|New|Invoke)-\w+|getenv|environ|Environment\.|Request\.|request\.|\bargs\[|params\[|\.get\(|\.Get\(", re.I)
_VAR_WHOLE = re.compile(r"^\$[A-Za-z_][\w:.]*$")
_KEY_PREFIX = re.compile(r"[\w.\-\[]*$")
_SLASHY_ID = re.compile(r"^[A-Za-z][A-Za-z0-9_.\-]*(?:/[A-Za-z][A-Za-z0-9_.\-]*)+$")
_ASSIGN_FRAGMENT = re.compile(r"[A-Za-z_]\w*\s*=\s*|,\s*[A-Za-z_]\w*\s*[,)=]|\(\s*[A-Za-z_]")


def _sha_prefix(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()[:16]


class _Lines:
    """Offset -> line number and line text helper."""

    def __init__(self, text: str):
        self.text = text
        self.starts = [0] + [m.end() for m in re.finditer(r"\n", text)]

    def line_of(self, pos: int) -> int:
        return bisect.bisect_right(self.starts, pos)  # 1-based

    def span(self, line: int) -> Tuple[int, int]:
        s = self.starts[line - 1]
        e = self.starts[line] - 1 if line < len(self.starts) else len(self.text)
        return s, max(s, e)

    def get(self, line: int) -> str:
        s, e = self.span(line)
        return self.text[s:e].rstrip("\r")


@dataclass
class _Cand:
    rule: ContentRule
    start: int
    end: int
    secret: str
    shown_secret: str
    conf: float
    severity: str
    notes: List[str]
    entropy: float
    paired_user: str = ""


# --------------------------------------------------------------------------
# engine
# --------------------------------------------------------------------------


class Engine:
    def __init__(self, rules: RuleSet, opts: Optional[EngineOptions] = None):
        self.rules = rules
        self.opts = opts or EngineOptions()
        self.policy = rules.scan_policy
        self._text_exts = set(self.policy.get("text_exts", []))
        self._doc_exts = set(self.policy.get("doc_exts", []))
        self._legacy_exts = set(self.policy.get("legacy_doc_exts", []))
        self._pdf_exts = set(self.policy.get("pdf_exts", []))
        self._archive_exts = set(self.policy.get("archive_exts", []))
        self._image_exts = set(self.policy.get("image_exts", []))
        self._binary_exts = set(self.policy.get("binary_exts", []))
        self._sniff_max = int(self.policy.get("sniff_max_size", 1048576))
        self._unknown_max = int(self.policy.get("unknown_ext_max_size", 262144))
        self._ignore_tags = [t for t in rules.allow.ignore_line_tags]
        self._ph_values = rules.allow.placeholder_values
        self._ph_patterns = rules.allow.placeholder_patterns
        self._weak = rules.allow.weak_defaults
        self._ui = rules.allow.ui_words
        self._doc_like = rules.allow.doc_like_exts

    # ---------------------------------------------------------------- path stage

    def dir_discarded(self, path: str) -> bool:
        p = "\\" + path.strip("\\/") + "\\"
        return any(r.search(p) for r in self.rules.discard.dirs)

    def classify_path(self, ctx: FileCtx) -> PathDecision:
        d = PathDecision()
        name, ext = ctx.name, ctx.ext
        lname = name.lower()
        if ext in self.rules.discard.extensions or any(r.search(lname) for r in self.rules.discard.files):
            d.discard = True
            return d
        path = ctx.path if ctx.member is None else f"{ctx.path}\\{ctx.member}"
        cands: List[PathRule] = list(self.rules.path_ext_index.get(ext, [])) + self.rules.path_other
        best_scan_prio = 9
        for r in cands:
            if not self._path_rule_matches(r, name, lname, ext, path):
                continue
            if r.action in ("flag", "flag+scan"):
                d.flags.append(r)
                d.needs_head = d.needs_head or bool(r.magic)
                d.needs_full = d.needs_full or bool(r.validate)
            if r.action in ("scan", "flag+scan"):
                d.scan = True
            best_scan_prio = min(best_scan_prio, r.priority)
        d.priority = best_scan_prio if best_scan_prio < 9 else 4
        # scan policy beyond explicit rules
        mode = self.opts.mode
        if mode == "quick":
            d.scan = d.scan and d.priority <= 1
        else:
            if not d.scan:
                if ext in self._text_exts or ext in self._doc_exts or ext in self._legacy_exts or ext in self._pdf_exts or ext in self._archive_exts or ext in self._image_exts:
                    d.scan = True
                    d.priority = max(d.priority, 2)
                elif self.opts.scan_binaries and ext in self._binary_exts:
                    d.scan = True
                    d.priority = 4
                elif ext == "" and self.policy.get("scan_extless", True):
                    d.scan = True
                    d.priority = 3
                elif ext and ext not in self._binary_exts and self.policy.get("scan_unknown_ext", True):
                    d.scan = True  # unknown extension (.http, .nacha, .psk ...): sniff, scan if it is text
                    d.priority = 3
                elif mode == "deep":
                    d.scan = True  # unknown extension: sniff
                    d.priority = 4
        d.max_size = self._size_limit(ext)
        if d.scan and ctx.size and ctx.size > d.max_size and ext in (self._doc_exts | self._legacy_exts | self._pdf_exts | self._archive_exts | self._image_exts):
            d.scan = False  # containers can't be head-truncated
        known = self._text_exts | self._doc_exts | self._legacy_exts | self._pdf_exts | self._archive_exts | self._image_exts
        if d.scan and ext not in known and not d.flags and ctx.size and mode != "deep":
            if ctx.size > (self._sniff_max if ext == "" else self._unknown_max):
                d.scan = False  # unknown/no extension: only sniff small files unless deep
        return d

    def _size_limit(self, ext: str) -> int:
        if self.opts.max_size:
            return self.opts.max_size
        if ext in self._doc_exts or ext in self._legacy_exts or ext in self._pdf_exts:
            return int(self.policy.get("doc_max_size", 20971520))
        if ext in self._archive_exts:
            return int(self.policy.get("archive_max_size", 20971520))
        if ext in self._image_exts:
            return int(self.policy.get("image_max_size", 15728576))
        return int(self.policy.get("default_max_size", 4194304))

    @staticmethod
    def _path_rule_matches(r: PathRule, name: str, lname: str, ext: str, path: str) -> bool:
        has_selector = bool(r.exts or r.names or r.name_exact)
        if has_selector:
            ok = (ext in r.exts) or (lname in r.name_exact) or any(n.search(name) for n in r.names)
            if not ok:
                return False
        elif r.path_re is None:
            return False
        if r.path_re is not None and not r.path_re.search("\\" + path):
            return False
        if r.not_path_re is not None and r.not_path_re.search("\\" + path):
            return False
        return True

    def path_findings(self, ctx: FileCtx, d: PathDecision, head: Optional[bytes] = None, full: Optional[bytes] = None) -> List[Finding]:
        out: List[Finding] = []
        seen_rules = set()
        for r in d.flags:
            if r.id in seen_rules:
                continue
            seen_rules.add(r.id)
            conf = r.confidence
            sev = r.severity
            notes: List[str] = []
            if r.magic:
                if head is not None:
                    if not any(head.startswith(m) for m in r.magic):
                        continue  # name says one thing, bytes say another
                    conf = min(1.0, conf + 0.1)
                else:
                    conf -= 0.15
            if r.validate == "pfx" and full is not None:
                v = extract.check_pfx(full)
                if v == "empty":
                    sev, conf = "critical", 0.98
                    notes.append("PKCS#12 bundle opens with an EMPTY password")
                elif v == "protected":
                    notes.append("PKCS#12 bundle is passphrase-protected (offline-crackable with pfx2john)")
                elif v == "invalid":
                    continue
            low = self.rules.allow.low_signal_paths.search("\\" + ctx.path)
            if low:
                conf -= 0.1
            f = self._make_finding(ctx, r.id, r.name, r.category, sev, conf, "filename", notes=notes, hint=r.hint, tags=r.tags)
            out.append(f)
        # several rules often describe the same file ("passwords.kdbx" is a vault AND a password-list name):
        # keep the strongest per category and mention the rest
        best: Dict[str, Finding] = {}
        for f in sorted(out, key=lambda x: -x.score):
            if f.category in best:
                best[f.category].also.append(f.rule_id)
            else:
                best[f.category] = f
        return list(best.values())

    # ---------------------------------------------------------------- byte stage

    def scan_bytes(self, ctx: FileCtx, data: bytes, d: Optional[PathDecision] = None, depth: int = 0) -> List[Finding]:
        """Extract text from ``data`` according to its real format and scan it."""
        ext = ctx.ext
        kind = extract.sniff(data[:4096], ext)
        findings: List[Finding] = []
        segments: List[Tuple[str, str, str]] = []  # (source, label, text)

        if kind == "text":
            text = extract.decode_text(data)
            segments.append(("content", "", text))
            if ext in (".csv", ".tsv") or ext == ".txt" and data.count(b",") > 10:
                tbl = extract.table_from_text(text)
                if tbl:
                    segments.append(("content", "table", tbl))
        elif kind == "office":
            for label, text in extract.office_segments(data):
                segments.append(("document", label, text))
        elif kind == "ole":
            segments.append(("document", "strings", extract.printable_strings(data)))
        elif kind == "pdf":
            segments.append(("document", "pdf", extract.pdf_text(data)))
            segments.append(("document", "pdf-metadata", extract.pdf_metadata_text(data)))
        elif kind == "zip":
            if depth < self.opts.max_archive_depth:
                findings += self._scan_archive(ctx, data, depth)
        elif kind == "image":
            segments.append(("document", "exif", extract.image_metadata_text(data)))
            if self.opts.scan_binaries:
                segments.append(("content", "strings", extract.printable_strings(data, limit=2_000_000)))
        elif kind == "binary":
            if self.opts.scan_binaries or self.opts.mode == "deep":
                if ext in self._binary_exts or self.opts.scan_binaries:
                    segments.append(("content", "strings", extract.printable_strings(data, limit=2_000_000)))
        for source, label, text in segments:
            if not text:
                continue
            findings += self.scan_text(ctx, text, source=source, label=label, depth=depth)
        return findings

    def _scan_archive(self, ctx: FileCtx, data: bytes, depth: int) -> List[Finding]:
        out: List[Finding] = []
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile:
            return out
        infos = zf.infolist()[: self.opts.max_archive_members]
        enc = [i for i in infos if i.flag_bits & 0x1]
        if enc and len(enc) == len([i for i in infos if not i.is_dir()]):
            out.append(
                self._make_finding(
                    ctx, "archive.encrypted-zip", "Password-protected archive", "archive", "low", 0.7, "archive",
                    notes=[f"{len(enc)} encrypted member(s) - passphrase may be stored beside it; crackable with zip2john"],
                    member="",
                )
            )
        for info in infos:
            if info.is_dir() or info.flag_bits & 0x1:
                continue
            mctx = FileCtx(ctx.host, ctx.share, ctx.path, info.file_size, ctx.mtime, member=info.filename)
            md = self.classify_path(mctx)
            if md.discard:
                continue
            for f in self.path_findings(mctx, md, head=None):
                f.source = "archive"
                out.append(f)
            if not md.scan or info.file_size > self._size_limit(mctx.ext):
                continue
            try:
                body = zf.read(info)
            except Exception:
                continue
            for f in self.scan_bytes(mctx, body, md, depth + 1):
                f.source = "archive" if f.source in ("content", "document") else f.source
                out.append(f)
        return out

    # ---------------------------------------------------------------- text stage

    def scan_text(self, ctx: FileCtx, text: str, source: str = "content", label: str = "", depth: int = 0) -> List[Finding]:
        lines = _Lines(text)
        lower = text.lower()
        ext = ctx.ext
        # which rules could possibly fire?
        active: Dict[str, ContentRule] = {}
        for kw, rs in self.rules.kw_index.items():
            if kw in lower:
                for r in rs:
                    active[r.id] = r
        for r in self.rules.always:
            active[r.id] = r
        cands: List[_Cand] = []
        relpath = "\\" + (ctx.path if ctx.member is None else f"{ctx.path}\\{ctx.member}")
        for r in active.values():
            if r.exts is not None and ext not in r.exts:
                continue
            if ext in r.not_exts:
                continue
            if r.path_re is not None and not r.path_re.search(relpath):
                continue
            if not self.opts.pii and r.category == "pii":
                continue
            cands += self._run_rule(r, text, lower, lines, ctx, label)
        # decoded payloads (PowerShell -EncodedCommand etc.)
        extra: List[Finding] = []
        if depth < 2 and ("-enc" in lower or "frombase64string" in lower):
            for dec in extract.decode_embedded(text):
                extra += self.scan_text(ctx, dec, source="decoded", label="PowerShell -EncodedCommand", depth=depth + 1)
        out = self._finalize(ctx, text, lines, cands, source, label)
        return out + extra

    def _run_rule(self, r: ContentRule, text: str, lower: str, lines: _Lines, ctx: FileCtx, label: str) -> List[_Cand]:
        out: List[_Cand] = []
        n = 0
        try:
            it = r.regex.finditer(text, timeout=REGEX_TIMEOUT, concurrent=True)
            for m in it:
                n += 1
                if n > r.max_matches * 4 and not r.collapse:
                    break
                c = self._evaluate(r, m, text, lower, lines, ctx)
                if c is not None:
                    out.append(c)
                    if len(out) >= (5000 if r.collapse else r.max_matches):
                        break
        except TimeoutError:
            return out
        return out

    def _secret_of(self, r: ContentRule, m: "regex.Match") -> Tuple[Optional[str], Tuple[int, int]]:
        groups = r.group if isinstance(r.group, list) else [r.group]
        for g in groups:
            try:
                s = m.group(g)
            except (IndexError, error_type):
                continue
            if s is not None:
                return s, m.span(g)
        return None, (0, 0)

    def _evaluate(self, r: ContentRule, m, text: str, lower: str, lines: _Lines, ctx: FileCtx) -> Optional[_Cand]:
        secret, (s0, s1) = self._secret_of(r, m)
        if secret is None:
            return None
        raw = secret
        secret = secret.strip().strip("\"'`")
        if not secret or len(secret) < r.min_len or len(secret) > r.max_len:
            return None
        full = m.group(0)
        lno = lines.line_of(s0)
        line_text = lines.get(lno)
        low_line = line_text.lower()
        if any(t in low_line for t in self._ignore_tags):
            return None
        low = secret.lower()
        if r.stopwords and any(sw in low for sw in r.stopwords):
            return None
        if r.allow_regexes and any(a.search(secret) for a in r.allow_regexes):
            return None
        if r.allow_match_regexes and any(a.search(full) for a in r.allow_match_regexes):
            return None
        key = ""
        if r.judge or r.key_reject is not None:
            try:
                key = m.group("key") or ""
                if key:  # rules anchor on the keyword for speed; recover the identifier prefix (db_, my, ...)
                    ks = m.start("key")
                    pre = _KEY_PREFIX.search(text[max(0, ks - 40) : ks])
                    key = (pre.group(0) if pre else "") + key
            except (IndexError, error_type):
                key = ""
        if r.key_reject is not None and key and r.key_reject.search(key):
            return None
        ent = shannon(secret)
        if r.entropy is not None and ent < r.entropy:
            return None
        conf = r.confidence
        sev = r.severity
        notes: List[str] = []
        shown = secret

        if r.judge:
            v = self._judge(r.judge, secret, key, ctx)
            if v is None:
                return None
            conf += v[0]
            notes += v[1]
        if r.validators:
            ver = run_validators(r.validators, secret, full)
            if not ver.keep:
                return None
            conf += ver.conf
            if ver.note:
                notes.append(ver.note)
            if ver.severity:
                sev = ver.severity
            if ver.secret:
                shown = ver.secret
        # entropy evidence
        if r.entropy is not None and ent >= r.entropy + 1.0:
            conf += 0.04
        # context evidence
        lo, hi = max(0, s0 - 300), min(len(lower), s1 + 300)
        window = lower[lo:hi]
        if r.require and not any(b in window for b in r.require) and not any(b in lower[:2000] for b in r.require):
            return None  # context-gated rule (bare numbers): needs a labelling word nearby or in the header
        if r.boost and any(b in window for b in r.boost):
            conf += 0.08
        if _TESTISH.search(text[max(0, s0 - 120) : s1 + 60]):
            conf -= 0.18
            notes.append("example/placeholder wording nearby")
        al = self.rules.allow
        relpath = "\\" + ctx.path
        if al.low_signal_paths.search(relpath):
            conf -= 0.2
            notes.append("path looks like docs/test/vendor content")
            if any("weak" in n for n in notes):
                return None  # a textbook default sitting in a test/sample/vendor file is not an exposure
            if r.judge == "token" and not any(c.isdigit() for c in secret):
                return None  # real tokens carry digits; digit-free values in tests/docs are word salad
        elif al.high_signal_paths.search(relpath):
            conf += 0.04
        user = self._paired_user(lines, lno, full)
        if user and r.category in ("credential", "token", "cloud") and "user" not in notes:
            conf += 0.07
        return _Cand(r, s0, s1, secret, shown, max(0.0, min(1.0, conf)), sev, notes, ent, user)

    # ------------------------------------------------------------ value judges

    def _is_placeholder(self, v: str) -> bool:
        lv = v.lower()
        if lv in self._ph_values:
            return True
        return any(p.search(v) for p in self._ph_patterns)

    def _judge(self, kind: str, v: str, key: str, ctx: FileCtx) -> Optional[Tuple[float, List[str]]]:
        return self._judge_password(v, key, ctx) if kind == "password" else self._judge_token(v, key, ctx)

    def _judge_password(self, v: str, key: str, ctx: FileCtx) -> Optional[Tuple[float, List[str]]]:
        n = len(v)
        low = v.lower()
        if n < 3 or n > 120:
            return None
        delta, notes = 0.0, []
        weak = low in self._weak
        if not weak and self._is_placeholder(v):
            return None
        if key and len(v) >= 6 and re.sub(r"[\W_]", "", low) in re.sub(r"[\W_]", "", key.lower()):
            return None  # value just repeats the key name ("challenge_password": "challengePassword")
        if _CALLISH.search(v) or _FILENAME_SHAPE.match(v) or _EMAIL_SHAPE.match(v):
            return None
        if re.match(r"^\d+(?:\.\d+){2,}$", v):
            return None  # OID / version / IP address
        if _SLASHY_ID.match(v) and not any(c.isdigit() for c in v):
            return None  # kadmin/changepw, service/principal names, relative paths
        if _ASSIGN_FRAGMENT.search(v) and (" " in v or "," in v or "(" in v):
            return None  # a quoted span that straddled code ("oldPassword='', newPassword=")
        if _VAR_WHOLE.match(v):
            if not any(c.isdigit() for c in v):
                return None
            delta -= 0.2
        if v.startswith(("${", "$(", "#{", "<%", "{{", "[[")):
            return None
        doc_like = ctx.ext in self._doc_like or ctx.ext == ""
        if weak:
            delta -= 0.1
            notes.append("default/weak-looking password")
        else:
            if low in self._ui:
                return None
            classes = char_classes(v)
            if " " in v:
                words = v.split()
                if len(words) >= 3 and not any(c.isdigit() for c in v) and not any(not c.isalnum() and c != " " for c in v):
                    return None  # an English sentence / UI label
                delta -= 0.15
            if v.endswith((":", "?")) or "..." in v:
                return None
            if n >= 8 and classes >= 3:
                delta += 0.15
            elif n >= 8 and classes == 2 and any(c.isdigit() for c in v):
                delta += 0.06
            elif classes == 1 and v.isalpha() and n < 12:
                delta -= 0.12
            if is_hex(v) and n in (32, 40, 56, 64, 96, 128):
                notes.append(f"value looks like a {n * 4}-bit hash, not a plaintext password")
            if _ID_SHAPE.match(v) and not any(c.isdigit() for c in v):
                delta -= 0.25
            if mostly_repeating(v) or is_sequential(v):
                return None
            if doc_like and not any(c.isdigit() for c in v) and not any(not c.isalnum() for c in v):
                return None  # prose: a bare word is not a password
            if shannon(v) >= 3.4 and n >= 10:
                delta += 0.04
        return delta, notes

    def _judge_token(self, v: str, key: str, ctx: FileCtx) -> Optional[Tuple[float, List[str]]]:
        n = len(v)
        if n < 12 or n > 400 or " " in v:
            return None
        if self._is_placeholder(v) or _CALLISH.search(v) or _FILENAME_SHAPE.match(v):
            return None
        if is_uuid(v):
            return None
        if re.match(r"^[a-z]+$", v) or re.match(r"^[a-z]+(?:[_\-.][a-z]+)+$", v):
            return None  # words / snake-case identifiers
        if re.match(r"^(?:[A-Z]{2,6}[0-9]{0,2}|[A-Z][a-z]+[0-9]{0,6})(?:[A-Z][a-z]+[0-9]{0,6}){1,5}$", v):
            return None  # CamelCase type / class names (Ed448PrivateKey, PKCS7Options)
        if key and v.lower().replace("_", "").replace("-", "") in key.lower().replace("_", "").replace("-", ""):
            return None  # value repeats the key name
        if v.isalpha() and shannon(v) < 4.2:
            return None  # letters only: an identifier or word, real tokens carry digits/symbols
        if _ID_SHAPE.match(v) and not any(c.isdigit() for c in v):
            return None
        if v.count("/") >= 2 and "=" not in v and "+" not in v:
            return None  # a path or URL
        if mostly_repeating(v) or is_sequential(v):
            return None
        ent = shannon(v)
        delta, notes = 0.0, []
        if ent >= 4.0:
            delta += 0.12
        elif ent >= 3.5:
            delta += 0.05
        elif ent < 3.0:
            delta -= 0.15
        if is_hex(v) and n in (32, 40, 64):
            delta -= 0.1
            notes.append("hex value could be a hash/ID rather than a key")
        if char_classes(v) >= 3 and n >= 20:
            delta += 0.05
        return delta, notes

    # --------------------------------------------------------------- pairing

    def _paired_user(self, lines: _Lines, lno: int, match_text: str) -> str:
        pools = [match_text]
        for ln in range(max(1, lno - 2), min(len(lines.starts), lno + 2) + 1):
            pools.append(lines.get(ln))
        for p in pools:
            for m in _USER_RE.finditer(p):
                u = next((g for g in m.groups() if g), "")
                u = u.strip("\"'")
                if u and u.lower() not in {"true", "false", "null", "none", "name", "user", "username", "xxx"} and not u.startswith(("$", "%", "{", "<")):
                    return u
        return ""

    # ---------------------------------------------------------------- finalize

    def _finalize(self, ctx: FileCtx, text: str, lines: _Lines, cands: List[_Cand], source: str, label: str) -> List[Finding]:
        if not cands:
            return []
        # density / collapse bookkeeping per rule
        per_rule: Dict[str, List[_Cand]] = {}
        for c in cands:
            per_rule.setdefault(c.rule.id, []).append(c)
        kept: List[_Cand] = []
        counts: Dict[str, int] = {}
        for rid, cs in per_rule.items():
            r = cs[0].rule
            counts[rid] = len(cs)
            if r.density and len(cs) >= r.density:
                for c in cs:
                    c.conf = min(1.0, c.conf + 0.15)
                    c.notes.append(f"{len(cs)} matches in this file")
            if r.collapse:
                cs = [max(cs, key=lambda c: c.conf)]
            else:
                # identical secret repeated in one file: keep the first
                seen, uniq = set(), []
                for c in cs:
                    k = (c.secret, c.start // 4)
                    if c.secret in seen and r.category != "pii":
                        continue
                    seen.add(c.secret)
                    uniq.append(c)
                cs = uniq
            kept += cs
        # overlap de-duplication: best score wins, others recorded in `also`
        scored = sorted(kept, key=lambda c: (-self._score(c)[0], c.start))
        final: List[_Cand] = []
        also: Dict[int, List[str]] = {}
        for c in scored:
            dup = None
            for k in final:
                if c.start < k.end and k.start < c.end:
                    dup = k
                    break
            if dup is not None:
                also.setdefault(id(dup), []).append(c.rule.id)
                continue
            final.append(c)
        # masked-span table for snippets
        spans = sorted(((c.start, c.end, c.shown_secret if c.shown_secret != c.secret else c.secret) for c in final))
        out: List[Finding] = []
        for c in sorted(final, key=lambda c: c.start):
            score, sev = self._score(c)
            lno = lines.line_of(c.start)
            snippet, context = self._snippet(lines, lno, c, spans)
            f = self._make_finding(
                ctx, c.rule.id, c.rule.name, c.rule.category, sev, c.conf, source,
                notes=c.notes + ([f"found in {label}"] if label and label not in ("table", "strings") else []),
                hint=c.rule.hint, tags=c.rule.tags, score=score,
            )
            f.line = lno
            f.snippet = snippet
            f.context = context
            f.secret_len = len(c.shown_secret)
            if "\n" in c.shown_secret or "\\n" in c.shown_secret:  # PEM blocks etc.: show the header, never the body
                head = c.shown_secret.splitlines()[0][:60]
                f.secret = f"{head} … [{len(c.shown_secret)} chars]"
            else:
                f.secret = mask(c.shown_secret, self.opts.reveal)
            f.secret_fp = _sha_prefix(c.shown_secret)
            f.paired_user = c.paired_user
            f.entropy = c.entropy
            f.count = counts.get(c.rule.id, 1) if c.rule.collapse else 1
            f.also = sorted(set(also.get(id(c), [])))
            f.id = hashlib.sha1(f"{f.unc}|{f.member}|{f.rule_id}|{f.line}|{f.secret_fp}".encode()).hexdigest()[:10]
            out.append(f)
        return out

    def _score(self, c: _Cand) -> Tuple[int, str]:
        impact = IMPACT[c.severity]
        score = int(round(impact * (0.4 + 0.6 * c.conf)))
        return score, severity_for(score)

    def _snippet(self, lines: _Lines, lno: int, c: _Cand, spans) -> Tuple[str, List[str]]:
        def render(ln: int) -> str:
            s, e = lines.span(ln)
            txt = lines.text[s:e].rstrip("\r")
            # replace every known secret span on this line with its masked form
            pieces, cur = [], s
            for a, b, shown in spans:
                if b <= s or a >= e:
                    continue
                if "\n" in shown:
                    continue  # multi-line secret (PEM): leave the header line readable
                a, b = max(a, s), min(b, e)
                pieces.append(lines.text[cur:a])
                pieces.append(mask(shown, self.opts.reveal))
                cur = b
            pieces.append(lines.text[cur:e])
            out = "".join(pieces).rstrip("\r").strip()
            if len(out) > 240:
                # centre the window on the first masked secret
                i = out.find(mask(c.shown_secret, self.opts.reveal)) if "\n" not in c.shown_secret else 0
                i = max(0, i - 100) if i >= 0 else 0
                out = ("…" if i else "") + out[i : i + 220] + "…"
            return out

        main = render(lno)
        ctx_lines = []
        n = self.opts.context_lines
        for ln in range(max(1, lno - n), min(len(lines.starts), lno + n) + 1):
            if ln != lno:
                ctx_lines.append(f"{ln}: {render(ln)}")
            else:
                ctx_lines.append(f"{ln}> {main}")
        return main, ctx_lines

    def _make_finding(self, ctx: FileCtx, rid: str, name: str, category: str, sev: str, conf: float, source: str,
                      notes=None, hint: str = "", tags=None, score: Optional[int] = None, member: Optional[str] = None) -> Finding:
        conf = max(0.0, min(1.0, conf))
        if score is None:
            score = int(round(IMPACT[sev] * (0.4 + 0.6 * conf)))
            sev = severity_for(score)
        f = Finding(
            host=ctx.host, share=ctx.share, path=ctx.path, unc=ctx.unc, rule_id=rid, rule_name=name, category=category,
            severity=sev, score=score, confidence=conf, source=source, size=ctx.size, mtime=ctx.mtime,
            member=(member if member is not None else (ctx.member or "")), notes=list(notes or []), hint=hint, tags=list(tags or []),
        )
        f.id = hashlib.sha1(f"{f.unc}|{f.member}|{rid}".encode()).hexdigest()[:10]
        return f


error_type = regex.error
