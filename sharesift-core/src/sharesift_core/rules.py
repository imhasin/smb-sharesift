"""Rule loading and compilation.

Everything the engine knows about secrets lives in YAML under ``data/`` and
can be extended or overridden from the CLI with ``--rules FILE_OR_DIR``:

``paths.yml``            filename / extension / path classifiers (Snaffler-style)
``content.yml``          hand-curated content rules (regex + keywords + entropy
                         + validators + context)
``vendor_gitleaks.yml``  provider token rules generated from the gitleaks
                         default config by ``tools/import_gitleaks.py`` (MIT)
``allowlist.yml``        placeholder values, weak-default values, noisy paths

A user rule file may contain any of the top-level keys ``macros``,
``content_rules``, ``path_rules``, ``discard``, ``allowlist``. A rule whose
``id`` already exists replaces the built-in; ``disabled: true`` removes it.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set

import regex
import yaml

from .validators import REGISTRY as VALIDATORS

SEVERITIES = ["info", "low", "medium", "high", "critical"]
IMPACT = {"info": 20, "low": 40, "medium": 60, "high": 80, "critical": 100}
CONFIDENCE = {"high": 0.9, "medium": 0.7, "low": 0.45}


def severity_for(score: float) -> str:
    if score >= 85:
        return "critical"
    if score >= 65:
        return "high"
    if score >= 45:
        return "medium"
    if score >= 25:
        return "low"
    return "info"


class RuleError(ValueError):
    pass


@dataclass
class ContentRule:
    id: str
    name: str
    severity: str
    category: str
    confidence: float
    regex: "regex.Pattern"
    keywords: List[str] = field(default_factory=list)
    group: object = 0  # int, group name, or list of names (first that matched wins)
    entropy: Optional[float] = None
    min_len: int = 0
    max_len: int = 4096
    validators: List[str] = field(default_factory=list)
    judge: Optional[str] = None  # password | token | none
    stopwords: Set[str] = field(default_factory=set)
    exts: Optional[Set[str]] = None  # only apply to these extensions
    not_exts: Set[str] = field(default_factory=set)
    path_re: Optional["regex.Pattern"] = None
    boost: List[str] = field(default_factory=list)  # words nearby that raise confidence
    require: List[str] = field(default_factory=list)  # a hit only counts if one of these is nearby or in the file head
    max_matches: int = 20
    key_reject: Optional["regex.Pattern"] = None
    collapse: bool = False  # one finding with a count instead of one per match
    density: int = 0  # N matches in a file => confidence bonus
    optional: bool = False  # off unless enabled
    tests: dict = field(default_factory=dict)
    allow_regexes: List["regex.Pattern"] = field(default_factory=list)  # tested against the secret
    allow_match_regexes: List["regex.Pattern"] = field(default_factory=list)  # tested against the full match
    hint: str = ""
    tags: List[str] = field(default_factory=list)
    source: str = "builtin"


@dataclass
class PathRule:
    id: str
    name: str
    severity: str
    category: str
    confidence: float
    exts: Set[str] = field(default_factory=set)
    names: List["regex.Pattern"] = field(default_factory=list)
    name_exact: Set[str] = field(default_factory=set)
    path_re: Optional["regex.Pattern"] = None
    not_path_re: Optional["regex.Pattern"] = None
    action: str = "flag"  # flag | scan | flag+scan
    magic: List[bytes] = field(default_factory=list)  # require one of these file headers
    validate: Optional[str] = None  # file-level validator (pfx)
    priority: int = 2  # 0 scan first .. 4 last
    hint: str = ""
    tags: List[str] = field(default_factory=list)
    max_size: Optional[int] = None


@dataclass
class Allowlist:
    placeholder_values: Set[str] = field(default_factory=set)
    placeholder_patterns: List["regex.Pattern"] = field(default_factory=list)
    weak_defaults: Set[str] = field(default_factory=set)
    ui_words: Set[str] = field(default_factory=set)
    ignore_line_tags: List[str] = field(default_factory=list)
    low_signal_paths: Optional["regex.Pattern"] = None
    high_signal_paths: Optional["regex.Pattern"] = None
    doc_like_exts: Set[str] = field(default_factory=set)


@dataclass
class Discard:
    dirs: List["regex.Pattern"] = field(default_factory=list)
    extensions: Set[str] = field(default_factory=set)
    files: List["regex.Pattern"] = field(default_factory=list)


@dataclass
class RuleSet:
    content: List[ContentRule]
    paths: List[PathRule]
    discard: Discard
    allow: Allowlist
    scan_policy: dict = field(default_factory=dict)
    # keyword -> rules, rules with no keywords
    kw_index: Dict[str, List[ContentRule]] = field(default_factory=dict)
    always: List[ContentRule] = field(default_factory=list)
    path_ext_index: Dict[str, List[PathRule]] = field(default_factory=dict)
    path_other: List[PathRule] = field(default_factory=list)

    def build_indexes(self) -> None:
        self.kw_index, self.always = {}, []
        for r in self.content:
            if r.keywords:
                for k in r.keywords:
                    self.kw_index.setdefault(k, []).append(r)
            else:
                self.always.append(r)
        self.path_ext_index, self.path_other = {}, []
        for p in self.paths:
            if p.exts and not p.names and not p.name_exact and not p.path_re:
                for e in p.exts:
                    self.path_ext_index.setdefault(e, []).append(p)
            else:
                self.path_other.append(p)


# --------------------------------------------------------------------------


def _data_text(name: str) -> str:
    return resources.files("sharesift_core").joinpath("data", name).read_text(encoding="utf-8")


def _expand(pattern: str, macros: Dict[str, str]) -> str:
    def sub(m):
        key = m.group(1)
        if key not in macros:
            raise RuleError(f"unknown macro @{{{key}}}")
        return macros[key]

    # macros may reference other macros; two passes is plenty
    for _ in range(3):
        new = re.sub(r"@\{(\w+)\}", sub, pattern)
        if new == pattern:
            break
        pattern = new
    return pattern


def _compile(pattern: str, rid: str, flags=0) -> "regex.Pattern":
    try:
        return regex.compile(pattern, flags | regex.MULTILINE)
    except regex.error as e:
        raise RuleError(f"rule '{rid}': bad regex: {e}") from e


def _confidence(v) -> float:
    if isinstance(v, (int, float)):
        return float(v)
    return CONFIDENCE.get(str(v or "medium"), 0.7)


def _sev(v, rid: str) -> str:
    v = str(v or "medium").lower()
    if v not in SEVERITIES:
        raise RuleError(f"rule '{rid}': severity must be one of {SEVERITIES}")
    return v


def _build_content(d: dict, macros: Dict[str, str], source: str) -> ContentRule:
    rid = d["id"]
    if "regex" not in d:
        raise RuleError(f"rule '{rid}': missing regex")
    for v in d.get("validators", []) or []:
        if v not in VALIDATORS:
            raise RuleError(f"rule '{rid}': unknown validator '{v}'")
    grp = d.get("group", 0)
    return ContentRule(
        id=rid,
        name=d.get("name", rid),
        severity=_sev(d.get("severity"), rid),
        category=d.get("category", "secret"),
        confidence=_confidence(d.get("confidence")),
        regex=_compile(_expand(d["regex"], macros), rid),
        keywords=[str(k).lower() for k in d.get("keywords", []) or []],
        group=grp,
        entropy=d.get("entropy"),
        min_len=int(d.get("min_len", 0)),
        max_len=int(d.get("max_len", 4096)),
        validators=list(d.get("validators", []) or []),
        judge=d.get("judge"),
        stopwords={str(s).lower() for s in d.get("stopwords", []) or []},
        exts={e.lower() for e in d["exts"]} if d.get("exts") else None,
        not_exts={e.lower() for e in d.get("not_exts", []) or []},
        path_re=_compile(d["path"], rid, regex.IGNORECASE) if d.get("path") else None,
        boost=[str(b).lower() for b in d.get("boost", []) or []],
        require=[str(b).lower() for b in d.get("require", []) or []],
        max_matches=int(d.get("max_matches", 20)),
        key_reject=_compile(_expand(d["key_reject"], macros), rid, regex.IGNORECASE) if d.get("key_reject") else None,
        collapse=bool(d.get("collapse", False)),
        density=int(d.get("density", 0)),
        optional=bool(d.get("optional", False)),
        tests=d.get("tests") or {},
        allow_regexes=[_compile(a, rid) for a in d.get("allow_regexes", []) or []],
        allow_match_regexes=[_compile(a, rid) for a in d.get("allow_match_regexes", []) or []],
        hint=d.get("hint", ""),
        tags=list(d.get("tags", []) or []),
        source=source,
    )


def _build_path(d: dict) -> PathRule:
    rid = d["id"]
    action = d.get("action", "flag")
    if action not in ("flag", "scan", "flag+scan"):
        raise RuleError(f"path rule '{rid}': action must be flag|scan|flag+scan")
    return PathRule(
        id=rid,
        name=d.get("name", rid),
        severity=_sev(d.get("severity"), rid),
        category=d.get("category", "file"),
        confidence=_confidence(d.get("confidence")),
        exts={e.lower() for e in d.get("exts", []) or []},
        names=[_compile(n, rid, regex.IGNORECASE) for n in d.get("names", []) or []],
        name_exact={n.lower() for n in d.get("name_exact", []) or []},
        path_re=_compile(d["path"], rid, regex.IGNORECASE) if d.get("path") else None,
        not_path_re=_compile(d["not_path"], rid, regex.IGNORECASE) if d.get("not_path") else None,
        action=action,
        magic=[bytes.fromhex(m) for m in d.get("magic", []) or []],
        validate=d.get("validate"),
        priority=int(d.get("priority", 2)),
        hint=d.get("hint", ""),
        tags=list(d.get("tags", []) or []),
        max_size=d.get("max_size"),
    )


def _load_yaml_text(text: str, where: str) -> dict:
    try:
        data = yaml.safe_load(text) or {}
    except yaml.YAMLError as e:
        raise RuleError(f"{where}: {e}") from e
    if not isinstance(data, dict):
        raise RuleError(f"{where}: top level must be a mapping")
    return data


def _user_files(paths: Iterable[str]) -> List[Path]:
    out: List[Path] = []
    for p in paths:
        pp = Path(p)
        if pp.is_dir():
            out += sorted(list(pp.glob("*.yml")) + list(pp.glob("*.yaml")))
        elif pp.is_file():
            out.append(pp)
        else:
            raise RuleError(f"rules path not found: {p}")
    return out


def load_ruleset(
    extra: Sequence[str] = (),
    disable: Sequence[str] = (),
    only_categories: Optional[Sequence[str]] = None,
    builtin_vendor: bool = True,
    builtin_pii: bool = True,
    enable: Sequence[str] = (),
) -> RuleSet:
    """Load built-in rules, overlay user rule files, and compile everything."""
    docs = [("content.yml", _data_text("content.yml"))]
    docs.append(("paths.yml", _data_text("paths.yml")))
    docs.append(("allowlist.yml", _data_text("allowlist.yml")))
    if builtin_vendor:
        docs.append(("vendor_gitleaks.yml", _data_text("vendor_gitleaks.yml")))
    if builtin_pii:
        docs.append(("pii.yml", _data_text("pii.yml")))
    parsed = [(n, _load_yaml_text(t, n), "builtin") for n, t in docs]
    for f in _user_files(extra):
        parsed.append((str(f), _load_yaml_text(f.read_text(encoding="utf-8"), str(f)), "user"))

    macros: Dict[str, str] = {}
    content: Dict[str, dict] = {}
    csrc: Dict[str, str] = {}
    paths: Dict[str, dict] = {}
    discard = {"dirs": [], "extensions": [], "files": []}
    allow: Dict[str, list] = {}
    policy: dict = {}

    for _, doc, src in parsed:
        policy.update(doc.get("scan_policy") or {})
        macros.update(doc.get("macros") or {})
        for r in doc.get("content_rules") or []:
            content[r["id"]] = r
            csrc[r["id"]] = src
        for r in doc.get("path_rules") or []:
            paths[r["id"]] = r
        for k, v in (doc.get("discard") or {}).items():
            discard.setdefault(k, []).extend(v or [])
        for k, v in (doc.get("allowlist") or {}).items():
            allow.setdefault(k, []).extend(v or [])

    def disabled(rid: str, d: dict) -> bool:
        if d.get("disabled"):
            return True
        return any(fnmatch.fnmatch(rid, pat) for pat in disable)

    c_rules = [
        _build_content(d, macros, csrc[rid])
        for rid, d in content.items()
        if not disabled(rid, d) and (not d.get("optional") or any(fnmatch.fnmatch(rid, e) for e in enable))
    ]
    if only_categories:
        cats = set(only_categories)
        c_rules = [r for r in c_rules if r.category in cats]
    p_rules = [_build_path(d) for rid, d in paths.items() if not disabled(rid, d)]

    al = Allowlist(
        placeholder_values={s.lower() for s in allow.get("placeholder_values", [])},
        placeholder_patterns=[
            _compile(p, "allowlist.placeholder_patterns", regex.IGNORECASE)
            for p in allow.get("placeholder_patterns", [])
        ],
        weak_defaults={s.lower() for s in allow.get("weak_defaults", [])},
        ui_words={s.lower() for s in allow.get("ui_words", [])},
        ignore_line_tags=[t.lower() for t in allow.get("ignore_line_tags", [])],
        low_signal_paths=_compile("|".join(allow.get("low_signal_paths", [])) or r"(?!x)x", "low_signal", regex.IGNORECASE),
        high_signal_paths=_compile("|".join(allow.get("high_signal_paths", [])) or r"(?!x)x", "high_signal", regex.IGNORECASE),
        doc_like_exts={e.lower() for e in allow.get("doc_like_exts", [])},
    )
    dis = Discard(
        dirs=[_compile(p, "discard.dirs", regex.IGNORECASE) for p in discard["dirs"]],
        extensions={e.lower() for e in discard["extensions"]},
        files=[_compile(p, "discard.files", regex.IGNORECASE) for p in discard["files"]],
    )
    rs = RuleSet(content=c_rules, paths=p_rules, discard=dis, allow=al, scan_policy=policy)
    rs.build_indexes()
    return rs
