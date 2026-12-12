#!/usr/bin/env python3
"""Replay Snaffler's default rule set over a local directory.

Snaffler is a .NET tool that only runs against live SMB shares, so it cannot be
pointed at a directory. This re-implements its classification pipeline in Python
and loads the *unmodified* rule TOMLs from the Snaffler repo:

    git clone --depth 1 https://github.com/SnaffCon/Snaffler.git
    python bench/snaffler_replay.py /path/to/corpus --rules Snaffler/Snaffler/SnaffRules/DefaultRules

Pipeline mirrored from SnaffCore/Classifiers (default InterestLevel 0, so every rule is on):

  directory   DirectoryEnumeration Discard rules (FilePath) prune the subtree
  file        FileEnumeration rules by FileName / FileExtension / FilePath:
                Discard -> skip the file
                Snaffle -> report (unless a PostMatch discard rule matches)
                Relay   -> run the named ContentsEnumeration rules on the file
                           (only files <= MaxSizeToGrep, 1,000,000 bytes)
                CheckForKeys -> certificate private-key check (a file that is not a
                           loadable certificate yields nothing)
  content     ContentsEnumeration rules (regex over File.ReadAllText); Office/PDF
              parsing is not part of stock Snaffler, so those are read raw.

Regex flags follow Snaffler: IgnoreCase | CultureInvariant, compiled from the TOML
WordList with ^...$ for Exact, ...$ for EndsWith, ^... for StartsWith.

Differences from the real binary: .NET regex is approximated with Python `re` (a few
.NET-only constructs are skipped and counted), and the output is a JSON list of
{"path", "rule", "triage"} rather than Snaffler's console format.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tomllib

MAX_GREP = 1_000_000


class Rule:
    def __init__(self, d):
        self.name = d["RuleName"]
        self.scope = d["EnumerationScope"]
        self.action = d["MatchAction"]
        self.loc = d.get("MatchLocation", "")
        self.kind = d.get("WordListType", "Contains")
        self.relay = d.get("RelayTargets", [])
        self.triage = d.get("Triage", "Green")
        self.rx, self.skipped = [], 0
        for w in d.get("WordList", []):
            pat = {"Exact": f"^{w}$", "EndsWith": f"{w}$", "StartsWith": f"^{w}"}.get(self.kind, w)
            try:
                self.rx.append(re.compile(pat, re.I))
            except re.error:
                self.skipped += 1

    def hit(self, text):
        return any(r.search(text) for r in self.rx)


def load(rules_dir):
    rules = []
    for dp, _, fns in os.walk(rules_dir):
        for fn in fns:
            if fn.endswith(".toml"):
                with open(os.path.join(dp, fn), "rb") as fh:
                    rules += [Rule(r) for r in tomllib.load(fh).get("ClassifierRules", [])]
    return rules


def target(rule, path, name, ext):
    return {"FileName": name, "FileExtension": ext, "FilePath": path, "ShareName": ""}.get(rule.loc, name)


def scan(root, rules_dir, share="corpus"):
    rules = load(rules_dir)
    by_name = {r.name: r for r in rules}
    dir_discard = [r for r in rules if r.scope == "DirectoryEnumeration" and r.action == "Discard"]
    file_rules = [r for r in rules if r.scope == "FileEnumeration"]
    post = [r for r in rules if r.scope == "PostMatch"]
    out = []

    def post_discard(path, name, ext):
        return any(r.hit(target(r, path, name, ext)) for r in post)

    def content(rule, path, name, ext, full, size):
        if size > MAX_GREP:
            return
        try:
            with open(full, "rb") as fh:
                text = fh.read().decode("utf-8", "replace")
        except OSError:
            return
        if rule.hit(text) and not post_discard(path, name, ext):
            out.append({"path": rel_of(full), "rule": rule.name, "triage": rule.triage})

    def rel_of(full):
        return os.path.relpath(full, root).replace(os.sep, "/")

    for dp, dns, fns in os.walk(root):
        win = f"\\\\srv\\{share}\\" + os.path.relpath(dp, root).replace(os.sep, "\\")
        dns[:] = [d for d in dns if not any(r.hit(win + "\\" + d) for r in dir_discard)]
        for fn in fns:
            full = os.path.join(dp, fn)
            path = win + "\\" + fn
            ext = os.path.splitext(fn)[1]
            if any(r.action == "Discard" and r.hit(target(r, path, fn, ext)) for r in file_rules):
                continue
            size = os.path.getsize(full)
            for r in file_rules:
                if r.action == "Discard" or not r.hit(target(r, path, fn, ext)):
                    continue
                if r.action == "Snaffle":
                    if not post_discard(path, fn, ext):
                        out.append({"path": rel_of(full), "rule": r.name, "triage": r.triage})
                elif r.action == "Relay":
                    for t in r.relay:
                        nxt = by_name.get(t)
                        if nxt is None:
                            continue
                        if nxt.scope == "ContentsEnumeration":
                            content(nxt, path, fn, ext, full, size)
                        elif nxt.scope == "FileEnumeration" and nxt.hit(target(nxt, path, fn, ext)) \
                                and nxt.action == "Snaffle" and not post_discard(path, fn, ext):
                            out.append({"path": rel_of(full), "rule": nxt.name, "triage": nxt.triage})
                # CheckForKeys: needs a loadable X.509 container, none exist in a text corpus
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("root")
    ap.add_argument("--rules", required=True, help="Snaffler SnaffRules/DefaultRules directory")
    a = ap.parse_args()
    json.dump(scan(a.root, a.rules), sys.stdout)
