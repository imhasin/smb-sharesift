"""``--creds-file``: a minimal shared credential file format used across imhasin's
pentest tools (sharesift, snmp-pentest-tool, ...). Each tool reads its own
top-level key, so one file can carry credentials for several tools without
conflict:

    # creds.yml
    smb:
      username: alice
      domain: corp.local
      password: Summer2024!      # or:
      hash: 8846f7eaee8fb117ad06bdd830b7586c   # NT, or LM:NT
      kerberos: true
      aes_key: ...
    snmp:                        # another tool's section; ignored here
      community: public

sharesift only ever reads the ``smb:`` section. The file is treated as a secret:
this module never logs or echoes its contents, and warns (without refusing to
run) when the file is readable by group/other.
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from typing import Callable, Optional

import yaml

_ALLOWED_KEYS = {"username", "domain", "password", "hash", "kerberos", "aes_key"}


class CredsFileError(Exception):
    pass


@dataclass
class FileCreds:
    username: str = ""
    domain: str = ""
    password: Optional[str] = None
    hash: str = ""
    kerberos: bool = False
    aes_key: str = ""


def load_creds_file(path: str, warn: Callable[[str], None] = lambda m: None) -> FileCreds:
    """Parse the ``smb:`` section of a shared credentials YAML file.

    Raises :class:`CredsFileError` on anything that isn't a well-formed, readable
    file with a mapping at the top. A missing ``smb:`` section is not an error
    (another tool's file may hold only its own section) and yields empty
    :class:`FileCreds`.
    """
    try:
        st = os.stat(path)
    except OSError as e:
        raise CredsFileError(f"cannot read {path}: {e}") from e
    if stat.S_ISDIR(st.st_mode):
        raise CredsFileError(f"{path} is a directory, not a file")
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o077:
        warn(
            f"{path} is group/world readable (mode {oct(mode)}); it may hold a plaintext "
            f"password or hash - chmod 600 it"
        )
    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw = fh.read()
    except OSError as e:
        raise CredsFileError(f"cannot read {path}: {e}") from e
    try:
        doc = yaml.safe_load(raw)  # safe_load only: never yaml.load on an untrusted file
    except yaml.YAMLError as e:
        raise CredsFileError(f"{path}: invalid YAML: {e}") from e
    if doc is None:
        return FileCreds()
    if not isinstance(doc, dict):
        raise CredsFileError(f"{path}: expected a YAML mapping at the top level, e.g. 'smb:'")
    smb = doc.get("smb")
    if smb is None:
        return FileCreds()
    if not isinstance(smb, dict):
        raise CredsFileError(f"{path}: 'smb:' must be a mapping, not a {type(smb).__name__}")
    unknown = sorted(set(smb) - _ALLOWED_KEYS)
    if unknown:
        raise CredsFileError(
            f"{path}: unknown key(s) under 'smb:': {', '.join(unknown)} "
            f"(allowed: {', '.join(sorted(_ALLOWED_KEYS))})"
        )
    fc = FileCreds()
    if smb.get("username") is not None:
        fc.username = str(smb["username"])
    if smb.get("domain") is not None:
        fc.domain = str(smb["domain"])
    if "password" in smb and smb["password"] is not None:
        fc.password = str(smb["password"])
    if smb.get("hash") is not None:
        fc.hash = str(smb["hash"])
    if "kerberos" in smb and smb["kerberos"] is not None:
        fc.kerberos = bool(smb["kerberos"])
    if smb.get("aes_key") is not None:
        fc.aes_key = str(smb["aes_key"])
    return fc


def merge(
    file_creds: Optional[FileCreds],
    *,
    username: str = "",
    domain: str = "",
    hash_: str = "",
    kerberos: bool = False,
    aes_key: str = "",
) -> dict:
    """Merge CLI-supplied values with a creds file: CLI values win whenever both
    are given (an empty CLI value falls back to the file). Password is handled by
    the caller, which also has ``SHARESIFT_PASSWORD`` to consider.
    """
    fc = file_creds or FileCreds()
    return {
        "username": username or fc.username,
        "domain": domain or fc.domain,
        "hash": hash_ or fc.hash,
        "kerberos": bool(kerberos or fc.kerberos),
        "aes_key": aes_key or fc.aes_key,
    }
