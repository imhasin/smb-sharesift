"""Storage backends: SMB (impacket) and a local-directory backend.

The scanner only talks to the ``Backend`` interface, so the same walk / detect
pipeline runs against a live file server or a directory of already-collected
loot (``--local``), and the test-suite can exercise it without a network.
"""

from __future__ import annotations

import os
import socket
import stat
import time
from dataclasses import dataclass
from typing import List, Optional


@dataclass
class Entry:
    name: str
    is_dir: bool
    size: int = 0
    mtime: float = 0.0
    reparse: bool = False  # junction / symlink: not followed (loop protection)


@dataclass
class ShareInfo:
    name: str
    remark: str = ""
    kind: str = "disk"  # disk | printer | ipc | device
    readable: bool = False
    error: str = ""


class BackendError(Exception):
    """Transient problem; the caller may reconnect and retry."""


class AccessDenied(Exception):
    pass


class AuthError(Exception):
    """Credentials rejected. ``fatal`` => stop everything (lockout / disabled)."""

    def __init__(self, msg: str, fatal: bool = False):
        super().__init__(msg)
        self.fatal = fatal


@dataclass
class Credentials:
    username: str = ""
    domain: str = ""
    password: str = ""
    lmhash: str = ""
    nthash: str = ""
    kerberos: bool = False
    aes_key: str = ""
    dc_ip: str = ""


class Backend:
    host: str = ""

    def list_shares(self) -> List[ShareInfo]:  # pragma: no cover - interface
        raise NotImplementedError

    def list_dir(self, share: str, path: str) -> List[Entry]:  # pragma: no cover
        raise NotImplementedError

    def read(self, share: str, path: str, limit: int, offset: int = 0) -> bytes:  # pragma: no cover
        raise NotImplementedError

    def close(self) -> None:
        pass


# --------------------------------------------------------------------------
# SMB
# --------------------------------------------------------------------------

_FATAL_AUTH = {"STATUS_ACCOUNT_LOCKED_OUT", "STATUS_ACCOUNT_DISABLED", "STATUS_ACCOUNT_EXPIRED"}
_AUTH = {
    "STATUS_LOGON_FAILURE", "STATUS_WRONG_PASSWORD", "STATUS_NO_SUCH_USER", "STATUS_PASSWORD_EXPIRED",
    "STATUS_PASSWORD_MUST_CHANGE", "STATUS_ACCOUNT_RESTRICTION", "STATUS_INVALID_LOGON_HOURS",
    "STATUS_INVALID_WORKSTATION", "STATUS_NOLOGON_WORKSTATION_TRUST_ACCOUNT",
} | _FATAL_AUTH
_DENIED = {"STATUS_ACCESS_DENIED", "STATUS_NETWORK_ACCESS_DENIED", "STATUS_SHARING_VIOLATION", "STATUS_PRIVILEGE_NOT_HELD", "STATUS_LOGON_TYPE_NOT_GRANTED"}
_GONE = {"STATUS_OBJECT_NAME_NOT_FOUND", "STATUS_OBJECT_PATH_NOT_FOUND", "STATUS_NO_SUCH_FILE", "STATUS_NOT_FOUND", "STATUS_BAD_NETWORK_NAME", "STATUS_FILE_IS_A_DIRECTORY", "STATUS_NOT_A_DIRECTORY", "STATUS_OBJECT_NAME_INVALID", "STATUS_OBJECT_PATH_INVALID", "STATUS_FILE_CORRUPT_ERROR", "STATUS_UNSUCCESSFUL", "STATUS_DELETE_PENDING"}


def _status_name(exc) -> str:
    try:
        return exc.getErrorString()[0]
    except Exception:
        return str(exc).split(" ")[0]


class SMBBackend(Backend):
    def __init__(self, host: str, creds: Credentials, timeout: int = 15, port: int = 445):
        from impacket.smbconnection import SMBConnection

        self.host = host
        self.creds = creds
        self._tids = {}
        self._max_read = 1 << 20
        try:
            self.conn = SMBConnection(host, host, sess_port=port, timeout=timeout)
        except (OSError, socket.error) as e:
            raise BackendError(f"connect failed: {e}") from e
        except Exception as e:
            raise BackendError(f"SMB negotiate failed: {e}") from e
        self._login()
        try:
            cap = self.conn.getIOCapabilities()
            self._max_read = max(65536, min(int(cap.get("MaxReadSize", 65536)), 1 << 20))
        except Exception:
            self._max_read = 65536

    # -- auth
    def _login(self) -> None:
        from impacket.smbconnection import SessionError

        c = self.creds
        try:
            if c.kerberos:
                self.conn.kerberosLogin(c.username, c.password, c.domain, c.lmhash, c.nthash, c.aes_key, kdcHost=c.dc_ip or None)
            else:
                self.conn.login(c.username, c.password, c.domain, c.lmhash, c.nthash)
        except SessionError as e:
            name = _status_name(e)
            if name in _AUTH:
                raise AuthError(f"{self.host}: {name}", fatal=name in _FATAL_AUTH) from e
            raise BackendError(f"{self.host}: login error {name}") from e
        except (OSError, socket.error, EOFError) as e:
            raise BackendError(f"{self.host}: {e}") from e
        except Exception as e:  # kerberos errors etc.
            raise BackendError(f"{self.host}: {type(e).__name__}: {e}") from e

    def _wrap(self, fn, *a, **kw):
        from impacket.smbconnection import SessionError

        try:
            return fn(*a, **kw)
        except SessionError as e:
            name = _status_name(e)
            if name in _DENIED:
                raise AccessDenied(name) from e
            if name in _GONE or name == "STATUS_END_OF_FILE":
                raise FileNotFoundError(name) from e
            raise BackendError(name) from e
        except (OSError, socket.error, EOFError, BrokenPipeError) as e:
            raise BackendError(str(e)) from e

    def _tid(self, share: str) -> int:
        if share not in self._tids:
            self._tids[share] = self._wrap(self.conn.connectTree, share)
        return self._tids[share]

    # -- interface
    def list_shares(self) -> List[ShareInfo]:
        raw = self._wrap(self.conn.listShares)
        out: List[ShareInfo] = []
        for s in raw:
            name = str(s["shi1_netname"][:-1])
            remark = str(s["shi1_remark"][:-1])
            t = s["shi1_type"] & 0xFF
            kind = {0: "disk", 1: "printer", 2: "device", 3: "ipc"}.get(t, "disk")
            out.append(ShareInfo(name, remark, kind))
        return out

    def probe(self, share: str) -> ShareInfo:
        info = ShareInfo(share)
        try:
            self.list_dir(share, "")
            info.readable = True
        except AccessDenied:
            info.error = "access denied"
        except FileNotFoundError:
            info.error = "not found"
        except BackendError as e:
            info.error = str(e)
        return info

    def list_dir(self, share: str, path: str) -> List[Entry]:
        tid_share = share
        self._tid(tid_share)
        pattern = ("\\" + path.strip("\\") + "\\*") if path else "\\*"
        items = self._wrap(self.conn.listPath, share, pattern)
        out: List[Entry] = []
        for it in items:
            n = it.get_longname()
            if n in (".", ".."):
                continue
            attrs = it.get_attributes()
            out.append(Entry(n, it.is_directory() != 0, it.get_filesize(), float(it.get_mtime_epoch()), bool(attrs & 0x400)))
        return out

    def read(self, share: str, path: str, limit: int, offset: int = 0) -> bytes:
        from impacket.smb3structs import FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE

        tid = self._tid(share)
        p = "\\" + path.strip("\\")
        fid = self._wrap(self.conn.openFile, tid, p, desiredAccess=FILE_READ_DATA, shareMode=FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        buf = bytearray()
        try:
            pos = offset
            while len(buf) < limit:
                n = min(self._max_read, limit - len(buf))
                try:
                    chunk = self._wrap(self.conn.readFile, tid, fid, pos, n)
                except FileNotFoundError:  # END_OF_FILE
                    break
                if not chunk:
                    break
                buf += chunk
                pos += len(chunk)
        finally:
            try:
                self.conn.closeFile(tid, fid)
            except Exception:
                pass
        return bytes(buf)

    def close(self) -> None:
        try:
            self.conn.logoff()
        except Exception:
            pass


# --------------------------------------------------------------------------
# Local directory (shares = top-level folders, or the given folder itself)
# --------------------------------------------------------------------------


class LocalBackend(Backend):
    """Treat a local directory as one share. Used for ``--local`` and tests."""

    def __init__(self, root: str, share: Optional[str] = None):
        self.root = os.path.abspath(root)
        self.host = "local"
        self.share = share or (os.path.basename(self.root.rstrip(os.sep)) or "root")

    def list_shares(self) -> List[ShareInfo]:
        return [ShareInfo(self.share, "local directory", "disk", True)]

    def probe(self, share: str) -> ShareInfo:
        return ShareInfo(share, "", "disk", os.path.isdir(self.root))

    def _p(self, path: str) -> str:
        return os.path.join(self.root, *[x for x in path.replace("\\", "/").split("/") if x])

    def list_dir(self, share: str, path: str) -> List[Entry]:
        out: List[Entry] = []
        try:
            with os.scandir(self._p(path)) as it:
                for e in it:
                    try:
                        st = e.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    out.append(Entry(e.name, stat.S_ISDIR(st.st_mode), st.st_size, st.st_mtime, e.is_symlink()))
        except PermissionError as e:
            raise AccessDenied(str(e)) from e
        except FileNotFoundError:
            raise
        return out

    def read(self, share: str, path: str, limit: int, offset: int = 0) -> bytes:
        try:
            with open(self._p(path), "rb") as fh:
                fh.seek(offset)
                return fh.read(limit)
        except PermissionError as e:
            raise AccessDenied(str(e)) from e
