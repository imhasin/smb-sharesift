"""sharesift-core - the secret/sensitive-data detection engine shared by sharesift
(SMB share auditing), fs-sharesift (filesystem auditing), and the shared finding
schema used by those plus snmp-pentest-tool.

This package holds the storage-agnostic half of sharesift: rule loading
(``rules``), format sniffing/text extraction (``extract``), the scoring
engine (``engine``), value validators (``validators``), string helpers
(``textutil``), the process-pool detection worker (``worker``), and the
cross-tool finding schema (``schema``). It does not know what a host, a
share, or a directory tree is - callers hand it bytes plus a ``FileCtx`` and
get back ``Finding`` objects.
"""

try:  # written at build time by setuptools-scm from the git history
    from ._version import version as __version__
except ImportError:  # running from a bare source tree
    __version__ = "0.0.0+unknown"
