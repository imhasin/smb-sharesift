"""sharesift - audit SMB shares for exposed secrets and sensitive data."""

try:  # written at build time by setuptools-scm from the git history
    from ._version import version as __version__
except ImportError:  # running from a bare source tree
    __version__ = "0.0.0+unknown"
