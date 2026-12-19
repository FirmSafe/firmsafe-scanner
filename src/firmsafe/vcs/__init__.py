"""Version-control provider abstraction and diff parsing.

The provider layer keeps GitHub (and later GitLab) behind one protocol so that
downstream lanes work on the same normalized records. File patches are only
carried in memory when a caller explicitly asks for them (the safe lane);
otherwise they are scrubbed as soon as a response is parsed.
"""

from firmsafe.vcs.base import ChangedFile, NormalizedPR, VCSProvider
from firmsafe.vcs.diff_parser import (
    DiffLine,
    FileDiff,
    Hunk,
    parse_diff,
    parse_file_patch,
)

__all__ = [
    "ChangedFile",
    "DiffLine",
    "FileDiff",
    "Hunk",
    "NormalizedPR",
    "VCSProvider",
    "parse_diff",
    "parse_file_patch",
]
