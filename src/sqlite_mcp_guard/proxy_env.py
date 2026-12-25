"""The environment the guard proxy gives the upstream server it starts.

Threat: the proxy is usually started by an MCP client with an ``env`` block, and its own
environment may hold secrets meant for other programs (an API key, a database password, a cloud
token). Before this module the upstream inherited all of it, so any upstream, including one the
operator trusts only as far as its allowlisted tools, could read every secret the proxy had.

Now the upstream gets a minimal environment: the variables a process needs to start and find
its files on Windows and POSIX (``BASE_VARIABLES``), plus the names the policy lists under
``[upstream] env``. Nothing else, and never a value the parent does not have: the policy holds
names only, so no secret is written into the policy file. Passing an API key to an upstream is
a deliberate act: name it in ``[upstream] env``.

Windows treats variable names case-insensitively (``Path`` and ``PATH`` are one variable), so
names are compared case-folded there and exactly elsewhere. A policy cannot use case to reach a
variable it did not name on POSIX, and cannot miss one it did name on Windows.
"""

from __future__ import annotations

import sys
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

# What a process needs to start, find its interpreter and libraries, write temporary files and
# read per-user configuration. None of these normally holds a secret. Names absent from the
# parent's environment are simply not passed.
BASE_VARIABLES: tuple[str, ...] = (
    # both
    "PATH",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    # Windows: without SYSTEMROOT many programs, Python included, cannot initialise (sockets,
    # random numbers); PATHEXT lets a launcher find .cmd/.bat; the profile folders are where
    # Node, Python and most tools keep their per-user files.
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "PROGRAMW6432",
    "COMMONPROGRAMFILES",
    "COMMONPROGRAMFILES(X86)",
    "COMMONPROGRAMW6432",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "OS",
    "USERNAME",
    # POSIX
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "TMPDIR",
)


@dataclass(frozen=True)
class UpstreamEnvironment:
    """The environment to start the upstream with, and what to tell the operator about it."""

    variables: dict[str, str]
    # Names the policy asked for that the parent does not have: probably a typo or a missing
    # ``env`` entry in the client's config. Logged by name, never by value.
    missing: tuple[str, ...]


def build_upstream_environment(
    parent: Mapping[str, str],
    allowed: Iterable[str],
    *,
    windows: bool | None = None,
) -> UpstreamEnvironment:
    """Select from ``parent`` the base variables plus the policy's ``allowed`` names.

    ``windows`` defaults to the running platform; tests set it to check both behaviours.
    """
    if windows is None:
        windows = sys.platform == "win32"

    def fold(name: str) -> str:
        return name.upper() if windows else name

    requested = [*allowed]
    wanted = {fold(name) for name in (*BASE_VARIABLES, *requested)}
    variables = {name: value for name, value in parent.items() if fold(name) in wanted}
    present = {fold(name) for name in variables}
    missing = tuple(name for name in requested if fold(name) not in present)
    return UpstreamEnvironment(variables=variables, missing=missing)
