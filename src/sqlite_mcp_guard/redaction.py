"""Secrets kept out of the audit log.

The audit log records every call's arguments, refused ones included, and it is read by people
and tools that should never be handed a live credential. A model can paste an approval token
into a note, a client can send an API key to the wrong tool, and an upstream behind the proxy
can be called with a password argument. None of that may reach ``audit.jsonl`` in clear.

Three rules, applied to every entry before it is hashed (so the chain covers what is written):

* **Token-shaped strings**, anywhere in the entry: a run of 32 or more characters of the
  URL-safe base64 alphabet with both upper- and lower-case letters. That is a superset of
  what the write-side refusal treats as an approval token (exactly 32, see
  ``untrusted._TOKEN``), and also covers most API keys. Hex digests are single-case and pass.
* **Secret-named arguments**: the value of an argument called ``password``, ``api_key``,
  ``accessToken`` and the like, whatever its shape (``hunter2`` is not token-shaped).
* **Configured secrets**: exact values the process knows to be secret, such as the HTTP
  bearer token, which may be any printable ASCII and so need not look like a token.

The replacement names the rule only. No fingerprint is kept: a short hash of a low-entropy
secret can be brute-forced offline.
"""

from __future__ import annotations

import json
import re
import threading
import unicodedata
from typing import Any

from sqlite_mcp_guard.untrusted import is_deceptive

REDACTED_TOKEN = "[redacted: token-shaped string]"  # noqa: S105 (a placeholder, not a secret)
REDACTED_ARGUMENT = "[redacted: secret-named argument]"
REDACTED_SECRET = "[redacted: configured secret]"  # noqa: S105 (a placeholder, not a secret)

# The lookbehind starts a match only at the beginning of a run, which keeps the scan linear.
_RUN = re.compile(r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{32,}")

# Argument names as ``_snake`` writes them: "accessToken" and "access-token" are "access_token".
# "tokens" is not listed, so "max_tokens" (a count) keeps its value. The words for a password have
# no other meaning, so they count anywhere in a name ("dbpassword"); the rest must be whole words.
_SECRET_NAME = re.compile(
    r"password|passwd|passphrase"
    r"|(?:^|_)(?:(?:access|auth|bearer|id|refresh)?token|(?:client)?secrets?|pwd|passcode"
    r"|(?:api|access|private|secret|session)_?keys?|auth|authorization|bearer|credentials?|jwt|cookies?)"
    r"\d*(?:_|$)"
)
_WORD_START = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
# The server's own 12-hex fingerprint of an approval token (``tools._redact_token``). It is
# written so that a confirm can be matched to its propose, and a fingerprint of a 192-bit
# random token reveals nothing usable.
_EXEMPT_NAMES = frozenset({"token_fp"})

_MAX_DEPTH = 16  # entries are built from bounded values; this only stops a pathological nesting
_MIN_SECRET_CHARS = 8  # a shorter "secret" would redact ordinary words all over the log

_secrets_lock = threading.Lock()
_secrets: tuple[str, ...] = ()


def register_secret(value: str) -> None:
    """Redact every later occurrence of ``value`` in this process's audit entries.

    Process-wide on purpose: the HTTP token belongs to the process, and every logger in it
    must withhold it. Values shorter than 8 characters are refused rather than registered.
    """
    global _secrets
    if len(value) < _MIN_SECRET_CHARS:
        raise ValueError(f"a registered secret must be at least {_MIN_SECRET_CHARS} characters")
    with _secrets_lock:
        if value not in _secrets:
            # Longest first, so a secret containing another is replaced whole.
            _secrets = tuple(sorted({*_secrets, value}, key=len, reverse=True))


def forget_secrets() -> None:
    """Drop every registered secret. For tests."""
    global _secrets
    with _secrets_lock:
        _secrets = ()


def _mixed_case(run: str) -> bool:
    return any(c.isupper() for c in run) and any(c.islower() for c in run)


def _has_token(text: str) -> bool:
    return any(_mixed_case(match.group()) for match in _RUN.finditer(text))


def _replace_run(match: re.Match[str]) -> str:
    run = match.group()
    return REDACTED_TOKEN if _mixed_case(run) else run


def redact_text(text: str) -> str:
    """``text`` with configured secrets and token-shaped runs replaced."""
    secrets = _secrets
    for secret in secrets:
        if secret in text:
            text = text.replace(secret, REDACTED_SECRET)
    text = _RUN.sub(_replace_run, text)
    if not text.isascii():
        # Full-width letters and other compatibility forms read as the same token once
        # normalised, and a zero-width character in the middle of one cannot be seen by whoever
        # copies it out of the log. Offsets do not survive this, so a value that only shows a
        # secret after it is withheld whole.
        folded = _plain(text)
        if folded != text and (_has_token(folded) or any(s in folded for s in secrets)):
            return REDACTED_TOKEN
    return text


def _plain(text: str) -> str:
    """``text`` after NFKC, without invisible characters. Line breaks and tabs stay: joining the
    words around them would build token-shaped runs out of ordinary text."""
    folded = unicodedata.normalize("NFKC", text)
    hidden = {ord(c): None for c in set(folded) if is_deceptive(c) and not c.isspace()}
    return folded.translate(hidden)


def clip_before_token(text: str, limit: int) -> str:
    """The first ``limit`` characters, or fewer if that would cut a token-shaped run in two: its
    first part would no longer look like a token to anything that redacts the clipped text."""
    for match in _RUN.finditer(text):
        if match.start() >= limit:
            break
        if match.end() > limit and _mixed_case(match.group()):
            return text[: match.start()]
    return text[:limit]


def is_secret_name(name: str) -> bool:
    if name in _EXEMPT_NAMES:
        return False
    snake = re.sub(r"[^a-z0-9]+", "_", _WORD_START.sub("_", _plain(name)).casefold())
    return _SECRET_NAME.search(snake) is not None


def _redact_json(text: str) -> str:
    """A string argument that is itself a JSON object or array (many tools take one) is redacted
    by the names inside it. Anything else, and JSON without a secret, comes back unchanged."""
    if text.lstrip()[:1] not in ("{", "["):
        return text
    named = False

    def members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        # Looked at here because a repeated key would hide its first value in the finished dict.
        nonlocal named
        named = named or any(is_secret_name(key) and not _is_plain(item) for key, item in pairs)
        return dict(pairs)

    try:
        parsed = json.loads(text, object_pairs_hook=members)
    except (ValueError, RecursionError):
        return text
    clean = redact_value(parsed, arguments=True)
    return json.dumps(clean, ensure_ascii=False) if named or clean != parsed else text


def redact_value(value: Any, *, arguments: bool = False, depth: int = 0) -> Any:  # noqa: ANN401
    """A copy of ``value`` with every string redacted, keys included.

    With ``arguments=True`` the value is a mapping of argument names (chosen by the model, a
    client or an upstream's schema), and secret-named ones lose their value entirely.
    """
    if isinstance(value, str):
        return redact_text(_redact_json(value) if arguments else value)
    if depth >= _MAX_DEPTH:
        return "<nested too deep>" if isinstance(value, dict | list | tuple) else value
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        for key, item in value.items():
            name = redact_text(key) if isinstance(key, str) else key
            if arguments and isinstance(key, str) and is_secret_name(key) and not _is_plain(item):
                out[name] = REDACTED_ARGUMENT
            else:
                out[name] = redact_value(item, arguments=arguments, depth=depth + 1)
        return out
    if isinstance(value, list | tuple):
        return [redact_value(item, arguments=arguments, depth=depth + 1) for item in value]
    return value


def _is_plain(value: object) -> bool:
    """Values that carry no secret whatever they are called: absent, true/false."""
    return value is None or isinstance(value, bool)


def redact_arguments(arguments: dict[str, Any]) -> dict[str, Any]:
    """``redact_value`` for a mapping of argument names to values."""
    redacted: dict[str, Any] = redact_value(arguments, arguments=True)
    return redacted
