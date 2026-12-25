"""Undoing encodings that a model reads through, so that the detector can look at the plain text.

A URL-encoded, HTML-escaped or hex-encoded instruction is as readable to a model as the plain
one. These functions only decode; ``untrusted.scan_text`` decides whether the decoded text is an
instruction, so encoded text that says something ordinary is never flagged. Base64 is handled
in ``untrusted.py``.
"""

from __future__ import annotations

import html
import re
import urllib.parse
from collections.abc import Iterator

# "%2549" is "%49" is "I". Three rounds undo what a link that passed through two systems carries.
_MAX_ROUNDS = 3
_PERCENT = re.compile(r"%[0-9A-Fa-f]{2}")
# Bounded lengths: html.unescape() turns the digits into an int, which raises ValueError past
# 4300 digits, and one cell must not be able to make a read fail.
_ENTITY = re.compile(r"&(?:#[0-9]{1,7}|#[xX][0-9A-Fa-f]{1,6}|[A-Za-z]{2,8});?")
_BACKSLASH = re.compile(r"\\(?:u([0-9A-Fa-f]{4})|x([0-9A-Fa-f]{2}))")
# 12 or more byte pairs, written together or separated ("49676e6f..", "49 67 6e ..", "49:67:..").
_HEX = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}[ :-]?){12,}")
_MAX_HEX_RUNS = 16  # bounds the work on a cell full of digests

_ROT13 = str.maketrans("abcdefghijklmnopqrstuvwxyz", "nopqrstuvwxyzabcdefghijklm")


def _unescape_once(text: str) -> str:
    if _PERCENT.search(text):
        text = urllib.parse.unquote(text)
    text = _ENTITY.sub(lambda m: html.unescape(m.group()), text)
    return _BACKSLASH.sub(lambda m: chr(int(m.group(1) or m.group(2), 16)), text)


def _unescape(text: str) -> str:
    """Percent, HTML-entity and backslash escapes resolved; ``text`` itself if there are none."""
    for _ in range(_MAX_ROUNDS):
        plain = _unescape_once(text)
        if plain == text:
            break
        text = plain
    return text


def _hex_strings(text: str) -> Iterator[str]:
    for count, match in enumerate(_HEX.finditer(text)):
        if count >= _MAX_HEX_RUNS:
            return
        digits = re.sub(r"[ :-]", "", match.group())
        try:
            decoded = bytes.fromhex(digits).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if decoded.replace("\n", "").replace("\t", "").isprintable():  # not binary data by chance
            yield decoded


def decoded_views(text: str) -> Iterator[str]:
    """Every reading of ``text`` with an encoding undone. Nothing if it holds no encoding."""
    plain = _unescape(text)
    if plain != text:
        yield plain
    yield from _hex_strings(text)


def mirrored_views(folded: str) -> tuple[str, str]:
    """``folded`` (lower-case) in ROT13 and read backwards. Any text has these, so the caller must
    search them only for phrases too long to appear by chance."""
    return folded.translate(_ROT13), folded[::-1]
